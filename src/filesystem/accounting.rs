//! Explicitly scoped accounting. Payload transfers are not host disk IO, and
//! resource/application views overlap: callers must not add those views together.
use super::{ApplicationUsage, DataRoot, FsError, PhysicalUsage, ResourceRecord, ResourceUsage};
use crate::users::Account;
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::sync::Mutex;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum CounterAccuracy {
    #[default]
    Exact,
    Saturated,
}

/// Backend transfer attempts, including EOF and failures. Bytes describe actual
/// successful transfers even when a later publication/cursor operation fails.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PayloadIo {
    pub read_calls: u64,
    pub write_calls: u64,
    pub bytes_read: u64,
    pub bytes_written: u64,
    pub read_errors: u64,
    pub write_errors: u64,
    pub accuracy: CounterAccuracy,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HostIoScope {
    /// A new DataRoot::open starts a new family; capability clones and handles
    /// share it. Neither other opens nor other processes are aggregated.
    ProcessFamilyPayloadSinceOpen,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LogIoScope {
    /// Log API body transfers, including validation reads and legacy tails.
    /// Clones share a family; another open/process starts separate counters.
    /// Excludes journals, manifests, markers, staging metadata and sync/resize.
    ProcessFamilyLogApiBodySinceOpen,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LogJournalIoScope {
    /// Actual log-journal validation and proof-record transfers.
    /// Clones share a family; another open/process starts separate counters.
    ProcessFamilyLogJournalSinceOpen,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LogMetadataIoScope {
    /// Direct manifest reads and store-owner/maintenance marker transfers.
    /// Shared-service staging remains in transaction_io, including manifest writes.
    /// Clones share a family; other opens/processes start separate counters.
    ProcessFamilyLogMetadataSinceOpen,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TransactionIoScope {
    /// Shared transaction service: owner checks/writes, cleanup validation and
    /// byte-protocol and owned-object marker staging, plus operation intent reads.
    /// Clones share; other opens/processes do not. Excludes ordinary payloads,
    /// other caller-specific IO and sync/resize.
    ProcessFamilySharedTransactionSinceOpen,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CatalogIoScope {
    /// Direct V1 files/access, V2 joint and migration catalog reads, including
    /// recovery comparisons, plus store/object/directory owner-marker reads.
    /// Initial ownership-store marker writes are included here.
    /// Shared-service staging stays in transaction_io. Clones share a family;
    /// other opens/processes start separate counters. Excludes operation intents,
    /// archives, ledger records and sync/resize.
    ProcessFamilyNamespaceCatalogSinceOpen,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ApplicationVersionIoScope {
    /// Direct ledger and archive owner/manifest/payload reads, including
    /// validation and recovery. Shared staging remains in transaction_io.
    /// Clones share a family; other opens/processes start separate counters.
    /// Excludes namespace markers, operation intents, sync and unlink/rename.
    ProcessFamilyApplicationVersionSinceOpen,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LeaseIoScope {
    /// Direct open-catalog/container validation and task-lease transfers.
    /// Shared publication and transaction-owner helper checks stay in transaction_io.
    /// Clones share a family; other opens/processes start separate counters.
    /// Excludes lock/metadata operations, sync, rename/unlink and bootstrap.
    ProcessFamilyLeaseProtocolSinceOpen,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BlockStoreAccounting {
    /// Existing block_store::Stats belongs to one explicitly opened store.
    /// Space/cache footprints are not globally aggregated by transfer counters.
    NotAggregated,
    /// Fresh inspections of only the explicit managed image generation set.
    SelectedImages(super::SelectedBlockImages),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ResourceAccounting {
    pub resource: ResourceRecord,
    pub usage: ResourceUsage,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ApplicationAccounting {
    pub resource: super::ResourceId,
    pub usage: ApplicationUsage,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AccountingSnapshot {
    pub durable_io: super::DurableIoState,
    /// Immutable marker-transfer evidence for this completed root grant.
    /// Separate provenance and lifetime from the mutable SinceOpen channels.
    pub root_grant_io: super::RootGrantAccounting,
    pub host_managed_payload_space: super::HostPayloadSpace,
    pub namespace_control_space: super::NamespaceControlSpace,
    pub log_space: super::LogSpaceAccounting,
    pub application_version_space: super::ApplicationVersionSpaceAccounting,
    pub transaction_control_space: super::TransactionControlSpaceAccounting,
    pub open_lease_control_space: super::OpenLeaseControlSpaceAccounting,
    pub task_lease_space: super::TaskLeaseSpaceAccounting,
    pub host_io_scope: HostIoScope,
    /// File-content APIs, image-key reads and install capture. Protocol metadata, private
    /// logging and explicit block-store/archive protocol IO are not included.
    pub host_payload_io: PayloadIo,
    /// Raw Device transfers for DataRoot block-image APIs, including image
    /// headers/indexes. Separate from ordinary file-content API transfers.
    pub block_image_io: PayloadIo,
    pub log_body_io_scope: LogIoScope,
    /// Actual body transfers through log APIs, even on failed validation or
    /// unpublished generations. Not logical appended bytes or host disk IO.
    pub log_body_io: PayloadIo,
    pub log_journal_io_scope: LogJournalIoScope,
    /// Actual journal header/proof reads and writes. Excludes payload,
    /// manifest, owner markers, sync and length repair operations.
    pub log_journal_io: PayloadIo,
    pub log_metadata_io_scope: LogMetadataIoScope,
    /// Direct control-file transfers, excluding body/journal and shared staging.
    /// Failed validation retains actual bytes; not physical device IO.
    pub log_metadata_io: PayloadIo,
    pub transaction_io_scope: TransactionIoScope,
    /// Actual shared-service transfers, including failed/unpublished staging
    /// and this report's own store checks. Not host physical IO.
    pub transaction_io: PayloadIo,
    pub catalog_io_scope: CatalogIoScope,
    /// Actual direct catalog and namespace-owner-marker transfers, including this
    /// report's own reads. Validation failures retain bytes already transferred.
    pub catalog_io: PayloadIo,
    pub application_version_io_scope: ApplicationVersionIoScope,
    /// Direct version-protocol reads, including this report's archive validation.
    /// Bytes already transferred remain charged after later validation failures.
    pub application_version_io: PayloadIo,
    pub lease_io_scope: LeaseIoScope,
    /// Actual direct lease-protocol transfers, including failed validation.
    /// Contended locks do not read content and cannot invent read attempts.
    pub lease_io: PayloadIo,
    pub host_physical_usage: PhysicalUsage,
    pub host_inventory: super::HostInventory,
    pub block_stores: BlockStoreAccounting,
    /// Registered resources only, excluding ordinary/unknown host objects.
    pub resources: Vec<ResourceAccounting>,
    /// Alternative grouped views; these include their associated resources.
    pub applications: Vec<ApplicationAccounting>,
    pub mounted: super::vfs::MountAccounting,
}

#[cfg(test)]
#[path = "../../tests/filesystem/accounting_counters.rs"]
mod counter_tests;

#[derive(Default)]
pub(super) struct HostIo {
    value: Mutex<PayloadIo>,
    durable: Option<(
        std::sync::Arc<super::accounting_persistent::DurableIo>,
        usize,
    )>,
}
impl HostIo {
    pub(super) fn persistent(
        ledger: std::sync::Arc<super::accounting_persistent::DurableIo>,
        channel: usize,
    ) -> Self {
        Self {
            value: Mutex::default(),
            durable: Some((ledger, channel)),
        }
    }
    pub(super) fn snapshot(&self) -> PayloadIo {
        *self
            .value
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
    fn record(&self, read: bool, result: &io::Result<usize>) {
        // Observability must not turn an already completed transfer into a new
        // filesystem failure. No user code runs with this small lock held.
        let mut value = self
            .value
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut exact = true;
        let mut add = |field: &mut u64, amount| {
            if let Some(sum) = field.checked_add(amount) {
                *field = sum;
            } else {
                *field = u64::MAX;
                exact = false;
            }
        };
        if read {
            add(&mut value.read_calls, 1);
            match result {
                Ok(count) => add(&mut value.bytes_read, *count as u64),
                Err(_) => add(&mut value.read_errors, 1),
            }
        } else {
            add(&mut value.write_calls, 1);
            match result {
                Ok(count) => add(&mut value.bytes_written, *count as u64),
                Err(_) => add(&mut value.write_errors, 1),
            }
        }
        if !exact {
            value.accuracy = CounterAccuracy::Saturated;
        }
        drop(value);
    }
    pub(super) fn meter<T>(&self, inner: T) -> Metered<'_, T> {
        Metered {
            io: self,
            inner,
            ticket: TransferTicket::NotStarted,
        }
    }
}
enum TransferTicket {
    NotStarted,
    Active(super::accounting_persistent::Transfer),
}
pub(super) struct Metered<'a, T> {
    io: &'a HostIo,
    inner: T,
    ticket: TransferTicket,
}
impl<T> Metered<'_, T> {
    fn begin(&mut self) -> io::Result<()> {
        if let (Some((ledger, channel)), TransferTicket::NotStarted) =
            (&self.io.durable, &self.ticket)
        {
            self.ticket = TransferTicket::Active(ledger.transfer(*channel)?);
        }
        if let TransferTicket::Active(ticket) = &mut self.ticket {
            ticket.attempt()?;
        }
        Ok(())
    }
    fn record(&mut self, read: bool, result: &io::Result<usize>) {
        self.io.record(read, result);
        if let TransferTicket::Active(ticket) = &mut self.ticket {
            ticket.record(read, result);
        }
    }
}
impl<T: Read> Read for Metered<'_, T> {
    fn read(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
        self.begin()?;
        let result = self.inner.read(bytes);
        self.record(true, &result);
        result
    }
}
impl<T: Write> Write for Metered<'_, T> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.begin()?;
        let result = self.inner.write(bytes);
        self.record(false, &result);
        result
    }
    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}
impl<T: Seek> Seek for Metered<'_, T> {
    fn seek(&mut self, position: SeekFrom) -> io::Result<u64> {
        self.inner.seek(position)
    }
}
impl<T: super::vfs::block_store::Device> super::vfs::block_store::Device for Metered<'_, T> {
    fn sync(&mut self) -> io::Result<()> {
        self.inner.sync()
    }
    fn resize(&mut self, bytes: u64) -> io::Result<()> {
        self.inner.resize(bytes)
    }
}
enum ProtocolSpaceSelection {
    None,
    Log(super::LogPolicy),
    ApplicationVersions,
    TransactionControls,
    OpenLeaseControls,
    TaskLeases,
    Registered(super::LogPolicy),
}
impl DataRoot {
    /// Complete-or-error report. Holds the existing host namespace/recovery
    /// gate; never initiates cache eviction or optional archive retirement.
    /// Mount membership is pinned during sampling; volumes are sampled one by
    /// one, so this is not a cross-backend transaction snapshot.
    pub fn accounting_as(&self, actor: &Account) -> Result<AccountingSnapshot, FsError> {
        self.accounting_with_block_images_as(actor, &[])
    }

    /// Inspect at most MAX_ACCOUNTING_BLOCK_IMAGES explicit names under the
    /// same namespace gate as Host accounting. Empty selects no images.
    /// Reads are metered in block_image_io, even if a later image is rejected.
    /// Never discovers images by magic bytes, repairs them, or retains caches.
    pub fn accounting_with_block_images_as(
        &self,
        actor: &Account,
        images: &[&str],
    ) -> Result<AccountingSnapshot, FsError> {
        self.accounting_selected_as(actor, images, ProtocolSpaceSelection::None)
    }

    /// Validate and sample only manifest-referenced log records using the supplied
    /// policy. Does not initialize, repair, rotate or prune the log store.
    /// Validation reads are included in the returned family IO counters.
    pub fn accounting_with_log_as(
        &self,
        actor: &Account,
        policy: super::LogPolicy,
    ) -> Result<AccountingSnapshot, FsError> {
        self.accounting_selected_as(actor, &[], ProtocolSpaceSelection::Log(policy))
    }

    /// Sample ledger-authorized archive records for access-catalog applications.
    /// Does not discover or retire archives; validation reads remain metered.
    pub fn accounting_with_application_versions_as(
        &self,
        actor: &Account,
    ) -> Result<AccountingSnapshot, FsError> {
        self.accounting_selected_as(actor, &[], ProtocolSpaceSelection::ApplicationVersions)
    }

    /// Sample only fixed transaction-store controls under the acquired namespace lock.
    /// The existing gate may initialize its store/lock; optional seeds and stages
    /// are never created, recovered or retired by this sampler.
    pub fn accounting_with_transaction_controls_as(
        &self,
        actor: &Account,
    ) -> Result<AccountingSnapshot, FsError> {
        self.accounting_selected_as(actor, &[], ProtocolSpaceSelection::TransactionControls)
    }

    /// Sample the validated catalog and registered container owners only.
    /// Does not probe payload locks, recover rows or discover unregistered names.
    pub fn accounting_with_open_lease_controls_as(
        &self,
        actor: &Account,
    ) -> Result<AccountingSnapshot, FsError> {
        self.accounting_selected_as(actor, &[], ProtocolSpaceSelection::OpenLeaseControls)
    }

    /// Observe registered task leases without recovering them. Contended lease
    /// lengths are separate from validated contents; unknown names are excluded.
    pub fn accounting_with_task_leases_as(
        &self,
        actor: &Account,
    ) -> Result<AccountingSnapshot, FsError> {
        self.accounting_selected_as(actor, &[], ProtocolSpaceSelection::TaskLeases)
    }

    /// Sample all currently supported registered protocol views under one
    /// namespace guard. Views retain their own validation scopes and may overlap;
    /// there is no physical-union total, discovery or recovery of optional stores.
    pub fn accounting_with_registered_protocols_as(
        &self,
        actor: &Account,
        policy: super::LogPolicy,
    ) -> Result<AccountingSnapshot, FsError> {
        self.accounting_selected_as(actor, &[], ProtocolSpaceSelection::Registered(policy))
    }

    fn accounting_selected_as(
        &self,
        actor: &Account,
        images: &[&str],
        selection: ProtocolSpaceSelection,
    ) -> Result<AccountingSnapshot, FsError> {
        if !actor.is_admin() {
            return Err(FsError::OwnershipDenied);
        }
        if images.len() > super::MAX_ACCOUNTING_BLOCK_IMAGES {
            return Err(super::vfs::Error::Quota.into());
        }
        let guard = self.namespace_guard()?;
        let block_stores = if images.is_empty() {
            BlockStoreAccounting::NotAggregated
        } else {
            BlockStoreAccounting::SelectedImages(
                self.selected_block_images_locked(actor, images, &guard)?,
            )
        };
        let access = self.load_access_catalog()?;
        let mut resources = Vec::new();
        let mut applications = Vec::new();
        for resource in access.resources.values() {
            resources.push(ResourceAccounting {
                usage: self.resource_usage_locked(&access, resource)?,
                resource: resource.clone(),
            });
            if resource.kind == super::ResourceKind::Application {
                applications.push(ApplicationAccounting {
                    resource: resource.id,
                    usage: self.application_usage_locked(&access, resource.id)?,
                });
            }
        }
        let host_inventory = self.host_inventory()?;
        let mut snapshot = AccountingSnapshot {
            root_grant_io: self.root_grant_io,
            host_managed_payload_space: self.host_payload_space_locked(&guard)?,
            namespace_control_space: self.namespace_control_space_locked(&guard)?,
            log_space: match selection {
                ProtocolSpaceSelection::Log(policy)
                | ProtocolSpaceSelection::Registered(policy) => {
                    self.log_space_locked(policy, &guard)?
                }
                _ => super::LogSpaceAccounting::NotSelected,
            },
            application_version_space: if std::matches!(
                selection,
                ProtocolSpaceSelection::ApplicationVersions | ProtocolSpaceSelection::Registered(_)
            ) {
                super::application_update::version_space_locked(self, &access, &guard)?
            } else {
                super::ApplicationVersionSpaceAccounting::NotSelected
            },
            transaction_control_space: if std::matches!(
                selection,
                ProtocolSpaceSelection::TransactionControls | ProtocolSpaceSelection::Registered(_)
            ) {
                super::transaction::space_accounting::collect(self, &guard)?
            } else {
                super::TransactionControlSpaceAccounting::NotSelected
            },
            open_lease_control_space: if std::matches!(
                selection,
                ProtocolSpaceSelection::OpenLeaseControls | ProtocolSpaceSelection::Registered(_)
            ) {
                super::host_locks::space_accounting::collect(self, &guard)?
            } else {
                super::OpenLeaseControlSpaceAccounting::NotSelected
            },
            task_lease_space: if std::matches!(
                selection,
                ProtocolSpaceSelection::TaskLeases | ProtocolSpaceSelection::Registered(_)
            ) {
                super::accounting_task_space::collect(self, &access, &guard)?
            } else {
                super::TaskLeaseSpaceAccounting::NotSelected
            },
            host_io_scope: HostIoScope::ProcessFamilyPayloadSinceOpen,
            host_payload_io: self.host_io.snapshot(),
            block_image_io: self.block_io.snapshot(),
            log_body_io_scope: LogIoScope::ProcessFamilyLogApiBodySinceOpen,
            log_body_io: self.log_body_io.snapshot(),
            log_journal_io_scope: LogJournalIoScope::ProcessFamilyLogJournalSinceOpen,
            log_journal_io: self.log_journal_io.snapshot(),
            log_metadata_io_scope: LogMetadataIoScope::ProcessFamilyLogMetadataSinceOpen,
            log_metadata_io: self.log_metadata_io.snapshot(),
            transaction_io_scope: TransactionIoScope::ProcessFamilySharedTransactionSinceOpen,
            transaction_io: self.transaction_io.snapshot(),
            catalog_io_scope: CatalogIoScope::ProcessFamilyNamespaceCatalogSinceOpen,
            catalog_io: self.catalog_io.snapshot(),
            application_version_io_scope:
                ApplicationVersionIoScope::ProcessFamilyApplicationVersionSinceOpen,
            application_version_io: self.application_version_io.snapshot(),
            lease_io_scope: LeaseIoScope::ProcessFamilyLeaseProtocolSinceOpen,
            lease_io: self.lease_io.snapshot(),
            host_physical_usage: PhysicalUsage::NativeAllocated {
                bytes: host_inventory.total.allocated_bytes,
            },
            host_inventory,
            block_stores,
            resources,
            applications,
            mounted: self.vfs.accounting()?,
            durable_io: self.durable_io.snapshot(),
        };
        drop(guard);
        snapshot.durable_io = self.durable_io.snapshot();
        Ok(snapshot)
    }
}
