//! Filesystem facade. Each responsibility is implemented in its own module.
mod access;
mod access_model;
mod accounting;
mod accounting_inventory;
mod accounting_persistent;
pub use accounting_inventory::{FullAccounting, HostInventory, InventoryArea, InventoryEntry, InventoryKind, InventoryTotals};
pub use accounting_persistent::{DurableIoSnapshot, DurableIoState, IO_CHANNEL_NAMES};
mod accounting_grant;
pub(crate) use accounting_grant::RootGrantMeter;
pub use accounting_grant::{RootGrantAccounting, RootGrantIoScope};
mod accounting_blocks;
pub use accounting_blocks::{
    BlockImageAccounting, BlockImageCacheScope, BlockImageSpace, BlockImageSpaceScope,
    SelectedBlockImages, MAX_ACCOUNTING_BLOCK_IMAGES,
};
mod accounting_namespace;
mod accounting_space;
mod accounting_task_space;
pub use accounting_task_space::{TaskLeaseSpace, TaskLeaseSpaceAccounting, TaskLeaseSpaceScope};
pub use transaction::space_accounting::{
    TransactionControlSpace, TransactionControlSpaceAccounting, TransactionControlSpaceScope,
    TransactionReplaceOwnerSpace,
};
pub use accounting::{
    AccountingSnapshot, ApplicationAccounting, ApplicationVersionIoScope, BlockStoreAccounting,
    CatalogIoScope, CounterAccuracy, HostIoScope, LeaseIoScope, LogIoScope, LogJournalIoScope,
    LogMetadataIoScope, PayloadIo, ResourceAccounting, TransactionIoScope,
};
pub use accounting_namespace::{NamespaceControlSpace, NamespaceControlSpaceScope, ProtocolSpace};
pub use accounting_space::{HostPayloadSpace, HostPayloadSpaceScope, PayloadSpace};
mod application;
mod application_dependencies;
mod application_update;
mod backend;
mod binding;
#[cfg(test)]
mod dependency_install_tests;
#[cfg(test)]
mod dependency_update_tests;
mod diagnostics;
mod directory;
mod directory_model;
mod execution;
mod handles;
mod host_boundary;
mod host_cwd;
mod host_directory;
mod host_locks;
pub use host_locks::space_accounting::{
    OpenLeaseCatalogSpace, OpenLeaseControlSpace, OpenLeaseControlSpaceAccounting,
    OpenLeaseControlSpaceScope, OpenLeasePayloadSpace, OpenLeaseRowCounts,
};
mod host_symlinks;
mod inode_table;
mod install;
mod log_store;
mod metadata;
mod modes;
mod namespace;
mod namespace_access;
mod namespace_resolution;
pub use application::ApplicationDomain;
pub use application_update::{
    ApplicationVersion, ApplicationVersionRecordSpace, ApplicationVersionSpaceAccounting,
    ApplicationVersionSpaceScope, RegisteredApplicationVersionSpace, VersionRetirement,
};
pub use install::bundle::BundleError as ApplicationBundleError;
pub use install::InstallReceipt;
mod maintenance;
pub use maintenance::MaintenanceStatus;
mod namespace_catalog;
pub use namespace_catalog::CatalogUpgrade;
mod application_quota;
mod cache_pressure;
mod host_space;
pub use host_space::HostSpaceSample;
pub use cache_pressure::CachePressureProgress;
mod objects;
mod open;
mod owned_access;
mod ownership;
mod ownership_model;
mod policy;
mod privilege;
mod recovery;
mod resource_model;
pub use application_quota::ApplicationUsage;
mod block_images;
mod shared_images;
mod shared_device;
mod secure_domain;
pub use secure_domain::{DomainArchiveInfo, DomainImport, DomainRegistration, RootIdentity, SecureDomain};
mod network_fs;
pub use network_fs::{NetworkClient, NetworkError, NetworkIdentity, NetworkInodeIdentity, NetworkPeer, NetworkServer};
pub use shared_device::SharedImage;
mod resources;
mod runtime_executions;
mod runtime_jobs;
mod scope;
mod sealed_images;
mod task_status;
pub use runtime_jobs::RuntimeJobState;
pub(crate) use runtime_jobs::{JobObservation, ObservationKind};
pub use task_status::{TaskLeaseState, TaskLeaseStatus};
mod system_providers;
mod transaction;
mod traversal;
mod types;
pub mod vfs;
mod vfs_bridge;
pub use resource_model::{
    ApplicationQuota, CachePolicy, ResourceAssociation, ResourceId, ResourceKind, ResourceLimits,
    ResourceRecord, ResourceState,
};
pub use resources::{ResourceRecovery, ResourceUsage};

pub use access_model::{Acl, Credentials, DefaultAcl, DirectoryInfo, Group, TaskScopeId, Umask};
pub use backend::DataRoot;
pub use binding::ObjectBinding;
pub use diagnostics::{PhysicalUsage, Usage};
pub use directory::{DirectoryCursor, DirectoryEntry};
pub use execution::{ExecutableFile, ExecutableImage};
pub use handles::{FileHandle, HandleTable};
pub(crate) use host_boundary::validate_root_location;
pub use log_store::{
    LogBudget, LogCommit, LogDataDurability, LogMode, LogPolicy, LogSpaceAccounting, LogSpaceScope,
    LogStats, LogWriteProgress, ManifestLogSpace, MirrorStatus,
};
pub use metadata::{
    FileStat, InodeAccess, InodeIdentity, InodeMetadata, InodeTimes, LinkCount, ObjectKind,
    Timestamp,
};
pub use modes::{FileAccess, FileBehavior, FileCreation, FileMode};
pub use namespace::RenameReceipt;
pub use objects::{FileInfo, FilePosition, OpenFile};
pub use ownership::{CommitObject, OwnedCommit};
pub use ownership_model::{
    DeleteCondition, FileOwner, HostFileKind, ObjectId, OwnedFileInfo, OwnedStorageClass,
    OwnershipState, VirtualMode,
};
pub use scope::{CreationOptions, TaskRecovery, TaskScope};
pub use traversal::{WalkEntry, WalkOptions};
pub use types::{
    CleanupStatus, CommitReceipt, DirectoryDurability, Entry, EntryKind, FsError, RecoveryOutcome,
};
pub use vfs_bridge::WorkingDirectory;

#[cfg(test)]
#[path = "../tests/filesystem/mod.rs"]
mod tests;

mod accounting_pools;
pub use accounting_pools::{BlockPoolAccounting, BlockPoolScope, BlockPoolCacheScope};
