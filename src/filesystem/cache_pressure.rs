//! Administrator opt-in for disposable cache payloads; legacy bytes are stable.
use super::transaction::NamespaceGuard;
use super::{
    ApplicationQuota, CachePolicy, CleanupStatus, CommitReceipt, DataRoot, DeleteCondition,
    FsError, MaintenanceStatus, ObjectId, OwnedFileInfo, ResourceAssociation, ResourceId,
    ResourceKind, ResourceLimits, ResourceState, ResourceUsage,
};
use crate::users::Account;
use std::collections::{BTreeMap, BTreeSet};
use std::matches;

/// Deletion progress is observable even if the requested write cannot proceed.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CachePressureProgress {
    pub reclaimed: ResourceUsage,
    pub names_removed: usize,
    pub maintenance: MaintenanceStatus,
}
#[derive(Clone, Copy)]
pub(super) struct CapacityRequest<'a> {
    pub resource: ResourceId,
    pub before: ResourceUsage,
    pub application_before: ResourceUsage,
    pub after: ResourceUsage,
    pub local: bool,
    pub protected_path: &'a str,
    pub protected_file: Option<ObjectId>,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum PressureOutcome {
    Unchanged,
    Reclaimed(CachePressureProgress),
}
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum WriteCharge {
    Create,
    Resize,
    Replace,
}
impl PressureOutcome {
    pub fn changed(self) -> bool {
        matches!(self, Self::Reclaimed(_))
    }
}
#[derive(Clone, Copy)]
struct Budget {
    projected: ResourceUsage,
    limits: ResourceLimits,
}
impl Budget {
    fn fits(self) -> bool {
        self.projected.bytes <= self.limits.bytes && self.projected.objects <= self.limits.objects
    }
    fn benefits(self, usage: ResourceUsage) -> bool {
        self.projected.bytes > self.limits.bytes && usage.bytes != 0
            || self.projected.objects > self.limits.objects && usage.objects != 0
    }
    fn reclaim(&mut self, usage: ResourceUsage) -> Result<(), FsError> {
        self.projected = self.projected.checked_sub(usage)?;
        Ok(())
    }
}
struct Projection {
    local: Option<Budget>,
    application: Option<(ResourceId, Budget)>,
    host: Option<(u64, u64)>,
    family: Option<ResourceId>,
}
impl Projection {
    fn fits(&self) -> bool {
        self.local.is_none_or(Budget::fits) && self.application.is_none_or(|(_, b)| b.fits())
            && self.host.is_none_or(|(available, required)| available >= required)
    }
    fn benefits(&self, target: ResourceId, resource: ResourceId, usage: ResourceUsage) -> bool {
        target == resource && self.local.is_some_and(|b| b.benefits(usage))
            || self.application.is_some_and(|(_, b)| b.benefits(usage))
    }
    fn reclaim(
        &mut self,
        target: ResourceId,
        resource: ResourceId,
        usage: ResourceUsage,
    ) -> Result<(), FsError> {
        if target == resource {
            if let Some(local) = &mut self.local {
                local.reclaim(usage)?;
            }
        }
        if let Some((_, application)) = &mut self.application {
            application.reclaim(usage)?;
        }
        Ok(())
    }
    fn error(&self) -> FsError {
        if let Some((available, required)) = self.host {
            if available < required { return FsError::HostSpacePressure { available, required }; }
        }
        FsError::ResourceQuota
    }
}
enum Victim {
    File {
        names: Vec<OwnedFileInfo>,
        usage: ResourceUsage,
    },
    Directory(String),
}

fn blocked(progress: CachePressureProgress, error: FsError) -> FsError {
    FsError::CachePressureBlocked {
        progress,
        error: Box::new(error),
    }
}
fn busy(error: &FsError) -> bool {
    matches!(error, FsError::Vfs(super::vfs::Error::Busy))
}

impl DataRoot {
    fn capacity_projection_locked(
        &self,
        request: CapacityRequest<'_>,
        minimum_available: u64,
    ) -> Result<Projection, FsError> {
        let access = self.load_access_catalog()?;
        let record = access
            .resources
            .get(&request.resource)
            .ok_or(FsError::ResourceDetached)?;
        if record.state != ResourceState::Active {
            return Err(FsError::ResourceInactive);
        }
        let local = if request.local {
            Some(Budget {
                projected: self
                    .resource_usage_locked(&access, record)?
                    .checked_sub(request.before)?
                    .checked_add(request.after)?,
                limits: record.limits,
            })
        } else {
            None
        };
        let parent = if record.kind == ResourceKind::Application {
            Some(record.id)
        } else {
            match record.association {
                ResourceAssociation::Independent => None,
                ResourceAssociation::Application(id) => Some(id),
            }
        };
        let application = if let Some(id) = parent {
            let app = access.resources.get(&id).ok_or(FsError::ResourceDetached)?;
            if app.state != ResourceState::Active {
                return Err(FsError::ResourceInactive);
            }
            match app.application_quota {
                ApplicationQuota::PerResource => None,
                ApplicationQuota::Aggregate(limits) => Some((
                    id,
                    Budget {
                        projected: self
                            .application_usage_locked(&access, id)?
                            .total
                            .checked_sub(request.application_before)?
                            .checked_add(request.after)?,
                        limits,
                    },
                )),
            }
        } else {
            None
        };
        let reserve = access.resources.values().filter(|r| {
            r.state == ResourceState::Active && r.kind == ResourceKind::Cache
                && (r.id == request.resource || parent.is_some_and(|app| r.association == ResourceAssociation::Application(app)))
        }).map(|r| r.cache_policy.host_reserve()).max().unwrap_or(0);
        let host = if reserve != 0 {
            let sample = self.host_space_sample()?;
            let growth = request.after.bytes.saturating_sub(request.application_before.bytes);
            let unit = sample.allocation_granularity;
            let growth = growth.checked_add(unit - 1).and_then(|n| n.checked_div(unit)).and_then(|n| n.checked_mul(unit)).ok_or(FsError::UsageOverflow)?;
            Some((sample.available_bytes, reserve.checked_add(growth).ok_or(FsError::UsageOverflow)?.max(minimum_available)))
        } else { None };
        Ok(Projection { local, application, host, family: parent })
    }
    /// Plan under the same namespace guard as the caller's eventual write.
    /// A provably insufficient pool causes no eviction. Victims are whole,
    /// unpinned inodes in creation-ID order, then dispensable empty directories.
    pub(super) fn ensure_resource_capacity_locked(
        &self,
        request: CapacityRequest<'_>,
        guard: &NamespaceGuard<'_>,
    ) -> Result<PressureOutcome, FsError> {
        self.ensure_capacity_with_reserve_locked(request, 0, guard)
    }
    fn ensure_capacity_with_reserve_locked(
        &self, request: CapacityRequest<'_>, minimum_available: u64, guard: &NamespaceGuard<'_>,
    ) -> Result<PressureOutcome, FsError> {
        guard.require_root(self)?;
        let mut projection = self.capacity_projection_locked(request, minimum_available)?;
        if projection.fits() {
            return Ok(PressureOutcome::Unchanged);
        }
        let access = self.load_access_catalog()?;
        let Some(store) = self.existing_owner_store()? else {
            return Err(projection.error());
        };
        let files = self.load_owner_catalog(&store)?;
        let eligible = |id: ResourceId| {
            access.resources.get(&id).is_some_and(|r| {
                r.kind == ResourceKind::Cache
                    && r.state == ResourceState::Active
                    && !r.cache_policy.is_manual()
                    && (id == request.resource
                        || projection.application.is_some_and(|(app, _)| {
                            r.association == ResourceAssociation::Application(app)
                        })
                        || projection.host.is_some() && projection.family.is_some_and(|app| r.association == ResourceAssociation::Application(app)))
            })
        };
        let eligible: BTreeSet<_> = access
            .resources
            .keys()
            .copied()
            .filter(|id| eligible(*id))
            .collect();
        let mut groups: BTreeMap<(ResourceId, ObjectId), Vec<OwnedFileInfo>> = BTreeMap::new();
        for info in files.entries.values() {
            let DeleteCondition::ResourceDelete(id) = info.delete_condition else {
                continue;
            };
            if eligible.contains(&id) && info.kind.is_regular() {
                groups.entry((id, info.id)).or_default().push(info);
            }
        }
        let mut plan = Vec::new();
        let mut removed_names = BTreeSet::new();
        let mut groups: Vec<_> = groups.into_iter().collect();
        groups.sort_by_key(|((resource, id), _)| (*resource != request.resource, *resource, *id));
        for ((resource, id), names) in groups {
            if request.protected_file == Some(id)
                || names
                    .iter()
                    .any(|n| super::resource_model::within(&n.path, request.protected_path))
            {
                continue;
            }
            let usage = ResourceUsage {
                bytes: self
                    .dir
                    .metadata(super::ownership::payload(&names[0]))?
                    .len(),
                objects: 1,
            };
            let host_benefit = projection.host.is_some_and(|(a, r)| a < r)
                && access.resources[&resource].cache_policy.host_reserve() != 0;
            if !projection.benefits(request.resource, resource, usage) && !host_benefit {
                continue;
            }
            match self.check_host_files_unpinned_locked(
                &BTreeSet::from([(id.value(), names[0].storage_generation)]),
                guard,
            ) {
                Ok(()) => {}
                Err(error) if busy(&error) => continue,
                Err(error) => return Err(error),
            }
            for info in &names {
                self.verify_public_binding(info, guard)?;
            }
            if host_benefit {
                let file = self.dir.open(super::ownership::payload(&names[0]))?.into_std();
                let allocated = fs2::FileExt::allocated_size(&file)?;
                if let Some((available, _)) = &mut projection.host { *available = available.saturating_add(allocated); }
            }
            projection.reclaim(request.resource, resource, usage)?;
            removed_names.extend(names.iter().map(|n| n.path.clone()));
            plan.push(Victim::File { names, usage });
            if projection.fits() {
                break;
            }
        }
        if !projection.fits() {
            let mut directories: Vec<_> = access.directories.values().filter(|d| {
                matches!(d.delete_condition, DeleteCondition::ResourceDelete(id) if eligible.contains(&id) && access.resources.get(&id).is_some_and(|r| r.path != d.path))
                    && !super::resource_model::within(request.protected_path, &d.path)
                    && !super::resource_model::within(&d.path, request.protected_path)
            }).collect();
            directories.sort_by(|a, b| {
                b.path
                    .len()
                    .cmp(&a.path.len())
                    .then_with(|| a.id.cmp(&b.id))
            });
            for dir in directories {
                let DeleteCondition::ResourceDelete(resource) = dir.delete_condition else {
                    unreachable!()
                };
                let usage = ResourceUsage {
                    bytes: 0,
                    objects: 1,
                };
                if !projection.benefits(request.resource, resource, usage)
                    || files.entries.values().any(|f| {
                        super::resource_model::within(&f.path, &dir.path)
                            && !removed_names.contains(&f.path)
                    })
                    || access.directories.values().any(|d| {
                        d.path != dir.path
                            && super::resource_model::within(&d.path, &dir.path)
                            && !removed_names.contains(&d.path)
                    })
                {
                    continue;
                }
                match self.check_host_cwd_unpinned_locked(&BTreeSet::from([dir.id]), guard) {
                    Ok(()) => {}
                    Err(error) if busy(&error) => continue,
                    Err(error) => return Err(error),
                }
                projection.reclaim(request.resource, resource, usage)?;
                removed_names.insert(dir.path.clone());
                plan.push(Victim::Directory(dir.path.clone()));
                if projection.fits() {
                    break;
                }
            }
        }
        if !projection.fits() {
            return Err(projection.error());
        }
        let reaper = Account {
            identity: Default::default(),
            uid: 0,
            name: "cache-pressure".into(),
            home: "/root".into(),
        };
        let mut progress = CachePressureProgress::default();
        for victim in plan {
            match victim {
                Victim::File { names, usage } => {
                    for info in names {
                        let receipt = self
                            .remove_owned_file_locked(&reaper, &info.path, guard)
                            .map_err(|e| blocked(progress, e))?;
                        progress.names_removed += 1;
                        progress
                            .maintenance
                            .observe(receipt.directory_durability, receipt.cleanup);
                        if let CleanupStatus::Deferred(kind) = receipt.cleanup {
                            return Err(blocked(
                                progress,
                                std::io::Error::new(kind, "cache inode cleanup deferred").into(),
                            ));
                        }
                    }
                    progress.reclaimed = progress
                        .reclaimed
                        .checked_add(usage)
                        .map_err(|e| blocked(progress, e))?;
                }
                Victim::Directory(path) => {
                    let receipt = self
                        .remove_directory_locked(&path, &reaper, guard)
                        .map_err(|e| blocked(progress, e))?;
                    progress.names_removed += 1;
                    progress
                        .maintenance
                        .observe(receipt.directory_durability, receipt.cleanup);
                    progress.reclaimed.objects += 1;
                    if let CleanupStatus::Deferred(kind) = receipt.cleanup {
                        return Err(blocked(
                            progress,
                            std::io::Error::new(kind, "cache directory cleanup deferred").into(),
                        ));
                    }
                }
            }
            #[cfg(test)]
            pressure_checkpoint(progress.names_removed).map_err(|e| blocked(progress, e))?;
            // Observe actual released space, not estimated logical payload bytes.
            if projection.host.is_some() && self.capacity_projection_locked(request, minimum_available).map_err(|e| blocked(progress, e))?.fits() {
                return Ok(PressureOutcome::Reclaimed(progress));
            }
        }
        let current=self.capacity_projection_locked(request, minimum_available).map_err(|e| blocked(progress, e))?;
        if !current.fits() {
            return Err(blocked(progress, current.error()));
        }
        Ok(PressureOutcome::Reclaimed(progress))
    }
    /// Retry only one IO primitive that returned StorageFull, never an entire
    /// write_all, publication, sync, or transaction with an uncertain prefix.
    pub(super) fn retry_storage_io_locked<T>(
        &self, info: &OwnedFileInfo, demand: u64, guard: &NamespaceGuard<'_>,
        mut operation: impl FnMut() -> std::io::Result<T>,
    ) -> Result<T, FsError> {
        let original = match operation() {
            Ok(value) => return Ok(value),
            Err(error) if error.kind() == std::io::ErrorKind::StorageFull => error,
            Err(error) => return Err(error.into()),
        };
        let DeleteCondition::ResourceDelete(resource) = info.delete_condition else { return Err(original.into()); };
        let sample = self.host_space_sample()?;
        let required = sample.available_bytes.checked_add(demand.max(sample.allocation_granularity)).ok_or(FsError::UsageOverflow)?;
        let outcome = self.ensure_capacity_with_reserve_locked(CapacityRequest {
            resource, before: ResourceUsage::default(), application_before: ResourceUsage::default(),
            after: ResourceUsage::default(), local: false, protected_path: &info.path, protected_file: Some(info.id),
        }, required, guard)?;
        match outcome {
            PressureOutcome::Unchanged => Err(original.into()),
            PressureOutcome::Reclaimed(progress) => operation().map_err(|e| blocked(progress, e.into())),
        }
    }
}

#[cfg(test)]
std::thread_local! {
    #[allow(clippy::missing_const_for_thread_local)]
    static INTERRUPT_AFTER: std::cell::Cell<usize> = const { std::cell::Cell::new(usize::MAX) };
}
#[cfg(test)]
pub(super) fn with_interrupt_after<T>(count: usize, work: impl FnOnce() -> T) -> T {
    struct Reset;
    impl Drop for Reset {
        fn drop(&mut self) {
            INTERRUPT_AFTER.with(|s| s.set(usize::MAX));
        }
    }
    INTERRUPT_AFTER.with(|s| s.set(count));
    let _reset = Reset;
    work()
}
#[cfg(test)]
fn pressure_checkpoint(count: usize) -> Result<(), FsError> {
    if INTERRUPT_AFTER.with(|s| count >= s.get()) {
        Err(std::io::Error::other("injected cache pressure interruption").into())
    } else {
        Ok(())
    }
}

impl DataRoot {
    pub fn cache_policy_as(
        &self,
        actor: &Account,
        cache: &str,
        policy: CachePolicy,
    ) -> Result<CommitReceipt, FsError> {
        if !actor.is_admin() {
            return Err(FsError::OwnershipDenied);
        }
        let guard = self.namespace_guard()?;
        let old = self.load_access_catalog()?;
        let path = super::ownership_model::key(cache)?;
        let record = old
            .resources
            .values()
            .find(|r| r.path == path)
            .ok_or(FsError::NotFound)?;
        if record.kind != ResourceKind::Cache {
            return Err(FsError::OwnershipClassMismatch);
        }
        if record.state != ResourceState::Active {
            return Err(FsError::ResourceInactive);
        }
        let id = record.id;
        let mut new = old.clone();
        new.resources
            .get_mut(&id)
            .ok_or(FsError::ResourceDetached)?
            .cache_policy = policy;
        new.bump()?;
        self.commit_policy_locked(old, new, None, &guard)
    }
}
