//! Logical application budgets, checked under the cross-process namespace lock.
//! Witness links and protocol metadata are not payloads. Separate archive copies
//! and surviving retired objects are charged until their registered retirement.
use super::access_model::AccessCatalog;
use super::{
    ApplicationQuota, CommitReceipt, DataRoot, FsError, ResourceAssociation, ResourceId,
    ResourceKind, ResourceState, ResourceUsage,
};
use crate::users::Account;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ApplicationUsage {
    pub registered: ResourceUsage,
    pub versions: ResourceUsage,
    pub total: ResourceUsage,
}
impl ResourceUsage {
    pub(super) fn checked_add(self, other: Self) -> Result<Self, FsError> {
        Ok(Self {
            bytes: self
                .bytes
                .checked_add(other.bytes)
                .ok_or(FsError::ResourceQuota)?,
            objects: self
                .objects
                .checked_add(other.objects)
                .ok_or(FsError::ResourceQuota)?,
        })
    }
    pub(super) fn checked_sub(self, other: Self) -> Result<Self, FsError> {
        Ok(Self {
            bytes: self
                .bytes
                .checked_sub(other.bytes)
                .ok_or(FsError::ResourceDetached)?,
            objects: self
                .objects
                .checked_sub(other.objects)
                .ok_or(FsError::ResourceDetached)?,
        })
    }
}
impl DataRoot {
    fn application_at<'a>(
        &self,
        access: &'a AccessCatalog,
        path: &str,
    ) -> Result<&'a super::ResourceRecord, FsError> {
        let path = super::ownership_model::key(path)?;
        let record = access
            .resources
            .values()
            .find(|r| r.path == path)
            .ok_or(FsError::NotFound)?;
        if record.kind != ResourceKind::Application {
            return Err(FsError::OwnershipClassMismatch);
        }
        Ok(record)
    }
    /// Stable-state query: no archive creation or deferred retirement is attempted.
    pub fn application_usage_as(
        &self,
        actor: &Account,
        application: &str,
    ) -> Result<(ApplicationQuota, ApplicationUsage), FsError> {
        if !actor.is_admin() {
            return Err(FsError::OwnershipDenied);
        }
        let _guard = self.namespace_guard()?;
        let access = self.load_access_catalog()?;
        let record = self.application_at(&access, application)?;
        Ok((
            record.application_quota,
            self.application_usage_locked(&access, record.id)?,
        ))
    }
    pub fn application_quota_as(
        &self,
        actor: &Account,
        application: &str,
        quota: ApplicationQuota,
    ) -> Result<CommitReceipt, FsError> {
        if !actor.is_admin() {
            return Err(FsError::OwnershipDenied);
        }
        let guard = self.namespace_guard()?;
        let old = self.load_access_catalog()?;
        let record = self.application_at(&old, application)?;
        if record.state != ResourceState::Active {
            return Err(FsError::ResourceInactive);
        }
        if let ApplicationQuota::Aggregate(limits) = quota {
            limits.validate()?;
            let usage = self.application_usage_locked(&old, record.id)?.total;
            if usage.bytes > limits.bytes || usage.objects > limits.objects {
                return Err(FsError::ResourceQuota);
            }
        }
        let mut new = old.clone();
        new.resources
            .get_mut(&record.id)
            .ok_or(FsError::ResourceDetached)?
            .application_quota = quota;
        new.bump()?;
        self.commit_policy_locked(old, new, None, &guard)
    }
    pub(super) fn application_usage_locked(
        &self,
        access: &AccessCatalog,
        id: ResourceId,
    ) -> Result<ApplicationUsage, FsError> {
        let application = access.resources.get(&id).ok_or(FsError::ResourceDetached)?;
        if application.kind != ResourceKind::Application {
            return Err(FsError::OwnershipClassMismatch);
        }
        let mut registered = ResourceUsage::default();
        for record in access
            .resources
            .values()
            .filter(|r| r.id == id || r.association == ResourceAssociation::Application(id))
        {
            registered = registered.checked_add(self.resource_usage_locked(access, record)?)?;
        }
        let versions = super::application_update::quota_usage_locked(self, id)?;
        Ok(ApplicationUsage {
            registered,
            versions,
            total: registered.checked_add(versions)?,
        })
    }
}
