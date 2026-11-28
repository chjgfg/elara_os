pub(in crate::filesystem) fn verify_stored_bundle(
    package: Package,
    limits: ResourceLimits,
) -> Result<PreparedBundle, BundleError> {
    package_digest(&package).map_err(BundleError::Package)?;
    if package.bytes > limits.bytes || package.entries.len() as u64 > limits.objects {
        return Err(BundleError::Package(FsError::ResourceQuota));
    }
    let record = |path: &str| -> Result<Option<Vec<u8>>, BundleError> {
        let Some(entry) = package
            .entries
            .iter()
            .find(|e| e.suffix.eq_ignore_ascii_case(path))
        else {
            return Ok(None);
        };
        if entry.suffix != path {
            return Err(BundleError::Package(FsError::InvalidOwnershipRecord));
        }
        match &entry.content {
            Content::File(bytes) => Ok(Some(bytes.clone())),
            Content::Directory => Err(BundleError::Package(FsError::InvalidOwnershipRecord)),
        }
    };
    let manifest = record(MANIFEST_PATH)?;
    let lock = record(LOCK_PATH)?;
    let (manifest, lock) = match (manifest, lock) {
        (None, None) => return Ok(PreparedBundle::Legacy(package)),
        (Some(manifest), Some(lock)) => (manifest, lock),
        _ => return Err(BundleError::Package(FsError::InvalidOwnershipRecord)),
    };
    let mut pool = BTreeMap::new();
    let mut output = Vec::new();
    for entry in package.entries {
        if entry.suffix == "/deps" || entry.suffix.starts_with("/deps/") {
            pool.insert(entry.suffix.clone(), entry);
        } else {
            output.push(entry);
        }
    }
    let mut parents = BTreeSet::new();
    let lock = VerifiedLock::restore_for_manifest(&manifest, &lock, |id, [major, minor, patch]| {
        let base = format!("/deps/{id}/{major}.{minor}.{patch}");
        let tree = take_tree(&mut pool, &base)?;
        let digest = package_digest(&tree)?;
        parents.insert("/deps".to_owned());
        parents.insert(format!("/deps/{id}"));
        for mut entry in tree.entries {
            entry.suffix = format!("{base}{}", entry.suffix);
            output.push(entry);
        }
        Ok(digest)
    })
    .map_err(BundleError::Dependency)?;
    for parent in parents {
        let entry = pool
            .remove(&parent)
            .ok_or(BundleError::Package(FsError::InvalidOwnershipRecord))?;
        if !matches!(entry.content, Content::Directory) {
            return Err(BundleError::Package(FsError::InvalidOwnershipRecord));
        }
        output.push(entry);
    }
    if !pool.is_empty() {
        return Err(BundleError::Package(FsError::InvalidOwnershipRecord));
    }
    output.sort_unstable_by(|a, b| a.suffix.cmp(&b.suffix));
    Ok(PreparedBundle::Locked {
        package: Package {
            bytes: bytes(&output),
            entries: output,
        },
        lock,
    })
}

use super::capture::{Content, Entry, Package};
use super::package_digest::package_digest;
use crate::filesystem::application_dependencies::format::{
    self, DependencyPlan, PrepareError, VerifiedLock,
};
use crate::filesystem::{FsError, ResourceLimits, VirtualMode};
use std::collections::{BTreeMap, BTreeSet};
use std::{format, matches};

const MANIFEST_PATH: &str = "/.elara-dependencies.json";
const LOCK_PATH: &str = "/.elara-dependencies.lock";

#[derive(Debug)]
pub enum BundleError {
    Package(FsError),
    Dependency(PrepareError<FsError>),
}

pub(in crate::filesystem) enum PreparedBundle {
    Legacy(Package),
    Locked {
        package: Package,
        lock: VerifiedLock,
    },
}

fn bytes(entries: &[Entry]) -> u64 {
    entries
        .iter()
        .map(|e| match &e.content {
            Content::Directory => 0,
            Content::File(data) => data.len() as u64,
        })
        .sum()
}

fn take_tree(pool: &mut BTreeMap<String, Entry>, base: &str) -> Result<Package, FsError> {
    let prefix = format!("{base}/");
    let keys: Vec<_> = pool
        .keys()
        .filter(|p| p.as_str() == base || p.starts_with(&prefix))
        .cloned()
        .collect();
    let mut entries = Vec::new();
    for key in keys {
        let mut entry = pool.remove(&key).ok_or(FsError::InvalidOwnershipRecord)?;
        entry.suffix = entry
            .suffix
            .strip_prefix(base)
            .ok_or(FsError::InvalidOwnershipRecord)?
            .to_owned();
        entries.push(entry);
    }
    Ok(Package {
        bytes: bytes(&entries),
        entries,
    })
}

pub(in crate::filesystem) fn prepare_bundle(
    package: Package,
    limits: ResourceLimits,
) -> Result<PreparedBundle, BundleError> {
    let Some(manifest) = package
        .entries
        .iter()
        .find(|e| e.suffix.eq_ignore_ascii_case(MANIFEST_PATH))
    else {
        return Ok(PreparedBundle::Legacy(package));
    };
    if manifest.suffix != MANIFEST_PATH {
        return Err(BundleError::Package(FsError::InvalidOwnershipRecord));
    }
    let Content::File(manifest) = &manifest.content else {
        return Err(BundleError::Package(FsError::InvalidOwnershipRecord));
    };
    let manifest = manifest.clone();
    package_digest(&package).map_err(BundleError::Package)?;
    if package.entries.iter().any(|e| {
        e.suffix.eq_ignore_ascii_case(LOCK_PATH)
            || (e.suffix == "/deps" && !matches!(e.content, Content::Directory))
    }) {
        return Err(BundleError::Package(FsError::InvalidOwnershipRecord));
    }
    let mut pool = BTreeMap::new();
    let mut output = Vec::new();
    for entry in package.entries {
        if entry.suffix == "/deps" || entry.suffix.starts_with("/deps/") {
            pool.insert(entry.suffix.clone(), entry);
        } else {
            output.push(entry);
        }
    }
    let mut parents = BTreeSet::new();
    let plan = format::prepare(Some(&manifest), |id, [major, minor, patch]| {
        let base = format!("/deps/{id}/{major}.{minor}.{patch}");
        let tree = take_tree(&mut pool, &base)?;
        let digest = package_digest(&tree)?;
        parents.insert("/deps".to_owned());
        parents.insert(format!("/deps/{id}"));
        for mut entry in tree.entries {
            entry.suffix = format!("{base}{}", entry.suffix);
            output.push(entry);
        }
        Ok(digest)
    })
    .map_err(BundleError::Dependency)?;
    let DependencyPlan::Locked(lock) = plan else {
        return Err(BundleError::Package(FsError::InvalidOwnershipRecord));
    };
    for parent in parents {
        let entry = pool
            .remove(&parent)
            .ok_or(BundleError::Package(FsError::InvalidOwnershipRecord))?;
        if !matches!(entry.content, Content::Directory) {
            return Err(BundleError::Package(FsError::InvalidOwnershipRecord));
        }
        output.push(entry);
    }
    output.push(Entry {
        suffix: LOCK_PATH.to_owned(),
        mode: VirtualMode::new(0o444).map_err(BundleError::Package)?,
        content: Content::File(lock.as_bytes().to_vec()),
    });
    output.sort_unstable_by(|a, b| a.suffix.cmp(&b.suffix));
    let package = Package {
        bytes: bytes(&output),
        entries: output,
    };
    package_digest(&package).map_err(BundleError::Package)?;
    if package.bytes > limits.bytes || package.entries.len() as u64 > limits.objects {
        return Err(BundleError::Package(FsError::ResourceQuota));
    }
    Ok(PreparedBundle::Locked { package, lock })
}

impl std::fmt::Display for BundleError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        std::write!(f, "{self:?}")
    }
}
impl std::error::Error for BundleError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Package(error)
            | Self::Dependency(PrepareError::Verify(
                crate::filesystem::application_dependencies::format::VerifyError::Measure(error),
            )) => Some(error),
            _ => None,
        }
    }
}

pub(in crate::filesystem) fn validate_stored_package(
    package: Package,
    limits: ResourceLimits,
) -> Result<Package, BundleError> {
    match verify_stored_bundle(package, limits)? {
        PreparedBundle::Legacy(package) => Ok(package),
        PreparedBundle::Locked { package, lock } => {
            drop(lock);
            Ok(package)
        }
    }
}

#[cfg(test)]
mod tests {

    use super::*;
    use crate::filesystem::application_dependencies::format::VerifyError;
    use serde_json::json;
    use std::{assert, assert_eq, vec};

    fn entry(path: &str, content: Content) -> Entry {
        Entry {
            suffix: path.into(),
            mode: VirtualMode::new(0o555).unwrap(),
            content,
        }
    }
    fn tree(body: &[u8]) -> Package {
        let entries = vec![
            entry("", Content::Directory),
            entry("/data", Content::File(body.to_vec())),
        ];
        Package {
            bytes: bytes(&entries),
            entries,
        }
    }
    fn quota() -> ResourceLimits {
        ResourceLimits {
            bytes: 64 * 1024 * 1024,
            objects: 4096,
        }
    }
    fn source() -> Package {
        let digest = package_digest(&tree(b"old")).unwrap();
        let graph = json!({"requires":[{"id":"x","min":[1,0,0],"before":[2,0,0]}],"releases":[
        {"id":"x","version":[1,0,0],"sha256":digest,"requires":[]},
        {"id":"x","version":[2,0,0],"sha256":vec![0u8;32],"requires":[]}]});
        let mut manifest = b"ELARA_DEPENDENCY_MANIFEST_V1\n".to_vec();
        serde_json::to_writer(&mut manifest, &graph).unwrap();
        let mut entries = vec![
            entry("", Content::Directory),
            entry("/main", Content::File(b"run".to_vec())),
            entry(MANIFEST_PATH, Content::File(manifest)),
            entry("/deps", Content::Directory),
            entry("/deps/x", Content::Directory),
        ];
        for (base, data) in [
            ("/deps/x/1.0.0", b"old".as_slice()),
            ("/deps/x/2.0.0", b"new".as_slice()),
            ("/deps/x/1.0.0-extra", b"keep-out".as_slice()),
        ] {
            for mut e in tree(data).entries {
                e.suffix = format!("{base}{}", e.suffix);
                entries.push(e);
            }
        }
        Package {
            bytes: bytes(&entries),
            entries,
        }
    }

    fn installed() -> Package {
        let PreparedBundle::Locked { package, .. } = prepare_bundle(source(), quota()).unwrap()
        else {
            panic!("locked")
        };
        package
    }
    fn replace_record(package: &mut Package, path: &str, data: Vec<u8>) {
        package
            .entries
            .iter_mut()
            .find(|e| e.suffix == path)
            .unwrap()
            .content = Content::File(data);
        package.bytes = bytes(&package.entries);
    }
    #[test]
    fn stored_round_trip_preserves_whole_tree_lock_and_payload_allocation() {
        let input = installed();
        let before = package_digest(&input).unwrap();
        let Content::File(data) = &input
            .entries
            .iter()
            .find(|e| e.suffix == "/deps/x/1.0.0/data")
            .unwrap()
            .content
        else {
            panic!("file")
        };
        let pointer = data.as_ptr();
        let PreparedBundle::Locked { package, lock } =
            verify_stored_bundle(input, quota()).unwrap()
        else {
            panic!("locked")
        };
        assert_eq!(package_digest(&package).unwrap(), before);
        let Content::File(data) = &package
            .entries
            .iter()
            .find(|e| e.suffix == "/deps/x/1.0.0/data")
            .unwrap()
            .content
        else {
            panic!("file")
        };
        assert_eq!(data.as_ptr(), pointer);
        let Content::File(bytes) = &package
            .entries
            .iter()
            .find(|e| e.suffix == LOCK_PATH)
            .unwrap()
            .content
        else {
            panic!("lock")
        };
        assert_eq!(lock.as_bytes(), bytes);
    }

    #[test]
    fn stored_selection_does_not_resolve_a_newer_manifest_candidate() {
        let mut package = installed();
        for path in [MANIFEST_PATH, LOCK_PATH] {
            let Content::File(data) = &package
                .entries
                .iter()
                .find(|e| e.suffix == path)
                .unwrap()
                .content
            else {
                panic!("record")
            };
            let text = String::from_utf8(data.clone()).unwrap();
            let widened = text.replace("\"before\":[2,0,0]", "\"before\":[3,0,0]");
            assert_ne!(text, widened);
            replace_record(&mut package, path, widened.into_bytes());
        }
        let Content::File(manifest) = &package
            .entries
            .iter()
            .find(|e| e.suffix == MANIFEST_PATH)
            .unwrap()
            .content
        else {
            panic!("manifest")
        };
        let reselected = format::Manifest::decode(manifest)
            .unwrap()
            .resolve_lock()
            .unwrap()
            .encode()
            .unwrap();
        let reselected = String::from_utf8(reselected).unwrap();
        assert!(reselected.contains("\"version\":[2,0,0]"));
        let PreparedBundle::Locked { package, .. } =
            verify_stored_bundle(package, quota()).unwrap()
        else {
            panic!("locked")
        };
        assert!(package
            .entries
            .iter()
            .any(|e| e.suffix == "/deps/x/1.0.0/data"));
        assert!(!package
            .entries
            .iter()
            .any(|e| e.suffix == "/deps/x/2.0.0/data"));
    }

    #[test]
    fn stored_manifest_and_lock_must_describe_the_same_selected_release() {
        for change in ["requires", "sha256", "missing_release"] {
            let mut package = installed();
            let Content::File(data) = &package
                .entries
                .iter()
                .find(|e| e.suffix == MANIFEST_PATH)
                .unwrap()
                .content
            else {
                panic!("file")
            };
            let mut graph: serde_json::Value =
                serde_json::from_slice(&data[b"ELARA_DEPENDENCY_MANIFEST_V1\n".len()..]).unwrap();
            match change {
                "requires" => graph["requires"][0]["before"] = json!([3, 0, 0]),
                "sha256" => graph["releases"][0]["sha256"] = json!(vec![0u8; 32]),
                _ => {
                    graph["releases"].as_array_mut().unwrap().remove(0);
                }
            }
            let mut data = b"ELARA_DEPENDENCY_MANIFEST_V1\n".to_vec();
            serde_json::to_writer(&mut data, &graph).unwrap();
            replace_record(&mut package, MANIFEST_PATH, data);
            assert!(verify_stored_bundle(package, quota()).is_err(), "{change}");
        }
    }
    #[test]
    fn stored_rejects_changed_payload_and_unselected_or_missing_content() {
        for case in ["changed", "missing", "extra", "sibling", "parent"] {
            let mut package = installed();
            match case {
                "changed" => replace_record(&mut package, "/deps/x/1.0.0/data", b"bad".to_vec()),
                "missing" => package.entries.retain(|e| e.suffix != "/deps/x/1.0.0/data"),
                "extra" => package
                    .entries
                    .push(entry("/deps/extra", Content::Directory)),
                "sibling" => package
                    .entries
                    .push(entry("/deps/x/1.0.0-extra", Content::Directory)),
                _ => package.entries.retain(|e| e.suffix != "/deps/x"),
            }
            package.bytes = bytes(&package.entries);
            assert!(verify_stored_bundle(package, quota()).is_err(), "{case}");
        }
    }
    #[test]
    fn stored_missing_or_aliased_records_do_not_become_legacy() {
        for path in [MANIFEST_PATH, LOCK_PATH] {
            for case in ["missing", "alias", "directory", "invalid"] {
                let mut package = installed();
                match case {
                    "missing" => package.entries.retain(|e| e.suffix != path),
                    "alias" => {
                        package
                            .entries
                            .iter_mut()
                            .find(|e| e.suffix == path)
                            .unwrap()
                            .suffix = path.to_ascii_uppercase()
                    }
                    "directory" => {
                        package
                            .entries
                            .iter_mut()
                            .find(|e| e.suffix == path)
                            .unwrap()
                            .content = Content::Directory
                    }
                    _ => replace_record(&mut package, path, b"invalid".to_vec()),
                }
                package.bytes = bytes(&package.entries);
                assert!(
                    verify_stored_bundle(package, quota()).is_err(),
                    "{path} {case}"
                );
            }
        }
    }
    #[test]
    fn stored_legacy_and_final_quota_have_explicit_outcomes() {
        assert!(matches!(
            verify_stored_bundle(tree(b"old"), quota()).unwrap(),
            PreparedBundle::Legacy(_)
        ));
        let package = installed();
        let exact = ResourceLimits {
            bytes: package.bytes,
            objects: package.entries.len() as u64,
        };
        assert!(verify_stored_bundle(package, exact).is_ok());
        assert!(matches!(
            verify_stored_bundle(
                installed(),
                ResourceLimits {
                    bytes: exact.bytes - 1,
                    ..exact
                }
            ),
            Err(BundleError::Package(FsError::ResourceQuota))
        ));
        assert!(matches!(
            verify_stored_bundle(
                installed(),
                ResourceLimits {
                    objects: exact.objects - 1,
                    ..exact
                }
            ),
            Err(BundleError::Package(FsError::ResourceQuota))
        ));
    }

    #[test]
    fn selected_tree_is_moved_and_lock_is_in_output() {
        let input = source();
        let pointer = match &input
            .entries
            .iter()
            .find(|e| e.suffix == "/deps/x/1.0.0/data")
            .unwrap()
            .content
        {
            Content::File(data) => data.as_ptr(),
            _ => panic!("file"),
        };
        let PreparedBundle::Locked { package, lock } = prepare_bundle(input, quota()).unwrap()
        else {
            panic!("locked")
        };
        assert_eq!(
            package
                .entries
                .iter()
                .filter(|e| e.suffix.starts_with("/deps/x/"))
                .count(),
            2
        );
        let payload = package
            .entries
            .iter()
            .find(|e| e.suffix == "/deps/x/1.0.0/data")
            .unwrap();
        let Content::File(data) = &payload.content else {
            panic!("file")
        };
        assert_eq!(data, b"old");
        assert_eq!(data.as_ptr(), pointer);
        let stored = package
            .entries
            .iter()
            .find(|e| e.suffix == LOCK_PATH)
            .unwrap();
        assert_eq!(stored.mode.bits(), 0o444);
        let Content::File(data) = &stored.content else {
            panic!("file")
        };
        assert_eq!(data, lock.as_bytes());
    }
    #[test]
    fn changed_selected_bytes_do_not_produce_package() {
        let mut input = source();
        input
            .entries
            .iter_mut()
            .find(|e| e.suffix == "/deps/x/1.0.0/data")
            .unwrap()
            .content = Content::File(b"bad".to_vec());
        assert!(
            matches!(prepare_bundle(input,quota()),Err(BundleError::Dependency(PrepareError::Verify(VerifyError::Mismatch(id,_)))) if id=="x")
        );
    }
    #[test]
    fn missing_selected_tree_is_not_legacy() {
        let mut input = source();
        input
            .entries
            .retain(|e| !e.suffix.starts_with("/deps/x/1.0.0/"));
        input.entries.retain(|e| e.suffix != "/deps/x/1.0.0");
        input.bytes = bytes(&input.entries);
        assert!(matches!(
            prepare_bundle(input, quota()),
            Err(BundleError::Dependency(PrepareError::Verify(
                VerifyError::Measure(_)
            )))
        ));
    }
    #[test]
    fn lock_growth_is_charged_before_return() {
        let PreparedBundle::Locked { package, .. } = prepare_bundle(source(), quota()).unwrap()
        else {
            panic!("locked")
        };
        let exact = ResourceLimits {
            bytes: package.bytes,
            objects: package.entries.len() as u64,
        };
        assert!(prepare_bundle(source(), exact).is_ok());
        for limit in [
            ResourceLimits {
                bytes: exact.bytes - 1,
                ..exact
            },
            ResourceLimits {
                objects: exact.objects - 1,
                ..exact
            },
        ] {
            assert!(matches!(
                prepare_bundle(source(), limit),
                Err(BundleError::Package(FsError::ResourceQuota))
            ));
        }
    }
    #[test]
    fn legacy_has_no_rewrite() {
        let input = tree(b"old");
        let before = package_digest(&input).unwrap();
        let PreparedBundle::Legacy(output) = prepare_bundle(input, quota()).unwrap() else {
            panic!("legacy")
        };
        assert_eq!(before, package_digest(&output).unwrap());
    }
    #[test]
    fn invalid_manifest_and_preexisting_lock_are_rejected() {
        let mut input = source();
        input
            .entries
            .push(entry(LOCK_PATH, Content::File(Vec::new())));
        assert!(matches!(
            prepare_bundle(input, quota()),
            Err(BundleError::Package(FsError::InvalidOwnershipRecord))
        ));
        let mut input = source();
        input
            .entries
            .iter_mut()
            .find(|e| e.suffix == MANIFEST_PATH)
            .unwrap()
            .content = Content::File(Vec::new());
        input.bytes = bytes(&input.entries);
        assert!(matches!(
            prepare_bundle(input, quota()),
            Err(BundleError::Dependency(PrepareError::Format(_)))
        ));
    }
}
