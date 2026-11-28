use crate::{
    filesystem::{vfs, *},
    users::Account,
};
use std::{assert, assert_eq, assert_ne, matches, vec};
fn actor() -> Account {
    Account {
        identity: Default::default(),
        name: "root".into(),
        uid: 0,
        home: "/root".into(),
    }
}
fn setup() -> (
    std::path::PathBuf,
    DataRoot,
    Account,
    std::sync::Arc<SecureDomain>,
) {
    let base = crate::test_support::marked_root("secure-domain");
    let root = DataRoot::open(&base).unwrap();
    let a = actor();
    root.create_image_key_as(&a, "/root/key").unwrap();
    root.create_secure_domain_as(&a, "/root/domain", "/root/arena", "/root/key", 512)
        .unwrap();
    let domain = root
        .open_secure_domain_as(&a, "/root/domain", None)
        .unwrap();
    root.mount_memory_as(
        &a,
        "/mnt/seed",
        vfs::Limits {
            bytes: 1048576,
            inodes: 64,
        },
    )
    .unwrap();
    let mut bytes = vec![0; 4096 * 12];
    for (i, b) in bytes.iter_mut().enumerate() {
        *b = ((i / 4096) * 13 + i % 251) as u8;
    }
    root.create_owned_file(
        &a,
        "/mnt/seed/file",
        &bytes,
        VirtualMode::new(0o600).unwrap(),
    )
    .unwrap();
    root.create_domain_pool_as(&a, &domain, "first", "/mnt/seed")
        .unwrap();
    (base, root, a, domain)
}
#[test]
fn secure_domain_independent_pools_share_physical_payload_and_reopen() {
    let (base, root, a, domain) = setup();
    let one = domain.stats().unwrap();
    root.create_domain_pool_as(&a, &domain, "second", "/mnt/seed")
        .unwrap();
    let two = domain.stats().unwrap();
    assert_eq!(two.unique_blobs, one.unique_blobs);
    assert_eq!(two.unique_bytes, one.unique_bytes);
    assert_eq!(two.referenced_bytes, one.referenced_bytes * 2);
    assert_ne!(two.pools[0].id, two.pools[1].id);
    domain.snapshot("first", "snapshot", true).unwrap();
    root.mount_domain_pool_as(&a, &domain, "first", "/mnt/first")
        .unwrap();
    root.mount_domain_pool_as(&a, &domain, "second", "/mnt/second")
        .unwrap();
    root.mount_domain_pool_as(&a, &domain, "snapshot", "/mnt/frozen")
        .unwrap();
    assert!(matches!(
        root.replace_owned_file(&a, "/mnt/frozen/file", b"x"),
        Err(FsError::Vfs(vfs::Error::ReadOnly))
    ));
    assert!(domain.remove_pool("first").is_err());
    let fd = root
        .open_file_as(
            &a,
            "/mnt/first/file",
            FileMode::new(
                FileAccess::ReadWrite,
                FileCreation::Existing,
                FileBehavior::Preserve,
            )
            .unwrap(),
        )
        .unwrap();
    fd.write_at(0, b"DOMAIN-FIRST-CHANGED").unwrap();
    drop(fd);
    assert_eq!(
        root.read_file_as(&a, "/mnt/second/file", 65536).unwrap(),
        root.read_file_as(&a, "/mnt/seed/file", 65536).unwrap()
    );
    for p in ["/mnt/first", "/mnt/second", "/mnt/frozen", "/mnt/seed"] {
        root.unmount_as(&a, p).unwrap();
    }
    drop(domain);
    drop(root);
    let root = DataRoot::open(&base).unwrap();
    let domain = root
        .open_secure_domain_as(&a, "/root/domain", None)
        .unwrap();
    root.mount_domain_pool_as(&a, &domain, "first", "/mnt/reopen")
        .unwrap();
    assert!(root
        .read_file_as(&a, "/mnt/reopen/file", 65536)
        .unwrap()
        .starts_with(b"DOMAIN-FIRST-CHANGED"));
    assert_eq!(domain.stats().unwrap().pools[1].revision, 1);
}

#[test]
fn secure_domain_portable_archive_cross_root_roundtrip_reencrypts_and_preserves_snapshots() {
    let (_base,root,a,domain)=setup();
    domain.snapshot("first","frozen",true).unwrap();
    root.create_image_key_as(&a,"/root/archive-key").unwrap();
    let source=root.export_secure_domain_as(&a,"/root/domain","/root/archive-key","/root/export").unwrap();
    let archive=root.read_file_as(&a,"/root/export",1048576).unwrap();
    let original=root.read_file_as(&a,"/mnt/seed/file",65536).unwrap();
    assert!(!archive.windows(64).any(|w|w == &original[..64]));
    let dest=DataRoot::open(&crate::test_support::marked_root("portable-domain")).unwrap();
    dest.create_owned_file(&a,"/root/archive",&archive,VirtualMode::new(0o600).unwrap()).unwrap();
    dest.create_owned_file(&a,"/root/archive-key",&root.read_file_as(&a,"/root/archive-key",32).unwrap(),VirtualMode::new(0o600).unwrap()).unwrap();
    dest.create_image_key_as(&a,"/root/key").unwrap();
    let info=dest.import_secure_domain_as(&a,DomainImport {archive:"/root/archive",archive_key:"/root/archive-key",descriptor:"/root/domain",arena:"/root/arena",key_file:"/root/key",slots:512}).unwrap();
    assert_eq!(info.source_root,source.source_root);
    assert_eq!(info.source_domain,domain.id());
    let imported=dest.open_secure_domain_as(&a,"/root/domain",None).unwrap();
    assert_ne!(imported.id(),domain.id());
    assert_ne!(imported.root_identity(),domain.root_identity());
    assert_eq!(imported.stats().unwrap().pools,domain.stats().unwrap().pools);
    dest.mount_domain_pool_as(&a,&imported,"first","/mnt/imported").unwrap();
    dest.mount_domain_pool_as(&a,&imported,"frozen","/mnt/frozen").unwrap();
    assert_eq!(dest.read_file_as(&a,"/mnt/imported/file",65536).unwrap(),original);
    assert!(matches!(dest.replace_owned_file(&a,"/mnt/frozen/file",b"no"),Err(FsError::Vfs(vfs::Error::ReadOnly))));
    assert!(dest.open_secure_domain_as(&a,"/root/domain",Some("/root/archive-key")).is_err());
    assert_ne!(std::fs::read(root.root().join("root/arena")).unwrap(),std::fs::read(dest.root().join("root/arena")).unwrap());
    for p in ["/mnt/imported","/mnt/frozen"]{dest.unmount_as(&a,p).unwrap();}
    drop(imported);
    let dest=DataRoot::open(dest.root()).unwrap();
    let imported=dest.open_secure_domain_as(&a,"/root/domain",None).unwrap();
    dest.mount_domain_pool_as(&a,&imported,"first","/mnt/reopen").unwrap();
    assert_eq!(dest.read_file_as(&a,"/mnt/reopen/file",65536).unwrap(),original);
}

#[test]
fn secure_domain_portable_archive_tamper_and_wrong_key_create_no_output() {
    let (_base,root,a,_domain)=setup();
    root.create_image_key_as(&a,"/root/archive-key").unwrap();
    root.create_image_key_as(&a,"/root/wrong-key").unwrap();
    root.export_secure_domain_as(&a,"/root/domain","/root/archive-key","/root/export").unwrap();
    for key in ["/root/wrong-key","/root/archive-key"] {
        if key == "/root/archive-key" {
            let mut bytes=root.read_file_as(&a,"/root/export",1048576).unwrap();
            let last=bytes.len()-1; bytes[last]^=1;
            root.replace_owned_file(&a,"/root/export",&bytes).unwrap();
        }
        assert!(root.import_secure_domain_as(&a,DomainImport {archive:"/root/export",archive_key:key,descriptor:"/root/output",arena:"/root/output-arena",key_file:"/root/key",slots:512}).is_err());
        assert!(!root.root().join("root/output").exists());
        assert!(!root.root().join("root/output-arena").exists());
    }
}
#[test]
fn secure_domain_rotation_is_atomic_envelope_only_and_auto_discovered() {
    let (base, root, a, domain) = setup();
    root.mount_domain_pool_as(&a, &domain, "first", "/mnt/live")
        .unwrap();
    root.create_image_key_as(&a, "/root/new-key").unwrap();
    let arena = std::fs::read(base.join("root/arena")).unwrap();
    root.rotate_secure_domain_key_as(&a, "/root/domain", "/root/new-key")
        .unwrap();
    assert_eq!(std::fs::read(base.join("root/arena")).unwrap(), arena);
    let registrations = root.secure_domains_as(&a).unwrap();
    assert_eq!(registrations.len(), 1);
    assert_eq!(registrations[0].epoch, 2);
    assert_eq!(registrations[0].key_file, "/root/new-key");
    assert!(matches!(
        root.open_secure_domain_as(&a, "/root/domain", Some("/root/key")),
        Err(FsError::Vfs(vfs::Error::Crypto))
    ));
    root.replace_owned_file(&a, "/mnt/live/file", b"after rotation")
        .unwrap();
    root.unmount_as(&a, "/mnt/live").unwrap();
    drop(domain);
    drop(root);
    let root = DataRoot::open(&base).unwrap();
    let domain = root
        .open_secure_domain_as(&a, "/root/domain", None)
        .unwrap();
    root.mount_domain_pool_as(&a, &domain, "first", "/mnt/live")
        .unwrap();
    assert_eq!(
        root.read_file_as(&a, "/mnt/live/file", 64).unwrap(),
        b"after rotation"
    );
}
#[test]
fn secure_domain_cross_root_transplant_and_wrong_key_are_refused() {
    let (base, root, a, domain) = setup();
    root.create_image_key_as(&a, "/root/wrong").unwrap();
    let before = std::fs::read(base.join("root/arena")).unwrap();
    assert!(root
        .open_secure_domain_as(&a, "/root/domain", Some("/root/wrong"))
        .is_err());
    assert_eq!(std::fs::read(base.join("root/arena")).unwrap(), before);
    let other = crate::test_support::marked_root("secure-domain-other");
    let dest = DataRoot::open(&other).unwrap();
    assert_ne!(root.root_identity().unwrap(), dest.root_identity().unwrap());
    for p in ["key", "domain"] {
        dest.create_owned_file(
            &a,
            &std::format!("/root/{p}"),
            &std::fs::read(base.join("root").join(p)).unwrap(),
            VirtualMode::new(0o600).unwrap(),
        )
        .unwrap();
    }
    assert!(matches!(
        dest.open_secure_domain_as(&a, "/root/domain", None),
        Err(FsError::Vfs(vfs::Error::Crypto))
    ));
    assert!(matches!(
        dest.mount_domain_pool_as(&a, &domain, "first", "/mnt/x"),
        Err(FsError::Vfs(vfs::Error::CrossDevice))
    ));
}
#[test]
fn secure_domain_retry_receipt_survives_reopen_and_rejects_changed_body() {
    let (base, root, a, domain) = setup();
    let id = domain.stats().unwrap().pools[0].id;
    let (info, records) = domain.read_pool(id).unwrap();
    let request = [17; 16];
    let committed = domain
        .commit_pool(id, info.revision, request, &records)
        .unwrap();
    assert_eq!(committed.revision, 2);
    assert_eq!(
        domain
            .commit_pool(id, info.revision, request, &records)
            .unwrap()
            .revision,
        2
    );
    assert!(domain
        .commit_pool(id, info.revision, [18; 16], &records)
        .is_err());
    drop(domain);
    drop(root);
    let root = DataRoot::open(&base).unwrap();
    let domain = root
        .open_secure_domain_as(&a, "/root/domain", None)
        .unwrap();
    assert_eq!(
        domain
            .commit_pool(id, info.revision, request, &records)
            .unwrap()
            .revision,
        2
    );
    assert!(domain
        .commit_pool(id, info.revision + 1, request, &records)
        .is_err());
    assert_eq!(domain.stats().unwrap().pools[0].revision, 2);
}
#[test]
fn secure_domain_authenticated_survivor_is_readonly_until_idle_repair() {
    use std::io::{Seek, SeekFrom, Write};
    let (base, root, a, domain) = setup();
    root.mount_domain_pool_as(&a, &domain, "first", "/mnt/live")
        .unwrap();
    root.replace_owned_file(&a, "/mnt/live/file", b"survivor")
        .unwrap();
    root.replace_owned_file(&a, "/mnt/live/file", b"newest")
        .unwrap();
    let generation = domain.stats().unwrap().storage.generation;
    root.unmount_as(&a, "/mnt/live").unwrap();
    drop(domain);
    drop(root);
    let image = base.join("root/arena");
    let raw = std::fs::read(&image).unwrap();
    let offset = ((generation - 1) % 2 * 8192) as usize;
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .open(&image)
        .unwrap();
    file.seek(SeekFrom::Start(offset as u64)).unwrap();
    file.write_all(&[raw[offset] ^ 1]).unwrap();
    file.sync_all().unwrap();
    drop(file);
    let root = DataRoot::open(&base).unwrap();
    let domain = root
        .open_secure_domain_as(&a, "/root/domain", None)
        .unwrap();
    root.mount_domain_pool_as(&a, &domain, "first", "/mnt/live")
        .unwrap();
    assert_eq!(
        root.read_file_as(&a, "/mnt/live/file", 64).unwrap(),
        b"survivor"
    );
    assert!(matches!(
        root.replace_owned_file(&a, "/mnt/live/file", b"refused"),
        Err(FsError::Vfs(vfs::Error::ReadOnly))
    ));
    assert!(domain.repair().is_err());
    root.unmount_as(&a, "/mnt/live").unwrap();
    domain.repair().unwrap();
    root.mount_domain_pool_as(&a, &domain, "first", "/mnt/live")
        .unwrap();
    root.replace_owned_file(&a, "/mnt/live/file", b"repaired")
        .unwrap();
    assert_eq!(
        root.read_file_as(&a, "/mnt/live/file", 64).unwrap(),
        b"repaired"
    );
}
