//! Internal filesystem control. Never invokes mount(2), host tools or devices.
use super::modules::{CommandOutput, InputUse};
use crate::{
    filesystem::{vfs::Limits, DataRoot, SharedImage},
    users::Account,
    virtual_path::VirtualPath,
};
use std::io::Write;
use std::{format, writeln};
const HELP: &str =
    "vfs mount PATH BYTES INODES (volatile memory; /mnt/NAME or a new name below an internal mount)
vfs pseudo proc|sys|dev PATH
vfs unmount PATH
vfs mounts (User or System provider)
vfs catalog-upgrade (root-only; recoverable single Host catalog; old runtimes cannot write V2)
vfs inode PATH (typed Host/volume identity, registered names, Host timestamps or logical ticks)
vfs link SOURCE DEST (same volume, or managed Host regular files in one resource domain)
vfs symlink TARGET DEST (internal: volume-relative; Host: link-parent-relative or virtual-root-absolute; max 40)
vfs symlink-global TARGET DEST (absolute virtual namespace target; Host and internal volumes; shared max 40)
vfs readlink PATH
vfs rename SOURCE DEST (same backend; managed Host files or empty target directory; old FDs survive)
vfs stats PATH (logical bytes, allocated data pages, COW copies and IO)
vfs quota PATH UID BYTES INODES
vfs dedup MOUNT (explicit in-memory page interning; not disk reclamation)
vfs snapshot SOURCE DEST
vfs clone SOURCE DEST
vfs overlay LOWER UPPER DEST [WHITEOUT...] (frozen merged view; paths relative to volume root)
vfs save MOUNT IMAGE
vfs load IMAGE MOUNT
vfs disk-create MOUNT IMAGE SLOTS CACHE_PAGES (new ordinary image only)
vfs disk-save MOUNT IMAGE CACHE_PAGES (incremental inode/page COW commit)
vfs disk-load IMAGE MOUNT CACHE_PAGES
vfs disk-stat IMAGE CACHE_PAGES
vfs disk-repair IMAGE CACHE_PAGES (republish verified survivor, not lost bytes)
vfs disk-sealed-create MOUNT IMAGE KEYFILE SLOTS CACHE_PAGES (transparent AEAD block image)
vfs disk-sealed-save MOUNT IMAGE KEYFILE CACHE_PAGES
vfs disk-sealed-load IMAGE KEYFILE MOUNT CACHE_PAGES
vfs disk-sealed-stat IMAGE KEYFILE CACHE_PAGES
vfs disk-sealed-repair IMAGE KEYFILE CACHE_PAGES
vfs shared-create MOUNT IMAGE NAME SLOTS CACHE_PAGES (persistent shared image)
vfs shared-stat IMAGE CACHE_PAGES
vfs shared-snapshot IMAGE SOURCE NAME CACHE_PAGES (immutable reference snapshot)
vfs shared-overlay IMAGE BASE NAME CACHE_PAGES (live writable view over a snapshot)
vfs shared-mount IMAGE NAME MOUNT CACHE_PAGES (ordinary writes commit before success)
vfs shared-merge IMAGE OVERLAY TARGET CACHE_PAGES (three-way records; target must be unmounted)
vfs shared-remove IMAGE NAME CACHE_PAGES (unmounted view; referenced bases stay pinned)
vfs shared-repair IMAGE CACHE_PAGES (all views unmounted)
vfs shared-sealed-create MOUNT IMAGE KEYFILE NAME SLOTS CACHE_PAGES
vfs shared-sealed-stat IMAGE KEYFILE CACHE_PAGES
vfs shared-sealed-snapshot IMAGE KEYFILE SOURCE NAME CACHE_PAGES
vfs shared-sealed-overlay IMAGE KEYFILE BASE NAME CACHE_PAGES
vfs shared-sealed-mount IMAGE KEYFILE NAME MOUNT CACHE_PAGES
vfs shared-sealed-merge IMAGE KEYFILE OVERLAY TARGET CACHE_PAGES
vfs shared-sealed-remove IMAGE KEYFILE NAME CACHE_PAGES
vfs shared-sealed-repair IMAGE KEYFILE CACHE_PAGES
vfs root-id
vfs working-set (process Store reservation units; not RSS)
vfs domains (authenticated registered domain discovery)
vfs domain-create DESCRIPTOR ARENA KEYFILE SLOTS
vfs domain-stat DESCRIPTOR
vfs domain-rotate DESCRIPTOR NEW_KEYFILE (atomic key envelope rotation)
vfs domain-export DESCRIPTOR ARCHIVE_KEY OUTPUT (authenticated portable snapshot)
vfs domain-import ARCHIVE ARCHIVE_KEY DESCRIPTOR ARENA KEYFILE SLOTS (new root and data key)
vfs domain-pool-create DESCRIPTOR POOL MOUNT
vfs domain-mount DESCRIPTOR POOL MOUNT
vfs domain-snapshot DESCRIPTOR SOURCE NAME
vfs domain-clone DESCRIPTOR SOURCE NAME
vfs domain-remove DESCRIPTOR POOL
vfs domain-repair DESCRIPTOR
vfs net-serve DESCRIPTOR POOL TOKENFILE PORT (loopback only; 0 chooses a port)
vfs net-serve-at DESCRIPTOR POOL TOKENFILE ADDRESS PEER_IP (explicit numeric bind and peer allowlist)
vfs net-mount-at ADDRESS IDENTITY TOKENFILE MOUNT (explicit numeric remote endpoint)
vfs net-stop PORT
vfs net-mount ADDRESS IDENTITY TOKENFILE MOUNT (pinned revision checkout)
vfs net-cancel MOUNT (cancel transport; remount to resume)
vfs net-inode PATH (server root/domain/pool/inode identity)
vfs keygen KEYFILE (new root-owned 0600 random 256-bit key)
vfs seal MOUNT IMAGE KEYFILE (authenticated encrypted checkpoint)
vfs unseal IMAGE MOUNT KEYFILE
Ordinary file commands, ACL, find/du, exec and fd operate on mounted paths.
Cwd and nested-mount parent leases prevent rename/removal until released.
Snapshots/clones share immutable 4 KiB data pages; metadata is copied.
Saved snapshots retain frozen access after load/disk-load/unseal; clone explicitly to write.
Stats reports ReadWrite/FrozenSnapshot/RecoveryReadOnly/FrozenRecoveredReadOnly/VirtualProvider.
Default /proc, /sys and /dev are immutable virtual providers, not host devices.
Memory data is lost on unmount or exit unless explicitly saved.
";
fn shared_image<'a>(image: &'a str, key_file: Option<&'a str>) -> SharedImage<'a> {
    match key_file {
        Some(key_file) => SharedImage::Sealed { image, key_file },
        None => SharedImage::Plain(image),
    }
}
pub(super) fn execute(
    root: &DataRoot,
    user: &Account,
    cwd: &VirtualPath,
    args: &[String],
) -> Result<CommandOutput, String> {
    let resolve = |s: &str| {
        cwd.resolve(s)
            .map(|p| p.to_string())
            .map_err(|e| e.to_string())
    };
    let number = |s: &str| {
        s.parse::<u64>()
            .map_err(|_| "expected unsigned integer".to_owned())
    };
    // Reuse the same validated command implementations for both storage modes.
    let mut normalized;
    let mut shared_key = None;
    let args = if let Some(verb) = args.first().and_then(|v| v.strip_prefix("shared-sealed-")) {
        let (length, key_index) = match verb {
            "create" => (7, 3),
            "stat" | "repair" => (4, 2),
            "snapshot" | "overlay" | "mount" | "merge" => (6, 2),
            "remove" => (5, 2),
            _ => return Err(HELP.into()),
        };
        if args.len() != length {
            return Err(HELP.into());
        }
        shared_key = Some(resolve(&args[key_index])?);
        normalized = args.to_vec();
        normalized.remove(key_index);
        normalized[0] = format!("shared-{verb}");
        normalized.as_slice()
    } else {
        args
    };
    let mut stdout = Vec::new();
    match args {
        [verb] if verb == "working-set" => {
            if !user.is_admin() { return Err("administrator required".into()); }
            writeln!(stdout,"{:?}",crate::filesystem::vfs::pool_memory_usage()).map_err(|e|e.to_string())?;
        }
        [verb] if verb == "root-id" => {
            if !user.is_admin() { return Err("administrator required".into()); }
            writeln!(stdout,"{:?}",root.root_identity().map_err(|e|e.to_string())?).map_err(|e|e.to_string())?;
        }
        [verb] if verb == "domains" => {
            for domain in root.secure_domains_as(user).map_err(|e|e.to_string())? {
                writeln!(stdout,"{domain:?}").map_err(|e|e.to_string())?;
            }
        }
        [verb,descriptor,arena,key,slots] if verb == "domain-create" => {
            root.create_secure_domain_as(user,&resolve(descriptor)?,&resolve(arena)?,&resolve(key)?,number(slots)?.try_into().map_err(|_|"slots overflow")?).map_err(|e|e.to_string())?;
        }
        [verb,descriptor,key] if verb == "domain-rotate" => {
            let receipt=root.rotate_secure_domain_key_as(user,&resolve(descriptor)?,&resolve(key)?).map_err(|e|e.to_string())?;
            writeln!(stdout,"{receipt:?}").map_err(|e|e.to_string())?;
        }
        [verb,descriptor,key,output] if verb == "domain-export" => {
            writeln!(stdout,"{:?}",root.export_secure_domain_as(user,&resolve(descriptor)?,&resolve(key)?,&resolve(output)?).map_err(|e|e.to_string())?).map_err(|e|e.to_string())?;
        }
        [verb,archive,archive_key,descriptor,arena,key,slots] if verb == "domain-import" => {
            let options=crate::filesystem::DomainImport {archive:&resolve(archive)?,archive_key:&resolve(archive_key)?,descriptor:&resolve(descriptor)?,arena:&resolve(arena)?,key_file:&resolve(key)?,slots:number(slots)?.try_into().map_err(|_|"slots overflow")?};
            writeln!(stdout,"{:?}",root.import_secure_domain_as(user,options).map_err(|e|e.to_string())?).map_err(|e|e.to_string())?;
        }
        [verb,descriptor] if verb == "domain-stat" || verb == "domain-repair" => {
            let domain=root.open_secure_domain_as(user,&resolve(descriptor)?,None).map_err(|e|e.to_string())?;
            if verb == "domain-repair" {writeln!(stdout,"{}",domain.repair().map_err(|e|e.to_string())?).map_err(|e|e.to_string())?;}
            else {writeln!(stdout,"{:?}",domain.stats().map_err(|e|e.to_string())?).map_err(|e|e.to_string())?;}
        }
        [verb,descriptor,pool,point] if verb == "domain-pool-create" || verb == "domain-mount" => {
            let domain=root.open_secure_domain_as(user,&resolve(descriptor)?,None).map_err(|e|e.to_string())?;
            if verb == "domain-mount" {root.mount_domain_pool_as(user,&domain,pool,&resolve(point)?).map_err(|e|e.to_string())?;}
            else {writeln!(stdout,"{:?}",root.create_domain_pool_as(user,&domain,pool,&resolve(point)?).map_err(|e|e.to_string())?).map_err(|e|e.to_string())?;}
        }
        [verb,descriptor,source,name] if verb == "domain-snapshot" || verb == "domain-clone" => {
            let domain=root.open_secure_domain_as(user,&resolve(descriptor)?,None).map_err(|e|e.to_string())?;
            writeln!(stdout,"{:?}",domain.snapshot(source,name,verb == "domain-snapshot").map_err(|e|e.to_string())?).map_err(|e|e.to_string())?;
        }
        [verb,descriptor,pool] if verb == "domain-remove" => {
            root.open_secure_domain_as(user,&resolve(descriptor)?,None).map_err(|e|e.to_string())?.remove_pool(pool).map_err(|e|e.to_string())?;
        }
        [verb,descriptor,pool,token,port] if verb == "net-serve" => {
            let (address,identity)=root.serve_domain_as(user,&resolve(descriptor)?,pool,&resolve(token)?,number(port)?.try_into().map_err(|_|"port overflow")?).map_err(|e|e.to_string())?;
            writeln!(stdout,"address={address} identity={identity}").map_err(|e|e.to_string())?;
        }
        [verb,descriptor,pool,token,address,peer] if verb == "net-serve-at" => {
            let peer = crate::filesystem::NetworkPeer::Exact(peer.parse().map_err(|_|"invalid numeric peer address")?);
            let (address,identity)=root.serve_domain_at_as(user,&resolve(descriptor)?,pool,&resolve(token)?,address.parse().map_err(|_|"invalid numeric bind address")?,peer).map_err(|e|e.to_string())?;
            writeln!(stdout,"address={address} identity={identity}").map_err(|e|e.to_string())?;
        }
        [verb,address,identity,token,point] if verb == "net-mount-at" => {
            let address:std::net::SocketAddr=address.parse().map_err(|_|"invalid numeric socket address")?;
            root.mount_network_with_peer_as(user,address,identity.parse().map_err(|_|"invalid network identity")?,&resolve(token)?,&resolve(point)?,crate::filesystem::NetworkPeer::Exact(address.ip())).map_err(|e|e.to_string())?;
        }
        [verb,port] if verb == "net-stop" => root.stop_network_server_as(user,number(port)?.try_into().map_err(|_|"port overflow")?).map_err(|e|e.to_string())?,
        [verb,address,identity,token,point] if verb == "net-mount" => {
            root.mount_network_as(user,address.parse().map_err(|_|"invalid socket address")?,identity.parse().map_err(|_|"invalid network identity")?,&resolve(token)?,&resolve(point)?).map_err(|e|e.to_string())?;
        }
        [verb,point] if verb == "net-cancel" => root.cancel_network_mount_as(user,&resolve(point)?).map_err(|e|e.to_string())?,
        [verb,path] if verb == "net-inode" => {writeln!(stdout,"{:?}",root.network_inode_as(user,&resolve(path)?).map_err(|e|e.to_string())?).map_err(|e|e.to_string())?;}
        [verb] if verb == "catalog-upgrade" => {
            let result = root.upgrade_catalog_as(user).map_err(|e| e.to_string())?;
            writeln!(stdout, "{result:?}").map_err(|e| e.to_string())?;
        }
        [verb, target, destination] if verb == "symlink-global" => {
            root.symlink_global_as(user, target, &resolve(destination)?)
                .map_err(|e| e.to_string())?;
        }

        [] => stdout.extend_from_slice(HELP.as_bytes()),
        [verb] if verb == "help" => stdout.extend_from_slice(HELP.as_bytes()),
        [verb, p, b, n] if verb == "mount" => root
            .mount_memory_as(
                user,
                &resolve(p)?,
                Limits {
                    bytes: number(b)?,
                    inodes: number(n)?,
                },
            )
            .map_err(|e| e.to_string())?,
        [verb, kind, point] if verb == "pseudo" => {
            let kind = match kind.as_str() {
                "proc" => crate::filesystem::vfs::PseudoKind::Proc,
                "sys" => crate::filesystem::vfs::PseudoKind::Sys,
                "dev" => crate::filesystem::vfs::PseudoKind::Dev,
                _ => return Err("pseudo kind must be proc|sys|dev".into()),
            };
            root.mount_pseudo_as(user, &resolve(point)?, kind)
                .map_err(|e| e.to_string())?;
        }
        [verb, key] if verb == "keygen" => {
            let receipt = root
                .create_image_key_as(user, &resolve(key)?)
                .map_err(|e| e.to_string())?;
            writeln!(stdout, "{receipt:?}").map_err(|e| e.to_string())?;
        }
        [verb, point, image, key] if verb == "seal" => {
            let receipt = root
                .seal_volume_as(user, &resolve(point)?, &resolve(image)?, &resolve(key)?)
                .map_err(|e| e.to_string())?;
            writeln!(stdout, "{receipt:?}").map_err(|e| e.to_string())?;
        }
        [verb, image, point, key] if verb == "unseal" => {
            let recovery = root
                .unseal_volume_as(user, &resolve(image)?, &resolve(point)?, &resolve(key)?)
                .map_err(|e| e.to_string())?;
            writeln!(stdout, "{recovery:?}").map_err(|e| e.to_string())?;
        }
        [verb, point, image, name, slots, cache] if verb == "shared-create" => {
            let stats = root
                .create_shared_image_as(
                    user,
                    &resolve(point)?,
                    shared_image(&resolve(image)?, shared_key.as_deref()),
                    name,
                    number(slots)?.try_into().map_err(|_| "slots overflow")?,
                    number(cache)?.try_into().map_err(|_| "cache overflow")?,
                )
                .map_err(|e| e.to_string())?;
            writeln!(stdout, "{stats:?}").map_err(|e| e.to_string())?;
        }
        [verb, image, cache] if verb == "shared-stat" => {
            let stats = root
                .shared_views_as(
                    user,
                    shared_image(&resolve(image)?, shared_key.as_deref()),
                    number(cache)?.try_into().map_err(|_| "cache overflow")?,
                )
                .map_err(|e| e.to_string())?;
            writeln!(stdout, "{stats:?}").map_err(|e| e.to_string())?;
        }
        [verb, image, source, name, cache] if verb == "shared-snapshot" => {
            let view = root
                .shared_snapshot_as(
                    user,
                    shared_image(&resolve(image)?, shared_key.as_deref()),
                    source,
                    name,
                    number(cache)?.try_into().map_err(|_| "cache overflow")?,
                )
                .map_err(|e| e.to_string())?;
            writeln!(stdout, "{view:?}").map_err(|e| e.to_string())?;
        }
        [verb, image, base, name, cache] if verb == "shared-overlay" => {
            let view = root
                .shared_overlay_as(
                    user,
                    shared_image(&resolve(image)?, shared_key.as_deref()),
                    base,
                    name,
                    number(cache)?.try_into().map_err(|_| "cache overflow")?,
                )
                .map_err(|e| e.to_string())?;
            writeln!(stdout, "{view:?}").map_err(|e| e.to_string())?;
        }
        [verb, image, name, point, cache] if verb == "shared-mount" => {
            let recovery = root
                .mount_shared_view_as(
                    user,
                    shared_image(&resolve(image)?, shared_key.as_deref()),
                    name,
                    &resolve(point)?,
                    number(cache)?.try_into().map_err(|_| "cache overflow")?,
                )
                .map_err(|e| e.to_string())?;
            writeln!(stdout, "{recovery:?}").map_err(|e| e.to_string())?;
        }
        [verb, image, overlay, target, cache] if verb == "shared-merge" => {
            let view = root
                .shared_merge_as(
                    user,
                    shared_image(&resolve(image)?, shared_key.as_deref()),
                    overlay,
                    target,
                    number(cache)?.try_into().map_err(|_| "cache overflow")?,
                )
                .map_err(|e| e.to_string())?;
            writeln!(stdout, "{view:?}").map_err(|e| e.to_string())?;
        }
        [verb, image, name, cache] if verb == "shared-remove" => {
            root.shared_remove_as(
                user,
                shared_image(&resolve(image)?, shared_key.as_deref()),
                name,
                number(cache)?.try_into().map_err(|_| "cache overflow")?,
            )
            .map_err(|e| e.to_string())?;
        }
        [verb, image, cache] if verb == "shared-repair" => {
            let generation = root
                .shared_repair_as(
                    user,
                    shared_image(&resolve(image)?, shared_key.as_deref()),
                    number(cache)?.try_into().map_err(|_| "cache overflow")?,
                )
                .map_err(|e| e.to_string())?;
            writeln!(stdout, "generation={generation}").map_err(|e| e.to_string())?;
        }
        [verb, point, image, slots, cache] if verb == "disk-create" => {
            let stats = root
                .create_block_image_as(
                    user,
                    &resolve(point)?,
                    &resolve(image)?,
                    number(slots)?.try_into().map_err(|_| "slots overflow")?,
                    number(cache)?.try_into().map_err(|_| "cache overflow")?,
                )
                .map_err(|e| e.to_string())?;
            writeln!(stdout, "{stats:?}").map_err(|e| e.to_string())?;
        }
        [verb, point, image, cache] if verb == "disk-save" => {
            let stats = root
                .save_block_image_as(
                    user,
                    &resolve(point)?,
                    &resolve(image)?,
                    number(cache)?.try_into().map_err(|_| "cache overflow")?,
                )
                .map_err(|e| e.to_string())?;
            writeln!(stdout, "{stats:?}").map_err(|e| e.to_string())?;
        }
        [verb, image, point, cache] if verb == "disk-load" => {
            let recovery = root
                .load_block_image_as(
                    user,
                    &resolve(image)?,
                    &resolve(point)?,
                    number(cache)?.try_into().map_err(|_| "cache overflow")?,
                )
                .map_err(|e| e.to_string())?;
            writeln!(stdout, "{recovery:?}").map_err(|e| e.to_string())?;
        }
        [verb, image, cache] if verb == "disk-stat" => {
            let stats = root
                .block_image_stats_as(
                    user,
                    &resolve(image)?,
                    number(cache)?.try_into().map_err(|_| "cache overflow")?,
                )
                .map_err(|e| e.to_string())?;
            writeln!(stdout, "{stats:?}").map_err(|e| e.to_string())?;
        }
        [verb, image, cache] if verb == "disk-repair" => {
            let stats = root
                .repair_block_image_as(
                    user,
                    &resolve(image)?,
                    number(cache)?.try_into().map_err(|_| "cache overflow")?,
                )
                .map_err(|e| e.to_string())?;
            writeln!(stdout, "{stats:?}").map_err(|e| e.to_string())?;
        }
        [verb, point, image, key, slots, cache] if verb == "disk-sealed-create" => {
            let stats = root
                .create_sealed_block_image_as(
                    user,
                    &resolve(point)?,
                    &resolve(image)?,
                    &resolve(key)?,
                    number(slots)?.try_into().map_err(|_| "slots overflow")?,
                    number(cache)?.try_into().map_err(|_| "cache overflow")?,
                )
                .map_err(|e| e.to_string())?;
            writeln!(stdout, "{stats:?}").map_err(|e| e.to_string())?;
        }
        [verb, point, image, key, cache] if verb == "disk-sealed-save" => {
            let stats = root
                .save_sealed_block_image_as(
                    user,
                    &resolve(point)?,
                    &resolve(image)?,
                    &resolve(key)?,
                    number(cache)?.try_into().map_err(|_| "cache overflow")?,
                )
                .map_err(|e| e.to_string())?;
            writeln!(stdout, "{stats:?}").map_err(|e| e.to_string())?;
        }
        [verb, image, key, point, cache] if verb == "disk-sealed-load" => {
            let recovery = root
                .load_sealed_block_image_as(
                    user,
                    &resolve(image)?,
                    &resolve(key)?,
                    &resolve(point)?,
                    number(cache)?.try_into().map_err(|_| "cache overflow")?,
                )
                .map_err(|e| e.to_string())?;
            writeln!(stdout, "{recovery:?}").map_err(|e| e.to_string())?;
        }
        [verb, image, key, cache] if verb == "disk-sealed-stat" => {
            let stats = root
                .sealed_block_image_stats_as(
                    user,
                    &resolve(image)?,
                    &resolve(key)?,
                    number(cache)?.try_into().map_err(|_| "cache overflow")?,
                )
                .map_err(|e| e.to_string())?;
            writeln!(stdout, "{stats:?}").map_err(|e| e.to_string())?;
        }
        [verb, image, key, cache] if verb == "disk-sealed-repair" => {
            let stats = root
                .repair_sealed_block_image_as(
                    user,
                    &resolve(image)?,
                    &resolve(key)?,
                    number(cache)?.try_into().map_err(|_| "cache overflow")?,
                )
                .map_err(|e| e.to_string())?;
            writeln!(stdout, "{stats:?}").map_err(|e| e.to_string())?;
        }
        [verb, point, image] if verb == "save" => {
            let (receipt, stats) = root
                .save_volume_as(user, &resolve(point)?, &resolve(image)?)
                .map_err(|e| e.to_string())?;
            writeln!(
                stdout,
                "{stats:?} durability={:?}",
                receipt.directory_durability
            )
            .map_err(|e| e.to_string())?;
        }
        [verb, image, point] if verb == "load" => writeln!(
            stdout,
            "{:?}",
            root.load_volume_as(user, &resolve(image)?, &resolve(point)?)
                .map_err(|e| e.to_string())?
        )
        .map_err(|e| e.to_string())?,
        [verb, point] if verb == "dedup" => {
            let stats = root
                .deduplicate_volume_as(user, &resolve(point)?)
                .map_err(|e| e.to_string())?;
            writeln!(stdout, "{stats:?}").map_err(|e| e.to_string())?;
        }
        [verb, p] if verb == "unmount" => root
            .unmount_as(user, &resolve(p)?)
            .map_err(|e| e.to_string())?,
        [verb] if verb == "mounts" => {
            for info in root.mount_info_as(user).map_err(|e| e.to_string())? {
                writeln!(stdout, "{} {:?}", info.path, info.kind).map_err(|e| e.to_string())?;
            }
        }
        [verb, p] if verb == "inode" => writeln!(
            stdout,
            "{:?}",
            root.inode_as(user, &resolve(p)?, false)
                .map_err(|e| e.to_string())?
        )
        .map_err(|e| e.to_string())?,
        [verb, source, dest] if verb == "link" => root
            .hardlink_as(user, &resolve(source)?, &resolve(dest)?)
            .map_err(|e| e.to_string())?,
        [verb, target, dest] if verb == "symlink" => root
            .symlink_as(user, target, &resolve(dest)?)
            .map_err(|e| e.to_string())?,
        [verb, p] if verb == "readlink" => writeln!(
            stdout,
            "{}",
            root.readlink_as(user, &resolve(p)?)
                .map_err(|e| e.to_string())?
        )
        .map_err(|e| e.to_string())?,
        [verb, source, dest] if verb == "rename" => root
            .rename_replace_as(user, &resolve(source)?, &resolve(dest)?)
            .map_err(|e| e.to_string())?,
        [verb, p] if verb == "stats" => writeln!(
            stdout,
            "{:?}",
            root.volume_stats_as(user, &resolve(p)?)
                .map_err(|e| e.to_string())?
        )
        .map_err(|e| e.to_string())?,
        [verb, p, uid, b, n] if verb == "quota" => root
            .volume_quota_as(
                user,
                &resolve(p)?,
                u32::try_from(number(uid)?).map_err(|_| "uid too large")?,
                Limits {
                    bytes: number(b)?,
                    inodes: number(n)?,
                },
            )
            .map_err(|e| e.to_string())?,
        [verb, lower, upper, dest, whiteouts @ ..] if verb == "overlay" => {
            root.overlay_mount_as(
                user,
                &resolve(lower)?,
                &resolve(upper)?,
                &resolve(dest)?,
                whiteouts,
            )
            .map_err(|e| e.to_string())?;
        }
        [verb, source, dest] if verb == "snapshot" || verb == "clone" => root
            .snapshot_mount_as(user, &resolve(source)?, &resolve(dest)?, verb == "snapshot")
            .map_err(|e| e.to_string())?,
        _ => return Err(format!("Usage:\n{HELP}")),
    }
    Ok(CommandOutput {
        status: 0,
        stdout,
        stderr: Vec::new(),
        input_use: InputUse::Untouched,
    })
}
