//! Shared, bounded filesystem command adapter for the real shell and scripts.
use super::modules::{CommandOutput, InputUse};
use crate::filesystem::{
    BlockStoreAccounting, CleanupStatus, DataRoot, DirectoryDurability, WalkEntry, WalkOptions,
};
use crate::permissions::{self, Access};
use crate::users::Account;
use crate::virtual_path::VirtualPath;
use std::io::Write;
use std::{format, writeln};

fn authorized(user: &Account, path: &VirtualPath, access: Access) -> Result<(), String> {
    permissions::check(user, path, access).map_err(|error| error.to_string())
}
fn durable_io(
    bytes: &mut dyn Write,
    state: &crate::filesystem::DurableIoState,
) -> Result<(), String> {
    match state {
        crate::filesystem::DurableIoState::Synchronized(value)
        | crate::filesystem::DurableIoState::InFlight(value) => {
            let status = if std::matches!(state, crate::filesystem::DurableIoState::InFlight(_)) {
                "InFlight"
            } else {
                "Synchronized"
            };
            writeln!(bytes, "durable_io_scope: RootTransfersSinceLedgerInstallation\ndurable_io_sequence: {}\ndurable_io_state: {status}\ndurable_io_in_flight: {:?}", value.sequence,value.in_flight).map_err(|e|e.to_string())?;
            for (name, stats) in crate::filesystem::IO_CHANNEL_NAMES
                .iter()
                .zip(value.channels)
            {
                writeln!(bytes, "durable_io_{name}: {stats:?}").map_err(|e| e.to_string())?;
            }
        }
        crate::filesystem::DurableIoState::Unconfirmed(error) => {
            writeln!(bytes, "durable_io_state: Unconfirmed({error:?})")
                .map_err(|e| e.to_string())?;
        }
    }
    Ok(())
}
fn inventory(
    bytes: &mut dyn Write,
    inventory: &crate::filesystem::HostInventory,
) -> Result<(), String> {
    writeln!(bytes, "host_inventory_scope: AllRootNamesIncludingUnknownAndPrivate\nhost_inventory_total: {:?}\nhost_physical_allocation: {}\nhost_physical_scope: NativeAllocationPerUniqueObject", inventory.total, inventory.total.allocated_bytes).map_err(|e|e.to_string())?;
    for (area, total) in &inventory.areas {
        writeln!(bytes, "host_inventory_area: {area:?} {total:?}").map_err(|e| e.to_string())?;
    }
    Ok(())
}
fn durability(bytes: &mut dyn Write, label: &str, state: DirectoryDurability) -> Result<(), String> {
    if let DirectoryDurability::Unconfirmed(error) = state {
        writeln!(
            bytes,
            "Warning: committed; {label} durability unconfirmed: {error:?}"
        )
        .map_err(|error| error.to_string())?;
    }
    Ok(())
}

pub(super) fn execute(
    root: &DataRoot,
    user: &Account,
    cwd: &VirtualPath,
    command: &str,
    args: &[String],
    options: crate::filesystem::CreationOptions<'_>,
) -> Result<CommandOutput, String> {
    let mut stdout = super::job_output::Capture(Vec::new());
    let mut stderr = super::job_output::Capture(Vec::new());
    let status = execute_to(root, user, cwd, command, args, options, &mut stdout, &mut stderr, None)?;
    Ok(CommandOutput { status, stdout: stdout.0, stderr: stderr.0, input_use: InputUse::Untouched })
}
pub(super) fn handles(name: &str) -> bool {
    std::matches!(name, "mv" | "cp" | "stat" | "find" | "du" | "fsstat")
}
#[allow(clippy::too_many_arguments)]
pub(super) fn execute_to(
    root: &DataRoot, user: &Account, cwd: &VirtualPath, command: &str, args: &[String],
    options: crate::filesystem::CreationOptions<'_>, stdout: &mut dyn Write, stderr: &mut dyn Write,
    worker: Option<&super::control::Worker>,
) -> Result<u8, String> {
    let mut stdout = CheckedSink { sink: stdout, worker };
    let mut stderr = CheckedSink { sink: stderr, worker };
    match command {
        "fsstat" if args.len() == 1 && args[0] == "full" => {
            let report=root.full_accounting_as(user).map_err(|e|e.to_string())?;
            inventory(&mut stdout, &report.inventory)?;
            durable_io(&mut stdout, &report.durable_io)?;
        }
        "fsstat" if args.len() == 1 && args[0] == "pools" => {
            let pools = root
                .block_pool_accounting_as(user)
                .map_err(|e| e.to_string())?;
            writeln!(stdout,"block_pool_scope: {:?}\nblock_pool_cache_scope: {:?}\nblock_pool_total: {:?}\nblock_pool_probed_generations: {}\nblock_pool_non_images: {}",pools.scope,pools.cache_scope,pools.total,pools.probed_generations,pools.non_image_generations).map_err(|e|e.to_string())?;
            for image in pools.images {
                writeln!(stdout, "block_pool_image: {image:?}").map_err(|e| e.to_string())?;
            }
            durable_io(
                &mut stdout,
                &root.durable_io_as(user).map_err(|e| e.to_string())?,
            )?;
        }
        "fsstat" if args.len() == 1 && args[0] == "io" => {
            durable_io(&mut stdout, &root.durable_io_as(user).map_err(|e|e.to_string())?)?;
        }
        "fsstat" => {
            let snapshot = match args {
                [] => root.accounting_as(user),
                [subcommand] if subcommand == "transactions" => {
                    root.accounting_with_transaction_controls_as(user)
                }
                [subcommand] if subcommand == "leases" => {
                    root.accounting_with_open_lease_controls_as(user)
                }
                [subcommand] if subcommand == "tasks" => {
                    root.accounting_with_task_leases_as(user)
                }
                [subcommand] if subcommand == "versions" => {
                    root.accounting_with_application_versions_as(user)
                }
                [subcommand, segment, archives]
                    if subcommand == "log" || subcommand == "registered" =>
                {
                    let number = |text: &str| {
                        text.parse::<usize>().map_err(|_| {
                            "Usage: fsstat <log|registered> <segment_bytes> <archives>".to_string()
                        })
                    };
                    let policy =
                        crate::filesystem::LogPolicy::new(number(segment)?, number(archives)?)
                            .map_err(|error| error.to_string())?;
                    if subcommand == "registered" {
                        root.accounting_with_registered_protocols_as(user, policy)
                    } else {
                        root.accounting_with_log_as(user, policy)
                    }
                }
                [subcommand, images @ ..] if subcommand == "blocks" && !images.is_empty() => {
                    if images.len() > crate::filesystem::MAX_ACCOUNTING_BLOCK_IMAGES {
                        return Err("Usage: fsstat [full | io | pools | blocks <image> ... | log <segment_bytes> <archives> | versions | transactions | leases | tasks | registered <segment_bytes> <archives>] (at most 16 image names)".into());
                    }
                    let paths: Vec<String> = images.iter().map(|image| {
                        cwd.resolve(image).map(|path| path.to_string()).map_err(|error| error.to_string())
                    }).collect::<Result<_, _>>()?;
                    let images: Vec<&str> = paths.iter().map(String::as_str).collect();
                    root.accounting_with_block_images_as(user, &images)
                }
                _ => return Err("Usage: fsstat [full | io | pools | blocks <image> ... | log <segment_bytes> <archives> | versions | transactions | leases | tasks | registered <segment_bytes> <archives>] (at most 16 image names)".into()),
            }.map_err(|error| error.to_string())?;
            inventory(&mut stdout, &snapshot.host_inventory)?;
            durable_io(&mut stdout, &snapshot.durable_io)?;
            writeln!(stdout, "host_payload_space_scope: {:?}\nhost_catalog_payload: {:?}\nhost_family_retained_payload: {:?}\nhost_managed_payload_total: {:?}",
                snapshot.host_managed_payload_space.scope, snapshot.host_managed_payload_space.catalog,
                snapshot.host_managed_payload_space.family_retained, snapshot.host_managed_payload_space.total)
                .map_err(|error| error.to_string())?;
            writeln!(stdout, "namespace_control_space_scope: {:?}\nnamespace_catalog_space: {:?}\nnamespace_file_marker_space: {:?}\nnamespace_directory_marker_space: {:?}\nnamespace_control_total: {:?}",
                snapshot.namespace_control_space.scope, snapshot.namespace_control_space.catalogs,
                snapshot.namespace_control_space.file_markers, snapshot.namespace_control_space.directory_markers,
                snapshot.namespace_control_space.total).map_err(|error| error.to_string())?;
            match snapshot.transaction_control_space {
                crate::filesystem::TransactionControlSpaceAccounting::NotSelected => {
                    writeln!(stdout, "transaction_control_space: NotSelected")
                        .map_err(|error| error.to_string())?;
                }
                crate::filesystem::TransactionControlSpaceAccounting::Current(space) => {
                    writeln!(
                        stdout,
                        "transaction_control_space_scope: {:?}\ntransaction_store_owner_space: {:?}\ntransaction_replace_owner_space: {:?}\ntransaction_held_namespace_lock_space: {:?}\ntransaction_control_space_total: {:?}",
                        space.scope,
                        space.store_owner,
                        space.replace_owner,
                        space.held_namespace_lock,
                        space.total
                    )
                    .map_err(|error| error.to_string())?;
                }
            }
            match snapshot.open_lease_control_space {
                crate::filesystem::OpenLeaseControlSpaceAccounting::NotSelected => {
                    writeln!(stdout, "open_lease_control_space: NotSelected")
                        .map_err(|error| error.to_string())?;
                }
                crate::filesystem::OpenLeaseControlSpaceAccounting::Current(space) => {
                    writeln!(
                        stdout,
                        "open_lease_control_space_scope: {:?}\nopen_lease_catalog_space: {:?}\nopen_lease_container_owner_space: {:?}\nopen_lease_rows: {:?}\nopen_lease_missing_containers: {}\nopen_lease_ownerless_containers: {}\nopen_lease_payload_space: {:?}\nopen_lease_control_space_total: {:?}",
                        space.scope,
                        space.catalog,
                        space.container_owners,
                        space.rows,
                        space.missing_containers,
                        space.ownerless_containers,
                        space.payload_space,
                        space.total
                    )
                    .map_err(|error| error.to_string())?;
                }
            }
            match snapshot.task_lease_space {
                crate::filesystem::TaskLeaseSpaceAccounting::NotSelected => {
                    writeln!(stdout, "task_lease_space: NotSelected")
                        .map_err(|error| error.to_string())?;
                }
                crate::filesystem::TaskLeaseSpaceAccounting::Registered(space) => {
                    writeln!(stdout, "task_lease_space_scope: {:?}\ntask_lease_registered_rows: {}\ntask_lease_validated_recoverable: {:?}\ntask_lease_held_content_unvalidated: {:?}\ntask_lease_missing: {}\ntask_lease_unconfirmed: {}\ntask_lease_observed_total: {:?}",
                        space.scope, space.registered_rows, space.validated_recoverable,
                        space.held_content_unvalidated, space.missing, space.unconfirmed, space.observed_total)
                        .map_err(|error| error.to_string())?;
                }
            }
            match snapshot.application_version_space {
                crate::filesystem::ApplicationVersionSpaceAccounting::NotSelected => {
                    writeln!(stdout, "application_version_space: NotSelected")
                        .map_err(|error| error.to_string())?;
                }
                crate::filesystem::ApplicationVersionSpaceAccounting::Registered(space) => {
                    writeln!(
                        stdout,
                        "application_version_space_scope: {:?}\napplication_version_space_total: {:?}",
                        space.scope, space.total
                    )
                    .map_err(|error| error.to_string())?;
                    for application in space.applications {
                        writeln!(stdout, "application_version_record_view: {application:?}")
                            .map_err(|error| error.to_string())?;

                    }
                }
            }
            match snapshot.log_space {
                crate::filesystem::LogSpaceAccounting::NotSelected => {
                    writeln!(stdout, "log_space: NotSelected")
                }
                crate::filesystem::LogSpaceAccounting::NoManagedStore => {
                    writeln!(stdout, "log_space: NoManagedStore")
                }
                crate::filesystem::LogSpaceAccounting::CurrentManifest(space) => {
                    writeln!(
                        stdout,
                        "log_space_scope: {:?}\nlog_space_policy: {:?}\nlog_active_generation: {}\nlog_manifest_pending: {}\nlog_maintenance_pending: {}\nlog_payload_space: {:?}\nlog_journal_space: {:?}\nlog_control_space: {:?}\nlog_generation_marker_space: {:?}\nlog_committed_body_bytes: {}\nlog_space_total: {:?}",
                        space.scope,
                        space.policy,
                        space.active_generation,
                        space.manifest_pending,
                        space.maintenance_pending,
                        space.payloads,
                        space.journals,
                        space.control,
                        space.generation_markers,
                        space.committed_body_bytes,
                        space.total
                    )
                }
            }
            .map_err(|error| error.to_string())?;
            writeln!(
                stdout,
                "root_grant_io_scope: {:?}\nroot_grant_io: {:?}",
                snapshot.root_grant_io.scope, snapshot.root_grant_io.io
            )
            .map_err(|error| error.to_string())?;
            writeln!(stdout, "host_io_scope: {:?}\nhost_payload_io: {:?}\nblock_image_io: {:?}\nhost_physical_usage: {:?}\nmount_scope: {:?}\nmounted_observed_unique_data_bytes: {}\nmounted_referenced_data_bytes: {}",
                snapshot.host_io_scope, snapshot.host_payload_io, snapshot.block_image_io, snapshot.host_physical_usage,
                snapshot.mounted.scope, snapshot.mounted.observed_unique_data_bytes,
                snapshot.mounted.referenced_data_bytes).map_err(|error| error.to_string())?;
            writeln!(
                stdout,
                "log_body_io_scope: {:?}\nlog_body_io: {:?}\nlog_journal_io_scope: {:?}\nlog_journal_io: {:?}",
                snapshot.log_body_io_scope, snapshot.log_body_io,
                snapshot.log_journal_io_scope, snapshot.log_journal_io
            )
            .map_err(|error| error.to_string())?;
            writeln!(
                stdout,
                "transaction_io_scope: {:?}\ntransaction_io: {:?}",
                snapshot.transaction_io_scope, snapshot.transaction_io
            )
            .map_err(|error| error.to_string())?;
            writeln!(
                stdout,
                "log_metadata_io_scope: {:?}\nlog_metadata_io: {:?}",
                snapshot.log_metadata_io_scope, snapshot.log_metadata_io
            )
            .map_err(|error| error.to_string())?;
            writeln!(
                stdout,
                "catalog_io_scope: {:?}\ncatalog_io: {:?}",
                snapshot.catalog_io_scope, snapshot.catalog_io
            )
            .map_err(|error| error.to_string())?;
            writeln!(
                stdout,
                "application_version_io_scope: {:?}\napplication_version_io: {:?}",
                snapshot.application_version_io_scope, snapshot.application_version_io
            )
            .map_err(|error| error.to_string())?;
            writeln!(
                stdout,
                "lease_io_scope: {:?}\nlease_io: {:?}",
                snapshot.lease_io_scope, snapshot.lease_io
            )
            .map_err(|error| error.to_string())?;
            match snapshot.block_stores {
                BlockStoreAccounting::NotAggregated => writeln!(stdout, "block_stores: NotAggregated").map_err(|error| error.to_string())?,
                BlockStoreAccounting::SelectedImages(images) => {
                    writeln!(stdout, "block_stores: SelectedImages\nblock_image_space_scope: {:?}\nblock_image_cache_scope: {:?}\nselected_block_image_total: {:?}",
                        images.scope, images.cache_scope, images.total).map_err(|error| error.to_string())?;
                    for image in images.images {
                        writeln!(stdout, "block_image_view: path={:?} object={:?} storage_generation={} recovery={:?} block_generation={} space={:?}",
                            image.path, image.object, image.storage_generation, image.recovery, image.block_generation, image.space)
                            .map_err(|error| error.to_string())?;

                    }
                }
            }
            for entry in snapshot.resources {
                writeln!(stdout, "resource_view: {:?} path={:?} kind={:?} state={:?} limits={:?} usage={:?}",
                    entry.resource.id, entry.resource.path, entry.resource.kind, entry.resource.state,
                    entry.resource.limits, entry.usage).map_err(|error| error.to_string())?;

            }
            for entry in snapshot.applications {
                writeln!(stdout, "application_view_overlaps_resources: {:?} usage={:?}", entry.resource, entry.usage)
                    .map_err(|error| error.to_string())?;

            }
            for entry in snapshot.mounted.volumes {
                writeln!(stdout, "mounted_volume: path={:?} kind={:?} id={} native_stats={:?}",
                    entry.mount.path, entry.mount.kind, entry.volume_id, entry.stats)
                    .map_err(|error| error.to_string())?;

            }
        }
        "mv" | "cp" => {
            let [source, destination] = args else {
                return Err(format!(
                    "Usage: {command} <source> <destination> (no overwrite)"
                ));
            };
            let source = cwd.resolve(source).map_err(|error| error.to_string())?;
            let destination = cwd
                .resolve(destination)
                .map_err(|error| error.to_string())?;
            authorized(
                user,
                &source,
                if command == "mv" {
                    Access::Write
                } else {
                    Access::Read
                },
            )?;
            authorized(user, &destination, Access::Write)?;
            if command == "mv" {
                let receipt = root.rename_as(user, &source.to_string(), &destination.to_string()).map_err(|error| error.to_string())?;
                durability(&mut stderr, "source directory", receipt.source_directory)?;
                durability(
                    &mut stderr,
                    "destination directory",
                    receipt.destination_directory,
                )?;
            } else {
                let bytes = root.read_file_as(user, &source.to_string(), crate::config::ROOTFS_DEFAULTS.max_transaction_bytes as u64).map_err(|e| e.to_string())?;
                let receipt = root.create_file_with_options(user, &destination.to_string(), &bytes, options).map_err(|e| e.to_string())?;
                durability(
                    &mut stderr,
                    "destination directory",
                    receipt.directory_durability,
                )?;
                if let CleanupStatus::Deferred(error) = receipt.cleanup {
                    writeln!(
                        stderr,
                        "Warning: committed; transaction cleanup deferred: {error:?}"
                    )
                    .map_err(|error| error.to_string())?;
                }
            }
        }
        "stat" | "find" | "du" => {
            let requested = match (command, args) {
                ("stat", [path]) => path.as_str(),
                ("stat", _) => return Err("Usage: stat <path>".into()),
                (_, []) => "",
                (_, [path]) => path.as_str(),
                _ => return Err(format!("Usage: {command} [path]")),
            };
            let path = cwd.resolve(requested).map_err(|error| error.to_string())?;
            authorized(user, &path, Access::Read)?;
            let path = path.to_string();
            match command {
                "stat" => {
                    let stat = root.stat_as(user, &path).map_err(|error| error.to_string())?;
                    writeln!(stdout, "path: {path}\nkind: {:?}\nlength: {}\nhost_readonly: {}\ncreated: {:?}\nmodified: {:?}\naccessed: {:?}",
                        stat.kind, stat.length, stat.host_readonly, stat.created, stat.modified, stat.accessed)
                        .map_err(|error| error.to_string())?;
                }
                "find" => {
                    let tree = root
                        .walk_as(user, &path, WalkOptions::default())
                        .map_err(|error| error.to_string())?;
                    for entry in tree {
                        match entry {
                            WalkEntry::Accessible { path, .. } => writeln!(stdout, "{path}"),
                            WalkEntry::BlockedName { parent, name, .. } => {
                                writeln!(stdout, "blocked-name parent={parent} name={name:?}")
                            }
                        }
                        .map_err(|error| error.to_string())?;

                    }
                }
                _ => {
                    let usage = root
                        .usage_as(user, &path, WalkOptions::default())
                        .map_err(|error| error.to_string())?;
                    writeln!(stdout, "logical_file_bytes: {}\nfiles: {}\ndirectories: {}\nblocked_links: {}\nblocked_names: {}\nother: {}\nphysical_usage: {:?}",
                        usage.logical_file_bytes, usage.files, usage.directories, usage.blocked_links,
                        usage.blocked_names, usage.other, usage.physical_usage)
                        .map_err(|error| error.to_string())?;
                }
            }
        }
        _ => return Err("unsupported filesystem command".into()),
    }


    Ok(0)
}

struct CheckedSink<'a> { sink: &'a mut dyn Write, worker: Option<&'a super::control::Worker> }
impl Write for CheckedSink<'_> {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        if let Some(worker) = self.worker { worker.checkpoint()?; }
        self.sink.write(bytes)
    }
    fn flush(&mut self) -> std::io::Result<()> { self.sink.flush() }
}
