use crate::support::fixture;
use elara_os::{
    filesystem::{vfs, FsError, ResourceKind, ResourceLimits, RuntimeJobState, VirtualMode},
    logging::Logger,
    script::{
        jobs::{JobId, JobTable, Spawn, Waited},
        parser,
        runtime::{self, Budget},
        shared::{Resources, SharedModules},
        Context,
    },
    virtual_path::VirtualPath,
};
use std::{
    assert, assert_eq, matches, panic,
    sync::Arc,
    time::{Duration, Instant},
};

fn wait_ready(
    root: &elara_os::filesystem::DataRoot,
    name: &str,
    jobs: &JobTable<'_, '_>,
    uid: u32,
    id: JobId,
) -> bool {
    crate::support::await_job_effect(jobs, uid, id, || {
        std::fs::read(root.root().join(name)).is_ok_and(|bytes| bytes == b"ready")
    })
}

#[test]
fn background_application_cancels_entered_descendants_joins_and_releases_version_lease() {
    let (root, user) = fixture();
    let limits = ResourceLimits {
        bytes: 32768,
        objects: 64,
    };
    for dir in ["/root/bg-v1", "/root/bg-v2"] {
        root.create_directory_as(&user, dir, Default::default())
            .unwrap();
    }
    let program = br#"trap 'printf bad > /root/bg-data/cancel-trap' EXIT
printf '%s' "${PRIVATE-unset}" > /root/bg-data/variables
fd read 0:1 64 || echo PRIVATE_FD_DENIED
cat /root/private-secret || echo PRIVATE_PATH_DENIED
sh -c 'sh -c "printf ready > /root/bg-data/grandchild-ready; sleep 60; printf bad > /root/bg-data/grandchild-late" & sleep 60; printf bad > /root/bg-data/child-late' &
printf ready > /root/bg-data/parent-ready
wait %1
printf bad > /root/bg-data/parent-late
"#;
    let mode = VirtualMode::new(0o700).unwrap();
    root.create_owned_file(&user, "/root/bg-v1/main", program, mode)
        .unwrap();
    root.create_owned_file(&user, "/root/bg-v2/main", b"echo VERSION_TWO", mode)
        .unwrap();
    root.install_application_as(&user, "/root/bg-v1", "/opt/background", limits)
        .unwrap();
    root.register_application_location_as(
        &user,
        "/opt/background",
        "/root/bg-data",
        ResourceKind::ApplicationData,
        limits,
    )
    .unwrap();
    root.create_owned_file(
        &user,
        "/root/private-secret",
        b"PARENT_SECRET",
        VirtualMode::new(0o600).unwrap(),
    )
    .unwrap();
    root.upgrade_catalog_as(&user).unwrap();
    std::thread::scope(|scope| {
        let jobs = JobTable::new(scope, user.session_uid(), 16);
        let resources = Resources::new(
            user.session_uid(),
            Arc::new(Logger::open(&root).unwrap()),
            16,
        )
        .unwrap();
        let mut modules = SharedModules::new(&root, &user, &resources);
        let mut context = Context::new(VirtualPath::root());
        let setup = runtime::execute_in_session(
            &parser::parse("PRIVATE=hidden; fd open /root/private-secret read").unwrap(),
            &root,
            &user,
            &mut context,
            &mut modules,
            jobs.clone(),
        );
        assert_eq!(setup.status, 0, "{setup:?}");
        let id = jobs
            .spawn(
                &root,
                &user,
                Spawn {
                    context: context.clone(),
                    program: parser::parse("app run /opt/background main").unwrap(),
                    label: "app run".into(),
                    budget: Arc::new(Budget::new()),
                },
                &modules,
            )
            .unwrap();
        let ready = wait_ready(
            &root,
            "root/bg-data/grandchild-ready",
            &jobs,
            user.session_uid(),
            id,
        );
        let busy = if ready {
            Some(root.update_application_as(&user, "/root/bg-v2", "/opt/background"))
        } else {
            None
        };
        jobs.cancel(user.session_uid(), id).unwrap();
        let waited = jobs.wait(user.session_uid(), id, None, None).unwrap();
        jobs.shutdown().unwrap();
        assert!(ready, "background application never reached its grandchild");
        assert!(
            matches!(busy, Some(Err(FsError::Vfs(vfs::Error::Busy)))),
            "running version was not protected: {busy:?}"
        );
        let Waited::Finished { report, cancelled } = waited else {
            panic!("application worker panicked");
        };
        assert!(cancelled, "{report:?}");
        assert_eq!(report.status, 130, "{report:?}");
        let text = String::from_utf8_lossy(&report.stdout);
        assert!(text.contains("PRIVATE_FD_DENIED"), "{report:?}");
        assert!(text.contains("PRIVATE_PATH_DENIED"), "{report:?}");
        assert!(!text.contains("PARENT_SECRET"), "{report:?}");
        let parent = runtime::execute_in_session(
            &parser::parse("fd read 0:1 64").unwrap(),
            &root,
            &user,
            &mut context,
            &mut modules,
            jobs.clone(),
        );
        assert_eq!(parent.stdout, b"PARENT_SECRET", "{parent:?}");
        assert!(jobs.snapshot(user.session_uid()).unwrap().is_empty());
    });
    assert_eq!(
        root.read_file_as(&user, "/root/bg-data/variables", 64)
            .unwrap(),
        b"unset"
    );
    for name in [
        "cancel-trap",
        "parent-late",
        "child-late",
        "grandchild-late",
    ] {
        assert!(
            !root.root().join("root/bg-data").join(name).exists(),
            "cancelled side effect: {name}"
        );
    }
    let updated = root
        .update_application_as(&user, "/root/bg-v2", "/opt/background")
        .unwrap();
    assert_eq!(updated.active, 2, "version lease survived application join");
}

#[test]
fn cancellation_of_parent_job_reaches_live_descendant_before_table_shutdown() {
    let (root, user) = fixture();
    std::thread::scope(|scope| {
        let jobs = JobTable::new(scope, user.session_uid(), 16);
        let resources = Resources::new(
            user.session_uid(),
            Arc::new(Logger::open(&root).unwrap()),
            16,
        )
        .unwrap();
        let modules = SharedModules::new(&root, &user, &resources);
        let id = jobs.spawn(&root, &user, Spawn {
            context: Context::new(VirtualPath::root()),
            program: parser::parse(r#"sh -c 'sh -c "printf ready > /root/tree-ready; sleep 60; touch /root/tree-late" & sleep 60'"#).unwrap(),
            label: "parent tree".into(), budget: Arc::new(Budget::new()),
        }, &modules).unwrap();
        let ready = wait_ready(&root, "root/tree-ready", &jobs, user.session_uid(), id);
        jobs.cancel(user.session_uid(), id).unwrap();
        let waited = jobs.wait(user.session_uid(), id, None, None).unwrap();
        let deadline = Instant::now() + Duration::from_secs(2);
        let mut descendant = None;
        while Instant::now() < deadline {
            descendant = jobs
                .snapshot(user.session_uid())
                .unwrap()
                .into_iter()
                .find(|row| row.id.number() != id.number())
                .map(|row| row.state);
            if descendant == Some(RuntimeJobState::Cancelled) {
                break;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        jobs.shutdown().unwrap();
        assert!(ready, "descendant did not enter before cancellation");
        assert!(matches!(
            waited,
            Waited::Finished {
                cancelled: true,
                ..
            }
        ));
        assert_eq!(
            descendant,
            Some(RuntimeJobState::Cancelled),
            "descendant required table shutdown to observe cancellation"
        );
    });
    assert!(!root.root().join("root/tree-late").exists());
}
