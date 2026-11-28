use crate::support::fixture;
use elara_os::logging::Logger;
use elara_os::script::{
    jobs::{JobState, JobTable, Spawn, Waited},
    modules::{ModuleCommands, Request},
    parser, runtime,
    shared::{Resources, SharedModules},
    Context,
};
use elara_os::task_runtime::{Limits, ParentTask, QosClass, Runtime, RuntimeError};
use elara_os::virtual_path::VirtualPath;
use std::io::Write;
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};
use std::{assert, assert_eq, env, format, fs, matches, panic, println, writeln};

struct Shutdown<'scope, 'env>(JobTable<'scope, 'env>);
impl Drop for Shutdown<'_, '_> {
    fn drop(&mut self) {
        let _ = self.0.shutdown();
    }
}
fn resources(root: &elara_os::filesystem::DataRoot, uid: u32, scheduler: Runtime) -> Resources {
    Resources::with_runtime(uid, Arc::new(Logger::open(root).unwrap()), 16, scheduler).unwrap()
}
fn spawn_request(text: &str) -> Spawn {
    Spawn {
        context: Context::new(VirtualPath::root()),
        program: parser::parse(text).unwrap(),
        label: text.into(),
        budget: Arc::new(runtime::Budget::new()),
    }
}
fn await_state(mut ready: impl FnMut() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(30);
    while !ready() {
        assert!(Instant::now() < deadline, "runtime rendezvous timed out");
        std::thread::sleep(Duration::from_millis(5));
    }
}
fn module(modules: &mut SharedModules<'_>, name: &str, args: &[&str]) {
    modules
        .execute(Request {
            creation: Default::default(),
            name,
            args: &args.iter().map(|s| (*s).into()).collect::<Vec<_>>(),
            stdin: &[],
            cwd: &VirtualPath::root(),
        })
        .unwrap();
}
#[test]
fn timers_and_jobs_share_admission_and_full_background_preserves_foreground() {
    let (root, user) = fixture();
    let scheduler = Runtime::new(Limits {
        workers: 4,
        interactive_reserve: 1,
        ..Limits::default()
    })
    .unwrap();
    let resources = resources(&root, user.uid, scheduler.clone());
    std::thread::scope(|scope| {
        let jobs = JobTable::with_runtime(scope, user.uid, 16, scheduler.clone());
        let _shutdown = Shutdown(jobs.clone());
        let mut modules = SharedModules::new(&root, &user, &resources);
        module(&mut modules, "sleep", &["3600", "bg"]);
        module(&mut modules, "sleep", &["3600", "bg"]);
        let job = jobs
            .spawn(&root, &user, spawn_request("sleep 3600"), &modules)
            .unwrap();
        let rejected = jobs.spawn(
            &root,
            &user,
            spawn_request("touch /root/not-admitted"),
            &modules,
        );
        assert!(rejected.unwrap_err().contains("reserved for Interactive"));
        assert_eq!(scheduler.snapshot().unwrap().workers, [0, 0, 0, 3, 0]);
        let report = runtime::execute_in_session(
            &parser::parse("echo foreground-alive").unwrap(),
            &root,
            &user,
            &mut Context::new(VirtualPath::root()),
            &mut modules,
            jobs.clone(),
        );
        assert_eq!(report.status, 0, "{:?}", report.stderr);
        assert_eq!(report.stdout, b"foreground-alive\n");
        assert_eq!(
            jobs.snapshot(user.uid).unwrap()[0].context.qos,
            QosClass::Utility
        );
        jobs.cancel(user.uid, job).unwrap();
        assert!(matches!(
            jobs.wait(user.uid, job, None, None).unwrap(),
            Waited::Finished {
                cancelled: true,
                ..
            }
        ));
        module(&mut modules, "kill", &["1"]);
        module(&mut modules, "kill", &["2"]);
        assert_eq!(scheduler.snapshot().unwrap().workers, [0; 5]);
        assert!(!root.root().join("root/not-admitted").exists());
        println!(
            "SHARED_ADMISSION_OK peak={} rejected={}",
            scheduler.snapshot().unwrap().peak_workers,
            scheduler.snapshot().unwrap().rejected_workers
        );
    });
}
#[test]
fn real_job_waits_at_shared_grant_gate_and_cancellation_removes_its_effects_and_ticket() {
    let (root, user) = fixture();
    let scheduler = Runtime::new(Limits {
        quantum: Duration::from_secs(3600),
        grants: [usize::MAX, 1, 1, 1, 1],
        ..Limits::default()
    })
    .unwrap();
    scheduler
        .context(user.uid, QosClass::Utility)
        .unwrap()
        .checkpoint(|| Ok(()))
        .unwrap();
    let resources = resources(&root, user.uid, scheduler.clone());
    std::thread::scope(|scope| {
        let jobs = JobTable::with_runtime(scope, user.uid, 16, scheduler.clone());
        let _shutdown = Shutdown(jobs.clone());
        let mut modules = SharedModules::new(&root, &user, &resources);
        let id = jobs
            .spawn(
                &root,
                &user,
                spawn_request("touch /root/no-grant-no-effect"),
                &modules,
            )
            .unwrap();
        await_state(|| {
            scheduler.snapshot().unwrap().queued == 1
                || jobs.snapshot(user.uid).unwrap().iter().any(|row| {
                    row.id == id
                        && matches!(
                            row.state,
                            JobState::Exited(_) | JobState::Cancelled | JobState::Panicked
                        )
                })
        });
        assert_eq!(
            scheduler.snapshot().unwrap().queued,
            1,
            "real worker bypassed the grant gate"
        );
        assert_eq!(scheduler.snapshot().unwrap().granted[3], 1);
        assert!(!root.root().join("root/no-grant-no-effect").exists());
        let foreground = runtime::execute_in_session(
            &parser::parse("echo interactive-during-throttle").unwrap(),
            &root,
            &user,
            &mut Context::new(VirtualPath::root()),
            &mut modules,
            jobs.clone(),
        );
        assert_eq!(foreground.status, 0);
        assert_eq!(foreground.stdout, b"interactive-during-throttle\n");
        jobs.cancel(user.uid, id).unwrap();
        assert!(matches!(
            jobs.wait(user.uid, id, None, None).unwrap(),
            Waited::Finished {
                cancelled: true,
                ..
            }
        ));
        let snapshot = scheduler.snapshot().unwrap();
        assert_eq!(snapshot.workers, [0; 5]);
        assert_eq!(snapshot.queued, 0);
        assert_eq!(snapshot.cancelled_waits, 1);
        assert!(!root.root().join("root/no-grant-no-effect").exists());
        println!(
            "REAL_GRANT_GATE_OK cancelled-waits={}",
            snapshot.cancelled_waits
        );
    });
}
#[test]
fn pipeline_worker_rejection_starts_no_stages_and_releases_partial_admission() {
    let (root, user) = fixture();
    let scheduler = Runtime::new(Limits {
        workers: 2,
        interactive_reserve: 1,
        ..Limits::default()
    })
    .unwrap();
    let resources = resources(&root, user.uid, scheduler.clone());
    std::thread::scope(|scope| {
        let jobs = JobTable::with_runtime(scope, user.uid, 16, scheduler.clone());
        let _shutdown = Shutdown(jobs.clone());
        let mut modules = SharedModules::new(&root, &user, &resources);
        let mut context = Context::new(VirtualPath::root());
        let report = runtime::execute_in_session(
            &parser::parse("cat /root/missing-stage-input | wc -c").unwrap(),
            &root,
            &user,
            &mut context,
            &mut modules,
            jobs.clone(),
        );
        assert_eq!(report.status, 2);
        let error = String::from_utf8(report.stderr).unwrap();
        assert!(error.contains("runtime worker budget exhausted"), "{error}");
        assert!(report.stdout.is_empty());
        assert_eq!(scheduler.snapshot().unwrap().workers, [0; 5]);
        let next = runtime::execute_in_session(
            &parser::parse("echo reused").unwrap(),
            &root,
            &user,
            &mut context,
            &mut modules,
            jobs,
        );
        assert_eq!(next.stdout, b"reused\n");
        assert_eq!(next.status, 0);
        println!("PIPELINE_ADMISSION_ROLLBACK_OK");
    });
}
#[test]
fn nested_job_pipeline_and_fd_scope_inherit_and_cancel_as_one_tree() {
    let (root, user) = fixture();
    let scheduler = Runtime::default();
    let resources = resources(&root, user.uid, scheduler.clone());
    std::thread::scope(|scope| {
        let jobs = JobTable::with_runtime(scope, user.uid, 16, scheduler.clone());
        let _shutdown = Shutdown(jobs.clone());
        let modules = SharedModules::new(&root, &user, &resources);
        let parent = jobs.spawn(&root, &user, spawn_request("fd open /tmp/runtime-owned create; printf abc | wc -c; sh -c 'sleep 3600' & touch /root/runtime-ready; wait %2"), &modules).unwrap();
        await_state(|| root.root().join("root/runtime-ready").exists());
        let rows = jobs.snapshot(user.uid).unwrap();
        assert_eq!(rows.len(), 2);
        let ancestor = rows.iter().find(|row| row.id == parent).unwrap();
        let descendant = rows.iter().find(|row| row.id != parent).unwrap();
        assert_eq!(
            descendant.context.parent,
            ParentTask::Task(ancestor.context.id)
        );
        assert_eq!(descendant.context.session, ancestor.context.session);
        assert_eq!(descendant.context.qos, QosClass::Utility);
        assert!(scheduler.snapshot().unwrap().granted[3] > 0);
        jobs.cancel(user.uid, parent).unwrap();
        assert!(matches!(
            jobs.wait(user.uid, parent, None, None).unwrap(),
            Waited::Finished {
                cancelled: true,
                ..
            }
        ));
        assert_eq!(scheduler.snapshot().unwrap().workers, [0; 5]);
        assert_eq!(scheduler.snapshot().unwrap().queued, 0);
        assert!(!root.root().join("tmp/runtime-owned").exists());
        let mut inspect = SharedModules::new(&root, &user, &resources);
        match inspect.execute(Request {
            creation: Default::default(),
            name: "fd",
            args: &["stat".into(), "0:1".into()],
            stdin: &[],
            cwd: &VirtualPath::root(),
        }) {
            Err(message) => assert!(
                message.contains("closed, stale or belongs to another table"),
                "{message}"
            ),
            Ok(_) => panic!("cancelled task retained its descriptor capability"),
        }
        println!(
            "NESTED_PIPE_FD_CANCEL_OK grants={}",
            scheduler.snapshot().unwrap().granted[3]
        );
    });
}
#[test]
fn owner_switch_retires_one_shared_session_and_invalidates_old_contexts() {
    let (root, user) = fixture();
    let scheduler = Runtime::default();
    let old = scheduler.context(user.uid, QosClass::Interactive).unwrap();
    let resources = resources(&root, user.uid, scheduler.clone());
    std::thread::scope(|scope| {
        let jobs = JobTable::with_runtime(scope, user.uid, 16, scheduler.clone());
        jobs.shutdown().unwrap();
        resources.switch_owner(1000).unwrap();
        jobs.complete_owner_switch(1000).unwrap();
        assert_eq!(scheduler.snapshot().unwrap().session, 2);
        assert!(matches!(old.worker(), Err(RuntimeError::StaleSession)));
        assert!(jobs.snapshot(user.uid).is_err());
        assert!(jobs.snapshot(1000).unwrap().is_empty());
        assert_eq!(
            scheduler
                .context(1000, QosClass::Interactive)
                .unwrap()
                .identity()
                .uid,
            1000
        );
        println!("SESSION_RETIREMENT_OK session=2");
    });
}
#[test]
fn executable_reports_live_qos_and_join_returns_worker_budget() {
    let (root, _) = fixture();
    let config = root.root().with_extension("runtime.env");
    let config_bytes = format!("ELARA_DATA_ROOT={}\n", root.root().display());
    fs::write(&config, &config_bytes).unwrap();
    let mut child = Command::new(env!("CARGO_BIN_EXE_elara-host"))
        .arg(&config)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    writeln!(child.stdin.take().unwrap(), "\nsleep 3600 bg\nsleep 3600 &\njobs\nps\nruntime\nkill %1\nwait %1\nkill 1\nwait 1\nruntime\nexit 0").unwrap();
    let result = child.wait_with_output().unwrap();
    let text = String::from_utf8(result.stdout).unwrap();
    println!("{text}");
    assert_eq!(result.status.code(), Some(0));
    assert!(result.stderr.is_empty());
    for expected in [
        "qos=Utility",
        "Utility 0 1",
        "[1] joined: exited 143",
        "[1] cancelled 130",
        "runtime: cooperative host grants; session=1 workers=1/48",
        "qos=Interactive workers=1",
        "qos=Utility workers=0",
    ] {
        assert!(text.contains(expected), "missing {expected}: {text}");
    }
    assert!(!text.contains("Unknown script command"));
    assert_eq!(fs::read(&config).unwrap(), config_bytes.as_bytes());
}
