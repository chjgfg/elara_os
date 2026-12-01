//! Deterministic cancellation at the real module/worker boundary.
use crate::support::fixture;
use elara_os::filesystem::DataRoot;
use elara_os::script::{
    control::Worker,
    jobs::{JobTable, Spawn, Waited},
    modules::{Dispatch, ModuleCommands, ModuleFork, Request, StreamDispatch, StreamRequest},
    parser,
    runtime::{Budget, Report},
    streaming::Strategy,
    Context,
};
use elara_os::users::Account;
use elara_os::virtual_path::VirtualPath;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::{assert, assert_eq, format, matches, panic};

#[derive(Clone)]
struct CheckpointModule {
    outcome: ModuleOutcome,
    entered: Arc<AtomicUsize>,
}

#[derive(Clone, Copy)]
enum ModuleOutcome {
    Cancel,
    RequestOnly,
    Fail,
}

impl ModuleCommands for CheckpointModule {
    fn execute_stream_as(
        &mut self,
        _: &Account,
        request: StreamRequest<'_>,
    ) -> Result<StreamDispatch, String> {
        assert_eq!(request.name, "cancel-point");
        self.entered.fetch_add(1, Ordering::SeqCst);
        if !matches!(self.outcome, ModuleOutcome::Fail) {
            let worker = request.worker.expect("job must pass its actual worker");
            worker.control().cancel().unwrap();
            if matches!(self.outcome, ModuleOutcome::Cancel) {
                return Err(worker.checkpoint().unwrap_err().to_string());
            }
        }
        Err("sentinel module failure".into())
    }

    fn execute(&mut self, _: Request<'_>) -> Result<Dispatch, String> {
        panic!("streaming module must not be replayed through buffered dispatch");
    }

    fn fork<'a>(&self, _: &'a DataRoot, _: &Account, _: Worker) -> Result<ModuleFork<'a>, String> {
        Ok(ModuleFork::Ready(Box::new(self.clone())))
    }
}

fn run(source: &str, outcome: ModuleOutcome) -> Report {
    let (root, user) = fixture();
    let cancel = matches!(outcome, ModuleOutcome::Cancel);
    let entered = Arc::new(AtomicUsize::new(0));
    let modules = CheckpointModule {
        outcome,
        entered: entered.clone(),
    };
    std::thread::scope(|scope| {
        let jobs = JobTable::new(scope, user.uid, 1);
        let id = jobs
            .spawn(
                &root,
                &user,
                Spawn {
                    context: Context::new(VirtualPath::root()),
                    program: parser::parse(source).unwrap(),
                    label: "cancellation-diagnostic".into(),
                    budget: Arc::new(Budget::new()),
                },
                &modules,
            )
            .unwrap();
        let Waited::Finished { report, cancelled } = jobs.wait(user.uid, id, None, None).unwrap()
        else {
            panic!("job panicked");
        };
        assert_eq!(entered.load(Ordering::SeqCst), 1, "{source}");
        assert_eq!(cancelled, cancel, "{report:?}");
        assert_eq!(report.status, if cancel { 130 } else { 1 }, "{report:?}");
        assert!(!root.root().join("root/forbidden-tail").exists());
        assert!(jobs.snapshot(user.uid).unwrap().is_empty());
        jobs.shutdown().unwrap();
        report
    })
}

fn assert_silent(source: &str) -> Report {
    let source = format!("{source}; touch /root/forbidden-tail");
    let report = run(&source, ModuleOutcome::Cancel);
    assert!(report.stderr.is_empty(), "{source}: {report:?}");
    report
}

#[test]
fn command_cancellation_is_silent_and_stops_the_tail() {
    assert_silent("cancel-point");
}

#[test]
fn cancellation_during_prefix_expansion_is_silent() {
    assert_silent("X=$(cancel-point) Y=${missing?required}");
}

#[test]
fn nested_sh_and_source_cancellation_do_not_append_status_diagnostics() {
    assert_silent("sh -c 'source -c \"cancel-point\"'");
}

#[test]
fn interpreter_pipeline_cancellation_is_silent() {
    let report = assert_silent("cancel-point | wc -c");
    assert!(report
        .pipelines
        .iter()
        .any(|trace| matches!(trace.strategy, Strategy::Streaming { .. })));
}

#[test]
fn cancellation_inside_exit_trap_is_not_invalid_control_flow() {
    let report = run("trap cancel-point EXIT; true", ModuleOutcome::Cancel);
    assert!(report.stderr.is_empty(), "{report:?}");
}

#[test]
fn cancellation_preserves_already_delivered_stderr_and_real_errors() {
    let report = run(
        "printf 'before\n' >&2; printf %q; cancel-point; touch /root/forbidden-tail",
        ModuleOutcome::Cancel,
    );
    assert_eq!(
        report.stderr,
        b"before\nError: printf supports only %s, %d and %%\n"
    );
}

#[test]
fn ordinary_module_failure_still_reports_its_diagnostic() {
    let report = run("cancel-point", ModuleOutcome::Fail);
    assert_eq!(report.stderr, b"Error: sentinel module failure\n");
}

#[test]
fn unobserved_cancel_request_does_not_hide_a_real_failure() {
    let report = run("cancel-point", ModuleOutcome::RequestOnly);
    assert_eq!(report.stderr, b"Error: sentinel module failure\n");
}

#[test]
fn explicit_exit_130_is_distinct_from_observed_cancellation() {
    let report = crate::support::execute("sh -c 'exit 130'");
    assert_eq!(report.status, 130);
    assert_eq!(report.stderr, b"Script exited with status 130.\n");
}
