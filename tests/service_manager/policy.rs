use super::*;
use crate::task_runtime::policy::{Scheduler, TaskKey};
use crate::user_runtime::{Errno, Exit};
use std::{
    assert, assert_eq, collections::BTreeMap, format, matches, println, string::String, vec::Vec,
};
struct Model {
    clock: u64,
    scheduler: Scheduler,
    keys: BTreeMap<u64, TaskKey>,
    states: BTreeMap<u64, Collection>,
    launched: Vec<Instance>,
    signals: Vec<(u64, bool)>,
    fail: bool,
    owner: Instance,
}
impl Model {
    fn new() -> Self {
        let mut scheduler = Scheduler::new();
        let key = scheduler.spawn(10, None, None).unwrap();
        let owner = Instance {
            pid: 1,
            task: key,
            domain: Domain {
                manager: key,
                service: 255,
                generation: 0,
            },
        };
        Self {
            clock: 0,
            scheduler,
            keys: BTreeMap::from([(1, key)]),
            states: BTreeMap::new(),
            launched: Vec::new(),
            signals: Vec::new(),
            fail: false,
            owner,
        }
    }
    fn exit(&mut self, i: Instance, code: i32) {
        self.states
            .insert(i.pid, Collection::Released(Exit::Code(code)));
    }
}
impl Backend for Model {
    fn now(&self) -> u64 {
        self.clock
    }
    fn identity(&self, pid: u64) -> Result<TaskKey, Errno> {
        self.keys.get(&pid).copied().ok_or(Errno::Permission)
    }
    fn launch(&mut self, _: Instance, domain: Domain, _: &Definition) -> Result<Instance, Errno> {
        if self.fail {
            return Err(Errno::NoMemory);
        }
        let task = self.scheduler.spawn(10, None, None).unwrap();
        let pid = self.launched.len() as u64 + 2;
        let i = Instance { pid, task, domain };
        self.keys.insert(pid, task);
        self.states.insert(pid, Collection::Live);
        self.launched.push(i);
        Ok(i)
    }
    fn collect(&mut self, i: Instance) -> Result<Collection, Errno> {
        Ok(self.states[&i.pid])
    }
    fn signal(&mut self, _: Instance, i: Instance, force: bool) -> Result<(), Errno> {
        self.signals.push((i.pid, force));
        Ok(())
    }
}
fn line(name: &str, kind: &str, restart: &str, after: &str, requires: &str) -> String {
    format!("{name}|/bin/service|{kind}|{}|{restart}|10|5|2|8|3|100|64|10|81920|/|{after}|{requires}|service|MODE=test",if kind=="task"{"completed"}else{"notify"})
}
fn config(lines: &[String]) -> Config {
    Config::parse(lines.join("\n").as_bytes()).unwrap()
}
fn manager(c: Config, b: &Model) -> Manager {
    Manager::new(c, b.owner.pid, b.owner.task)
}
fn start(m: &mut Manager, b: &mut Model) {
    assert_eq!(m.operate(1, Operation::StartAll, b), Outcome::Accepted);
    m.poll(b);
}
fn ready(m: &mut Manager, b: &Model, i: usize) {
    let p = m.records[i].instance.unwrap();
    assert_eq!(m.notify(p.pid, p.domain.generation, b), Outcome::Complete);
}
#[test]
fn config_rejects_duplicate_missing_cycle_and_capacity_before_launch() {
    println!(
        "SERVICE_LAYOUT config={} manager={} record={} control={}",
        core::mem::size_of::<Config>(),
        core::mem::size_of::<Manager>(),
        core::mem::size_of::<Record>(),
        core::mem::size_of::<Control>()
    );
    let one = line("a", "daemon", "never", "-", "-");
    assert_eq!(
        Config::parse(format!("{one}\n{one}").as_bytes()).unwrap_err(),
        ConfigError::Duplicate
    );
    assert_eq!(
        Config::parse(line("a", "daemon", "never", "missing", "-").as_bytes()).unwrap_err(),
        ConfigError::Missing
    );
    assert_eq!(
        Config::parse(
            format!(
                "{}\n{}",
                line("a", "daemon", "never", "b", "-"),
                line("b", "daemon", "never", "a", "-")
            )
            .as_bytes()
        )
        .unwrap_err(),
        ConfigError::Cycle
    );
    let nine = (0..9)
        .map(|i| line(&format!("s{i}"), "daemon", "never", "-", "-"))
        .collect::<Vec<_>>()
        .join("\n");
    assert_eq!(
        Config::parse(nine.as_bytes()).unwrap_err(),
        ConfigError::Capacity
    );
}
#[test]
fn config_bounds_paths_strings_numbers_and_environment() {
    let one = line("a", "daemon", "never", "-", "-");
    for bad in [
        one.replace("/bin/service", "/bin/../service"),
        one.replace("|10|5|", "|0|5|"),
        one.replace("|64|10|", "|129|10|"),
        one.replace("MODE=test", "A=1,A=2"),
        one.replace("MODE=test", "NO_ASSIGNMENT"),
        one.replace("|daemon|notify|", "|daemon|completed|"),
    ] {
        assert!(
            Config::parse(bad.as_bytes()).is_err(),
            "invalid config accepted: {bad}"
        );
    }
    assert_eq!(
        Config::parse(&[b'a'; CONFIG_BYTES + 1]).unwrap_err(),
        ConfigError::Bytes
    );
}
#[test]
fn spawn_is_not_readiness_and_required_dependent_waits() {
    let mut b = Model::new();
    let mut m = manager(
        config(&[
            line("a", "daemon", "never", "-", "-"),
            line("b", "daemon", "never", "-", "a"),
        ]),
        &b,
    );
    start(&mut m, &mut b);
    assert_eq!(b.launched.len(), 1);
    assert_eq!(m.records[0].phase, Phase::Starting);
    ready(&mut m, &b, 0);
    m.poll(&mut b);
    assert_eq!(b.launched.len(), 2);
}
#[test]
fn completed_task_is_ready_only_after_real_successful_reclaim() {
    let mut b = Model::new();
    let mut m = manager(
        config(&[
            line("a", "task", "never", "-", "-"),
            line("b", "daemon", "never", "-", "a"),
        ]),
        &b,
    );
    start(&mut m, &mut b);
    let a = b.launched[0];
    b.states.insert(a.pid, Collection::Exiting(Exit::Code(0)));
    m.poll(&mut b);
    assert_eq!(b.launched.len(), 1);
    b.exit(a, 0);
    m.poll(&mut b);
    assert_eq!(m.records[0].phase, Phase::Completed);
    assert_eq!(b.launched.len(), 2);
}
#[test]
fn notify_rejects_forgery_old_generation_and_deadline() {
    let mut b = Model::new();
    let mut m = manager(config(&[line("a", "daemon", "never", "-", "-")]), &b);
    start(&mut m, &mut b);
    let a = b.launched[0];
    assert_eq!(
        m.notify(1, a.domain.generation, &b),
        Outcome::Rejected(Errno::Permission)
    );
    assert_eq!(
        m.notify(a.pid, a.domain.generation + 1, &b),
        Outcome::Rejected(Errno::Permission)
    );
    b.clock = 10;
    assert_eq!(
        m.notify(a.pid, a.domain.generation, &b),
        Outcome::Rejected(Errno::Permission)
    );
    m.poll(&mut b);
    assert_ne!(m.records[0].phase, Phase::Ready);
}
#[test]
fn foreign_task_key_cannot_ready_or_control_manager() {
    let mut b = Model::new();
    let mut m = manager(config(&[line("a", "daemon", "never", "-", "-")]), &b);
    start(&mut m, &mut b);
    let a = b.launched[0];
    b.keys.insert(a.pid, b.owner.task);
    assert_eq!(m.notify(a.pid, 1, &b), Outcome::Rejected(Errno::Permission));
    assert_eq!(
        m.operate(a.pid, Operation::StopAll, &mut b),
        Outcome::Rejected(Errno::Permission)
    );
}
#[test]
fn stop_is_reverse_dependency_and_waits_for_release() {
    let mut b = Model::new();
    let mut m = manager(
        config(&[
            line("a", "daemon", "never", "-", "-"),
            line("b", "daemon", "never", "a", "-"),
        ]),
        &b,
    );
    start(&mut m, &mut b);
    ready(&mut m, &b, 0);
    m.poll(&mut b);
    ready(&mut m, &b, 1);
    m.poll(&mut b);
    let a = b.launched[0];
    let child = b.launched[1];
    m.operate(1, Operation::StopAll, &mut b);
    assert_eq!(b.signals, [(child.pid, false)]);
    m.poll(&mut b);
    assert_eq!(m.records[0].phase, Phase::Ready);
    b.exit(child, 0);
    m.poll(&mut b);
    assert!(b.signals.contains(&(a.pid, false)));
    assert!(!m.idle());
    b.exit(a, 0);
    m.poll(&mut b);
    assert!(m.idle());
    assert_eq!(m.timers(), 0);
}
#[test]
fn stop_deadline_escalates_once_without_claiming_release() {
    let mut b = Model::new();
    let mut m = manager(config(&[line("a", "daemon", "always", "-", "-")]), &b);
    start(&mut m, &mut b);
    ready(&mut m, &b, 0);
    m.poll(&mut b);
    let a = b.launched[0];
    m.operate(1, Operation::StopAll, &mut b);
    b.clock = 5;
    m.poll(&mut b);
    assert_eq!(b.signals, [(a.pid, false), (a.pid, true)]);
    assert!(!m.idle());
    m.poll(&mut b);
    assert_eq!(b.signals.len(), 2);
    b.exit(a, 9);
    m.poll(&mut b);
    assert!(m.idle());
    assert_eq!(b.launched.len(), 1);
}
#[test]
fn failure_restart_backoff_capped_and_crash_storm_limited() {
    let mut b = Model::new();
    let mut m = manager(config(&[line("a", "daemon", "failure", "-", "-")]), &b);
    start(&mut m, &mut b);
    ready(&mut m, &b, 0);
    m.poll(&mut b);
    for delay in [2, 4, 8] {
        let a = m.records[0].instance.unwrap();
        b.exit(a, 1);
        m.poll(&mut b);
        assert_eq!(m.records[0].phase, Phase::Backoff);
        assert_eq!(m.records[0].deadline, b.clock + delay);
        b.clock += delay;
        m.poll(&mut b);
        ready(&mut m, &b, 0);
        m.poll(&mut b);
    }
    let a = m.records[0].instance.unwrap();
    b.exit(a, 1);
    m.poll(&mut b);
    assert_eq!(m.records[0].failure, Failure::Storm);
    assert_eq!(m.records[0].restarts, 3);
    assert_eq!(m.timers(), 0);
}
#[test]
fn successful_exit_obeys_never_failure_and_always() {
    for (policy, restarts) in [("never", false), ("failure", false), ("always", true)] {
        let mut b = Model::new();
        let mut m = manager(config(&[line("a", "daemon", policy, "-", "-")]), &b);
        start(&mut m, &mut b);
        ready(&mut m, &b, 0);
        m.poll(&mut b);
        b.exit(b.launched[0], 0);
        m.poll(&mut b);
        assert_eq!(m.records[0].phase == Phase::Backoff, restarts);
    }
}
#[test]
fn manual_stop_cancels_backoff_and_old_due_event() {
    let mut b = Model::new();
    let mut m = manager(config(&[line("a", "daemon", "always", "-", "-")]), &b);
    start(&mut m, &mut b);
    ready(&mut m, &b, 0);
    m.poll(&mut b);
    let old = b.launched[0];
    b.exit(old, 1);
    m.poll(&mut b);
    assert_eq!(m.timers(), 1);
    m.operate(1, Operation::StopAll, &mut b);
    b.clock = 100;
    m.poll(&mut b);
    assert_eq!(m.timers(), 0);
    assert_eq!(b.launched.len(), 1);
    assert_eq!(
        m.notify(old.pid, old.domain.generation, &b),
        Outcome::Rejected(Errno::Permission)
    );
}
#[test]
fn launch_failure_rolls_back_only_current_transaction() {
    let mut b = Model::new();
    let mut m = manager(
        config(&[
            line("a", "daemon", "never", "-", "-"),
            line("b", "daemon", "never", "a", "-"),
        ]),
        &b,
    );
    m.operate(1, Operation::Start(0), &mut b);
    m.poll(&mut b);
    ready(&mut m, &b, 0);
    m.poll(&mut b);
    b.fail = true;
    m.operate(1, Operation::Start(1), &mut b);
    m.poll(&mut b);
    assert_eq!(m.records[0].phase, Phase::Ready);
    assert!(b.signals.is_empty());
    assert_eq!(m.records[1].failure, Failure::Launch(Errno::NoMemory));
}
#[test]
fn start_timeout_then_late_ready_is_rejected_and_reclaimed() {
    let mut b = Model::new();
    let mut m = manager(config(&[line("a", "daemon", "always", "-", "-")]), &b);
    start(&mut m, &mut b);
    let a = b.launched[0];
    b.clock = 10;
    m.poll(&mut b);
    assert_eq!(m.records[0].failure, Failure::StartTimeout);
    assert_eq!(m.notify(a.pid, 1, &b), Outcome::Rejected(Errno::Permission));
    b.exit(a, 0);
    m.poll(&mut b);
    assert_eq!(b.launched.len(), 1);
    assert_eq!(m.timers(), 0);
}
#[test]
fn after_only_failure_does_not_revoke_ready_peer_but_requires_does() {
    for required in [false, true] {
        let mut b = Model::new();
        let mut m = manager(
            config(&[
                line("a", "daemon", "never", "-", "-"),
                line(
                    "b",
                    "daemon",
                    "never",
                    if required { "-" } else { "a" },
                    if required { "a" } else { "-" },
                ),
            ]),
            &b,
        );
        start(&mut m, &mut b);
        ready(&mut m, &b, 0);
        m.poll(&mut b);
        ready(&mut m, &b, 1);
        m.poll(&mut b);
        b.exit(b.launched[0], 1);
        m.poll(&mut b);
        assert_eq!(m.records[1].phase == Phase::Stopping, required);
    }
}
#[test]
fn repeated_start_and_stop_have_explicit_outcomes() {
    let mut b = Model::new();
    let mut m = manager(config(&[line("a", "daemon", "never", "-", "-")]), &b);
    start(&mut m, &mut b);
    assert_eq!(
        m.operate(1, Operation::StartAll, &mut b),
        Outcome::Rejected(Errno::Busy)
    );
    ready(&mut m, &b, 0);
    m.poll(&mut b);
    assert_eq!(
        m.operate(1, Operation::StartAll, &mut b),
        Outcome::Unchanged
    );
    assert!(matches!(
        m.operate(1, Operation::Stop(100), &mut b),
        Outcome::Rejected(Errno::NotFound)
    ));
}
#[test]
fn time_overflow_fails_before_spawning() {
    let mut b = Model::new();
    b.clock = u64::MAX - 1;
    let mut m = manager(config(&[line("a", "daemon", "never", "-", "-")]), &b);
    start(&mut m, &mut b);
    assert!(b.launched.is_empty());
    assert_eq!(m.records[0].failure, Failure::Clock);
    assert_eq!(m.timers(), 0);
}
#[test]
fn failed_start_with_live_descendants_cannot_become_an_automatic_restart() {
    let mut b = Model::new();
    let mut m = manager(config(&[line("a", "daemon", "always", "-", "-")]), &b);
    start(&mut m, &mut b);
    let instance = b.launched[0];
    b.states
        .insert(instance.pid, Collection::Exiting(Exit::Code(1)));
    m.poll(&mut b);
    assert_eq!(m.records[0].phase, Phase::Stopping);
    b.exit(instance, 1);
    m.poll(&mut b);
    assert_eq!(m.records[0].phase, Phase::Failed);
    assert_eq!(m.records[0].restarts, 0);
    assert!(m.idle());
}
#[test]
fn restart_provider_restarts_active_dependents_but_does_not_start_dormant_peers() {
    let mut b = Model::new();
    let mut m = manager(
        config(&[
            line("a", "daemon", "never", "-", "-"),
            line("b", "daemon", "never", "-", "a"),
            line("c", "daemon", "never", "-", "a"),
        ]),
        &b,
    );
    m.operate(1, Operation::Start(1), &mut b);
    m.poll(&mut b);
    ready(&mut m, &b, 0);
    m.poll(&mut b);
    ready(&mut m, &b, 1);
    m.poll(&mut b);
    let a = b.launched[0];
    let child = b.launched[1];
    m.operate(1, Operation::Restart(0), &mut b);
    m.poll(&mut b);
    assert!(m.records[1].desired);
    b.exit(child, 0);
    m.poll(&mut b);
    assert!(b.signals.contains(&(a.pid, false)));
    b.exit(a, 0);
    m.poll(&mut b);
    b.clock = 2;
    m.poll(&mut b);
    ready(&mut m, &b, 0);
    m.poll(&mut b);
    ready(&mut m, &b, 1);
    m.poll(&mut b);
    assert_eq!(b.launched.len(), 4);
    assert_eq!(m.records[2].instance, None);
    assert!(!m.records[2].desired);
}
#[test]
fn owner_loss_cancels_backoff_and_drains_every_domain() {
    let mut b = Model::new();
    let mut m = manager(config(&[line("a", "daemon", "always", "-", "-")]), &b);
    start(&mut m, &mut b);
    ready(&mut m, &b, 0);
    m.poll(&mut b);
    let a = b.launched[0];
    b.keys.remove(&1);
    m.poll(&mut b);
    b.clock = 5;
    m.poll(&mut b);
    assert_eq!(b.signals, [(a.pid, false), (a.pid, true)]);
    b.exit(a, 9);
    m.poll(&mut b);
    assert!(m.idle());
    assert_eq!(m.timers(), 0);
}
#[test]
fn readiness_commits_start_even_when_exit_precedes_next_poll() {
    let mut b = Model::new();
    let mut m = manager(config(&[line("a", "daemon", "never", "-", "-")]), &b);
    start(&mut m, &mut b);
    ready(&mut m, &b, 0);
    b.exit(b.launched[0], 7);
    m.poll(&mut b);
    assert_eq!(m.records[0].phase, Phase::Failed);
    assert_eq!(m.operate(1, Operation::Start(0), &mut b), Outcome::Accepted);
}
#[test]
fn owner_loss_cancels_a_pending_restart_immediately() {
    let mut b = Model::new();
    let mut m = manager(config(&[line("a", "daemon", "always", "-", "-")]), &b);
    start(&mut m, &mut b);
    ready(&mut m, &b, 0);
    b.exit(b.launched[0], 9);
    m.poll(&mut b);
    assert_eq!(m.records[0].phase, Phase::Backoff);
    b.keys.remove(&1);
    assert_eq!(m.poll(&mut b), Outcome::Complete);
    assert!(m.idle());
    assert_eq!(m.timers(), 0);
    assert_eq!(m.records[0].stop, StopCause::OwnerLost);
}
