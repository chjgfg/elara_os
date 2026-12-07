use super::*;
use std::{collections::BTreeMap, string::String};
#[path = "dload_tests.rs"]
mod dload_tests;
#[path = "exec_tests.rs"]
mod exec_tests;
struct Files {
    key: ServiceKey,
    data: Vec<u8>,
    image: Vec<u8>,
    objects: BTreeMap<u64, (usize, usize)>,
    actors: Vec<u64>,
    next: u64,
    opens: usize,
    loads: usize,
    fail_retain: bool,
    denied: bool,
}
impl Files {
    fn new(pid: Pid) -> Self {
        Self {
            key: ServiceKey::new().unwrap(),
            data: b"data".to_vec(),
            image: elf(),
            objects: BTreeMap::new(),
            actors: vec![pid.raw()],
            next: 1,
            opens: 0,
            loads: 0,
            fail_retain: false,
            denied: false,
        }
    }
}
impl FileServices for Files {
    fn key(&self) -> &ServiceKey {
        &self.key
    }
    fn open(&mut self, pid: Pid, path: &str, _: OpenOptions) -> Result<u64, Errno> {
        if !self.actors.contains(&pid.raw()) || self.denied {
            return Err(Errno::Permission);
        }
        assert_eq!(path, "/home/data");
        self.opens += 1;
        let n = self.next;
        self.next += 1;
        self.objects.insert(n, (0, 1));
        Ok(n)
    }
    fn retain(&mut self, object: u64) -> Result<(), Errno> {
        if self.fail_retain {
            return Err(Errno::Io);
        }
        self.objects.get_mut(&object).unwrap().1 += 1;
        Ok(())
    }
    fn close(&mut self, object: u64) {
        let h = self.objects.get_mut(&object).expect("owned reference");
        h.1 -= 1;
        if h.1 == 0 {
            self.objects.remove(&object);
        }
    }
    fn seek(&mut self, object: u64, offset: i64, whence: u64) -> Result<u64, Errno> {
        let h = self.objects.get_mut(&object).ok_or(Errno::BadHandle)?;
        let base = match whence {
            0 => 0,
            1 => h.0,
            2 => self.data.len(),
            _ => return Err(Errno::Invalid),
        };
        h.0 = usize::try_from((base as i64).checked_add(offset).ok_or(Errno::Invalid)?)
            .map_err(|_| Errno::Invalid)?;
        Ok(h.0 as u64)
    }
    fn length(&mut self, _: u64) -> Result<u64, Errno> {
        Ok(self.data.len() as u64)
    }
    fn truncate(&mut self, _: u64, n: u64) -> Result<(), Errno> {
        self.data.resize(n as usize, 0);
        Ok(())
    }
    fn sync(&mut self, _: u64) -> Result<(), Errno> {
        Ok(())
    }
    fn executable(&mut self, pid: Pid, path: &str, limit: usize) -> Result<&[u8], Errno> {
        self.loads += 1;
        if !self.actors.contains(&pid.raw()) || self.denied {
            return Err(Errno::Permission);
        }
        if path != "/bin/prog" {
            return Err(Errno::NotFound);
        }
        if self.image.len() > limit {
            return Err(Errno::TooBig);
        }
        Ok(&self.image)
    }
    fn inherit(&mut self, parent: Pid, child: Pid) -> Result<(), Errno> {
        if !self.actors.contains(&parent.raw()) {
            return Err(Errno::Permission);
        }
        self.actors.push(child.raw());
        Ok(())
    }
    fn forget(&mut self, pid: Pid) {
        self.actors.retain(|id| *id != pid.raw());
    }
}
impl DeviceIo for Files {
    fn files(&mut self) -> Option<&mut dyn FileServices> {
        Some(self)
    }
    fn read(&mut self, id: u64, out: &mut [u8]) -> IoResult {
        let h = self.objects.get_mut(&id).unwrap();
        let n = out.len().min(self.data.len().saturating_sub(h.0));
        out[..n].copy_from_slice(&self.data[h.0..h.0 + n]);
        h.0 += n;
        IoResult::Complete(n)
    }
    fn write(&mut self, id: u64, data: &[u8]) -> IoResult {
        let h = self.objects.get_mut(&id).unwrap();
        self.data.resize(self.data.len().max(h.0 + data.len()), 0);
        self.data[h.0..h.0 + data.len()].copy_from_slice(data);
        h.0 += data.len();
        IoResult::Complete(data.len())
    }
}
fn invoke(r: &mut TestRuntime, f: &mut impl DeviceIo, n: u64, args: [u64; 3]) -> SysResult {
    r.syscall(Call { number: n, args }, f)
}
fn path(r: &mut TestRuntime, p: Boot, bytes: &[u8]) -> u64 {
    let at = STACK_BASE;
    r.memory.write(p.space, at, bytes).unwrap();
    at
}
fn open(r: &mut TestRuntime, p: Boot, f: &mut impl DeviceIo, flags: u64) -> u64 {
    let at = path(r, p, b"/home/data");
    let n = invoke(r, f, 11, [at, 10, flags]).abi();
    assert!(n > 0, "open errno {n}");
    n as u64
}
#[test]
fn path_open_dup_position_close_and_exit_release_exact_references() {
    let mut r = runtime();
    let p = r.spawn(&elf(), Spawn::default()).unwrap();
    r.dispatch().unwrap();
    let mut f = Files::new(p.pid);
    let fd = open(&mut r, p, &mut f, OPEN_READ | OPEN_WRITE);
    let dup = invoke(&mut r, &mut f, 16, [fd, 0, 0]).abi() as u64;
    assert_ne!(fd, dup);
    assert_eq!(f.objects.len(), 1);
    assert_eq!(f.objects.values().next().unwrap().1, 2);
    assert_eq!(
        invoke(&mut r, &mut f, 0, [fd, STACK_BASE + 256, 2]).abi(),
        2
    );
    assert_eq!(
        invoke(&mut r, &mut f, 0, [dup, STACK_BASE + 258, 2]).abi(),
        2
    );
    let mut data = [0; 4];
    r.read_user(p.pid, STACK_BASE + 256, &mut data).unwrap();
    assert_eq!(&data, b"data");
    assert_eq!(invoke(&mut r, &mut f, 12, [dup, 1, 0]).abi(), 1);
    r.memory.write(p.space, STACK_BASE + 256, b"X").unwrap();
    assert_eq!(
        invoke(&mut r, &mut f, 1, [fd, STACK_BASE + 256, 1]).abi(),
        1
    );
    assert_eq!(f.data, b"dXta");
    assert_eq!(invoke(&mut r, &mut f, 13, [fd, 0, 0]).abi(), 4);
    assert_eq!(invoke(&mut r, &mut f, 14, [fd, 3, 0]).abi(), 0);
    assert_eq!(f.data, b"dXt");
    assert_eq!(invoke(&mut r, &mut f, 15, [fd, 0, 0]).abi(), 0);
    assert_eq!(invoke(&mut r, &mut f, 8, [fd, 0, 0]).abi(), 0);
    assert_eq!(f.objects.len(), 1);
    assert_eq!(
        invoke(&mut r, &mut f, 0, [fd, STACK_BASE, 1]),
        SysResult::Error(Errno::BadHandle)
    );
    assert_eq!(invoke(&mut r, &mut f, 2, [0, 0, 0]), SysResult::Exited);
    assert!(f.objects.is_empty());
    r.dispatch().unwrap();
    assert_eq!(r.stats().physical.free, 128);
}
#[test]
fn invalid_paths_bad_pointers_full_tables_and_denials_have_no_open_side_effect() {
    let mut r = runtime();
    let p = r.spawn(&elf(), Spawn::default()).unwrap();
    r.dispatch().unwrap();
    let mut f = Files::new(p.pid);
    for name in [
        "relative",
        "/home/../data",
        "/home//data",
        "/home/./data",
        "/home/data\0",
        "/home\\data",
    ] {
        let at = path(&mut r, p, name.as_bytes());
        assert_eq!(
            invoke(&mut r, &mut f, 11, [at, name.len() as u64, 1]),
            SysResult::Error(Errno::Invalid)
        );
    }
    assert_eq!(
        invoke(&mut r, &mut f, 11, [0x1000, 10, 1]),
        SysResult::Error(Errno::Fault)
    );
    assert_eq!(f.opens, 0);
    f.denied = true;
    let at = path(&mut r, p, b"/home/data");
    assert_eq!(
        invoke(&mut r, &mut f, 11, [at, 10, 1]),
        SysResult::Error(Errno::Permission)
    );
    assert_eq!(f.opens, 0);
    f.denied = false;
    for _ in 0..8 {
        open(&mut r, p, &mut f, 3);
    }
    assert_eq!(
        invoke(
            &mut r,
            &mut f,
            11,
            [at, 10, OPEN_WRITE | OPEN_CREATE | OPEN_TRUNCATE]
        ),
        SysResult::Error(Errno::TooManyFiles)
    );
    assert_eq!(f.opens, 8);
}
#[test]
fn path_spawn_inherits_only_explicit_capabilities_and_wait_releases_child() {
    let mut r = runtime();
    let p = r.spawn(&elf(), Spawn::default()).unwrap();
    r.dispatch().unwrap();
    let mut f = Files::new(p.pid);
    let fd = open(&mut r, p, &mut f, 3);
    r.tick().unwrap();
    let child = r
        .spawn_path(
            p.pid,
            "/bin/prog",
            &[b"prog", b"one"],
            &[b"K=V"],
            &[fd],
            &mut f,
        )
        .unwrap();
    assert_eq!(r.process(child.pid).unwrap().parent, Some(p.pid));
    assert_eq!(f.objects.values().next().unwrap().1, 2);
    r.wait(p.pid, child.pid).unwrap();
    assert_eq!(r.dispatch().unwrap().unwrap().pid, child.pid);
    assert_eq!(invoke(&mut r, &mut f, 0, [fd, STACK_BASE, 1]).abi(), 1);
    invoke(&mut r, &mut f, 2, [23, 0, 0]);
    let next = r.dispatch().unwrap().unwrap();
    assert_eq!(next.pid, p.pid);
    assert_eq!(next.resume, Some(23));
    assert_eq!(f.objects.values().next().unwrap().1, 1);
    assert!(!f.actors.contains(&child.pid.raw()));
    invoke(&mut r, &mut f, 2, [0, 0, 0]);
    assert!(f.objects.is_empty());
}
#[test]
fn path_spawn_retain_failure_rolls_back_pages_task_actor_and_all_descriptors() {
    let mut r = runtime();
    let p = r.spawn(&elf(), Spawn::default()).unwrap();
    r.dispatch().unwrap();
    let mut f = Files::new(p.pid);
    let fd = open(&mut r, p, &mut f, 3);
    r.tick().unwrap();
    let before = r.stats();
    f.fail_retain = true;
    assert_eq!(
        r.spawn_path(p.pid, "/bin/prog", &[], &[], &[fd], &mut f)
            .unwrap_err(),
        Errno::Io
    );
    assert_eq!(r.stats(), before);
    assert_eq!(r.current(), Some(p.pid));
    assert_eq!(f.actors, vec![p.pid.raw()]);
    assert_eq!(f.objects.values().next().unwrap().1, 1);
}
#[test]
fn executable_authorization_and_budget_precede_load_and_preserve_parent() {
    let mut r = runtime();
    let p = r.spawn(&elf(), Spawn::default()).unwrap();
    r.dispatch().unwrap();
    let mut f = Files::new(p.pid);
    f.denied = true;
    let before = r.stats();
    assert_eq!(
        r.spawn_path(p.pid, "/bin/prog", &[], &[], &[], &mut f)
            .unwrap_err(),
        Errno::Permission
    );
    assert_eq!(r.stats(), before);
    assert_eq!(f.loads, 1);
    f.denied = false;
    assert_eq!(
        r.spawn_path(p.pid, "/bin/prog", &[], &[], &[], &mut f)
            .unwrap_err(),
        Errno::Again
    );
    assert_eq!(f.loads, 1);
    assert_eq!(r.io_totals(), (EXEC_SET_BYTES as u64, 0));
}
#[test]
fn exec_commit_preserves_pid_task_budgets_and_closes_only_cloexec_handles() {
    let mut r = runtime();
    let p = r.spawn(&elf(), Spawn::default()).unwrap();
    r.grant_diagnostics(p.pid, DIAG_LOG | DIAG_OWN).unwrap();
    let old_image = r.diagnostic_image(p.pid).unwrap();
    r.dispatch().unwrap();
    r.set_tls(p.pid, STACK_BASE).unwrap();
    let mut f = Files::new(p.pid);
    let keep = open(&mut r, p, &mut f, 3);
    let close = open(&mut r, p, &mut f, 3 | OPEN_CLOEXEC);
    r.tick().unwrap();
    f.image[0] = 0;
    let before = r.stats();
    assert_eq!(
        r.exec_path(p.pid, "/bin/prog", &[], &[], &mut f)
            .unwrap_err(),
        Errno::Invalid
    );
    assert_eq!(r.stats(), before);
    assert_eq!(r.diagnostic_image(p.pid).unwrap(), old_image);
    assert_eq!(f.objects.len(), 2);
    f.image = elf();
    f.image[4100] ^= 1;
    let new_image = super::super::image_identity::sha256(&f.image);
    r.tick().unwrap();
    let new = r
        .exec_path(p.pid, "/bin/prog", &[b"replacement"], &[], &mut f)
        .unwrap();
    let ExecOutcome::Replaced(new) = new else {
        panic!("single-context exec deferred")
    };
    assert_eq!(new.pid, p.pid);
    assert_eq!(new.task, p.task);
    assert_ne!(old_image, new_image);
    assert_eq!(r.diagnostic_image(p.pid).unwrap(), new_image);
    assert_eq!(r.process(p.pid).unwrap().diagnostics, DIAG_LOG | DIAG_OWN);
    assert_eq!(new.tls, 0, "exec retained old TLS pointer");
    assert_ne!(new.space, p.space);
    assert_eq!(r.current(), Some(p.pid));
    assert_eq!(r.stats().spaces, 1);
    assert_eq!(f.objects.len(), 1);
    assert_eq!(
        invoke(&mut r, &mut f, 0, [close, STACK_BASE, 1]),
        SysResult::Error(Errno::BadHandle)
    );
    r.tick().unwrap();
    assert_eq!(invoke(&mut r, &mut f, 0, [keep, STACK_BASE, 1]).abi(), 1);
    invoke(&mut r, &mut f, 2, [0, 0, 0]);
    r.dispatch().unwrap();
    assert_eq!(r.stats().physical.free, 128);
    assert!(f.objects.is_empty());
    assert!(f.actors.is_empty());
}
#[test]
fn foreign_service_cannot_receive_io_or_retired_resource_references() {
    let mut r = runtime();
    let p = r.spawn(&elf(), Spawn::default()).unwrap();
    r.dispatch().unwrap();
    let mut a = Files::new(p.pid);
    let mut b = Files::new(p.pid);
    let fd = open(&mut r, p, &mut a, 3);
    // A foreign service may have the same numeric object IDs. The instance
    // gate must reject it before either reading or retiring those references.
    b.objects = a.objects.clone();
    let untouched = b.objects.clone();
    assert_eq!(
        invoke(&mut r, &mut b, 0, [fd, STACK_BASE, 1]),
        SysResult::Error(Errno::Permission)
    );
    r.exit(p.pid, Exit::Code(0)).unwrap();
    assert_eq!(r.flush_io(&mut b), Err(Errno::Permission));
    assert_eq!(a.objects.len(), 1);
    assert_eq!(b.objects, untouched);
    r.flush_io(&mut a).unwrap();
    assert!(a.objects.is_empty());
    assert!(a.actors.is_empty());
}
#[test]
fn exec_refuses_remote_active_old_cr3_and_rolls_back_staged_image() {
    let mut r = runtime();
    let p = r.spawn(&elf(), Spawn::default()).unwrap();
    r.dispatch().unwrap();
    let mut f = Files::new(p.pid);
    let before = r.stats();
    r.memory.backend().remote.set(Some(p.space));
    assert_eq!(
        r.exec_path(p.pid, "/bin/prog", &[], &[], &mut f)
            .unwrap_err(),
        Errno::Invalid
    );
    assert_eq!(r.stats(), before);
    assert_eq!(r.process(p.pid).unwrap().space, p.space);
    assert_eq!(f.actors, vec![p.pid.raw()]);
    assert_eq!(r.current(), Some(p.pid));
    r.memory.backend().remote.set(None);
    r.tick().unwrap();
    assert!(r.exec_path(p.pid, "/bin/prog", &[], &[], &mut f).is_ok());
}
#[test]
fn fork_cow_preserves_parent_bytes_and_shared_descriptor_offsets() {
    let mut r = runtime();
    let p = r.spawn(&elf(), Spawn::default()).unwrap();
    r.dispatch().unwrap();
    let mut f = Files::new(p.pid);
    let fd = open(&mut r, p, &mut f, 3);
    r.memory
        .write(p.space, STACK_BASE + 512, b"parent")
        .unwrap();
    let child = r.fork(p.pid, &mut f).unwrap();
    r.memory
        .write(child.space, STACK_BASE + 512, b"child!")
        .unwrap();
    let mut bytes = [0; 6];
    r.read_user(p.pid, STACK_BASE + 512, &mut bytes).unwrap();
    assert_eq!(&bytes, b"parent");
    assert_eq!(f.objects.values().next().unwrap().1, 2);
    r.wait(p.pid, child.pid).unwrap();
    assert_eq!(r.dispatch().unwrap().unwrap().pid, child.pid);
    assert_eq!(invoke(&mut r, &mut f, 0, [fd, STACK_BASE, 2]).abi(), 2);
    invoke(&mut r, &mut f, 2, [0, 0, 0]);
    r.dispatch().unwrap();
    assert_eq!(invoke(&mut r, &mut f, 0, [fd, STACK_BASE, 2]).abi(), 2);
    let mut data = [0; 2];
    r.read_user(p.pid, STACK_BASE, &mut data).unwrap();
    assert_eq!(&data, b"ta");
    invoke(&mut r, &mut f, 2, [0, 0, 0]);
    r.dispatch().unwrap();
    assert_eq!(r.stats().physical.free, 128);
    assert!(f.objects.is_empty());
    assert!(f.actors.is_empty());
}
#[test]
fn fork_reference_failure_preserves_parent_and_reclaims_child_cow_aliases() {
    let mut r = runtime();
    let p = r.spawn(&elf(), Spawn::default()).unwrap();
    r.dispatch().unwrap();
    let mut f = Files::new(p.pid);
    open(&mut r, p, &mut f, 3);
    let before = r.stats();
    f.fail_retain = true;
    assert_eq!(r.fork(p.pid, &mut f).unwrap_err(), Errno::Io);
    assert!(
        r.memory
            .backend()
            .maps
            .get(&(p.space.slot(), STACK_BASE))
            .unwrap()
            .1
            .write,
        "failed service retain changed parent COW permissions"
    );
    assert_eq!(r.stats(), before);
    assert_eq!(f.actors, vec![p.pid.raw()]);
    assert_eq!(f.objects.values().next().unwrap().1, 1);
    r.memory.write(p.space, STACK_BASE, b"live").unwrap();
}
#[test]
fn two_cpu_dispatch_never_selects_the_same_process_and_remote_stop_defers_reclaim() {
    let mut r = runtime();
    let a = r.spawn(&elf(), Spawn::default()).unwrap();
    let b = r
        .spawn(
            &elf(),
            Spawn {
                parent: Some(a.pid),
                ..Spawn::default()
            },
        )
        .unwrap();
    assert_eq!(r.dispatch_on(0).unwrap().unwrap().pid, a.pid);
    assert_eq!(r.dispatch_on(1).unwrap().unwrap().pid, b.pid);
    assert_eq!(r.current_on(0), Some(a.pid));
    assert_eq!(r.current_on(1), Some(b.pid));
    r.memory.backend().remote.set(Some(b.space));
    r.exit(b.pid, Exit::Code(17)).unwrap();
    assert_eq!(r.wait(a.pid, b.pid), Ok(Wait::Pending));
    let before = r.stats();
    assert!(r.dispatch_on(0).unwrap().is_none());
    assert_eq!(r.stats(), before);
    assert_eq!(
        r.state(b.pid),
        Ok(ProcessState::Zombie {
            exit: Exit::Code(17),
            released: false
        })
    );
    r.memory.backend().remote.set(None);
    assert_eq!(r.dispatch_on(1).unwrap().unwrap().pid, a.pid);
    assert_eq!(r.stats().spaces, 1);
    assert!(r.lookup(b.pid.raw()).is_err());
    // The parent's complete machine context may migrate only after CPU 0 detached.
    assert_eq!(r.current_on(0), None);
    assert_eq!(r.current_on(1), Some(a.pid));
    r.exit(a.pid, Exit::Code(0)).unwrap();
    r.dispatch_on(1).unwrap();
    assert_eq!(r.stats().physical.free, 128);
}
#[test]
fn multicore_stopped_proof_requires_every_cpu_to_detach() {
    use crate::task_runtime::policy::{Dispatch, ScheduleError, Scheduler, StopReason};
    let mut s = Scheduler::new();
    let a = s.spawn(10, None, None).unwrap();
    let b = s.spawn(10, None, None).unwrap();
    assert_eq!(s.dispatch_on(0).unwrap(), Dispatch::Run(a));
    assert_eq!(s.dispatch_on(1).unwrap(), Dispatch::Run(b));
    s.stop(b, StopReason::Cancelled).unwrap();
    assert!(s.stopped(b).is_err());
    s.dispatch_on(0).unwrap();
    assert!(s.stopped(b).is_err());
    s.detach(1).unwrap();
    assert!(s.stopped(b).is_ok());
    assert_eq!(s.dispatch_on(16), Err(ScheduleError::Invalid));
}
#[test]
fn exec_exchange_rejects_remote_active_space_before_mutating_either_owner() {
    let mut r = runtime();
    let old = r.spawn(&elf(), Spawn::default()).unwrap();
    let staged = r.spawn(&elf(), Spawn::default()).unwrap();
    r.scheduler
        .stop(
            staged.task,
            crate::task_runtime::policy::StopReason::Cancelled,
        )
        .unwrap();
    let proof = r.scheduler.stopped(staged.task).unwrap();
    r.memory.backend().remote.set(Some(old.space));
    let before = r.stats();
    assert_eq!(
        r.memory.replace_image(old.space, &proof),
        Err(VmError::Active)
    );
    assert_eq!(r.stats(), before);
    r.memory.backend().remote.set(None);
    r.memory.destroy(proof).unwrap();
    assert!(
        r.memory.usage(old.space).is_ok(),
        "old owner changed on rejected exec"
    );
}
#[test]
fn oom_stops_remote_victim_without_freeing_selected_or_unacknowledged_cr3_and_retries_after_detach()
{
    let mut r = runtime();
    let high = r
        .spawn(
            &elf(),
            Spawn {
                priority: 1,
                ..Spawn::default()
            },
        )
        .unwrap();
    let low = r
        .spawn(
            &elf(),
            Spawn {
                priority: 200,
                ..Spawn::default()
            },
        )
        .unwrap();
    r.dispatch_on(0).unwrap();
    r.dispatch_on(1).unwrap();
    for p in [high, low] {
        for at in [p.entry, USER_END - 4096] {
            r.memory.pin(p.space, at).unwrap();
        }
    }
    r.memory
        .map(
            high.space,
            IMAGE_END,
            1,
            Permissions::WRITE,
            Source::Anonymous,
        )
        .unwrap();
    let run = r
        .memory
        .kernel_allocate(r.stats().physical.free, 1)
        .unwrap();
    let before = r.stats();
    let action = r.fault_action(high.pid, IMAGE_END, Access::Write).unwrap();
    assert!(
        matches!(action,FaultAction::RetryAfterStop{victim,failure:ResolveError{cost:PressureCost{reclaimed_pages:0,..},..}} if victim==low.pid)
    );
    assert_eq!(r.stats(), before);
    assert_eq!(r.current_on(1), Some(low.pid));
    r.dispatch_on(0).unwrap();
    assert_eq!(r.stats(), before);
    r.memory.backend().remote.set(Some(low.space));
    r.dispatch_on(1).unwrap();
    assert_eq!(r.stats(), before, "unacknowledged remote CR3 was reclaimed");
    // destroy cancels mapping-owned pins of a fully stopped process. These are
    // not external DMA pins; the original criterion incorrectly conflated them.
    r.memory.backend().remote.set(None);
    r.dispatch_on(0).unwrap();
    assert_eq!(r.stats().spaces, 1);
    assert_eq!(r.stats().physical.free, 2);
    assert!(matches!(
        r.fault_action(high.pid, IMAGE_END, Access::Write).unwrap(),
        FaultAction::Resolved(_)
    ));
    assert_eq!(
        r.reap_root(low.pid),
        Ok(Exit::Stopped(
            crate::task_runtime::policy::StopReason::OutOfMemory
        ))
    );
    for at in [high.entry, USER_END - 4096] {
        r.memory.unpin(high.space, at).unwrap();
    }
    r.exit(high.pid, Exit::Code(0)).unwrap();
    r.dispatch_on(0).unwrap();
    r.dispatch_on(1).unwrap();
    r.memory.kernel_release(run).unwrap();
    assert_eq!(r.stats().physical.free, 128);
}
#[test]
fn exec_request_copies_all_strings_and_rejects_late_bad_pointer_before_loading() {
    let mut r = runtime();
    let p = r.spawn(&elf(), Spawn::default()).unwrap();
    r.dispatch().unwrap();
    let mut f = Files::new(p.pid);
    let address = STACK_BASE;
    let mut request = [0u8; 128];
    for (i, w) in [
        address + 96,
        9,
        address + 64,
        1,
        0,
        0,
        0,
        0,
        address + 112,
        4,
    ]
    .iter()
    .copied()
    .enumerate()
    {
        request[i * 8..i * 8 + 8].copy_from_slice(&w.to_le_bytes());
    }
    request[96..105].copy_from_slice(b"/bin/prog");
    request[112..116].copy_from_slice(b"prog");
    r.memory.write(p.space, address, &request).unwrap();
    let child = invoke(&mut r, &mut f, 17, [address, 64, 0]).abi();
    assert!(child > 0);
    assert_eq!(f.loads, 1);
    r.memory
        .write(p.space, address + 64, &0x1000u64.to_le_bytes())
        .unwrap();
    assert_eq!(
        invoke(&mut r, &mut f, 17, [address, 64, 0]),
        SysResult::Error(Errno::Fault)
    );
    assert_eq!(f.loads, 1);
}
#[test]
fn open_flag_combinations_fail_closed() {
    for flags in [
        0,
        128,
        OPEN_EXCLUSIVE | OPEN_WRITE,
        OPEN_READ | OPEN_TRUNCATE,
        OPEN_WRITE | OPEN_TRUNCATE | OPEN_APPEND,
    ] {
        assert_eq!(OpenOptions::new(flags), Err(Errno::Invalid));
    }
    assert!(
        OpenOptions::new(OPEN_READ | OPEN_WRITE | OPEN_CREATE | OPEN_EXCLUSIVE | OPEN_CLOEXEC)
            .is_ok()
    );
    assert_eq!(
        super::super::services::validate_path(String::from("/home/data").as_bytes()),
        Ok("/home/data")
    );
}
#[cfg(feature = "memory-host")]
#[path = "host_tests.rs"]
mod host_tests;

#[path = "sockets/runtime_tests.rs"]
mod socket_tests;
