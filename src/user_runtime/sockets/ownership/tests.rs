use super::*;
use crate::user_runtime::{
    sockets::{SocketIoKind, SocketIoOwner, SocketOwnerError},
    ServiceIo, ServiceIoError,
};
use core::matches;

fn object(r: &TestRuntime, p: Boot, token: u64) -> u64 {
    r.process(p.pid)
        .unwrap()
        .handles
        .iter()
        .flatten()
        .find(|handle| handle.token == token)
        .unwrap()
        .object
}
fn owner(r: &TestRuntime, io: &Both, id: u64, creator: Pid) -> SocketIoOwner {
    r.socket_io_owner(io.net.key(), id, SocketIoKind::Datagram, creator)
        .unwrap()
}
fn dispatch(r: &mut TestRuntime, pid: Pid) {
    for _ in 0..32 {
        if r.dispatch().unwrap().is_some_and(|next| next.pid == pid) {
            return;
        }
    }
    panic!("expected runnable process");
}

#[test]
fn socket_owner_requires_bound_exact_provider_even_for_matching_object() {
    let (mut r, p, mut io) = setup();
    let foreign = ServiceKey::new().unwrap();
    assert_eq!(
        r.socket_io_owner(io.net.key(), 1, SocketIoKind::Datagram, p.pid),
        Err(SocketOwnerError::ForeignService)
    );
    let handle = socket(&mut r, p, &mut io, 0);
    let id = object(&r, p, handle);
    assert_eq!(
        owner(&r, &io, id, p.pid),
        SocketIoOwner::Creator(r.io_owner(p.pid).unwrap())
    );
    assert_eq!(
        r.socket_io_owner(&foreign, id, SocketIoKind::Datagram, p.pid),
        Err(SocketOwnerError::ForeignService)
    );
    let (other, _, _) = setup();
    assert_eq!(
        other.socket_io_owner(io.net.key(), id, SocketIoKind::Datagram, p.pid),
        Err(SocketOwnerError::ForeignService)
    );
}

#[test]
fn file_and_local_ipc_object_collisions_never_assign_network_owner() {
    let (mut r, p, mut io) = setup();
    let file = open(&mut r, p, &mut io, OPEN_READ | OPEN_WRITE);
    let ipc = r.pipe(p.pid, true).unwrap();
    r.bind_socket_service(p.pid, io.net.key()).unwrap();
    for token in [file, ipc[0], ipc[1]] {
        let id = object(&r, p, token);
        for kind in [
            SocketIoKind::Datagram,
            SocketIoKind::Stream,
            SocketIoKind::Listener,
        ] {
            assert_eq!(
                r.socket_io_owner(io.net.key(), id, kind, p.pid),
                Ok(SocketIoOwner::Unreferenced)
            );
        }
    }
    let net = socket(&mut r, p, &mut io, 0);
    assert_eq!(
        object(&r, p, file),
        object(&r, p, net),
        "real numeric collision"
    );
    invoke(&mut r, &mut io, 8, [net, 0, 0]);
    assert_eq!(
        owner(&r, &io, object(&r, p, file), p.pid),
        SocketIoOwner::Unreferenced
    );
}

#[test]
fn datagram_stream_and_listener_require_exact_network_kind_and_object() {
    let (mut r, p, mut io) = setup();
    let udp = socket(&mut r, p, &mut io, 0);
    let tcp = tcp_open(&mut r, p, &mut io, 3, None).abi() as u64;
    let listener = backlog(&mut r, p, &mut io, 1);
    let entries = [
        (udp, SocketIoKind::Datagram),
        (tcp, SocketIoKind::Stream),
        (listener, SocketIoKind::Listener),
    ];
    for (token, expected) in entries {
        let id = object(&r, p, token);
        for kind in [
            SocketIoKind::Datagram,
            SocketIoKind::Stream,
            SocketIoKind::Listener,
        ] {
            assert_eq!(
                r.socket_io_owner(io.net.key(), id, kind, p.pid),
                Ok(if kind == expected {
                    SocketIoOwner::Creator(r.io_owner(p.pid).unwrap())
                } else {
                    SocketIoOwner::Unreferenced
                })
            );
        }
    }
    assert_eq!(owner(&r, &io, u64::MAX, p.pid), SocketIoOwner::Unreferenced);
}

#[test]
fn only_owned_authorized_network_references_can_supply_a_task() {
    let (mut r, p, mut io) = setup();
    let token = socket(&mut r, p, &mut io, 0);
    let id = object(&r, p, token);
    let slot = r
        .process(p.pid)
        .unwrap()
        .handles
        .iter()
        .position(|h| h.is_some_and(|h| h.token == token))
        .unwrap();
    for (owned, read, write, expected) in [
        (false, true, true, false),
        (true, false, false, false),
        (true, true, false, true),
        (true, false, true, true),
    ] {
        let handle = r.processes[p.task.slot()].as_mut().unwrap().handles[slot]
            .as_mut()
            .unwrap();
        handle.owned = owned;
        handle.read = read;
        handle.write = write;
        assert_eq!(
            owner(&r, &io, id, p.pid),
            if expected {
                SocketIoOwner::Creator(r.io_owner(p.pid).unwrap())
            } else {
                SocketIoOwner::Unreferenced
            }
        );
        assert_eq!(
            r.socket_read_io_owner(io.net.key(), id, SocketIoKind::Datagram, p.pid),
            if owned && read {
                Ok(SocketIoOwner::Creator(r.io_owner(p.pid).unwrap()))
            } else {
                Ok(SocketIoOwner::Unreferenced)
            },
            "RX ownership requires a live owned read reference"
        );
    }
}

#[test]
fn dup_and_fork_keep_creator_until_its_last_reference_then_select_heir() {
    let (mut r, p, mut io) = setup();
    let token = socket(&mut r, p, &mut io, 0);
    let id = object(&r, p, token);
    let dup = invoke(&mut r, &mut io, 16, [token, 0, 0]).abi() as u64;
    let child = r.fork(p.pid, &mut io).unwrap();
    let expected = SocketIoOwner::Creator(r.io_owner(p.pid).unwrap());
    let before = (r.io_totals(), r.stats(), io.net.objects.clone());
    for _ in 0..8 {
        assert_eq!(owner(&r, &io, id, p.pid), expected);
    }
    assert_eq!((r.io_totals(), r.stats(), io.net.objects.clone()), before);
    assert_eq!(
        invoke(&mut r, &mut io, 8, [token, 0, 0]),
        SysResult::Return(0)
    );
    assert_eq!(owner(&r, &io, id, p.pid), expected);
    assert_eq!(
        invoke(&mut r, &mut io, 8, [dup, 0, 0]),
        SysResult::Return(0)
    );
    assert_eq!(
        owner(&r, &io, id, p.pid),
        SocketIoOwner::Inherited(r.io_owner(child.pid).unwrap())
    );
}

#[test]
fn inherited_owner_uses_smallest_pid_after_earlier_task_slot_is_reused() {
    let (mut r, p, mut io) = setup();
    let token = socket(&mut r, p, &mut io, 0);
    let id = object(&r, p, token);
    let retired = r.fork(p.pid, &mut io).unwrap();
    let first = r.fork(p.pid, &mut io).unwrap();
    r.exit(retired.pid, Exit::Code(0)).unwrap();
    dispatch(&mut r, p.pid);
    assert_eq!(
        r.wait(p.pid, retired.pid).unwrap(),
        Wait::Exited(Exit::Code(0))
    );
    let fresh = r.fork(p.pid, &mut io).unwrap();
    assert_eq!(fresh.task.slot(), retired.task.slot());
    assert_ne!(fresh.task, retired.task);
    assert!(fresh.task.slot() < first.task.slot() && first.pid.raw() < fresh.pid.raw());
    assert_eq!(
        invoke(&mut r, &mut io, 8, [token, 0, 0]),
        SysResult::Return(0)
    );
    assert_eq!(
        owner(&r, &io, id, p.pid),
        SocketIoOwner::Inherited(r.io_owner(first.pid).unwrap())
    );
}

#[test]
fn exit_reassignment_never_reuses_retired_task_or_foreign_runtime_owner() {
    let (mut r, p, mut io) = setup();
    let token = socket(&mut r, p, &mut io, 0);
    let id = object(&r, p, token);
    let old = r.io_owner(p.pid).unwrap();
    let child = r.fork(p.pid, &mut io).unwrap();
    r.exit(p.pid, Exit::Code(0)).unwrap();
    assert_eq!(
        owner(&r, &io, id, p.pid),
        SocketIoOwner::Inherited(r.io_owner(child.pid).unwrap())
    );
    assert_eq!(
        r.service_io(old, 1, || panic!("retired owner cannot submit")),
        ServiceIo::<()>::Denied(ServiceIoError::StaleOwner)
    );
    r.exit(child.pid, Exit::Code(0)).unwrap();
    assert_eq!(owner(&r, &io, id, p.pid), SocketIoOwner::Unreferenced);
    assert!(r.dispatch().unwrap().is_none());
    r.flush_io(&mut io).unwrap();
    r.reap_root(p.pid).unwrap();
    r.reap_root(child.pid).unwrap();
    let fresh = r.spawn(&elf(), Spawn::default()).unwrap();
    assert_eq!(fresh.task.slot(), p.task.slot());
    assert_ne!(fresh.task, p.task);
    assert_eq!(owner(&r, &io, id, p.pid), SocketIoOwner::Unreferenced);
    let (other, foreign, _) = setup();
    let foreign_owner = other.io_owner(foreign.pid).unwrap();
    assert_eq!(
        r.service_io(foreign_owner, 1, || panic!("foreign task cannot submit")),
        ServiceIo::<()>::Denied(ServiceIoError::StaleOwner)
    );
}

#[test]
fn exec_cloexec_and_nonlive_states_revalidate_current_network_references() {
    let (mut r, p, mut io) = setup();
    let keep = socket(&mut r, p, &mut io, 0);
    let close = socket(&mut r, p, &mut io, 1);
    let kept = object(&r, p, keep);
    let closed = object(&r, p, close);
    for state in [
        ProcessState::Executing,
        ProcessState::Zombie {
            exit: Exit::Code(0),
            released: false,
        },
    ] {
        r.processes[p.task.slot()].as_mut().unwrap().state = state;
        assert_eq!(owner(&r, &io, kept, p.pid), SocketIoOwner::Unreferenced);
    }
    r.processes[p.task.slot()].as_mut().unwrap().state = ProcessState::Live;
    r.tick().unwrap();
    assert!(matches!(
        r.exec_path(p.pid, "/bin/prog", &[], &[], &mut io).unwrap(),
        ExecOutcome::Replaced(_)
    ));
    assert_eq!(
        owner(&r, &io, kept, p.pid),
        SocketIoOwner::Creator(r.io_owner(p.pid).unwrap())
    );
    assert_eq!(owner(&r, &io, closed, p.pid), SocketIoOwner::Unreferenced);
}

#[test]
fn selected_owner_uses_original_task_credit_and_failure_reservation() {
    use crate::task_runtime::policy::Bandwidth;
    let mut r = runtime();
    let p = r
        .spawn(
            &elf(),
            Spawn {
                bandwidth: Bandwidth {
                    bytes: 4,
                    period: 1,
                    burst: 4,
                },
                ..Spawn::default()
            },
        )
        .unwrap();
    r.dispatch().unwrap();
    let mut io = Both::new(p.pid);
    let token = socket(&mut r, p, &mut io, 0);
    let id = object(&r, p, token);
    let SocketIoOwner::Creator(selected) = owner(&r, &io, id, p.pid) else {
        panic!("creator reference")
    };
    assert_eq!(selected.task(), p.task);
    assert_eq!(r.io_totals(), (1, 0));
    assert!(matches!(
        r.service_io(selected, 4, || panic!("exhausted task must wait")),
        ServiceIo::<()>::Wait { .. }
    ));
    assert_eq!(r.io_totals(), (1, 0));
    r.tick().unwrap();
    assert_eq!(
        r.service_io(selected, 4, || (Err::<(), _>(Errno::Io), 0)),
        ServiceIo::Complete {
            value: Err(Errno::Io),
            charged: 4,
            completed: 0
        }
    );
    assert_eq!(r.io_totals(), (5, 0));
    assert!(matches!(
        r.service_io(selected, 1, || panic!(
            "failed attempt consumed reservation"
        )),
        ServiceIo::<()>::Wait { .. }
    ));
    r.tick().unwrap();
    assert_eq!(
        r.service_io(selected, 4, || ((), 3)),
        ServiceIo::Complete {
            value: (),
            charged: 4,
            completed: 3
        }
    );
    assert_eq!(r.io_totals(), (9, 3));
}

#[test]
fn inherited_selection_charges_heir_bucket_without_worker_or_retired_creator_fallback() {
    use crate::task_runtime::policy::Bandwidth;
    let mut r = runtime();
    let p = r
        .spawn(
            &elf(),
            Spawn {
                bandwidth: Bandwidth {
                    bytes: 4,
                    period: 1,
                    burst: 4,
                },
                ..Spawn::default()
            },
        )
        .unwrap();
    r.dispatch().unwrap();
    let mut io = Both::new(p.pid);
    let token = socket(&mut r, p, &mut io, 0);
    let id = object(&r, p, token);
    let child = r.fork(p.pid, &mut io).unwrap();
    let creator = r.io_owner(p.pid).unwrap();
    assert!(matches!(
        r.service_io(creator, 3, || ((), 0)),
        ServiceIo::Complete { charged: 3, .. }
    ));
    assert_eq!(
        invoke(&mut r, &mut io, 8, [token, 0, 0]),
        SysResult::Return(0)
    );
    let selected = match owner(&r, &io, id, p.pid) {
        SocketIoOwner::Inherited(owner) => owner,
        other => panic!("expected live heir, got {other:?}"),
    };
    assert_eq!(selected.task(), child.task);
    assert!(matches!(
        r.service_io(creator, 1, || panic!("creator budget exhausted")),
        ServiceIo::<()>::Wait { .. }
    ));
    assert_eq!(
        r.service_io(selected, 4, || ((), 4)),
        ServiceIo::Complete {
            value: (),
            charged: 4,
            completed: 4
        }
    );
    assert_eq!(r.io_totals(), (8, 4));
    assert!(matches!(
        r.service_io(selected, 1, || panic!("heir budget exhausted")),
        ServiceIo::<()>::Wait { .. }
    ));
}
