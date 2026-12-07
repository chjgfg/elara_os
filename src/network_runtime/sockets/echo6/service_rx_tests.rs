//! These tests open the original family10 ABI, not a synthetic owner map.
use super::*;
use crate::network_runtime::sockets::{Echo6RxControl, RxAttribution};
use core::matches;

struct RxIo<'a> {
    service: &'a mut Service<'static>,
    bytes: Vec<u8>,
    opened: u64,
}
impl DeviceIo for RxIo<'_> {
    fn sockets(&mut self) -> Option<&mut dyn SocketServices> {
        Some(self)
    }
    fn read(&mut self, object: u64, out: &mut [u8]) -> IoResult {
        assert_eq!(object, u64::MAX);
        assert_eq!(out.len(), self.bytes.len());
        out.copy_from_slice(&self.bytes);
        IoResult::Complete(out.len())
    }
    fn write(&mut self, _: u64, _: &[u8]) -> IoResult {
        panic!("Echo RX input fixture only");
    }
}
impl SocketServices for RxIo<'_> {
    fn key(&self) -> &crate::user_runtime::ServiceKey {
        self.service.key()
    }
    fn open_udp(&mut self, _: Pid, _: UdpOpen) -> Result<u64, Errno> {
        Err(Errno::NotImplemented)
    }
    fn open_echo6(&mut self, caller: Pid, request: Echo6Open) -> Result<u64, Errno> {
        let object = self.service.open_echo6(caller, request)?;
        self.opened = object;
        Ok(object)
    }
    fn retain(&mut self, object: u64) -> Result<(), Errno> {
        self.service.retain(object)
    }
    fn close(&mut self, object: u64) {
        self.service.close(object);
    }
    fn send(&mut self, object: u64, bytes: &[u8]) -> Result<usize, Errno> {
        self.service.send(object, bytes)
    }
    fn receive(&mut self, object: u64, bytes: &mut [u8]) -> Result<usize, Errno> {
        self.service.receive(object, bytes)
    }
    fn inherit(&mut self, parent: Pid, child: Pid) -> Result<(), Errno> {
        self.service.inherit(parent, child)
    }
    fn forget(&mut self, pid: Pid) {
        self.service.forget(pid);
    }
}
fn open_reader(r: &mut TestRuntime, io: &mut RxIo<'_>, pid: Pid) -> (u64, u64) {
    select(r, pid);
    let fixture = r.grant(pid, u64::MAX, true, false).unwrap();
    io.bytes = [10u64, 0, 0, 1, 3, 0, 0, 0]
        .into_iter()
        .flat_map(u64::to_le_bytes)
        .collect();
    assert_eq!(
        r.syscall(
            Call {
                number: 0,
                args: [fixture, STACK_BASE, 64]
            },
            io
        ),
        SysResult::Return(64)
    );
    let token = r
        .syscall(
            Call {
                number: 49,
                args: [0, STACK_BASE, 64],
            },
            io,
        )
        .abi();
    assert!(token > 0);
    assert_eq!(
        r.socket_read_io_owner(io.service.key(), io.opened, SocketIoKind::Echo, pid),
        Ok(SocketIoOwner::Creator(r.io_owner(pid).unwrap()))
    );
    (token as u64, io.opened)
}

#[test]
fn echo6_service_rx_uses_the_actual_readable_creator_before_backend_acceptance() {
    with_echo6(|s, r, i, p, old| {
        s.close(old);
        let worker = spawn(r, 100_000).pid;
        let worker_owner = r.io_owner(worker).unwrap();
        let reader_owner = r.io_owner(p).unwrap();
        let mut io = RxIo {
            service: s,
            bytes: Vec::new(),
            opened: 0,
        };
        let (_, object) = open_reader(r, &mut io, p);
        assert_eq!(io.service.send(object, &[0, 0, 1, 0]), Ok(4));
        // Backpressure exposes the original identifier but creates no accepted
        // history. Original Echo semantics still allow a matching reply.
        let id = identifier(io.service, r, worker, i);
        let frame = reply(Ipv6::LOOPBACK, id, 1);
        assert_eq!(
            io.service
                .rx_attribution(r, i, &frame, worker_owner)
                .owner(),
            reader_owner,
            "exact waiting Echo reply must charge the live readable creator"
        );
        let mut actual = None;
        assert!(
            matches!(io.service.ingest_observed(r, worker_owner, i, &frame, &mut budget(), |owner, charged| actual = Some((owner, charged))),
            Ok(Ingest::Processed { result: Ok(crate::network::Receive::EchoReply), charged }) if charged == frame.len() as u64)
        );
        assert_eq!(
            actual,
            Some((reader_owner, frame.len() as u64)),
            "actual Echo RX Complete must charge the selected original Runtime reader"
        );
        assert_eq!(io.service.receive(object, &mut [0; 8]), Ok(8));
    });
}

#[derive(Clone, Copy)]
struct Fixture {
    interface: InterfaceId,
    reader: Pid,
    worker: Pid,
    token: u64,
    object: u64,
    identifier: u16,
    reader_open_charge: u64,
}
fn with_reader(test: impl FnOnce(&mut RxIo<'_>, &mut TestRuntime, Fixture) + Send) {
    with_echo6(|s, r, interface, reader, old| {
        s.close(old);
        let worker = spawn(r, 1_000_000).pid;
        let mut io = RxIo {
            service: s,
            bytes: Vec::new(),
            opened: 0,
        };
        let before_open = r.io_totals().0;
        let (token, object) = open_reader(r, &mut io, reader);
        let reader_open_charge = r.io_totals().0 - before_open;
        assert_eq!(
            reader_open_charge, 65,
            "original 64-byte input plus one-byte open admission"
        );
        assert_eq!(io.service.send(object, &[0, 0, 1, 0]), Ok(4));
        let identifier = identifier(io.service, r, worker, interface);
        test(
            &mut io,
            r,
            Fixture {
                interface,
                reader,
                worker,
                token,
                object,
                identifier,
                reader_open_charge,
            },
        );
    });
}
fn wait_retains_original(global: bool) {
    with_reader(|io, r, f| {
        let worker = r.io_owner(f.worker).unwrap();
        let reader = r.io_owner(f.reader).unwrap();
        let frame = reply(Ipv6::LOOPBACK, f.identifier, 1);
        let remaining = if global {
            1_000_000 - r.io_totals().0
        } else {
            100_000 - f.reader_open_charge
        };
        let exhausted = if global { worker } else { reader };
        assert!(
            matches!(r.service_io(exhausted, remaining, || ((), remaining)),
            crate::user_runtime::ServiceIo::Complete { charged, .. } if charged == remaining)
        );
        let original_frame = frame.clone();
        let state = io.service.echo6_rx_state_for_test(f.object).unwrap();
        let mut credit = budget();
        let budget_before = credit.remaining();
        let totals_before = r.io_totals();
        let mut observed = Vec::new();
        assert!(
            matches!(
                io.service.ingest_observed(
                    r,
                    worker,
                    f.interface,
                    &frame,
                    &mut credit,
                    |owner, bytes| observed.push((owner, bytes))
                ),
                Ok(Ingest::Wait { .. })
            ),
            "Echo reader/global exhaustion must wait on the original frame"
        );
        assert_eq!(credit.remaining(), budget_before);
        assert_eq!(r.io_totals(), totals_before);
        assert_eq!(io.service.echo6_rx_state_for_test(f.object), Ok(state));
        assert_eq!(frame, original_frame);
        assert!(observed.is_empty(), "Wait cannot publish a charge witness");
        assert_eq!(io.service.receive(f.object, &mut [0; 8]), Err(Errno::Again));
        r.tick().unwrap();
        assert!(
            matches!(io.service.ingest_observed(r, worker, f.interface, &frame, &mut credit, |owner, bytes| observed.push((owner, bytes))),
            Ok(Ingest::Processed { result: Ok(crate::network::Receive::EchoReply), charged }) if charged == frame.len() as u64)
        );
        assert_eq!(observed, [(reader, frame.len() as u64)]);
        assert_eq!(io.service.receive(f.object, &mut [0; 8]), Ok(8));
        assert_eq!(io.service.receive(f.object, &mut [0; 8]), Err(Errno::Again));
    });
}
#[test]
fn echo6_service_rx_task_wait_preserves_frame_budget_totals_and_waiting_state() {
    wait_retains_original(false);
}
#[test]
fn echo6_service_rx_global_wait_preserves_frame_budget_totals_and_waiting_state() {
    wait_retains_original(true);
}

#[test]
fn echo6_service_rx_description_and_complete_interface_binding_guards_are_read_only() {
    with_reader(|io, r, f| {
        let worker = r.io_owner(f.worker).unwrap();
        let frame = reply(Ipv6::LOOPBACK, f.identifier, 1);
        let state = io.service.echo6_rx_state_for_test(f.object).unwrap();
        let totals = r.io_totals();
        io.service.assert_echo6_rx_description_guards_for_test(
            r,
            f.interface,
            &frame,
            worker,
            f.object,
        );
        assert_eq!(r.io_totals(), totals);
        assert_eq!(io.service.echo6_rx_state_for_test(f.object), Ok(state));
    });
}

#[test]
fn echo6_service_rx_wrong_tuple_and_received_reply_charge_the_worker() {
    with_reader(|io, r, f| {
        let worker = r.io_owner(f.worker).unwrap();
        for frame in [
            reply(Ipv6::LOOPBACK, f.identifier.wrapping_add(1), 1),
            reply(Ipv6::LOOPBACK, f.identifier, 2),
        ] {
            assert_eq!(
                io.service.rx_attribution(r, f.interface, &frame, worker),
                RxAttribution::Echo6Control {
                    owner: worker,
                    reason: Echo6RxControl::ReplyMismatch
                }
            );
            let mut observed = None;
            assert!(
                matches!(io.service.ingest_observed(r, worker, f.interface, &frame, &mut budget(), |owner, bytes| observed = Some((owner, bytes))),
                Ok(Ingest::Processed { result: Ok(crate::network::Receive::EchoReply), charged }) if charged == frame.len() as u64)
            );
            assert_eq!(observed, Some((worker, frame.len() as u64)));
            assert_eq!(io.service.receive(f.object, &mut [0; 8]), Err(Errno::Again));
        }
        let frame = reply(Ipv6::LOOPBACK, f.identifier, 1);
        assert!(matches!(
            io.service
                .ingest(r, worker, f.interface, &frame, &mut budget()),
            Ok(Ingest::Processed { .. })
        ));
        assert_eq!(io.service.receive(f.object, &mut [0; 8]), Ok(8));
        assert_eq!(
            io.service.rx_attribution(r, f.interface, &frame, worker),
            RxAttribution::Echo6Control {
                owner: worker,
                reason: Echo6RxControl::NotWaiting
            }
        );
    });
}

#[test]
fn echo6_service_rx_unreferenced_and_foreign_runtime_remain_typed_worker_costs() {
    with_echo6(|s, r, i, p, object| {
        let worker = r.io_owner(p).unwrap();
        s.send(object, &[0, 0, 1, 0]).unwrap();
        let id = identifier(s, r, p, i);
        let frame = reply(Ipv6::LOOPBACK, id, 1);
        assert_eq!(
            s.rx_attribution(r, i, &frame, worker),
            RxAttribution::Echo6Control {
                owner: worker,
                reason: Echo6RxControl::NoActiveReader
            }
        );
        let mut foreign = runtime(1_000_000);
        let other = spawn(&mut foreign, 100_000).pid;
        let owner = foreign.io_owner(other).unwrap();
        assert_eq!(
            s.rx_attribution(&foreign, i, &frame, owner),
            RxAttribution::Echo6Control {
                owner,
                reason: Echo6RxControl::ForeignRuntime
            }
        );
    });
}

#[test]
fn echo6_service_rx_creator_dup_and_smallest_live_inherited_reader_follow_original_handles() {
    with_reader(|io, r, f| {
        let worker = r.io_owner(f.worker).unwrap();
        let frame = reply(Ipv6::LOOPBACK, f.identifier, 1);
        select(r, f.reader);
        let duplicate = r
            .syscall(
                Call {
                    number: 16,
                    args: [f.token, 0, 0],
                },
                io,
            )
            .abi();
        assert!(duplicate > 0);
        let first = r.fork(f.reader, io).unwrap().pid;
        let second = r.fork(f.reader, io).unwrap().pid;
        assert_eq!(
            io.service
                .rx_attribution(r, f.interface, &frame, worker)
                .owner(),
            r.io_owner(f.reader).unwrap()
        );
        assert_eq!(
            r.syscall(
                Call {
                    number: 8,
                    args: [f.token, 0, 0]
                },
                io
            ),
            SysResult::Return(0)
        );
        assert!(
            matches!(io.service.rx_attribution(r, f.interface, &frame, worker), RxAttribution::Echo6 { inherited:false, owner,.. } if owner==r.io_owner(f.reader).unwrap())
        );
        assert_eq!(
            r.syscall(
                Call {
                    number: 8,
                    args: [duplicate as u64, 0, 0]
                },
                io
            ),
            SysResult::Return(0)
        );
        assert!(
            matches!(io.service.rx_attribution(r, f.interface, &frame, worker), RxAttribution::Echo6 { inherited:true, owner,.. } if owner==r.io_owner(first).unwrap()),
            "last creator close selects the smallest live inherited Echo reader"
        );
        select(r, first);
        assert_eq!(
            r.syscall(
                Call {
                    number: 2,
                    args: [0, 0, 0]
                },
                io
            ),
            SysResult::Exited
        );
        assert!(
            matches!(io.service.rx_attribution(r, f.interface, &frame, worker), RxAttribution::Echo6 { inherited:true, owner,.. } if owner==r.io_owner(second).unwrap()),
            "exited smallest reader cannot keep receiving Echo costs"
        );
        let mut observed = None;
        assert!(matches!(
            io.service.ingest_observed(
                r,
                worker,
                f.interface,
                &frame,
                &mut budget(),
                |owner, bytes| observed = Some((owner, bytes))
            ),
            Ok(Ingest::Processed { .. })
        ));
        assert_eq!(
            observed,
            Some((r.io_owner(second).unwrap(), frame.len() as u64))
        );
    });
}

#[test]
fn echo6_service_rx_loopback_foreign_source_stays_worker_owned_and_rejected() {
    with_reader(|io, r, f| {
        let worker = r.io_owner(f.worker).unwrap();
        let frame = reply(
            Ipv6([0x20, 1, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]),
            f.identifier,
            1,
        );
        assert!(
            matches!(io.service.rx_attribution(r,f.interface,&frame,worker),
            RxAttribution::Echo6Control {owner,reason:Echo6RxControl::Transport(crate::network::ingress::Echo6Skip::NotLocal)} if owner==worker)
        );
        let mut observed = None;
        assert!(
            matches!(io.service.ingest_observed(r,worker,f.interface,&frame,&mut budget(),|owner,bytes|observed=Some((owner,bytes))),
            Ok(Ingest::Processed {result:Err(Error::Packet(PacketError::Source)),charged}) if charged==frame.len() as u64)
        );
        assert_eq!(observed, Some((worker, frame.len() as u64)));
        assert_eq!(io.service.receive(f.object, &mut [0; 8]), Err(Errno::Again));
    });
}

#[test]
fn echo6_service_rx_epoch_mismatch_falls_back_before_permanent_revocation() {
    with_reader(|io, r, f| {
        let worker = r.io_owner(f.worker).unwrap();
        let frame = reply(Ipv6::LOOPBACK, f.identifier, 1);
        io.service.echo6_cycle_link_for_test(f.interface);
        assert_eq!(
            io.service.rx_attribution(r, f.interface, &frame, worker),
            RxAttribution::Echo6Control {
                owner: worker,
                reason: Echo6RxControl::BindingChanged
            }
        );
        assert_eq!(
            io.service.echo6_rx_state_for_test(f.object),
            Ok((1, 1)),
            "preview cannot retire or progress the description"
        );
        let mut witness = None;
        assert!(matches!(
            io.service.ingest_observed(
                r,
                worker,
                f.interface,
                &frame,
                &mut budget(),
                |owner, bytes| witness = Some((owner, bytes))
            ),
            Ok(Ingest::Processed { .. })
        ));
        assert_eq!(witness, Some((worker, frame.len() as u64)));
        assert_eq!(io.service.echo6_rx_state_for_test(f.object), Ok((3, 0)));
        assert_eq!(io.service.receive(f.object, &mut [0; 8]), Err(Errno::Stale));
        assert_eq!(io.service.send(f.object, &[0, 0, 2, 0]), Err(Errno::Stale));
        assert_eq!(
            io.service.rx_attribution(r, f.interface, &frame, worker),
            RxAttribution::Echo6Control {
                owner: worker,
                reason: Echo6RxControl::Revoked
            }
        );
    });
}

#[test]
fn echo6_service_actual_parent_exit_orphan_rx_then_exit_reap_flushes_last_reference() {
    with_reader(|io, r, f| {
        let worker = r.io_owner(f.worker).unwrap();
        let child = r.fork(f.reader, io).unwrap().pid;
        select(r, f.reader);
        assert_eq!(
            r.syscall(
                Call {
                    number: 2,
                    args: [31, 0, 0]
                },
                io
            ),
            SysResult::Exited
        );
        select(r, child);
        assert_eq!(r.reap_root(f.reader), Ok(Exit::Code(31)));
        let frame = reply(Ipv6::LOOPBACK, f.identifier, 1);
        assert!(
            matches!(io.service.rx_attribution(r,f.interface,&frame,worker),RxAttribution::Echo6 {inherited:true,owner,..} if owner==r.io_owner(child).unwrap())
        );
        let mut observed = None;
        assert!(matches!(
            io.service.ingest_observed(
                r,
                worker,
                f.interface,
                &frame,
                &mut budget(),
                |owner, bytes| observed = Some((owner, bytes))
            ),
            Ok(Ingest::Processed { .. })
        ));
        assert_eq!(
            observed,
            Some((r.io_owner(child).unwrap(), frame.len() as u64))
        );
        assert_eq!(io.service.receive(f.object, &mut [0; 8]), Ok(8));
        assert_eq!(io.service.send(f.object, &[0, 0, 2, 0]), Ok(4));
        select(r, child);
        assert_eq!(
            r.syscall(
                Call {
                    number: 2,
                    args: [83, 0, 0]
                },
                io
            ),
            SysResult::Exited
        );
        r.dispatch().unwrap();
        assert_eq!(r.reap_root(child), Ok(Exit::Code(83)));
        assert_eq!(
            (io.service.stats().sockets, io.service.stats().references),
            (0, 0)
        );
        empty(io.service, r, f.worker, f.interface);
        assert_eq!(
            io.service.receive(f.object, &mut [0; 8]),
            Err(Errno::BadHandle)
        );
    });
}
