use super::*;
use crate::network::Ipv6;
use crate::user_runtime::Udp6Open;

#[test]
fn ipv6_rx_charges_exact_readable_socket_and_wait_keeps_the_original_frame() {
    let mut r = runtime(500_000);
    let worker = spawn(&mut r, 100_000);
    let reader = spawn(&mut r, 100_000);
    let stranger = spawn(&mut r, 100_000);
    let worker_owner = r.io_owner(worker.pid).unwrap();
    let reader_owner = r.io_owner(reader.pid).unwrap();
    let mut n = Network::new().unwrap();
    let interface = n.add_interface(InterfaceConfig::loopback()).unwrap();
    struct Actual {
        service: Service<'static>,
        fixture: Vec<u8>,
        opened: Vec<(Pid, u64)>,
    }
    impl DeviceIo for Actual {
        fn sockets(&mut self) -> Option<&mut dyn SocketServices> {
            Some(self)
        }
        fn read(&mut self, object: u64, out: &mut [u8]) -> IoResult {
            assert_eq!(object, u64::MAX);
            assert_eq!(out.len(), self.fixture.len());
            out.copy_from_slice(&self.fixture);
            IoResult::Complete(out.len())
        }
        fn write(&mut self, _: u64, _: &[u8]) -> IoResult {
            IoResult::Failed {
                completed: 0,
                error: Errno::BadHandle,
            }
        }
    }
    impl SocketServices for Actual {
        fn key(&self) -> &crate::user_runtime::ServiceKey {
            self.service.key()
        }
        fn open_udp(&mut self, caller: Pid, request: UdpOpen) -> Result<u64, Errno> {
            self.service.open_udp(caller, request)
        }
        fn open_udp6(&mut self, caller: Pid, request: Udp6Open) -> Result<u64, Errno> {
            let object = self.service.open_udp6(caller, request)?;
            self.opened.push((caller, object));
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
    fn select(r: &mut TestRuntime, pid: Pid) {
        for _ in 0..32 {
            if r.dispatch().unwrap().is_some_and(|next| next.pid == pid) {
                return;
            }
        }
        panic!("expected runnable process");
    }
    fn open_udp6(
        r: &mut TestRuntime,
        io: &mut Actual,
        pid: Pid,
        fixture: u64,
        local: u16,
        peer: u16,
    ) -> u64 {
        select(r, pid);
        io.fixture = [5, local as u64, 0, 1, 3, 0, peer as u64, 0]
            .into_iter()
            .flat_map(u64::to_le_bytes)
            .collect();
        assert_eq!(
            r.syscall(
                Call {
                    number: 0,
                    args: [fixture, STACK_BASE, 64],
                },
                io,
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
        let &(caller, object) = io.opened.last().unwrap();
        assert_eq!(caller, pid);
        assert_eq!(
            r.socket_read_io_owner(io.service.key(), object, SocketIoKind::Datagram, pid,),
            Ok(SocketIoOwner::Creator(r.io_owner(pid).unwrap())),
            "syscall 49 must register an owned readable Runtime reference"
        );
        object
    }
    let mut io = Actual {
        service: Service::new(n).unwrap(),
        fixture: Vec::new(),
        opened: Vec::new(),
    };
    for (pid, ports) in [
        (worker.pid, [1000, 1000]),
        (reader.pid, [2000, 2000]),
        (stranger.pid, [3000, 3000]),
    ] {
        io.service
            .authorize(
                &mut r,
                pid,
                Policy::udp6(interface, ports, Ipv6::LOOPBACK, 128, [1, 65535], [true; 2]).unwrap(),
            )
            .unwrap();
    }
    let fixture = r.grant(worker.pid, u64::MAX, true, false).unwrap();
    let sender = open_udp6(&mut r, &mut io, worker.pid, fixture, 1000, 2000);
    let fixture = r.grant(reader.pid, u64::MAX, true, false).unwrap();
    let target = open_udp6(&mut r, &mut io, reader.pid, fixture, 2000, 1000);
    let fixture = r.grant(stranger.pid, u64::MAX, true, false).unwrap();
    let foreign = open_udp6(&mut r, &mut io, stranger.pid, fixture, 3000, 2000);

    assert_eq!(io.service.send(sender, b"owned"), Ok(5));
    let mut own_frame = Vec::new();
    assert!(matches!(
        io.service
            .transmit(&mut r, worker_owner, interface, &mut budget(), |bytes| {
                own_frame.extend_from_slice(bytes);
                TransmitStatus::<()>::Accepted
            }),
        Ok(Transmit::Accepted { .. })
    ));
    assert!(!own_frame.is_empty());
    assert_eq!(
        io.service
            .rx_attribution(&r, interface, &own_frame, worker_owner)
            .owner(),
        reader_owner,
        "UDP6 ingress must select the readable socket owner"
    );
    io.service
        .assert_udp6_rx_description_guards(&r, interface, &own_frame, worker_owner, target);
    let mut invalid = own_frame.clone();
    invalid[46..48].fill(0);
    assert_eq!(
        io.service
            .rx_attribution(&r, interface, &invalid, worker_owner)
            .owner(),
        worker_owner,
        "UDP6 mandatory checksum must validate before selecting an owner"
    );
    invalid = own_frame.clone();
    invalid[6] = 44;
    assert_eq!(
        io.service
            .rx_attribution(&r, interface, &invalid, worker_owner)
            .owner(),
        worker_owner,
        "IPv6 fragment headers remain worker owned"
    );

    let reader_wait_charge = 100_000 - 64 - own_frame.len() as u64;
    assert!(matches!(
        r.service_io(reader_owner, reader_wait_charge, || ((), reader_wait_charge)),
        crate::user_runtime::ServiceIo::Complete { charged, .. } if charged == reader_wait_charge
    ));
    let mut ingress_budget = budget();
    let budget_before = ingress_budget.remaining();
    let io_before = r.io_totals();
    let waiting = io.service.ingest(
        &mut r,
        worker_owner,
        interface,
        &own_frame,
        &mut ingress_budget,
    );
    assert!(matches!(waiting, Ok(Ingest::Wait { .. })), "{waiting:?}");
    assert_eq!(ingress_budget.remaining(), budget_before);
    assert_eq!(
        r.io_totals(),
        io_before,
        "Wait must not charge a fallback worker"
    );
    assert_eq!(io.service.receive(target, &mut [0; 5]), Err(Errno::Again));

    r.tick().unwrap();
    assert!(matches!(
        io.service.ingest(&mut r, worker_owner, interface, &own_frame, &mut ingress_budget),
        Ok(Ingest::Processed {
            result: Ok(crate::network::Receive::Udp),
            charged,
        }) if charged == own_frame.len() as u64
    ));
    let mut received = [0; 5];
    assert_eq!(io.service.receive(target, &mut received), Ok(5));
    assert_eq!(&received, b"owned");
    assert_eq!(io.service.receive(target, &mut received), Err(Errno::Again));

    assert_eq!(io.service.send(foreign, b"strange"), Ok(7));
    let mut foreign_frame = Vec::new();
    assert!(matches!(
        io.service
            .transmit(&mut r, worker_owner, interface, &mut budget(), |bytes| {
                foreign_frame.extend_from_slice(bytes);
                TransmitStatus::<()>::Accepted
            }),
        Ok(Transmit::Accepted { .. })
    ));
    assert!(!foreign_frame.is_empty());
    assert_eq!(
        io.service
            .rx_attribution(&r, interface, &foreign_frame, worker_owner)
            .owner(),
        worker_owner,
        "UDP6 foreign peer must remain worker owned"
    );
    let reader_credit = 99_999 - own_frame.len() as u64;
    assert!(matches!(
        r.service_io(reader_owner, reader_credit, || ((), reader_credit)),
        crate::user_runtime::ServiceIo::Complete { charged, .. } if charged == reader_credit
    ));
    let io_before_foreign = r.io_totals();
    assert!(matches!(
        io.service.ingest(
            &mut r,
            worker_owner,
            interface,
            &foreign_frame,
            &mut ingress_budget,
        ),
        Ok(Ingest::Processed {
            result: Ok(crate::network::Receive::Udp),
            charged,
        }) if charged == foreign_frame.len() as u64
    ));
    assert_eq!(
        r.io_totals().0 - io_before_foreign.0,
        foreign_frame.len() as u64,
        "same local port from a different peer remains worker-owned"
    );
    assert_eq!(io.service.receive(target, &mut received), Err(Errno::Again));
    assert_eq!(io.service.stats().filtered_datagrams, 1);
}
