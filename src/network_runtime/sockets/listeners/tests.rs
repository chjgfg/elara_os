use super::*;
use crate::user_runtime::{Pid, TcpAccepted, TcpListen};

#[inline(never)]
fn empty_service<'a>(network: Network) -> Box<Service<'a>> {
    Box::new(Service::new(network).unwrap())
}

fn service<'a>(
    storage: &'a mut [SocketStorage<'a>],
    buffers: &mut [Option<Buffers<'a>>],
) -> (Box<Service<'a>>, InterfaceId) {
    let mut network = Network::new().unwrap();
    let interface = network.add_interface(InterfaceConfig::loopback()).unwrap();
    let pool = Pool::open(&mut network, interface, storage, buffers, 0, 17, 5000).unwrap();
    let mut service = empty_service(network);
    service.attach_tcp_pool(interface, pool).unwrap();
    (service, interface)
}
fn poll_local(
    service: &mut Service<'_>,
    runtime: &mut TestRuntime,
    owner: IoOwner,
    interface: InterfaceId,
    now: u64,
) {
    service.advance(now).unwrap();
    service.poll_tcp(4).unwrap();
    let mut budget = Budget::new(65536, 65536, 64);
    for _ in 0..4 {
        let mut bytes = Vec::new();
        match service.transmit(runtime, owner, interface, &mut budget, |frame| {
            bytes.extend_from_slice(frame);
            TransmitStatus::<()>::Accepted
        }) {
            Ok(Transmit::Accepted { .. }) => {}
            Err(OpenError::Network(Error::WouldBlock)) => break,
            other => panic!("TCP local output: {other:?}"),
        }
        assert!(matches!(
            service.ingest(runtime, owner, interface, &bytes, &mut budget),
            Ok(Ingest::Processed {
                result: Ok(crate::network::Receive::Tcp),
                ..
            })
        ));
    }
}
pub(super) fn with_service(
    run: impl FnOnce(&mut Service<'_>, &mut TestRuntime, InterfaceId, Pid, Pid),
) {
    let mut runtime = runtime(100_000);
    let server = spawn(&mut runtime, 100_000).pid;
    let client = spawn(&mut runtime, 100_000).pid;
    let mut storage = [SocketStorage::EMPTY; 4];
    let (mut rx, mut tx) = ([[0; 128]; 4], [[0; 128]; 4]);
    let mut buffers = core::array::from_fn::<_, 4, _>(|_| None);
    for (slot, (rx, tx)) in buffers.iter_mut().zip(rx.iter_mut().zip(tx.iter_mut())) {
        *slot = Some(Buffers::new(rx, tx).unwrap());
    }
    let (mut service, interface) = service(&mut storage, &mut buffers);
    run(&mut service, &mut runtime, interface, server, client);
}
fn open_pair(
    service: &mut Service<'_>,
    runtime: &mut TestRuntime,
    interface: InterfaceId,
    server: Pid,
    client: Pid,
    remote: [u16; 2],
) -> (u64, [u64; 2]) {
    service
        .authorize(
            runtime,
            server,
            Policy::tcp(
                interface,
                [80, 80],
                Ipv4::LOOPBACK,
                32,
                remote,
                [true, true],
            )
            .unwrap(),
        )
        .unwrap();
    service
        .authorize(
            runtime,
            client,
            Policy::tcp(
                interface,
                [53000, 53001],
                Ipv4::LOOPBACK,
                32,
                [80, 80],
                [true, true],
            )
            .unwrap(),
        )
        .unwrap();
    let listener = service
        .open_listener(
            server,
            TcpListen {
                local_port: 80,
                backlog: 2,
                read: true,
                write: true,
            },
        )
        .unwrap();
    let clients = core::array::from_fn(|at| {
        service
            .open_tcp(
                client,
                TcpOpen {
                    local_port: 53000 + at as u16,
                    peer: Some(SocketAddress {
                        ipv4: Ipv4::LOOPBACK.0,
                        port: 80,
                    }),
                    read: true,
                    write: true,
                },
            )
            .unwrap()
    });
    let owner = runtime.io_owner(server).unwrap();
    for now in (0..100).step_by(10) {
        poll_local(service, runtime, owner, interface, now);
    }
    (listener, clients)
}

#[test]
fn tcp4_backlog_provider_accepts_real_streams_and_final_listener_close_preserves_accepted_references(
) {
    with_service(|service, runtime, interface, server, client| {
        let (listener, clients) =
            open_pair(service, runtime, interface, server, client, [53000, 53001]);
        service.retain(listener).unwrap();
        assert_eq!(
            service.retire(listener),
            Ok(Retirement::Retained { references: 1 })
        );
        let first = service.accept(listener, true, true).unwrap();
        let second = service.accept(listener, true, true).unwrap();
        assert_ne!(first.object, second.object);
        assert_eq!([first.peer.port, second.peer.port], [53000, 53001]);
        assert_eq!(service.accept(listener, true, true), Err(Errno::Again));
        assert_eq!(service.retire(listener), Ok(Retirement::Closed));
        assert_eq!(service.accept(listener, true, true), Err(Errno::BadHandle));
        for (object, data) in clients.into_iter().zip([b"one", b"two"]) {
            assert_eq!(service.send(object, data), Ok(3));
        }
        let owner = runtime.io_owner(server).unwrap();
        for now in (100..200).step_by(10) {
            poll_local(service, runtime, owner, interface, now);
        }
        let mut bytes = [0; 8];
        for (accepted, data) in [first, second].into_iter().zip([b"one", b"two"]) {
            assert_eq!(service.receive(accepted.object, &mut bytes), Ok(3));
            assert_eq!(&bytes[..3], data);
        }
        for object in [first.object, second.object, clients[0], clients[1]] {
            SocketServices::close(service, object);
        }
        assert_eq!(
            (service.stats().sockets, service.stats().references),
            (0, 0)
        );
    });
}

#[test]
fn tcp4_backlog_provider_filters_peer_without_exposing_stream_and_enforces_accepted_rights() {
    with_service(|service, runtime, interface, server, client| {
        assert_eq!(
            service.open_listener(
                server,
                TcpListen {
                    local_port: 80,
                    backlog: 2,
                    read: true,
                    write: true
                }
            ),
            Err(Errno::Permission)
        );
        let (listener, clients) =
            open_pair(service, runtime, interface, server, client, [53001, 53001]);
        let before = service.stats().sockets;
        assert_eq!(service.accept(listener, true, true), Err(Errno::Permission));
        assert_eq!(
            service.stats().sockets,
            before,
            "forbidden peer does not create an exposed stream description"
        );
        let TcpAccepted { object, .. } = service.accept(listener, true, false).unwrap();
        assert_eq!(service.send(object, b"denied"), Err(Errno::Permission));
        assert_eq!(service.close_write(object), Err(Errno::Permission));
        assert_eq!(service.quiescence(object), Err(Errno::Permission));
        assert_eq!(service.retire(listener), Ok(Retirement::Closed));
        assert_eq!(service.send(clients[1], b"allowed"), Ok(7));
        let owner = runtime.io_owner(server).unwrap();
        for now in (100..200).step_by(10) {
            poll_local(service, runtime, owner, interface, now);
        }
        let mut bytes = [0; 8];
        assert_eq!(service.receive(object, &mut bytes), Ok(7));
        assert_eq!(&bytes[..7], b"allowed");
    });
}
