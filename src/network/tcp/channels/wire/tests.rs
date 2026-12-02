use super::*;
use crate::network::{
    egress::{TcpOrigin, Tuple},
    tcp::channels::WireBinding,
    Endpoint6, Ipv6,
};
use core::matches;
fn origin(node: &Node<'_>, port: u16) -> TcpOrigin {
    TcpOrigin {
        interface: node.interface,
        epoch: node.pool.transport.lease.epoch,
        tuple: Tuple::V4 {
            local: Endpoint {
                address: Ipv4([10, 0, 0, 1]),
                port,
            },
            peer: peer(),
        },
    }
}
#[test]
fn wire_binding_requires_full_tuple_epoch_and_exact_interface() {
    shared_pair(|a, b| {
        let channel = a.pool.connect(&a.network, 53000, peer()).unwrap();
        let valid = origin(a, 53000);
        assert_eq!(
            a.pool.wire_binding(&a.network, valid),
            Ok(WireBinding::Stream(channel))
        );
        let mut wrong = valid;
        wrong.epoch += 1;
        assert_eq!(
            a.pool.wire_binding(&a.network, wrong),
            Err(Failure::StaleSocket),
            "wire epoch must identify the original transport"
        );
        wrong = valid;
        wrong.interface = b.interface;
        assert_eq!(
            a.pool.wire_binding(&a.network, wrong),
            Err(Failure::StaleSocket),
            "wire interface must identify the original transport"
        );
        for (local_ip, local_port, peer_ip, peer_port) in [
            (2, 53000, 2, 80),
            (1, 53001, 2, 80),
            (1, 53000, 3, 80),
            (1, 53000, 2, 81),
        ] {
            let wrong = TcpOrigin {
                tuple: Tuple::V4 {
                    local: Endpoint {
                        address: Ipv4([10, 0, 0, local_ip]),
                        port: local_port,
                    },
                    peer: Endpoint {
                        address: Ipv4([10, 0, 0, peer_ip]),
                        port: peer_port,
                    },
                },
                ..valid
            };
            assert_eq!(
                a.pool.wire_binding(&a.network, wrong),
                Ok(WireBinding::TransportControl),
                "wire full tuple must distinguish both endpoints"
            );
        }
        let wrong = TcpOrigin {
            tuple: Tuple::V6 {
                local: Endpoint6 {
                    address: Ipv6::LOOPBACK,
                    port: 53000,
                },
                peer: Endpoint6 {
                    address: Ipv6::LOOPBACK,
                    port: 80,
                },
            },
            ..valid
        };
        assert_eq!(
            a.pool.wire_binding(&a.network, wrong),
            Ok(WireBinding::TransportControl)
        );
    });
}
#[test]
fn shared_port_pending_binding_becomes_exact_accepted_channel() {
    shared_pair(|a, b| {
        let (listener, clients, _, _) = two_handshakes(a, b);
        let observations = clients.map(|channel| TcpOrigin {
            interface: b.interface,
            epoch: b.pool.transport.lease.epoch,
            tuple: Tuple::V4 {
                local: peer(),
                peer: Endpoint {
                    address: Ipv4([10, 0, 0, 1]),
                    port: if channel == clients[0] { 53000 } else { 53001 },
                },
            },
        });
        for o in observations {
            assert_eq!(
                b.pool.wire_binding(&b.network, o),
                Ok(WireBinding::Listener(listener)),
                "wire pending stream belongs to the original listener"
            );
        }
        let first = b.pool.accept(&b.network, listener).unwrap();
        let accepted = observations
            .iter()
            .position(|o| matches!(o.tuple,Tuple::V4{peer,..} if peer==first.peer))
            .unwrap();
        assert_eq!(
            b.pool.wire_binding(&b.network, observations[accepted]),
            Ok(WireBinding::Stream(first.channel))
        );
        assert_eq!(
            b.pool.wire_binding(&b.network, observations[1 - accepted]),
            Ok(WireBinding::Listener(listener))
        );
        b.pool
            .release(&mut b.network, first.channel, Remove::AbortUnconfirmed)
            .unwrap();
        assert_eq!(
            b.pool.wire_binding(&b.network, observations[accepted]),
            Ok(WireBinding::TransportControl)
        );
    });
}
