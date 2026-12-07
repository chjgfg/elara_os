use super::*;
use crate::network::Ipv4;
use crate::network_runtime::sockets::PolicySet;

fn interface() -> InterfaceId {
    // Policy predicates do not operate hardware or instantiate a transport.
    InterfaceId {
        instance: 1,
        slot: 0,
        generation: 1,
    }
}
fn request(peer: Ipv6, read: bool, write: bool) -> Echo6Open {
    Echo6Open {
        peer: peer.0,
        read,
        write,
    }
}

#[test]
fn echo6_policy_rejects_invalid_prefix_noncanonical_network_and_empty_rights() {
    let i = interface();
    assert_eq!(
        Policy::echo6(i, Ipv6([0; 16]), 129, [true; 2]),
        Err(Errno::Invalid)
    );
    assert_eq!(
        Policy::echo6(i, Ipv6::LOOPBACK, 64, [true; 2]),
        Err(Errno::Invalid)
    );
    assert_eq!(
        Policy::echo6(i, Ipv6::LOOPBACK, 128, [false; 2]),
        Err(Errno::Invalid)
    );
}

#[test]
fn echo6_policy_checks_full_prefix_and_both_directions_without_ports() {
    let network = Ipv6([0x20, 1, 0x0d, 0xb8, 1, 2, 3, 4, 0, 0, 0, 0, 0, 0, 0, 0]);
    let mut peer = network;
    peer.0[15] = 1;
    let grant = Policy::echo6(interface(), network, 64, [true, false]).unwrap();
    assert!(grant.allows_echo6(request(peer, true, false)));
    assert!(!grant.allows_echo6(request(peer, false, true)));
    assert!(!grant.allows_echo6(request(peer, true, true)));
    assert!(!grant.allows_echo6(request(peer, false, false)));
    peer.0[7] ^= 1;
    assert!(!grant.allows_echo6(request(peer, true, false)));
    let write = Policy::echo6(interface(), Ipv6::LOOPBACK, 128, [false, true]).unwrap();
    assert!(write.allows_echo6(request(Ipv6::LOOPBACK, false, true)));
    assert!(!write.allows_echo6(request(Ipv6::LOOPBACK, true, false)));
}

#[test]
fn echo6_policy_refuses_unspecified_multicast_and_every_other_family_grant() {
    let i = interface();
    let grant = Policy::echo6(i, Ipv6([0; 16]), 0, [true; 2]).unwrap();
    assert!(grant.allows_echo6(request(Ipv6::LOOPBACK, true, true)));
    assert!(!grant.allows_echo6(request(Ipv6([0; 16]), true, true)));
    let mut multicast = [0; 16];
    multicast[0] = 0xff;
    multicast[15] = 1;
    assert!(!grant.allows_echo6(request(Ipv6(multicast), true, true)));
    let others = [
        Policy::echo(i, Ipv4::LOOPBACK, 32, [true; 2]).unwrap(),
        Policy::udp6(i, [1; 2], Ipv6::LOOPBACK, 128, [1; 2], [true; 2]).unwrap(),
        Policy::tcp6(i, [1; 2], Ipv6::LOOPBACK, 128, [1; 2], [true; 2]).unwrap(),
    ];
    for other in others {
        assert!(!other.allows_echo6(request(Ipv6::LOOPBACK, true, true)));
    }
}

#[test]
fn echo6_policy_set_has_an_independent_slot_and_preserves_all_five_old_slots() {
    let i = interface();
    let echo6 = Policy::echo6(i, Ipv6::LOOPBACK, 128, [true; 2]).unwrap();
    let others = [
        Policy::udp(i, [1; 2], Ipv4::LOOPBACK, 32, [1; 2], [true; 2]).unwrap(),
        Policy::tcp(i, [1; 2], Ipv4::LOOPBACK, 32, [1; 2], [true; 2]).unwrap(),
        Policy::udp6(i, [1; 2], Ipv6::LOOPBACK, 128, [1; 2], [true; 2]).unwrap(),
        Policy::tcp6(i, [1; 2], Ipv6::LOOPBACK, 128, [1; 2], [true; 2]).unwrap(),
        Policy::echo(i, Ipv4::LOOPBACK, 32, [true; 2]).unwrap(),
    ];
    for other in others {
        for reversed in [false, true] {
            let pair = if reversed {
                PolicySet::pair(echo6, other)
            } else {
                PolicySet::pair(other, echo6)
            }
            .unwrap();
            assert_eq!(pair.get(Protocol::Echo6), Ok(echo6));
            assert_eq!(pair.get(other.protocol), Ok(other));
            assert_eq!(pair.iter().count(), 2);
        }
        assert_eq!(
            PolicySet::single(other).get(Protocol::Echo6),
            Err(Errno::Permission)
        );
    }
    assert_eq!(PolicySet::pair(echo6, echo6), Err(Errno::Invalid));
}
