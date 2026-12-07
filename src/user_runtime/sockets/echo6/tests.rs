use super::*;
use crate::user_runtime::ipc::Kind;

#[test]
fn echo6_request_preserves_every_address_byte_and_direction() {
    let peer = [
        0x20, 1, 0x0d, 0xb8, 0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc, 0xde, 0xf0, 0x13, 0x57, 0x24, 0x68,
    ];
    for rights in 1u64..=3 {
        let mut header = [0; 64];
        for (index, value) in [
            10u64,
            0,
            0x20010db812345678,
            0x9abcdef013572468,
            rights,
            1,
            0,
            0,
        ]
        .into_iter()
        .enumerate()
        {
            header[index * 8..index * 8 + 8].copy_from_slice(&value.to_le_bytes());
        }
        assert_eq!(
            request(&header),
            Echo6Open {
                peer,
                read: rights & 1 != 0,
                write: rights & 2 != 0,
            }
        );
    }
}

#[test]
fn echo6_real_open_dispatch_keeps_echo_atomic_kind_and_all_old_kinds() {
    for protocol in [9, 10] {
        assert!(
            super::super::handle_kind(protocol) == Kind::NetworkEcho,
            "Echo protocols must not enter partial-stream semantics"
        );
    }
    for protocol in [1, 5] {
        assert!(super::super::handle_kind(protocol) == Kind::Network);
    }
    for protocol in [4, 8] {
        assert!(super::super::handle_kind(protocol) == Kind::NetworkListener);
    }
    for protocol in [2, 3, 6, 7] {
        assert!(super::super::handle_kind(protocol) == Kind::NetworkStream);
    }
}
