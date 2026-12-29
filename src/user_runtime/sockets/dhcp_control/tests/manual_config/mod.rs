//! Real syscall49 op15 through the original Runtime copy, pin and budget gates.
use super::*;
use crate::user_runtime::sockets::{
    ManualConfigAction, ManualIpv4Config, ManualIpv4Route, MANUAL_CONFIG_BYTES, MANUAL_ROUTES,
};
use core::{assert, assert_eq};

fn manual() -> ManualIpv4Config {
    let mut routes = [None; MANUAL_ROUTES];
    routes[5] = Some(ManualIpv4Route {
        network: [0; 4],
        prefix: 0,
        gateway: Some([10, 0, 0, 1]),
        metric: 7,
    });
    ManualIpv4Config {
        address: [10, 0, 0, 42],
        prefix: 24,
        dns: [Some([10, 0, 0, 53]), None],
        routes,
    }
}
fn header(action: u64, out: u64, input: u64) -> [u64; 8] {
    [
        1,
        action,
        out,
        256,
        input,
        if action == 1 {
            MANUAL_CONFIG_BYTES as u64
        } else {
            0
        },
        0,
        0,
    ]
}
fn observed(io: &mut DhcpIo, pid: Pid) -> [u8; 256] {
    let mut bytes = [0; 256];
    io.0.control_manual_config(pid, ManualConfigAction::Read, &mut bytes)
        .unwrap();
    bytes
}

#[test]
fn manual_config_abi_requires_separate_exact_process_authority_and_roundtrips_sparse_routes() {
    on_stack(|| {
        let (mut r, p, _) = setup();
        let (n, id) = network();
        let mut io = DhcpIo(Service::new(n).unwrap());
        io.0.authorize_query(&mut r, p.pid, [id]).unwrap();
        io.0.authorize_dhcp(&mut r, p.pid, id, config()).unwrap();
        io.0.authorize_dhcp_policy(&mut r, p.pid).unwrap();
        let (out, input) = (STACK_BASE + 512, STACK_BASE + 1024);
        r.memory.write(p.space, input, &manual().encode()).unwrap();
        r.memory.write(p.space, out, &[0xa5; 256]).unwrap();
        assert_eq!(
            request(&mut r, p, &mut io, 15, header(1, out, input)),
            SysResult::Error(Errno::Permission)
        );
        assert_eq!(read(&mut r, p, out), [0xa5; 256]);
        assert_eq!(r.io_totals(), (256, 0));
        io.0.authorize_manual_config(&mut r, p.pid, id).unwrap();
        assert_eq!(
            io.0.authorize_manual_config(&mut r, p.pid, id),
            Err(Errno::Busy)
        );
        let before = r.io_totals();
        assert_eq!(
            request(&mut r, p, &mut io, 15, header(1, out, input)),
            SysResult::Return(256)
        );
        let applied = read(&mut r, p, out);
        assert_eq!(
            [
                word_at(&applied, 0),
                word_at(&applied, 8),
                word_at(&applied, 16),
                word_at(&applied, 32),
                word_at(&applied, 40)
            ],
            [1, 256, 1, 1, 1]
        );
        assert_eq!(&applied[96..], &manual().encode());
        assert_eq!(&applied[56..96], &[0; 40]);
        assert_eq!(r.io_totals(), (before.0 + 256, before.1 + 256));
        assert_eq!(r.stats().physical.pinned, 0);
        assert_eq!(
            request(&mut r, p, &mut io, 15, header(0, out, 0)),
            SysResult::Return(256)
        );
        assert_eq!(word_at(&read(&mut r, p, out), 40), 0);
        assert_eq!(
            request(&mut r, p, &mut io, 15, header(2, out, 0)),
            SysResult::Return(256)
        );
        assert_eq!(word_at(&read(&mut r, p, out), 32), 0);
        assert_eq!(&read(&mut r, p, out)[96..], &[0; 160]);
    });
}

#[test]
fn manual_config_abi_rejects_bad_input_and_complete_output_before_effect_or_charge() {
    on_stack(|| {
        let (mut r, p, _) = setup();
        let (n, id) = network();
        let mut io = DhcpIo(Service::new(n).unwrap());
        io.0.authorize_manual_config(&mut r, p.pid, id).unwrap();
        let (out, input) = (STACK_BASE + PAGE_SIZE - 128, STACK_BASE + 1024);
        let config = manual().encode();
        r.memory.write(p.space, input, &config).unwrap();
        let valid = header(1, out, input);
        for (index, value) in [(0, 0), (1, 3), (3, 255), (5, 159), (6, 1), (7, 1)] {
            let mut bad = valid;
            bad[index] = value;
            assert_eq!(
                request(&mut r, p, &mut io, 15, bad),
                SysResult::Error(Errno::Invalid)
            );
        }
        // The original ELF maps RX at USER_BASE+PAGE_SIZE, not USER_BASE.
        r.memory
            .check_access(
                p.space,
                USER_BASE + PAGE_SIZE,
                MANUAL_CONFIG_BYTES,
                crate::memory::Access::Read,
            )
            .unwrap();
        assert!(r
            .memory
            .check_access(
                p.space,
                USER_BASE + PAGE_SIZE,
                256,
                crate::memory::Access::Write
            )
            .is_err());
        for pointer in [
            0,
            USER_BASE,
            USER_BASE + PAGE_SIZE,
            STACK_BASE - 128,
            u64::MAX - 1,
        ] {
            let mut bad = valid;
            bad[2] = pointer;
            assert_eq!(
                request(&mut r, p, &mut io, 15, bad),
                SysResult::Error(Errno::Fault)
            );
            bad = valid;
            bad[4] = pointer;
            // Mapped ELF bytes are readable but are not a configuration record.
            let result = request(&mut r, p, &mut io, 15, bad);
            assert_eq!(
                result,
                SysResult::Error(if pointer == USER_BASE + PAGE_SIZE {
                    Errno::Invalid
                } else {
                    Errno::Fault
                })
            );
            assert_eq!(r.stats().physical.pinned, 0);
        }
        for at in [
            0,
            8,
            20,
            21,
            22,
            23,
            28,
            32,
            37,
            44,
            32 + 5 * 16 + 5,
            32 + 5 * 16 + 12,
        ] {
            let mut bad = config;
            bad[at] ^= 0xff;
            r.memory.write(p.space, input, &bad).unwrap();
            assert_eq!(
                request(&mut r, p, &mut io, 15, valid),
                SysResult::Error(Errno::Invalid)
            );
        }
        assert_eq!(r.io_totals(), (0, 0));
        assert_eq!(word_at(&observed(&mut io, p.pid), 32), 0);
        r.memory.write(p.space, input, &config).unwrap();
        assert_eq!(
            request(&mut r, p, &mut io, 15, valid),
            SysResult::Return(256)
        );
        assert_eq!(&read(&mut r, p, out)[96..], &config);
        assert_eq!(r.stats().physical.pinned, 0);
    });
}

#[test]
fn manual_config_abi_original_budget_denial_wait_and_provider_identity_preserve_state() {
    on_stack(|| {
        for burst in [128, 256] {
            let mut r = runtime();
            let p = r
                .spawn(
                    &elf(),
                    Spawn {
                        bandwidth: Bandwidth {
                            bytes: burst,
                            period: 100,
                            burst,
                        },
                        ..Spawn::default()
                    },
                )
                .unwrap();
            r.dispatch().unwrap();
            let (n, id) = network();
            let mut io = DhcpIo(Service::new(n).unwrap());
            io.0.authorize_manual_config(&mut r, p.pid, id).unwrap();
            let (out, input) = (STACK_BASE + 512, STACK_BASE + 1024);
            r.memory.write(p.space, input, &manual().encode()).unwrap();
            if burst == 256 {
                assert_eq!(
                    request(&mut r, p, &mut io, 15, header(0, out, 0)),
                    SysResult::Return(256)
                );
            }
            r.memory.write(p.space, out, &[0xa5; 256]).unwrap();
            let before = r.io_totals();
            assert_eq!(
                request(&mut r, p, &mut io, 15, header(1, out, input)),
                SysResult::Error(if burst == 128 {
                    Errno::Permission
                } else {
                    Errno::Again
                })
            );
            assert_eq!(r.io_totals(), before);
            assert_eq!(read(&mut r, p, out), [0xa5; 256]);
            assert_eq!(word_at(&observed(&mut io, p.pid), 32), 0);
            assert_eq!(r.stats().physical.pinned, 0);
            let (n, other) = network();
            let mut foreign = DhcpIo(Service::new(n).unwrap());
            assert_eq!(
                foreign.0.authorize_manual_config(&mut r, p.pid, other),
                Err(Errno::Permission)
            );
            assert_eq!(
                request(&mut r, p, &mut foreign, 15, header(1, out, input)),
                SysResult::Error(Errno::Permission)
            );
            assert_eq!(r.io_totals(), before);
            assert_eq!(r.stats().physical.pinned, 0);
        }
    });
}

#[test]
fn manual_config_abi_authority_is_not_inherited_and_exit_revokes_it_without_clearing_configuration()
{
    on_stack(|| {
        let (mut r, p, _) = setup();
        let (n, id) = network();
        let mut io = DhcpIo(Service::new(n).unwrap());
        io.0.authorize_manual_config(&mut r, p.pid, id).unwrap();
        let (out, input) = (STACK_BASE + 512, STACK_BASE + 1024);
        r.memory.write(p.space, input, &manual().encode()).unwrap();
        assert_eq!(
            request(&mut r, p, &mut io, 15, header(1, out, input)),
            SysResult::Return(256)
        );
        let child = match invoke(&mut r, &mut io, 19, [0, 0, 0]) {
            SysResult::Forked(b) => b,
            other => panic!("{other:?}"),
        };
        let mut bytes = [0xa5; 256];
        assert_eq!(
            io.0.control_manual_config(child.pid, ManualConfigAction::Clear, &mut bytes),
            Err(Errno::Permission)
        );
        assert_eq!(bytes, [0xa5; 256]);
        assert_eq!(invoke(&mut r, &mut io, 2, [0, 0, 0]), SysResult::Exited);
        assert_eq!(
            io.0.control_manual_config(p.pid, ManualConfigAction::Read, &mut bytes),
            Err(Errno::Permission)
        );
        io.0.authorize_manual_config(&mut r, child.pid, id).unwrap();
        assert_eq!(word_at(&observed(&mut io, child.pid), 32), 1);
        io.0.control_manual_config(child.pid, ManualConfigAction::Clear, &mut bytes)
            .unwrap();
        assert_eq!(word_at(&bytes, 32), 0);
    });
}
