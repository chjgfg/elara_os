use super::*;
use crate::user_runtime::linker::{TLS_BASE, TLS_POINTER};

pub(super) fn dynamic_elf(needed: &[&str], defined: bool) -> Vec<u8> {
    let mut b = elf();
    b.resize(16384, 0);
    for (at, value, n) in [
        (16, 3, 2),
        (24, 0x400, 8),
        (56, 5, 2),
        (72, 0, 8),
        (80, 0, 8),
        (96, 4096, 8),
        (120, 1, 4),
        (124, 6, 4),
        (128, 0x2000, 8),
        (136, 0x2000, 8),
        (152, 8192, 8),
        (160, 8192, 8),
        (168, 4096, 8),
        (176, 2, 4),
        (180, 6, 4),
        (184, 0x2000, 8),
        (192, 0x2000, 8),
        (208, 256, 8),
        (216, 256, 8),
        (224, 8, 8),
        (232, 7, 4),
        (236, 4, 4),
        (240, 0x2f00, 8),
        (248, 0x2f00, 8),
        (264, 8, 8),
        (272, 16, 8),
        (280, 16, 8),
        (288, 0x6474e552, 4),
        (292, 4, 4),
        (296, 0x2000, 8),
        (304, 0x2000, 8),
        (320, 4096, 8),
        (328, 4096, 8),
        (336, 1, 8),
    ] {
        put(&mut b, at, value, n);
    }
    let mut strings = b"\0value\0".to_vec();
    let mut tags = vec![
        (5, 0x2200),
        (6, 0x2280),
        (11, 24),
        (4, 0x2300),
        (7, 0x2380),
        (8, 24),
        (9, 24),
    ];
    for name in needed {
        tags.push((1, strings.len() as u64));
        strings.extend_from_slice(name.as_bytes());
        strings.push(0);
    }
    tags.push((10, strings.len() as u64));
    for (i, (tag, value)) in tags.into_iter().enumerate() {
        put(&mut b, 0x2000 + i * 16, tag, 8);
        put(&mut b, 0x2008 + i * 16, value, 8);
    }
    b[0x2200..0x2200 + strings.len()].copy_from_slice(&strings);
    put(&mut b, 0x2298, 1, 4);
    b[0x229c] = 0x11;
    put(&mut b, 0x229e, u64::from(defined), 2);
    put(&mut b, 0x22a0, if defined { 0x3100 } else { 0 }, 8);
    put(&mut b, 0x22a8, 8, 8);
    put(&mut b, 0x2300, 1, 4);
    put(&mut b, 0x2304, 2, 4);
    put(&mut b, 0x2380, 0x2c00, 8);
    put(&mut b, 0x2388, (1u64 << 32) | 1, 8);
    put(&mut b, 0x2f00, 23, 8);
    put(&mut b, 0x3100, 31, 8);
    b
}
fn value(r: &mut TestRuntime, p: Boot, at: u64) -> u64 {
    let mut b = [0; 8];
    r.read_user(p.pid, at, &mut b).unwrap();
    u64::from_le_bytes(b)
}
#[test]
fn eager_link_resolves_transitive_symbols_seals_relro_and_installs_private_tls() {
    let main = dynamic_elf(&["liba.so"], false);
    let a = dynamic_elf(&["libb.so"], false);
    let b = dynamic_elf(&[], true);
    let set = ExecutableSet {
        interpreter: None,
        main: &main,
        libraries: [
            Some(Library {
                name: "liba.so",
                bytes: &a,
            }),
            Some(Library {
                name: "libb.so",
                bytes: &b,
            }),
            None,
            None,
        ],
    };
    let mut r = runtime();
    let p = r.spawn_set(&set, Spawn::default()).unwrap();
    assert_eq!(p.entry, USER_BASE + 0x400);
    assert_eq!(p.tls, TLS_POINTER);
    assert_eq!(value(&mut r, p, USER_BASE + 0x2c00), USER_BASE + 0x20_3100);
    assert_eq!(
        value(&mut r, p, USER_BASE + 0x10_2c00),
        USER_BASE + 0x20_3100
    );
    assert_eq!(
        r.memory
            .check_access(p.space, USER_BASE + 0x2c00, 8, Access::Write),
        Err(VmError::Permission)
    );
    assert!(r
        .memory
        .check_access(p.space, USER_BASE + 0x3100, 8, Access::Write)
        .is_ok());
    assert_eq!(value(&mut r, p, TLS_POINTER - 16), 23);
    assert_eq!(value(&mut r, p, TLS_POINTER - 8), 0);
    assert_eq!(value(&mut r, p, TLS_POINTER), TLS_POINTER);
    assert_eq!(value(&mut r, p, TLS_POINTER + 64), TLS_POINTER - 16);
    r.dispatch().unwrap();
    for n in [5, 6, 7] {
        assert_eq!(
            call(&mut r, &mut io(), n, [TLS_BASE, 1, 0]),
            SysResult::Error(Errno::Invalid),
            "heap call changed loader-owned TLS"
        );
    }
    let q = r.spawn_set(&set, Spawn::default()).unwrap();
    r.memory
        .write(p.space, TLS_POINTER - 16, &99u64.to_le_bytes())
        .unwrap();
    assert_eq!(value(&mut r, q, TLS_POINTER - 16), 23);
    for p in [p, q] {
        r.exit(p.pid, Exit::Code(0)).unwrap();
    }
    r.dispatch().unwrap();
    assert_eq!(r.stats().physical.free, 128);
}
#[test]
fn link_rejects_missing_duplicate_or_unrequested_libraries_and_undefined_strong_symbols_atomically()
{
    let main = dynamic_elf(&["liba.so"], false);
    let lib = dynamic_elf(&[], false);
    let mut set = ExecutableSet::single(&main);
    let mut r = runtime();
    let before = r.stats();
    assert!(r.spawn_set(&set, Spawn::default()).is_err());
    set.libraries[0] = Some(Library {
        name: "liba.so",
        bytes: &lib,
    });
    assert!(r.spawn_set(&set, Spawn::default()).is_err());
    set.libraries[1] = set.libraries[0];
    assert!(r.spawn_set(&set, Spawn::default()).is_err());
    assert_eq!(r.stats(), before);
    let plain = elf();
    let set = ExecutableSet {
        interpreter: None,
        main: &plain,
        libraries: set.libraries,
    };
    assert!(r.spawn_set(&set, Spawn::default()).is_err());
    assert_eq!(r.stats(), before);
}
#[test]
fn relocation_targets_types_overflow_and_tls_capacity_fail_before_publication() {
    for mode in 0..5 {
        let mut main = dynamic_elf(&[], true);
        match mode {
            0 => put(&mut main, 0x2380, 0x400, 8), // executable text relocation
            1 => put(&mut main, 0x2388, (1u64 << 32) | 37, 8), // IFUNC resolver never executed
            2 => {
                put(&mut main, 0x2388, (1u64 << 32) | 10, 8);
                put(&mut main, 0x2390, u64::MAX >> 1, 8);
            }
            3 => put(&mut main, 272, 8192, 8),
            _ => put(&mut main, 0x2380, u64::MAX, 8),
        }
        let mut r = runtime();
        let before = r.stats();
        assert!(r.spawn(&main, Spawn::default()).is_err(), "mode {mode}");
        assert_eq!(r.stats(), before);
    }
}
#[test]
fn tls_relocations_and_relative_bias_have_distinct_semantics() {
    for (kind, expected) in [
        (8, USER_BASE + 0x3100),
        (16, 1),
        (17, 0),
        (18, (-16i64) as u64),
    ] {
        let mut main = dynamic_elf(&[], true);
        let info = if kind == 8 { 8 } else { (1u64 << 32) | kind };
        put(&mut main, 0x2388, info, 8);
        if kind == 8 {
            put(&mut main, 0x2390, 0x3100, 8);
        } else {
            main[0x229c] = 0x16;
            put(&mut main, 0x22a0, 0, 8);
        }
        let mut r = runtime();
        let p = r.spawn(&main, Spawn::default()).unwrap();
        assert_eq!(value(&mut r, p, USER_BASE + 0x2c00), expected);
    }
}
#[test]
fn weak_and_protected_symbols_obey_scope_instead_of_accidental_dependency_order() {
    let mut main = dynamic_elf(&["liba.so"], true);
    main[0x229c] = 0x21;
    let mut lib = dynamic_elf(&[], true);
    put(&mut lib, 0x22a0, 0x3108, 8);
    let mut r = runtime();
    let set = ExecutableSet {
        interpreter: None,
        main: &main,
        libraries: [
            Some(Library {
                name: "liba.so",
                bytes: &lib,
            }),
            None,
            None,
            None,
        ],
    };
    let p = r.spawn_set(&set, Spawn::default()).unwrap();
    assert_eq!(value(&mut r, p, USER_BASE + 0x2c00), USER_BASE + 0x10_3108);
    main[0x229d] = 3;
    let set = ExecutableSet {
        interpreter: None,
        main: &main,
        libraries: [
            Some(Library {
                name: "liba.so",
                bytes: &lib,
            }),
            None,
            None,
            None,
        ],
    };
    let p = r.spawn_set(&set, Spawn::default()).unwrap();
    assert_eq!(value(&mut r, p, USER_BASE + 0x2c00), USER_BASE + 0x3100);
}
#[test]
fn protected_symbols_export_but_hidden_and_internal_definitions_stay_local() {
    for visibility in 0..=3 {
        let main = dynamic_elf(&["liba.so"], false);
        let mut lib = dynamic_elf(&[], true);
        lib[0x229d] = visibility;
        let set = ExecutableSet {
            interpreter: None,
            main: &main,
            libraries: [
                Some(Library {
                    name: "liba.so",
                    bytes: &lib,
                }),
                None,
                None,
                None,
            ],
        };
        let mut r = runtime();
        let before = r.stats();
        let loaded = r.spawn_set(&set, Spawn::default());
        if visibility == 0 || visibility == 3 {
            assert!(loaded.is_ok());
            let p = loaded.expect("default/protected definitions remain exported");
            assert_eq!(value(&mut r, p, USER_BASE + 0x2c00), USER_BASE + 0x10_3100);
        } else {
            assert!(
                loaded.is_err(),
                "internal/hidden definition escaped its image"
            );
            assert_eq!(r.stats(), before);
        }
    }
}
#[test]
fn set_tls_validates_mapping_and_fork_keeps_an_independent_pointer() {
    let mut r = runtime();
    let p = r.spawn(&elf(), Spawn::default()).unwrap();
    r.dispatch().unwrap();
    for at in [1, USER_BASE, USER_END - 7, u64::MAX] {
        assert_eq!(r.set_tls(p.pid, at), Err(Errno::Fault));
    }
    assert_eq!(r.set_tls(p.pid, TLS_BASE), Err(Errno::Fault));
    r.set_tls(p.pid, STACK_BASE).unwrap();
    let child = r.fork(p.pid, &mut io()).unwrap();
    assert_eq!(child.tls, STACK_BASE);
    r.set_tls(p.pid, 0).unwrap();
    assert_eq!(r.tls(p.pid).unwrap(), 0);
    assert_eq!(r.tls(child.pid).unwrap(), STACK_BASE);
}
