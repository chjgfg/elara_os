use super::link_tests::dynamic_elf;
use super::*;
use crate::user_runtime::linker::TLS_POINTER;

pub(super) const PATH: &str = "/lib/ld-elara.so";
fn prepend(b: &mut [u8], kind: u64, offset: u64, address: u64, bytes: u64) {
    let count = u16::from_le_bytes([b[56], b[57]]) as usize;
    b.copy_within(64..64 + count * 56, 120);
    b[64..120].fill(0);
    for (at, value, n) in [
        (56, count as u64 + 1, 2),
        (64, kind, 4),
        (68, 4, 4),
        (72, offset, 8),
        (80, address, 8),
        (96, bytes, 8),
        (104, bytes, 8),
        (112, 1, 8),
    ] {
        put(b, at, value, n);
    }
}
pub(super) fn main_image() -> Vec<u8> {
    interpreted(dynamic_elf(&[], true))
}
fn interpreted(mut b: Vec<u8>) -> Vec<u8> {
    prepend(&mut b, 3, 0x380, 0x380, PATH.len() as u64 + 1);
    b[0x380..0x380 + PATH.len()].copy_from_slice(PATH.as_bytes());
    b[0x380 + PATH.len()] = 0;
    b
}
pub(super) fn interpreter() -> Vec<u8> {
    dynamic_elf(&[], true)
}
fn set<'a>(main: &'a [u8], interpreter: &'a [u8]) -> ExecutableSet<'a> {
    let mut set = ExecutableSet::single(main);
    set.interpreter = Some(Interpreter {
        path: PATH,
        bytes: interpreter,
    });
    set
}
fn value(r: &mut TestRuntime, p: Boot, at: u64) -> u64 {
    let mut b = [0; 8];
    r.read_user(p.pid, at, &mut b).unwrap();
    u64::from_le_bytes(b)
}
fn aux(r: &mut TestRuntime, p: Boot) -> BTreeMap<u64, u64> {
    let argc = value(r, p, p.stack);
    let mut at = p.stack + (argc + 2) * 8;
    while value(r, p, at) != 0 {
        at += 8;
    }
    at += 8;
    let mut result = BTreeMap::new();
    while value(r, p, at) != 0 {
        assert!(result
            .insert(value(r, p, at), value(r, p, at + 8))
            .is_none());
        at += 16;
    }
    assert_eq!(value(r, p, at + 8), 0);
    result
}
#[test]
fn startup_uses_interpreter_entry_and_main_headers_without_changing_argv_envp() {
    let (main, interpreter) = (main_image(), interpreter());
    let mut r = runtime();
    let p = r
        .spawn_set(
            &set(&main, &interpreter),
            Spawn {
                args: &[b"prog", b"arg"],
                env: &[b"K=V"],
                ..Spawn::default()
            },
        )
        .unwrap();
    assert_eq!(
        p.entry,
        INTERPRETER_BASE + 0x400,
        "interpreter was bypassed"
    );
    assert_eq!(p.stack % 16, 0);
    assert_eq!(value(&mut r, p, p.stack), 2);
    let mut string = [0; 5];
    let address = value(&mut r, p, p.stack + 8);
    r.read_user(p.pid, address, &mut string).unwrap();
    assert_eq!(&string, b"prog\0");
    let address = value(&mut r, p, p.stack + 32);
    r.read_user(p.pid, address, &mut string[..4]).unwrap();
    assert_eq!(&string[..4], b"K=V\0");
    let a = aux(&mut r, p);
    for (kind, expected) in [
        (3, USER_BASE + 64),
        (4, 56),
        (5, 6),
        (6, 4096),
        (7, INTERPRETER_BASE),
        (9, USER_BASE + 0x400),
        (AT_ELARA_LINKER, 1),
    ] {
        assert_eq!(a.get(&kind), Some(&expected), "wrong interpreter auxv");
    }
    assert_eq!(r.dispatch().unwrap().unwrap().entry, p.entry);
}
#[test]
fn malformed_interpreter_paths_extents_order_and_duplicates_fail_before_allocation() {
    let mut r = runtime();
    let before = r.stats();
    for case in 0..12 {
        let mut b = main_image();
        match case {
            0 => b[0x380] = b'x',
            1 => b[0x381] = b'/',
            2 => b[0x383] = 0,
            3 => b[0x380 + PATH.len()] = 1,
            4 => b[0x383] = b'\\',
            5 => b[0x383] = 0xff,
            6 => put(&mut b, 96, 0, 8),
            7 => put(&mut b, 96, 257, 8),
            8 => put(&mut b, 72, u64::MAX, 8),
            9 => {
                let h = b[64..120].to_vec();
                b.copy_within(120..176, 64);
                b[120..176].copy_from_slice(&h);
            }
            10 => prepend(&mut b, 3, 0x380, 0x380, PATH.len() as u64 + 1),
            _ => {
                b[0x380..0x384].copy_from_slice(b"/../");
            }
        }
        assert!(
            r.spawn_set(&set(&b, &interpreter()), Spawn::default())
                .is_err(),
            "accepted malformed interpreter {case}"
        );
        assert_eq!(r.stats(), before);
    }
}
#[test]
fn phdr_must_describe_the_real_file_backed_table_and_not_an_alias() {
    let mut b = main_image();
    prepend(&mut b, 6, 64, 64, 7 * 56);
    let image = Image::parse(&b).unwrap();
    assert_eq!(
        image.headers,
        Some(ProgramHeaders {
            address: USER_BASE + 64,
            count: 7
        })
    );
    for case in 0..6 {
        let mut broken = b.clone();
        match case {
            0 => put(&mut broken, 80, 128, 8),
            1 => put(&mut broken, 72, 128, 8),
            2 => put(&mut broken, 96, 56, 8),
            3 => put(&mut broken, 104, 56, 8),
            4 => {
                put(&mut broken, 184, 4096, 8);
                put(&mut broken, 192, 0, 8);
            }
            _ => prepend(&mut broken, 6, 64, 64, 8 * 56),
        }
        assert!(
            Image::parse(&broken).is_err(),
            "accepted forged PHDR {case}"
        );
    }
    let mut unmapped = main_image();
    put(&mut unmapped, 128, 4096, 8);
    assert!(
        Image::parse(&unmapped).is_err(),
        "unmapped main PHDR was published"
    );
    assert!(
        Image::parse(&elf()).is_ok(),
        "direct ELF gained a PHDR requirement"
    );
}
#[test]
fn requested_interpreter_snapshot_is_mandatory_exact_and_never_incidental() {
    let (main, loader) = (main_image(), interpreter());
    let mut r = runtime();
    let before = r.stats();
    assert!(
        r.spawn(&main, Spawn::default()).is_err(),
        "missing interpreter accepted"
    );
    let mut supplied = set(&main, &loader);
    supplied.interpreter.as_mut().unwrap().path = "/lib/other.so";
    assert!(
        r.spawn_set(&supplied, Spawn::default()).is_err(),
        "wrong interpreter accepted"
    );
    let plain = elf();
    supplied.main = &plain;
    assert!(
        r.spawn_set(&supplied, Spawn::default()).is_err(),
        "incidental interpreter mapped"
    );
    assert_eq!(r.stats(), before);
    assert_eq!(set(&main, &loader).bytes(), main.len() + loader.len());
}
#[test]
fn nested_interpreters_dependencies_and_nonexecutable_loader_entries_are_rejected() {
    let main = main_image();
    let mut r = runtime();
    let before = r.stats();
    let mut bad_entry = interpreter();
    put(&mut bad_entry, 24, 0x3100, 8);
    for bad in [main_image(), dynamic_elf(&["liba.so"], true), bad_entry] {
        assert!(
            r.spawn_set(&set(&main, &bad), Spawn::default()).is_err(),
            "recursive loader accepted"
        );
        assert_eq!(r.stats(), before);
    }
    assert!(Image::parse_library(&main, INTERPRETER_BASE).is_err());
}
#[test]
fn interpreter_and_application_symbol_scopes_cannot_satisfy_each_others_imports() {
    let mut r = runtime();
    let before = r.stats();
    for main_defines in [true, false] {
        let main = interpreted(dynamic_elf(&[], main_defines));
        let loader = dynamic_elf(&[], !main_defines);
        assert!(
            r.spawn_set(&set(&main, &loader), Spawn::default()).is_err(),
            "interpreter scope leaked"
        );
        assert_eq!(r.stats(), before);
    }
}
#[test]
fn interpreter_tls_relocations_relro_and_fork_share_authority_but_not_mutable_pages() {
    let (main, loader) = (main_image(), interpreter());
    let mut r = runtime();
    let p = r.spawn_set(&set(&main, &loader), Spawn::default()).unwrap();
    assert_eq!(value(&mut r, p, USER_BASE + 0x2c00), USER_BASE + 0x3100);
    assert_eq!(
        value(&mut r, p, INTERPRETER_BASE + 0x2c00),
        INTERPRETER_BASE + 0x3100
    );
    assert_eq!(value(&mut r, p, TLS_POINTER - 16), 23);
    assert_eq!(value(&mut r, p, TLS_POINTER - 32), 23);
    assert_eq!(value(&mut r, p, TLS_POINTER + 64), TLS_POINTER - 16);
    assert_eq!(value(&mut r, p, TLS_POINTER + 80), TLS_POINTER - 32);
    assert_eq!(
        r.memory
            .check_access(p.space, INTERPRETER_BASE + 0x2c00, 8, Access::Write),
        Err(VmError::Permission)
    );
    r.dispatch().unwrap();
    let child = r.fork(p.pid, &mut io()).unwrap();
    assert_eq!(child.entry, p.entry);
    r.memory
        .write(child.space, TLS_POINTER - 32, &99u64.to_le_bytes())
        .unwrap();
    assert_eq!(value(&mut r, p, TLS_POINTER - 32), 23);
    assert_eq!(value(&mut r, child, TLS_POINTER - 32), 99);
    for pid in [child.pid, p.pid] {
        r.exit(pid, Exit::Code(0)).unwrap();
    }
    r.dispatch().unwrap();
    assert_eq!(r.stats().physical.free, 128);
}
#[test]
fn interpreter_memory_overlap_tls_capacity_and_backend_failures_leave_no_process() {
    let (main, loader) = (main_image(), interpreter());
    let mut r = runtime();
    let before = r.stats();
    for _ in 0..12 {
        assert!(r
            .spawn_set(
                &set(&main, &loader),
                Spawn {
                    pages: 7,
                    ..Spawn::default()
                }
            )
            .is_err());
        assert_eq!(r.stats(), before);
    }
    let mut overlap = loader.clone();
    put(&mut overlap, 16, 2, 2);
    put(&mut overlap, 24, USER_BASE + 0x400, 8);
    for at in [80, 136, 192, 248, 304] {
        let v = super::super::elf::word(&overlap, at, 8).unwrap();
        put(&mut overlap, at, v + USER_BASE, 8);
    }
    assert!(r
        .spawn_set(&set(&main, &overlap), Spawn::default())
        .is_err());
    let mut huge = main.clone();
    put(&mut huge, 328, 4096, 8);
    assert!(r.spawn_set(&set(&huge, &loader), Spawn::default()).is_err());
    assert_eq!(r.stats(), before);
    let mut r = runtime_failure(true);
    let before = r.stats();
    assert!(r.spawn_set(&set(&main, &loader), Spawn::default()).is_err());
    assert_eq!(r.stats(), before);
}
#[test]
fn fixed_executable_interpreter_has_zero_at_base_and_a_checked_executable_entry() {
    let main = main_image();
    let mut loader = elf();
    put(&mut loader, 24, INTERPRETER_BASE + 4096, 8);
    put(&mut loader, 80, INTERPRETER_BASE + 4096, 8);
    let mut r = runtime();
    let p = r.spawn_set(&set(&main, &loader), Spawn::default()).unwrap();
    assert_eq!(p.entry, INTERPRETER_BASE + 4096);
    assert_eq!(aux(&mut r, p).get(&7), Some(&0));
}
#[test]
fn default_file_service_cannot_invent_interpreter_authority() {
    struct Single {
        key: ServiceKey,
        main: Vec<u8>,
        loads: usize,
    }
    impl FileServices for Single {
        fn key(&self) -> &ServiceKey {
            &self.key
        }
        fn executable(&mut self, _: Pid, _: &str, _: usize) -> Result<&[u8], Errno> {
            self.loads += 1;
            Ok(&self.main)
        }
    }
    impl DeviceIo for Single {
        fn read(&mut self, _: u64, _: &mut [u8]) -> IoResult {
            IoResult::Failed {
                completed: 0,
                error: Errno::BadHandle,
            }
        }
        fn write(&mut self, _: u64, _: &[u8]) -> IoResult {
            IoResult::Failed {
                completed: 0,
                error: Errno::BadHandle,
            }
        }
        fn files(&mut self) -> Option<&mut dyn FileServices> {
            Some(self)
        }
    }
    let mut r = runtime();
    let p = r.spawn(&elf(), Spawn::default()).unwrap();
    r.dispatch().unwrap();
    let before = r.stats();
    let mut f = Single {
        key: ServiceKey::new().unwrap(),
        main: main_image(),
        loads: 0,
    };
    assert!(r
        .spawn_path(p.pid, "/bin/interpreted", &[], &[], &[], &mut f)
        .is_err());
    assert_eq!(f.loads, 1);
    assert_eq!(r.stats(), before);
    assert_eq!(r.io_totals().1, 16384);
}
#[test]
fn all_four_libraries_and_interpreter_keep_contiguous_distinct_tls_module_ids() {
    let mut main = interpreted(dynamic_elf(
        &["liba.so", "libb.so", "libc.so", "libd.so"],
        true,
    ));
    let mut library = dynamic_elf(&[], true);
    // Actual file extents are smaller than the in-memory writable/BSS extent.
    put(&mut main, 208, 0x1200, 8);
    main.truncate(0x3200);
    put(&mut library, 152, 0x1200, 8);
    library.truncate(0x3200);
    let mut set = set(&main, &library);
    for (i, name) in ["liba.so", "libb.so", "libc.so", "libd.so"]
        .into_iter()
        .enumerate()
    {
        set.libraries[i] = Some(Library {
            name,
            bytes: &library,
        });
    }
    assert!(set.bytes() <= EXEC_SET_BYTES);
    let mut r = runtime();
    let p = r.spawn_set(&set, Spawn::default()).unwrap();
    assert_eq!(p.entry, INTERPRETER_BASE + 0x400);
    for module in 1..=6 {
        assert_eq!(
            value(&mut r, p, TLS_POINTER + 48 + module * 16),
            TLS_POINTER - module * 16
        );
        assert_eq!(value(&mut r, p, TLS_POINTER - module * 16), 23);
    }
}
#[test]
fn explicit_snapshots_cannot_bypass_per_image_or_combined_executable_limits() {
    let main = interpreted(dynamic_elf(
        &["liba.so", "libb.so", "libc.so", "libd.so"],
        true,
    ));
    let library = interpreter();
    let mut set = set(&main, &library);
    for (i, name) in ["liba.so", "libb.so", "libc.so", "libd.so"]
        .into_iter()
        .enumerate()
    {
        set.libraries[i] = Some(Library {
            name,
            bytes: &library,
        });
    }
    let mut r = runtime();
    let before = r.stats();
    assert!(set.bytes() > EXEC_SET_BYTES);
    assert!(
        matches!(
            r.spawn_set(&set, Spawn::default()),
            Err(Error::Elf(ElfError::Capacity))
        ),
        "explicit snapshots exceeded combined executable limit"
    );
    let mut oversized = library.clone();
    oversized.push(0);
    for image in [
        ExecutableSet::single(&oversized),
        super::interpreter_tests::set(&main_image(), &oversized),
    ] {
        assert!(
            matches!(
                r.spawn_set(&image, Spawn::default()),
                Err(Error::Elf(ElfError::Capacity))
            ),
            "oversized explicit image accepted"
        );
    }
    assert_eq!(r.stats(), before);
}
