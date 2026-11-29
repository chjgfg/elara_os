use super::link_tests::dynamic_elf;
use super::*;

fn tag(b: &mut [u8], key: u64, value: u64) {
    let at = (0x2000..0x2200)
        .step_by(16)
        .find(|&at| u64::from_le_bytes(b[at..at + 8].try_into().unwrap()) == 0)
        .unwrap();
    put(b, 208, 512, 8);
    put(b, 216, 512, 8);
    put(b, at, key, 8);
    put(b, at + 8, value, 8);
}
fn indirect(symbol: bool) -> Vec<u8> {
    let mut b = dynamic_elf(&[], true);
    if symbol {
        b[0x229c] = 0x1a;
        put(&mut b, 0x22a0, 0x400, 8);
    } else {
        put(&mut b, 0x2388, 37, 8);
        put(&mut b, 0x2390, 0x400, 8);
    }
    b
}
#[test]
fn ifunc_and_irelative_execute_only_through_user_callback_and_seal_after_valid_result() {
    for symbol in [false, true] {
        let mut r = runtime();
        let p = r.spawn(&indirect(symbol), Spawn::default()).unwrap();
        let mut bytes = [0; 8];
        r.read_user(p.pid, USER_BASE + 0x2c00, &mut bytes).unwrap();
        assert_eq!(
            u64::from_le_bytes(bytes),
            0,
            "resolver was treated as its result"
        );
        r.dispatch().unwrap();
        assert_eq!(r.loader_step(p.pid, 0, 0), Ok(USER_BASE + 0x400));
        assert_eq!(
            r.loader_step(p.pid, 0, USER_BASE + 0x3100),
            Err(Errno::Permission),
            "non-executable IFUNC accepted"
        );
        assert_eq!(r.loader_step(p.pid, 0, USER_BASE + 0x408), Ok(0));
        r.read_user(p.pid, USER_BASE + 0x2c00, &mut bytes).unwrap();
        assert_eq!(
            u64::from_le_bytes(bytes),
            USER_BASE + 0x408,
            "IFUNC result not committed"
        );
        assert_eq!(
            r.memory
                .check_access(p.space, USER_BASE + 0x2c00, 8, Access::Write),
            Err(VmError::Permission),
            "IFUNC left RELRO writable"
        );
        assert_eq!(r.loader_step(p.pid, 0, 0), Ok(0));
    }
}
#[test]
fn constructor_arrays_preinit_and_reverse_destructors_run_once_in_order() {
    let mut b = dynamic_elf(&[], true);
    tag(&mut b, 32, 0x3000);
    tag(&mut b, 33, 8);
    tag(&mut b, 12, 0x410);
    tag(&mut b, 13, 0x450);
    tag(&mut b, 25, 0x3008);
    tag(&mut b, 27, 16);
    tag(&mut b, 26, 0x3018);
    tag(&mut b, 28, 16);
    for (i, v) in [0x400, 0x420, 0x430, 0x460, 0x470].into_iter().enumerate() {
        put(&mut b, 0x3000 + i * 8, USER_BASE + v, 8);
    }
    let mut r = runtime();
    let p = r.spawn(&b, Spawn::default()).unwrap();
    r.dispatch().unwrap();
    assert_eq!(r.loader_step(p.pid, 1, 0), Err(Errno::Busy));
    for address in [0x400, 0x410, 0x420, 0x430, 0] {
        assert_eq!(
            r.loader_step(p.pid, 0, 0),
            Ok(if address == 0 { 0 } else { USER_BASE + address })
        );
    }
    for address in [0x470, 0x460, 0x450, 0, 0] {
        assert_eq!(
            r.loader_step(p.pid, 1, 0),
            Ok(if address == 0 { 0 } else { USER_BASE + address })
        );
    }
}
#[test]
fn invalid_lifecycle_metadata_rejects_before_allocating_and_bad_array_function_cannot_escape() {
    for mode in 0..4 {
        let mut b = dynamic_elf(&[], true);
        match mode {
            0 => tag(&mut b, 12, 0x3100),
            1 => {
                tag(&mut b, 25, 0x3000);
                tag(&mut b, 27, 257);
            }
            2 => tag(&mut b, 25, 0x3000),
            _ => {
                b[0x229c] = 0x1a;
            }
        }
        let mut r = runtime();
        let before = r.stats();
        assert!(
            r.spawn(&b, Spawn::default()).is_err(),
            "malformed lifecycle {mode}"
        );
        assert_eq!(r.stats(), before);
    }
    let mut b = dynamic_elf(&[], true);
    tag(&mut b, 25, 0x3000);
    tag(&mut b, 27, 8);
    put(&mut b, 0x3000, USER_BASE + 0x3100, 8);
    let mut r = runtime();
    let p = r.spawn(&b, Spawn::default()).unwrap();
    r.dispatch().unwrap();
    assert_eq!(r.loader_step(p.pid, 0, 0), Err(Errno::Permission));
}
