//! The only unsafe boundary is the bounded C ABI; parsing itself is safe no_std.
#![no_std]
use elara_shell_contract::{parse, Profile, Program, MAX_BYTES};
/// # Safety
/// `input` must address `len` readable bytes and `output` one writable Program.
#[no_mangle]
pub unsafe extern "C" fn elara_shell_parse(
    input: *const u8,
    len: usize,
    output: *mut Program,
    common: u32,
) -> i32 {
    if len > MAX_BYTES || input.is_null() || output.is_null() {
        return 4;
    }
    let source = unsafe { core::slice::from_raw_parts(input, len) };
    match parse(
        source,
        if common == 0 {
            Profile::Ring3
        } else {
            Profile::Common
        },
    ) {
        Ok(program) => {
            unsafe {
                output.write(program);
            }
            0
        }
        Err(error) => error as i32,
    }
}
#[panic_handler]
fn panic(_: &core::panic::PanicInfo<'_>) -> ! {
    loop {
        core::hint::spin_loop();
    }
}
