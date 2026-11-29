//! Bounded static x86-64 ELF processes. Owns the scheduler and memory authority.
//! The host shell does not implicitly become a bare-metal userspace.
mod elf;
mod process;
mod syscall;
pub use elf::{
    ElfError, Image, Segment, Stack, IMAGE_END, STACK_BASE, STACK_PAGES, USER_BASE, USER_END,
};
pub use process::{Boot, Error, Exit, Pid, ProcessState, Runtime, Spawn, Wait};
pub use syscall::{Call, DeviceIo, Errno, IoResult, SysResult};
#[cfg(test)]
mod tests;
