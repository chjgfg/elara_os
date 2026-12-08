//! Bounded x86-64 ELF processes with path services, eager linking and static TLS.
//! Owns the single scheduler, memory and I/O authority.
//! The host shell does not implicitly become a bare-metal userspace.
pub mod archive;
mod async_io;
pub use async_io::{DiagnosticDeviceHealth, IoCancel, IoPoll, IoSource, IoTicket};
mod blocking;
mod dload;
mod dynamic;
mod diagnostics;
mod image_identity;
pub use diagnostics::{
    DIAG_ALL, DIAG_CLEAR, DIAG_LOG, DIAG_OWN, DIAG_PROFILE, DIAG_RAW, DIAG_SYSTEM, DIAG_TRACE,
};
mod elf;
pub mod entropy;
mod environment;
mod exec;
mod file_calls;
#[cfg(feature = "memory-host")]
pub mod host;
mod io_service;
pub use io_service::{IoOwner, ServiceIo, ServiceIoError, ServiceIoLease, ServiceIoStart};
mod ipc;
pub mod journal;
#[cfg(feature = "large-exec")]
pub mod large_exec;
mod lifecycle;
mod linker;
mod process;
mod program;
#[path = "../service_manager/access.rs"]
mod service_access;
mod services;
pub use service_access::{
    service_copy_in, service_copy_out, validate_service_path, ServiceAdapter,
};
mod signals;
pub mod sockets;
mod syscall;
pub use signals::SignalDelivery;
pub use sockets::{
    Echo6Open, EchoOpen, SocketAddress, SocketAddress6, SocketServices, Tcp6Open, TcpAccepted,
    TcpAccepted6, TcpBoundedError, TcpBoundedOpen, TcpListen, TcpOpen, TcpPorts, TcpQuiescence,
    Udp6Open, UdpOpen,
};
mod threads;
mod time;
mod versions;
pub use elf::{
    ElfError, Image, ProgramHeaders, Segment, Stack, AT_ELARA_LINKER, IMAGE_END, STACK_BASE,
    STACK_PAGES, USER_BASE, USER_END,
};
pub use exec::ExecOutcome;
pub use linker::{ExecutableSet, Interpreter, Library, INTERPRETER_BASE, LIBRARIES};
pub use process::{Boot, Error, Exit, FaultAction, Pid, ProcessState, Runtime, Spawn, Wait};
pub use services::{
    DirectoryItem, FileInfo, FileServices, OpenOptions, ServiceKey, EXEC_BYTES, EXEC_SET_BYTES,
    OPEN_APPEND, OPEN_CLOEXEC, OPEN_CREATE, OPEN_EXCLUSIVE, OPEN_READ, OPEN_TRUNCATE, OPEN_WRITE,
    PATH_BYTES,
};
pub use syscall::{Call, DeviceIo, Errno, IoResult, ServiceStamp, SysResult, SyscallTiming};
pub use threads::{ThreadStart, Tid, TrapDisposition, THREADS_PER_PROCESS};
#[cfg(test)]
mod tests;
