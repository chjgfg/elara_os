//! Allocation-free fault capsules. No stack walking, device access or runtime lock.
use core::{
    array,
    sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
};

pub const CONTEXT_BYTES: usize = 512;
pub const CRASH_BYTES: usize = 4096;
pub const RECENT_EVENTS: usize = 8;
pub const MISSING_REGISTERS: u64 = 1;
pub const STACK_UNAVAILABLE: u64 = 2;
/// The reason for an unavailable stack is stored as a small code in flags bits 16..23.
pub const STACK_REASON_SHIFT: u32 = 16;
pub const STACK_REASON_MASK: u64 = 0xff << STACK_REASON_SHIFT;
pub const STACK_REASON_CAPTURE_NOT_ATTEMPTED: u64 = 1 << STACK_REASON_SHIFT;
pub const PEER_MISSING: u64 = 4;
pub const SECONDARY_FAULT: u64 = 8;
pub const ADDRESS_UNAVAILABLE: u64 = 16;
pub const IDENTITY_UNAVAILABLE: u64 = 32;
pub const CLOCK_UNAVAILABLE: u64 = 64;
pub const BUILD_UNAVAILABLE: u64 = 128;
pub const VECTOR_UNAVAILABLE: u64 = 256;
pub const ERROR_UNAVAILABLE: u64 = 512;
pub const CR3_UNAVAILABLE: u64 = 1024;
/// Identity came from a coherent last-observed Runtime snapshot, not the trap.
pub const IDENTITY_CACHED: u64 = 2048;
/// Record resource values came from a coherent last-observed Runtime snapshot.
pub const RESOURCES_CACHED: u64 = 4096;
pub const RESOURCES_UNAVAILABLE: u64 = 8192;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u64)]
pub enum FaultKind {
    UserException = 1,
    Recoverable = 2,
    KernelException = 3,
    Panic = 4,
    Secondary = 5,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CapsuleError {
    Length,
    Version,
    Checksum,
    Format,
    Capacity,
    ImageMismatch,
}

/// All values have explicit availability bits. Registers follow the real trap
/// frame's order; PanicInfo alone sets register_mask=0. Stack status 0 means
/// unavailable, 1 means validated frame pointers, 2 means truncated.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Context {
    pub kind: FaultKind,
    pub cpu: u64,
    pub flags: u64,
    pub namespace: u64,
    pub slot: u64,
    pub generation: u64,
    pub pid: u64,
    pub tid: u64,
    pub clock_domain: u64,
    pub timestamp: u64,
    pub vector: u64,
    pub error_code: u64,
    pub fault_address: u64,
    pub cr3: u64,
    pub register_mask: u64,
    pub registers: [u64; 22],
    pub stack_status: u64,
    pub stack_len: u64,
    pub stack: [u64; 8],
    pub build: [u8; 32],
}
impl Context {
    pub const EMPTY: Self = Self {
        kind: FaultKind::Secondary,
        cpu: 0,
        flags: MISSING_REGISTERS
            | STACK_UNAVAILABLE
            | STACK_REASON_CAPTURE_NOT_ATTEMPTED
            | ADDRESS_UNAVAILABLE
            | IDENTITY_UNAVAILABLE
            | CLOCK_UNAVAILABLE
            | BUILD_UNAVAILABLE
            | VECTOR_UNAVAILABLE
            | ERROR_UNAVAILABLE
            | CR3_UNAVAILABLE,
        namespace: 0,
        slot: 0,
        generation: 0,
        pid: 0,
        tid: 0,
        clock_domain: 0,
        timestamp: 0,
        vector: 0,
        error_code: 0,
        fault_address: 0,
        cr3: 0,
        register_mask: 0,
        registers: [0; 22],
        stack_status: 0,
        stack_len: 0,
        stack: [0; 8],
        build: [0; 32],
    };
    pub fn encode(&self) -> [u8; CONTEXT_BYTES] {
        let mut b = [0; CONTEXT_BYTES];
        b[..8].copy_from_slice(b"ELCTX001");
        let h = [
            self.kind as u64,
            self.cpu,
            self.flags,
            self.namespace,
            self.slot,
            self.generation,
            self.pid,
            self.tid,
            self.clock_domain,
            self.timestamp,
            self.vector,
            self.error_code,
            self.fault_address,
            self.cr3,
            self.register_mask,
        ];
        for (i, v) in h.iter().enumerate() {
            put(&mut b, 8 + i * 8, *v);
        }
        for (i, v) in self.registers.iter().enumerate() {
            put(&mut b, 128 + i * 8, *v);
        }
        put(&mut b, 304, self.stack_status);
        put(&mut b, 312, self.stack_len);
        for (i, v) in self.stack.iter().enumerate() {
            put(&mut b, 320 + i * 8, *v);
        }
        b[384..416].copy_from_slice(&self.build);
        b
    }
    pub fn decode(b: &[u8]) -> Result<Self, CapsuleError> {
        if b.len() != CONTEXT_BYTES {
            return Err(CapsuleError::Length);
        }
        if &b[..8] != b"ELCTX001" {
            return Err(CapsuleError::Version);
        }
        let kind = match word(b, 8) {
            1 => FaultKind::UserException,
            2 => FaultKind::Recoverable,
            3 => FaultKind::KernelException,
            4 => FaultKind::Panic,
            5 => FaultKind::Secondary,
            _ => return Err(CapsuleError::Format),
        };
        let stack_len = word(b, 312);
        let stack_status = word(b, 304);
        let flags = word(b, 24);
        let stack_reason = flags & STACK_REASON_MASK;
        if stack_len > 8
            || stack_status > 2
            || word(b, 120) >> 22 != 0
            || (flags & STACK_UNAVAILABLE != 0
                && (stack_status != 0
                    || (stack_reason != 0 && stack_reason != STACK_REASON_CAPTURE_NOT_ATTEMPTED)))
            || (flags & STACK_UNAVAILABLE == 0 && stack_reason != 0)
            || (flags & STACK_UNAVAILABLE != 0) != (stack_status == 0)
            || (stack_status == 0 && stack_len != 0)
            || (stack_status != 0 && stack_len == 0)
            || b[416..].iter().any(|v| *v != 0)
        {
            return Err(CapsuleError::Format);
        }
        Ok(Self {
            kind,
            cpu: word(b, 16),
            flags,
            namespace: word(b, 32),
            slot: word(b, 40),
            generation: word(b, 48),
            pid: word(b, 56),
            tid: word(b, 64),
            clock_domain: word(b, 72),
            timestamp: word(b, 80),
            vector: word(b, 88),
            error_code: word(b, 96),
            fault_address: word(b, 104),
            cr3: word(b, 112),
            register_mask: word(b, 120),
            registers: array::from_fn(|i| word(b, 128 + i * 8)),
            stack_status,
            stack_len,
            stack: array::from_fn(|i| word(b, 320 + i * 8)),
            build: b[384..416].try_into().map_err(|_| CapsuleError::Length)?,
        })
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
// Panic paths cannot allocate a Box. Fixed inline contexts are part of the
// bounded static crash reservation, including unavailable CPU slots.
#[allow(clippy::large_enum_variant)]
pub enum CpuCapture {
    Missing,
    Busy,
    Complete(Context),
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Collection<const C: usize> {
    pub cpus: [CpuCapture; C],
    pub partial: bool,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Role {
    Primary,
    Secondary,
    Reentrant,
    InvalidCpu,
}
struct Slot {
    entered: AtomicBool,
    published: AtomicBool,
    words: [AtomicU64; 64],
}
impl Slot {
    const fn new() -> Self {
        Self {
            entered: AtomicBool::new(false),
            published: AtomicBool::new(false),
            words: [const { AtomicU64::new(0) }; 64],
        }
    }
}
/// Slots never reset in the same boot: avoids ABA and retains first fault.
/// Peer acquisition is bounded; missing peers are not assumed stopped.
pub struct Coordinator<const C: usize> {
    owner: AtomicUsize,
    slots: [Slot; C],
}
impl<const C: usize> Default for Coordinator<C> {
    fn default() -> Self {
        Self::new()
    }
}
impl<const C: usize> Coordinator<C> {
    pub const fn new() -> Self {
        Self {
            owner: AtomicUsize::new(usize::MAX),
            slots: [const { Slot::new() }; C],
        }
    }
    pub fn begin(&self, cpu: usize, mut context: Context) -> Role {
        let Some(slot) = self.slots.get(cpu) else {
            return Role::InvalidCpu;
        };
        if slot
            .entered
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Relaxed)
            .is_err()
        {
            return Role::Reentrant;
        }
        context.cpu = cpu as u64;
        let bytes = context.encode();
        for (i, w) in slot.words.iter().enumerate() {
            w.store(word(&bytes, i * 8), Ordering::Relaxed);
        }
        slot.published.store(true, Ordering::Release);
        if self
            .owner
            .compare_exchange(usize::MAX, cpu, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
        {
            Role::Primary
        } else {
            Role::Secondary
        }
    }
    pub fn collect(&self, owner: usize, spins: usize) -> Result<Collection<C>, CapsuleError> {
        if owner >= C || self.owner.load(Ordering::Acquire) != owner {
            return Err(CapsuleError::Format);
        }
        for _ in 0..spins {
            if self
                .slots
                .iter()
                .all(|s| s.published.load(Ordering::Acquire))
            {
                break;
            }
            core::hint::spin_loop();
        }
        let mut partial = false;
        let cpus = array::from_fn(|i| {
            let s = &self.slots[i];
            if !s.published.load(Ordering::Acquire) {
                partial = true;
                return if s.entered.load(Ordering::Acquire) {
                    CpuCapture::Busy
                } else {
                    CpuCapture::Missing
                };
            }
            let mut b = [0; 512];
            for (j, w) in s.words.iter().enumerate() {
                put(&mut b, j * 8, w.load(Ordering::Relaxed));
            }
            match Context::decode(&b) {
                Ok(c) => CpuCapture::Complete(c),
                Err(_) => {
                    partial = true;
                    CpuCapture::Busy
                }
            }
        });
        Ok(Collection { cpus, partial })
    }
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CrashRecord {
    pub sequence: u64,
    pub boot: u64,
    pub flags: u64,
    pub owner: u64,
    pub build: [u8; 32],
    pub cpus: [CpuCapture; 2],
    pub event_count: usize,
    pub events: [[u8; 256]; RECENT_EVENTS],
    pub resources: [u64; 16],
}
impl CrashRecord {
    pub const EMPTY: Self = Self {
        sequence: 0,
        boot: 0,
        flags: RESOURCES_UNAVAILABLE,
        owner: 0,
        build: [0; 32],
        cpus: [CpuCapture::Missing; 2],
        event_count: 0,
        events: [[0; 256]; RECENT_EVENTS],
        resources: [0; 16],
    };
    pub fn encode(&self) -> Result<[u8; CRASH_BYTES], CapsuleError> {
        if self.event_count > RECENT_EVENTS || self.owner >= 2 {
            return Err(CapsuleError::Capacity);
        }
        let mut b = [0; CRASH_BYTES];
        b[..8].copy_from_slice(b"ELCRSH01");
        put(&mut b, 8, 1);
        put(&mut b, 16, CRASH_BYTES as u64);
        put(&mut b, 24, self.sequence);
        put(&mut b, 32, self.boot);
        put(&mut b, 40, self.flags);
        put(&mut b, 48, self.owner);
        put(&mut b, 56, self.event_count as u64);
        b[64..96].copy_from_slice(&self.build);
        for (i, c) in self.cpus.iter().enumerate() {
            let status = match c {
                CpuCapture::Missing => 0,
                CpuCapture::Busy => 1,
                CpuCapture::Complete(context) => {
                    b[512 + i * 512..1024 + i * 512].copy_from_slice(&context.encode());
                    2
                }
            };
            put(&mut b, 96 + i * 8, status);
        }
        for i in 0..self.event_count {
            b[1536 + i * 256..1792 + i * 256].copy_from_slice(&self.events[i]);
        }
        for (i, v) in self.resources.iter().enumerate() {
            put(&mut b, 3584 + i * 8, *v);
        }
        let checksum = crc32(&b[..CRASH_BYTES - 4]);
        b[CRASH_BYTES - 4..].copy_from_slice(&checksum.to_le_bytes());
        Ok(b)
    }
    pub fn decode(b: &[u8]) -> Result<Self, CapsuleError> {
        if b.len() != CRASH_BYTES {
            return Err(CapsuleError::Length);
        }
        if &b[..8] != b"ELCRSH01" || word(b, 8) != 1 {
            return Err(CapsuleError::Version);
        }
        if word(b, 16) != CRASH_BYTES as u64 {
            return Err(CapsuleError::Length);
        }
        if crc32(&b[..CRASH_BYTES - 4])
            != u32::from_le_bytes(
                b[CRASH_BYTES - 4..]
                    .try_into()
                    .map_err(|_| CapsuleError::Length)?,
            )
        {
            return Err(CapsuleError::Checksum);
        }
        let count = word(b, 56);
        if count > RECENT_EVENTS as u64 || word(b, 48) >= 2 {
            return Err(CapsuleError::Capacity);
        }
        let mut r = Self {
            sequence: word(b, 24),
            boot: word(b, 32),
            flags: word(b, 40),
            owner: word(b, 48),
            build: b[64..96].try_into().map_err(|_| CapsuleError::Length)?,
            event_count: count as usize,
            ..Self::EMPTY
        };
        for i in 0..2 {
            r.cpus[i] = match word(b, 96 + i * 8) {
                0 => CpuCapture::Missing,
                1 => CpuCapture::Busy,
                2 => CpuCapture::Complete(Context::decode(&b[512 + i * 512..1024 + i * 512])?),
                _ => return Err(CapsuleError::Format),
            };
        }
        for i in 0..r.event_count {
            r.events[i].copy_from_slice(&b[1536 + i * 256..1792 + i * 256]);
        }
        for (i, v) in r.resources.iter_mut().enumerate() {
            *v = word(b, 3584 + i * 8);
        }
        // Canonical re-encoding also validates padding and unavailable slots.
        if r.encode()?[..CRASH_BYTES - 4] != b[..CRASH_BYTES - 4] {
            return Err(CapsuleError::Format);
        }
        Ok(r)
    }
    pub fn require_build(&self, build: &[u8; 32]) -> Result<(), CapsuleError> {
        if &self.build != build || *build == [0; 32] {
            Err(CapsuleError::ImageMismatch)
        } else {
            Ok(())
        }
    }
}
pub fn crc32(bytes: &[u8]) -> u32 {
    let mut c = !0u32;
    for b in bytes {
        c ^= u32::from(*b);
        for _ in 0..8 {
            c = (c >> 1) ^ (0xedb8_8320u32 & 0u32.wrapping_sub(c & 1));
        }
    }
    !c
}
pub(crate) fn put(bytes: &mut [u8], at: usize, value: u64) {
    bytes[at..at + 8].copy_from_slice(&value.to_le_bytes());
}
pub(crate) fn word(bytes: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(bytes[at..at + 8].try_into().expect("bounded protocol word"))
}
/// Each 64-byte chunk is independently framed. Binary payload is hex to avoid
/// injecting terminal control characters or colliding with stdout/network wire.
/// A sink must return false on bounded output failure; no recursion or retry.
pub fn serial_frames(
    bytes: &[u8],
    record: u64,
    mut sink: impl FnMut(&[u8]) -> bool,
) -> Result<usize, CapsuleError> {
    if bytes.len() > CRASH_BYTES {
        return Err(CapsuleError::Capacity);
    }
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut frames = 0;
    for (index, chunk) in bytes.chunks(64).enumerate() {
        let mut frame = [0u8; 224];
        frame[..8].copy_from_slice(b"ELDCR01 ");
        let fields = [
            record,
            index as u64,
            bytes.len() as u64,
            chunk.len() as u64,
            crc32(chunk) as u64,
        ];
        let mut at = 8;
        for v in fields {
            for shift in (0..16).rev() {
                frame[at] = HEX[((v >> (shift * 4)) & 15) as usize];
                at += 1;
            }
            frame[at] = b' ';
            at += 1;
        }
        for b in chunk {
            frame[at] = HEX[(b >> 4) as usize];
            frame[at + 1] = HEX[(b & 15) as usize];
            at += 2;
        }
        frame[at] = b'\n';
        at += 1;
        if !sink(&frame[..at]) {
            return Err(CapsuleError::Capacity);
        }
        frames += 1;
    }
    Ok(frames)
}
