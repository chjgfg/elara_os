//! Real kernel boundary. Fixed reservations, independent ATA channel, no panic
//! Runtime lock. Normal drain uses a previously admitted original I/O lease.
use crate::diagnostics::{
    self as d,
    crash::{self, Context, Coordinator, CrashRecord, FaultKind, Role},
    persistence::{DeviceIdentity, PreparedRegion, Recovery, Store, REGION_SECTORS},
    normal_log::{self as normal, Error as NormalError, Ledger},
    Cursor, Event, Identity, Kind, Read, Stamp,
};
use crate::memory::SectorDevice;
use crate::{disk, machine, smp, user_runtime};
use core::{
    arch::asm,
    cell::UnsafeCell,
    format_args,
    sync::atomic::{AtomicBool, AtomicU64, Ordering},
};
#[path = "diagnostics_pmu.rs"]
mod pmu_backend;

const LOG_FIRST: u64 = normal::LOG_FIRST;
const LOG_CAPACITY: u64 = normal::CAPACITY;
const CRASH_FIRST: u64 = 16;
pub static READY: AtomicBool = AtomicBool::new(false);
static STOP: AtomicBool = AtomicBool::new(false);
static IO_BUSY: AtomicBool = AtomicBool::new(false);
static BOOT: AtomicU64 = AtomicU64::new(0);
// Published once on BSP, before the Runtime or AP can query diagnostics.
static PMU: [AtomicU64; 7] = [
    AtomicU64::new(0), AtomicU64::new(0), AtomicU64::new(0),
    AtomicU64::new(1), AtomicU64::new(0), AtomicU64::new(0), AtomicU64::new(0),
];
static BACKEND_UNAVAILABLE: AtomicU64 = AtomicU64::new(0);
#[derive(Clone, Copy, Debug)]
#[repr(u64)]
enum InitUnavailable {
    Identify = 1,
    BootLedger = 2,
    Region = 3,
    Recovery = 4,
    ReadCrash = 5,
}
static DRAIN_CURSOR: [AtomicU64; 2] = [const { AtomicU64::new(0) }; 2];
static DRAIN_GENERATION: [AtomicU64; 2] = [const { AtomicU64::new(0) }; 2];
static LAST_DRAIN_TICK: AtomicU64 = AtomicU64::new(u64::MAX);
static DRAIN_GAPS: AtomicU64 = AtomicU64::new(0);
static DRAIN_TURN: AtomicU64 = AtomicU64::new(0);
static LOG_LOGICAL: AtomicU64 = AtomicU64::new(0);
static LOG_ATTEMPTED: AtomicU64 = AtomicU64::new(0);
static LOG_CONFIRMED: AtomicU64 = AtomicU64::new(0);
static LOG_FLUSHES: AtomicU64 = AtomicU64::new(0);
#[cfg(feature = "diagnostics-health-probe")]
pub fn confirmed_log_bytes() -> u64 {
    LOG_CONFIRMED.load(Ordering::Relaxed)
}
static CRASHES: Coordinator<2> = Coordinator::new();
// Last authoritative Runtime observation, with a bounded one-attempt reader.
// This is a labelled stale snapshot, never an independently maintained ledger.
struct Cached {
    version: AtomicU64,
    identity: [AtomicU64; 5],
    resources: [AtomicU64; 8],
}
impl Cached {
    const fn new() -> Self {
        Self {
            version: AtomicU64::new(0),
            identity: [const { AtomicU64::new(0) }; 5],
            resources: [const { AtomicU64::new(0) }; 8],
        }
    }
}
static CACHED: [Cached; 2] = [const { Cached::new() }; 2];
pub fn cache(cpu: usize, identity: Identity, resources: [u64; 8]) {
    let Some(c) = CACHED.get(cpu) else {
        return;
    };
    c.version.fetch_add(1, Ordering::AcqRel);
    for (to, value) in c.identity.iter().zip([
        identity.namespace,
        identity.slot as u64,
        identity.generation as u64,
        identity.pid,
        identity.tid,
    ]) {
        to.store(value, Ordering::Relaxed);
    }
    for (to, value) in c.resources.iter().zip(resources) {
        to.store(value, Ordering::Relaxed);
    }
    c.version.fetch_add(1, Ordering::Release);
}
enum CacheRead {
    Snapshot([u64; 8]),
    Unavailable,
}
fn cached(cpu: usize, context: &mut Context) -> CacheRead {
    let Some(c) = CACHED.get(cpu) else {
        return CacheRead::Unavailable;
    };
    let before = c.version.load(Ordering::Acquire);
    if before == 0 || before & 1 != 0 {
        return CacheRead::Unavailable;
    }
    let id = core::array::from_fn::<_, 5, _>(|i| c.identity[i].load(Ordering::Relaxed));
    let resources = core::array::from_fn(|i| c.resources[i].load(Ordering::Relaxed));
    if c.version.load(Ordering::Acquire) != before {
        return CacheRead::Unavailable;
    }
    context.namespace = id[0];
    context.slot = id[1];
    context.generation = id[2];
    context.pid = id[3];
    context.tid = id[4];
    if id[0] != 0 {
        context.flags &= !crash::IDENTITY_UNAVAILABLE;
        context.flags |= crash::IDENTITY_CACHED;
    }
    CacheRead::Snapshot(resources)
}
pub fn pmu() -> [u64; 7] {
    core::array::from_fn(|index| PMU[index].load(Ordering::Acquire))
}
struct Backend {
    disk: disk::Ata,
    identity: DeviceIdentity,
    crash: Store,
    latest: [u8; 4096],
    // Invalid normal metadata never disables the independently recovered crash store.
    normal: Result<Ledger, NormalError>,
}
struct Storage(UnsafeCell<Option<Backend>>);
// All accesses are serialized by the single nonblocking IO_BUSY gate.
unsafe impl Sync for Storage {}
static STORAGE: Storage = Storage(UnsafeCell::new(None));
/// Sum of diagnostic-owned static object sizes; ELF padding/code and per-call
/// stack are reported separately by the footprint/stack bounds evidence.
pub fn reserved_bytes() -> usize {
    use core::mem::size_of_val;
    d::reserved_bytes()
        + size_of_val(&READY)
        + size_of_val(&STOP)
        + size_of_val(&IO_BUSY)
        + size_of_val(&BOOT)
        + size_of_val(&PMU)
        + size_of_val(&BACKEND_UNAVAILABLE)
        + size_of_val(&DRAIN_CURSOR)
        + size_of_val(&DRAIN_GENERATION)
        + size_of_val(&LAST_DRAIN_TICK)
        + size_of_val(&DRAIN_GAPS)
        + size_of_val(&DRAIN_TURN)
        + size_of_val(&LOG_LOGICAL)
        + size_of_val(&LOG_ATTEMPTED)
        + size_of_val(&LOG_CONFIRMED)
        + size_of_val(&LOG_FLUSHES)
        + size_of_val(&CRASHES)
        + size_of_val(&CACHED)
        + size_of_val(&STORAGE)
}
struct IoGuard;
impl IoGuard {
    fn take() -> Result<Self, user_runtime::Errno> {
        IO_BUSY
            .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
            .map(|_| Self)
            .map_err(|_| user_runtime::Errno::Busy)
    }
}
impl Drop for IoGuard {
    fn drop(&mut self) {
        IO_BUSY.store(false, Ordering::Release);
    }
}
const fn nibble(b: u8) -> u8 {
    match b {
        b'0'..=b'9' => b - b'0',
        b'a'..=b'f' => b - b'a' + 10,
        b'A'..=b'F' => b - b'A' + 10,
        _ => 0,
    }
}
const fn build_id() -> [u8; 32] {
    let text = match option_env!("ELARA_DIAGNOSTICS_BUILD") {
        Some(s) => s.as_bytes(),
        None => b"",
    };
    let mut out = [0; 32];
    let mut i = 0;
    if text.len() == 64 {
        while i < 32 {
            out[i] = (nibble(text[i * 2]) << 4) | nibble(text[i * 2 + 1]);
            i += 1;
        }
    }
    out
}
pub const BUILD: [u8; 32] = build_id();
/// A compiler-ordered, CPU-local TSC observation. Neither CPU's raw ticks are
/// comparable to another CPU's; the safe recorder validates both domains.
pub fn service_stamp() -> d::ServiceStamp {
    if !READY.load(Ordering::Acquire) {
        return d::ServiceStamp::Unavailable(d::StatError::ClockUnavailable);
    }
    let cpu = smp::cpu();
    core::sync::atomic::compiler_fence(Ordering::SeqCst);
    let ticks = timestamp();
    // Keep later service instructions from executing ahead of this RDTSC.
    unsafe { asm!("lfence", options(nomem, nostack, preserves_flags)); }
    core::sync::atomic::compiler_fence(Ordering::SeqCst);
    d::ServiceStamp::Hardware {
        cpu,
        stamp: Stamp {
            domain: d::SYSCALL_CLOCK_BASE + cpu as u64,
            ticks,
            flags: d::STAMP_VALID,
        },
    }
}
pub fn syscall_timing(cpu: usize, error: bool) -> user_runtime::SyscallTiming {
    if !READY.load(Ordering::Acquire) {
        return user_runtime::SyscallTiming::Unavailable(d::StatError::ClockUnavailable);
    }
    match d::SYSCALLS.snapshot(cpu, error) {
        Ok(snapshot) => user_runtime::SyscallTiming::Hardware(snapshot),
        Err(error) => user_runtime::SyscallTiming::Unavailable(error),
    }
}
pub struct IrqMeasurement {
    token: Option<d::IrqToken<'static, 2, 16>>,
}
impl IrqMeasurement {
    pub fn begin(vector: u64) -> Self {
        let token = if READY.load(Ordering::Acquire) && vector != 128 {
            let cpu = smp::cpu();
            d::IRQ.enter(cpu, Stamp { domain: 0x100 + cpu as u64, ticks: timestamp(), flags: d::STAMP_VALID }).ok()
        } else { None };
        Self { token }
    }
}
impl Drop for IrqMeasurement {
    fn drop(&mut self) {
        if let Some(token) = self.token.take() {
            let cpu = smp::cpu();
            let _ = d::IRQ.leave(token, Stamp { domain: 0x100 + cpu as u64, ticks: timestamp(), flags: d::STAMP_VALID });
        }
    }
}
pub fn timestamp() -> u64 {
    let low: u32;
    let high: u32;
    unsafe {
        asm!("lfence","rdtsc",out("eax")low,out("edx")high,options(nomem,nostack,preserves_flags));
    }
    (u64::from(high) << 32) | u64::from(low)
}
fn word(b: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(b[at..at + 8].try_into().expect("protocol bounds"))
}
fn put(b: &mut [u8], at: usize, n: u64) {
    b[at..at + 8].copy_from_slice(&n.to_le_bytes());
}
fn crc_valid(b: &[u8; 512]) -> bool {
    crash::crc32(&b[..508]) == u32::from_le_bytes(b[508..].try_into().expect("sector CRC"))
}

// Two complete sector commits preserve an earlier boot generation. This is a
// device-local persistent monotonic generation, never random or globally unique.
fn next_boot(disk: &mut disk::Ata, identity: u64) -> Result<u64, user_runtime::Errno> {
    let mut latest = 0;
    let mut active = 1;
    let mut corrupt = false;
    for bank in 0..2 {
        let mut b = [0; 512];
        disk.read_sector(bank, &mut b)
            .map_err(|_| user_runtime::Errno::Io)?;
        if b.iter().all(|v| *v == 0) {
            continue;
        }
        if &b[..8] != b"ELDBOOT1"
            || word(&b, 8) != 1
            || word(&b, 16) != identity
            || !crc_valid(&b)
            || word(&b, 24) == 0
            || b[32..508].iter().any(|v| *v != 0)
            || word(&b, 24) == latest
        {
            corrupt = true;
            continue;
        }
        let generation = word(&b, 24);
        if generation > latest {
            latest = generation;
            active = bank;
        }
    }
    if corrupt {
        return Err(user_runtime::Errno::Io);
    }
    let generation = latest.checked_add(1).ok_or(user_runtime::Errno::TooBig)?;
    let mut b = [0; 512];
    b[..8].copy_from_slice(b"ELDBOOT1");
    put(&mut b, 8, 1);
    put(&mut b, 16, identity);
    put(&mut b, 24, generation);
    let crc = crash::crc32(&b[..508]);
    b[508..].copy_from_slice(&crc.to_le_bytes());
    disk.write_sector(1 - active, &b)
        .map_err(|_| user_runtime::Errno::Io)?;
    disk.flush_normal().map_err(|_| user_runtime::Errno::Io)?;
    Ok(generation)
}
pub fn initialize() {
    // Called on BSP after xAPIC identity and the original primary disk exist.
    let _guard = match IoGuard::take() {
        Ok(g) => g,
        Err(_) => return,
    };
    let pmu_outcome = pmu_backend::probe(smp::cpu() as u16);
    for (slot, value) in PMU.iter().zip(pmu_outcome.wire()) {
        slot.store(value, Ordering::Release);
    }
    machine::print(format_args!("DIAG_PMU outcome={:?} capabilities={:?} measurement=bounded_startup_instructions\n", pmu_outcome, pmu()));
    let prepared = (|| {
        let mut disk = disk::Ata::identify_secondary().map_err(|_| InitUnavailable::Identify)?;
        let identity = DeviceIdentity {
            instance: disk.identity(),
            generation: 1,
        };
        let boot =
            next_boot(&mut disk, identity.instance).map_err(|_| InitUnavailable::BootLedger)?;
        let region = PreparedRegion::authorize(
            identity,
            disk.sectors(),
            CRASH_FIRST,
            REGION_SECTORS,
            &[
                d::persistence::Span {
                    first: 0,
                    sectors: 2,
                },
                d::persistence::Span {
                    first: normal::LEDGER_FIRST,
                    sectors: normal::LEDGER_SECTORS,
                },
                d::persistence::Span {
                    first: LOG_FIRST,
                    sectors: LOG_CAPACITY,
                },
            ],
        )
        .map_err(|_| InitUnavailable::Region)?;
        let crash =
            Store::recover(&mut disk, identity, region).map_err(|_| InitUnavailable::Recovery)?;
        let mut latest = [0; 4096];
        let recovery = crash
            .read_latest(&mut disk, identity, &mut latest)
            .map_err(|_| InitUnavailable::ReadCrash)?;
        let mut normal = Ledger::recover(&mut disk, identity);
        for slot in 0..LOG_CAPACITY {
            let mut sector = [0; 512];
            if let Err(error) = disk.read_sector(LOG_FIRST + slot, &mut sector) {
                normal = Err(NormalError::Read(error));
                break;
            }
            if sector.iter().all(|v| *v == 0) {
                continue;
            }
            if &sector[..8] != b"ELDLOG01"
                || word(&sector, 8) != 1
                || word(&sector, 16) != identity.instance
                || !crc_valid(&sector)
                || word(&sector, 24) == 0
                || (word(&sector, 24) - 1) % LOG_CAPACITY != slot
                || sector[40..64].iter().any(|v| *v != 0)
                || sector[320..508].iter().any(|v| *v != 0)
                || Event::decode(&sector[64..320]).is_err()
                || word(&sector, 32) != word(&sector, 64 + 24)
            {
                normal = Err(NormalError::Corrupt);
                continue;
            }
            if let Ok(ledger) = normal.as_mut() {
                if let Err(error) = ledger.recovered_sequence(word(&sector, 24)) {
                    normal = Err(error);
                }
            }
        }
        BOOT.store(boot, Ordering::Release);
        machine::print(format_args!(
            "DIAG_STORAGE boot={} recovery={:?} log_sequence={} log_damaged={} sectors={}\n",
            boot,
            recovery,
            normal.as_ref().map_or(0, Ledger::sequence),
            normal.is_err(),
            disk.sectors()
        ));
        if let Err(reason) = normal.as_ref() {
            machine::print(format_args!("DIAG_NORMAL_UNAVAILABLE reason={:?} code={}\n", reason, reason.code()));
        }
        Ok::<Backend, InitUnavailable>(Backend {
            disk,
            identity,
            crash,
            latest,
            normal,
        })
    })();
    unsafe {
        *STORAGE.0.get() = match prepared {
            Ok(backend) => Some(backend),
            Err(reason) => {
                BACKEND_UNAVAILABLE.store(reason as u64, Ordering::Release);
                machine::print(format_args!(
                    "DIAG_STORAGE Unavailable reason={:?}\n",
                    reason
                ));
                None
            }
        };
    }
    let _ = d::EVENTS.set_boot(BOOT.load(Ordering::Acquire), BUILD);
    READY.store(true, Ordering::Release);
    #[cfg(feature = "diagnostics-heavy-control")]
    {
        // Trusted benchmark boot control; never grants a userspace capability.
        let owner = Identity {
            namespace: u64::MAX,
            slot: 0,
            generation: 1,
            pid: u64::MAX,
            tid: 0,
        };
        d::TRACE
            .start(owner, d::Filter::ALL)
            .expect("heavy trace session");
        d::PROFILE.start(owner, 10).expect("heavy profile stride");
    }
    let mut event = Event::new(Kind::Boot, 1, 0);
    event.values = [
        d::reserved_bytes() as u64,
        LOG_CAPACITY,
        4096,
        BOOT.load(Ordering::Relaxed),
    ];
    let _ = d::EVENTS.emit(event);
}
pub fn irq(cpu: usize, frame: &[u64; 22], identity: Identity, image: [u8; 32]) {
    let mut event = Event::new(Kind::Irq, frame[15] as u32, cpu as u16);
    event.identity = identity;
    if identity.pid != 0 {
        event.flags |= d::TASK_VALID;
    }
    event.clock = Stamp {
        domain: 0x100 + cpu as u64,
        ticks: timestamp(),
        flags: d::STAMP_VALID,
    };
    let context = d::IRQ.context(cpu);
    event.values = [frame[15], frame[18] & 3, context.depth, context.flags];
    let _ = d::EVENTS.emit(event);
    if frame[15] == 32 && d::PROFILE.sample_due(cpu as u16) {
        let mut sample = event;
        sample.kind = Kind::Sample;
        sample.id = 1;
        sample.flags |= d::SAMPLED
            | d::ADDRESS_PAYLOAD
            | d::INCOMPLETE
            | d::SAMPLE_STACK_UNAVAILABLE
            | d::SAMPLE_STACK_REASON_IRQ_MAPPING_UNVALIDATED;
        sample.values = [frame[17], frame[20], frame[10], frame[19]];
        sample.build = if frame[18] & 3 == 3 { image } else { BUILD };
        let _ = d::EVENTS.emit(sample);
    }
}
pub fn user_exception(frame: &[u64; 22], identity: Identity, address: u64, image: [u8; 32]) {
    let mut event = Event::new(Kind::Exception, frame[15] as u32, smp::cpu() as u16);
    event.identity = identity;
    event.flags |= d::TASK_VALID | d::ADDRESS_PAYLOAD;
    event.severity = d::Severity::Error;
    event.values = [frame[17], address, frame[16], smp::root()];
    event.build = image;
    let _ = d::EVENTS.emit(event);
}
pub fn crash_io(operation: u64, offset: u64, out: &mut [u8]) -> Result<usize, user_runtime::Errno> {
    let _guard = IoGuard::take()?;
    let Some(backend) = (unsafe { &mut *STORAGE.0.get() }) else {
        if operation == 0 && out.len() >= 256 {
            out[..256].fill(0);
            out[..8].copy_from_slice(b"ELCDIAG1");
            put(out, 8, 1);
            put(out, 32, 3);
            put(out, 40, BACKEND_UNAVAILABLE.load(Ordering::Acquire));
            return Ok(256);
        }
        return Err(user_runtime::Errno::NotImplemented);
    };
    match operation {
        0 => {
            if out.len() < 256 {
                return Err(user_runtime::Errno::TooBig);
            }
            out[..256].fill(0);
            out[..8].copy_from_slice(b"ELCDIAG1");
            put(out, 8, 1);
            put(out, 16, backend.crash.sequence());
            put(out, 24, word(&backend.latest, 32));
            put(
                out,
                32,
                match backend.crash.recovery {
                    Recovery::Empty => 0,
                    Recovery::Recovered { .. } => 1,
                    Recovery::Damaged { .. } => 2,
                },
            );
            put(out, 48, 4096);
            put(out, 56, backend.crash.cost.logical_bytes);
            put(out, 64, backend.crash.cost.attempted_bytes);
            put(out, 72, backend.crash.cost.confirmed_bytes);
            put(out, 80, backend.crash.cost.flush_attempts);
            put(out, 88, backend.normal.as_ref().map_or(0, Ledger::sequence));
            let normal_error = match backend.normal.as_ref() {
                Ok(ledger) => ledger.ready().err(),
                Err(error) => Some(*error),
            };
            put(out, 96, u64::from(normal_error.is_some()));
            put(out, 104, DRAIN_GAPS.load(Ordering::Relaxed));
            put(out, 112, LOG_LOGICAL.load(Ordering::Relaxed));
            put(out, 120, LOG_ATTEMPTED.load(Ordering::Relaxed));
            put(out, 128, LOG_CONFIRMED.load(Ordering::Relaxed));
            put(out, 136, LOG_FLUSHES.load(Ordering::Relaxed));
            put(out, 144, normal_error.map_or(0, NormalError::code));
            if let Ok(ledger) = backend.normal.as_ref() {
                put(out, 152, ledger.generation());
                put(out, 160, ledger.floor());
                put(out, 168, ledger.cost.logical_bytes);
                put(out, 176, ledger.cost.attempted_bytes);
                put(out, 184, ledger.cost.confirmed_bytes);
                put(out, 192, ledger.cost.flush_attempts);
                put(out, 200, ledger.cost.failures);
            }
            Ok(256)
        }
        1 => {
            if backend.crash.sequence() == 0 {
                return Err(user_runtime::Errno::NotFound);
            }
            let at = usize::try_from(offset).map_err(|_| user_runtime::Errno::Invalid)?;
            if at > 4096 {
                return Err(user_runtime::Errno::Invalid);
            }
            let n = out.len().min(4096 - at);
            out[..n].copy_from_slice(&backend.latest[at..at + n]);
            Ok(n)
        }
        2 => {
            backend
                .crash
                .clear(&mut backend.disk, backend.identity)
                .map_err(|_| user_runtime::Errno::Io)?;
            backend.latest.fill(0);
            Ok(0)
        }
        _ => Err(user_runtime::Errno::Invalid),
    }
}
fn normal_errno(error: NormalError) -> user_runtime::Errno {
    match error {
        NormalError::Stale => user_runtime::Errno::Stale,
        NormalError::NotFound => user_runtime::Errno::NotFound,
        NormalError::InvalidSequence | NormalError::InvalidRegion => user_runtime::Errno::Invalid,
        NormalError::Exhausted => user_runtime::Errno::TooBig,
        _ => user_runtime::Errno::Io,
    }
}
fn poison_normal(backend: &mut Backend, error: NormalError) {
    if let Ok(ledger) = backend.normal.as_mut() { ledger.quarantine(error); }
}
/// Runtime checks SYSTEM|CLEAR and charges its original 512B I/O permit first.
/// Io after an attempted write is uncertain and must never be retried implicitly.
pub fn history_clear(generation: u64, through: u64) -> Result<u64, user_runtime::Errno> {
    let _guard = IoGuard::take()?;
    let Some(backend) = (unsafe { &mut *STORAGE.0.get() }) else {
        return Err(user_runtime::Errno::NotImplemented);
    };
    let ledger = backend.normal.as_mut().map_err(|error| normal_errno(*error))?;
    ledger.clear(&mut backend.disk, backend.identity, generation, through).map_err(normal_errno)
}
pub fn history(sequence: u64, out: &mut [u8]) -> Result<u64, user_runtime::Errno> {
    if out.len() < 256 {
        return Err(user_runtime::Errno::TooBig);
    }
    let _guard = IoGuard::take()?;
    let Some(b) = (unsafe { &mut *STORAGE.0.get() }) else {
        return Err(user_runtime::Errno::NotImplemented);
    };
    let ledger = b.normal.as_ref().map_err(|error| normal_errno(*error))?;
    let bounds = ledger.bounds().map_err(normal_errno)?;
    // A privileged caller can select a recent, fixed-end window without
    // borrowing crash/RAW authority. This is not a pinned storage snapshot.
    if sequence == u64::MAX {
        out[..256].fill(0);
        out[..8].copy_from_slice(b"ELDS0001");
        put(out, 8, 11);
        put(out, 16, bounds.earliest);
        put(out, 24, bounds.latest);
        put(out, 32, bounds.capacity);
        put(out, 40, bounds.floor);
        put(out, 48, bounds.generation);
        let crc = d::crc32c(&out[..252]);
        out[252..256].copy_from_slice(&crc.to_le_bytes());
        return Ok(0);
    }
    let requested = ledger.cursor(sequence).map_err(normal_errno)?;
    let mut sector = [0; 512];
    if let Err(error) = b.disk.read_sector(LOG_FIRST + (requested - 1) % LOG_CAPACITY, &mut sector) {
        poison_normal(b, NormalError::Read(error));
        return Err(user_runtime::Errno::Io);
    }
    if &sector[..8] != b"ELDLOG01"
        || word(&sector, 8) != 1
        || word(&sector, 16) != b.identity.instance
        || word(&sector, 24) != requested
        || !crc_valid(&sector)
        || Event::decode(&sector[64..320]).is_err()
        || word(&sector, 32) != word(&sector, 64 + 24)
        || sector[40..64].iter().any(|byte| *byte != 0)
        || sector[320..508].iter().any(|byte| *byte != 0)
    {
        poison_normal(b, NormalError::Corrupt);
        return Err(user_runtime::Errno::Io);
    }
    out[..256].copy_from_slice(&sector[64..320]);
    Ok(requested)
}
pub fn drain_candidate(tick: u64) -> Option<(Event, Cursor)> {
    if LAST_DRAIN_TICK.swap(tick, Ordering::Relaxed) == tick {
        return None;
    }
    let first = (DRAIN_TURN.fetch_add(1, Ordering::Relaxed) % 2) as usize;
    for step in 0..2 {
        let cpu = (first + step) % 2;
        let generation = DRAIN_GENERATION[cpu].load(Ordering::Relaxed);
        let sequence = DRAIN_CURSOR[cpu].load(Ordering::Relaxed);
        let cursor = Cursor {
            cpu: cpu as u16,
            generation,
            sequence,
        };
        match d::EVENTS.read(cursor) {
            Ok(Read::Record { event, next }) => return Some((event, next)),
            Ok(Read::Gap { missed, next }) => {
                DRAIN_GAPS.fetch_add(missed, Ordering::Relaxed);
                DRAIN_GENERATION[cpu].store(next.generation, Ordering::Relaxed);
                DRAIN_CURSOR[cpu].store(next.sequence, Ordering::Relaxed);
            }
            Err(d::RecordError::Stale { generation }) => {
                DRAIN_GENERATION[cpu].store(generation, Ordering::Relaxed);
                DRAIN_CURSOR[cpu].store(0, Ordering::Relaxed);
            }
            _ => {}
        }
    }
    None
}
pub fn health_drain(now: u64, domain: u64) -> Result<(u64, Stamp), d::DrainHealthError> {
    let mut channels = [d::DrainChannel {
        generation: 0,
        earliest: 0,
        latest: 0,
        cursor: Cursor::default(),
    }; 2];
    for (cpu, channel) in channels.iter_mut().enumerate() {
        let status = d::EVENTS.status(cpu as u16).map_err(d::DrainHealthError::Recorder)?;
        *channel = d::DrainChannel {
            generation: status.generation,
            earliest: status.earliest,
            latest: status.latest,
            cursor: Cursor {
                cpu: cpu as u16,
                generation: DRAIN_GENERATION[cpu].load(Ordering::Relaxed),
                sequence: DRAIN_CURSOR[cpu].load(Ordering::Relaxed),
            },
        };
    }
    d::DRAIN_HEALTH.observe(
        Stamp { domain, ticks: now, flags: d::STAMP_VALID | d::STAMP_COMPARABLE },
        channels,
    )
}
/// Returns externally completed sector bytes. Failure retains the admission.
pub fn drain_write(event: Event, next: Cursor) -> u64 {
    let Ok(_guard) = IoGuard::take() else {
        return 0;
    };
    let Some(b) = (unsafe { &mut *STORAGE.0.get() }) else {
        let _ = d::EVENTS.note_loss(event.cpu, d::Loss::Backend);
        return 0;
    };
    let sequence = match b.normal.as_ref().map_err(|error| *error).and_then(Ledger::next_sequence) {
        Ok(sequence) => sequence,
        Err(error) => {
            poison_normal(b, error);
            let _ = d::EVENTS.note_loss(event.cpu, d::Loss::Backend);
            return 0;
        }
    };
    let mut sector = [0; 512];
    sector[..8].copy_from_slice(b"ELDLOG01");
    put(&mut sector, 8, 1);
    put(&mut sector, 16, b.identity.instance);
    put(&mut sector, 24, sequence);
    put(&mut sector, 32, event.boot);
    sector[64..320].copy_from_slice(&event.encode());
    let crc = crash::crc32(&sector[..508]);
    sector[508..].copy_from_slice(&crc.to_le_bytes());
    LOG_LOGICAL.fetch_add(256, Ordering::Relaxed);
    LOG_ATTEMPTED.fetch_add(512, Ordering::Relaxed);
    if let Err(error) = b.disk.write_sector(LOG_FIRST + (sequence - 1) % LOG_CAPACITY, &sector) {
        poison_normal(b, NormalError::Write(error));
        let _ = d::EVENTS.note_loss(event.cpu, d::Loss::Backend);
        return 0;
    }
    LOG_FLUSHES.fetch_add(1, Ordering::Relaxed);
    if let Err(error) = b.disk.flush_normal() {
        poison_normal(b, NormalError::Flush(error));
        let _ = d::EVENTS.note_loss(event.cpu, d::Loss::Backend);
        return 512;
    }
    if let Err(error) = b.normal.as_mut().expect("ready normal ledger").confirm_append(sequence) {
        poison_normal(b, error);
        let _ = d::EVENTS.note_loss(event.cpu, d::Loss::Backend);
        return 512;
    }
    LOG_CONFIRMED.fetch_add(512, Ordering::Relaxed);
    // The saved tick is this append's candidate/admission observation, not an
    // exact hardware flush completion timestamp. Missing publication is typed
    // unavailable in the health tracker, never a definite per-channel stall.
    if d::DRAIN_HEALTH.confirmed(
        event.cpu as usize,
        event.generation,
        LAST_DRAIN_TICK.load(Ordering::Relaxed),
    ).is_err() {
        let _ = d::EVENTS.note_loss(event.cpu, d::Loss::Backend);
    }
    DRAIN_CURSOR[event.cpu as usize].store(next.sequence, Ordering::Relaxed);
    DRAIN_GENERATION[event.cpu as usize].store(next.generation, Ordering::Relaxed);
    512
}
pub fn stop_requested() -> bool {
    STOP.load(Ordering::Acquire)
}
pub fn peer_stop(frame: &[u64; 22]) -> ! {
    smp::disable();
    smp::end_interrupt();
    let mut context = Context::EMPTY;
    context.kind = FaultKind::Secondary;
    context.cpu = smp::cpu() as u64;
    let _ = cached(context.cpu as usize, &mut context);
    context.registers = *frame;
    context.register_mask = (1 << 22) - 1;
    context.flags &= !crash::MISSING_REGISTERS;
    context.cr3 = smp::root();
    context.flags &= !crash::CR3_UNAVAILABLE;
    context.vector = 242;
    context.flags &= !(crash::VECTOR_UNAVAILABLE | crash::ERROR_UNAVAILABLE);
    context.timestamp = timestamp();
    context.clock_domain = 0x100 + context.cpu;
    context.flags &= !crash::CLOCK_UNAVAILABLE;
    context.build = BUILD;
    if BUILD != [0; 32] {
        context.flags &= !crash::BUILD_UNAVAILABLE;
    }
    let _ = CRASHES.begin(context.cpu as usize, context);
    halt()
}
pub fn halt() -> ! {
    loop {
        unsafe {
            asm!("cli", "hlt", options(nomem, nostack));
        }
    }
}
// Each CPU keeps its four-event share. Preserve the original CPU0 Boot while
// it remains readable in the existing 32-slot ring, replacing one recent event.
fn collect_events(record: &mut CrashRecord, events: &d::Recorder<2, 32>) {
    for id in 0..2 {
        if record.event_count >= 8 {
            break;
        }
        if let Ok(status) = events.status(id) {
            let mut boot_sequence = 0;
            if id == 0 {
                for sequence in (status.earliest..=status.latest).take(32) {
                    if let Ok(Read::Record { event, .. }) = events.read(Cursor {
                        cpu: id,
                        generation: status.generation,
                        sequence,
                    }) {
                        if event.kind == Kind::Boot {
                            record.events[record.event_count] = event.encode();
                            record.event_count += 1;
                            boot_sequence = sequence;
                            break;
                        }
                    }
                }
            }
            let start = status.latest.saturating_sub(3).max(status.earliest);
            let start = if boot_sequence != 0 && boot_sequence < start {
                start + 1
            } else {
                start
            };
            for sequence in start..=status.latest {
                if record.event_count >= 8 {
                    break;
                }
                if sequence == boot_sequence {
                    continue;
                }
                if let Ok(Read::Record { event, .. }) = events.read(Cursor {
                    cpu: id,
                    generation: status.generation,
                    sequence,
                }) {
                    record.events[record.event_count] = event.encode();
                    record.event_count += 1;
                }
            }
        }
    }
}
pub fn fatal(mut context: Context) -> ! {
    smp::disable();
    let cpu = if READY.load(Ordering::Acquire) {
        smp::cpu()
    } else {
        0
    };
    context.cpu = cpu as u64;
    let resources = cached(cpu, &mut context);
    context.build = BUILD;
    if BUILD != [0; 32] {
        context.flags &= !crash::BUILD_UNAVAILABLE;
    }
    context.timestamp = timestamp();
    context.clock_domain = 0x100 + cpu as u64;
    context.flags &= !crash::CLOCK_UNAVAILABLE;
    context.cr3 = smp::root();
    context.flags &= !crash::CR3_UNAVAILABLE;
    match CRASHES.begin(cpu, context) {
        Role::Primary => {}
        Role::Secondary => halt(),
        Role::Reentrant => {
            let _ = machine::serial_write_bounded(b"ELDCR_SECONDARY_FAULT reentrant_fail_stop\n");
            machine::exit(false)
        }
        Role::InvalidCpu => {
            let _ = machine::serial_write_bounded(b"ELDCR_SECONDARY_FAULT invalid_cpu_fail_stop\n");
            machine::exit(false)
        }
    }
    let _busy_probe = if cfg!(feature = "diagnostics-storage-busy-probe") {
        IoGuard::take().ok()
    } else {
        None
    };
    let mut event = Event::new(Kind::Crash, context.kind as u32, cpu as u16);
    event.severity = d::Severity::Fatal;
    let _ = d::EVENTS.emit(event);
    for id in 0..2 {
        let _ = d::EVENTS.freeze(id, true);
    }
    STOP.store(true, Ordering::Release);
    let ipi_sent = if READY.load(Ordering::Acquire)
        && !cfg!(feature = "diagnostics-peer-missing-probe")
        && !cfg!(feature = "diagnostics-simultaneous-probe")
    {
        smp::diagnostics_stop_others()
    } else {
        false
    };
    let mut record = CrashRecord::EMPTY;
    record.boot = BOOT.load(Ordering::Acquire);
    record.build = BUILD;
    record.owner = cpu as u64;
    record.resources[0] = reserved_bytes() as u64;
    record.resources[1] = u64::from(ipi_sent);
    record.resources[2] = DRAIN_GAPS.load(Ordering::Relaxed);
    if let CacheRead::Snapshot(resources) = resources {
        record.resources[3..11].copy_from_slice(&resources);
        record.flags = (record.flags & !crash::RESOURCES_UNAVAILABLE) | crash::RESOURCES_CACHED;
    }
    let spins = if cfg!(feature = "diagnostics-simultaneous-probe") {
        50_000_000
    } else {
        100_000
    };
    if let Ok(collection) = CRASHES.collect(cpu, spins) {
        record.cpus = collection.cpus;
        if collection.partial {
            record.flags |= crash::PEER_MISSING;
        }
    }
    collect_events(&mut record, &d::EVENTS);
    let result = if let Ok(_guard) = IoGuard::take() {
        if let Some(b) = unsafe { &mut *STORAGE.0.get() } {
            b.crash.persist(&mut b.disk, b.identity, &mut record)
        } else {
            d::persistence::PersistResult::SerialOnly {
                reason: d::persistence::StoreError::Unprepared,
                attempted_bytes: 0,
            }
        }
    } else {
        d::persistence::PersistResult::SerialOnly {
            reason: d::persistence::StoreError::Busy,
            attempted_bytes: 0,
        }
    };
    machine::print(format_args!(
        "DIAG_CRASH_RESULT {:?} partial={}\n",
        result,
        record.flags & crash::PEER_MISSING != 0
    ));
    if let Ok(bytes) = record.encode() {
        let serial = if cfg!(feature = "diagnostics-serial-unavailable-probe") {
            crash::serial_frames(&bytes, record.sequence, |_| false)
        } else {
            crash::serial_frames(&bytes, record.sequence, machine::serial_write_bounded)
        };
        machine::print(format_args!("DIAG_CRASH_SERIAL {:?}\n", serial));
    }
    // Inject the recursive fault only after the first capsule and serial copy
    // are complete. The reentrant path must not enter collection or storage.
    if cfg!(feature = "diagnostics-secondary-probe") {
        unsafe {
            asm!("ud2", options(noreturn));
        }
    }
    machine::exit(false)
}
