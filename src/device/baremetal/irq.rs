//! BSP routes with independent counters. INTx dispatch checks every sharer.
use super::io;
use crate::device::{interrupt::Delivery, Error};
use core::{
    arch::global_asm,
    sync::atomic::{AtomicU64, Ordering},
};
const N: usize = 8;
struct Route {
    isr: AtomicU64,
    line: AtomicU64,
    count: AtomicU64,
    config: AtomicU64,
    generation: AtomicU64,
    kind: AtomicU64,
}
impl Route {
    const fn new() -> Self {
        Self {
            isr: AtomicU64::new(0),
            line: AtomicU64::new(0),
            count: AtomicU64::new(0),
            config: AtomicU64::new(0),
            generation: AtomicU64::new(0),
            kind: AtomicU64::new(0),
        }
    }
}
static ROUTES: [Route; N] = [const { Route::new() }; N];
const LEGACY_SOURCES: usize = 4;
static LEGACY_SLOT: [AtomicU64; LEGACY_SOURCES] = [const { AtomicU64::new(0) }; LEGACY_SOURCES];
static LEGACY_GENERATION: [AtomicU64; LEGACY_SOURCES] =
    [const { AtomicU64::new(0) }; LEGACY_SOURCES];
fn increment(counter: &AtomicU64) {
    let _ = counter.fetch_update(Ordering::AcqRel, Ordering::Acquire, |v| {
        Some(v.saturating_add(1))
    });
}
static NEXT: AtomicU64 = AtomicU64::new(1);
static PIC_READY: AtomicU64 = AtomicU64::new(0);
#[derive(Clone, Copy)]
pub struct RouteId {
    slot: usize,
    generation: u64,
}
global_asm!(include_str!("irq.S"));
extern "C" {
    fn device_irq_entry();
    fn device_message_0();
    fn device_message_1();
    fn device_message_2();
    fn device_message_3();
    fn device_message_4();
    fn device_message_5();
    fn device_message_6();
    fn device_message_7();
}
fn messages() -> [unsafe extern "C" fn(); N] {
    [
        device_message_0,
        device_message_1,
        device_message_2,
        device_message_3,
        device_message_4,
        device_message_5,
        device_message_6,
        device_message_7,
    ]
}
fn record(r: &Route) {
    let address = r.isr.load(Ordering::Acquire);
    if address == 0 {
        return;
    }
    let status = io::read8(address);
    if status & 1 != 0 {
        increment(&r.count);
    }
    if status & 2 != 0 {
        increment(&r.config);
    }
}
#[no_mangle]
extern "C" fn device_irq() {
    for r in &ROUTES {
        if r.kind.load(Ordering::Relaxed) == 1 {
            record(r);
        }
    }
    if ROUTES
        .iter()
        .any(|r| r.kind.load(Ordering::Acquire) == 1 && r.line.load(Ordering::Relaxed) >= 8)
    {
        io::out8(0xa0, 0x20);
    }
    io::out8(0x20, 0x20);
}
#[no_mangle]
extern "C" fn device_message(at: usize) {
    if let Some(r) = ROUTES.get(at) {
        if r.kind.load(Ordering::Acquire) >= 2 {
            // MSI-X need not set the VirtIO ISR bit. The vector itself is proof.
            increment(&r.count);
        }
    }
    io::write32(0xfee000b0, 0);
}
fn masks() {
    let mut mask = 0xffffu16;
    for r in &ROUTES {
        if r.kind.load(Ordering::Relaxed) == 1 {
            let line = r.line.load(Ordering::Relaxed) as u8;
            mask &= !(1 << line);
            if line >= 8 {
                mask &= !(1 << 2);
            }
        }
    }
    io::out8(0x21, mask as u8);
    io::out8(0xa1, (mask >> 8) as u8);
}
pub fn register(line: u8, isr: u64, delivery: Delivery) -> Result<RouteId, Error> {
    if isr == 0 || (delivery == Delivery::Intx && !(3..16).contains(&line)) {
        return Err(Error::Unsupported);
    }
    let enabled = io::disable();
    let result = (|| {
        let slot = ROUTES
            .iter()
            .position(|r| r.kind.load(Ordering::Acquire) == 0)
            .ok_or(Error::Capacity)?;
        let generation = NEXT
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |v| v.checked_add(1))
            .map_err(|_| Error::Capacity)?;
        if delivery == Delivery::Intx {
            if PIC_READY.swap(1, Ordering::Relaxed) == 0 {
                io::out8(0x21, 255);
                io::out8(0xa1, 255);
                for (p, v) in [
                    (0x20, 0x11),
                    (0xa0, 0x11),
                    (0x21, 32),
                    (0xa1, 40),
                    (0x21, 4),
                    (0xa1, 2),
                    (0x21, 1),
                    (0xa1, 1),
                ] {
                    io::out8(p, v);
                    io::out8(0x80, 0);
                }
            }
            crate::machine::set_gate(
                32 + line as usize,
                device_irq_entry as *const () as usize,
                0,
            );
        } else {
            io::map_mmio(0xfee00000, 4096)?;
            let svr = io::read32(0xfee000f0);
            io::write32(0xfee000f0, (svr & !255) | 0x1ff);
            crate::machine::set_gate(0x60 + slot, messages()[slot] as *const () as usize, 0);
        }
        let r = &ROUTES[slot];
        r.isr.store(isr, Ordering::Relaxed);
        r.line.store(line as u64, Ordering::Relaxed);
        r.generation.store(generation, Ordering::Relaxed);
        r.kind.store(
            match delivery {
                Delivery::Intx => 1,
                Delivery::Msi => 2,
                Delivery::Msix => 3,
            },
            Ordering::Release,
        );
        if delivery == Delivery::Intx {
            io::read8(isr);
        }
        masks();
        Ok(RouteId { slot, generation })
    })();
    io::restore(enabled);
    result
}
fn route(id: RouteId) -> Result<&'static Route, Error> {
    let r = ROUTES.get(id.slot).ok_or(Error::Stale)?;
    if r.generation.load(Ordering::Acquire) != id.generation || r.kind.load(Ordering::Acquire) == 0
    {
        return Err(Error::Stale);
    }
    Ok(r)
}
pub fn release(id: RouteId) -> Result<(), Error> {
    let enabled = io::disable();
    let result = route(id).map(|r| {
        r.kind.store(0, Ordering::Release);
        r.isr.store(0, Ordering::Release);
        masks();
    });
    io::restore(enabled);
    result
}
pub fn vector(id: RouteId) -> Result<u8, Error> {
    route(id)?;
    Ok(0x60 + id.slot as u8)
}
pub fn epoch(id: RouteId) -> Result<u64, Error> {
    Ok(route(id)?.count.load(Ordering::Acquire))
}
pub fn changes(id: RouteId) -> Result<u64, Error> {
    Ok(route(id)?.config.load(Ordering::Acquire))
}
pub fn count() -> u64 {
    ROUTES.iter().fold(0u64, |sum, r| {
        sum.saturating_add(r.count.load(Ordering::Acquire))
    })
}
pub fn config_changes() -> u64 {
    ROUTES.iter().fold(0u64, |sum, r| {
        sum.saturating_add(r.config.load(Ordering::Acquire))
    })
}
pub fn line() -> Option<u8> {
    ROUTES
        .iter()
        .find(|r| r.kind.load(Ordering::Acquire) == 1)
        .map(|r| r.line.load(Ordering::Relaxed) as u8)
}
pub fn message_vector() -> Option<u8> {
    ROUTES
        .iter()
        .position(|r| r.kind.load(Ordering::Acquire) >= 2)
        .map(|i| 0x60 + i as u8)
}
pub fn acknowledge() {
    if let Some(vector) = message_vector() {
        device_message((vector - 0x60) as usize);
    } else {
        device_irq();
    }
}

/// Compatibility API for the independently owned VirtIO network PIC sources.
/// Every source keeps a generation-checked route; retiring this set preserves
/// unrelated block/MSI routes registered by the same controller authority.
pub fn initialize(line: u8, isr: u64) -> Result<(), Error> {
    initialize_many(&[(line, isr)])
}
pub fn initialize_many(sources: &[(u8, u64)]) -> Result<(), Error> {
    if sources.is_empty() || sources.len() > LEGACY_SOURCES {
        return Err(Error::Unsupported);
    }
    for (i, &(line, address)) in sources.iter().enumerate() {
        if !(3..16).contains(&line) || address == 0 {
            return Err(Error::Unsupported);
        }
        if sources[..i].iter().any(|&(_, old)| old == address) {
            return Err(Error::Invalid);
        }
    }
    let enabled = io::disable();
    let result = (|| {
        if LEGACY_SLOT.iter().any(|s| s.load(Ordering::Acquire) != 0) {
            return Err(Error::Busy);
        }
        let mut pending = [None; LEGACY_SOURCES];
        for (i, &(line, address)) in sources.iter().enumerate() {
            match register(line, address, Delivery::Intx) {
                Ok(id) => pending[i] = Some(id),
                Err(error) => {
                    for id in pending.into_iter().flatten() {
                        release(id)?;
                    }
                    return Err(error);
                }
            }
        }
        for (i, id) in pending.into_iter().enumerate() {
            if let Some(id) = id {
                LEGACY_GENERATION[i].store(id.generation, Ordering::Relaxed);
                LEGACY_SLOT[i].store(id.slot as u64 + 1, Ordering::Release);
            }
        }
        Ok(())
    })();
    io::restore(enabled);
    result
}
pub fn source_count(index: usize) -> Result<u64, Error> {
    let slot = LEGACY_SLOT
        .get(index)
        .ok_or(Error::Absent)?
        .load(Ordering::Acquire);
    if slot == 0 {
        return Err(Error::NotRunning);
    }
    epoch(RouteId {
        slot: slot as usize - 1,
        generation: LEGACY_GENERATION[index].load(Ordering::Acquire),
    })
}
pub fn mask() {
    let enabled = io::disable();
    for i in 0..LEGACY_SOURCES {
        let slot = LEGACY_SLOT[i].swap(0, Ordering::AcqRel);
        if slot != 0 {
            let id = RouteId {
                slot: slot as usize - 1,
                generation: LEGACY_GENERATION[i].swap(0, Ordering::AcqRel),
            };
            let _ = release(id);
        }
    }
    io::restore(enabled);
}

/// Registered source snapshot; timer ownership belongs to the calling kernel.
pub fn routing() -> crate::device::interrupt::routes::Routing {
    use crate::device::interrupt::routes::{Routing, Source};
    let mut view = Routing::empty();
    for (slot, route) in ROUTES.iter().enumerate() {
        let source = match route.kind.load(Ordering::Acquire) {
            0 => continue,
            1 => Source::Intx(route.line.load(Ordering::Relaxed) as u8),
            2 | 3 => Source::Message(slot as u8),
            _ => panic!("invalid registered interrupt kind"),
        };
        view.include(source)
            .expect("validated registered interrupt source");
    }
    view
}
/// Decode the actual vector. A retired hardware signal receives only its EOI,
/// never credit in another source. Caller serializes registration/retirement.
pub fn acknowledge_vector(vector: u8) -> crate::device::interrupt::routes::Dispatch {
    use crate::device::interrupt::routes::{Dispatch, MESSAGE_BASE, MESSAGE_SLOTS};
    let dispatch = routing().dispatch(vector);
    match dispatch {
        Dispatch::SharedIntx { line } => {
            for route in &ROUTES {
                if route.kind.load(Ordering::Acquire) == 1
                    && route.line.load(Ordering::Relaxed) == line as u64
                {
                    record(route);
                }
            }
            if line >= 8 {
                io::out8(0xa0, 0x20);
            }
            io::out8(0x20, 0x20);
        }
        Dispatch::Message { slot } => device_message(slot as usize),
        Dispatch::Unowned if (35..48).contains(&vector) => {
            if vector >= 40 {
                io::out8(0xa0, 0x20);
            }
            io::out8(0x20, 0x20);
        }
        Dispatch::Unowned if (MESSAGE_BASE..MESSAGE_BASE + MESSAGE_SLOTS).contains(&vector) => {
            io::write32(0xfee000b0, 0);
        }
        Dispatch::Unowned => {}
    }
    dispatch
}
