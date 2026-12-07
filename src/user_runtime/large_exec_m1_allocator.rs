//! Native test instrumentation only; not the bare-metal heap implementation.
use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::{ptr, thread_local};

pub const SNAPSHOT_BYTES: usize = 1_022_328;
#[derive(Clone, Copy)]
struct Counters {
    live: isize,
    snapshots: isize,
    peak: isize,
    fail_snapshot: bool,
    allocator_failed: bool,
    prepare_calls: usize,
    prepare_fail_at: Option<usize>,
}
thread_local! {
    static COUNTERS: Cell<Counters> = const { Cell::new(Counters {
        live: 0, snapshots: 0, peak: 0, fail_snapshot: false,
        allocator_failed: false, prepare_calls: 0, prepare_fail_at: None,
    }) };
}
#[cfg(windows)]
mod bootstrap {
    // Allocation-free bootstrap for Windows GNU's heap-backed Rust TLS.
    // This module is included only by the native acceptance allocator.
    use std::ffi::c_void;
    use std::marker::PhantomData;
    use std::ptr;
    use std::sync::atomic::{AtomicU32, Ordering};

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn TlsAlloc() -> u32;
        fn TlsFree(key: u32) -> i32;
        fn TlsGetValue(key: u32) -> *mut c_void;
        fn TlsSetValue(key: u32, value: *mut c_void) -> i32;
        fn SetLastError(error: u32);
        fn GetLastError() -> u32;
    }

    // Zero means uninitialized; Windows TLS index zero remains a valid index.
    static KEY_PLUS_ONE: AtomicU32 = AtomicU32::new(0);

    fn fatal() -> ! {
        // Allocator paths must not unwind or allocate while reporting an OS error.
        std::process::abort()
    }

    fn key() -> u32 {
        let existing = KEY_PLUS_ONE.load(Ordering::Acquire);
        if existing != 0 {
            return existing - 1;
        }
        // SAFETY: TlsAlloc has no arguments and does not use Rust's allocator.
        let candidate = unsafe { TlsAlloc() };
        let encoded = match candidate.checked_add(1) {
            Some(encoded) => encoded,
            None => fatal(),
        };
        match KEY_PLUS_ONE.compare_exchange(0, encoded, Ordering::AcqRel, Ordering::Acquire) {
            Ok(_) => candidate,
            Err(winner) => {
                // SAFETY: this unshared candidate was allocated by this call.
                if unsafe { TlsFree(candidate) } == 0 {
                    fatal();
                }
                winner - 1
            }
        }
    }

    fn active(key: u32) -> bool {
        // SAFETY: the key has been successfully allocated and is process-lived.
        // TlsGetValue uses last-error to distinguish null from lookup failure.
        let (value, error) = unsafe {
            SetLastError(0);
            let value = TlsGetValue(key);
            (value, GetLastError())
        };
        if error != 0 {
            fatal();
        }
        match value.addr() {
            0 => false,
            1 => true,
            _ => fatal(),
        }
    }

    fn set(key: u32, value: *mut c_void) {
        // SAFETY: the process-lived key is valid; values are never dereferenced.
        if unsafe { TlsSetValue(key, value) } == 0 {
            fatal();
        }
    }

    pub(super) struct Guard {
        key: u32,
        _thread: PhantomData<*mut ()>,
    }

    pub(super) enum Entry {
        Entered(Guard),
        Recursive,
    }

    struct LastError(u32);
    impl LastError {
        fn preserve() -> Self {
            // SAFETY: GetLastError only reads the calling thread's OS error slot.
            Self(unsafe { GetLastError() })
        }
    }
    impl Drop for LastError {
        fn drop(&mut self) {
            // SAFETY: restore the calling thread's error slot; SetLastError cannot fail.
            unsafe { SetLastError(self.0) };
        }
    }

    pub(super) fn enter() -> Entry {
        let _last_error = LastError::preserve();
        let key = key();
        if active(key) {
            return Entry::Recursive;
        }
        set(key, ptr::without_provenance_mut(1));
        Entry::Entered(Guard {
            key,
            _thread: PhantomData,
        })
    }

    impl Drop for Guard {
        fn drop(&mut self) {
            let _last_error = LastError::preserve();
            // Fail closed even during an unwind: a stuck guard would hide charges.
            set(self.key, ptr::null_mut());
        }
    }
}

// Only nested allocator callbacks during Rust TLS initialization may skip
// instrumentation. Destruction and recursion remain distinct outcomes.
enum CounterAccess<R> {
    Value(R),
    #[cfg(windows)]
    Bootstrap,
    Destroyed,
}
fn try_counters<R>(f: impl FnOnce(&Cell<Counters>) -> R) -> CounterAccess<R> {
    #[cfg(windows)]
    {
        let guard = match bootstrap::enter() {
            bootstrap::Entry::Entered(guard) => guard,
            bootstrap::Entry::Recursive => return CounterAccess::Bootstrap,
        };
        // GNU Windows may allocate here. Recursive allocator calls see the
        // native TLS guard, use System, and never reenter this Rust LocalKey.
        let initialized = COUNTERS.try_with(|_| ());
        drop(guard);
        if initialized.is_err() {
            return CounterAccess::Destroyed;
        }
    }
    // The guard is already clear before the business closure. Allocations or
    // panics in that closure must never become unmeasured bootstrap work.
    match COUNTERS.try_with(f) {
        Ok(value) => CounterAccess::Value(value),
        Err(_) => CounterAccess::Destroyed,
    }
}
fn counters<R>(f: impl FnOnce(&Cell<Counters>) -> R) -> R {
    match try_counters(f) {
        CounterAccess::Value(value) => value,
        #[cfg(windows)]
        CounterAccess::Bootstrap => panic!("counter API recursively entered TLS bootstrap"),
        CounterAccess::Destroyed => panic!("counter API used after TLS destruction"),
    }
}

fn allocated(bytes: usize) {
    let _ = try_counters(|c| {
        let mut v = c.get();
        v.live += bytes as isize;
        if bytes == SNAPSHOT_BYTES {
            v.snapshots += 1;
            v.peak = v.peak.max(v.snapshots);
        }
        c.set(v);
    });
}
fn deallocated(bytes: usize) {
    let _ = try_counters(|c| {
        let mut v = c.get();
        v.live -= bytes as isize;
        if bytes == SNAPSHOT_BYTES {
            v.snapshots -= 1;
        }
        c.set(v);
    });
}
fn reject(layout: Layout) -> bool {
    match try_counters(|c| {
        let mut v = c.get();
        let fail = v.fail_snapshot && layout.size() == SNAPSHOT_BYTES;
        if fail {
            v.fail_snapshot = false;
            v.allocator_failed = true;
            c.set(v);
        }
        fail
    }) {
        CounterAccess::Value(value) => value,
        #[cfg(windows)]
        CounterAccess::Bootstrap => false,
        CounterAccess::Destroyed => false,
    }
}
pub struct Measured;
// SAFETY: every successful allocation/deallocation is forwarded to System with
// the original pointer/layout. Instrumentation initializes its TLS through an allocation-free native guard.
unsafe impl GlobalAlloc for Measured {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        if reject(layout) {
            return ptr::null_mut();
        }
        let p = unsafe { System.alloc(layout) };
        if !p.is_null() {
            allocated(layout.size());
        }
        p
    }
    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        if reject(layout) {
            return ptr::null_mut();
        }
        let p = unsafe { System.alloc_zeroed(layout) };
        if !p.is_null() {
            allocated(layout.size());
        }
        p
    }
    unsafe fn dealloc(&self, p: *mut u8, layout: Layout) {
        deallocated(layout.size());
        unsafe { System.dealloc(p, layout) };
    }
    unsafe fn realloc(&self, p: *mut u8, old: Layout, size: usize) -> *mut u8 {
        let new = Layout::from_size_align(size, old.align()).expect("System realloc layout");
        if reject(new) {
            return ptr::null_mut();
        }
        let result = unsafe { System.realloc(p, old, size) };
        if !result.is_null() {
            deallocated(old.size());
            allocated(size);
        }
        result
    }
}
pub fn live_bytes() -> isize {
    counters(|c| c.get().live)
}
pub fn snapshots() -> isize {
    counters(|c| c.get().snapshots)
}
pub fn reset_peak() {
    counters(|c| {
        let mut v = c.get();
        v.peak = v.snapshots;
        c.set(v);
    });
}
pub fn peak() -> isize {
    counters(|c| c.get().peak)
}
pub fn fail_next_snapshot() {
    counters(|c| {
        let mut v = c.get();
        v.fail_snapshot = true;
        v.allocator_failed = false;
        c.set(v);
    });
}
pub fn allocator_failed() -> bool {
    counters(|c| c.get().allocator_failed)
}
pub fn arm_prepare_failure(at: Option<usize>) {
    counters(|c| {
        let mut v = c.get();
        v.prepare_calls = 0;
        v.prepare_fail_at = at;
        c.set(v);
    });
}
pub fn prepare_calls() -> usize {
    counters(|c| c.get().prepare_calls)
}
pub fn backend_prepare_fails() -> bool {
    counters(|c| {
        let mut v = c.get();
        v.prepare_calls += 1;
        let failed = v.prepare_fail_at == Some(v.prepare_calls);
        c.set(v);
        failed
    })
}
