//! Real-provider Ring3 acceptance; failure injection is feature-selected only.
use super::{context_for, format, machine, pass, resume, Kernel, Spawn};
use crate::user_runtime::Exit;
use core::format_args;
fn expected() -> i64 {
    if cfg!(feature = "entropy-unapproved-control") {
        -13
    } else if cfg!(feature = "entropy-unsupported-control") {
        -38
    } else if cfg!(feature = "entropy-partial-control") {
        -11
    } else {
        32
    }
}
pub fn launch(k: &mut Kernel) -> usize {
    let parent = k.runtime.spawn(super::APP, Spawn::default()).unwrap();
    k.io.volume.bind(parent.pid).unwrap();
    let entropy = k
        .runtime
        .grant(parent.pid, k.io.entropy.identity().object, true, false)
        .unwrap();
    let output = k.runtime.grant(parent.pid, 1, false, true).unwrap();
    let input = format!("ELARA_ENTROPY={entropy}");
    let out = format!("ELARA_STDOUT={output}");
    let expected = format!("ELARA_EXPECT={}", expected());
    let child = k
        .runtime
        .spawn_path(
            parent.pid,
            "/bin/net_entropy",
            &[b"net_entropy"],
            &[input.as_bytes(), out.as_bytes(), expected.as_bytes()],
            &[entropy, output],
            &mut k.io,
        )
        .expect("Ring3 entropy launch");
    k.runtime.exit(parent.pid, Exit::Code(0)).unwrap();
    k.runtime.flush_io(&mut k.io).unwrap();
    k.boots[0] = Some(child);
    let next = k.runtime.dispatch_on(0).unwrap().unwrap();
    k.runtime.reap_root(parent.pid).unwrap();
    resume(context_for(k, next))
}
pub fn finish(k: &mut Kernel) {
    assert_eq!(
        k.runtime.reap_root(k.boots[0].unwrap().pid).unwrap(),
        Exit::Code(83),
        "Ring3 entropy syscall result, source provenance and atomic output"
    );
    assert_eq!(k.io.entropy.reads(), 1);
    assert_eq!(k.io.volume.open_descriptions(), 0);
    assert_eq!(k.io.volume.bound_processes(), 0);
    assert_eq!(k.runtime.stats().physical.free, k.free);
    let stats = k.io.entropy.stats();
    if expected() == 32 {
        assert_eq!(stats.words, 4);
    } else if cfg!(feature = "entropy-partial-control") {
        assert_eq!(stats.words, 1, "failure follows one real provider word");
        assert!(stats.attempts >= 17 && stats.attempts <= 32);
    } else {
        assert_eq!(stats.attempts, 0);
    }
    machine::print(format_args!(
        "ENTROPY_RING3_OK expected={} reads=1 attempts={} words={} physical_free={}\n",
        expected(),
        stats.attempts,
        stats.words,
        k.free
    ));
    pass("ring3_entropy_explicit_trust_capability_atomic_seed");
}
