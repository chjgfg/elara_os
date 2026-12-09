//! Real provider image, original large boot snapshot and approved entropy ABI.
use super::{context_for, format, machine, pass, resume, Kernel, Spawn};
use crate::user_runtime::Exit;
use core::arch::asm;
use core::format_args;
use core::ptr::addr_of_mut;

pub fn prepare_stacks() {
    for cpu in 0..super::RING3_CPU_CAPACITY {
        let base = unsafe {
            addr_of_mut!(super::STACKS)
                .cast::<super::Stack>()
                .add(cpu)
                .cast::<u8>()
        };
        for offset in 0..4096 {
            unsafe { base.add(offset).write_volatile(0xa5) };
        }
    }
}

pub fn check_stacks() {
    for cpu in 0..super::RING3_CPU_CAPACITY {
        let base = unsafe {
            addr_of_mut!(super::STACKS)
                .cast::<super::Stack>()
                .add(cpu)
                .cast::<u8>()
        };
        for offset in 0..4096 {
            let value = unsafe { base.add(offset).read_volatile() };
            if value != 0xa5 {
                let rsp: usize;
                unsafe {
                    asm!("mov {}, rsp", out(reg) rsp, options(nomem, nostack, preserves_flags))
                };
                machine::print(format_args!(
                    "TLS_STACK_CLOBBER cpu={cpu} offset={offset} stack_base={:#x} rsp={rsp:#x}\n",
                    base as usize
                ));
                assert_eq!(
                    value, 0xa5,
                    "original 64 KiB kernel trap stack bottom clobbered"
                );
            }
        }
    }
}

#[inline(never)]
pub fn launch(k: &mut Kernel) -> usize {
    let parent = k
        .runtime
        .spawn(
            super::APP,
            Spawn {
                // The bounded TLS allocator maps live objects into ordinary
                // user pages; reserve enough quota for the linked image and
                // certificate-parser peak in this dedicated fixture.
                pages: 512,
                bandwidth: crate::runtime_policy::Bandwidth {
                    bytes: crate::user_runtime::large_exec::MAX_BYTES as u64,
                    period: 1,
                    burst: crate::user_runtime::large_exec::MAX_BYTES as u64,
                },
                ..Spawn::default()
            },
        )
        .unwrap();
    k.io.volume.bind(parent.pid).unwrap();
    let entropy = k
        .runtime
        .grant(parent.pid, k.io.entropy.identity().object, true, false)
        .unwrap();
    let output = k.runtime.grant(parent.pid, 1, false, true).unwrap();
    let input = format!("ELARA_ENTROPY={entropy}");
    let out = format!("ELARA_STDOUT={output}");
    #[cfg(feature = "network-tls-root-store-probe")]
    let root_failure = format!(
        "ELARA_TLS_ROOT_STORE_EXPECT_FAILURE={}",
        if cfg!(feature = "network-tls-root-store-missing-control") {
            1
        } else if cfg!(feature = "network-tls-root-store-corrupt-control") {
            2
        } else {
            0
        }
    );
    let denied = format!(
        "ELARA_EXPECT_DENIED={}",
        usize::from(cfg!(any(
            feature = "network-tls-provider-denied-control",
            feature = "entropy-unapproved-control",
            feature = "entropy-unsupported-control",
            feature = "entropy-partial-control"
        )))
    );
    #[cfg(feature = "network-tls-time-probe")]
    let time = {
        k.io.time.prepare(k.runtime.now());
        if cfg!(feature = "network-tls-time-denied-control") {
            0
        } else {
            k.runtime
                .grant(parent.pid, k.io.time.object(), true, false)
                .unwrap()
        }
    };
    #[cfg(not(feature = "network-tls-time-probe"))]
    let time = 0;
    #[cfg(feature = "network-tls-time-probe")]
    let time_env = format!("ELARA_TLS_TIME={time}");
    #[cfg(feature = "network-tls-time-probe")]
    let time_error = format!(
        "ELARA_TIME_ERROR={}",
        super::platform_time::Platform::expected_error()
    );
    #[cfg(feature = "network-tls-time-probe")]
    let time_uncertain = format!(
        "ELARA_TIME_UNCERTAIN={}",
        usize::from(cfg!(feature = "network-tls-time-uncertain-control"))
    );
    #[cfg(feature = "network-tls-time-probe")]
    let environment = [
        input.as_bytes(),
        out.as_bytes(),
        denied.as_bytes(),
        time_env.as_bytes(),
        time_error.as_bytes(),
        time_uncertain.as_bytes(),
        #[cfg(feature = "network-tls-root-store-probe")]
        root_failure.as_bytes(),
    ];
    #[cfg(not(feature = "network-tls-time-probe"))]
    let environment = [input.as_bytes(), out.as_bytes(), denied.as_bytes()];
    let handles = if cfg!(feature = "network-tls-provider-denied-control") {
        [output, 0, 0]
    } else {
        [output, entropy, time]
    };
    let handles = if cfg!(feature = "network-tls-provider-denied-control") {
        &handles[..1]
    } else if time != 0 {
        &handles[..]
    } else {
        &handles[..2]
    };
    let child = k
        .runtime
        .spawn_path(
            parent.pid,
            "/bin/tls_provider_probe",
            &[b"tls_provider_probe"],
            &environment,
            handles,
            &mut k.io,
        )
        .expect("original large snapshot loads real TLS provider");
    k.runtime.exit(parent.pid, Exit::Code(0)).unwrap();
    k.runtime.flush_io(&mut k.io).unwrap();
    k.boots[0] = Some(child);
    let next = k.runtime.dispatch_on(0).unwrap().unwrap();
    k.runtime.reap_root(parent.pid).unwrap();
    resume(context_for(k, next))
}

#[inline(never)]
pub fn finish(k: &mut Kernel) {
    assert_eq!(
        k.runtime.reap_root(k.boots[0].unwrap().pid).unwrap(),
        Exit::Code(83),
        "real Mbed TLS provider expected operation and complete cleanup"
    );
    let stats = k.io.entropy.stats();
    #[cfg(feature = "network-tls-time-probe")]
    k.io.time.finish();
    #[cfg(feature = "network-tls-time-probe")]
    let time_failed = super::platform_time::Platform::expected_error() != 0;
    #[cfg(not(feature = "network-tls-time-probe"))]
    let time_failed = false;
    if time_failed {
        assert_eq!(
            k.io.entropy.reads(),
            0,
            "failed time gate must not initialize cryptography"
        );
        assert_eq!(stats.attempts, 0);
    } else if cfg!(feature = "network-tls-provider-denied-control") {
        assert_eq!(k.io.entropy.reads(), 0, "missing grant reaches no provider");
        assert_eq!(stats.attempts, 0);
    } else if cfg!(any(
        feature = "entropy-unapproved-control",
        feature = "entropy-unsupported-control"
    )) {
        assert!(k.io.entropy.reads() > 0);
        assert_eq!(stats.attempts, 0);
    } else if cfg!(feature = "entropy-partial-control") {
        assert_eq!(stats.words, 1);
        assert!(stats.attempts > 1);
    } else {
        assert!(k.io.entropy.reads() > 0);
        assert!(stats.words >= 6, "provider seeds the DRBG from real RDSEED");
    }
    assert_eq!(k.io.volume.open_descriptions(), 0);
    assert_eq!(k.io.volume.bound_processes(), 0);
    assert_eq!(k.runtime.stats().physical.free, k.free);
    machine::print(format_args!(
        "TLS_PROVIDER_RING3_RECLAIM_OK reads={} attempts={} words={} physical_free={}\n",
        k.io.entropy.reads(),
        stats.attempts,
        stats.words,
        k.free
    ));
    pass("ring3_mbedtls_provider_drbg_clienthello_reclaim");
}
