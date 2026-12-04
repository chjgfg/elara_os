//! Real-provider Ring3 acceptance; failure injection is feature-selected only.
use super::{context_for, device_hardware, format, machine, pass, resume, Kernel, Spawn};
use crate::entropy::{Approval, Descriptor, Error, Provider, Quality, Service, Source, WordResult};
use crate::user_runtime::{Exit, IoResult};
use core::format_args;
struct Cpu {
    source: device_hardware::entropy::CpuRdseed,
    calls: usize,
    words: usize,
}
impl Provider for Cpu {
    fn descriptor(&self) -> Descriptor {
        let capabilities = self.source.capabilities();
        Descriptor {
            source: Source::CpuRdseed,
            quality: Quality::HardwareSeed,
            supported: capabilities.supported,
            virtualized: capabilities.virtualized,
        }
    }
    fn try_word(&mut self) -> Result<WordResult, Error> {
        self.calls += 1;
        if cfg!(feature = "entropy-partial-control") && self.words >= 1 {
            return Ok(WordResult::Retry);
        }
        match self.source.try_word().map_err(|_| Error::Unsupported)? {
            device_hardware::entropy::WordResult::Ready(word) => {
                self.words += 1;
                Ok(WordResult::Ready(word))
            }
            device_hardware::entropy::WordResult::Retry => Ok(WordResult::Retry),
        }
    }
}
pub struct Probe {
    service: Service<Cpu>,
    reads: usize,
}
impl Probe {
    pub fn new() -> Self {
        let source = device_hardware::entropy::CpuRdseed::detect();
        let mut service = Service::new(Cpu {
            source,
            calls: 0,
            words: 0,
        })
        .expect("entropy source identity");
        if cfg!(feature = "entropy-unsupported-control") {
            assert!(
                !service.descriptor().supported,
                "unsupported control requires RDSEED disabled in CPUID"
            );
            assert_eq!(
                service.approve(Approval::TrustCpuRdseed),
                Err(Error::Unsupported)
            );
        } else if !cfg!(feature = "entropy-unapproved-control") {
            service
                .approve(Approval::TrustCpuRdseed)
                .expect("explicit platform CPU entropy approval");
        }
        machine::print(format_args!("ENTROPY_SOURCE source=rdseed quality=hardware-seed supported={} virtualized={} instance={} generation={} object={}\n",
            service.descriptor().supported, service.descriptor().virtualized, service.identity().instance, service.identity().generation, service.identity().object));
        Self { service, reads: 0 }
    }
    pub fn read(&mut self, object: u64, output: &mut [u8]) -> IoResult {
        self.reads += 1;
        crate::user_runtime::entropy::read(&mut self.service, object, output)
    }
}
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
        .grant(
            parent.pid,
            k.io.entropy.service.identity().object,
            true,
            false,
        )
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
    assert_eq!(k.io.entropy.reads, 1);
    assert_eq!(k.io.volume.open_descriptions(), 0);
    assert_eq!(k.io.volume.bound_processes(), 0);
    assert_eq!(k.runtime.stats().physical.free, k.free);
    let stats = k.io.entropy.service.stats();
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
