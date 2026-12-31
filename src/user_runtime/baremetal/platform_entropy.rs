//! Explicitly approved CPU seed service shared by independent Ring3 clients.
use super::{device_hardware, machine};
use crate::entropy::{
    Approval, Descriptor, Error, Identity, Provider, Quality, Service, Source, WordResult,
};
use crate::user_runtime::IoResult;
use core::format_args;

struct Cpu {
    source: device_hardware::entropy::CpuRdseed,
    words: usize,
}
impl Provider for Cpu {
    fn descriptor(&self) -> Descriptor {
        let capabilities = self.source.capabilities();
        Descriptor {
            source: Source::CpuRdseed,
            quality: Quality::HardwareSeed,
            supported: capabilities.supported
                && !cfg!(feature = "network-cli-entropy-unsupported-control"),
            virtualized: capabilities.virtualized,
        }
    }
    fn try_word(&mut self) -> Result<WordResult, Error> {
        if cfg!(any(
            feature = "entropy-partial-control",
            feature = "network-cli-entropy-partial-control"
        )) && self.words >= 1
        {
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

pub struct Platform {
    service: Service<Cpu>,
    reads: usize,
    #[cfg(feature = "network-shell-probe")]
    published: usize,
    #[cfg(feature = "network-shell-probe")]
    failed: usize,
    #[cfg(feature = "network-shell-probe")]
    atomic_failures: usize,
}
impl Platform {
    pub fn new() -> Self {
        let mut service = Service::new(Cpu {
            source: device_hardware::entropy::CpuRdseed::detect(),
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
        } else if cfg!(feature = "network-cli-entropy-unsupported-control") {
            // This acceptance-only provider injection leaves TCP startup seed alone.
            assert_eq!(
                service.approve(Approval::TrustCpuRdseed),
                Err(Error::Unsupported)
            );
        } else if !cfg!(any(
            feature = "entropy-unapproved-control",
            feature = "network-cli-entropy-unapproved-control"
        )) {
            service
                .approve(Approval::TrustCpuRdseed)
                .expect("explicit platform CPU entropy approval");
        }
        machine::print(format_args!("ENTROPY_SOURCE source=rdseed quality=hardware-seed supported={} virtualized={} instance={} generation={} object={}\n",
            service.descriptor().supported, service.descriptor().virtualized, service.identity().instance, service.identity().generation, service.identity().object));
        Self {
            service,
            reads: 0,
            #[cfg(feature = "network-shell-probe")]
            published: 0,
            #[cfg(feature = "network-shell-probe")]
            failed: 0,
            #[cfg(feature = "network-shell-probe")]
            atomic_failures: 0,
        }
    }
    pub fn identity(&self) -> Identity {
        self.service.identity()
    }
    #[cfg(any(
        feature = "network-ipv6-nud-probe",
        feature = "network-netd-ipv6-probe"
    ))]
    pub fn descriptor(&self) -> Descriptor {
        self.service.descriptor()
    }
    #[cfg(feature = "entropy-probe")]
    pub fn reads(&self) -> usize {
        self.reads
    }
    #[cfg(feature = "entropy-probe")]
    pub fn stats(&self) -> crate::entropy::Stats {
        self.service.stats()
    }
    #[cfg(feature = "network-shell-probe")]
    pub fn finish(&self) {
        let identity = self.service.identity();
        let stats = self.service.stats();
        machine::print(format_args!("NETWORK_CLI_ENTROPY_SUMMARY instance={} generation={} object={} reads={} published={} failed={} atomic_failures={} suppressed={} attempts={} words={}\n",
            identity.instance, identity.generation, identity.object, self.reads, self.published, self.failed,
            self.atomic_failures, self.failed.saturating_sub(2), stats.attempts, stats.words));
    }
    pub fn read(&mut self, object: u64, output: &mut [u8]) -> IoResult {
        self.reads += 1;
        #[cfg(feature = "network-shell-probe")]
        let (before_stats, before, bounded) = {
            let mut before = [0; crate::entropy::PACKET_BYTES];
            let bounded = output.len() <= before.len();
            if bounded {
                before[..output.len()].copy_from_slice(output);
            }
            (self.service.stats(), before, bounded)
        };
        let result = crate::user_runtime::entropy::read(&mut self.service, object, output);
        #[cfg(feature = "network-shell-probe")]
        {
            let identity = self.service.identity();
            let stats = self.service.stats();
            let code = match result {
                IoResult::Complete(bytes) => bytes as i64,
                IoResult::Failed { error, .. } => -(error as i64),
            };
            let published = code == output.len() as i64;
            let unchanged = bounded && before[..output.len()] == *output;
            if published {
                self.published += 1;
            } else {
                self.failed += 1;
                self.atomic_failures += usize::from(unchanged);
            }
            // Successful nonces remain individually auditable. Bounded failure
            // samples plus the final counters avoid retry-driven UART flooding.
            if !published && self.failed > 2 {
                return result;
            }
            machine::print(format_args!("NETWORK_CLI_ENTROPY_READ sequence={} instance={} generation={} object={} packet_bytes={} seed_bytes={} result={} published={} unchanged={} attempts={} words={} total_attempts={} total_words={}",
                self.reads, identity.instance, identity.generation, object, output.len(), output.len().saturating_sub(crate::entropy::HEADER_BYTES), code, published, unchanged,
                stats.attempts - before_stats.attempts, stats.words - before_stats.words, stats.attempts, stats.words));
            if published && output.len() >= crate::entropy::HEADER_BYTES + 2 {
                let nonce = u16::from_le_bytes([
                    output[crate::entropy::HEADER_BYTES],
                    output[crate::entropy::HEADER_BYTES + 1],
                ]);
                machine::print(format_args!(" nonce={}\n", nonce));
            } else {
                machine::print(format_args!(" nonce=none\n"));
            }
        }
        result
    }
}
