// Host-only providers around the exact baremetal worker source, not a CPU boot.
use super::*;
type Processes = TestRuntime;
mod machine {
    use std::print;
    pub fn print(args: core::fmt::Arguments<'_>) {
        print!("{args}");
    }
}
mod platform_entropy {
    use crate::user_runtime::{
        entropy::{self, seed},
        IoResult,
    };
    struct Words {
        retry: bool,
        supported: bool,
    }
    impl seed::Provider for Words {
        fn descriptor(&self) -> seed::Descriptor {
            seed::Descriptor {
                source: seed::Source::CpuRdseed,
                quality: seed::Quality::HardwareSeed,
                supported: self.supported,
                virtualized: true,
            }
        }
        fn try_word(&mut self) -> Result<seed::WordResult, seed::Error> {
            Ok(if self.retry {
                seed::WordResult::Retry
            } else {
                seed::WordResult::Ready(u64::MAX.to_le_bytes())
            })
        }
    }
    pub struct Platform {
        service: seed::Service<Words>,
        pub reads: usize,
    }
    impl Platform {
        pub fn new(approved: bool, retry: bool, supported: bool) -> Self {
            let mut service = seed::Service::new(Words { retry, supported }).unwrap();
            if approved {
                service.approve(seed::Approval::TrustCpuRdseed).unwrap();
            }
            Self { service, reads: 0 }
        }
        pub fn identity(&self) -> seed::Identity {
            self.service.identity()
        }
        pub fn descriptor(&self) -> seed::Descriptor {
            self.service.descriptor()
        }
        pub fn read(&mut self, object: u64, output: &mut [u8]) -> IoResult {
            self.reads += 1;
            entropy::read(&mut self.service, object, output)
        }
        pub fn attempts(&self) -> u64 {
            self.service.stats().attempts
        }
    }
}
mod external {
    use super::{machine, Processes};
    mod ping6 {
        pub(super) fn address(last: u8) -> crate::network::Ipv6 {
            crate::network::Ipv6([0x20, 1, 0xd, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, last])
        }
    }
    #[path = "__WORKER_SOURCE__"]
    mod nud;
    #[test]
    fn actual_worker_missing_source_is_bounded_and_never_downgrades() {
        use super::*;
        use crate::network::{ipv6::nud::Mode, Ipv6Config};
        use crate::network_runtime::sockets::Service;
        use core::matches;
        for (approved, retry, supported, reads, attempts) in [
            (false, false, true, 1, 0),
            (true, true, true, 1, 16),
            (false, false, false, 0, 0),
        ] {
            let mut runtime = runtime(100_000);
            let pid = spawn(&mut runtime, 100_000).pid;
            let owner = runtime.io_owner(pid).unwrap();
            let mut network = Network::new().unwrap();
            let interface = network
                .add_interface(
                    InterfaceConfig::ethernet(
                        Mac([2, 0, 0, 0, 0, 1]),
                        Ipv4([10, 0, 0, 1]),
                        24,
                        1500,
                    )
                    .unwrap(),
                )
                .unwrap();
            network
                .configure_ipv6(
                    interface,
                    Ipv6Config::new(ping6::address(1), 64, None).unwrap(),
                    0,
                    0,
                )
                .unwrap();
            let mut service = std::boxed::Box::new(Service::new(network).unwrap());
            let mut source = platform_entropy::Platform::new(approved, retry, supported);
            let mut probe = nud::Probe::new();
            assert!(
                !probe.poll(&mut service, &mut runtime, owner, interface, &mut source),
                "NUD_WORKER_NO_FALLBACK"
            );
            assert_eq!((source.reads, source.attempts()), (reads, attempts));
            for _ in 0..99 {
                runtime.tick().unwrap();
                service.advance(runtime.now() * 10).unwrap();
                assert!(!probe.poll(&mut service, &mut runtime, owner, interface, &mut source));
            }
            assert_eq!(source.reads, reads, "source must not busy retry");
            runtime.tick().unwrap();
            service.advance(runtime.now() * 10).unwrap();
            assert!(!probe.poll(&mut service, &mut runtime, owner, interface, &mut source));
            assert_eq!((source.reads, source.attempts()), (2 * reads, 2 * attempts));
            assert_eq!(
                service.ipv6_neighbor_timers(interface),
                Ok(Mode::ResolutionOnly)
            );
            let mut budget = Budget::new(10000, 10000, 10);
            assert!(matches!(
                service.transmit(&mut runtime, owner, interface, &mut budget, |_| {
                    crate::network::TransmitStatus::<()>::Accepted
                }),
                Err(OpenError::Network(crate::network::Error::WouldBlock))
            ));
        }
    }
}
