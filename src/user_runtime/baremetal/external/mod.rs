//! Explicit QEMU guest adapter. No host network configuration or APIs.
#[cfg(feature = "network-netd-ipv6-probe")]
mod managed_ipv6;
#[cfg(feature = "network-netd-supervision")]
mod netd;
#[cfg(all(
    feature = "network-netd-ipv6-probe",
    any(
        feature = "network-shell-probe",
        feature = "network-netd-supervision-denied-control"
    )
))]
core::compile_error!("managed IPv6 uses its independent netd supervision profile");
mod wire_expectation;
#[cfg(all(
    feature = "network-netd-supervision",
    any(feature = "network-shell-probe", feature = "network-dhcp-dns-probe"),
    not(feature = "network-https-lifecycle-probe")
))]
core::compile_error!("netd supervision requires its independent DHCP service profile");
#[cfg(feature = "network-ipv6-nud-probe")]
mod nud;
#[cfg(feature = "network-ping6-probe")]
mod ping6;
#[cfg(feature = "network-ipv6-rs-probe")]
mod router;
#[cfg(feature = "network-ipv6-slaac-probe")]
mod slaac;
#[cfg(all(
    feature = "network-ping6-probe",
    any(
        feature = "network-config-probe",
        feature = "network-dhcp-dns-probe",
        feature = "network-ping-probe",
        feature = "network-echo-rx-probe",
        feature = "network-echo6-rx-probe",
        feature = "network-diagnostic-probe",
        feature = "network-nss-edns-seeded-probe",
        feature = "network-shell-denied-control",
        feature = "network-tcp-single-port-control",
        feature = "network-tcp-ports-probe",
        feature = "network-cli-entropy-unapproved-control",
        feature = "network-cli-entropy-unsupported-control",
        feature = "network-cli-entropy-partial-control",
        feature = "network-cli-entropy-denied-control",
    )
))]
core::compile_error!("ping6 requires its independent IPv6 command profile");
#[cfg(all(
    feature = "network-nss-edns-seeded-probe",
    any(
        feature = "network-config-probe",
        feature = "network-dhcp-dns-probe",
        feature = "network-ping-probe",
        feature = "network-diagnostic-probe",
        feature = "network-shell-denied-control",
        feature = "network-tcp-single-port-control",
        feature = "network-tcp-ports-probe",
        feature = "network-cli-entropy-unapproved-control",
        feature = "network-cli-entropy-unsupported-control",
        feature = "network-cli-entropy-partial-control",
        feature = "network-cli-entropy-denied-control",
    )
))]
core::compile_error!("seeded EDNS acceptance requires its exact static UDP53/TCP53 profile");
#[cfg(feature = "network-echo6-rx-probe")]
mod echo6_rx;
#[cfg(feature = "network-echo-rx-probe")]
mod echo_rx;
#[cfg(all(
    feature = "network-echo6-rx-probe",
    any(
        feature = "network-config-probe",
        feature = "network-dhcp-dns-probe",
        feature = "network-ping-probe",
        feature = "network-diagnostic-probe",
        feature = "network-nss-edns-seeded-probe",
        feature = "network-shell-denied-control",
        feature = "network-tcp-single-port-control",
        feature = "network-tcp-ports-probe",
        feature = "network-cli-entropy-unapproved-control",
        feature = "network-cli-entropy-unsupported-control",
        feature = "network-cli-entropy-partial-control",
        feature = "network-cli-entropy-denied-control",
    )
))]
core::compile_error!("Echo6 RX acceptance requires its independent static IPv6 profile");
#[cfg(all(
    feature = "network-diagnostic-query-control",
    feature = "network-diagnostic-only-control"
))]
core::compile_error!("diagnostic query-only and diagnostic-only controls are exclusive");
#[cfg(all(
    feature = "network-diagnostic-probe",
    any(
        feature = "network-config-probe",
        feature = "network-dhcp-dns-probe",
        feature = "network-shell-denied-control"
    )
))]
core::compile_error!("diagnostic acceptance uses the original static Shell TCP profile");
use super::{cpu, device_hardware, machine, Processes};
#[cfg(feature = "network-dhcp-dns-probe")]
use crate::network::dhcp::{Config as DhcpConfig, Progress as DhcpProgress};
#[cfg(not(feature = "network-dhcp-dns-probe"))]
use crate::network::tcp::{
    channels::{Buffers, Pool},
    SocketStorage,
};
use crate::{
    device::{interrupt::routes::Routing, CompletionMode},
    network::{
        Budget, Error, InterfaceConfig, InterfaceId, Ipv4, Mac, Network, Route, TransmitStatus,
    },
    network_runtime::{
        sockets::{Policy, PolicySet, Service},
        Ingest, OpenError, Transmit,
    },
    user_runtime::{IoOwner, Pid},
};
use alloc::boxed::Box;
use core::{assert, assert_eq, format_args, matches};
use device_hardware::net::{Receive, Stack};

pub const DMA_PAGES: usize = 3;
pub struct Probe {
    stack: Stack,
    previous_routes: Routing,
    service: Box<Service<'static>>,
    interface: InterfaceId,
    link_state: Option<bool>,
    owner: Option<IoOwner>,
    #[cfg(feature = "network-netd-supervision")]
    supervision: netd::Supervision,
    #[cfg(feature = "network-netd-ipv6-probe")]
    managed: managed_ipv6::Driver,
    started: u64,
    tx: u64,
    rx: u64,
    dropped: u64,
    tx_waiting: Option<Error>,
    #[cfg(feature = "network-echo-rx-probe")]
    echo_rx: echo_rx::Probe,
    #[cfg(feature = "network-echo6-rx-probe")]
    echo6_rx: echo6_rx::Probe,
    #[cfg(feature = "network-ping6-probe")]
    ping6: ping6::Probe,
    #[cfg(feature = "network-ipv6-nud-probe")]
    nud: nud::Probe,
    #[cfg(feature = "network-ipv6-rs-probe")]
    router: router::Probe,
    #[cfg(feature = "network-ipv6-slaac-probe")]
    slaac: slaac::Probe,
    #[cfg(feature = "network-dhcp-dns-probe")]
    dhcp_bound: bool,
    #[cfg(feature = "network-dhcp-dns-probe")]
    dhcp_bound_at: u64,
    #[cfg(feature = "network-dhcp-dns-probe")]
    dhcp_stopped: bool,
    #[cfg(feature = "network-dhcp-dns-probe")]
    dhcp_apply_blocked: bool,
}
impl Probe {
    #[inline(never)]
    pub fn open(runtime: &mut Processes) -> Result<Self, cpu::EntropyError> {
        let tcp_seed = cpu::trusted_network_seed()?;
        let original = runtime.stats().physical;
        let previous_routes = device_hardware::irq::routing();
        let mut stack = Stack::new();
        assert_eq!(
            stack
                .probe_mode(runtime.dma_memory(), CompletionMode::Interrupt)
                .unwrap(),
            1
        );
        assert_eq!(runtime.stats().physical.free, original.free - DMA_PAGES);
        assert_eq!(runtime.stats().physical.pinned, original.pinned + DMA_PAGES);
        let mut network = Network::new().unwrap();
        let config = if cfg!(any(
            feature = "network-config-probe",
            feature = "network-netd-supervision",
            feature = "network-dhcp-dns-probe"
        )) {
            InterfaceConfig::ethernet_unconfigured(Mac(stack.mac(0).unwrap()), 1500).unwrap()
        } else {
            InterfaceConfig::ethernet(Mac(stack.mac(0).unwrap()), Ipv4([10, 0, 2, 15]), 24, 1500)
                .unwrap()
        };
        let interface = network.add_interface(config).unwrap();
        #[cfg(feature = "network-netd-ipv6-probe")]
        managed_ipv6::configure(&mut network, interface);
        #[cfg(feature = "network-echo-rx-probe")]
        {
            use crate::network::{Action, Direction, Matcher, Policy, Prefix, Rule};
            let mut filter = Policy::new(Action::Allow, Action::Allow);
            filter
                .push(Rule {
                    direction: Direction::Ingress,
                    matcher: Matcher::Ipv4 {
                        source: Some(Prefix::new(Ipv4([10, 0, 2, 102]), 32).unwrap()),
                        destination: None,
                        protocol: Some(1),
                        source_port: None,
                        destination_port: None,
                    },
                    action: Action::Drop,
                })
                .unwrap();
            network.set_filter(interface, filter).unwrap();
        }
        #[cfg(feature = "network-echo6-rx-probe")]
        echo6_rx::configure(&mut network, interface);
        #[cfg(feature = "network-ping6-probe")]
        ping6::configure(&mut network, interface);
        if !cfg!(any(
            feature = "network-config-probe",
            feature = "network-netd-supervision",
            feature = "network-dhcp-dns-probe"
        )) {
            network
                .add_route(Route {
                    interface,
                    network: Ipv4([0; 4]),
                    prefix: 0,
                    gateway: Some(Ipv4([10, 0, 2, 2])),
                    metric: 100,
                })
                .unwrap();
        }
        #[cfg(feature = "network-dhcp-dns-probe")]
        let service = Box::new(Service::new(network).unwrap());
        #[cfg(not(feature = "network-dhcp-dns-probe"))]
        let service = if cfg!(any(
            feature = "network-netd-tcp-recovery-probe",
            feature = "network-https-lifecycle-probe"
        )) {
            // Reserve these same two socket buffers before the first DHCP lease.
            // Later family loss retires descriptors without rebuilding this pool.
            let storage = Box::leak(Box::new([SocketStorage::EMPTY; 2]));
            let rx = Box::leak(Box::new([[0; 4096]; 2]));
            let tx = Box::leak(Box::new([[0; 4096]; 2]));
            let buffers = Box::leak(Box::new(core::array::from_fn::<_, 2, _>(|_| None)));
            for ((buffer, rx), tx) in buffers.iter_mut().zip(rx).zip(tx) {
                *buffer = Some(Buffers::new(rx, tx).unwrap());
            }
            let pool = Pool::deferred(&network, interface, storage, buffers, 0, tcp_seed, 600_000)
                .unwrap();
            Box::new(Service::with_tcp_pools(network, [(interface, pool)]).unwrap())
        } else if cfg!(any(
            feature = "network-config-probe",
            feature = "network-netd-supervision"
        )) {
            // DHCP changes the IPv4 epoch. No live TCP transport may retain
            // the old configuration; this command milestone grants only
            // query/control. The renewal acceptance adds its own explicit
            // bounded UDP grant below; no TCP pool is created for this probe.
            Box::new(Service::new(network).unwrap())
        } else {
            let storage = Box::leak(Box::new([SocketStorage::EMPTY; 1]));
            let rx = Box::leak(Box::new([0; 4096]));
            let tx = Box::leak(Box::new([0; 4096]));
            let buffers = Box::leak(Box::new([Some(Buffers::new(rx, tx).unwrap())]));
            let pool = Pool::open(
                &mut network,
                interface,
                storage,
                buffers,
                0,
                tcp_seed,
                if cfg!(feature = "network-https-shell-probe") {
                    600_000
                } else {
                    10_000
                },
            )
            .unwrap();
            Box::new(Service::with_tcp_pools(network, [(interface, pool)]).unwrap())
        };
        #[cfg(feature = "network-ipv6-rs-probe")]
        let service = {
            let mut service = service;
            service.set_ipv6_router_discovery(interface, true).unwrap();
            service
        };
        if cfg!(feature = "network-dhcp-dns-probe") {
            machine::print(format_args!(
                "EXTERNAL_GUEST_CONFIG ipv4=unconfigured dhcp=true nics=1 dma_pages={}\n",
                DMA_PAGES
            ));
        } else if cfg!(any(
            feature = "network-config-probe",
            feature = "network-netd-supervision"
        )) {
            machine::print(format_args!("EXTERNAL_GUEST_CONFIG ipv4=unconfigured gateway=none dns=unchanged nics=1 dma_pages={}\n",DMA_PAGES));
        } else {
            machine::print(format_args!("EXTERNAL_GUEST_CONFIG ipv4=10.0.2.15/24 gateway=10.0.2.2 dns=10.0.2.3 nics=1 dma_pages={}\n",DMA_PAGES));
        }
        Ok(Self {
            stack,
            previous_routes,
            service,
            interface,
            link_state: None,
            owner: None,
            #[cfg(feature = "network-netd-supervision")]
            supervision: netd::Supervision::default(),
            #[cfg(feature = "network-netd-ipv6-probe")]
            managed: managed_ipv6::Driver::default(),
            started: 0,
            tx: 0,
            rx: 0,
            dropped: 0,
            tx_waiting: None,
            #[cfg(feature = "network-echo-rx-probe")]
            echo_rx: echo_rx::Probe::new(),
            #[cfg(feature = "network-echo6-rx-probe")]
            echo6_rx: echo6_rx::Probe::new(),
            #[cfg(feature = "network-ipv6-nud-probe")]
            nud: nud::Probe::new(),
            #[cfg(feature = "network-ipv6-rs-probe")]
            router: router::Probe::new(),
            #[cfg(feature = "network-ipv6-slaac-probe")]
            slaac: slaac::Probe::new(),
            #[cfg(feature = "network-ping6-probe")]
            ping6: ping6::Probe::new(),
            #[cfg(feature = "network-dhcp-dns-probe")]
            dhcp_bound: false,
            #[cfg(feature = "network-dhcp-dns-probe")]
            dhcp_bound_at: 0,
            #[cfg(feature = "network-dhcp-dns-probe")]
            dhcp_stopped: false,
            #[cfg(feature = "network-dhcp-dns-probe")]
            dhcp_apply_blocked: false,
        })
    }
    pub fn sockets(&mut self) -> Option<&mut dyn crate::user_runtime::SocketServices> {
        Some(&mut *self.service)
    }
    pub fn socket_start(&mut self, runtime: &mut Processes, pids: [Pid; 2]) {
        self.authorize(runtime, pids[0]);
    }
    #[cfg(feature = "network-https-lifecycle-probe")]
    pub fn lifecycle_start(&mut self, runtime: &mut Processes, pid: Pid) {
        self.authorize(runtime, pid);
        if !cfg!(feature = "network-https-lifecycle-query-denied-control") {
            self.service
                .authorize_query(runtime, pid, [self.interface])
                .unwrap();
        }
        machine::print(format_args!(
            "HTTPS_LIFECYCLE_CLIENT_GRANT pid={} dhcp_control=false query={} tcp443=true\n",
            pid.raw(),
            !cfg!(feature = "network-https-lifecycle-query-denied-control")
        ));
    }
    #[cfg(feature = "network-diagnostic-probe")]
    pub fn shell_start(&mut self, runtime: &mut Processes, pid: Pid) {
        if cfg!(feature = "network-diagnostic-only-control") {
            assert!(self.owner.is_none());
            self.service
                .authorize_diagnostic(runtime, pid, [self.interface])
                .unwrap();
            self.owner = Some(runtime.io_owner(pid).unwrap());
            self.started = runtime.now();
            machine::print(format_args!(
                "SHELL_DIAGNOSTIC_GRANT mode=diag-only socket=false query=false diagnostic=true inherited=true\n"
            ));
        } else {
            // Keep the original explicit socket policies and live TCP pool.
            // Children inherit these policies; only stdio handles are passed.
            self.authorize(runtime, pid);
            if cfg!(feature = "network-diagnostic-query-control") {
                self.service
                    .authorize_query(runtime, pid, [self.interface])
                    .unwrap();
                machine::print(format_args!(
                    "SHELL_DIAGNOSTIC_GRANT mode=query-only socket=true query=true diagnostic=false inherited=true\n"
                ));
            } else {
                self.service
                    .authorize_diagnostic(runtime, pid, [self.interface])
                    .unwrap();
                machine::print(format_args!(
                    "SHELL_DIAGNOSTIC_GRANT mode=allow socket=true query=false diagnostic=true inherited=true\n"
                ));
            }
        }
    }
    #[cfg(all(
        feature = "network-shell-probe",
        not(feature = "network-diagnostic-probe")
    ))]
    pub fn shell_start(&mut self, runtime: &mut Processes, pid: Pid) {
        if cfg!(feature = "network-shell-denied-control") {
            machine::print(format_args!("SHELL_NETWORK_GRANT denied\n"));
            #[cfg(feature = "network-config-probe")]
            machine::print(format_args!("SHELL_CONFIG_GRANT denied\n"));
            return;
        }
        #[cfg(feature = "network-config-probe")]
        {
            self.service
                .authorize_query(runtime, pid, [self.interface])
                .unwrap();
            self.service
                .authorize_dhcp(
                    runtime,
                    pid,
                    self.interface,
                    crate::network::dhcp::Config::bounded(0x454c_0001),
                )
                .unwrap();
            #[cfg(feature = "network-netd-renewal-probe")]
            let udp = Policy::udp(
                self.interface,
                [53000, 53001],
                Ipv4([10, 0, 2, 0]),
                24,
                [53; 2],
                [true; 2],
            )
            .unwrap();
            #[cfg(feature = "network-netd-tcp-recovery-probe")]
            let tcp = Policy::tcp(
                self.interface,
                crate::network_runtime::sockets::DHCP_CLI_TCP_PORTS,
                Ipv4([10, 0, 2, 80]),
                32,
                [80; 2],
                [true; 2],
            )
            .unwrap();
            // A socket domain is assigned once: keep the original independent
            // transport bounds instead of trying to expand an existing grant.
            #[cfg(all(
                feature = "network-netd-renewal-probe",
                feature = "network-netd-tcp-recovery-probe"
            ))]
            let policies = PolicySet::pair(udp, tcp).unwrap();
            #[cfg(all(
                feature = "network-netd-renewal-probe",
                not(feature = "network-netd-tcp-recovery-probe")
            ))]
            let policies = PolicySet::single(udp);
            #[cfg(all(
                feature = "network-netd-tcp-recovery-probe",
                not(feature = "network-netd-renewal-probe")
            ))]
            let policies = PolicySet::single(tcp);
            #[cfg(any(
                feature = "network-netd-renewal-probe",
                feature = "network-netd-tcp-recovery-probe"
            ))]
            self.service
                .authorize_policies(runtime, pid, policies)
                .unwrap();
            self.owner = Some(runtime.io_owner(pid).unwrap());
            self.started = runtime.now();
            if cfg!(feature = "network-netd-tcp-recovery-probe") {
                machine::print(format_args!(
                    "SHELL_CONFIG_GRANT query_dhcp_explicit_tcp80 inherited=true\n"
                ));
            } else if cfg!(feature = "network-netd-renewal-probe") {
                machine::print(format_args!(
                    "SHELL_CONFIG_GRANT query_dhcp_explicit_udp53 inherited=true\n"
                ));
            } else {
                machine::print(format_args!(
                    "SHELL_CONFIG_GRANT query_dhcp_only inherited=true\n"
                ));
            }
        }
        #[cfg(not(feature = "network-config-probe"))]
        {
            self.authorize(runtime, pid);
            #[cfg(feature = "network-ping6-probe")]
            ping6::grant_marker();
            #[cfg(feature = "network-nss-edns-seeded-probe")]
            machine::print(format_args!(
                "SHELL_NSS_EDNS_GRANT udp_server=10.0.2.3 udp_remote=53 udp_local=53000 tcp_server=10.0.2.3 tcp_remote=53 tcp_local=54000 inherited=true\n"
            ));
            #[cfg(not(feature = "network-nss-edns-seeded-probe"))]
            machine::print(format_args!(
                "SHELL_NETWORK_GRANT explicit_udp53_tcp80 inherited=true\n"
            ));
        }
    }
    fn authorize(&mut self, runtime: &mut Processes, pid: Pid) {
        assert!(self.owner.is_none());
        #[cfg(feature = "network-dhcp-dns-probe")]
        {
            self.service
                .authorize_query(runtime, pid, [self.interface])
                .unwrap();
            self.service
                .authorize_dhcp(
                    runtime,
                    pid,
                    self.interface,
                    DhcpConfig::bounded(0x44534831),
                )
                .unwrap();
            self.service
                .start_dhcp(self.interface, DhcpConfig::bounded(0x44534831), 0)
                .unwrap();
        }
        let udp = Policy::udp(
            self.interface,
            if cfg!(any(
                feature = "network-dhcp-dns-probe",
                feature = "network-https-lifecycle-probe"
            )) {
                [53000, 53001]
            } else {
                [53000; 2]
            },
            if cfg!(any(
                feature = "network-dhcp-dns-probe",
                feature = "network-https-lifecycle-probe"
            )) {
                Ipv4([10, 0, 2, 0])
            } else {
                Ipv4([10, 0, 2, 3])
            },
            if cfg!(any(
                feature = "network-dhcp-dns-probe",
                feature = "network-https-lifecycle-probe"
            )) {
                24
            } else {
                32
            },
            [53; 2],
            [true; 2],
        )
        .unwrap();
        #[cfg(feature = "network-nss-edns-seeded-probe")]
        let tcp = Policy::tcp(
            self.interface,
            [54000; 2],
            Ipv4([10, 0, 2, 3]),
            32,
            [53; 2],
            [true; 2],
        )
        .unwrap();
        #[cfg(all(
            not(feature = "network-dhcp-dns-probe"),
            not(feature = "network-nss-edns-seeded-probe")
        ))]
        let tcp = Policy::tcp(
            self.interface,
            if cfg!(feature = "network-shell-probe")
                && !cfg!(feature = "network-tcp-single-port-control")
            {
                crate::network_runtime::sockets::CLI_TCP_PORTS
            } else {
                [54000; 2]
            },
            Ipv4([0; 4]),
            0,
            [80; 2],
            [true; 2],
        )
        .unwrap();
        #[cfg(feature = "network-dhcp-dns-probe")]
        let policies = PolicySet::single(udp);
        #[cfg(feature = "network-echo6-rx-probe")]
        let policies = PolicySet::triple(
            udp,
            tcp,
            Policy::echo6(self.interface, echo6_rx::address(2), 128, [true; 2]).unwrap(),
        )
        .unwrap();
        #[cfg(feature = "network-ping6-probe")]
        let policies: PolicySet = ping6::initial_policies(udp, tcp, self.interface);
        #[cfg(all(
            not(feature = "network-dhcp-dns-probe"),
            not(feature = "network-echo6-rx-probe"),
            not(feature = "network-ping6-probe"),
            not(feature = "network-https-shell-probe")
        ))]
        let policies = if cfg!(feature = "network-ping-probe") {
            PolicySet::triple(
                udp,
                tcp,
                Policy::echo(self.interface, Ipv4([0; 4]), 0, [true; 2]).unwrap(),
            )
            .unwrap()
        } else {
            PolicySet::pair(udp, tcp).unwrap()
        };
        #[cfg(feature = "network-https-shell-probe")]
        #[cfg(not(feature = "network-authenticated-time"))]
        let policies = if cfg!(feature = "network-https-shell-denied-control") {
            PolicySet::pair(udp, tcp).unwrap()
        } else {
            PolicySet::triple(
                udp,
                tcp,
                Policy::tcp_443(
                    self.interface,
                    crate::network_runtime::sockets::CLI_TCP_PORTS,
                    Ipv4([0; 4]),
                    0,
                    [true; 2],
                )
                .unwrap(),
            )
            .unwrap()
        };
        #[cfg(feature = "network-authenticated-time")]
        let policies = PolicySet::quadruple(
            udp,
            tcp,
            Policy::tcp_443(
                self.interface,
                crate::network_runtime::sockets::CLI_TCP_PORTS,
                Ipv4([0; 4]),
                0,
                [true; 2],
            )
            .unwrap(),
            Policy::udp_time(self.interface, [55000, 55002], Ipv4([0; 4]), 0, [true; 2]).unwrap(),
        )
        .unwrap();
        self.service
            .authorize_policies(runtime, pid, policies)
            .unwrap();
        #[cfg(feature = "network-ipv6-query-probe")]
        {
            self.service
                .authorize_query(runtime, pid, [self.interface])
                .unwrap();
            self.service
                .authorize_ipv6_query(runtime, pid, self.interface)
                .unwrap();
        }
        #[cfg(feature = "network-https-shell-probe")]
        self.service
            .authorize_diagnostic(runtime, pid, [self.interface])
            .expect("HTTPS fixture read-only socket state grant");
        #[cfg(feature = "network-tcp-ports-probe")]
        machine::print(format_args!(
            "TCP_PORT_GRANT local={}..{} peer=80 original_service=true\n",
            crate::network_runtime::sockets::CLI_TCP_PORTS[0],
            crate::network_runtime::sockets::CLI_TCP_PORTS[1]
        ));
        self.owner = Some(runtime.io_owner(pid).unwrap());
        self.started = runtime.now();
    }
    pub fn poll(&mut self, _: &Processes) {
        let up = self.stack.link(0).expect("external NIC link state");
        let previous = self.link_state;
        if previous == Some(up) {
            return;
        }
        if previous.is_some() || !up {
            self.service
                .set_link(self.interface, up)
                .expect("external NIC link transition");
            #[cfg(feature = "network-dhcp-dns-probe")]
            {
                self.dhcp_bound = false;
                self.dhcp_stopped = false;
                self.dhcp_apply_blocked = false;
            }
            machine::print(format_args!(
                "EXTERNAL_LINK_TRANSITION from={} to={}\n",
                previous.unwrap_or(up),
                up
            ));
        }
        machine::print(format_args!(
            "EXTERNAL_LINK_STATE up={} initial={}\n",
            up,
            previous.is_none()
        ));
        self.link_state = Some(up);
    }
    pub fn service(
        &mut self,
        runtime: &mut Processes,
        #[cfg(any(
            feature = "network-ipv6-nud-probe",
            feature = "network-netd-ipv6-probe"
        ))]
        entropy: &mut super::platform_entropy::Platform,
    ) {
        #[cfg(feature = "network-echo-rx-probe")]
        self.echo_rx.reap(runtime);
        #[cfg(feature = "network-echo6-rx-probe")]
        self.echo6_rx.reap(runtime);
        let Some(owner) = self.owner else {
            return;
        };
        if runtime.validate_io_owner(owner).is_err() {
            return;
        }
        #[cfg(feature = "network-netd-ipv6-probe")]
        if self
            .service
            .prepare_managed_ipv6(runtime, owner, self.interface)
            .is_err()
        {
            return;
        }
        // Interactive shell lifetime is unbounded; each user NET operation
        // retains its own absolute deadline and the original task budgets.
        if !cfg!(any(
            feature = "network-shell-probe",
            feature = "network-netd-supervision"
        )) {
            assert!(
                runtime.now() - self.started < 9000,
                "EXTERNAL_NETWORK_DEADLINE"
            );
        }
        #[cfg(feature = "network-dhcp-dns-probe")]
        if !self.dhcp_bound {
            match self
                .service
                .poll_dhcp(self.interface, runtime.now().checked_mul(10).unwrap())
            {
                Ok(DhcpProgress::Bound(_)) => {
                    self.dhcp_bound = true;
                    self.dhcp_bound_at = runtime.now();
                    machine::print(format_args!("DHCP_RING3_BOUND ticks={}\n", runtime.now()));
                }
                Ok(progress @ DhcpProgress::ApplyBlocked(_)) if !self.dhcp_apply_blocked => {
                    self.dhcp_apply_blocked = true;
                    machine::print(format_args!(
                        "DHCP_RING3_APPLY_BLOCKED ticks={} progress={:?}\n",
                        runtime.now(),
                        progress
                    ));
                }
                Err(error) if !self.dhcp_apply_blocked => {
                    self.dhcp_apply_blocked = true;
                    machine::print(format_args!(
                        "DHCP_RING3_POLL_ERROR ticks={} error={:?}\n",
                        runtime.now(),
                        error
                    ));
                }
                _ => {}
            }
        }
        #[cfg(feature = "network-dhcp-dns-probe")]
        if self.dhcp_bound
            && !self.dhcp_stopped
            && runtime.now() >= self.dhcp_bound_at.saturating_add(500)
        {
            self.service
                .stop_dhcp(self.interface, runtime.now().checked_mul(10).unwrap())
                .unwrap();
            self.dhcp_stopped = true;
            machine::print(format_args!("DHCP_RING3_STOPPED ticks={}\n", runtime.now()));
        }
        self.service
            .advance(runtime.now().checked_mul(10).unwrap())
            .unwrap();
        #[cfg(feature = "network-ipv6-nud-probe")]
        if !self
            .nud
            .poll(&mut self.service, runtime, owner, self.interface, entropy)
        {
            return;
        }
        // Keep lease/publication clocks moving, but do not poll the TCP pool
        // or drive hardware I/O while the physical link is down. The core has
        // already retired the old IPv4 state in set_link().
        if self.link_state == Some(false) {
            return;
        }
        #[cfg(feature = "network-netd-ipv6-probe")]
        self.managed
            .poll(&mut self.service, runtime, owner, self.interface, entropy);
        #[cfg(feature = "network-echo6-rx-probe")]
        echo6_rx::poll_dad(
            &mut self.service,
            self.interface,
            runtime.now().checked_mul(10).unwrap(),
        );
        #[cfg(feature = "network-ping6-probe")]
        ping6::poll_dad(
            &mut self.service,
            self.interface,
            runtime.now().checked_mul(10).unwrap(),
        );
        #[cfg(feature = "network-ipv6-slaac-probe")]
        let discovery_ready =
            self.slaac
                .poll(&mut self.service, runtime, owner, self.interface, entropy);
        #[cfg(all(
            feature = "network-ipv6-rs-probe",
            not(feature = "network-ipv6-slaac-probe")
        ))]
        let discovery_ready = true;
        #[cfg(feature = "network-ipv6-rs-probe")]
        if discovery_ready {
            self.router
                .poll(&mut self.service, runtime, owner, self.interface, entropy);
        }
        #[cfg(any(
            feature = "network-netd-tcp-recovery-probe",
            feature = "network-https-lifecycle-probe"
        ))]
        if matches!(
            self.service.tcp_pool_attachment(self.interface).unwrap(),
            crate::network::tcp::channels::Attachment::Suspended { epoch: 0 }
        ) && self
            .service
            .initial_tcp_configuration(self.interface)
            .unwrap()
            != crate::network_runtime::sockets::TcpInitialConfiguration::Waiting
        {
            assert_eq!(
                self.service.resume_tcp_pool(self.interface).unwrap(),
                crate::network::tcp::channels::Lifecycle::Attached { epoch: 1 }
            );
            machine::print(format_args!(
                "TCP_RECOVERY_POOL_ATTACHED epoch=1 original_buffers=true\n"
            ));
        }
        self.service.poll_tcp(4).unwrap();
        let mut budget = Budget::new(65536, 65536, 64);
        for _ in 0..4 {
            let stack = &mut self.stack;
            let tx = &mut self.tx;
            let send = |bytes: &[u8]| {
                // DHCP/DNS remain live in this composition. A denied HTTPS
                // request must still never publish any TCP frame to the NIC.
                #[cfg(all(
                    feature = "network-https-lifecycle-probe",
                    feature = "network-https-shell-denied-control"
                ))]
                assert!(
                    bytes.len() < 24 || bytes[12..14] != [0x08, 0x00] || bytes[23] != 6,
                    "HTTPS_LIFECYCLE_DENIED_TCP_WIRE"
                );
                match stack.transmit(0, bytes) {
                    Ok(device_hardware::net::Transmit::Accepted) => {
                        *tx += bytes.len() as u64;
                        machine::print(format_args!("EXTERNAL_NIC_TX hex="));
                        for byte in bytes {
                            machine::print(format_args!("{:02x}", byte));
                        }
                        machine::print(format_args!("\n"));
                        TransmitStatus::Accepted
                    }
                    Ok(device_hardware::net::Transmit::Backpressured) => {
                        TransmitStatus::Backpressured
                    }
                    Err(error) => TransmitStatus::Rejected(error),
                }
            };
            let outcome = if cfg!(any(
                feature = "network-netd-ipv6-probe",
                feature = "network-ping-probe",
                feature = "network-echo6-rx-probe",
                feature = "network-ping6-probe"
            )) {
                match self
                    .service
                    .transmit_owned(runtime, owner, self.interface, &mut budget, send)
                {
                    Ok(sent) => {
                        #[cfg(feature = "network-netd-ipv6-probe")]
                        managed_ipv6::check_tx(&sent, owner, runtime.now());
                        #[cfg(feature = "network-ipv6-slaac-probe")]
                        slaac::check_transmit(
                            &sent,
                            owner,
                            runtime.now(),
                            &self.service,
                            self.interface,
                        );
                        #[cfg(feature = "network-ipv6-rs-probe")]
                        if matches!(
                            sent.egress.origin,
                            crate::network::egress::Origin::Control(
                                crate::network::egress::ControlOrigin::Icmp6 { kind: 133 }
                            )
                        ) {
                            router::check_transmit(&sent, owner, runtime.now());
                        }
                        if matches!(
                            sent.egress.origin,
                            crate::network::egress::Origin::Echo { .. }
                        ) {
                            use crate::network_runtime::sockets::WireCharge;
                            use crate::user_runtime::sockets::SocketIoKind;
                            assert!(
                                matches!(
                                    sent.attribution,
                                    WireCharge::Creator {
                                        kind: SocketIoKind::Echo,
                                        ..
                                    } | WireCharge::Inherited {
                                        kind: SocketIoKind::Echo,
                                        ..
                                    }
                                ),
                                "ECHO_ACTUAL_WIRE_OWNER"
                            );
                            if matches!(sent.outcome, Transmit::Accepted { .. }) {
                                #[cfg(feature = "network-echo-rx-probe")]
                                self.echo_rx.transmitted(sent.attribution);
                                machine::print(format_args!(
                                    "ECHO_WIRE socket=1 bytes={}\n",
                                    sent.egress.wire_bytes
                                ));
                            }
                        }
                        #[cfg(feature = "network-echo6-rx-probe")]
                        if matches!(
                            sent.egress.origin,
                            crate::network::egress::Origin::Echo6 { .. }
                        ) {
                            use crate::network_runtime::sockets::WireCharge;
                            use crate::user_runtime::sockets::SocketIoKind;
                            assert!(
                                matches!(
                                    sent.attribution,
                                    WireCharge::Creator {
                                        kind: SocketIoKind::Echo,
                                        ..
                                    } | WireCharge::Inherited {
                                        kind: SocketIoKind::Echo,
                                        ..
                                    }
                                ),
                                "ECHO6_ACTUAL_WIRE_OWNER"
                            );
                            if matches!(sent.outcome, Transmit::Accepted { .. }) {
                                self.echo6_rx.transmitted(sent.attribution);
                                machine::print(format_args!(
                                    "ECHO6_WIRE socket=1 bytes={}\n",
                                    sent.egress.wire_bytes
                                ));
                            }
                        }
                        #[cfg(feature = "network-ping6-probe")]
                        if matches!(
                            sent.egress.origin,
                            crate::network::egress::Origin::Echo6 { .. }
                        ) && matches!(sent.outcome, Transmit::Accepted { .. })
                        {
                            self.ping6
                                .transmitted(sent.attribution, sent.egress.wire_bytes, owner);
                        }
                        Ok(sent.outcome)
                    }
                    Err(crate::network_runtime::sockets::WireError::Network(error)) => {
                        Err(OpenError::Network(error))
                    }
                    other => panic!("EXTERNAL_OWNED_NETWORK_TX {other:?}"),
                }
            } else {
                self.service
                    .transmit(runtime, owner, self.interface, &mut budget, send)
            };
            match outcome {
                Ok(Transmit::Accepted { charged, .. }) => {
                    if let Some(reason) = self.tx_waiting.take() {
                        machine::print(format_args!(
                            "EXTERNAL_NETWORK_TX_RESUMED ticks={} reason={:?} charged={} tx={}\n",
                            runtime.now(),
                            reason,
                            charged,
                            self.tx
                        ));
                    }
                }
                // These errors precede backend admission and commit. Retain
                // the original queued frame and retry under a later poll's
                // ordinary clock and budget; never clear live sent history.
                Err(OpenError::Network(
                    error @ (Error::SentHistoryFull | Error::BudgetExhausted),
                )) => {
                    if self.tx_waiting != Some(error) {
                        machine::print(format_args!(
                            "EXTERNAL_NETWORK_TX_WAIT ticks={} reason={:?} tx={}\n",
                            runtime.now(),
                            error,
                            self.tx
                        ));
                    }
                    self.tx_waiting = Some(error);
                    break;
                }
                Ok(Transmit::Wait { .. } | Transmit::Backpressured { .. })
                | Err(OpenError::Network(Error::WouldBlock)) => break,
                other => panic!("EXTERNAL_NETWORK_TX {other:?}"),
            }
        }
        let mut bytes = [0; 1514];
        for _ in 0..4 {
            let len = match self.stack.receive(0, &mut bytes).unwrap() {
                Receive::Empty => break,
                Receive::Frame(n) => n,
            };
            #[cfg(feature = "network-echo-rx-probe")]
            let ingested = self.echo_rx.ingest(
                &mut self.service,
                runtime,
                owner,
                self.interface,
                &bytes[..len],
                &mut budget,
            );
            #[cfg(feature = "network-echo6-rx-probe")]
            let ingested = self.echo6_rx.ingest(
                &mut self.service,
                runtime,
                owner,
                self.interface,
                &bytes[..len],
                &mut budget,
            );
            #[cfg(feature = "network-ping6-probe")]
            let ingested = self.ping6.ingest(
                &mut self.service,
                runtime,
                owner,
                self.interface,
                &bytes[..len],
                &mut budget,
            );
            #[cfg(not(any(
                feature = "network-echo-rx-probe",
                feature = "network-echo6-rx-probe",
                feature = "network-ping6-probe"
            )))]
            let ingested =
                self.service
                    .ingest(runtime, owner, self.interface, &bytes[..len], &mut budget);
            match ingested.unwrap() {
                Ingest::Processed { result, .. } => {
                    machine::print(format_args!("EXTERNAL_NIC_RX hex="));
                    for byte in &bytes[..len] {
                        machine::print(format_args!("{:02x}", byte));
                    }
                    machine::print(format_args!("\n"));
                    if result.is_err() {
                        self.dropped += 1;
                    }
                    self.stack.consume_receive(0).unwrap();
                    self.rx += len as u64;
                }
                Ingest::Wait { .. } => break,
                other => panic!("EXTERNAL_NETWORK_RX {other:?}"),
            }
        }
    }
    pub fn socket_done(&mut self) {
        #[cfg(feature = "network-echo-rx-probe")]
        self.echo_rx.done();
        #[cfg(feature = "network-echo6-rx-probe")]
        {
            echo6_rx::dad_done(&self.service, self.interface);
            self.echo6_rx.done();
        }
        #[cfg(feature = "network-ping6-probe")]
        self.ping6.done(&self.service, self.interface);
        let stats = self.service.stats();
        assert_eq!(
            (stats.actors, stats.sockets, stats.references),
            (0, 0, 0),
            "EXTERNAL_NETWORK_REFERENCES"
        );
        let no_wire_expected = cfg!(feature = "network-diagnostic-only-control")
            || cfg!(feature = "network-netd-ipv6-denied-control")
            || (!cfg!(feature = "network-https-lifecycle-probe")
                && cfg!(any(
                    feature = "network-https-shell-denied-control",
                    feature = "network-https-shell-time-denied-control",
                    feature = "network-https-shell-entropy-denied-control"
                )));
        let expectation = wire_expectation::WireExpectation::for_profile(
            no_wire_expected,
            cfg!(feature = "network-default-boot"),
        );
        match expectation {
            wire_expectation::WireExpectation::NoWireControl => {
                assert_eq!(
                    (self.tx, self.rx, self.dropped),
                    (0, 0, 0),
                    "NO_WIRE_CONTROL"
                );
            }
            wire_expectation::WireExpectation::NetworkProbe => {
                assert!(self.tx > 240 && self.rx > 240, "EXTERNAL_NETWORK_REAL_WIRE");
            }
            wire_expectation::WireExpectation::OfflineConsole => {}
        }
        #[cfg(feature = "network-dhcp-dns-probe")]
        assert!(self.dhcp_bound && self.dhcp_stopped, "DHCP_RING3_LIFECYCLE");
        let irqs = self.stack.interrupt_count(0).unwrap();
        if expectation.requires_irq(self.tx, self.rx) {
            assert!(irqs > 0, "EXTERNAL_NETWORK_IRQ");
        }
        machine::print(format_args!("EXTERNAL_NETWORK_LIFECYCLE actors=0 sockets=0 references=0 tx={} rx={} dropped={} irq={}\n",self.tx,self.rx,self.dropped,irqs));
        self.owner = None;
    }
    pub fn stop(&mut self, runtime: &mut Processes) {
        let before = runtime.stats().physical;
        self.stack.shutdown(runtime.dma_memory()).unwrap();
        assert_eq!(runtime.stats().physical.free, before.free + DMA_PAGES);
        assert_eq!(runtime.stats().physical.pinned, before.pinned - DMA_PAGES);
        assert_eq!(
            device_hardware::irq::routing(),
            self.previous_routes,
            "EXTERNAL_STOP_PRESERVES_BLOCK_ROUTE"
        );
        machine::print(format_args!("EXTERNAL_DMA_RECLAIM pages={}\n", DMA_PAGES));
    }
}
