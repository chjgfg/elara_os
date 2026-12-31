//! Trusted boot-profile binding. Supervision remains in the existing Manager.
use super::{machine, Probe, Processes};
use crate::{
    network::dhcp::Config,
    service_manager::{Control, Instance, Kind, Phase, Ready},
    user_runtime::{
        sockets::{DhcpAction, DhcpPolicyAction, SocketServices},
        Errno,
    },
};
use core::{assert_eq, format_args, matches};

#[derive(Default)]
enum Binding {
    #[default]
    Vacant,
    Granted(Instance),
    Rejected(Instance, Errno),
}
#[derive(Default)]
pub(super) struct Supervision {
    binding: Binding,
    observed: Option<(Phase, u64)>,
    lease: Option<u64>,
    #[cfg(feature = "network-netd-ipv6-probe")]
    observed_obtained: Option<u64>,
    policy: Option<u64>,
}
impl Probe {
    /// Called under the original kernel Guard after supervisor polling and
    /// before dispatch on either CPU. /bin is the execute-authorized boot VFS.
    pub fn supervise(&mut self, runtime: &mut Processes, control: &Control) {
        let Some(manager) = control.manager.as_ref() else {
            return;
        };
        let Ok(index) = manager.config.index("netd") else {
            return;
        };
        let definition = manager.config.definition(index).expect("netd definition");
        let row = manager.records[index];
        let observation = (row.phase, row.generation);
        if self.supervision.observed != Some(observation) {
            machine::print(format_args!("NETD_SUPERVISION phase={:?} generation={} tick={} deadline={} restarts={} failure={}\n",
                row.phase, row.generation, runtime.now(), row.deadline, row.restarts, row.failure.code()));
            self.supervision.observed = Some(observation);
        }
        // A name, inherited file handle, or a user-provided argv is never a grant.
        if definition.path.text() != "/bin/netd"
            || definition.kind != Kind::Daemon
            || definition.ready != Ready::Notify
            || definition.argc != 2
            || definition.args[0].text() != "netd"
            || definition.args[1].text() != "--supervised"
            || definition.envc != 0
        {
            return;
        }
        let Some(instance) = row.instance else { return };
        if !matches!(row.phase, Phase::Starting | Phase::Ready) {
            return;
        }
        let Ok(pid) = runtime.lookup(instance.pid) else {
            return;
        };
        if runtime.task(pid) != Ok(instance.task) || runtime.io_owner(pid).is_err() {
            return;
        }
        match self.supervision.binding {
            Binding::Rejected(previous, error) if previous == instance => {
                // Keep the actual refusal and never retry this instance.
                let _refusal = error;
                return;
            }
            _ => {}
        }
        if !matches!(self.supervision.binding, Binding::Granted(previous) if previous == instance) {
            let result = if cfg!(feature = "network-netd-supervision-denied-control") {
                Err(Errno::Permission)
            } else {
                let result = self
                    .service
                    .authorize_dhcp(runtime, pid, self.interface, Config::bounded(0x454c_0001))
                    .and_then(|()| self.service.authorize_dhcp_policy(runtime, pid));
                #[cfg(all(
                    feature = "network-netd-ipv6-probe",
                    not(feature = "network-netd-ipv6-denied-control")
                ))]
                let result = result.and_then(|()| {
                    self.service.authorize_supervised_ipv6(
                        runtime,
                        manager,
                        self.interface,
                        17u64.to_be_bytes(),
                    )
                });
                #[cfg(feature = "network-default-boot")]
                let result = result.and_then(|()| {
                    self.service.authorize_supervised_manual_config(
                        runtime,
                        manager,
                        self.interface,
                    )
                });
                result
            };
            if let Err(error) = result {
                machine::print(format_args!(
                    "NETD_GRANT_REJECTED pid={} error={:?}\n",
                    instance.pid, error
                ));
                // Let netd observe the real denial, exit, and be collected by Manager.
                self.supervision.binding = Binding::Rejected(instance, error);
                return;
            }
            self.supervision.binding = Binding::Granted(instance);
            self.supervision.lease = None;
            #[cfg(feature = "network-https-lifecycle-probe")]
            {
                use crate::user_runtime::{SocketAddress, TcpOpen, UdpOpen};
                assert_eq!(
                    self.service.query_network(pid, &mut [0; 1024]),
                    Err(Errno::Permission)
                );
                assert_eq!(
                    self.service.open_udp(
                        pid,
                        UdpOpen {
                            local_port: 53000,
                            peer: SocketAddress {
                                ipv4: [10, 0, 2, 3],
                                port: 53
                            },
                            read: true,
                            write: true
                        }
                    ),
                    Err(Errno::Permission)
                );
                assert_eq!(
                    self.service.open_tcp(
                        pid,
                        TcpOpen {
                            local_port: 54000,
                            peer: Some(SocketAddress {
                                ipv4: [10, 0, 2, 80],
                                port: 443
                            }),
                            read: true,
                            write: true
                        }
                    ),
                    Err(Errno::Permission)
                );
                machine::print(format_args!(
                    "NETD_LIFECYCLE_ISOLATION pid={} query=denied udp=denied tcp443=denied\n",
                    instance.pid
                ));
            }
            // Keep the existing NIC worker alive across netd exits. Its I/O owner
            // is init; init never receives DHCP control. The lifecycle client
            // profile separately assigns bounded query/socket authority to init.
            let owner = runtime.lookup(control.pid).expect("live init");
            self.owner = Some(runtime.io_owner(owner).expect("init worker budget"));
            machine::print(format_args!("NETD_GRANT pid={} slot={} task_generation={} runtime={} generation={} dhcp_only={}\n",
                instance.pid, instance.task.slot(), instance.task.generation(), instance.task.namespace(), instance.domain.generation,
                !cfg!(feature = "network-default-boot") && !cfg!(all(feature = "network-netd-ipv6-probe", not(feature = "network-netd-ipv6-denied-control")))));
            #[cfg(feature = "network-netd-ipv6-probe")]
            self.managed
                .bound(&mut self.service, self.interface, pid, row.generation);
            #[cfg(feature = "network-default-boot")]
            machine::print(format_args!("NETD_MANUAL_GRANT pid={} generation={} inherited=false query=false sockets=false\n",
                instance.pid, instance.domain.generation));
        }
        let mut bytes = [0; 256];
        assert_eq!(
            self.service.control_dhcp(
                runtime.lookup(control.pid).unwrap(),
                DhcpAction::Status,
                &mut bytes
            ),
            Err(Errno::Permission),
            "init must not inherit DHCP authority"
        );
        if row.phase == Phase::Ready && self.supervision.policy != Some(row.generation) {
            self.service
                .control_dhcp_policy(pid, DhcpPolicyAction::Read, &mut bytes)
                .expect("ready netd policy grant");
            let field = |at: usize| u64::from_le_bytes(bytes[at..at + 8].try_into().unwrap());
            machine::print(format_args!("NETD_POLICY generation={} delay={} retry={} attempts={} probe={} decline={} metric={}\n",
                row.generation, field(32), field(40), field(48), field(56), field(64), field(72)));
            self.supervision.policy = Some(row.generation);
        }
        if row.phase == Phase::Ready
            && (self.supervision.lease != Some(row.generation)
                || cfg!(feature = "network-netd-ipv6-probe"))
            && self
                .service
                .control_dhcp(pid, DhcpAction::Status, &mut bytes)
                .is_ok()
        {
            let word = |at: usize| u64::from_le_bytes(bytes[at..at + 8].try_into().unwrap());
            if word(96) == 1 {
                #[cfg(feature = "network-netd-ipv6-probe")]
                {
                    // XID changes before the ACK. Only an applied lease has a
                    // new obtained_at; also report the first lease per root.
                    if self.supervision.lease == Some(row.generation)
                        && self.supervision.observed_obtained == Some(word(128))
                    {
                        return;
                    }
                    self.supervision.observed_obtained = Some(word(128));
                }
                machine::print(format_args!("NETD_LEASE generation={} pid={} xid={} obtained={} address={}.{}.{}.{} tick={}\n",
                    row.generation, instance.pid, word(48), word(128), bytes[104], bytes[105], bytes[106], bytes[107], runtime.now()));
                #[cfg(feature = "network-default-boot")]
                self.report_default_route(runtime.lookup(control.pid).unwrap(), row.generation);
                self.supervision.lease = Some(row.generation);
            }
        }
    }
    // Observe the installed table via init's existing read-only grant. A DHCP
    // ACK need not contain a router. Never infer a route from the policy.
    #[cfg(feature = "network-default-boot")]
    #[inline(never)]
    fn report_default_route(&mut self, init: crate::user_runtime::Pid, generation: u64) {
        let mut snapshot = [0; crate::user_runtime::sockets::QUERY_BYTES];
        if let Err(error) = self.service.query_network(init, &mut snapshot) {
            machine::print(format_args!(
                "NETD_ROUTE generation={} unavailable={:?}\n",
                generation, error
            ));
            return;
        }
        let count = u64::from_le_bytes(snapshot[16..24].try_into().unwrap());
        for route in snapshot[416..].chunks_exact(48).take(count as usize) {
            if route[12] == 0 && route[13] == 1 {
                let index = u64::from_le_bytes(route[..8].try_into().unwrap());
                let metric = u16::from_le_bytes([route[14], route[15]]);
                machine::print(format_args!(
                    "NETD_ROUTE generation={} interface={} gateway={}.{}.{}.{} metric={}\n",
                    generation, index, route[16], route[17], route[18], route[19], metric
                ));
            }
        }
    }
    pub fn supervision_done(&mut self, runtime: &mut Processes) {
        #[cfg(feature = "network-netd-ipv6-probe")]
        self.managed.finished(&mut self.service, self.interface);
        // Original process exit/forget has already removed all grants.
        let stats = self.service.stats();
        assert_eq!((stats.actors, stats.sockets, stats.references), (0, 0, 0));
        #[cfg(feature = "network-https-lifecycle-probe")]
        machine::print(format_args!(
            "HTTPS_LIFECYCLE_FINAL actors=0 sockets=0 references=0\n"
        ));
        if matches!(self.supervision.binding, Binding::Granted(_)) {
            self.socket_done();
        }
        self.stop(runtime);
    }
}
