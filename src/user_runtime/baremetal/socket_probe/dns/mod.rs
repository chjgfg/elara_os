//! DNS library probe grants UDP53 and TCP53 independently, on the private hub.
use super::{Ipv4, Pid, Processes, SocketProbe};
use crate::network_runtime::sockets::{Policy, PolicySet};
impl SocketProbe {
    pub fn start(&mut self, runtime: &mut Processes, pids: [Pid; 2]) {
        assert!(self.owners.is_none());
        for (i, pid) in pids.into_iter().enumerate() {
            if cfg!(feature = "network-user-edns-deny-control") {
                continue;
            }
            let peer = Ipv4([10, 0, 0, (2 - i) as u8]);
            let udp = Policy::udp(
                self.ids[i],
                [if i == 0 { 53000 } else { 53 }; 2],
                peer,
                32,
                [if i == 0 { 53 } else { 53000 }; 2],
                [true, true],
            )
            .unwrap();
            let peer_port = if i != 0 {
                54000
            } else if cfg!(feature = "network-user-dns-deny-control") {
                80
            } else {
                53
            };
            let tcp = Policy::tcp(
                self.ids[i],
                [if i == 0 { 54000 } else { 53 }; 2],
                peer,
                32,
                [peer_port; 2],
                [true, true],
            )
            .unwrap();
            self.service
                .authorize_policies(runtime, pid, PolicySet::pair(udp, tcp).unwrap())
                .unwrap();
        }
        self.owners = Some(pids.map(|pid| runtime.io_owner(pid).unwrap()));
        self.started = runtime.now();
    }
}
