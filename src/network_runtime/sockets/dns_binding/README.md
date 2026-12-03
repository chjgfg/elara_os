# Exact applied-DNS UDP binding

Service::open_udp_dns atomically resolves the caller's original DNS query grant and independent UDP Policy. Both must name the same complete InterfaceId (slot, network instance and interface generation), and the request must carry the exact current applied publication identity. The caller explicitly selects one advertised DNS slot; the original Policy still decides whether that address, port, local port and read/write rights are allowed.

An opened description retains the selected server and publication. Before send, receive, or any Service egress handoff, the original publication is revalidated. A changed publication, unavailable DHCP configuration or blocked interface latches its typed reason and retires the socket through Network::close_udp; descriptor status remains available while references remain. Closing the Network socket purges datagrams still queued by that socket and preserves other queue entries. Frames already handed to an external device cannot be revoked.

Service::transmit, owned transmission and fair transmission all run the same bounded egress gate before peeking or handing off frames. The scan is limited to the existing eight UDP descriptions per Service. If Network socket retirement reports an error, status retains the errno and the affected interface's handoff is blocked. Runtime syscall49 op10/op11 and the C SDK now expose these same operations; they do not create a second socket service or bypass the caller's original Runtime budgets.

The real Service regression tests live in ../dns_query/tests.rs, where the existing DHCP fixture also exercises bound publication changes, reference sharing and preservation of unrelated egress traffic.

The independent Ring3 runner at tools/network/dhcp_dns_ring3_acceptance.py also checks DHCP acquisition, an actual A query for www.baidu.com, publication withdrawal, rejected old-handle send, and BadHandle status after final close. It parses captured frames independently and rejects checksum-valid injected old requests. This is one development boot on the QEMU user backend, not system NSS, physical-NIC, HTTP/HTTPS, or complete-network acceptance.
