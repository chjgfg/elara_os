"""Diagnostic ordinary TCP I/O through a forced DHCP loss, never a safety claim.

Compiles the current production modules with one added in-memory diagnostic.
Only private wire fixtures and original policies are used. No source mutation.
"""
from __future__ import annotations
import argparse
import json
from pathlib import Path
import sys
sys.dont_write_bytecode = True
import tcp_lifecycle_acceptance as life
import config_ring3_acceptance as config

DIAGNOSTIC = r'''
#[test]
fn audit_live_tcp_dhcp_loss_and_same_address_reacquisition() {
    std::thread::Builder::new().stack_size(8 * 1024 * 1024).spawn(|| {
        for nak in [false, true] {
            let (mut network, interface) = started();
            let applied = lease(&mut network, interface);
            let mut storage = [SocketStorage::EMPTY; 2];
            let (mut rx, mut tx) = ([[0; 128]; 2], [[0; 128]; 2]);
            let mut buffers = paired_buffers(&mut rx, &mut tx);
            let pool = Pool::open(&mut network, interface, &mut storage, &mut buffers, 1003, 42, 600_000).unwrap();
            let mut a = Node { network, interface, pool };
            let mut bs = [SocketStorage::EMPTY; 2];
            let (mut br, mut bt) = ([[0; 128]; 2], [[0; 128]; 2]);
            let mut bb = paired_buffers(&mut br, &mut bt);
            let mut b = numbered_node(2, &mut bs, &mut bb);
            let server = b.pool.listen(&b.network, 80).unwrap();
            let client = a.pool.connect(&a.network, 53001, peer()).unwrap();
            let mut now = 1003;
            for _ in 0..100 {
                exchange(&mut a, &mut b, now); now += 10;
                if a.pool.state(&a.network, client) == Ok(State::Established) { break; }
            }
            assert_eq!(a.pool.state(&a.network, client), Ok(State::Established));
            assert_eq!(b.pool.state(&b.network, server), Ok(State::Established));
            let loss_at = if nak {
                a.network.poll_dhcp(interface, applied.renew_at).unwrap();
                while a.network.take_transmit(interface, &mut credit()).is_ok() {}
                let arp = wire::arp_packet(2, SERVER_MAC, SERVER, MAC, applied.address);
                a.network.ingest(interface, arp.as_bytes(), applied.renew_at + 1, &mut credit()).unwrap();
                assert_eq!(a.network.poll_dhcp(interface, applied.renew_at + 1),
                           Ok(Progress::Queued { phase: Phase::Renewing }));
                a.network.take_transmit(interface, &mut credit()).unwrap();
                let Status::Active(state) = a.network.dhcp_status(interface).unwrap() else { panic!("DHCP active"); };
                let t = applied.renew_at + 2;
                let frame = reply(6, state.transaction_id, applied.address);
                assert_eq!(a.network.ingest(interface, frame.as_bytes(), t, &mut credit()),
                           Ok(Receive::Dhcp(Event::LeaseLost(dhcp::Loss::NegativeAcknowledgement))));
                t
            } else {
                a.network.expire_fragments(applied.expires_at).unwrap();
                applied.expires_at
            };
            let Status::Active(lost) = a.network.dhcp_status(interface).unwrap() else { panic!("DHCP remains enabled"); };
            assert_eq!(lost.last_loss, Some(if nak { dhcp::Loss::NegativeAcknowledgement } else { dhcp::Loss::Expired }));
            assert_eq!(a.network.config(interface).unwrap().address(), Ipv4([0; 4]));
            let sent = a.pool.send(&a.network, client, b"after-loss");
            let report = a.pool.poll(&mut a.network, loss_at, 4);
            let mut frames = 0;
            while let Ok(frame) = a.network.take_transmit(interface, &mut credit()) {
                frames += 1;
                std::println!("NETD_TCP_AUDIT_LOSS_FRAME nak={nak} hex={:02x?}", frame.as_bytes());
            }
            let bound_at = probe_candidate(&mut a.network, interface, lost.next_at, lost.transaction_id + 1);
            let reapplied = a.network.poll_dhcp(interface, bound_at);
            std::println!("NETD_TCP_AUDIT nak={nak} old_send={sent:?} poll={report:?} loss_frames={frames} reacquire={reapplied:?} old_state={:?}", a.pool.state(&a.network, client));
            assert_eq!(frames, 0, "no invalid-source TCP frame emitted before reacquisition");
            assert_eq!(reapplied, Ok(Progress::ApplyBlocked(Error::TransportInUse)),
                       "active transport prevents same-address lease reapplication");
            assert_eq!(a.network.config(interface).unwrap().address(), Ipv4([0; 4]));
        }
    }).unwrap().join().unwrap();
}
'''


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--out-dir', type=Path, required=True)
    args = parser.parse_args()
    out = (life.ROOT / args.out_dir).resolve()
    life.runner.require(out.is_relative_to(life.ROOT / 'target'), 'local diagnostic products')
    out.mkdir(parents=True, exist_ok=True)
    path = out / 'tcp-loss-audit.json'
    life.runner.require(not path.exists(), 'new diagnostic observation')
    before = config.u.snapshot()
    protocol, flags = life.protocol()
    tree = life.sources()
    tree.update({p.relative_to(life.ROOT).as_posix(): p.read_text(encoding='utf-8')
                 for p in (life.ROOT / 'tests').rglob('*.rs')})
    tree['src/network/tcp/channels/lifecycle/dhcp.rs'] += DIAGNOSTIC
    binary = out / 'diagnostic.exe'
    compiled = life.runner.run(['rustc', '--edition=2021', '--test', '-D', 'warnings',
                               *flags, '-', '-o', binary], source=life.inline(tree),
                              env=life.runner.environment(), timeout=300)
    test = life.POOL + 'dhcp::audit_live_tcp_dhcp_loss_and_same_address_reacquisition'
    observed = life.runner.run([binary, test, '--exact', '--nocapture'],
                              env=life.runner.environment(), timeout=60)
    life.runner.require(config.u.snapshot() == before, 'production sources unchanged by diagnostic')
    value = dict(schema='elara.netd-live-tcp-loss-audit.v1', status='diagnostic_only', source=before,
                 diagnostic=DIAGNOSTIC, protocol=protocol, build=compiled, observation=observed,
                 guest_boots=0, old_tcp_retirement_verified=False, new_tcp_recovery_verified=False,
                 host_network_configuration_changes=False)
    config.save(path, value)
    print('NETD_TCP_LOSS_AUDIT_SAVED path=' + str(path), flush=True)


if __name__ == '__main__':
    main()
