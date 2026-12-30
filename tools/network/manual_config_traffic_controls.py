"""Exact UART/peer observer controls, including user-prefix interleaving.

Replays immutable raw evidence; never assigns or changes its boot status.
"""
from __future__ import annotations
import argparse
import hashlib
import json
from pathlib import Path
import sys
sys.dont_write_bytecode = True
from manual_config_apply_nss_ring3 import ROOT, check_traffic, traffic
from manual_config_io_acceptance import save


def run(evidence, out):
    evidence, out = evidence.resolve(), out.resolve()
    assert evidence.is_relative_to(ROOT/'target') and evidence.is_dir()
    assert out.is_relative_to(ROOT/'target') and not out.exists()
    log, peer = evidence/'boot-serial.log', evidence/'backend.json'
    raw = log.read_text(encoding='utf-8')
    events = json.loads(peer.read_text(encoding='utf-8'))['events']
    check_traffic(raw, events)
    marker = 'EXTERNAL_NIC_TX hex='
    tx = traffic(raw, 'TX')
    assert len(tx) >= 2 and tx[0] != tx[1]
    record = marker+tx[0]+'\n'
    assert raw.count(record) == 1
    rows = []
    cases = [
        ('delete', raw.replace(record, '', 1)),
        ('modify', raw.replace(record, marker+('0' if tx[0][0] != '0' else '1')+tx[0][1:]+'\n', 1)),
        ('duplicate', raw.replace(record, record+record, 1)),
        ('reorder', raw.replace(record, '__FIRST_FRAME__', 1).replace(marker+tx[1]+'\n', record, 1).replace('__FIRST_FRAME__', marker+tx[1]+'\n', 1)),
        ('truncate', raw.replace(record, record[:-1], 1)),
        ('odd-hex', raw.replace(record, marker+tx[0][:-1]+'\n', 1)),
        ('oversize', raw.replace(record, marker+'00'*1515+'\n', 1)),
        ('invalid-hex', raw.replace(record, marker+'g'+tx[0][1:]+'\n', 1)),
    ]
    for name, changed in cases:
        assert changed != raw
        try:
            check_traffic(changed, events)
        except AssertionError as error:
            rows.append(dict(name=name, rejected=True, reason=str(error)))
        else:
            raise AssertionError('observer accepted '+name)
    # Positive regression: even a synthetic user prefix does not discard or
    # change any complete frame. This is not a packet-loss tolerance.
    check_traffic(raw.replace(record, 'USER_PARTIAL_OUTPUT'+record, 1), events)
    out.mkdir(parents=True)
    save(out/'controls.json', dict(status='observer_controls_passed',
        sources={str(p.relative_to(ROOT)):hashlib.sha256(p.read_bytes()).hexdigest() for p in (log, peer)},
        tx=len(tx), rx=len(traffic(raw, 'RX')), controls=rows,
        original_boot_reclassified=False, ring3=False, formal_acceptance=False))
    print('MANUAL_TRAFFIC_CONTROLS_OK tx='+str(len(tx))+' rx='+str(len(traffic(raw,'RX')))+' rejected='+str(len(rows))+' original_boot_reclassified=false', flush=True)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--evidence', type=Path, required=True)
    parser.add_argument('--out-dir', type=Path, required=True)
    args = parser.parse_args()
    run(args.evidence, args.out_dir)
