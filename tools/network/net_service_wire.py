"""Independent oracle for real netd DHCP acquisition and process restart.

Consumes original UART text only. Synthetic fixtures are parser self-tests,
never guest evidence. No production DHCP parser or host socket is used.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import config_ring3_wire as base

NAMES = (
    'LINK_BEFORE', 'ADDR_BEFORE', 'ROUTE_BEFORE', 'DHCP_BEFORE',
    'NETD_ACQUIRE', 'DHCP_BOUND', 'ADDR_BOUND', 'ROUTE_BOUND',
    'NETD_RESTART', 'DHCP_RESTART', 'STOP', 'ADDR_STOP', 'ROUTE_STOP',
    'DHCP_STOP', 'NETD_AGAIN', 'DHCP_AGAIN', 'STOP_AGAIN',
)
ACQUIRES = ('NETD_ACQUIRE', 'NETD_AGAIN')
DRIVERS = (*ACQUIRES, 'NETD_RESTART')
RECORD = re.compile(r'netd state=([a-z-]+) tick=(\d+) service_ms=(\d+) xid=(\d+) start_tick=(\d+) nss=unchanged')
require = base.require


def windows(out):
    observed = re.findall(r'^NET_CONFIG_(\w+)_(BEGIN|END)$', out, re.M)
    require(observed == [(name, edge) for name in NAMES for edge in ('BEGIN', 'END')],
            'complete ordered actual netd command windows')
    return {name: base.segment(out, name) for name in NAMES}


def records(window, xid, *, restart=False, denied=False):
    lines = base._lines(window, 1 if denied else 0)
    parsed = [RECORD.fullmatch(line) for line in lines]
    require(parsed and all(parsed), 'only complete actual netd records')
    values = [dict(mode=m[1], tick=int(m[2]), service_ms=int(m[3]), xid=int(m[4]), start_tick=int(m[5])) for m in parsed]
    if denied:
        require(values == [dict(mode='control-error', tick=values[0]['tick'], service_ms=0, xid=0, start_tick=values[0]['start_tick'])]
                and values[0]['start_tick'] <= values[0]['tick'],
                'one denied control failure without state publication')
        return values
    require(values[-1]['mode'] == 'stopped' and len(values) >= 2, 'netd reaches its own stop boundary')
    require(all(v['mode'] in ('disabled', 'selecting', 'requesting', 'probing', 'bound') for v in values[:-1]),
            'driver has no hidden error, budget fallback or renewal in short run')
    require(values[-2]['mode'] == 'bound' and values[-1]['xid'] == xid, 'driver is bound before exit')
    require(all(a['tick'] <= b['tick'] and a['service_ms'] <= b['service_ms']
                for a, b in zip(values, values[1:])), 'original and service clocks monotonic')
    require(values[-1]['tick'] > values[0]['tick'], 'driver actually waits across original ticks')
    start = values[0]['start_tick']
    deadline = start + (40 if restart else 600)
    require(deadline <= 0xffffffffffffffff and all(v['start_tick'] == start and start <= v['tick'] for v in values),
            'one checked original invocation anchor in every driver record')
    require(all(v['tick'] < deadline for v in values[:-1]) and values[-1]['tick'] >= deadline,
            'driver stops only at or after actual requested relative deadline; scheduling may delay it')
    require(all(v['xid'] == xid for v in values if v['mode'] != 'disabled'), 'all live driver records keep wire xid')
    if restart:
        require([v['mode'] for v in values] == ['bound', 'stopped'], 'restart observes retained lease directly')
    else:
        require(values[0]['mode'] == 'disabled', 'initial driver observes Disabled before Start')
    return values


def verify(out, denied=False):
    parts = windows(out)
    frames = base.FRAME.findall(out)
    require(out.count('EXTERNAL_NIC_TX hex=') + out.count('EXTERNAL_NIC_RX hex=') == len(frames),
            'every NIC trace is complete')
    if denied:
        require(not frames, 'ungranted driver never transmits')
        for name, window in parts.items():
            if name in DRIVERS:
                records(window, 0, denied=True)
            else:
                expected = 'ip: query error=13' if name.startswith(('LINK', 'ADDR', 'ROUTE')) else 'netcfg: DHCP error=13'
                require(base._lines(window, 1) == [expected], 'original Permission=13: ' + name)
        return dict(denied=True, commands=len(NAMES), frames=0, netd_invocations=3)
    require(frames == [frame for name in ACQUIRES for frame in base.FRAME.findall(parts[name])],
            'all NIC traffic is confined to two fresh acquisitions; restart emits none')
    require(base._lines(parts['LINK_BEFORE']) == [base.LINK], 'original link index MAC MTU')
    for name in ('ADDR_BEFORE', 'ADDR_STOP'):
        require(base._lines(parts[name]) == [base.LINK], 'no stale IPv4: ' + name)
    for name in ('ROUTE_BEFORE', 'ROUTE_STOP'):
        require(base._lines(parts[name]) == [], 'no stale route: ' + name)
    exchanges = [base._exchange(parts[name]) for name in ACQUIRES]
    require(exchanges[1]['xid'] > exchanges[0]['xid'], 'stop/restart cannot reuse transaction identity')
    leases = [base._bound(parts[name], wire, 0) for name, wire in zip(('DHCP_BOUND', 'DHCP_AGAIN'), exchanges)]
    restarted = base._bound(parts['DHCP_RESTART'], exchanges[0], 0)
    require({k: v for k, v in leases[0].items() if k != 'now_ms'} ==
            {k: v for k, v in restarted.items() if k != 'now_ms'}, 'restart preserves exact lease and all deadlines')
    drivers = [records(parts[name], wire['xid']) for name, wire in zip(ACQUIRES, exchanges)]
    again = records(parts['NETD_RESTART'], exchanges[0]['xid'], restart=True)
    for values, lease in zip(drivers, leases):
        require(lease['obtained_ms'] + 1000 <= values[-2]['service_ms'] <= values[-1]['service_ms'] <= lease['now_ms'],
                'netd Bound follows wire ACK and conflict probe wait, and survives process exit')
    require(leases[0]['now_ms'] <= again[0]['service_ms'] <= again[-1]['service_ms'] <= restarted['now_ms'],
            'restart is an independent later driver invocation')
    require(base._lines(parts['ADDR_BOUND']) == [base.LINK, '    inet 10.0.2.15/24'], 'actual applied IPv4')
    require(base._lines(parts['ROUTE_BOUND']) == [
        '10.0.2.0/24 dev net1 scope link src 10.0.2.15',
        'default via 10.0.2.2 dev net1 metric 100'], 'actual applied connected/default routes')
    before, stopped, disabled, stopped_again = [base._disabled(parts[name]) for name in
                                              ('DHCP_BEFORE', 'STOP', 'DHCP_STOP', 'STOP_AGAIN')]
    require(before <= leases[0]['obtained_ms'] and restarted['now_ms'] <= stopped <= disabled
            <= leases[1]['obtained_ms'] and leases[1]['now_ms'] <= stopped_again, 'one service clock throughout')
    totals = {d: sum(len(encoded) // 2 for direction, encoded in frames if direction == d) for d in ('TX', 'RX')}
    lifecycle = base.LIFECYCLE.findall(out)
    require(len(lifecycle) == 1, 'one clean complete network lifecycle')
    tx, rx, dropped, irq = map(int, lifecycle[0])
    require((tx, rx) == (totals['TX'], totals['RX']) and dropped == 0 and irq > 0, 'exact NIC accounting and real IRQ')
    return dict(denied=False, commands=len(NAMES), netd_invocations=3, frames=len(frames),
                acquisitions=exchanges, leases=leases, restart_lease=restarted, drivers=drivers, restart=again,
                wire_bytes=totals, wire_sha256=hashlib.sha256(b''.join(bytes.fromhex(h) for _, h in frames)).hexdigest(),
                lease_survives_exit=True, restart_preserves_lease=True, stop_revokes_address_and_route=True,
                nss_installed=False, long_lease_renewal_verified=False, public_network_connections=0)


def controls(out, denied=False):
    parts = windows(out)
    changes = {
        'missing-command': out.replace('NET_CONFIG_DHCP_RESTART_BEGIN', 'NET_CONFIG_WRONG_BEGIN', 1),
        'missing-netd-exit': base._replace_window(out, 'NETD_RESTART', parts['NETD_RESTART'].replace('state=control-error' if denied else 'state=stopped', 'state=bound', 1)),
        'wrong-netd-status': base._replace_window(out, 'NETD_AGAIN', parts['NETD_AGAIN'].replace('\n1\n' if denied else '\n0\n', '\n0\n' if denied else '\n1\n', 1)),
        'incomplete-driver-record': base._replace_window(out, 'NETD_RESTART', parts['NETD_RESTART'].replace('nss=unchanged', 'nss=installed', 1)),
    }
    if denied:
        changes['denied-wire'] = out + base._synthetic_probe()
        changes['denied-modeled-success'] = out.replace('state=control-error', 'state=stopped', 1)
    else:
        changes['missing-wire'] = base.FRAME.sub('', out)
        changes['restart-different-xid'] = base._replace_window(out, 'DHCP_RESTART',
            re.sub(r'xid=\d+', 'xid=0', parts['DHCP_RESTART'], count=1))
        changes['restart-different-deadline'] = base._replace_window(out, 'DHCP_RESTART',
            re.sub(r'expires_ms=\d+', 'expires_ms=1', parts['DHCP_RESTART'], count=1))
        changes['restart-does-start'] = base._replace_window(out, 'NETD_RESTART',
            parts['NETD_RESTART'].replace('state=bound', 'state=selecting', 1))
        changes['no-bound-before-exit'] = base._replace_window(out, 'NETD_ACQUIRE',
            parts['NETD_ACQUIRE'].replace('state=bound', 'state=probing'))
        changes['driver-wrong-xid'] = base._replace_window(out, 'NETD_AGAIN',
            re.sub(r'xid=\d+', 'xid=0', parts['NETD_AGAIN']))
        changes['early-stopped'] = base._replace_window(out, 'NETD_RESTART',
            re.sub(r'(state=stopped tick=)\d+', lambda m: m[1] + str(int(RECORD.search(parts['NETD_RESTART'])[5]) + 39), parts['NETD_RESTART']))
        changes['anchor-drift'] = base._replace_window(out, 'NETD_AGAIN',
            re.sub(r'start_tick=\d+', 'start_tick=0', parts['NETD_AGAIN'], count=1))
        changes['stale-address-after-stop'] = base._replace_window(out, 'ADDR_STOP',
            parts['ADDR_STOP'].replace(base.LINK, base.LINK + '\n    inet 10.0.2.15/24', 1))
        changes['missing-ack'] = base._drop_frames(out, lambda frame: frame.get('message') == 5)
        changes['missing-probe'] = base._drop_frames(out, lambda frame: frame['kind'] == 'arp')
        xid = base._exchange(parts['NETD_ACQUIRE'])['xid']
        def reuse(match):
            frame = bytearray.fromhex(match[2])
            if frame[12:14] == bytes.fromhex('0800'):
                frame = base._set_bytes(frame, 46, xid.to_bytes(4, 'big'))
            return 'EXTERNAL_NIC_' + match[1] + ' hex=' + frame.hex() + '\n'
        changed = out
        for name in ('NETD_AGAIN', 'DHCP_AGAIN'):
            window = re.sub(r'xid=\d+', 'xid=' + str(xid), base.FRAME.sub(reuse, parts[name]))
            changed = base._replace_window(changed, name, window)
        changes['reused-xid'] = changed
    rejected = []
    for name, changed in changes.items():
        require(changed != out, 'control changes original observation: ' + name)
        try:
            verify(changed, denied)
        except (AssertionError, ValueError):
            rejected.append(name)
        else:
            raise AssertionError('accepted damaged netd observation: ' + name)
    return rejected


def synthetic(denied=False):
    old = base.synthetic(denied)
    old_parts = base._windows(old)
    parts = {name: old_parts[name] for name in NAMES if name not in DRIVERS and name != 'DHCP_RESTART'}
    def render(mode, tick, service, xid, start):
        return f'netd state={mode} tick={tick} service_ms={service} xid={xid} start_tick={start} nss=unchanged\n'
    def wrap(body, status=0):
        return 'shell>\nforeground=100\n' + body + f'shell>\n{status}\nshell>\n'
    for name, xid, obtained, start in [('NETD_ACQUIRE', 42, 100, 10), ('NETD_AGAIN', 43, 2100, 1000)]:
        if denied:
            parts[name] = wrap(render('control-error', start, 0, 0, start), 1)
        else:
            wire = ''.join(base._synthetic_dhcp(m, xid) for m in (1, 2, 3, 5)) + base._synthetic_probe()
            parts[name] = wrap(render('disabled', start, obtained - 10, 0, start) + wire +
                               render('bound', start + 130, obtained + 1100, xid, start) + render('stopped', start + 600, obtained + 1300, xid, start))
    if denied:
        parts['NETD_RESTART'] = wrap(render('control-error', 700, 0, 0, 700), 1)
        parts['DHCP_RESTART'] = old_parts['DHCP_BOUND']
    else:
        parts['NETD_RESTART'] = wrap(render('bound', 700, 1510, 42, 700) + render('stopped', 740, 1520, 42, 700))
        parts['DHCP_RESTART'] = wrap(base._synthetic_bound(42, 100, 0).replace('now_ms=1500', 'now_ms=1530'))
    result = ''.join('NET_CONFIG_' + name + '_BEGIN\n' + parts[name] + 'NET_CONFIG_' + name + '_END\n' for name in NAMES)
    if not denied:
        result += base.LIFECYCLE.search(old)[0] + '\n'
    return result


def self_test():
    result = {}
    for denied in (False, True):
        text = synthetic(denied)
        result['denied' if denied else 'allowed'] = dict(verified=verify(text, denied), rejected=controls(text, denied))
    return dict(scope='synthetic parser tests only; no Ring3 or wire evidence', evidence=result)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--self-test', action='store_true', required=True)
    parser.parse_args()
    print(json.dumps(self_test(), ensure_ascii=False, indent=2))
