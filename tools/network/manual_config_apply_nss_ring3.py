"""Same-disk default release manual DNS/NSS/HTTP and Clear development probe.

This does not approve fixture time or replace formal freeze/independent audit.
All configuration changes occur in the guest; the host is only a loopback peer.
"""
from __future__ import annotations
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import sys
sys.dont_write_bytecode = True
import default_boot as boot
import lease_persistence as lease
import manual_config_apply_fixture as fixture
from manual_config_apply_ring3 import section, before_section, phase_command
from manual_config_io_acceptance import save
ROOT = boot.ROOT


def phase(name, command=None, http=True):
    commands = [phase_command(name,'BEGIN')]
    if command: commands += ['run /bin/netcfg manual '+command, 'status']
    return commands+['sleep 200', 'run /bin/netcfg manual status', 'status',
        'run /bin/ip addr', 'status', 'run /bin/ip route', 'status',
        'run /bin/getent hosts fixture.elara', 'status',
        'run /bin/curl -i http://fixture.elara/robots.txt' if http else 'run /bin/getent hosts fixture.elara', 'status',
        phase_command(name,'END')]


def traffic(raw, direction):
    assert direction in ('TX', 'RX')
    marker = 'EXTERNAL_NIC_'+direction+' hex='
    # A complete kernel write can follow a user write without a newline.
    # Require every marker to have one complete, newline-terminated frame;
    # never silently drop malformed/truncated records or lose their order.
    frames = re.findall(re.escape(marker)+r'([0-9a-f]+)\n', raw)
    assert len(frames) == raw.count(marker), 'incomplete UART '+direction+' frame'
    assert all(len(f) % 2 == 0 and 42 <= len(f)//2 <= 1514 for f in frames), 'invalid UART Ethernet length'
    return frames


def check_traffic(raw, events):
    for direction in ('TX', 'RX'):
        assert traffic(raw, direction) == [e['hex'] for e in events if e['direction'] == direction], 'exact UART/backend '+direction


def check_phase(raw, name, address, dns, metric=None, http=True):
    text = section(raw, name)
    assert '    inet '+address+'/24\n' in text, (name, 'actual op7 IPv4')
    if dns:
        assert 'error=' not in text, (name, 'working DNS and application')
    else:
        assert text.count('net: dns error=8\n') == 2, (name, 'no-DNS disposition')
    if metric is not None:
        assert re.search(r'^default via 10[.]0[.]2[.]2 dev net[0-9]+ metric '+str(metric)+'$', text, re.M)
    # Kernel completion records are single writes. The concurrent init prints
    # numbers in separate user writes: never mistake an interleaved generation
    # plus the Shell's standalone status digit for an application exit code.
    statuses = list(map(int, re.findall(r'status=([0-9]+)\n', text)))
    assert len(statuses) == (6 if 'desired saved' in text else 5), (name, 'complete kernel exit roster', statuses)
    assert statuses and all(x == 0 for x in statuses[:-2]), (name, statuses)
    if dns:
        assert statuses[-2:] == [0, 0] and '10.0.2.80 fixture.elara\n' in text
        if http: assert fixture.BODY.decode() in text and 'HTTP/1.1 200 OK\n' in text
        else: assert text.count('10.0.2.80 fixture.elara\n') == 2
    else:
        assert len(statuses) >= 2 and all(x != 0 for x in statuses[-2:])
        assert 'HTTP/1.1 200' not in text and '10.0.2.80 fixture.elara' not in text
    # Wire checks are independent of the desired status and actual ip output.
    window = section(raw,name,wire=True)
    queries, syns = [], []
    for encoded in traffic(window, 'TX'):
        frame = bytes.fromhex(encoded)
        if frame[12:14] != b'\x08\x00': continue
        source, target = frame[26:30], frame[30:34]
        if frame[23] == 17 and frame[34:38] == bytes.fromhex('cf080035'):
            queries.append((source.hex(), target.hex()))
        if frame[23] == 6 and frame[47] & 2:
            syns.append((source.hex(), target.hex()))
    expected_source = bytes(map(int, address.split('.'))).hex()
    expected_dns = bytes(map(int, dns.split('.'))).hex() if dns else None
    if dns:
        assert len(queries) == 2 and set(queries) == {(expected_source, expected_dns)}, (name, queries)
        assert syns == ([(expected_source, fixture.HTTP.hex())] if http else []), (name, syns)
    else:
        assert not queries and not syns, 'no stale DNS or TCP after DNS removal'
    return dict(name=name, address=address, dns=dns, metric=metric,
        nss_queries=len(queries), http_syns=len(syns), statuses=statuses)


def snapshot(out, label, disk):
    data = lease.journal_bytes(disk); (out/(label+'.bin')).write_bytes(data)
    banks = lease.journal(disk)
    return dict(bytes=len(data), sha256=hashlib.sha256(data).hexdigest(),
        banks=[dict(bank=b['bank'], sequence=b['sequence'], records={k:dict(directory=v[0], hex=v[1].hex())
            for k, v in b['records'].items()}) for b in banks])


def run(image, out):
    image, out = image.resolve(), out.resolve()
    assert out.is_relative_to(ROOT/'target') and not out.exists()
    assert image.is_relative_to(ROOT/'target')
    out.mkdir(parents=True); temporary=out/'compiler-temp'; temporary.mkdir()
    os.environ.update(TMP=str(temporary), TEMP=str(temporary), TMPDIR=str(temporary),
        ZIG_LOCAL_CACHE_DIR=str(ROOT/'target/network-guest-build-cache/zig-local'),
        ZIG_GLOBAL_CACHE_DIR=str(ROOT/'target/network-guest-build-cache/zig-global'))
    before = boot.provider.source_identity(); save(out/'sources.json', before)
    if not image.exists():
        image.mkdir(parents=True); save(image/'manual-inputs.json', before); kernel, disk=boot.build(image)
    else:
        assert json.loads((image/'manual-inputs.json').read_text(encoding='utf-8')) == before
        manifest=json.loads((image/'image.json').read_text(encoding='utf-8'))
        kernel, disk=[(image/manifest[k]).resolve() for k in ['kernel', 'disk']]
        assert all(p.is_relative_to(image) and p.is_file() for p in [kernel, disk])
        assert boot.provider.digest(kernel) == manifest['kernel_sha256']
    base = ['echo DEFAULT_CONSOLE_READY', 'cat /home/input']
    end = ['exit 7', 'echo DEFAULT_CONSOLE_RESTARTED', 'exit 0']
    boots = [
        ('apply-replace', phase('DNS1', 'apply 10.0.2.42/24 dns=10.0.2.3 route=7,0.0.0.0/0,10.0.2.2,321')+
            phase('DNS2', 'apply 10.0.2.42/24 dns=10.0.2.5 route=7,0.0.0.0/0,10.0.2.2,322',False)+
            phase('NO_DNS', 'apply 10.0.2.43/24 dns=- route=7,0.0.0.0/0,10.0.2.2,323')+
            phase('ADDRESS', 'apply 10.0.2.43/24 dns=10.0.2.5 route=7,0.0.0.0/0,10.0.2.2,324'),
            [('DNS1','10.0.2.42','10.0.2.3',321), ('DNS2','10.0.2.42','10.0.2.5',322,False),
             ('NO_DNS','10.0.2.43',None,323), ('ADDRESS','10.0.2.43','10.0.2.5',324)]),
        ('restore-clear', phase('RESTORED')+phase('CLEARED','clear'),
            [('RESTORED','10.0.2.43','10.0.2.5',324), ('CLEARED','10.0.2.15','10.0.2.3',None)]),
        ('tombstone', phase('TOMBSTONE'), [('TOMBSTONE','10.0.2.15','10.0.2.3',None)])]
    results=[]
    for index, (label, commands, expected) in enumerate(boots, 1):
        directory=out/label; directory.mkdir()
        save(directory/'journal-before.json',snapshot(directory,'journal-before',disk))
        server=fixture.Fixture()
        try:
            with server:
                result=boot.exercise(directory,kernel,disk,commands=base+commands+end,
                    ethernet_fixture_port=server.port)
        finally:
            save(directory/'backend.json',dict(events=server.events, errors=server.errors,
                rows=server.rows,queries=server.queries))
        save(directory/'journal-after.json',snapshot(directory,'journal-after',disk))
        raw=result['stdout']; assert not server.errors, server.errors
        check_traffic(raw, server.events)
        phases=[check_phase(raw,*row) for row in expected]
        assert len(server.rows) == sum(p['http_syns'] for p in phases)
        assert 'NETWORK_BOOT_TIME_READY ' not in raw and 'AUTHENTICATED_TIME_INSTALLED ' not in raw
        if label == 'restore-clear':
            assert not traffic(before_section(raw,'CLEARED'), 'TX') or not any(
                bytes.fromhex(f)[34:38] == bytes.fromhex('00440043') for f in
                traffic(before_section(raw,'CLEARED'), 'TX')), 'no cold DHCP with persisted Apply'
        assert boot.provider.source_identity() == before, 'source drift during guest execution'
        summary=dict(boot=index,label=label,phases=phases,http=len(server.rows),ring3=True,
            formal_acceptance=False,private_http=True,https=False,production_time=False)
        save(directory/'checked.json',summary); results.append(summary)
        print('MANUAL_APPLY_NSS_BOOT_OK boot='+str(index)+' http='+str(summary['http'])+' https=false formal=false',flush=True)
    save(out/'development.json',dict(status='development_observed',boots=results,ring3=True,
        formal_acceptance=False,complete_category_3_4=False,complete_network_plan=False,
        windows_configuration_changes=0,disk_after_sha256=boot.provider.digest(disk)))
    print('MANUAL_APPLY_NSS_RING3_DEVELOPMENT_OK boots=3 nss=6 http=5 https=0 formal=false',flush=True)


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--image',type=Path,required=True); parser.add_argument('--out-dir',type=Path,required=True)
    args=parser.parse_args(); run(args.image,args.out_dir)
