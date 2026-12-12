"""Drive a real QEMU virtio link down/up around Ring3 private HTTPS.

QEMU's QMP control socket and the raw Ethernet fixture are loopback-only. The
guest must withdraw its DHCP configuration, reacquire it, and complete HTTPS
again. This development runner does not claim public HTTPS or trusted time.
"""
from __future__ import annotations
import argparse
import hashlib
import json
import re
import socket
import sys
import threading
import time
from pathlib import Path
sys.dont_write_bytecode = True
import https_dhcp_fixture as fixture
import https_lifecycle as lifecycle
import https_recovery as recovery
import https_shell as https
import netd_renewal_wire as wire
import tls_provider as provider

ROOT = provider.ROOT
require = provider.require

COMMANDS = (
    'start netd\nwait netd 3\nnetwork-ready\nstatus netd\nnetwork-watch\n'
    'network-shell\nnetwork-change\nstatus netd\nnetwork-shell\n'
    'stop netd\nwait netd 7\nresources\nquit\n'
)


def with_commands(app, out, disk):
    lifecycle.lifecycle_volume(app, out, disk, fixture_bundle=(out/'fixture-roots.bin').read_bytes())
    with disk.open('rb') as handle:
        handle.seek(1048576)
        original = handle.read(1048576)
    import io
    import tarfile
    stream = io.BytesIO()
    with tarfile.open(fileobj=io.BytesIO(original)) as old, tarfile.open(
            fileobj=stream, mode='w', format=tarfile.USTAR_FORMAT) as new:
        for member in old.getmembers():
            if member.name == 'etc/init.commands':
                data = COMMANDS.encode()
                member.size = len(data)
                new.addfile(member, io.BytesIO(data))
            else:
                new.addfile(member, old.extractfile(member) if member.isfile() else None)
    data = stream.getvalue()
    require(len(data) <= 1048576, 'bounded boot archive')
    lifecycle.audit_volume(app, data, (out/'fixture-roots.bin').read_bytes())
    with disk.open('r+b') as handle:
        handle.seek(1048576)
        handle.write(data + bytes(1048576-len(data)))
    provider.save(out/'boot-volume.json', dict(bytes=len(data), sha256=hashlib.sha256(data).hexdigest(),
        commands=COMMANDS, dhcp=True, static_dns=False, hosts_override=False))


def dhcp_messages(events):
    rows = []
    for event in events:
        raw = bytes.fromhex(event['hex'])
        require(60 <= len(raw) <= 1514, 'bounded captured Ethernet frame')
        if raw[12:14] == bytes.fromhex('0806'):
            wire.packet(raw)
            continue
        if raw[12:14] != bytes.fromhex('0800'):
            continue
        ip = raw[14:]
        require(len(ip) >= 20 and ip[0] >> 4 == 4, 'complete captured IPv4 header')
        ihl = (ip[0] & 15) * 4
        require(ihl >= 20 and len(ip) >= ihl + 8, 'complete captured IPv4 UDP header')
        if ip[9] != 17:
            continue
        total = int.from_bytes(ip[2:4], 'big')
        require(ihl + 8 <= total <= len(ip), 'complete captured IPv4 UDP datagram')
        udp = ip[ihl:total]
        ports = (int.from_bytes(udp[0:2], 'big'), int.from_bytes(udp[2:4], 'big'))
        if ports not in ((68, 67), (67, 68)):
            continue
        packet = wire.packet(raw)
        require(packet is not None and (packet['first'], packet['second']) == ports,
                'independent DHCP UDP frame')
        rows.append(dict(direction=event['direction'], **wire.dhcp(packet['payload'], event['direction'])))
    return rows


def result_check(boot, server, qmp):
    raw = boot['stdout']
    text = re.sub(r'EXTERNAL_NIC_(?:TX|RX) hex=[0-9a-f]+\n', '', raw)
    require(boot['exit_code'] == 33 and 'USER_ACCEPTANCE_OK' in text and 'SERVICE_INIT_FAIL' not in text,
            'real guest/init completion')
    for marker in ['EXTERNAL_LINK_STATE up=true initial=true',
                   'EXTERNAL_LINK_TRANSITION from=true to=false',
                   'EXTERNAL_LINK_TRANSITION from=false to=true',
                   'HTTPS_DHCP_WITHDRAWN state=3 detail=2',
                   'HTTPS_DHCP_CHANGED ', 'old_send=stale old_retirement=closed lost=1',
                   'SERVICE_RESOURCES_BALANCED', 'HTTPS_LIFECYCLE_FINAL actors=0 sockets=0 references=0',
                   'EXTERNAL_DMA_RECLAIM pages=3']:
        require(marker in text, 'missing actual link/recovery/resource marker: '+marker)
    require(text.count('HTTPS_LIFECYCLE_SHELL_COMPLETE status=47') == 2, 'two real Ring3 shell instances')
    require(text.count('HTTPS_LIFECYCLE_READY ') == 2, 'configuration observed before/after transition')
    ready = re.findall(r'^HTTPS_LIFECYCLE_READY publisher=(\d+) instance=(\d+) interface_generation=(\d+) publication_generation=(\d+) address=([0-9.]+) dns=([0-9.]+)$', text, re.M)
    require(len(ready) == 2 and ready[0][4:] == ready[1][4:] == ('10.0.2.15', '10.0.2.3'),
            'real DHCP configuration before and after link recovery')
    require(ready[0][:3] == ready[1][:3] and int(ready[1][3]) > int(ready[0][3]),
            'same publisher/interface with a new publication generation')
    statuses = re.findall(r'^SERVICE_STATUS netd phase=(\d+) generation=(\d+) pid=(\d+) task=(\d+) restarts=(\d+) deadline=(\d+) exit=(\d+) failure=(\d+) owner=(\d+) cause=(\d+)$', text, re.M)
    require(len(statuses) == 2, 'service identity snapshots around link recovery')
    before, after = statuses
    require(before[0] == after[0] == '3' and before[1:5] == after[1:5],
            'netd returned ready under a live supervised identity')
    for index in (1, 2):
        part = text.split('HTTPS_RECOVERY_'+str(index)+'_BEGIN\n', 1)[1].split('HTTPS_RECOVERY_'+str(index)+'_END\n', 1)[0]
        require(re.search(r'^HTTP/1[.]1 200(?: |$)', part, re.M) and
                https.BODY.decode().strip() in part and re.search(r'^0$', part, re.M),
                'actual verified HTTPS response '+str(index))
        detail = re.findall(r'^net: https detail (.*)$', part, re.M)
        require(len(detail) == 1, 'one TLS completion '+str(index))
        values = {key:int(value) for key,value in re.findall(r'([a-z_]+)=(-?[0-9]+)',detail[0])}
        require(all(values.get(key) == 0 for key in ['result','transfer','tls','system','cleanup',
            'verify_flags','live_bytes','slot_exhaustions','byte_limit_exhaustions','allocator_failures']),
            'TLS verification and provider cleanup '+str(index))
    require(not server['errors'] and len(server['rows']) == 2, 'two real private TLS exchanges')
    messages = dhcp_messages(server['events'])
    groups = []
    for message in messages:
        if message['direction'] == 'TX' and message['kind'] == 1:
            groups.append([message])
        elif groups:
            groups[-1].append(message)
    dora = [group for group in groups if [row['kind'] for row in group] == [1, 2, 3, 5]]
    require(len(dora) >= 2 and dora[0][0]['xid'] != dora[-1][0]['xid'],
            'fresh on-wire DHCP DORA transaction after link loss')
    require(all(row['xid'] == group[0]['xid'] for group in dora for row in group), 'DORA transaction identity')
    qmp_commands = [row['execute'] for row in qmp['commands']]
    require(qmp_commands == ['qmp_capabilities', 'set_link', 'set_link'] and
            qmp['link_down_result'] == {} and qmp['link_up_result'] == {},
            'QMP accepted link down and up; guest-observed transitions checked above')
    return dict(exit_code=33, private_https=2, dora_transactions=len(dora),
        initial_ipv4=ready[0][4], recovered_ipv4=ready[1][4],
        initial_dns=ready[0][5], recovered_dns=ready[1][5],
        fixture_time=True, production_time=False, public_https=False,
        lease_persistence_verified=False, link_recovery_verified=True, windows_network_configuration_changes=0)


def qmp_session(port, events, ready, transition_down, withdrawal, transition_up):
    connection = None
    link_down = False
    try:
        deadline = time.monotonic() + 45
        while True:
            try:
                connection = socket.create_connection(('127.0.0.1', port), timeout=2)
                break
            except OSError:
                if time.monotonic() >= deadline:
                    raise
                time.sleep(.05)
        with connection, connection.makefile('rwb', buffering=0) as stream:
            connection.settimeout(30)
            greeting = json.loads(stream.readline())
            require('QMP' in greeting, 'QMP greeting')
            def call(name, arguments=None):
                identity = len(events['commands'])
                arguments = arguments or {}
                events['commands'].append(dict(execute=name, arguments=arguments))
                stream.write(json.dumps(dict(execute=name, arguments=arguments, id=identity)).encode()+b'\n')
                while True:
                    line = stream.readline()
                    if not line:
                        raise EOFError('QMP closed')
                    value = json.loads(line)
                    if value.get('id') == identity:
                        require('error' not in value, 'QMP '+name+' error: '+repr(value))
                        return value.get('return')
                    events.setdefault('async_messages', []).append(value)
            call('qmp_capabilities')
            if not ready.wait(90):
                raise TimeoutError('first HTTPS completion not observed')
            events['link_down_result'] = call('set_link', {'name':'guestnic','up':False})
            link_down = True
            if not transition_down.wait(30):
                raise TimeoutError('guest did not observe link down')
            if not withdrawal.wait(30):
                raise TimeoutError('DNS publication did not report LinkDown')
            time.sleep(.5)
            events['link_up_result'] = call('set_link', {'name':'guestnic','up':True})
            link_down = False
            if not transition_up.wait(30):
                raise TimeoutError('guest did not observe link up')
    except Exception as error:
        events['errors'].append(repr(error))
        print('HTTPS_LINK_QMP_ERROR '+repr(error), flush=True)
        if link_down:
            try:
                with socket.create_connection(('127.0.0.1', port), timeout=2) as restore:
                    with restore.makefile('rwb', buffering=0) as stream:
                        json.loads(stream.readline())
                        stream.write(b'{"execute":"qmp_capabilities","id":0}\n')
                        while json.loads(stream.readline()).get('id') != 0:
                            pass
                        stream.write(b'{"execute":"set_link","arguments":{"name":"guestnic","up":true},"id":1}\n')
                        while json.loads(stream.readline()).get('id') != 1:
                            pass
            except Exception as restore_error:
                print('HTTPS_LINK_QMP_RESTORE_ERROR '+repr(restore_error), flush=True)
                pass


def run(out):
    require(out.is_relative_to(ROOT/'target') and not out.exists(), 'fresh owned target output')
    out.mkdir(parents=True)
    frozen = lifecycle.source()
    provider.save(out/'source.json', frozen)
    pem, key, roots, _ = https.certificates(out)
    kernel, disk, _ = lifecycle.build(out, fixture_roots=roots)
    app, args = recovery.command('fixture.elara', kernel, disk)
    with_commands(app, out, disk)
    args[args.index('-netdev')+1] = 'socket,id=external,connect=127.0.0.1:0'
    device_index = next(index for index, value in enumerate(args)
        if isinstance(value, str) and value.startswith('virtio-net-pci,'))
    device = args[device_index]
    require(device.startswith('virtio-net-pci,') and 'id=' not in device, 'one controlled virtio NIC')
    args[device_index] = device.replace('virtio-net-pci,', 'virtio-net-pci,id=guestnic,', 1)
    listener = socket.socket(); listener.bind(('127.0.0.1',0)); port = listener.getsockname()[1]; listener.close()
    args += ['-qmp','tcp:127.0.0.1:'+str(port)+',server=on,wait=off']
    events = dict(commands=[], errors=[])
    ready, down, withdrawal, up = (threading.Event() for _ in range(4))
    seen = {'first_shell':0}
    observed = []
    def observe(line):
        observed.append(line)
        if line.strip() == 'HTTPS_LIFECYCLE_SHELL_COMPLETE status=47':
            seen['first_shell'] += 1
            if seen['first_shell'] == 1: ready.set()
        if 'EXTERNAL_LINK_TRANSITION from=true to=false' in line: down.set()
        if 'HTTPS_DHCP_WITHDRAWN state=3 detail=2' in line: withdrawal.set()
        if 'EXTERNAL_LINK_TRANSITION from=false to=true' in line: up.set()
    qmp = threading.Thread(target=qmp_session, args=(port,events,ready,down,withdrawal,up),
                           name='loopback-qmp-link-controller', daemon=True)
    with fixture.Fixture('t1',pem,key) as server:
        args[args.index('-netdev')+1] = 'socket,id=external,connect=127.0.0.1:'+str(server.port)
        qmp.start()
        capture_error = None
        try:
            boot = app.capture_vm(args,33,on_line=observe,timeout=600)
        except Exception as error:
            capture_error = repr(error)
            boot = dict(exit_code=None, stdout=''.join(observed), command=list(map(str,args)))
        finally:
            qmp.join(35)
        provider.save(out/'boot.json',boot)
        provider.save(out/'serial.log',dict(stdout=boot['stdout'], command=boot['command'], capture_error=capture_error))
        provider.save(out/'backend.json',dict(events=server.events,errors=server.errors,rows=server.rows))
        provider.save(out/'qmp.json',events)
    require(capture_error is None, 'guest capture failed: '+str(capture_error))
    require(not qmp.is_alive() and not events['errors'], 'QMP controller completion: '+repr(events['errors']))
    result = result_check(boot,dict(events=server.events,errors=server.errors,rows=server.rows),events)
    require(lifecycle.source() == frozen, 'source stayed frozen for development boot')
    provider.save(out/'development.json',dict(result=result,formal_acceptance=False))
    print('HTTPS_LINK_RECOVERY_DEV_OK private_https=2 link_down_up=true fresh_dora=true public_https=false',flush=True)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--out-dir', type=Path, required=True)
    args = parser.parse_args()
    run(args.out_dir.resolve())
