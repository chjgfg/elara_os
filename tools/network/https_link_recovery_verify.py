"""Independent UART, QMP, DHCP and TLS evidence audit with archive round trip."""
from __future__ import annotations
import argparse
import copy
import hashlib
import json
from pathlib import Path
import re
import sys
import tarfile
sys.dont_write_bytecode = True
import https_lifecycle as lifecycle
import netd_renewal_wire as wire
import tls_provider as provider

ROOT = provider.ROOT
FRAME = re.compile(r'EXTERNAL_NIC_(TX|RX) hex=([0-9a-f]+)\n')
READY = re.compile(r'^HTTPS_LIFECYCLE_READY publisher=(\d+) instance=(\d+) interface_generation=(\d+) publication_generation=(\d+) address=([0-9.]+) dns=([0-9.]+)$', re.M)
STATUS = re.compile(r'^SERVICE_STATUS netd phase=(\d+) generation=(\d+) pid=(\d+) task=(\d+) restarts=(\d+) deadline=(\d+) exit=(\d+) failure=(\d+) owner=(\d+) cause=(\d+)$', re.M)
BODY = 'ELARA_REAL_RING3_TLS_FIXTURE_OK'


def require(value, reason):
    if not value:
        raise AssertionError(reason)


def load(path):
    return json.loads(path.read_text(encoding='utf-8'))


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def dhcp_rows(events):
    rows = []
    for ordinal, event in enumerate(events):
        raw = bytes.fromhex(event['hex'])
        require(60 <= len(raw) <= 1514, 'bounded Ethernet frame')
        if raw[12:14] == b'\x08\x06':
            wire.packet(raw)
            continue
        if raw[12:14] != b'\x08\x00':
            continue
        ip = raw[14:]
        require(len(ip) >= 20 and ip[0] >> 4 == 4, 'complete IPv4 header')
        ihl = (ip[0] & 15) * 4
        require(ihl >= 20 and len(ip) >= ihl + 8, 'complete UDP header')
        if ip[9] != 17:
            continue
        total = int.from_bytes(ip[2:4], 'big')
        require(ihl + 8 <= total <= len(ip), 'complete IPv4 UDP datagram')
        udp = ip[ihl:total]
        ports = (int.from_bytes(udp[:2], 'big'), int.from_bytes(udp[2:4], 'big'))
        if ports not in ((68, 67), (67, 68)):
            continue
        packet = wire.packet(raw)
        require(packet is not None and (packet['first'], packet['second']) == ports,
                'independent DHCP wire packet')
        rows.append(dict(ordinal=ordinal, direction=event['direction'],
                         **wire.dhcp(packet['payload'], event['direction'])))
    return rows


def serial_dhcp_rows(raw):
    events = [dict(direction=direction, hex=encoded)
              for direction, encoded in FRAME.findall(raw)]
    return dhcp_rows(events), len(events)


def dora_groups(rows):
    groups = []
    for row in rows:
        if row['direction'] == 'TX' and row['kind'] == 1:
            groups.append([row])
        elif groups:
            groups[-1].append(row)
    return [group for group in groups if [row['kind'] for row in group] == [1, 2, 3, 5]]


def check_execution(boot, server, qmp, volume):
    raw = boot['stdout']
    text = FRAME.sub('', raw)
    require(boot['exit_code'] == 33 and 'USER_ACCEPTANCE_OK' in text
            and 'SERVICE_INIT_FAIL' not in text, 'real guest and init completion')
    command = boot['command']
    require(command[command.index('-nic') + 1] == 'none', 'no implicit QEMU user NIC')
    netdev = command[command.index('-netdev') + 1]
    require(re.fullmatch(r'socket,id=external,connect=127[.]0[.]0[.]1:[1-9][0-9]{0,4}', netdev),
            'Ethernet fixture is loopback-only')
    qmp_arg = command[command.index('-qmp') + 1]
    require(re.fullmatch(r'tcp:127[.]0[.]0[.]1:[1-9][0-9]{0,4},server=on,wait=off', qmp_arg),
            'QMP control is loopback-only')
    require('TLS_TIME_SOURCE source=rtc quality=unverified policy=fixture_operator_assertion' in text,
            'explicit fixture clock')
    require(volume['dhcp'] and not volume['static_dns'] and not volume['hosts_override'],
            'guest DHCP and no static DNS/hosts override')
    for marker in [
        'EXTERNAL_LINK_STATE up=true initial=true',
        'EXTERNAL_LINK_TRANSITION from=true to=false',
        'EXTERNAL_LINK_TRANSITION from=false to=true',
        'HTTPS_DHCP_WITHDRAWN state=3 detail=2',
        'old_send=stale old_retirement=closed lost=1',
        'SERVICE_RESOURCES_BALANCED',
        'HTTPS_LIFECYCLE_FINAL actors=0 sockets=0 references=0',
        'EXTERNAL_DMA_RECLAIM pages=3',
    ]:
        require(marker in text, 'required guest state: ' + marker)
    require(text.count('HTTPS_LIFECYCLE_SHELL_COMPLETE status=47') == 2
            and text.count('HTTPS_LIFECYCLE_READY ') == 2, 'two Shell sessions and network-ready snapshots')
    ready = READY.findall(text)
    require(len(ready) == 2 and ready[0][4:] == ready[1][4:] == ('10.0.2.15', '10.0.2.3'),
            'same DHCP address and DNS before/after link recovery')
    require(ready[0][:3] == ready[1][:3] and int(ready[1][3]) > int(ready[0][3]),
            'same publication owner with a fresh generation')
    statuses = STATUS.findall(text)
    require(len(statuses) == 2 and statuses[0][0] == statuses[1][0] == '3'
            and statuses[0][1:5] == statuses[1][1:5], 'netd remains ready under its original service identity')
    down_at = text.index('EXTERNAL_LINK_TRANSITION from=true to=false')
    withdrawn_at = text.index('HTTPS_DHCP_WITHDRAWN state=3 detail=2')
    up_at = text.index('EXTERNAL_LINK_TRANSITION from=false to=true')
    ready_at = [m.start() for m in re.finditer(r'^HTTPS_LIFECYCLE_READY ', text, re.M)]
    complete_at = [m.start() for m in re.finditer(r'^HTTPS_LIFECYCLE_SHELL_COMPLETE status=47$', text, re.M)]
    require(complete_at[0] < down_at < withdrawn_at < up_at < ready_at[1] < complete_at[1],
            'link loss, DHCP withdrawal, link return and second HTTPS order')
    for index in (1, 2):
        part = text.split(f'HTTPS_RECOVERY_{index}_BEGIN\n', 1)[1].split(f'HTTPS_RECOVERY_{index}_END\n', 1)[0]
        require(re.search(r'^HTTP/1[.]1 200(?: |$)', part, re.M) and BODY in part
                and re.search(r'^0$', part, re.M), 'verified HTTPS 200, body and curl success')
        details = re.findall(r'^net: https detail (.*)$', part, re.M)
        require(len(details) == 1, 'one TLS completion per HTTPS')
        values = {key: int(value) for key, value in re.findall(r'([a-z_]+)=(-?[0-9]+)', details[0])}
        require(all(values.get(key) == 0 for key in ['result', 'transfer', 'tls', 'system', 'cleanup',
                    'verify_flags', 'live_bytes', 'slot_exhaustions', 'byte_limit_exhaustions',
                    'allocator_failures']), 'TLS identity validation and provider cleanup')
    require(not server['errors'] and len(server['rows']) == 2, 'two loopback TLS server exchanges')
    request = b'GET /robots.txt HTTP/1.1\r\nHost: fixture.elara\r\nUser-Agent: ElaraOS\r\n'
    response = b'HTTP/1.1 200 OK\r\nContent-Length: 32\r\nConnection: close\r\n\r\n' + BODY.encode() + b'\n'
    for row, port in zip(server['rows'], (54000, 54001)):
        require(row['tls'] in ('TLSv1.2', 'TLSv1.3') and row['port'] == port
                and row['source'] == '0a00020f', 'TLS peer and recovered IPv4 source')
        actual_request = bytes.fromhex(row['request_hex'])
        require(actual_request.startswith(request) and actual_request.endswith(b'\r\n\r\n'),
                'fixture received the requested HTTPS path and host')
        require(bytes.fromhex(row['response_hex']) == response, 'exact fixture HTTPS response')
    rows = dhcp_rows(server['events'])
    groups = dora_groups(rows)
    require(len(groups) == 2 and groups[0][0]['xid'] != groups[1][0]['xid'],
            'new on-wire DHCP DORA transaction after link recovery')
    require(all(all(row['xid'] == group[0]['xid'] for row in group) for group in groups),
            'transaction identity across each DORA')
    serial_rows, frame_count = serial_dhcp_rows(raw)
    serial_groups = dora_groups(serial_rows)
    require(frame_count == len(server['events']) and len(serial_groups) == 2
            and [g[0]['xid'] for g in serial_groups] == [g[0]['xid'] for g in groups],
            'UART and fixture independently observe the same two DORA exchanges')
    down_raw = raw.index('EXTERNAL_LINK_TRANSITION from=true to=false')
    up_raw = raw.index('EXTERNAL_LINK_TRANSITION from=false to=true')
    ack_positions = []
    for match in FRAME.finditer(raw):
        rows_at_frame = dhcp_rows([dict(direction=match.group(1), hex=match.group(2))])
        if rows_at_frame and rows_at_frame[0]['direction'] == 'RX' and rows_at_frame[0]['kind'] == 5:
            ack_positions.append(match.start())
    require(len(ack_positions) == 2 and ack_positions[0] < down_raw
            and ack_positions[1] > up_raw, 'post-link-up DHCP ACK is present on guest UART')
    commands = qmp['commands']
    require([row['execute'] for row in commands] == ['qmp_capabilities', 'set_link', 'set_link']
            and commands[1]['arguments'] == {'name': 'guestnic', 'up': False}
            and commands[2]['arguments'] == {'name': 'guestnic', 'up': True}
            and qmp['link_down_result'] == qmp['link_up_result'] == {},
            'QMP explicitly controlled and restored only the QEMU virtio link')
    network = re.search(r'^EXTERNAL_NETWORK_LIFECYCLE actors=0 sockets=0 references=0 tx=\d+ rx=\d+ dropped=0 irq=\d+$', text, re.M)
    require(network is not None, 'network resources drained after fixture run')
    return dict(exit_code=33, private_https=2, dora_transactions=2,
        initial_ipv4='10.0.2.15', recovered_ipv4='10.0.2.15',
        initial_dns='10.0.2.3', recovered_dns='10.0.2.3', fixture_time=True,
        production_time=False, public_https=False, lease_persistence_verified=False,
        link_recovery_verified=True, windows_network_configuration_changes=0)


def reject_mutations(boot, server, qmp, volume):
    rejected = []
    variants = []
    changed = copy.deepcopy(qmp)
    changed['commands'].pop(1)
    variants.append(('missing-qmp-link-down', boot, server, changed))
    changed = copy.deepcopy(boot)
    changed['stdout'] = changed['stdout'].replace('EXTERNAL_LINK_TRANSITION from=false to=true\n', '', 1)
    variants.append(('missing-guest-link-up', changed, server, qmp))
    changed = copy.deepcopy(server)
    rows = dhcp_rows(changed['events'])
    xid = dora_groups(rows)[-1][0]['xid']
    at = next(row['ordinal'] for row in rows if row['xid'] == xid and row['kind'] == 5)
    changed['events'].pop(at)
    variants.append(('missing-recovery-dhcp-ack', boot, changed, qmp))
    changed = copy.deepcopy(server)
    changed['rows'].pop()
    variants.append(('missing-second-https', boot, changed, qmp))
    changed = copy.deepcopy(boot)
    changed['stdout'] = changed['stdout'].replace('live_bytes=0 slot_exhaustions=',
                                                   'live_bytes=1 slot_exhaustions=', 1)
    variants.append(('provider-leak', changed, server, qmp))
    for name, b, s, q in variants:
        try:
            check_execution(b, s, q, volume)
        except (AssertionError, KeyError, IndexError, ValueError):
            rejected.append(name)
        else:
            raise AssertionError('accepted damaged link recovery evidence: ' + name)
    return rejected


def check_dns_receipt(folder):
    value = load(folder / 'dns-query/dns-query-acceptance.json')
    require(value['host_network_operations'] == 0 and value['rust_min_stack'] == 16777216,
            'DNS control stayed host-network-free with a bounded test stack')
    require('DNS_CONFIG_NATIVE_OK checks=357 calls=22' in value['native']['output'],
            'actual native DNS SDK assertions')
    require('18 passed; 0 failed' in value['dns_query']['output']
            and '1381 passed; 0 failed' in value['all']['output'],
            'all real DNS query and shared Rust tests')
    require(len(value['controls']) == 13 and len(value['native_controls']) == 4,
            'complete Rust and native DNS negative controls')
    require({row['name'] for row in value['native_controls']} ==
            {'sdk-op', 'sdk-validation', 'sdk-expectation', 'sdk-link-down-loss'},
            'link-down loss detail SDK control exists')
    for name in ('formatting', 'native_build', 'native', 'rust_build', 'dns_query', 'all',
                 'clippy', 'freestanding_build'):
        require(value[name]['exit'] == 0, 'successful DNS stage ' + name)
    require(value['no_std']['exit'] == 0, 'shared no_std gate')
    require(value['dependency']['cargo_build']['exit'] == 0, 'locked dependency build')
    require(all(row['build']['exit'] == 0 and row['failed']['exit'] == 101
                for row in value['controls']), 'Rust controls reject weakened guards')
    require(all(row['build']['exit'] == 0 and row['failed']['exit'] == 1
                for row in value['native_controls']), 'native SDK controls reject weakened guards')
    require(value['elf']['executed'] is False, 'no unsupported Ring3 claim from SDK ELF probe')
    return dict(rust_tests=1381, dns_query_tests=18, rust_controls=13,
                native_sdk_checks=357, native_sdk_controls=4)


def check_netd_receipt(folder):
    value = load(folder / 'netd-controls/net-service-acceptance.json')
    require(value['host_network_operations'] == 0 and value['checks'] == 2042
            and 'NET_SERVICE_NATIVE_OK checks=2042 ' in value['native']['output'],
            'actual netd SDK and policy assertions')
    require(len(value['controls']) == 20 and len(value['supervision_controls']) == 5,
            'all netd policy and supervision necessity controls')
    require({'link-down-retry', 'sdk-link-down-loss', 'sdk-link-down-progress'} <=
            {row['name'] for row in value['controls']}, 'physical link recovery gates')
    for name in ('native_build', 'native', 'freestanding_build'):
        require(value[name]['exit'] == 0, 'successful netd stage ' + name)
    for row in value['controls'] + value['supervision_controls']:
        require(row['build']['exit'] == 0 and row['failed']['exit'] == 1
                and 'NET_SERVICE_NATIVE_FAIL ' in row['failed']['output'],
                'compiled netd business control ' + row['name'])
    require(sha(folder / 'netd-controls/netd.elf') == value['elf']['sha256']
            and value['elf']['executed'] is False, 'actual native-only netd ELF identity')
    full = load(folder / 'formal.json')
    for relative, digest in value['sources'].items():
        require(digest == {**full['source'], **full['tools']}[relative],
                'netd control uses frozen source ' + relative)
    return dict(checks=2042, policy_controls=20, supervision_controls=5)


def file_manifest(folder):
    return {path.relative_to(folder).as_posix():
            dict(bytes=path.stat().st_size, sha256=sha(path))
            for path in sorted(folder.rglob('*'))
            if path.is_file() and path.name != 'formal.json'}


def audit(folder, use_current):
    folder = folder.resolve()
    full = load(folder / 'formal.json')
    require(full['schema'] == 'elara.https-link-recovery.v1'
            and full['status'] == 'formal_results_complete_pending_independent_verification',
            'formal producer result identity')
    require(full['private_ring3_https'] == full['fresh_dhcp_dora'] == full['qmp_link_transitions'] == 2
            and full['public_https'] is False and full['production_time'] is False
            and full['lease_persistence_verified'] is False and full['complete_p3'] is False
            and full['windows_network_configuration_changes'] == 0, 'precise acceptance boundaries')
    require(load(folder / 'source.json') == full['source'], 'source manifest identity')
    formatting = load(folder / 'formatting.json')
    require(formatting['exit_code'] == 0 and len(formatting['files']) == 13,
            'all changed Rust files passed formatting before execution')
    require(file_manifest(folder) == full['files'], 'complete output file census and hashes')
    frozen = folder / 'frozen'
    for relative, digest in {**full['source'], **full['tools']}.items():
        path = frozen / relative
        require(path.is_file() and sha(path) == digest, 'frozen evidence file ' + relative)
    if use_current:
        require(lifecycle.source() == full['source'], 'current runtime source equals frozen inputs')
        for relative, digest in full['tools'].items():
            require(sha(ROOT / relative) == digest, 'current formal tool ' + relative)
    kernel = load(folder / 'kernel-build.json')
    helper = load(folder / 'helper-build.json')
    require(kernel['features'] == ['network-https-lifecycle-probe']
            and kernel['build']['exit_code'] == kernel['clippy']['exit_code'] == 0,
            'actual kernel build and strict Clippy')
    require(helper['link']['exit_code'] == 0 and helper['fixture_root_count'] == 1
            and sha(folder / 'net_https.elf') == helper['sha256'], 'actual TLS helper ELF')
    require(load(folder / 'init-build.json')['exit_code'] == 0
            and load(folder / 'netd-build.json')['exit_code'] == 0, 'actual init and netd builds')
    boot = load(folder / 'boot.json')
    server = load(folder / 'backend.json')
    qmp = load(folder / 'qmp.json')
    volume = load(folder / 'boot-volume.json')
    result = check_execution(boot, server, qmp, volume)
    require(result == full['result'], 'formal result matches raw execution')
    dns = check_dns_receipt(folder)
    netd = check_netd_receipt(folder)
    return dict(result=result, dns=dns, netd=netd, files=len(full['files']),
                bytes=sum(row['bytes'] for row in full['files'].values()))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--out-dir', type=Path, required=True)
    parser.add_argument('--roundtrip', type=Path, required=True)
    parser.add_argument('--receipt', type=Path, required=True)
    args = parser.parse_args()
    out = (ROOT / args.out_dir).resolve()
    roundtrip = (ROOT / args.roundtrip).resolve()
    receipt = (ROOT / args.receipt).resolve()
    require(out.is_relative_to((ROOT / 'target').resolve()), 'formal evidence under target')
    require(roundtrip.is_relative_to((ROOT / 'target').resolve()) and not roundtrip.exists(),
            'fresh round-trip output under target')
    require(not receipt.exists(), 'never overwrite a formal receipt')
    original = audit(out, True)
    boot, server, qmp = (load(out / name) for name in ('boot.json', 'backend.json', 'qmp.json'))
    volume = load(out / 'boot-volume.json')
    tamper = reject_mutations(boot, server, qmp, volume)
    require(len(tamper) == 5, 'all independent negative evidence controls')
    roundtrip.mkdir(parents=True)
    archive = roundtrip / 'evidence.tar.gz'
    with tarfile.open(archive, 'w:gz') as package:
        package.add(out, arcname='evidence')
    restored = roundtrip / 'restored'
    restored.mkdir()
    with tarfile.open(archive, 'r:gz') as package:
        members = package.getmembers()
        for member in members:
            destination = (restored / member.name).resolve()
            require(destination.is_relative_to(restored.resolve()) and not member.issym()
                    and not member.islnk(), 'safe portable archive member')
            package.extract(member, path=restored)
    imported = restored / 'evidence'
    roundtrip_result = audit(imported, False)
    require(roundtrip_result == original, 're-imported evidence independently matches')
    receipt_value = dict(
        schema='elara.https-link-recovery-acceptance.v1', status='milestone_passed',
        private_ring3_https=2, fresh_dhcp_dora=2, qmp_link_transitions=2,
        independent_controls=tamper, roundtrip=True,
        archive=str(archive.relative_to(ROOT).as_posix()), archive_sha256=sha(archive),
        archive_members=len(members), evidence_files=original['files'],
        evidence_bytes=original['bytes'], public_https=False, production_time=False,
        lease_persistence_verified=False, complete_p3=False,
        windows_network_configuration_changes=0)
    with receipt.open('x', encoding='utf-8', newline='\n') as handle:
        json.dump(receipt_value, handle, ensure_ascii=False, indent=2)
        handle.write('\n')
        handle.flush()
    require(load(receipt) == receipt_value, 'formal receipt JSON round trip')
    print('HTTPS_LINK_RECOVERY_EVIDENCE_OK private_https=2 roundtrip=true complete_p3=false '
          'sha256=' + sha(archive), flush=True)


if __name__ == '__main__':
    main()
