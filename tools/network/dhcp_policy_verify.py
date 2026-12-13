"""Re-derive DHCP policy outcomes from UART, Ethernet and both journal banks."""
from __future__ import annotations
import argparse
import json
from pathlib import Path
import re
import struct
import sys
import tarfile
sys.dont_write_bytecode = True
import default_boot_verify as base

ROOT, Evidence, lease, require = base.ROOT, base.Evidence, base.lease, base.require
DEFAULT = (0, 4000, 4, 1000, 10000, 100)
CUSTOM = (750, 7000, 3, 2000, 20000, 321)
CASES = ('stage', 'retained', 'checksum', 'version', 'bounds', 'reset')
POLICY, LEASE, EPOCH = '/data/netd.policy', '/data/netd.lease', '/data/service.epoch'


def record(values, damage=None):
    fields = list(values)
    if damage == 'bounds':
        fields[1] = 999
    version = b'ENDP0002' if damage == 'version' else b'ENDP0001'
    prefix = struct.pack('<8s7Q88x', version, 160, *fields)
    return prefix + struct.pack('<Q', lease.fnv(prefix) ^ int(damage == 'checksum'))


def transition(previous, before, case):
    banks = lease.journal(before)
    if case == 'stage':
        require(not banks and previous is None, 'fresh zeroed disk')
        return 0, None
    seq, entries = banks[-1]
    if case in ('retained', 'reset'):
        require(previous == before, 'same disk without edits')
    else:
        old = lease.journal(previous)
        require(seq == old[-1][0] and entries[POLICY] == (0, record(CUSTOM, case)), 'exact damage '+case)
        # Compare entire disks apart from the selected record and its two outer FNV words.
        start = max((0, 37376), key=lambda at: lease.word(previous, at+8))
        offset = previous.index(record(CUSTOM), start+512, start+37376)
        require(before[offset:offset+160] == entries[POLICY][1], 'newest bank policy slot')
        masked = bytearray(before)
        for at, size in [(start+16, 16), (offset, 160)]:
            masked[at:at+size] = previous[at:at+size]
        require(masked == previous, 'unchanged older bank, metadata and unrelated files')
    return seq, lease.saved(entries[LEASE][1])['address']


def fields(values):
    return 'delay=%d retry=%d attempts=%d probe=%d decline=%d metric=%d' % values


def console(row, case):
    text = base.guest(row, [7, 0])
    epoch = CASES.index(case)+1
    generation = (epoch << 32)+1
    active = CUSTOM if case == 'retained' else DEFAULT
    staged = DEFAULT if case in ('bounds', 'reset') else CUSTOM
    source = {'stage':'missing-default', 'retained':'saved', 'reset':'saved'}.get(case, 'corrupt-default')
    cli = 'run /bin/netd --policy-'
    commands = ['echo DEFAULT_CONSOLE_READY', 'cat /home/input', 'sleep 500', cli+'show', 'status']
    shown = ['netd next-boot='+source+' '+fields(active), 'status=0']
    if case not in ('retained', 'reset'):
        action = 'reset' if case == 'bounds' else 'set 750 7000 3 2000 20000 321'
        commands += [cli+action, 'status', cli+'show', 'status']
        shown += ['status=0', 'netd next-boot=saved '+fields(staged), 'status=0']
    commands += ['exit 7', 'echo DEFAULT_CONSOLE_RESTARTED', 'exit 0']
    require(row['uart_commands'] == commands and not row['uart_controls'], 'exact console input')
    require(re.findall(r'^(?:netd next-boot=|status=).*$', text, re.M) == shown, 'exact CLI source, values and results')
    policy = f'NETD_POLICY generation={generation} '+fields(active)
    route = f'NETD_ROUTE generation={generation} interface=1 gateway=10.0.2.2 metric={active[-1]}'
    for prefix, line in [('NETD_POLICY ', policy), ('NETD_ROUTE ', route), ('SERVICE_BOOT_EPOCH ', f'SERVICE_BOOT_EPOCH {epoch}')]:
        require([s for s in text.splitlines() if s.startswith(prefix)] == [line], 'unique '+prefix+case)
    require(text.index(policy) < text.index(f'NETD_LEASE generation={generation} ') < text.index(route)
            < text.index(shown[0]), 'observed applied configuration precedes console staging')
    require(re.findall(r'NETD_SUPERVISION phase=(\w+)', text) == ['Dormant','Starting','Ready','Stopping','Stopped']
            and 'EXTERNAL_GUEST_CONFIG ipv4=unconfigured gateway=none' in text and
            'query=denied udp=denied tcp443=denied' in text and 'dhcp_only=true' in text and
            'NETWORK_BOOT_STOPPED services=idle time_socket=closed' in text, 'isolated supervised cold start and stop')
    return staged, active, source


def wire(row, server, hint):
    events = server['events']
    require(not server['errors'] and [(r['direction'],r['hex']) for r in events] == base.FRAME.findall(row['stdout'])
            and [r['ordinal'] for r in events] == list(range(len(events))), 'exact UART and separate Ethernet capture')
    rows = lease.wire_audit.dhcp_rows(events)
    require([r['kind'] for r in rows] == [1,2,3,5] and len({r['xid'] for r in rows}) == 1 and
            [r['direction'] for r in rows] == ['TX','RX','TX','RX'], 'complete fresh DORA')
    discover, offer, request, ack = rows
    require(discover['ciaddr'] == bytes(4) and discover['options'].get(50) == hint and
            54 not in discover['options'] and request['options'][50] == offer['yiaddr'] == ack['yiaddr'] == bytes((10,0,2,15))
            and request['options'][54] == offer['options'][54] == ack['options'][54] == ack['options'][3] == bytes((10,0,2,2))
            and ack['options'][6] == bytes((10,0,2,3)) and
            [int.from_bytes(ack['options'][k], 'big') for k in (51,58,59)] == [40,25,35], 'hint only, selected server and lease')
    probes = []
    counts = {'TX':0, 'RX':0}
    for i, event in enumerate(events):
        frame = bytes.fromhex(event['hex'])
        counts[event['direction']] += len(frame)
        if event['direction'] == 'TX' and frame[12:14] == b'\x08\x06' and frame[28:32] == bytes(4) and frame[38:42] == ack['yiaddr']:
            probes.append(i)
        if frame[12:14] == b'\x08\x00' and i > ack['ordinal']:
            require(event['direction'] == 'TX' and frame[23] == 17 and frame[26:30] == ack['yiaddr'] and
                    frame[30:34] == ack['options'][6] and frame[34:38] == struct.pack('!HH',53001,53) and
                    frame[54:] == b'\x04time\x06txryan\x03com\x00\x00\x01\x00\x01', 'only offline time lookup after ACK')
        elif event['direction'] == 'TX' and frame[12:14] == b'\x08\x00':
            require(frame[26:30] == bytes(4), 'no IPv4 restored before ACK')
    require(probes and min(probes) > ack['ordinal'], 'fresh ARP conflict probe after ACK')
    final = 'EXTERNAL_NETWORK_LIFECYCLE actors=0 sockets=0 references=0 tx=%d rx=%d dropped=0 irq=' % (counts['TX'], counts['RX'])
    require(base.text(row['stdout']).count(final) == 1, 'real device byte counts and zero remaining resources')
    return counts


def boots(e):
    kernel = ROOT/e.load('image/kernel-build.json')['artifact']['path']
    manifest = e.load('image/image.json')
    disk = kernel.parent/'unified-irq.raw'
    previous, results = None, []
    for epoch, case in enumerate(CASES, 1):
        folder = case+'/'
        row = e.load(folder+'boot.json')
        server = e.load(folder+'ethernet.json')
        require(e.read(folder+'boot-serial.log') == row['stdout'].encode(), 'raw serial original')
        cmd = row['command']
        for flag, value in [('-smp','2'),('-m','20M'),('-cpu','max'),('-nic','none'),('-kernel',str(kernel)),
                            ('-netdev','socket,id=external,connect=127.0.0.1:'+str(server['port'])),
                            ('-drive',f'file={disk},format=raw,if=none,id=asyncblock,cache=writeback')]:
            require(cmd.count(flag) == 1 and cmd[cmd.index(flag)+1] == value, 'actual guest '+flag)
        require(base.timewire.file_hash(Path(cmd[0])) == manifest['qemu_sha256'], 'same emulator')
        before = e.read(folder+'journal-before.bin')
        after = e.read(folder+'journal-after.bin')
        seq, hint = transition(previous, before, case)
        recovery = 'Empty' if not seq else 'Committed { sequence: %d }' % seq
        require('DATA_RECOVERY Some('+recovery+')' in row['stdout'], 'actual recovered snapshot')
        staged, active, source = console(row, case)
        counts = wire(row, server, hint)
        banks = lease.journal(after)
        last = seq + {'stage':6, 'retained':2, 'reset':2}.get(case, 3)
        require([s for s,_ in banks] == [last-1,last], 'only epoch, lease and explicit policy writes')
        older, entries = [b[1] for b in banks]
        require(set(older) == set(entries) == {POLICY, LEASE, EPOCH} and
                entries[EPOCH] == older[EPOCH] == (0, struct.pack('<Q', epoch)) and
                entries[POLICY] == (0, record(staged)), 'exact committed files and policy bytes')
        old_policy = b'' if case == 'stage' else lease.journal(before)[-1][1][POLICY][1]
        require(older[POLICY] == (0, old_policy), 'previous policy retained until commit')
        data = entries[LEASE][1]
        lease.saved_matches(data, row, server)
        saved = lease.saved(data)
        require(saved['sequence'] == epoch and saved['present'] == 1 and entries[LEASE][0] == 0,
                'one fresh lease record per boot')
        results.append(dict(case=case, epoch=epoch, source=source, metric=active[-1], sequence=last,
                            wire_bytes=counts, lease_sha256=base.sha(data), policy_sha256=base.sha(entries[POLICY][1])))
        previous = after
    require(previous == e.read('image/unified-irq.raw')[4096*512:4242*512], 'actual last on-disk journal')
    return results


def tamper(e):
    rejected = []
    def rejects(name, action):
        try:
            action()
        except (AssertionError, ValueError, KeyError, IndexError):
            rejected.append(name)
        else:
            raise AssertionError('accepted invalid evidence '+name)
    row = e.load('retained/boot.json')
    for label, old, new in [('wrong-route','gateway=10.0.2.2 metric=321','gateway=10.0.2.2 metric=100'),
                            ('missing-policy','NETD_POLICY ','REMOVED '), ('duplicate-route','NETD_ROUTE ', 'NETD_ROUTE duplicate\nNETD_ROUTE '),
                            ('false-readback','next-boot=saved','next-boot=missing-default'),
                            ('unbalanced','SERVICE_RESOURCES_BALANCED','LEAK'), ('old-epoch','SERVICE_BOOT_EPOCH 2','SERVICE_BOOT_EPOCH 1')]:
        changed = dict(row, stdout=row['stdout'].replace(old,new))
        require(changed != row, 'actual mutation '+label)
        rejects(label, lambda: console(changed,'retained'))
    server = e.load('retained/ethernet.json')
    hint = bytes((10,0,2,15))
    rejects('mixed-boot', lambda: console(row,'reset'))
    rejects('wrong-hint', lambda: wire(row, server, None))
    rejects('missing-frame', lambda: wire(row, dict(server, events=server['events'][:-1]), hint))
    forged = e.load('retained/ethernet.json')
    ack = forged['events'][3]
    original = ack['hex']
    ack['hex'] = original.replace('3501053604','3501063604')
    require(original != ack['hex'], 'actual ACK mutation')
    rejects('forged-ack-both-captures', lambda: wire(dict(row,stdout=row['stdout'].replace(original,ack['hex'])), forged, hint))
    previous = e.read('retained/journal-after.bin')
    damaged = e.read('checksum/journal-before.bin')
    rejects('undamaged', lambda: transition(previous, previous, 'checksum'))
    rejects('wrong-damage', lambda: transition(previous, damaged, 'version'))
    rejects('wrong-bank', lambda: transition(e.read('stage/journal-after.bin'), damaged, 'checksum'))
    rejects('torn-snapshot', lambda: lease.journal(damaged[:-1]+bytes([damaged[-1]^1])))
    return rejected


def native(e, frozen):
    data = e.load('native/native.json')
    names = re.findall(r'^([A-Za-z0-9_:]+): test$', data['listing']['output'], re.M)
    require(names == data['identities'] and len(names) == len(set(names)) == 1404 and
            '1404 passed; 0 failed; 0 ignored;' in data['run']['output'] and
            data['binary_sha256'] == e.files['native/shared.exe']['sha256'] and
            all(data[k]['exit_code'] == 0 for k in ('compile','listing','run','format','clippy')) and
            data['clippy']['command'][-2:] == ['-D','warnings'] and
            set(data['no_std']) == {'network','runtime','user','user-large'} and
            all(check['exit_code'] == 0 for check in data['no_std'].values()), 'full shared suite and strict checks')
    controls = e.load('controls/controls.json')['cases']
    expected = ['dhcp_ack_installs_configured_metric_in_the_default_route',
                'policy_owner_is_exact_not_inherited_and_restart_keeps_active_configuration',
                'network_policy_writer_is_scoped_to_console_descendants_and_reserved_namespace',
                'configurable_policy_is_separate_pinned_charged_and_drives_original_dhcp']
    require([r['name'] for r in controls] == ['route-metric','policy-owner','policy-writer','policy-reserved'],
            'four specific Rust controls')
    for test, control in zip(expected, controls):
        failure = control['failed']
        require(control['test'] in names and control['test'].endswith('::'+test) and
                control['original'] == frozen[control['path']] != control['changed'] and
                control['binary'] == e.files['controls/'+control['name']+'.exe']['sha256'] and
                control['build']['exit'] == 0 and failure['exit'] == 101 and
                '0 passed; 1 failed;' in failure['output'] and 'assertion' in failure['output'] and
                'test '+control['test']+' ... FAILED' in failure['output'], 'compiled designated Rust failure '+test)
    for folder, file, tag, checks, elf in [('netd','net-service','SERVICE',4793,'netd.elf'),
                                           ('dhcp-sdk','dhcp-control','DHCP',1010,'netcfg.elf')]:
        audit = e.load(folder+'/'+file+'-acceptance.json')
        require(audit['sources'] and all(frozen.get(path) == digest for path,digest in audit['sources'].items()) and
                all(audit[k]['exit'] == 0 for k in ('native_build','native','freestanding_build')) and
                audit['native']['output'].strip() == f'NET_{tag}_NATIVE_OK checks={checks} host_network_operations=0 boundary=modeled_only'
                and e.files[folder+'/'+elf] == {k:audit['elf'][k] for k in ('bytes','sha256')}
                and audit['elf']['bytes'] <= 16384, 'actual modeled tests, source and freestanding ELF '+tag)
        if tag == 'SERVICE':
            require(len(audit['controls']) == 37 and len(audit['supervision_controls']) == 5 and
                    e.files['netd/netd.elf'] == e.files['image/users/netd'], 'release netd identity and controls')
            cases = audit['controls'] + audit['supervision_controls']
            require([r['name'] for r in cases if r['name'].startswith('policy-')] ==
                    ['policy-checksum','policy-semantic','policy-sync','policy-reply','policy-mismatch','policy-wait'],
                    'full policy rejection cases')
        else:
            cases = audit['native_controls']
            require(audit['sources'] == e.load('sdk-source.json') and [r['name'] for r in cases] ==
                    ['dhcp-op','snapshot-validation','bound-completion'], 'existing SDK control contract')
        require(len({r['name'] for r in cases}) == len(cases) and all(r['build']['exit'] == 0 and
                r['failed']['exit'] == 1 and r['failed']['output'].startswith('NET_'+tag+'_NATIVE_FAIL ') and
                folder+'/'+r['name']+'.exe' in e.files for r in cases), 'compiled native necessity '+tag)
    return dict(native_tests=len(names), no_std=4, rust_controls=len(controls), netd_checks=4793,
                netd_controls=37, supervision_controls=5, sdk_checks=1010, sdk_controls=3,
                netd_elf=e.files['image/users/netd'], smoltcp=data['dependency']['sha256'])


def audit(e, current=False):
    formal = e.load('formal.json')
    source = e.load('source.json')
    frozen = source | e.load('sdk-source.json')
    require(formal['schema'] == 'elara.dhcp-policy.v1' and formal['source'] == source and
            formal['status'] == 'formal_results_complete_pending_independent_verification' and
            formal['files'] == {k:v for k,v in e.files.items() if k != 'formal.json'} and
            formal['guest_boots'] == formal['regression_boots'] == 6 and formal['native_tests'] == 1404 and
            formal['windows_configuration_changes'] == formal['public_https'] == 0 and
            formal['long_running'] is False and formal['complete_network_plan'] is False, 'exact formal inventory and scope')
    for name,digest in frozen.items():
        require(e.files['frozen/'+name]['sha256'] == source.get(name,digest) == digest, 'frozen bytes '+name)
        if current:
            require(base.timewire.file_hash(ROOT/name) == digest, 'unchanged source '+name)
    kernel = base.volume(e)
    results = boots(e)
    checks = native(e, frozen)
    base.regressions(e, source)
    return dict(**checks, cases=results, guest_boots=6, regression_boots=6, public_https=0,
                kernel_sha256=kernel['artifact']['sha256'], frozen_inputs=len(source),
                additional_sdk_documents=len(frozen)-len(source), configurable_dhcp_policy=True,
                long_running=False, complete_network_plan=False, windows_configuration_changes=0)


def run(folder, roundtrip, receipt):
    require(folder.is_dir() and roundtrip.is_relative_to(ROOT/'target') and
            not roundtrip.exists() and not receipt.exists(), 'fresh audit paths')
    original = Evidence(folder=folder)
    result = audit(original, current=True)
    rejected = tamper(original)
    roundtrip.mkdir(parents=True)
    archive = roundtrip/'evidence.tar.gz'
    with tarfile.open(str(archive), 'w|gz', compresslevel=6) as package:
        for name in sorted(original.files):
            package.add(folder/name, arcname='evidence/'+name, recursive=False)
    imported = Evidence(archive=str(archive))
    require(imported.files == original.files and audit(imported) == result and tamper(imported) == rejected,
            'exact roundtrip inventory, outcomes and negative controls')
    value = dict(schema='elara.dhcp-policy.acceptance.v1', status='milestone_passed', result=result,
                 evidence=folder.relative_to(ROOT).as_posix(), archive=archive.relative_to(ROOT).as_posix(),
                 archive_sha256=base.timewire.file_hash(archive), members=len(imported.files),
                 roundtrip=True, tamper_rejected=rejected)
    with receipt.open('x', encoding='utf-8', newline='\n') as out:
        json.dump(value, out, indent=2, ensure_ascii=False)
        out.write('\n')
    require(json.loads(receipt.read_text(encoding='utf-8')) == value, 'receipt roundtrip')
    print('DHCP_POLICY_EVIDENCE_OK boots=12 roundtrip=true tamper_rejected='+str(len(rejected)), flush=True)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    for arg in ('--out-dir','--roundtrip','--receipt'):
        parser.add_argument(arg, type=Path, required=True)
    args = parser.parse_args()
    run(args.out_dir.resolve(), args.roundtrip.resolve(), args.receipt.resolve())
