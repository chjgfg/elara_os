"""Real two-CPU crash, restart, Ring3 readback and offline forensics acceptance.

Uses the existing diagnostics build/run gates. Every image has an independent
target directory and each probe gets a fresh exclusive ATA image. Model controls
are deliberately kept in crash_negative.py instead of being counted as VM proof.
"""
from __future__ import annotations
import argparse
import importlib.util
import json
from pathlib import Path
import re
import shutil
import sys
import time

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[2]


def module(name):
    spec = importlib.util.spec_from_file_location('diagnostics_' + name,
        ROOT / 'tools/diagnostics' / (name + '.py'))
    loaded = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(loaded)
    return loaded


a = module('acceptance')
d = module('decode')
verify_boot_event = module('boot_acceptance').verify_boot_event
transport = module('transport')
PROBES = {
    'panic': ('diagnostics-panic-probe',),
    'page-fault': ('diagnostics-fault-probe',),
    'peer-missing': ('diagnostics-peer-missing-probe',),
    'simultaneous': ('diagnostics-simultaneous-probe',),
    'secondary': ('diagnostics-secondary-probe',),
    'serial-unavailable': ('diagnostics-serial-unavailable-probe',),
    'storage-busy': ('diagnostics-storage-busy-probe',),
    'storage-absent': ('diagnostics-panic-probe',),
}


def check(ok, message):
    if not ok:
        raise RuntimeError(message)


def artifact(path):
    return dict(path=path.relative_to(ROOT).as_posix(), bytes=path.stat().st_size,
        sha256=a.digest(path))


def build(name, probe, reader):
    output = a.OUT / name
    # These are real compiled users from the same frozen source. The kernel
    # fixture and strict baremetal clippy are still built by acceptance.build.
    check((a.OUT / reader / 'identity.json').is_file(), 'normal reader must be built first')
    source = json.loads((a.OUT / reader / 'identity.json').read_text(encoding='utf-8'))['source']
    check(source == a.a.snapshot(), 'normal reader source changed; rebuild it before probes')
    shutil.copytree(a.OUT / reader / 'users', output / 'users', dirs_exist_ok=True)
    try:
        return a.build(name, PROBES[probe], reuse_users=True)
    finally:
        a.a.build_users = a.users


def restart_output(stdout):
    """Decode one atomic Shell sideband per command without changing raw UART.

    The exporter job group is transport metadata, not the capsule's subject PID.
    Exact row syntax is required here; the original offsets, full 4096-byte
    equality, CRC, boot, build and persisted-media gates are checked afterwards.
    """
    return transport.demultiplex_foreground(stdout, [
        ('crash-block', r'crash_offset=(?:0|[1-9][0-9]*) hex=[0-9a-f]{512} ?'),
        ('crash-list', r'crash_sequence=(?:0|[1-9][0-9]*) boot=(?:0|[1-9][0-9]*) '
         r'state=(?:0|[1-9][0-9]*) bytes=(?:0|[1-9][0-9]*) ?'),
    ])


def ring3_exports(stdout):
    stdout, _trace = restart_output(stdout)
    rows = re.findall(r'crash_offset=([0-9]+)\s+hex=([0-9a-f]{512})', stdout)
    check(len(rows) == 32, 'Ring3 show and export must each return sixteen complete blocks')
    result = []
    for start in (0, 16):
        group = rows[start:start + 16]
        check([int(offset) for offset, _ in group] == list(range(0, 4096, 256)),
            'Ring3 crash offsets are missing, reordered or duplicated')
        result.append(b''.join(bytes.fromhex(payload) for _, payload in group))
    return result


def verify_restart_transport(stage, capsule):
    """Recompute derived transport from raw restart bytes during final review."""
    stdout = stage['restart']['stdout']
    _, computed = restart_output(stdout)
    check(computed == stage.get('restart_transport'),
        'raw crash restart transport differs from recorded trace')
    if stage['probe'] not in ('storage-busy', 'storage-absent'):
        for readback in ring3_exports(stdout):
            check(readback == capsule, 'raw crash restart show/export differs from capsule')
    return computed


def probe_run(name, probe, reader):
    output = a.OUT / name
    store = output / ('fresh-' + str(time.time_ns()) + '.raw')
    result = a.run(name, commands=[], expected=35, store=store,
        no_secondary=probe == 'storage-absent')
    result['expected_exit'] = 35
    serial_only = probe in ('storage-busy', 'storage-absent')
    if serial_only:
        check('DIAG_CRASH_RESULT SerialOnly' in result['stdout'], 'storage fallback was not explicit')
        check('attempted_bytes: 0' in result['stdout'], 'unavailable backend claimed a disk write')
        check(('reason: Busy' if probe == 'storage-busy' else 'reason: Unprepared')
            in result['stdout'], 'storage fallback lost its exact typed reason')
    else:
        check('DIAG_CRASH_RESULT Persisted' in result['stdout'], 'crash did not report durable commit')
    recovered = d.recover_disk(store.read_bytes())
    if probe == 'serial-unavailable':
        check('DIAG_CRASH_SERIAL Err(Capacity)' in result['stdout'], 'bounded serial refusal was lost')
        check('ELDCR01 ' not in result['stdout'], 'unavailable serial sink unexpectedly emitted a frame')
        check(recovered['status'] == 'recovered', 'serial failure also lost the disk capsule')
        serial_bytes = d.import_json(recovered['capsule'])
    else:
        serial_bytes = d.serial(result['stdout'].encode('utf-8'))
    wire = d.decode(serial_bytes, 'crash')
    if serial_only:
        check(recovered['status'] == 'empty', 'busy/absent storage unexpectedly committed a capsule')
    else:
        check(recovered['status'] == 'recovered', 'raw ATA crash region did not recover')
        check(d.import_json(recovered['capsule']) == serial_bytes, 'serial and committed ATA capsule differ')
    record = wire['decoded']
    boot_event = verify_boot_event(serial_bytes, result['build'])
    check((record['sequence'] == 0) if serial_only else (record['sequence'] > 0),
        'capsule durable sequence does not match the backend outcome')
    check(record['boot'] > 0 or probe == 'storage-absent', 'persistent boot generation missing')
    owner = record['cpus'][record['owner']]
    check(owner['status'] == 'complete', 'primary CPU capture is missing')
    context = owner['context']
    check(context['availability']['cr3'] and context['cr3'] != 0, 'CR3 unavailable in real fatal path')
    if probe not in ('page-fault', 'simultaneous'):
        check('DIAG_PROBE_RUNTIME_LOCK held=true' in result['stdout'], 'panic did not hold the original Runtime lock')
        check(context['kind'] == 4 and context['register_mask'] == 0,
            'PanicInfo must remain a panic without fabricated saved registers')
        check(not context['availability']['vector'] and not context['availability']['error_code'],
            'PanicInfo fabricated an exception vector or hardware error')
    else:
        check(context['kind'] == 3 and context['vector'] == 14,
            'real kernel page fault vector was not captured')
        check(context['register_mask'] & (1 << 17), 'page fault has no saved RIP')
        check(context['availability']['fault_address'] and context['fault_address'] == 0,
            'real null fault address was not labelled available')
        check(context['availability']['error_code'], 'real PF hardware error is unavailable')
    if probe == 'peer-missing':
        check(record['flags'] & 4, 'missing peer was reported complete')
        check(any(cpu['status'] != 'complete' for cpu in record['cpus']),
            'peer-missing image unexpectedly fabricated a second CPU context')
    else:
        check(all(cpu['status'] == 'complete' for cpu in record['cpus']),
            'normal IPI crash rendezvous did not collect both real CPU frames')
        check(not record['flags'] & 4, 'normal IPI rendezvous was partial')
    if probe == 'simultaneous':
        check(all(cpu['context']['kind'] == 3 and cpu['context']['vector'] == 14
            for cpu in record['cpus']), 'simultaneous probe did not capture two actual CPU page faults')
    if probe == 'secondary':
        check(not (record['flags'] & 8) and 'ELDCR_SECONDARY_FAULT reentrant_fail_stop' in result['stdout'],
            'recursive UD2 did not take the emergency path after preserving the first persisted panic')
    manifest = json.loads((output / 'symbols.json').read_text(encoding='utf-8'))
    elf = output / 'kernel/x86_64-unknown-none/release/elara-user-kernel'
    symbols = d.symbolize(wire, manifest, elf.read_bytes(), 'kernel')
    if probe == 'page-fault':
        check(any(item['cpu'] == record['owner'] and item['origin'] == 'saved RIP'
            and item['status'] == 'resolved' for item in symbols['addresses']),
            'PF saved RIP did not resolve in its exact kernel image')
    snapshot = output / 'committed-crash.raw'
    shutil.copyfile(store, snapshot)
    export = output / 'crash-export.json'
    a.save(export, wire)
    a.save(output / 'crash-symbols.json', symbols)
    imported = output / 'crash-reimport.bin'
    imported.write_bytes(d.import_json(json.loads(export.read_text(encoding='utf-8'))))
    check(imported.read_bytes() == serial_bytes, 'offline JSON binary roundtrip differs')
    # Use the original executable, syscall and Shell paths after a real restart.
    commands = ['/bin/diag crash list', *([] if serial_only else
        ['/bin/diag crash show', '/bin/diag crash export', '/bin/diag crash clear', '/bin/diag crash list']),
        *a.a.UART_COMMANDS]
    reboot = a.run(reader, commands=commands, store=store,
        no_secondary=probe == 'storage-absent')
    reboot['expected_exit'] = 33
    check('diag error=' not in reboot['stdout'], 'Ring3 crash command failed')
    restart_stdout, restart_transport = restart_output(reboot['stdout'])
    listings = re.findall(r'crash_sequence=([0-9]+)\s+boot=([0-9]+)\s+state=([0-9]+)',
        restart_stdout)
    expected_listings = 1 if serial_only else 2
    check(len(listings) == expected_listings, 'Ring3 list response count differs')
    if probe == 'storage-absent':
        check(tuple(map(int, listings[0])) == (0, 0, 3),
            'Ring3 crash list did not report the unavailable persistent backend')
    elif serial_only:
        check(tuple(map(int, listings[0])) == (0, 0, 0), 'Ring3 fabricated a commit after serial-only fatal')
    else:
        check(tuple(map(int, listings[0])) == (record['sequence'], record['boot'], 1),
            'Ring3 crash list does not identify the previous boot commit')
        check(tuple(map(int, listings[1])) == (0, 0, 0), 'Ring3 crash clear did not clear list state')
        for readback in ring3_exports(reboot['stdout']):
            check(readback == serial_bytes, 'Ring3 show/export differs from pre-restart committed bytes')
    cleared = d.recover_disk(store.read_bytes())
    check(cleared['status'] == 'empty', 'Ring3 clear was not persisted to the raw ATA region')
    if probe != 'storage-absent':
        boot = re.search(r'DIAG_STORAGE boot=([0-9]+)', reboot['stdout'])
        check(boot and int(boot.group(1)) > record['boot'], 'reboot generation did not advance')
    paths = [snapshot, export, imported, output / 'crash-symbols.json', output / 'symbols.json', elf,
        output / 'kernel.bin', output / 'identity.json', output / 'kernel-build.json',
        output / 'users/diag', output / 'users/diag.elf']
    return dict(probe=probe, status='verified', crash=result, restart=reboot,
        restart_transport=restart_transport,
        boot_event=boot_event,
        build=json.loads((output / 'kernel-build.json').read_text(encoding='utf-8')),
        raw_recovery=recovered, cleared_recovery=cleared, symbols=symbols,
        artifacts=[artifact(path) for path in paths])


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('phase', choices=['build', 'run', 'all'])
    parser.add_argument('--reader', default='normal')
    parser.add_argument('--prefix', default='crash')
    parser.add_argument('--probes', default=','.join(PROBES))
    args = parser.parse_args(argv)
    probes = args.probes.split(',')
    check(probes and all(probe in PROBES for probe in probes), 'unknown crash probe')
    check(re.fullmatch(r'[a-z0-9-]{1,48}', args.prefix) is not None, 'invalid output prefix')
    check(re.fullmatch(r'[a-z0-9-]{1,64}', args.reader) is not None, 'invalid reader output name')
    check(len(probes) == len(set(probes)), 'duplicate crash probe')
    before = a.a.snapshot()
    receipt = dict(schema='elara.diagnostics.crash-acceptance.v1', source=before,
        status='incomplete', stages=[], artifacts=[], capability_matrix=[],
        unverified=['real crash probes have not all completed'])
    report = a.OUT / (args.prefix + '-acceptance.json')
    try:
        for probe in probes:
            name = args.prefix + '-' + probe
            if args.phase in ('build', 'all'):
                build(name, probe, args.reader)
            if args.phase in ('run', 'all'):
                result = probe_run(name, probe, args.reader)
                receipt['stages'].append(result)
                receipt['artifacts'] += result['artifacts']
                receipt['capability_matrix'].append(dict(capability=probe + '-restart-ring3-forensics',
                    status='verified', evidence=[name]))
        check(before == a.a.snapshot(), 'source changed during crash acceptance')
        complete_set = set(probes) == set(PROBES)
        if args.phase != 'build' and complete_set:
            receipt['status'] = 'passed'
            receipt['unverified'] = []
        elif args.phase != 'build':
            receipt['status'] = 'partial'
            receipt['unverified'] = sorted(set(PROBES) - set(probes))
        a.save(report, receipt)
        print('CRASH_ACCEPTANCE_' + receipt['status'].upper(), report, flush=True)
        return 0
    except Exception as error:
        receipt['status'] = 'failed'
        receipt['error'] = str(error)
        a.save(report, receipt)
        raise


if __name__ == '__main__':
    raise SystemExit(main())
