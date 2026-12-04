"""Real Ring3 normal-log write, idle drain and same-medium restart proof.

Parser fixtures are not VM evidence. Only run/all boots QEMU and emits the
source-bound proof consumed by module_regression.py; builds use the existing
strict diagnostics acceptance path without changing its gates.
"""
from __future__ import annotations
import argparse
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import secrets
import shutil
import sys
import time

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[2]
OUT = ROOT / 'target/diagnostics'
SCHEMA = 'elara.diagnostics.normal-log-restart-proof.v1'
PRODUCER = 'diag-admin-check'

def module(name):
    spec = importlib.util.spec_from_file_location('normal_log_' + name, ROOT / 'tools/diagnostics' / (name + '.py'))
    loaded = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(loaded)
    return loaded

d = module('decode')
transport = module('transport')

def require(ok, message):
    if not ok:
        raise ValueError(message)

def writer_image(identity, root=ROOT, producer='diag'):
    """Bind exact runtime/ELF bytes; retain diag's historical symbol gate."""
    require(producer in ('diag', PRODUCER), 'unsupported log producer')
    entries = identity.get('artifacts')
    require(isinstance(entries, list), 'reader artifact manifest is missing')
    selected = []
    suffixes = ('users/' + producer, 'users/' + producer + '.elf')
    if producer == 'diag':
        suffixes += ('symbols-diag.json',)
    for suffix in suffixes:
        rows = [row for row in entries if isinstance(row, dict)
                and isinstance(row.get('path'), str) and row['path'].endswith('/' + suffix)]
        require(len(rows) == 1, 'missing or ambiguous producer artifact: ' + suffix)
        row = rows[0]
        path = Path(row['path'])
        require(not path.is_absolute() and '..' not in path.parts and ':' not in row['path']
                and chr(92) not in row['path'], 'producer artifact path escapes workspace')
        path = (root / path).resolve()
        require(path.is_relative_to(root.resolve()) and path.is_file(), 'producer artifact is unavailable')
        data = d.read_bounded(path)
        require(len(data) == row.get('bytes') and hashlib.sha256(data).hexdigest() == row.get('sha256'),
                'producer artifact checksum mismatch')
        selected.append((row, data))
    events = module('event_acceptance')
    build = events.runtime_binding(selected[0][1], selected[1][1])
    if producer == 'diag':
        manifest = json.loads(selected[2][1])
        require(manifest.get('schema') == 'elara.diagnostics.symbols.v1'
                and manifest.get('build') == build
                and manifest.get('images') == [dict(name='diag', sha256=selected[1][0]['sha256'], load_bias=0x40000000)],
                'diag symbol manifest is not bound to its exact runtime and ELF')
    return build

def commands(marker, ticks):
    """Fix the two same-process write/read entry points and bounded wait."""
    require(isinstance(marker, str)
            and re.fullmatch(r'[a-zA-Z0-9-]{1,64}', marker) is not None,
            'marker must be bounded ASCII text')
    require(type(ticks) is int and 1 <= ticks <= 4096,
            'drain interval is out of bounds')
    suffix = marker + ' ' + str(ticks)
    return (['/bin/diag-admin-check history-write ' + suffix,
             'exec /bin/linked'],
            ['/bin/diag-admin-check history-read ' + suffix,
             'exec /bin/linked'])

def verify_proof(proof, current=None):
    require(proof.get('producer') == PRODUCER,
            'normal-log proof producer must be diag-admin-check')
    identity = proof.get('reader_identity')
    require(isinstance(identity, dict), 'normal-log proof lacks reader identity')
    if current is not None:
        require(identity.get('source', {}).get('files') == current.get('files'), 'normal-log reader source is stale')
    build = writer_image(identity, producer=PRODUCER)
    written, recovered = proof['written'], proof['recovered']
    writer, restart = proof['writer'], proof['restart']
    expected = commands(written['marker'], proof.get('drain_ticks'))
    require(writer.get('uart_commands') == expected[0]
            and restart.get('uart_commands') == expected[1],
            'normal-log actual write/read commands differ from the proof')
    require(writer.get('build') == identity.get('build') == restart.get('build'), 'normal-log kernel identity mismatch')
    writer_boot, _ = boot_identity(writer['stdout'])
    restart_boot, recovered_sequence = boot_identity(restart['stdout'])
    require(recovered_sequence >= written['sequence'],
            'restart did not recover the committed sequence')
    require(writer.get('boot_id') == str(writer_boot) and restart.get('boot_id') == str(restart_boot), 'normal-log boot metadata differs from raw storage identity')
    require(history_record(writer['stdout'], written['marker'], build, writer_boot) == written, 'writer raw proof mismatch')
    require(history_record(restart['stdout'], written['marker'], build, writer_boot) == recovered, 'restart raw proof mismatch')
    matching_restart(written, recovered, writer_boot, restart_boot)
    for item, record in ((proof['writer_medium'], written), (proof['medium'], recovered)):
        path = (ROOT / item['path']).resolve()
        require(path.is_relative_to(OUT.resolve()) and path.is_file(), 'normal-log medium outside evidence tree')
        data = d.read_bounded(path)
        require(len(data) == item['bytes'] and hashlib.sha256(data).hexdigest() == item['sha256'], 'normal-log medium checksum mismatch')
        medium_id = disk_identity(data, record)
        require(writer.get('medium_id') == restart.get('medium_id') == 'ata-log-identity:' + str(medium_id), 'normal-log medium identity differs from raw sectors')
    return build

def boot_identity(stdout):
    rows = re.findall(r'^DIAG_STORAGE boot=([0-9]+) recovery=.* log_sequence=([0-9]+) log_damaged=(true|false) sectors=([0-9]+)\s*$', stdout, re.M)
    require(len(rows) == 1, 'expected one actual persistent storage boot identity')
    boot, sequence, damaged, sectors = rows[0]
    require(int(boot) > 0 and damaged == 'false' and int(sectors) >= 192, 'storage is damaged, unprepared or too small')
    return int(boot), int(sequence)

def history_record(stdout, marker, build, boot=None):
    require(re.fullmatch(r'[a-zA-Z0-9-]{1,64}', marker) is not None, 'marker must be bounded ASCII text')
    require(re.fullmatch(r'[0-9a-f]{64}', build) is not None, 'build identity is not a SHA-256 value')
    require(not any(message in stdout for message in
                    ('diag error=', 'diag-admin error=', 'ADMIN_CHECK_FAIL')),
            'Ring3 diagnostic command failed')
    # The restarted exporter is a different process from the persisted event's
    # subject. Bind this sideband only to its original Shell command window.
    stdout, foreground = transport.demultiplex_foreground(stdout, [
        ('normal-log-history', r'disk_sequence=[1-9][0-9]* hex=[0-9a-f]{512} '
         r'kind=12 text=' + re.escape(marker)),
    ])
    records = []
    for line in stdout.splitlines():
        if not line.startswith('disk_sequence='):
            continue
        row = re.fullmatch(r'disk_sequence=([1-9][0-9]*) hex=([0-9a-f]{512}) (.+)', line)
        require(row is not None, 'history hex row is truncated, malformed or missing its disk sequence')
        raw = bytes.fromhex(row.group(2))
        event = d.event(raw)
        require(event['kind'] == 12 and event['source'] == 1 and event['event_id'] == 1, 'history row is not an original user log')
        require(event['severity'] == 2 and event['flags'] & 97 == 97, 'user log is missing boot/build/task provenance')
        require(event['text'] == marker and row.group(3).endswith('text=' + marker), 'history record text does not match its marker')
        require(event['build'] == build and (boot is None or event['boot'] == boot), 'history record belongs to a different build or boot')
        require(event['sequence'] > 0 and event['generation'] > 0 and event['identity']['tid'] > 0, 'user log event/task generation is missing')
        records.append(dict(marker=marker, sequence=int(row.group(1)), event=event, hex=raw.hex(),
                            sha256=hashlib.sha256(raw).hexdigest(), bytes=len(raw),
                            transport=dict(foreground=foreground,
                                           binding='shell-command-group-only')))
    require(len(records) == 1, 'expected exactly one matching Ring3 persisted log record')
    return records[0]

def matching_restart(written, recovered, writer_boot, restart_boot):
    require(restart_boot > writer_boot > 0, 'restart must advance the persistent boot generation')
    require(written['event']['boot'] == writer_boot, 'written record is not from the writer boot')
    require(written['marker'] == recovered['marker'] and written['sequence'] == recovered['sequence'], 'persistent log marker or disk sequence changed')
    require(written['hex'] == recovered['hex'] and written['sha256'] == recovered['sha256'], 'restarted Ring3 history differs from the original complete 256 bytes')

def disk_identity(data, record):
    decoded = d.log_disk(data)['decoded']
    require(not decoded['damaged'], 'persistent normal log contains damaged sectors')
    rows = [entry for entry in decoded['entries'] if entry['sequence'] == record['sequence']]
    require(len(rows) == 1, 'Ring3 disk sequence is absent or duplicated in the actual medium')
    entry = rows[0]
    require(entry['event'] == record['event'] and entry['boot'] == record['event']['boot'], 'medium and Ring3 event provenance differ')
    start = (64 + entry['slot']) * 512 + 64
    require(data[start:start + 256].hex() == record['hex'], 'medium and Ring3 full record bytes differ')
    require((entry['sequence'] - 1) % 128 == entry['slot'], 'persistent normal log is in the wrong slot')
    return entry['identity']

def run(name, destination, drain_ticks):
    a, report = module('acceptance'), module('report')
    destination = destination.resolve()
    require(destination.is_relative_to(OUT.resolve()), 'proof output must stay under target/diagnostics')
    require(not destination.exists(), 'refuse to overwrite an existing proof directory')
    identity_path = a.OUT / name / 'identity.json'
    require(identity_path.is_file(), 'build the frozen reader first')
    identity = json.loads(identity_path.read_text(encoding='utf-8'))
    snapshot, source = a.a.snapshot(), report.source()
    require(identity['source'] == snapshot and source['files'] == snapshot['files'], 'reader source identity is stale')
    require(identity['features'] in ([], ['diagnostics-interactive']), 'normal log proof cannot use a fault/control image')
    producer_build = writer_image(identity, producer=PRODUCER)
    destination.mkdir(parents=True)
    store = destination / 'fresh-exclusive.raw'
    require(not store.exists(), 'persistent medium must be fresh')
    marker = 'diag-log-restart-' + secrets.token_hex(12)
    writer_commands, restart_commands = commands(marker, drain_ticks)
    receipt = dict(schema=SCHEMA, source=source, status='incomplete', build=identity['build'], reader_identity=identity,
                   producer=PRODUCER, artifacts=[report.row(identity_path)],
                   unverified=['two actual boots have not completed'])
    try:
        writer = a.run(name, commands=writer_commands, store=store)
        writer['expected_exit'] = 33
        writer_boot, _ = boot_identity(writer['stdout'])
        written = history_record(writer['stdout'], marker, producer_build, writer_boot)
        medium_id = disk_identity(d.read_bounded(store), written)
        before_restart = destination / 'writer-committed.raw'
        shutil.copyfile(store, before_restart)
        require(a.digest(before_restart) == writer['disk']['sha256'], 'writer medium changed before restart')
        writer.update(boot_id=str(writer_boot), medium_id='ata-log-identity:' + str(medium_id))
        receipt['writer'] = writer
        restart = a.run(name, commands=restart_commands, store=store)
        restart['expected_exit'] = 33
        restart_boot, recovered_sequence = boot_identity(restart['stdout'])
        require(recovered_sequence >= written['sequence'], 'restart did not recover the committed sequence')
        recovered = history_record(restart['stdout'], marker, producer_build, writer_boot)
        matching_restart(written, recovered, writer_boot, restart_boot)
        require(disk_identity(d.read_bounded(store), recovered) == medium_id, 'persistent medium identity changed across restart')
        restart.update(boot_id=str(restart_boot), medium_id=writer['medium_id'])
        observed = report.source()
        require(observed == source and a.a.snapshot() == snapshot, 'source changed during the two real boots')
        proof = dict(producer=PRODUCER, written=written, recovered=recovered, writer=writer, restart=restart, reader_identity=identity,
                     medium=report.row(store), writer_medium=report.row(before_restart), drain_ticks=drain_ticks)
        verify_proof(proof, source)
        receipt.update(status='passed', observed_source=observed, proof=proof, unverified=[],
                       artifacts=[report.row(identity_path), report.row(before_restart), report.row(store)])
        receipt.pop('writer', None)
        path = destination / 'proof.json'
        a.save(path, receipt)
        print('DIAGNOSTICS_NORMAL_LOG_RESTART_OK', path, flush=True)
        return 0
    except Exception as error:
        receipt.update(status='failed', observed_source=report.source(), error=str(error))
        a.save(destination / 'failure.json', receipt)
        raise

def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('phase', choices=['build', 'run', 'all'])
    parser.add_argument('--name', default='normal-log-reader')
    parser.add_argument('--output', type=Path, default=OUT / 'normal-log-restart' / ('run-' + str(time.time_ns())))
    parser.add_argument('--drain-ticks', type=int, default=96)
    args = parser.parse_args(argv)
    require(re.fullmatch(r'[a-z0-9-]{1,64}', args.name) is not None, 'invalid reader output name')
    require(1 <= args.drain_ticks <= 4096, 'drain interval is out of bounds')
    if args.phase in ('build', 'all'):
        a = module('acceptance')
        require(not (a.OUT / args.name).exists(), 'preserve the existing build; choose a fresh name')
        a.build(args.name)
    return run(args.name, args.output, args.drain_ticks) if args.phase != 'build' else 0

if __name__ == '__main__':
    raise SystemExit(main())
