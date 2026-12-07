"""Real target trace, logical history clear and same-medium restart proof.

The run/all commands start two actual boots through acceptance.run. Pure verify
and parser tests never start a VM. A logical clear retains physical old bytes;
the receipt proves visibility, durable floor/generation and exact new event bytes.
"""
from __future__ import annotations
import argparse
import ast
import hashlib
import importlib.util
import io
import json
from pathlib import Path
import re
import secrets
import shutil
import sys
import tarfile
import time

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[2]
OUT = ROOT / 'target/diagnostics'
SCHEMA = 'elara.diagnostics.admin-acceptance.v1'


def module(name):
    spec = importlib.util.spec_from_file_location('diagnostics_admin_' + name, ROOT / 'tools/diagnostics' / (name + '.py'))
    loaded = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(loaded)
    return loaded


d = module('decode')
normal = module('normal_log_acceptance')
events = module('event_acceptance')
transport = module('transport')

UINT = r'(?:0|[1-9][0-9]{0,19})'
HEX_FRAME = r'[0-9a-f]{512}'
MARKER_TEXT = r'[a-zA-Z0-9-]{1,64}'


def row_pattern(prefix, fields):
    """Describe one complete producer row without accepting extra fields."""
    body = r' +'.join(re.escape(key) + '=' + value
                      for key, value in fields)
    return re.escape(prefix) + (r' +' + body if body else '') + r' *'


ROW_SCHEMAS = [
    ('ADMIN_TARGET_SUBJECT', [('pid', UINT), ('tid', UINT),
                              ('summary_hex', HEX_FRAME),
                              ('subject_hex', HEX_FRAME)]),
    ('ADMIN_TARGET_CONTROLLER', [('starter', UINT), ('starter_status', UINT),
                                 ('session', UINT), ('active_hex', HEX_FRAME),
                                 ('stopped_hex', HEX_FRAME)]),
    ('ADMIN_TARGET_EVENT', [('cpu', UINT), ('session', UINT),
                            ('event_hex', HEX_FRAME)]),
    ('ADMIN_IRQ', [('cpu', UINT), ('wire_hex', HEX_FRAME)]),
    ('ADMIN_TARGET_OK', [(name, UINT) for name in (
        'session', 'child_status', 'child_events', 'parent_events',
        'starter_exit_preserved_active', 'target_exit_stopped')]),
    ('ADMIN_HISTORY_BOUNDS', [('stage', r'(?:before|after|appended|restart)'),
                              *[(name, UINT) for name in
                                ('first', 'latest', 'floor', 'generation')],
                              ('wire_hex', HEX_FRAME)]),
    ('ADMIN_HISTORY_BEFORE_OK', []),
    ('ADMIN_HISTORY_OLD_STALE', [('sequence', UINT), ('errno', UINT)]),
    ('ADMIN_CLEAR_CHARGE', [('generation', UINT), ('through', UINT),
                            ('before_hex', HEX_FRAME),
                            ('after_hex', HEX_FRAME),
                            *[(name, UINT) for name in (
                                'admitted_delta', 'actual_delta',
                                'status_self', 'clear')],
                            ('scope', 'caller-TaskKey')]),
    ('ADMIN_HISTORY_EVENT', [('sequence', UINT), ('event_hex', HEX_FRAME)]),
    ('ADMIN_HISTORY_OK', [('stage', r'(?:after|restart)'),
                          ('floor', UINT), ('generation', UINT)]),
]
ROW_PATTERNS = [(prefix, row_pattern(prefix, fields))
                for prefix, fields in ROW_SCHEMAS]
# These prefixes include their first value, unlike the ADMIN machine rows.
ROW_PATTERNS += [('PUBLIC_IRQ', r'irq_cpu=' + UINT + r' +' + r' +'.join(
    re.escape(name) + '=' + UINT for name in (
        'domain', 'count', 'total_ticks', 'min_ticks', 'max_ticks', 'depth',
        'max_depth', 'nested', 'missing', 'flags')) +
    r' +semantics=inclusive +wire_hex=' + HEX_FRAME + r' *')]
ROW_PATTERNS += [
    ('PUBLIC_SNAPSHOT_SUMMARY', r'snapshot_summary=1 +' + r' +'.join(
        name + '=' + UINT for name in (
            'begin_tick', 'end_tick', 'consistency_flags', 'missing')) +
        r' +consistency=serialized-row,cross-row-nonatomic +wire_hex=' +
        HEX_FRAME + r' *'),
    ('PUBLIC_SNAPSHOT_ROW', r'snapshot_row=' + UINT + r' +' + r' +'.join(
        name + '=' + UINT for name in (
            'namespace', 'slot', 'generation', 'pid', 'tid', 'begin_tick',
            'end_tick', 'consistency_flags', 'missing')) +
        r' +consistency=serialized-row,cross-row-nonatomic +wire_hex=' +
        HEX_FRAME + r' *'),
    ('HISTORY_CLEAR', r'history_clear_generation=' + UINT +
        r' +previous_generation=' + UINT + r' +through=' + UINT),
    ('HISTORY_RECORD', r'disk_sequence=' + UINT + r' +hex=' + HEX_FRAME +
        r' +kind=12 +text=' + MARKER_TEXT),
]
HISTORY_TRANSPORT_LABELS = {
    prefix for prefix, _ in ROW_SCHEMAS if
    prefix.startswith('ADMIN_HISTORY_') or prefix == 'ADMIN_CLEAR_CHARGE'
} | {'HISTORY_CLEAR', 'HISTORY_RECORD'}


def normalize_stdout(stdout):
    """Derive a grammar-bound view while keeping the raw capture intact."""
    normalized, trace = transport.demultiplex_foreground(
        stdout, ROW_PATTERNS)
    # A frame that failed the complete grammar must not become an ignored
    # extra field after all required semantic fields have already appeared.
    prefixes = [prefix for prefix, _ in ROW_SCHEMAS] + [
        'irq_cpu=', 'snapshot_summary=', 'snapshot_row=',
        'history_clear_generation=', 'disk_sequence=']
    require(not any('foreground=' in line and
                    any(line.startswith(prefix) for prefix in prefixes)
                    for line in normalized.splitlines()),
            'admin unrecognized foreground interleaving')
    return normalized, trace


def self_bound_transport(trace, stdout, owner_pid):
    """Bind only an actual self frame or its delimited Shell window."""
    charge_rows = list(re.finditer(r'^ADMIN_CLEAR_CHARGE ', stdout, re.M))
    require(len(charge_rows) == 1, 'admin self transport row missing')
    window = len(re.findall(r'^shell>\n',
                            stdout[:charge_rows[0].start()], re.M))
    result = [dict(item) for item in trace]
    for item in result:
        if item['label'] == 'ADMIN_CLEAR_CHARGE' or (
                window > 0 and item['window'] == window):
            require(item['pid'] == owner_pid,
                    'admin foreground PID differs from real self frame')
            item['binding'] = 'self-status-pid'
    return result


def require(ok, message):
    if not ok:
        raise ValueError(message)


def frame(text, kind):
    require(isinstance(text, str) and re.fullmatch(r'[0-9a-f]{512}', text) is not None, 'admin frame is not exactly 256 hexadecimal bytes')
    raw = bytes.fromhex(text)
    require(raw[:8] == b'ELDS0001' and d.word(raw, 8) == kind and not any(raw[248:252])
            and d.crc32c(raw[:252]) == d.word(raw, 252, 'I'), 'admin frame magic/type/CRC/reserved mismatch')
    return [d.word(raw, i * 8) for i in range(31)]


def lines(stdout, prefix):
    require(isinstance(stdout, str) and len(stdout) <= d.MAX_INPUT, 'admin stdout capacity')
    found = []
    for line in stdout.splitlines():
        if not re.match(re.escape(prefix) + r'(?:\s|$)', line):
            continue
        require(line.startswith(prefix + ' '), 'admin machine row separator')
        row = {}
        for part in line[len(prefix) + 1:].split():
            require(part.count('=') == 1, 'admin machine row field syntax')
            key, value = part.split('=')
            require(key not in row and value, 'admin machine row duplicate/empty field')
            row[key] = value
        found.append(row)
    return found


def one(stdout, prefix):
    rows = lines(stdout, prefix)
    require(len(rows) == 1, 'admin expected one machine row: ' + prefix)
    return rows[0]


def integer(row, name):
    value = row[name]
    require(re.fullmatch(r'0|[1-9][0-9]*', value) is not None and int(value) < 2**64, 'admin integer field: ' + name)
    return int(value)


def snapshot_meta(words, summary=False):
    begin, end, flags, missing = ((words[i] for i in (2, 15, 16, 17)) if summary
                                 else (words[i] for i in (21, 20, 22, 23)))
    require(begin <= end and flags == 3 and missing & ~(7 if summary else 12) == 0, 'snapshot row bounds/consistency/missing metadata')
    if summary:
        require(missing & 1, 'snapshot external-device ledger must be explicitly missing')
    return dict(begin=begin, end=end, consistency_flags=flags, missing=missing)


def public_metadata(stdout):
    stdout, trace = normalize_stdout(stdout)
    irq, snapshots = [], []
    for line in stdout.splitlines():
        if line.startswith(('irq_cpu=', 'snapshot_summary=', 'snapshot_row=')):
            row = one('META ' + line, 'META')
            if 'irq_cpu' in row:
                cpu = integer(row, 'irq_cpu')
                words = frame(row['wire_hex'], 7)
                require(words[2] == 4 and words[3] == 0x100 + cpu and row.get('semantics') == 'inclusive', 'public IRQ metadata domain/semantics')
                require([integer(row, key) for key in ('domain', 'count', 'total_ticks', 'min_ticks', 'max_ticks', 'depth', 'max_depth', 'nested', 'missing', 'flags')]
                        == [words[index] for index in (3, 4, 5, 6, 7, 26, 27, 28, 29, 30)], 'public IRQ text differs from raw frame')
                irq.append(row)
            else:
                summary = 'snapshot_summary' in row
                words = frame(row['wire_hex'], 8 if summary else 9)
                meta = snapshot_meta(words, summary)
                require(row.get('consistency') == 'serialized-row,cross-row-nonatomic'
                        and [integer(row, key) for key in ('begin_tick', 'end_tick', 'consistency_flags', 'missing')]
                        == [meta[key] for key in ('begin', 'end', 'consistency_flags', 'missing')], 'public snapshot consistency text differs from raw frame')
                if not summary:
                    require([integer(row, key) for key in ('snapshot_row', 'namespace', 'slot', 'generation', 'pid', 'tid')]
                            == words[2:8], 'public snapshot task identity differs from raw row')
                snapshots.append(row)
    require([integer(row, 'irq_cpu') for row in irq] == [0, 1], 'both public per-CPU IRQ rows are required')
    require(len(snapshots) >= 2 and snapshots[0].get('snapshot_summary') == '1'
            and [integer(row, 'snapshot_row') for row in snapshots[1:]] == list(range(1, len(snapshots))), 'public snapshot summary/row sequence is incomplete')
    return dict(irq=irq, snapshots=snapshots, transport=[
        item for item in trace if item['label'].startswith('PUBLIC_')])


def trace_proof(stdout, check_build, writer_boot):
    stdout, transport_trace = normalize_stdout(stdout)
    require('ADMIN_CHECK_FAIL' not in stdout and 'diag error=' not in stdout and 'diag-admin error=' not in stdout, 'real Ring3 admin command failed')
    row = one(stdout, 'ADMIN_TARGET_SUBJECT')
    subject_row, summary = frame(row['subject_hex'], 9), frame(row['summary_hex'], 8)
    snapshot_meta(subject_row)
    snapshot_meta(summary, True)
    subject = dict(zip(('namespace', 'slot', 'generation', 'pid', 'tid'), subject_row[3:8]))
    require(all(subject[name] for name in ('namespace', 'generation', 'pid', 'tid')) and subject['slot'] <= 2**32-1 and subject['generation'] <= 2**32-1, 'target full live identity is absent')
    require(subject['pid'] == integer(row, 'pid') and subject['tid'] == integer(row, 'tid') and subject_row[8] != 6, 'target snapshot is not the live child')
    controller = one(stdout, 'ADMIN_TARGET_CONTROLLER')
    active, stopped = frame(controller['active_hex'], 5), frame(controller['stopped_hex'], 5)
    session, starter = integer(controller, 'session'), integer(controller, 'starter')
    require(session > 0 and starter > 0 and integer(controller, 'starter_status') == 0, 'short-lived starter did not exit cleanly')
    for words in (active, stopped):
        require(words[3] == session and words[15] == 1 and words[16:21] == subject_row[3:8], 'trace filter/session no longer holds the exact child identity')
        require(words[4] == subject['namespace'] and words[5] not in (0, starter, subject['pid']) and words[6] > 0, 'trace owner is the terminated starter or target')
    require(active[2] == 1 and stopped[2] == 0 and active[4:7] == stopped[4:7], 'starter exit must preserve active controller; target exit must stop the trace')
    require(stopped[10] >= 2 and stopped[11] >= 1 and stopped[12] >= 1, 'real parent and child log attempts did not exercise both trace outcomes')
    records = []
    for item in lines(stdout, 'ADMIN_TARGET_EVENT'):
        require(integer(item, 'session') == session, 'export marker session mismatch')
        raw = bytes.fromhex(item['event_hex'])
        event = d.event(raw)
        require(event['identity'] == subject and event['session'] == session and event['cpu'] == integer(item, 'cpu'), 'trace export included another task or session')
        require(event['kind'] == 12 and event['source'] == 1 and event['event_id'] == 1 and event['text'] == 'admin-target-child-log', 'trace export omitted child UserLog or included parent log')
        require(event['flags'] & 97 == 97 and event['boot'] == writer_boot and event['build'] == check_build, 'trace event boot/build/task provenance mismatch')
        records.append(dict(hex=raw.hex(), event=event))
    require(records and len({item['hex'] for item in records}) == len(records), 'trace export is empty or duplicated')
    done = one(stdout, 'ADMIN_TARGET_OK')
    require([integer(done, name) for name in ('session', 'child_status', 'child_events', 'parent_events', 'starter_exit_preserved_active', 'target_exit_stopped')]
            == [session, 23, len(records), 0, 1, 1], 'trace fixture completion counts disagree')
    irq_rows = lines(stdout, 'ADMIN_IRQ')
    require([integer(item, 'cpu') for item in irq_rows] == [0, 1], 'per-CPU IRQ evidence missing or duplicated')
    for item in irq_rows:
        cpu = integer(item, 'cpu')
        words = frame(item['wire_hex'], 7)
        require(words[2] == 4 and words[3] == 0x100 + cpu and words[26] <= words[27] and words[30] <= 2047, 'IRQ clock domain, depth or missing flags mismatch')
        require(sum(words[10:26]) == words[4], 'IRQ histogram count mismatch')
    return dict(subject=subject, session=session, starter=starter, events=records,
                snapshot_summary=snapshot_meta(summary, True), snapshot_row=snapshot_meta(subject_row), irq=irq_rows,
                transport=[item for item in transport_trace if
                           item['label'].startswith('ADMIN_TARGET_') or
                           item['label'] == 'ADMIN_IRQ'])


def bounds_row(row):
    words = frame(row['wire_hex'], 11)
    first, latest, capacity, floor, generation = words[2:7]
    require(capacity == 128 and latest <= 2**63-1 and generation <= 2**63-1 and 1 <= floor <= latest + 1
            and first == max(1, latest - 127, floor) and not any(words[7:]), 'history bounds metadata mismatch')
    require([integer(row, key) for key in ('first', 'latest', 'floor', 'generation')] == [first, latest, floor, generation], 'history bounds text differs from raw CRC-protected bytes')
    return dict(first=first, latest=latest, floor=floor, generation=generation, hex=row['wire_hex'])


def history_event(stdout, marker, build, boot):
    row = one(stdout, 'ADMIN_HISTORY_EVENT')
    raw = bytes.fromhex(row['event_hex'])
    event = d.event(raw)
    require(event['kind'] == 12 and event['source'] == 1 and event['event_id'] == 1 and event['severity'] == 2
            and event['flags'] & 97 == 97 and event['text'] == marker and event['boot'] == boot and event['build'] == build,
            'new persisted UserLog provenance/marker mismatch')
    return dict(sequence=integer(row, 'sequence'), marker=marker, hex=raw.hex(), event=event,
                sha256=hashlib.sha256(raw).hexdigest(), bytes=256)


def history_proof(writer, restart, before_marker, after_marker, diag_build, check_build, writer_boot):
    writer, writer_transport = normalize_stdout(writer)
    restart, restart_transport = normalize_stdout(restart)
    # Both markers are emitted by the bound checker, which remains alive until
    # its original event has drained and been read back through Ring3 HISTORY.
    old = normal.history_record(writer, before_marker, check_build, writer_boot)
    require([line for line in writer.splitlines() if re.match(r'ADMIN_HISTORY_BEFORE_OK(?:\s|$)', line)]
            == ['ADMIN_HISTORY_BEFORE_OK'], 'history before fixture did not complete exactly once')
    writer_bounds = lines(writer, 'ADMIN_HISTORY_BOUNDS')
    require([item.get('stage') for item in writer_bounds] == ['before', 'after', 'appended'], 'history writer phase order mismatch')
    before, after, appended = map(bounds_row, writer_bounds)
    restored_row = one(restart, 'ADMIN_HISTORY_BOUNDS')
    require(restored_row.get('stage') == 'restart', 'restart bounds phase mismatch')
    restored = bounds_row(restored_row)
    cleared = re.findall(r'^history_clear_generation=([1-9][0-9]*) previous_generation=([0-9]+) through=([0-9]+)$', writer, re.M)
    require(len(cleared) == 1, 'actual diag-admin clear result is missing/duplicate')
    new_generation, previous_generation, through = map(int, cleared[0])
    require(previous_generation == before['generation'] and through >= before['latest'] >= old['sequence'] > 0
            and new_generation == previous_generation + 1, 'clear endpoint/generation does not follow the prior bounds snapshot')
    # The CLI queries its own fixed bounds once. Task lifecycle records can
    # drain before that query and before the independent after process runs.
    require(after['floor'] == through + 1 and after['latest'] >= through
            and after['generation'] == new_generation, 'logical clear floor/generation does not match its committed endpoint')
    charge = one(writer, 'ADMIN_CLEAR_CHARGE')
    status_before, status_after = frame(charge['before_hex'], 12), frame(charge['after_hex'], 12)
    owner = dict(zip(('namespace', 'slot', 'generation', 'pid', 'tid'), status_before[2:7]))
    require(status_before[2:7] == status_after[2:7]
            and all(owner[name] for name in ('namespace', 'generation', 'pid', 'tid'))
            and owner['slot'] <= 2**32-1 and owner['generation'] <= 2**32-1
            and not any(status_before[9:]) and not any(status_after[9:])
            and status_before[8] <= status_before[7] and status_after[8] <= status_after[7],
            'clear charge self frame identity/reserved/counter mismatch')
    require(status_after[7] - status_before[7] == status_after[8] - status_before[8] == 768
            and [integer(charge, name) for name in ('admitted_delta', 'actual_delta', 'status_self', 'clear')]
            == [768, 768, 256, 512] and charge.get('scope') == 'caller-TaskKey', 'clear charge must be exactly 512 after STATUS self-cost, not a lower bound')
    require(integer(charge, 'generation') == new_generation + 1 and integer(charge, 'through') == through, 'charge control changed clear endpoint/generation')
    require(appended['floor'] == after['floor'] and appended['generation'] == new_generation + 1
            and appended['latest'] > after['latest'], 'post-clear append did not advance the retained sequence')
    require(restored['floor'] == appended['floor'] and restored['generation'] == appended['generation']
            and restored['latest'] >= appended['latest'], 'clear floor/generation/high-water did not survive same-medium restart')
    for stdout in (writer, restart):
        stale = one(stdout, 'ADMIN_HISTORY_OLD_STALE')
        require(integer(stale, 'sequence') == through and integer(stale, 'errno') == 116, 'old cleared sequence must remain ESTALE')
        done = one(stdout, 'ADMIN_HISTORY_OK')
        require(integer(done, 'floor') == appended['floor'] and integer(done, 'generation') == appended['generation'], 'history completion metadata mismatch')
    require(one(writer, 'ADMIN_HISTORY_OK')['stage'] == 'after' and one(restart, 'ADMIN_HISTORY_OK')['stage'] == 'restart', 'history completion stage mismatch')
    written = history_event(writer, after_marker, check_build, writer_boot)
    # The real admin checker is one thread: its process I/O budget owner and
    # current execution identity coincide. The general ABI states the two
    # roles separately for multithreaded callers.
    require(written['event']['identity'] == owner, 'clear charge owner differs from the real writer identity')
    recovered = history_event(restart, after_marker, check_build, writer_boot)
    require(written == recovered and written['sequence'] > through and written['sequence'] <= appended['latest'], 'new persisted event must retain all 256 bytes and disk sequence')
    return dict(old=old, written=written, recovered=recovered, before=before, cleared=after, appended=appended,
                restored=restored, through=through, clear_charge=512, status_self=256, charge_scope='caller-TaskKey', charge_owner=owner,
                transport=dict(writer=self_bound_transport(
                    [item for item in writer_transport if
                     item['label'] in HISTORY_TRANSPORT_LABELS], writer,
                    owner['pid']), restart=[
                    item for item in restart_transport if
                    item['label'] in HISTORY_TRANSPORT_LABELS]))


def verified_artifact(row, root):
    require(isinstance(row, dict) and isinstance(row.get('path'), str), 'admin artifact row missing')
    name = row['path']
    path = Path(name)
    require(name and not path.is_absolute() and '..' not in path.parts and ':' not in name and chr(92) not in name, 'admin artifact path escapes workspace')
    path = (root / path).resolve()
    require(path.is_relative_to(root.resolve()) and path.is_file(), 'admin artifact is unavailable')
    data = d.read_bounded(path)
    require(type(row.get('bytes')) is int and len(data) == row['bytes'] and hashlib.sha256(data).hexdigest() == row.get('sha256'), 'admin artifact checksum mismatch')
    return path, data


def image_build(identity, name, root):
    selected = []
    for suffix in ('users/' + name, 'users/' + name + '.elf'):
        rows = [item for item in identity['artifacts'] if item.get('path', '').endswith('/' + suffix)]
        require(len(rows) == 1, 'missing/ambiguous production admin image: ' + suffix)
        selected.append(verified_artifact(rows[0], root)[1])
    return events.runtime_binding(*selected)


def commands(before, after, ticks):
    writer = ['/bin/diag-admin-check trace', '/bin/diag-admin stats --cpu 0 --hex', '/bin/diag-admin stats --cpu 1 --hex',
              '/bin/diag-admin snapshot --hex', '/bin/diag-admin-check history-write ' + before + ' ' + str(ticks),
              '/bin/diag-admin-check history-before',
              '/bin/diag-admin history clear', '/bin/diag-admin-check history-after ' + after + ' ' + str(ticks), 'exec /bin/linked']
    restart = ['/bin/diag-admin-check history-restart ' + after, 'exec /bin/linked']
    return writer, restart


def disk_proof(data, history, allowed_boots=None):
    exported = d.log_disk(data)
    require(d.import_json(json.loads(json.dumps(exported))) == data, 'physical disk export/import roundtrip')
    decoded = exported['decoded']
    require(not decoded['damaged'] and decoded['floor'] == history['appended']['floor']
            and decoded['clear_generation'] == history['appended']['generation'], 'physical disk clear ledger differs from Ring3')
    require(not any(row['sequence'] <= history['through'] for row in decoded['entries']), 'cleared history is still visible in disk decoder')
    physical = d.normal_log(data[64 * 512:192 * 512])
    require(not physical['damaged'], 'physical normal log contains CRC-damaged sectors')
    old, written = history['old'], history['written']
    allowed_boots = set(allowed_boots if allowed_boots is not None else (old['event']['boot'], written['event']['boot']))
    old_slot = (old['sequence'] - 1) % 128
    rows = [item for item in physical['entries'] if item['slot'] == old_slot]
    require(len(rows) == 1, 'cleared physical slot is missing without a newer committed replacement')
    row = rows[0]
    at = (64 + old_slot) * 512 + 64
    raw = data[at:at + 256]
    old_physical = dict(state='retained', sequence=old['sequence'], slot=old_slot, sha256=hashlib.sha256(raw).hexdigest())
    if row['sequence'] == old['sequence']:
        require(row['event'] == old['event'] and raw.hex() == old['hex'], 'retained cleared event differs from its original provenance/bytes')
    else:
        # Logical deletion does not promise that an active circular log keeps
        # deleted bytes indefinitely. A missing old sequence needs a positive,
        # fully decoded same-slot replacement; absence alone is never proof.
        require(row['sequence'] > old['sequence'] and row['sequence'] > history['through']
                and (row['sequence'] - old['sequence']) % 128 == 0
                and row['event']['boot'] in allowed_boots, 'cleared physical slot has no valid newer same-slot replacement')
        old_physical = dict(state='overwritten', sequence=old['sequence'], slot=old_slot,
                            replacement_sequence=row['sequence'], replacement_sha256=hashlib.sha256(raw).hexdigest())
    require(not any(item['sequence'] == old['sequence'] for item in decoded['entries']), 'cleared event remained logically visible')
    rows = [item for item in physical['entries'] if item['sequence'] == written['sequence']]
    require(len(rows) == 1 and rows[0]['event'] == written['event'], 'physical medium lost original event provenance')
    at = (64 + rows[0]['slot']) * 512 + 64
    require(data[at:at + 256].hex() == written['hex'], 'physical medium bytes differ from Ring3 export')
    require(any(item['sequence'] == written['sequence'] for item in decoded['entries']), 'written event is no longer logically visible')
    return dict(floor=decoded['floor'], generation=decoded['clear_generation'], latest=decoded['latest'],
                secure_erasure=False, old_physical=old_physical)


def primary_proof(writer, final, identity, root):
    require(len(writer) == len(final) == 16 * 1024 * 1024
            and writer[1024 * 1024:2 * 1024 * 1024] == final[1024 * 1024:2 * 1024 * 1024], 'original boot volume changed across restart')
    with tarfile.open(fileobj=io.BytesIO(final[1024 * 1024:2 * 1024 * 1024]), mode='r:') as archive:
        for name in ('diag', 'diag-admin', 'diag-admin-check'):
            member = archive.getmember('bin/' + name)
            require(member.isfile() and 0 < member.size <= 16 * 1024, 'production admin image boot-volume size')
            contents = archive.extractfile(member).read(16 * 1024 + 1)
            rows = [item for item in identity['artifacts'] if item['path'].endswith('/users/' + name)]
            require(len(rows) == 1 and contents == verified_artifact(rows[0], root)[1], 'actual primary boot volume used a different Ring3 image')
    return dict(bytes=len(final), boot_volume_unchanged=True, admin_images_bound=True)


def verify(receipt, root=ROOT, expected_source=None):
    """Strict public entry point; re-read raw capsules, manifest and both disks."""
    root = Path(root).resolve()
    require(isinstance(receipt, dict) and receipt.get('schema') == SCHEMA and receipt.get('status') == 'passed'
            and receipt.get('unverified') == [], 'admin receipt is not complete/passed')
    identity = receipt['reader_identity']
    require(identity.get('features') in ([], ['diagnostics-interactive']), 'admin proof uses a fault/control build')
    source = receipt['source']
    require(source == receipt['observed_source'] and identity['source']['files'] == source['files'], 'admin source changed during acceptance')
    if expected_source is not None:
        require(source['files'] == expected_source['files'], 'admin evidence source is stale')
    scenario_source = [item for item in source['files'] if item['path'] == 'tools/user_runtime/acceptance.py']
    require(len(scenario_source) == 1, 'original boot scenario source is missing')
    scenario_tree = ast.parse(verified_artifact(scenario_source[0], root)[1].decode('utf-8'))
    scenario_nodes = [node.value for node in scenario_tree.body if isinstance(node, ast.Assign)
                      and any(isinstance(target, ast.Name) and target.id == 'SCENARIOS' for target in node.targets)]
    require(len(scenario_nodes) == 1, 'original boot scenario authority is ambiguous')
    scenarios = ast.literal_eval(scenario_nodes[0])
    _, raw_manifest = verified_artifact(receipt['manifest'], root)
    require(json.loads(raw_manifest) == identity and len(identity['artifacts']) == len({item['path'] for item in identity['artifacts']}), 'admin immutable manifest differs from reader identity')
    for artifact in identity['artifacts']:
        verified_artifact(artifact, root)
    bindings = {name: image_build(identity, name, root) for name in ('diag', 'diag-admin', 'diag-admin-check')}
    require(bindings == receipt['bindings'] and receipt['build'] == identity['build'], 'admin producer runtime binding mismatch')
    before, after, ticks = receipt['before_marker'], receipt['after_marker'], receipt['drain_ticks']
    require(all(re.fullmatch(r'[a-zA-Z0-9-]{1,64}', marker) for marker in (before, after)) and before != after
            and type(ticks) is int and 1 <= ticks <= 4096, 'admin markers/drain interval invalid')
    expected_commands = commands(before, after, ticks)
    require(len(receipt['boots']) == 2, 'admin proof requires exactly two actual boots')
    boots = [json.loads(verified_artifact(row, root)[1]) for row in receipt['boots']]
    for boot, expected in zip(boots, expected_commands):
        require(boot.get('exit_code') == 33 and boot.get('build') == identity['build']
                and boot.get('source') == identity['source'] == boot.get('observed_source')
                and boot.get('development_only') is False and boot.get('uart_commands') == expected, 'raw admin boot result/identity/commands mismatch')
        require('ADMIN_CHECK_FAIL' not in boot['stdout'] and 'diag error=' not in boot['stdout'] and 'diag-admin error=' not in boot['stdout'], 'admin raw boot contains a command failure')
        require(('DIAG_INTERACTIVE_EXIT' if identity['features'] else 'USER_ACCEPTANCE_OK') in boot['stdout'], 'original hardware boot acceptance summary missing')
        require(not re.search(r'^FAIL(?:\s|$)', boot['stdout'], re.M), 'original hardware boot scenario failed')
        if not identity['features']:
            require(re.findall(r'^PASS (\S+)', boot['stdout'], re.M) == scenarios, 'original hardware boot scenarios missing/duplicated/reordered')
        require(isinstance(boot.get('command'), list) and '-kernel' in boot['command'], 'actual QEMU command capsule is missing')
        command = boot['command']
        require(Path(command[0]).name.lower() in ('qemu-system-x86_64.exe', 'qemu-system-x86_64'), 'actual boot executable is not QEMU x86-64')
        for option, value in (('-machine', 'pc'), ('-accel', 'tcg'), ('-cpu', 'max'), ('-smp', '2'), ('-m', '20M')):
            require(option in command and command[command.index(option) + 1] == value, 'actual admin QEMU topology mismatch: ' + option)
    writer_boot, _ = normal.boot_identity(boots[0]['stdout'])
    restart_boot, recovered_high_water = normal.boot_identity(boots[1]['stdout'])
    require(restart_boot > writer_boot > 0, 'actual persistent boot generation did not advance')
    trace = trace_proof(boots[0]['stdout'], bindings['diag-admin-check'], writer_boot)
    metadata = public_metadata(boots[0]['stdout'])
    history = history_proof(boots[0]['stdout'], boots[1]['stdout'], before, after, bindings['diag'], bindings['diag-admin-check'], writer_boot)
    require(recovered_high_water >= history['written']['sequence'], 'restart did not recover post-clear high-water')
    require(receipt['trace'] == trace and receipt['metadata'] == metadata and receipt['history'] == history, 'admin derived proof differs from raw boot capsules')
    medium_path, final_bytes = verified_artifact(receipt['medium'], root)
    _, writer_bytes = verified_artifact(receipt['writer_medium'], root)
    primary_path, primary_final = verified_artifact(receipt['primary_medium'], root)
    _, primary_writer = verified_artifact(receipt['writer_primary_medium'], root)
    for boot, medium_row in zip(boots, (receipt['writer_medium'], receipt['medium'])):
        require(boot.get('disk') == dict(path=receipt['medium']['path'], sha256=medium_row['sha256']), 'actual boot medium identity mismatch')
        require('file=' + str(medium_path) + ',format=raw,if=none,id=diag,cache=writeback' in boot['command']
                and 'ide-hd,drive=diag,bus=ide.1,unit=0,serial=ELARA-DIAG-01' in boot['command'], 'actual boot did not attach the same secondary medium')
        require('file=' + str(primary_path) + ',format=raw,if=ide,index=0,cache=writeback' in boot['command'], 'actual boot did not attach the same primary medium')
        kernel = root / next(item['path'] for item in identity['artifacts'] if item['path'].endswith('/kernel.bin'))
        require(boot['command'][boot['command'].index('-kernel') + 1] == str(kernel), 'actual boot kernel path differs from manifest')
    disk_results = [disk_proof(writer_bytes, history, [writer_boot]),
                    disk_proof(final_bytes, history, [writer_boot, restart_boot])]
    require(disk_results[1]['latest'] >= disk_results[0]['latest'], 'restart disk high-water moved backwards')
    primary = primary_proof(primary_writer, primary_final, identity, root)
    require('DATA_CREATED' in boots[0]['stdout'] and 'DATA_RETAINED' in boots[1]['stdout']
            and 'DATA_CREATED' not in boots[1]['stdout'], 'original Ring3 data-volume persistence markers mismatch')
    return dict(schema=SCHEMA, status='passed', build=identity['build'], trace=trace, metadata=metadata, history=history,
                boot_ids=[writer_boot, restart_boot], disk=disk_results, primary=primary, VMstarts=2, unverified=[])


def run(name, destination, drain_ticks):
    a, report = module('acceptance'), module('report')
    destination = destination.resolve()
    require(destination.is_relative_to(OUT.resolve()) and not destination.exists(), 'choose a fresh proof directory under target/diagnostics')
    identity_path = a.OUT / name / 'identity.json'
    identity = json.loads(identity_path.read_text(encoding='utf-8'))
    source, snapshot = report.source(), a.a.snapshot()
    require(identity['source'] == snapshot and source['files'] == snapshot['files'], 'admin reader source is stale; build frozen inputs')
    bindings = {app: image_build(identity, app, ROOT) for app in ('diag', 'diag-admin', 'diag-admin-check')}
    destination.mkdir(parents=True)
    store = destination / 'same-medium.raw'
    kernel = a.OUT / name / 'kernel.bin'
    primary = a.OUT / name / ('primary-' + a.digest(kernel)[:16] + '.raw')
    require(not primary.exists(), 'admin proof requires an unbooted reader primary; build a fresh reader name')
    before, after = 'admin-before-' + secrets.token_hex(12), 'admin-after-' + secrets.token_hex(12)
    receipt = dict(schema=SCHEMA, status='incomplete', source=source, reader_identity=identity,
                   build=identity['build'], bindings=bindings, manifest=report.row(identity_path), before_marker=before,
                   after_marker=after, drain_ticks=drain_ticks, boots=[], unverified=['two actual boots have not completed'])
    try:
        writer_commands, restart_commands = commands(before, after, drain_ticks)
        writer = a.run(name, commands=writer_commands, store=store)
        writer_path = destination / 'writer-boot.json'
        report.save(writer_path, writer)
        receipt['boots'].append(report.row(writer_path))
        writer_medium = destination / 'writer-committed.raw'
        shutil.copyfile(store, writer_medium)
        require(a.digest(writer_medium) == writer['disk']['sha256'], 'writer medium changed before immutable copy')
        receipt['writer_medium'] = report.row(writer_medium)
        writer_primary = destination / 'writer-primary.raw'
        shutil.copyfile(primary, writer_primary)
        receipt['writer_primary_medium'] = report.row(writer_primary)
        restart = a.run(name, commands=restart_commands, store=store)
        restart_path = destination / 'restart-boot.json'
        report.save(restart_path, restart)
        receipt['boots'].append(report.row(restart_path))
        writer_boot, _ = normal.boot_identity(writer['stdout'])
        receipt.update(trace=trace_proof(writer['stdout'], bindings['diag-admin-check'], writer_boot), metadata=public_metadata(writer['stdout']),
                       history=history_proof(writer['stdout'], restart['stdout'], before, after, bindings['diag'], bindings['diag-admin-check'], writer_boot),
                       medium=report.row(store), primary_medium=report.row(primary), observed_source=report.source(), status='passed', unverified=[])
        verify(receipt, expected_source=source)
        path = destination / 'receipt.json'
        report.save(path, receipt)
        require(json.loads(path.read_text(encoding='utf-8')) == receipt, 'admin receipt JSON roundtrip')
        print('DIAGNOSTICS_ADMIN_ACCEPTANCE_OK', path, flush=True)
        return 0
    except Exception as error:
        receipt.update(status='failed', observed_source=report.source(), error=str(error))
        report.save(destination / 'failure.json', receipt)
        raise


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('phase', nargs='?', choices=['build', 'run', 'all'])
    parser.add_argument('--name', default='admin-reader')
    parser.add_argument('--output', type=Path, default=OUT / 'admin-acceptance' / ('run-' + str(time.time_ns())))
    parser.add_argument('--drain-ticks', type=int, default=96)
    parser.add_argument('--verify', type=Path)
    args = parser.parse_args(argv)
    if args.verify:
        require(args.phase is None, '--verify is an offline phase of its own')
        result = verify(json.loads(d.read_bounded(args.verify)), expected_source=module('report').source())
        print(json.dumps(result, ensure_ascii=False, sort_keys=True), flush=True)
        return 0
    require(args.phase is not None and re.fullmatch(r'[a-z0-9-]{1,64}', args.name) is not None, 'a phase and valid reader name are required')
    require(1 <= args.drain_ticks <= 4096, 'drain interval is out of bounds')
    if args.phase in ('build', 'all'):
        a = module('acceptance')
        require(not (a.OUT / args.name).exists(), 'preserve the existing build; choose a fresh name')
        a.build(args.name)
    return run(args.name, args.output, args.drain_ticks) if args.phase != 'build' else 0


if __name__ == '__main__':
    raise SystemExit(main())
