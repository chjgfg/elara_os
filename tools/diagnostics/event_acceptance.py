"""Real Ring3 producer coverage, distinct from synthetic decoder fixtures.

Each class uses its own filtered, cleared window and frozen two-CPU export.
Device coverage here is the authorized UART handle, not a DMA/device-driver test.
The original Exception hook has no clock; its absence remains explicit.
"""
from __future__ import annotations
import importlib.util
import json
from pathlib import Path
import re
import struct
import sys
import time

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[2]
SPEC = importlib.util.spec_from_file_location('events_sampling_helpers', Path(__file__).with_name('sampling_acceptance.py'))
s = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(s)
TRANSPORT_SPEC = importlib.util.spec_from_file_location('events_transport_helpers', Path(__file__).with_name('transport.py'))
transport = importlib.util.module_from_spec(TRANSPORT_SPEC)
TRANSPORT_SPEC.loader.exec_module(transport)
d = s.d
require, sha, row, checked = s.require, s.sha, s.row, s.checked
SCHEMA = 'elara.diagnostics.production-events.v1'
MARKER = 'DIAG_CHECK_EVENTS_OK kinds=11 first=2 last=12 source=real_workload device=uart irq=timer exception_clock=unavailable'
KIND_NAMES = {2: 'Task', 3: 'Schedule', 4: 'Syscall', 5: 'Exception', 6: 'Memory',
              7: 'Device', 8: 'IRQ', 9: 'IPC', 10: 'File', 11: 'Authorization', 12: 'UserLog'}
EXPECTED_IDS = {2: 3, 3: 1, 4: 10, 5: 6, 6: 5, 7: 23, 8: 32, 9: 38, 10: 11, 11: 1, 12: 1}
SCOPE = 'per-kind filtered real Ring3 workload; UART device and timer IRQ only; Boot is a separate crash-capsule gate'
SYSCALL_DURATION_SCOPE = ('synchronous Runtime.syscall after Guard acquisition; '
                          'excludes pre-Guard queueing and blocked/off-CPU wait')
SYNC_IO_DURATION_SCOPE = ('synchronous transfer progress after admission; '
                          'excludes queueing, user copy and blocked/off-CPU wait')
SYSCALL_CLOCK_BASE, SYSCALL_FLAGS_ALL = 0x200, 127
SYSCALL_MISSING_UNCOUNTED, SYSCALL_TIMING_HARDWARE_TSC = 32, 1 << 17
SELF_ROW = r'production_self_pid=([0-9]+) self_tid=([0-9]+) self_hex=([0-9a-f]{512})'
KIND_ROW = (r'production_kind=([0-9]+) coverage_hex=([0-9a-f]{512}) subject_hex=([0-9a-f]{512})'
            r' session=([0-9]+) expected_id=([0-9]+) expected_value=([0-9]+) workload_result=([0-9]+)')
WORKLOAD_ROW = r'production_syscall_cpus=3 parent=([0-9]+) child=([0-9]+) bound=64'
METRIC_ROW = r'production_metric=([0-9]+) cpu=([0-9]+) stats_hex=([0-9a-f]{512})'
TRANSPORT_ROWS = [('production_self_pid', SELF_ROW), ('production_kind', KIND_ROW),
                  ('production_syscall_cpus', WORKLOAD_ROW), ('production_metric', METRIC_ROW),
                  ('DIAG_CHECK_EVENTS_OK', re.escape(MARKER))]


def control(raw, kind):
    require(len(raw) == 256 and raw[:8] == b'ELDS0001', 'production control frame magic/length')
    require(d.crc32c(raw[:252]) == d.word(raw, 252, 'I'), 'production control checksum')
    require(d.word(raw, 8) == kind and not any(raw[248:252]), 'production control kind/reserved')
    return [d.word(raw, 8 + index * 8) for index in range(30)]


def subject(raw):
    values = control(raw, 9)
    require(0 < values[1] <= 64 and values[2] > 0 and 0 <= values[3] < 2**32
            and 0 < values[4] < 2**32 and values[5] > 0 and values[6] > 0, 'production subject identity unavailable')
    return dict(namespace=values[2], slot=values[3], generation=values[4], pid=values[5], tid=values[6])


def runtime_binding(runtime, elf):
    """Prove the symbol ELF strips to the exact authorized running image."""
    require(len(elf) >= 64 and elf[:6] == b'\x7fELF\x02\x01', 'production ELF64 identity')
    at, count = d.word(elf, 32), d.word(elf, 56, 'H')
    require(d.word(elf, 54, 'H') == 56 and 0 < count <= 128 and at + 56 * count <= len(elf),
            'production ELF program headers')
    segments = [struct.unpack_from('<IIQQQQQQ', elf, at + 56 * index) for index in range(count)]
    end = max([64, at + 56 * count] + [segment[2] + segment[5] for segment in segments if segment[0]])
    require(end <= len(elf) and end <= 16 * 1024, 'production original ELF capacity')
    stripped = bytearray(elf[:end])
    struct.pack_into('<Q', stripped, 40, 0)
    struct.pack_into('<HHH', stripped, 58, 0, 0, 0)
    require(bytes(stripped) == runtime, 'production runtime differs from symbol ELF')
    return sha(runtime)


def analyze(stdout, runtime, elf, kernel_build):
    require(isinstance(stdout, str) and len(stdout) <= d.MAX_INPUT, 'production stdout capacity')
    stdout, transport_interleaving = transport.demultiplex_foreground(stdout, TRANSPORT_ROWS)
    require(re.fullmatch(r'[0-9a-f]{64}', kernel_build) is not None, 'production kernel build')
    build = runtime_binding(runtime, elf)
    symbols = [(address + 0x40000000, extent) for address, extent, name in d.elf_symbols(elf)
               if name == 'production_fault']
    require(len(symbols) == 1, 'exact production_fault symbol missing/ambiguous')
    self_rows = re.findall('^' + SELF_ROW + '$', stdout, re.M)
    require(len(self_rows) == 1 and stdout.count('production_self_pid=') == 1, 'production self identity row missing/malformed')
    pid, tid, self_hex = self_rows[0]
    own = subject(bytes.fromhex(self_hex))
    require(own['pid'] == int(pid) and own['tid'] == int(tid), 'production self syscall/snapshot identity mismatch')
    require(all(frame['pid'] == own['pid'] for frame in transport_interleaving),
            'production transport foreground PID differs from self')
    for frame in transport_interleaving:
        frame['binding'] = 'same-self-pid'
    parsed = re.findall('^' + KIND_ROW + '$', stdout, re.M)
    require(len(parsed) == stdout.count('production_kind=') == 11, 'production coverage missing, truncated or duplicate')
    require([int(item[0]) for item in parsed] == list(KIND_NAMES), 'production event classes missing, duplicated or reordered')
    require(stdout.splitlines().count(MARKER) == 1, 'production workload summary missing/duplicate')
    events, records, sessions = [], [], []
    for kind_text, event_hex, subject_hex, session_text, id_text, value_text, result_text in parsed:
        kind, session, expected_id, value, result = map(int, [kind_text, session_text, id_text, value_text, result_text])
        require(all(0 <= number < 2**64 for number in (session, value, result)) and session > 0, 'production metadata bounds')
        raw = bytes.fromhex(event_hex)
        event = d.event(raw)
        actual_subject = subject(bytes.fromhex(subject_hex))
        require(event['kind'] == kind and event['event_id'] == expected_id == EXPECTED_IDS[kind], 'production event kind/id mismatch')
        require(event['cpu'] in (0, 1) and event['boot'] > 0 and event['sequence'] > 0 and event['generation'] > 0,
                'production event CPU/boot/generation missing')
        require(event['session'] == session and event['source'] == (1 if kind == 12 else 0), 'production event session/source mismatch')
        require(event['build'] == (kernel_build if kind == 8 else build), 'production event build identity mismatch')
        require(event['module'] == (0 if kind in (5, 8) else 1), 'production event module mismatch')
        require(event['severity'] == (4 if kind == 5 else 3 if kind == 11 else 2), 'production event severity mismatch')
        require(event['flags'] == (96 | (event['flags'] & 1) if kind == 8 else 113 if kind == 5 else 97),
                'production raw provenance flags mismatch')
        if kind in (2, 5):
            require(actual_subject['namespace'] == own['namespace'] and actual_subject['pid'] != own['pid'],
                    'production child identity is not a distinct child in the same Runtime')
        else:
            require(actual_subject == own, 'production workload belongs to another task')
        if kind == 8 and not event['flags'] & 1:
            require(not any(event['identity'].values()), 'unavailable IRQ identity contains invented task data')
        else:
            require(event['identity'] == actual_subject, 'production event identity differs from actual subject snapshot')
        clock = event['clock']
        if kind == 5:
            require(clock == dict(domain=0, ticks=0, flags=0), 'Exception clock must remain explicitly unavailable')
            clock_status = 'unavailable: original Exception hook supplies no clock'
        elif kind == 8:
            require(clock['flags'] == 1 and clock['domain'] == 0x100 + event['cpu'] and clock['ticks'] > 0,
                    'production timer IRQ clock mismatch')
            clock_status = 'captured per-CPU TSC; not cross-CPU comparable'
        else:
            require(clock['flags'] == 3 and clock['domain'] == own['namespace'], 'production Runtime clock mismatch')
            clock_status = 'captured Runtime scheduler clock'
        values = event['values']
        if kind == 2:
            require(value == own['pid'] and result == 23 and values == [own['pid'], 0, 0, 0], 'production fork parent/result mismatch')
        elif kind == 3:
            require(value == result == 0 and values == [event['cpu'], own['tid'], 0, 0], 'production schedule CPU/TID mismatch')
        elif kind == 4:
            require(value == result == own['pid'] and values == [own['pid'], 0, 0, 0], 'production getpid result mismatch')
        elif kind == 5:
            start, extent = symbols[0]
            require(value == 0 and result == 0x100000006 and start <= values[0] < start + extent
                    and values[1] == values[0] and values[2] == 0 and values[3] > 0,
                    'production UD2 RIP/vector/wait result mismatch')
        elif kind == 6:
            require(0x40000000 <= value < 0x407fb000 and value % 4096 == 0 and result == value
                    and values == [value, 0, 0, 0], 'production map result mismatch')
        elif kind == 7:
            require(value == result == 1 and values == [1, 0, 0, 0], 'production UART write result mismatch')
        elif kind == 8:
            require(value == result == 0 and values[0] == 32 and values[1] in (0, 3)
                    and 0 <= values[2] <= 16 and values[3] & ~1023 == 0 and (values[2] > 0 or values[3] != 0),
                    'production timer IRQ vector/ring mismatch')
        elif kind == 9:
            require(value == result == 0 and values == [0, 0, 0, 0], 'production pipe result mismatch')
        elif kind == 10:
            require(0 < value < 2**63 and result == 1 and values == [value, 0, 0, 0], 'production file open/read result mismatch')
        elif kind == 11:
            require(value == 7 and result == 2**64 - 13 and values == [7, 0, 0, 0], 'production authorization denial mismatch')
        elif kind == 12:
            require(value == 0 and result == 17 and values == [0, 0, 0, 0] and event['text'] == 'production-events',
                    'production user log content/result mismatch')
        events.append(raw)
        sessions.append(session)
        records.append(dict(kind=kind, name=KIND_NAMES[kind], event=event, subject=actual_subject,
                            workload_result=result, clock_status=clock_status))
    require(sessions == sorted(set(sessions)), 'production filter sessions are not distinct increasing windows')
    require(len({record['event']['boot'] for record in records}) == 1, 'production records span different boots')
    workload = re.findall('^' + WORKLOAD_ROW + '$', stdout, re.M)
    require(len(workload) == stdout.count('production_syscall_cpus=') == 1
            and all(int(mask) in (1, 2, 3) for mask in workload[0])
            and int(workload[0][0]) | int(workload[0][1]) == 3,
            'production syscall workload did not cover both CPUs')
    syscall_workload = dict(cpus=3, parent_cpus=int(workload[0][0]), child_cpus=int(workload[0][1]), bound=64)
    metrics = re.findall('^' + METRIC_ROW + '$', stdout, re.M)
    require(len(metrics) == stdout.count('production_metric=') == 6
            and [(int(cpu), int(metric)) for metric, cpu, _ in metrics] == [(0, 3), (0, 2), (0, 12), (1, 3), (1, 2), (1, 12)],
            'production syscall/error stats missing or malformed')
    counters = []
    for metric, cpu, raw_hex in metrics:
        metric, cpu = int(metric), int(cpu)
        raw = bytes.fromhex(raw_hex)
        values = control(raw, 7)
        require(values[1] == metric and values[2] == SYSCALL_CLOCK_BASE + cpu and values[3] > 0
                and values[4] > 0 and 0 < values[5] <= values[6] <= values[4] and values[8] == 0
                and sum(values[9:25]) == values[3] and values[25:28] == [cpu, 0, 0]
                and values[29] & ~SYSCALL_FLAGS_ALL == SYSCALL_TIMING_HARDWARE_TSC
                and (values[28] == 0 or values[29] & SYSCALL_FLAGS_ALL != 0)
                and values[5] * values[3] <= values[4] <= values[6] * values[3],
                'production stats are zero, exhausted or inconsistent')
        if metric == 2:
            error = counters[-1]
            require(error['count'] <= values[3] and error['total'] <= values[4]
                    and all(error_bucket <= all_bucket for error_bucket, all_bucket in zip(error['buckets'], values[9:25])),
                    'production error stats are not a subset of later all stats')
        counters.append(dict(metric=metric, cpu=cpu, domain=values[2], count=values[3], total=values[4],
                             minimum=values[5], maximum=values[6], buckets=values[9:25],
                             clock_source='hardware-tsc', duration_scope=SYNC_IO_DURATION_SCOPE if metric == 12 else SYSCALL_DURATION_SCOPE,
                             missing=values[28], flags=values[29],
                             missing_is_lower_bound=bool(values[29] & SYSCALL_MISSING_UNCOUNTED),
                             measurement='measured-with-missing' if values[28] or values[29] & SYSCALL_FLAGS_ALL else 'measured'))
    raw = b''.join(events)
    exported = d.decode(raw, 'events')
    require(d.import_json(json.loads(json.dumps(exported))) == raw, 'production JSON/binary roundtrip')
    return dict(schema=SCHEMA, status='passed', scope=SCOPE, event_count=11, kinds=list(KIND_NAMES),
                self=own, diag_check_build=build, kernel_build=kernel_build, events=records, metrics=counters,
                exception_clock='unavailable', device_scope='authorized UART handle write, not DMA',
                syscall_duration_scope=SYSCALL_DURATION_SCOPE, syscall_workload=syscall_workload,
                sync_io_duration_scope=SYNC_IO_DURATION_SCOPE, transport_interleaving=transport_interleaving, export=exported)


def summary(result):
    return {key: result[key] for key in ('schema', 'status', 'scope', 'event_count', 'kinds', 'diag_check_build',
                                       'kernel_build', 'exception_clock', 'device_scope', 'syscall_duration_scope',
                                        'syscall_workload', 'sync_io_duration_scope', 'transport_interleaving')}


def capture_events(output, boot, identity, root=ROOT):
    root, output = Path(root).resolve(), Path(output).resolve()
    require('/bin/diag-check events' in boot.get('uart_commands', []), 'actual production workload command missing')
    require(output.is_relative_to((root / 'target/diagnostics').resolve()), 'production output location')
    directory = output / ('production-events-' + str(time.time_ns()))
    directory.mkdir()
    runtime, elf = d.read_bounded(output / 'users/diag-check'), d.read_bounded(output / 'users/diag-check.elf')
    result = analyze(boot['stdout'], runtime, elf, identity['build'])
    payloads = [('runtime', 'diag-check.runtime', runtime), ('elf', 'diag-check.elf', elf),
                ('raw', 'events.bin', bytes.fromhex(result['export']['raw_hex']))]
    artifacts = {}
    for label, name, payload in payloads:
        path = directory / name
        path.write_bytes(payload)
        artifacts[label] = row(path, root)
    for label, name, payload in [('export', 'events.json', result['export']), ('analysis', 'analysis.json', result)]:
        path = directory / name
        s.write_json(path, payload)
        artifacts[label] = row(path, root)
    receipt = dict(schema=SCHEMA, build=identity['build'], stdout_sha256=sha(boot['stdout'].encode()),
                   files=artifacts, result=summary(result))
    path = directory / 'receipt.json'
    s.write_json(path, receipt)
    artifact = row(path, root)
    evidence = dict(summary(result), artifact=artifact, artifacts=[artifact, *artifacts.values()])
    verify_events(dict(boot, production_events=evidence), root)
    return evidence


def verify_events(boot, root=ROOT):
    root = Path(root).resolve()
    require('/bin/diag-check events' in boot.get('uart_commands', []), 'actual production workload command missing')
    evidence = boot.get('production_events')
    require(isinstance(evidence, dict), 'production event proof missing')
    receipt = json.loads(d.read_bounded(checked(evidence.get('artifact'), root), 1024 * 1024))
    require(receipt.get('schema') == SCHEMA and receipt.get('build') == boot.get('build'), 'production boot/build mismatch')
    require(receipt.get('stdout_sha256') == sha(boot['stdout'].encode()), 'production stdout identity mismatch')
    files = receipt['files']
    require(set(files) == {'runtime', 'elf', 'raw', 'export', 'analysis'}, 'production artifact set incomplete')
    loaded = {name: d.read_bounded(checked(item, root), d.MAX_INPUT * 3) for name, item in files.items()}
    result = analyze(boot['stdout'], loaded['runtime'], loaded['elf'], boot['build'])
    exported = json.loads(loaded['export'])
    require(d.import_json(exported) == loaded['raw'] == bytes.fromhex(result['export']['raw_hex'])
            and exported == result['export'], 'production saved wire/export roundtrip mismatch')
    require(json.loads(loaded['analysis']) == result and receipt.get('result') == summary(result),
            'production saved semantics differ from independent readback')
    require(evidence == dict(summary(result), artifact=evidence['artifact'], artifacts=[evidence['artifact'], *files.values()]),
            'production summary differs from independent readback')
    return summary(result)

