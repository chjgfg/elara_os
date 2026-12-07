"""Synthetic admin proof controls only; no fixture below is VM evidence.

The complete public verifier is exercised with file-bound boot capsules, ELF
images, clear ledgers and original 256-byte events. No test starts a VM, touches
a device or changes Windows configuration. All generated files remain under a
unique target/diagnostics directory.
"""
from __future__ import annotations

import copy
import hashlib
import importlib.util
import io
import json
from pathlib import Path
import re
import struct
import sys
import tarfile
import time
import unittest
from unittest.mock import patch
import zlib

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[2]
SPEC = importlib.util.spec_from_file_location('tested_admin_acceptance', ROOT / 'tools/diagnostics/admin_acceptance.py')
a = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(a)
BEFORE = 'admin-before-synthetic-fixture'
AFTER = 'admin-after-synthetic-fixture'
SUBJECT = dict(namespace=9, slot=3, generation=4, pid=100, tid=101)
SESSION = 44


def put(data, offset, value, kind='Q'):
    struct.pack_into('<' + kind, data, offset, value)


def crc(data):
    put(data, 252, a.d.crc32c(data[:252]), 'I')
    return bytes(data)


def control(words):
    data = bytearray(256)
    data[:8] = b'ELDS0001'
    for index, value in words.items():
        put(data, index * 8, value)
    return crc(data)


def event(text, build, *, session=0, identity=SUBJECT, boot=7, sequence=1, cpu=0):
    data = bytearray(256)
    data[:4] = b'ELDE'
    struct.pack_into('<HHHBBI', data, 4, 1, 256, 12, 2, 1, 1)
    put(data, 16, 1, 'H')
    put(data, 18, cpu, 'H')
    put(data, 20, 97, 'I')
    for offset, value in [(24, boot), (32, session), (40, sequence), (48, 1), (56, 9), (64, 100),
                          (72, identity['namespace']), (80, identity['slot']), (84, identity['generation']),
                          (88, identity['pid']), (96, identity['tid'])]:
        put(data, offset, value, 'I' if offset in (80, 84) else 'Q')
    put(data, 104, 3, 'H')
    put(data, 106, len(text), 'H')
    data[144:144 + len(text)] = text.encode('ascii')
    data[208:240] = bytes.fromhex(build)
    return crc(data)


def machine(prefix, **fields):
    return prefix + ' ' + ' '.join(key + '=' + str(value) for key, value in fields.items())


def interrupted(stdout, prefix, pid, position=None):
    """Insert one actual-form Shell frame within one evidence row."""
    rows = stdout.splitlines(keepends=True)
    indices = [index for index, row in enumerate(rows)
               if row.startswith(prefix)]
    if len(indices) != 1:
        raise AssertionError('transport fixture needs exactly one row')
    index = indices[0]
    row = rows[index]
    position = len(row.rstrip('\n')) // 2 if position is None else position
    if not 0 < position <= len(row.rstrip('\n')):
        raise AssertionError('transport fixture must precede the original LF')
    rows[index] = (row[:position] + 'foreground=' + str(pid) + '\n' +
                   row[position:])
    return ''.join(rows)


def snapshot():
    words = {1: 9, 2: 1, 3: 9, 4: 3, 5: 4, 6: 100, 7: 101, 8: 1,
             20: 100, 21: 100, 22: 3, 23: 0}
    return control(words)


def summary():
    return control({1: 8, 2: 100, 3: 3, 4: 3, 15: 100, 16: 3, 17: 1})


def trace_status(active):
    return control({1: 5, 2: active, 3: SESSION, 4: 9, 5: 90, 6: 91, 7: 2048, 8: 65535,
                    9: 65535, 10: 0 if active else 2, 11: 0 if active else 1,
                    12: 0 if active else 1, 15: 1, 16: 9, 17: 3, 18: 4, 19: 100, 20: 101})


def irq(cpu):
    return control({1: 7, 2: 4, 3: 0x100 + cpu, 4: 7, 5: 21, 6: 1, 7: 8, 10: 7,
                    26: 0, 27: 2, 28: 1, 29: 0, 30: 0})


def bounds(stage, first, latest, floor, generation):
    raw = control({1: 11, 2: first, 3: latest, 4: 128, 5: floor, 6: generation})
    return machine('ADMIN_HISTORY_BOUNDS', stage=stage, first=first, latest=latest,
                   floor=floor, generation=generation, wire_hex=raw.hex())


def public_rows():
    rows = []
    for cpu in range(2):
        rows.append(machine('irq_cpu=' + str(cpu), domain=0x100 + cpu, count=7, total_ticks=21,
                            min_ticks=1, max_ticks=8, depth=0, max_depth=2, nested=1, missing=0,
                            flags=0, semantics='inclusive', wire_hex=irq(cpu).hex()))
    rows.append(machine('snapshot_summary=1', begin_tick=100, end_tick=100, consistency_flags=3,
                        missing=1, consistency='serialized-row,cross-row-nonatomic', wire_hex=summary().hex()))
    rows.append(machine('snapshot_row=1', namespace=9, slot=3, generation=4, pid=100, tid=101,
                        begin_tick=100, end_tick=100, consistency_flags=3, missing=0,
                        consistency='serialized-row,cross-row-nonatomic', wire_hex=snapshot().hex()))
    return rows


def trace_stdout(build):
    rows = [machine('ADMIN_TARGET_SUBJECT', pid=100, tid=101, summary_hex=summary().hex(), subject_hex=snapshot().hex()),
            machine('ADMIN_TARGET_CONTROLLER', starter=110, starter_status=0, session=SESSION,
                    active_hex=trace_status(1).hex(), stopped_hex=trace_status(0).hex()),
            machine('ADMIN_TARGET_EVENT', cpu=0, session=SESSION,
                    event_hex=event('admin-target-child-log', build, session=SESSION).hex())]
    rows += [machine('ADMIN_IRQ', cpu=cpu, wire_hex=irq(cpu).hex()) for cpu in range(2)]
    rows.append(machine('ADMIN_TARGET_OK', session=SESSION, child_status=23, child_events=1,
                        parent_events=0, starter_exit_preserved_active=1, target_exit_stopped=1))
    return '\n'.join(rows) + '\n'


def history_stdout(diag_build, check_build):
    old = event(BEFORE, check_build, identity=dict(SUBJECT, pid=80, tid=81), sequence=8)
    new = event(AFTER, check_build, identity=dict(SUBJECT, pid=90, tid=91), sequence=9)
    status_before = control({1: 12, 2: 9, 3: 3, 4: 4, 5: 90, 6: 91, 7: 10000, 8: 9000})
    status_after = control({1: 12, 2: 9, 3: 3, 4: 4, 5: 90, 6: 91, 7: 10768, 8: 9768})
    rows = ['disk_sequence=2 hex=' + old.hex() + ' kind=12 text=' + BEFORE,
            bounds('before', 1, 2, 1, 0), 'ADMIN_HISTORY_BEFORE_OK',
            'history_clear_generation=1 previous_generation=0 through=2', bounds('after', 3, 2, 3, 1),
            'ADMIN_HISTORY_OLD_STALE sequence=2 errno=116',
            machine('ADMIN_CLEAR_CHARGE', generation=2, through=2, before_hex=status_before.hex(),
                    after_hex=status_after.hex(), admitted_delta=768, actual_delta=768, status_self=256,
                    clear=512, scope='caller-TaskKey'), bounds('appended', 3, 3, 3, 2),
            machine('ADMIN_HISTORY_EVENT', sequence=3, event_hex=new.hex()),
            'ADMIN_HISTORY_OK stage=after floor=3 generation=2']
    restart = [bounds('restart', 3, 3, 3, 2), 'ADMIN_HISTORY_OLD_STALE sequence=2 errno=116',
               machine('ADMIN_HISTORY_EVENT', sequence=3, event_hex=new.hex()),
               'ADMIN_HISTORY_OK stage=restart floor=3 generation=2']
    return '\n'.join(rows) + '\n', '\n'.join(restart) + '\n', old, new


def interleaved_history_stdout(diag_build, check_build):
    """Independent command bounds may include later asynchronous Task records."""
    writer, restart, old, new = history_stdout(diag_build, check_build)
    replacements = [
        ('history_clear_generation=1 previous_generation=0 through=2',
         'history_clear_generation=1 previous_generation=0 through=3'),
        (bounds('after', 3, 2, 3, 1), bounds('after', 4, 4, 4, 1)),
        ('ADMIN_CLEAR_CHARGE generation=2 through=2', 'ADMIN_CLEAR_CHARGE generation=2 through=3'),
        (bounds('appended', 3, 3, 3, 2), bounds('appended', 4, 5, 4, 2)),
    ]
    for before, after in replacements:
        if writer.count(before) != 1:
            raise AssertionError('interleaved fixture mutation must select one writer field')
        writer = writer.replace(before, after, 1)
    restart = restart.replace(bounds('restart', 3, 3, 3, 2), bounds('restart', 4, 6, 4, 2), 1)
    def later(stdout):
        return (stdout.replace('ADMIN_HISTORY_OLD_STALE sequence=2', 'ADMIN_HISTORY_OLD_STALE sequence=3', 1)
                .replace('ADMIN_HISTORY_EVENT sequence=3', 'ADMIN_HISTORY_EVENT sequence=5', 1)
                .replace('floor=3 generation=2', 'floor=4 generation=2', 1))
    return later(writer), later(restart), old, new


def log_sector(sequence, event_wire, identity=17, boot=7):
    raw = bytearray(512)
    raw[:8] = b'ELDLOG01'
    for offset, value in ((8, 1), (16, identity), (24, sequence), (32, boot)):
        put(raw, offset, value)
    raw[64:320] = event_wire
    put(raw, 508, zlib.crc32(raw[:508]), 'I')
    return bytes(raw)


def medium(old, new):
    data = bytearray(1024 * 1024)
    for generation in (1, 2):
        raw = bytearray(512)
        raw[:8] = b'ELDCLR01'
        for offset, value in ((8, 1), (16, 17), (24, 29), (32, generation), (40, 3),
                              (48, 2), (56, 0xc1ea17ed5afecafe)):
            put(raw, offset, value)
        put(raw, 508, zlib.crc32(raw[:508]), 'I')
        at = (2 + (generation - 1) % 2) * 512
        data[at:at + 512] = raw
    for sequence, event_wire in ((2, old), (3, new)):
        at = (64 + (sequence - 1) % 128) * 512
        data[at:at + 512] = log_sector(sequence, event_wire)
    return bytes(data)


def overwritten_medium(old, new, replacement, *, sequence=130, slot=1, identity=17, boot=7):
    data = bytearray(medium(old, new))
    data[65 * 512:66 * 512] = bytes(512)
    at = (64 + slot) * 512
    data[at:at + 512] = log_sector(sequence, replacement, identity, boot)
    return bytes(data)


def primary(path, users, changed=None):
    archive_bytes = io.BytesIO()
    with tarfile.open(fileobj=archive_bytes, mode='w', format=tarfile.USTAR_FORMAT) as archive:
        for name in ('diag', 'diag-admin', 'diag-admin-check'):
            contents = (users / name).read_bytes()
            if changed == name:
                contents = contents[:-1] + bytes([contents[-1] ^ 1])
            member = tarfile.TarInfo('bin/' + name)
            member.size = len(contents)
            archive.addfile(member, io.BytesIO(contents))
    data = archive_bytes.getvalue()
    if len(data) > 1024 * 1024:
        raise AssertionError('synthetic boot volume exceeded its fixed partition')
    with path.open('wb') as output:
        output.truncate(16 * 1024 * 1024)
        output.seek(1024 * 1024)
        output.write(data)


def mutate_hex(stdout, prefix, name, offset, value, kind='Q', recompute=True):
    rows = stdout.splitlines()
    chosen = [index for index, line in enumerate(rows) if line.startswith(prefix + ' ')]
    if len(chosen) != 1:
        raise AssertionError('mutation must select one machine row')
    index = chosen[0]
    parsed = a.one(rows[index], prefix)
    original = parsed[name]
    raw = bytearray.fromhex(original)
    put(raw, offset, value, kind)
    changed = crc(raw) if recompute else bytes(raw)
    rows[index] = rows[index].replace(name + '=' + original, name + '=' + changed.hex(), 1)
    return '\n'.join(rows) + '\n'


class Fixture:
    """An in-workspace synthetic evidence tree, never a claimed actual boot."""
    def __init__(self, directory):
        self.root = directory.resolve()
        self.root.mkdir(parents=True, exist_ok=False)
        self.source_path = self.root / 'tools/user_runtime/acceptance.py'
        self.source_path.parent.mkdir(parents=True)
        self.source_path.write_text("SCENARIOS = ['fixture']\n", encoding='utf-8')
        self.source = {'files': [self.row(self.source_path)]}
        source_identity = dict(self.source, sha256=hashlib.sha256(json.dumps(self.source, sort_keys=True).encode()).hexdigest())
        self.output = self.root / 'target/diagnostics/reader'
        users = self.output / 'users'
        users.mkdir(parents=True)
        artifacts, self.bindings = [], {}
        for index, name in enumerate(('diag', 'diag-admin', 'diag-admin-check')):
            raw = bytearray(256)
            raw[:6] = b'\x7fELF\x02\x01'
            put(raw, 32, 64)
            struct.pack_into('<HH', raw, 54, 56, 1)
            struct.pack_into('<IIQQQQQQ', raw, 64, 1, 5, 0, 0, 0, 256, 256, 4096)
            raw[-1] = index + 1
            for suffix in ('', '.elf'):
                path = users / (name + suffix)
                path.write_bytes(raw)
                artifacts.append(self.row(path))
            self.bindings[name] = hashlib.sha256(raw).hexdigest()
        self.kernel = self.output / 'kernel.bin'
        self.kernel.write_bytes(b'synthetic-kernel-not-executed')
        artifacts.append(self.row(self.kernel))
        build = hashlib.sha256((source_identity['sha256'] + '').encode()).hexdigest()
        self.identity = dict(build=build, source=source_identity, features=[], artifacts=artifacts)
        self.manifest = self.output / 'identity.json'
        self.write_json(self.manifest, self.identity)
        evidence = self.root / 'target/diagnostics/evidence'
        evidence.mkdir()
        self.store, self.writer_store = evidence / 'same-medium.raw', evidence / 'writer-committed.raw'
        self.primary, self.writer_primary = evidence / 'same-primary.raw', evidence / 'writer-primary.raw'
        primary(self.primary, users)
        primary(self.writer_primary, users)
        history, restored, old, new = history_stdout(self.bindings['diag'], self.bindings['diag-admin-check'])
        self.old, self.new = old, new
        disk = medium(old, new)
        self.store.write_bytes(disk)
        self.writer_store.write_bytes(disk)
        writer_text = ('DIAG_STORAGE boot=7 recovery=Empty log_sequence=0 log_damaged=false sectors=2048\n'
                       'PASS fixture\nUSER_ACCEPTANCE_OK\nDATA_CREATED\n' + trace_stdout(self.bindings['diag-admin-check'])
                       + '\n'.join(public_rows()) + '\n' + history)
        restart_text = ('DIAG_STORAGE boot=8 recovery=Recovered log_sequence=3 log_damaged=false sectors=2048\n'
                        'PASS fixture\nUSER_ACCEPTANCE_OK\nDATA_RETAINED\n' + restored)
        expected = a.commands(BEFORE, AFTER, 96)
        self.boots = []
        self.boot_paths = [evidence / 'writer-boot.json', evidence / 'restart-boot.json']
        for index, stdout in enumerate((writer_text, restart_text)):
            boot = dict(source=source_identity, observed_source=source_identity, development_only=False, build=build,
                        command=['qemu-system-x86_64.exe', '-machine', 'pc', '-accel', 'tcg', '-cpu', 'max', '-smp', '2', '-m', '20M',
                                 '-drive', 'file=' + str(self.primary) + ',format=raw,if=ide,index=0,cache=writeback',
                                 '-drive', 'file=' + str(self.store) + ',format=raw,if=none,id=diag,cache=writeback',
                                 '-device', 'ide-hd,drive=diag,bus=ide.1,unit=0,serial=ELARA-DIAG-01', '-kernel', str(self.kernel)],
                        exit_code=33, seconds=0, stdout=stdout, uart_commands=expected[index],
                        disk=dict(path=self.store.relative_to(self.root).as_posix(), sha256=hashlib.sha256(disk).hexdigest()),
                        synthetic_fixture=True)
            self.boots.append(boot)
            self.write_json(self.boot_paths[index], boot)
        self.receipt = dict(schema=a.SCHEMA, status='passed', source=self.source, observed_source=self.source,
                            reader_identity=self.identity, build=build, bindings=self.bindings, manifest=self.row(self.manifest),
                            before_marker=BEFORE, after_marker=AFTER, drain_ticks=96,
                            boots=[self.row(path) for path in self.boot_paths], writer_medium=self.row(self.writer_store), medium=self.row(self.store),
                            primary_medium=self.row(self.primary), writer_primary_medium=self.row(self.writer_primary),
                            trace=a.trace_proof(writer_text, self.bindings['diag-admin-check'], 7), metadata=a.public_metadata(writer_text),
                            history=a.history_proof(writer_text, restart_text, BEFORE, AFTER, self.bindings['diag'], self.bindings['diag-admin-check'], 7),
                            unverified=[], synthetic_fixture=True)

    def row(self, path):
        data = path.read_bytes()
        return dict(path=path.relative_to(self.root).as_posix(), bytes=len(data), sha256=hashlib.sha256(data).hexdigest())

    @staticmethod
    def write_json(path, value):
        path.write_text(json.dumps(value, ensure_ascii=False, indent=2) + '\n', encoding='utf-8')

    def update_boot(self, index, boot):
        self.write_json(self.boot_paths[index], boot)
        self.receipt['boots'][index] = self.row(self.boot_paths[index])


class AdminAcceptanceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.output = ROOT / 'target/diagnostics' / ('admin-proof-controls-' + str(time.time_ns()))
        cls.output.mkdir(parents=True, exist_ok=False)
        cls.counter = 0
        cls.base = Fixture(cls.output / 'baseline-synthetic')
        print('ADMIN_PROOF_TEST_OUTPUT', cls.output, flush=True)

    def fresh(self):
        type(self).counter += 1
        return Fixture(self.output / ('mutation-' + str(self.counter)))

    def verify(self, fixture=None, receipt=None, expected_source=None):
        fixture = self.base if fixture is None else fixture
        return a.verify(fixture.receipt if receipt is None else receipt, root=fixture.root,
                        expected_source=fixture.source if expected_source is None else expected_source)

    def test_complete_public_verify_roundtrips_bound_raw_artifacts(self):
        receipt = json.loads(json.dumps(self.base.receipt))
        result = self.verify(receipt=receipt)
        self.assertEqual((result['status'], result['VMstarts'], result['boot_ids'], result['unverified']), ('passed', 2, [7, 8], []))
        self.assertEqual(result['trace']['subject'], SUBJECT)
        self.assertEqual(result['trace']['session'], SESSION)
        self.assertEqual(result['history']['through'], 2)
        self.assertEqual(result['history']['written']['hex'], self.base.new.hex())
        self.assertEqual(result['history']['written'], result['history']['recovered'])
        retained = dict(state='retained', sequence=2, slot=1, sha256=hashlib.sha256(self.base.old).hexdigest())
        self.assertEqual(result['disk'], [dict(floor=3, generation=2, latest=3, secure_erasure=False, old_physical=retained)] * 2)
        self.assertEqual(result['primary'], dict(bytes=16 * 1024 * 1024, boot_volume_unchanged=True, admin_images_bound=True))

    def test_every_admin_and_public_schema_repairs_each_field_boundary(self):
        """The derived view restores exact bytes, including Unicode offsets."""
        writer, restart, _, _ = history_stdout('00' * 32, '11' * 32)
        source = trace_stdout('11' * 32) + '\n'.join(public_rows()) + '\n'
        rows = (source + writer + restart).splitlines()
        covered = set()
        for row in rows:
            labels = [label for label, regex in a.ROW_PATTERNS
                      if re.fullmatch(regex, row)]
            self.assertEqual(len(labels), 1, row[:60])
            covered.update(labels)
            positions = {1, len(row) // 2, len(row) - 1, len(row)} | {
                match.end() for match in re.finditer(' +', row)
                if match.end() < len(row)}
            for position in sorted(positions):
                with self.subTest(label=labels[0], position=position):
                    raw = ('中文前缀\nshell>\n' + row[:position] +
                           'foreground=90\n' + row[position:] + '\n')
                    original_hash = hashlib.sha256(raw.encode()).hexdigest()
                    normalized, trace = a.normalize_stdout(raw)
                    self.assertEqual(normalized,
                                     '中文前缀\nshell>\n' + row + '\n')
                    self.assertEqual(len(trace), 1)
                    item = trace[0]
                    self.assertEqual((item['label'], item['pid'],
                                      item['window'], item['binding']),
                                     (labels[0], 90, 1,
                                      'shell-command-group-only'))
                    start = item['byte_offset']
                    self.assertEqual(raw.encode()[start:start +
                                     item['byte_length']],
                                     b'foreground=90\n')
                    self.assertEqual(item['reconstructed_row'], row)
                    self.assertEqual(hashlib.sha256(raw.encode()).hexdigest(),
                                     original_hash)
        self.assertEqual(covered, {label for label, _ in a.ROW_PATTERNS})

    def test_trace_repair_preserves_full_task_crc_and_limited_identity(self):
        original = trace_stdout(self.base.bindings['diag-admin-check'])
        raw = interrupted(original, 'ADMIN_TARGET_SUBJECT ', 777)
        repaired = a.trace_proof(raw, self.base.bindings['diag-admin-check'], 7)
        self.assertEqual(repaired['subject'], SUBJECT)
        self.assertEqual(repaired['transport'][0]['pid'], 777)
        self.assertEqual(repaired['transport'][0]['binding'],
                         'shell-command-group-only')
        for offset, kind in ((72, 'Q'), (80, 'I'), (84, 'I'),
                             (88, 'Q'), (96, 'Q')):
            bad = mutate_hex(original, 'ADMIN_TARGET_EVENT', 'event_hex',
                             offset, 999, kind)
            with self.subTest(offset=offset):
                with self.assertRaises(ValueError):
                    a.trace_proof(interrupted(
                        bad, 'ADMIN_TARGET_SUBJECT ', 777),
                        self.base.bindings['diag-admin-check'], 7)
        bad_crc = mutate_hex(original, 'ADMIN_TARGET_EVENT', 'event_hex',
                             112, 1, recompute=False)
        with self.assertRaises(ValueError):
            a.trace_proof(interrupted(bad_crc, 'ADMIN_TARGET_SUBJECT ', 777),
                          self.base.bindings['diag-admin-check'], 7)

    def test_public_metadata_transport_keeps_all_crc_text_and_cpu_gates(self):
        original = '\n'.join(public_rows()) + '\n'
        baseline = a.public_metadata(original)
        for prefix in ('irq_cpu=0 ', 'irq_cpu=1 ',
                       'snapshot_summary=1 ', 'snapshot_row=1 '):
            with self.subTest(prefix=prefix):
                result = a.public_metadata(interrupted(original, prefix, 777))
                self.assertEqual(result['irq'], baseline['irq'])
                self.assertEqual(result['snapshots'], baseline['snapshots'])
                self.assertEqual(len(result['transport']), 1)
                self.assertEqual(result['transport'][0]['binding'],
                                 'shell-command-group-only')
        bad = original.replace('domain=256 ', 'domain=257 ', 1)
        with self.assertRaises(ValueError):
            a.public_metadata(interrupted(bad, 'snapshot_summary=1 ', 777))

    def test_charge_repair_requires_real_self_pid_not_the_trace_target(self):
        writer, restart, _, _ = history_stdout(
            self.base.bindings['diag'], self.base.bindings['diag-admin-check'])
        arguments = (BEFORE, AFTER, self.base.bindings['diag'],
                     self.base.bindings['diag-admin-check'], 7)
        raw = interrupted(writer, 'ADMIN_CLEAR_CHARGE ', 90)
        proof = a.history_proof(raw, restart, *arguments)
        self.assertEqual(proof['transport']['writer'][0]['binding'],
                         'self-status-pid')
        for pid in (SUBJECT['pid'], 91, 777):
            with self.subTest(pid=pid):
                with self.assertRaisesRegex(ValueError, 'real self frame'):
                    a.history_proof(interrupted(
                        writer, 'ADMIN_CLEAR_CHARGE ', pid),
                        restart, *arguments)
        # A restart exports the earlier writer's event, not its own identity.
        later = interrupted(restart, 'ADMIN_HISTORY_EVENT ', 777)
        proof = a.history_proof(writer, later, *arguments)
        item = proof['transport']['restart'][0]
        self.assertEqual((item['pid'], item['binding']),
                         (777, 'shell-command-group-only'))
        self.assertEqual(proof['written'], proof['recovered'])

    def test_transport_rejects_duplicate_partial_and_extended_rows(self):
        original = trace_stdout(self.base.bindings['diag-admin-check'])
        once = interrupted(original, 'ADMIN_TARGET_SUBJECT ', 90)
        duplicate = interrupted(once, 'ADMIN_TARGET_CONTROLLER ', 90)
        with self.assertRaisesRegex(ValueError, 'unique per Shell window'):
            a.trace_proof(duplicate, self.base.bindings['diag-admin-check'], 7)
        for frame in ('foreground=090\n', 'foreground=0\n',
                      'foreground=90', 'foreground=18446744073709551616\n'):
            with self.subTest(frame=frame):
                with self.assertRaises((ValueError, KeyError)):
                    a.trace_proof(once.replace('foreground=90\n', frame),
                                  self.base.bindings['diag-admin-check'], 7)
        complete = next(row for row in original.splitlines()
                        if row.startswith('ADMIN_TARGET_OK '))
        for suffix in (' extra=1', ' session=44'):
            changed = original.replace(complete, complete + suffix, 1)
            changed = interrupted(changed, 'ADMIN_TARGET_OK ', 90)
            with self.subTest(suffix=suffix):
                with self.assertRaises((ValueError, KeyError)):
                    a.trace_proof(changed,
                                  self.base.bindings['diag-admin-check'], 7)
        standalone = 'foreground=90\n' + original
        self.assertEqual(a.normalize_stdout(standalone), (standalone, []))

    def test_actual_self_window_binds_related_rows_without_global_pid_claim(self):
        writer, restart, _, _ = history_stdout(
            self.base.bindings['diag'], self.base.bindings['diag-admin-check'])
        # This prompt delimits the real history-after command. Its self frame
        # binds the job whose other rows may race with the foreground write.
        writer = writer.replace('ADMIN_CLEAR_CHARGE ',
                                'shell>\nADMIN_CLEAR_CHARGE ', 1)
        arguments = (BEFORE, AFTER, self.base.bindings['diag'],
                     self.base.bindings['diag-admin-check'], 7)
        for prefix in ('ADMIN_CLEAR_CHARGE ', 'ADMIN_HISTORY_EVENT '):
            good = a.history_proof(interrupted(writer, prefix, 90),
                                   restart, *arguments)
            self.assertEqual(good['transport']['writer'][0]['binding'],
                             'self-status-pid')
            with self.assertRaisesRegex(ValueError, 'real self frame'):
                a.history_proof(interrupted(writer, prefix, 777),
                                restart, *arguments)

    def test_public_verify_recomputes_transport_from_bound_raw_capsule(self):
        fixture = self.fresh()
        boot = copy.deepcopy(fixture.boots[0])
        boot['stdout'] = interrupted(boot['stdout'], 'ADMIN_CLEAR_CHARGE ', 90)
        fixture.update_boot(0, boot)
        fixture.receipt['history'] = a.history_proof(
            boot['stdout'], fixture.boots[1]['stdout'], BEFORE, AFTER,
            fixture.bindings['diag'], fixture.bindings['diag-admin-check'], 7)
        result = self.verify(fixture)
        self.assertEqual(result['history']['transport']['writer'][0]['pid'], 90)
        fixture.receipt['history']['transport']['writer'][0]['pid'] = 777
        with self.assertRaisesRegex(ValueError, 'derived proof differs'):
            self.verify(fixture)

    def test_transport_gate_is_necessary_for_the_same_business_assertion(self):
        """Removing the demultiplexer makes the exact valid-proof case red."""
        original = trace_stdout(self.base.bindings['diag-admin-check'])
        row = next(line for line in original.splitlines()
                   if line.startswith('ADMIN_TARGET_SUBJECT '))
        # The original LF is its own C say() write: this last boundary is
        # just as real as a boundary within a hex payload or another field.
        for position in (len(row) // 2, len(row)):
            with self.subTest(position=position):
                raw = interrupted(original, 'ADMIN_TARGET_SUBJECT ',
                                  777, position)

                def assert_business():
                    self.assertEqual(a.trace_proof(
                        raw, self.base.bindings['diag-admin-check'], 7)[
                            'subject'], SUBJECT)

                baseline = unittest.TestResult()
                unittest.FunctionTestCase(assert_business).run(baseline)
                self.assertTrue(baseline.wasSuccessful())
                with patch.object(a.transport, 'demultiplex_foreground',
                                  side_effect=lambda text, patterns:
                                  (text, [])):
                    removed = unittest.TestResult()
                    unittest.FunctionTestCase(assert_business).run(removed)
                self.assertFalse(removed.wasSuccessful())
                self.assertEqual(len(removed.errors) + len(removed.failures), 1)

    def test_crc_task_five_tuple_and_session_are_all_required(self):
        stdout = self.base.boots[0]['stdout']
        cases = [mutate_hex(stdout, 'ADMIN_TARGET_EVENT', 'event_hex', 112, 1, recompute=False),
                 mutate_hex(stdout, 'ADMIN_TARGET_EVENT', 'event_hex', 32, SESSION + 1)]
        for offset, kind in ((72, 'Q'), (80, 'I'), (84, 'I'), (88, 'Q'), (96, 'Q')):
            cases.append(mutate_hex(stdout, 'ADMIN_TARGET_EVENT', 'event_hex', offset, 999, kind))
        for changed in cases:
            with self.subTest(changed=hashlib.sha256(changed.encode()).hexdigest()[:12]):
                with self.assertRaises(ValueError):
                    a.trace_proof(changed, self.base.bindings['diag-admin-check'], 7)

    def test_starter_exit_must_preserve_active_target_exit_must_stop(self):
        stdout = self.base.boots[0]['stdout']
        for field, offset, value in (('active_hex', 16, 0), ('stopped_hex', 16, 1),
                                     ('active_hex', 40, 110), ('stopped_hex', 128, 999)):
            with self.subTest(field=field, offset=offset):
                with self.assertRaises(ValueError):
                    a.trace_proof(mutate_hex(stdout, 'ADMIN_TARGET_CONTROLLER', field, offset, value), self.base.bindings['diag-admin-check'], 7)

    def test_missing_child_and_parent_export_cannot_pass(self):
        stdout = self.base.boots[0]['stdout']
        missing = '\n'.join(line for line in stdout.splitlines() if not line.startswith('ADMIN_TARGET_EVENT ')) + '\n'
        original = a.one(stdout, 'ADMIN_TARGET_EVENT')['event_hex']
        parent = event('admin-target-parent-log', self.base.bindings['diag-admin-check'], session=SESSION)
        for changed in (missing, stdout.replace(original, parent.hex()), stdout + next(line for line in stdout.splitlines() if line.startswith('ADMIN_TARGET_EVENT ')) + '\n'):
            with self.assertRaises(ValueError):
                a.trace_proof(changed, self.base.bindings['diag-admin-check'], 7)

    def test_snapshot_consistency_and_per_cpu_irq_metadata_are_not_optional(self):
        stdout = self.base.boots[0]['stdout']
        for changed in (mutate_hex(stdout, 'ADMIN_TARGET_SUBJECT', 'subject_hex', 176, 0),
                        mutate_hex(stdout, 'ADMIN_TARGET_SUBJECT', 'summary_hex', 136, 0),
                        stdout.replace('ADMIN_IRQ cpu=1 ', 'OTHER_IRQ cpu=1 ', 1)):
            with self.assertRaises(ValueError):
                a.trace_proof(changed, self.base.bindings['diag-admin-check'], 7)
        for changed in (stdout.replace('semantics=inclusive', 'semantics=exclusive', 1),
                        stdout.replace('consistency_flags=3', 'consistency_flags=0', 1),
                        stdout.replace('irq_cpu=1 ', 'OTHER_IRQ_CPU=1 ', 1)):
            with self.assertRaises(ValueError):
                a.public_metadata(changed)

    def test_clear_snapshot_stale_and_generation_are_exact(self):
        writer, restart = [boot['stdout'] for boot in self.base.boots]
        cases = [(writer.replace('through=2\n', 'through=3\n', 1), restart),
                 (writer.replace('previous_generation=0', 'previous_generation=1', 1), restart),
                 (writer.replace('sequence=2 errno=116', 'sequence=2 errno=2', 1), restart),
                 (writer, restart.replace('sequence=2 errno=116', 'sequence=1 errno=116', 1)),
                 (writer, restart.replace('floor=3 generation=2', 'floor=2 generation=2', 1)),
                 (writer, restart.replace('floor=3 generation=2', 'floor=3 generation=1', 1))]
        for changed_writer, changed_restart in cases:
            with self.subTest(writer=changed_writer[-100:], restart=changed_restart[-100:]):
                with self.assertRaises(ValueError):
                    a.history_proof(changed_writer, changed_restart, BEFORE, AFTER, self.base.bindings['diag'], self.base.bindings['diag-admin-check'], 7)

    def test_asynchronous_records_between_commands_preserve_the_cli_clear_endpoint(self):
        writer, restart, old, new = interleaved_history_stdout(self.base.bindings['diag'], self.base.bindings['diag-admin-check'])
        result = a.history_proof(writer, restart, BEFORE, AFTER, self.base.bindings['diag'], self.base.bindings['diag-admin-check'], 7)
        self.assertEqual((result['before']['latest'], result['through']), (2, 3))
        self.assertEqual([result['cleared'][key] for key in ('latest', 'floor', 'generation')], [4, 4, 1])
        self.assertEqual([result['appended'][key] for key in ('latest', 'floor', 'generation')], [5, 4, 2])
        self.assertEqual([result['restored'][key] for key in ('latest', 'floor', 'generation')], [6, 4, 2])
        self.assertEqual((result['old']['sequence'], result['written']['sequence']), (2, 5))
        self.assertEqual((result['old']['hex'], result['written']['hex']), (old.hex(), new.hex()))
        self.assertEqual(result['written'], result['recovered'])
        self.assertEqual(a.one(writer, 'ADMIN_CLEAR_CHARGE')['through'], '3')

    def test_clear_cannot_shrink_before_or_expand_during_charge(self):
        writer, restart, _, _ = interleaved_history_stdout(self.base.bindings['diag'], self.base.bindings['diag-admin-check'])
        cases = [
            (writer.replace('previous_generation=0 through=3', 'previous_generation=0 through=1', 1), 'prior bounds snapshot'),
            (writer.replace('ADMIN_CLEAR_CHARGE generation=2 through=3', 'ADMIN_CLEAR_CHARGE generation=2 through=4', 1), 'charge control changed clear endpoint'),
            (writer.replace(bounds('appended', 4, 5, 4, 2), bounds('appended', 4, 4, 4, 2), 1), 'post-clear append did not advance'),
        ]
        for changed, error in cases:
            with self.subTest(error=error):
                with self.assertRaisesRegex(ValueError, error):
                    a.history_proof(changed, restart, BEFORE, AFTER, self.base.bindings['diag'], self.base.bindings['diag-admin-check'], 7)

    def test_before_completion_marker_is_required_exactly_once(self):
        writer, restart = [boot['stdout'] for boot in self.base.boots]
        for replacement in ('', 'ADMIN_HISTORY_BEFORE_OK\nADMIN_HISTORY_BEFORE_OK\n',
                            'ADMIN_HISTORY_BEFORE_OK extra=1\n', 'ADMIN_HISTORY_BEFORE_OK\t\n'):
            changed = writer.replace('ADMIN_HISTORY_BEFORE_OK\n', replacement, 1)
            with self.subTest(replacement=replacement):
                with self.assertRaisesRegex(ValueError, 'before fixture did not complete exactly once'):
                    a.history_proof(changed, restart, BEFORE, AFTER, self.base.bindings['diag'], self.base.bindings['diag-admin-check'], 7)

    def test_before_write_keeps_checker_alive_through_bounded_readback(self):
        writer, restart = a.commands(BEFORE, AFTER, 96)
        self.assertEqual(writer, [
            '/bin/diag-admin-check trace', '/bin/diag-admin stats --cpu 0 --hex',
            '/bin/diag-admin stats --cpu 1 --hex', '/bin/diag-admin snapshot --hex',
            '/bin/diag-admin-check history-write ' + BEFORE + ' 96',
            '/bin/diag-admin-check history-before', '/bin/diag-admin history clear',
            '/bin/diag-admin-check history-after ' + AFTER + ' 96', 'exec /bin/linked'])
        self.assertEqual(restart, ['/bin/diag-admin-check history-restart ' + AFTER, 'exec /bin/linked'])

    def test_before_record_rejects_legacy_diag_producer_with_valid_crc(self):
        writer, restart = [boot['stdout'] for boot in self.base.boots]
        legacy = event(BEFORE, self.base.bindings['diag'], identity=dict(SUBJECT, pid=80, tid=81), sequence=8)
        changed = writer.replace(self.base.old.hex(), legacy.hex(), 1)
        self.assertEqual(a.d.event(legacy)['build'], self.base.bindings['diag'])
        with self.assertRaisesRegex(ValueError, 'different build or boot'):
            a.history_proof(changed, restart, BEFORE, AFTER, self.base.bindings['diag'], self.base.bindings['diag-admin-check'], 7)

    def test_rehashed_boot_rejects_missing_legacy_or_wrong_before_writer(self):
        fixture = self.fresh()
        original = copy.deepcopy(fixture.boots[0])
        command = '/bin/diag-admin-check history-write ' + BEFORE + ' 96'
        self.assertEqual(original['uart_commands'].count(command), 1)
        index = original['uart_commands'].index(command)
        for replacement in ([], ['/bin/diag log ' + BEFORE, 'sleep 96',
                                '/bin/diag history --limit 128 --text ' + BEFORE + ' --hex'],
                            ['/bin/diag history-write ' + BEFORE + ' 96'],
                            [command.replace(' 96', ' 97')], [command, command]):
            boot = copy.deepcopy(original)
            boot['uart_commands'][index:index + 1] = replacement
            fixture.update_boot(0, boot)
            with self.subTest(replacement=replacement):
                with self.assertRaisesRegex(ValueError, 'commands mismatch'):
                    self.verify(fixture)

    def test_charge_cannot_be_a_lower_bound_or_silent_unbilled_success(self):
        writer, restart = [boot['stdout'] for boot in self.base.boots]
        cases = [writer.replace('actual_delta=768', 'actual_delta=769', 1),
                 writer.replace('clear=512', 'clear=0', 1),
                 mutate_hex(writer, 'ADMIN_CLEAR_CHARGE', 'after_hex', 64, 9769),
                 mutate_hex(writer, 'ADMIN_CLEAR_CHARGE', 'after_hex', 56, 10256),
                 writer.replace('scope=caller-TaskKey', 'scope=quiescent-shared-Runtime', 1),
                 mutate_hex(writer, 'ADMIN_CLEAR_CHARGE', 'after_hex', 8, 1)]
        for changed in cases:
            with self.assertRaises(ValueError):
                a.history_proof(changed, restart, BEFORE, AFTER, self.base.bindings['diag'], self.base.bindings['diag-admin-check'], 7)

    def test_self_charge_frames_bind_complete_owner_and_reserved_bytes(self):
        writer, restart = [boot['stdout'] for boot in self.base.boots]
        for offset, value in [(16, 0), (24, 1 << 32), (32, 0), (32, 1 << 32), (40, 0),
                              (48, 0), (72, 1), (240, 1), (64, 10769)]:
            with self.subTest(offset=offset, value=value):
                changed = mutate_hex(writer, 'ADMIN_CLEAR_CHARGE', 'after_hex', offset, value)
                with self.assertRaises(ValueError):
                    a.history_proof(changed, restart, BEFORE, AFTER, self.base.bindings['diag'], self.base.bindings['diag-admin-check'], 7)
        # Counter deltas and both identities remain internally valid, but the
        # caller is no longer the process that produced the real marker.
        changed = writer
        for field in ('before_hex', 'after_hex'):
            changed = mutate_hex(changed, 'ADMIN_CLEAR_CHARGE', field, 40, 777)
        with self.assertRaisesRegex(ValueError, 'owner differs from the real writer'):
            a.history_proof(changed, restart, BEFORE, AFTER, self.base.bindings['diag'], self.base.bindings['diag-admin-check'], 7)

    def test_new_event_must_preserve_every_byte_build_and_original_boot(self):
        writer, restart = [boot['stdout'] for boot in self.base.boots]
        for offset, value in ((112, 1), (24, 8), (208, 9), (96, 999)):
            changed = mutate_hex(restart, 'ADMIN_HISTORY_EVENT', 'event_hex', offset, value)
            with self.assertRaises(ValueError):
                a.history_proof(writer, changed, BEFORE, AFTER, self.base.bindings['diag'], self.base.bindings['diag-admin-check'], 7)

    def test_receipt_summary_cannot_replace_raw_boot_capsules(self):
        for field in ('trace', 'history', 'metadata'):
            changed = copy.deepcopy(self.base.receipt)
            changed[field] = {}
            with self.subTest(field=field):
                with self.assertRaises(ValueError):
                    self.verify(receipt=changed)
        changed = copy.deepcopy(self.base.receipt)
        changed['boots'] = changed['boots'][:1]
        with self.assertRaises(ValueError):
            self.verify(receipt=changed)

    def test_boot_exit_source_command_and_counterfeit_development_are_rejected(self):
        for field, value in (('exit_code', 0), ('development_only', True), ('build', '00' * 32),
                             ('uart_commands', []), ('command', []), ('observed_source', {})):
            fixture = self.fresh()
            boot = copy.deepcopy(fixture.boots[0]);boot[field] = value;fixture.update_boot(0, boot)
            with self.subTest(field=field):
                with self.assertRaises((ValueError, KeyError)):
                    self.verify(fixture)

    def test_same_medium_same_kernel_and_later_boot_are_required(self):
        for mutation in ('disk-path', 'drive-path', 'kernel-path', 'earlier-boot', 'scenario'):
            fixture = self.fresh();boot = copy.deepcopy(fixture.boots[1])
            if mutation == 'disk-path':
                boot['disk']['path'] = 'target/diagnostics/other.raw'
            elif mutation == 'drive-path':
                index = next(index for index, value in enumerate(boot['command']) if 'same-medium.raw' in value)
                boot['command'][index] = boot['command'][index].replace('same-medium.raw', 'other-medium.raw')
            elif mutation == 'kernel-path':
                boot['command'][-1] = str(fixture.kernel.with_name('other.bin'))
            elif mutation == 'earlier-boot':
                boot['stdout'] = boot['stdout'].replace('boot=8 recovery=', 'boot=7 recovery=', 1)
            else:
                boot['stdout'] = boot['stdout'].replace('PASS fixture\n', '', 1)
            fixture.update_boot(1, boot)
            with self.subTest(mutation=mutation):
                with self.assertRaises(ValueError):
                    self.verify(fixture)

    def test_qemu_topology_primary_drive_and_data_persistence_are_required(self):
        fixture = self.fresh()
        original = copy.deepcopy(fixture.boots[1])
        mutations = [('executable', 'fake-qemu.exe'), ('-machine', 'q35'), ('-accel', 'kvm'),
                     ('-cpu', 'host'), ('-smp', '1'), ('-m', '64M'),
                     ('primary-path', None), ('missing-retained', None), ('recreated-data', None)]
        for name, value in mutations:
            boot = copy.deepcopy(original)
            if name == 'executable':
                boot['command'][0] = value
            elif name.startswith('-'):
                boot['command'][boot['command'].index(name) + 1] = value
            elif name == 'primary-path':
                index = next(index for index, value in enumerate(boot['command']) if 'same-primary.raw' in value)
                boot['command'][index] = boot['command'][index].replace('same-primary.raw', 'other-primary.raw')
            elif name == 'missing-retained':
                boot['stdout'] = boot['stdout'].replace('DATA_RETAINED\n', '', 1)
            else:
                boot['stdout'] += 'DATA_CREATED\n'
            fixture.update_boot(1, boot)
            with self.subTest(mutation=name):
                with self.assertRaises(ValueError):
                    self.verify(fixture)

    def test_primary_runtime_is_bound_even_when_both_primary_hashes_are_refreshed(self):
        fixture = self.fresh()
        for path in (fixture.primary, fixture.writer_primary):
            primary(path, fixture.output / 'users', changed='diag-admin-check')
        fixture.receipt['primary_medium'] = fixture.row(fixture.primary)
        fixture.receipt['writer_primary_medium'] = fixture.row(fixture.writer_primary)
        with self.assertRaisesRegex(ValueError, 'different Ring3 image'):
            self.verify(fixture)

    def test_changed_boot_volume_and_primary_artifact_hash_are_rejected(self):
        fixture = self.fresh()
        with fixture.primary.open('r+b') as output:
            output.seek(1024 * 1024 + 512)
            output.write(b'X')
        with self.assertRaisesRegex(ValueError, 'checksum mismatch'):
            self.verify(fixture)
        fixture.receipt['primary_medium'] = fixture.row(fixture.primary)
        with self.assertRaisesRegex(ValueError, 'boot volume changed'):
            self.verify(fixture)

    def test_duplicate_or_malformed_machine_fields_cannot_supply_one_proof(self):
        good = 'ADMIN_TARGET_OK session=44 child_status=23'
        for text in (good + '\n' + good, good + ' session=44', good + ' blank=', good + ' unkeyed'):
            with self.subTest(text=text):
                with self.assertRaises(ValueError):
                    a.one(text, 'ADMIN_TARGET_OK')

    def test_source_current_snapshot_manifest_and_image_hash_are_bound(self):
        stale = dict(files=[])
        with self.assertRaises(ValueError):
            self.verify(expected_source=stale)
        for mutation in ('source', 'manifest', 'image', 'capsule', 'disk'):
            fixture = self.fresh()
            path = {'source': fixture.source_path, 'manifest': fixture.manifest,
                    'image': fixture.output / 'users/diag-admin-check', 'capsule': fixture.boot_paths[0], 'disk': fixture.store}[mutation]
            data = bytearray(path.read_bytes());data[-1] ^= 1;path.write_bytes(data)
            with self.subTest(mutation=mutation):
                with self.assertRaises(ValueError):
                    self.verify(fixture)

    def test_physical_clear_ledger_crc_and_hidden_old_bytes_are_required(self):
        history = self.base.receipt['history']
        good = self.base.store.read_bytes()
        self.assertEqual(a.disk_proof(good, history)['secure_erasure'], False)
        for offset in (2 * 512 + 40, 3 * 512 + 508, (64 + 1) * 512 + 64, (64 + 2) * 512 + 112):
            changed = bytearray(good);changed[offset] ^= 1
            with self.subTest(offset=offset):
                with self.assertRaises(ValueError):
                    a.disk_proof(changed, history)
        missing = bytearray(good)
        missing[(64 + 1) * 512:(64 + 2) * 512] = bytes(512)
        with self.assertRaises(ValueError):
            a.disk_proof(missing, history)

    def test_retained_and_same_slot_overwritten_old_records_are_explicit(self):
        history = self.base.receipt['history']
        retained = a.disk_proof(self.base.store.read_bytes(), history)
        self.assertEqual(retained['old_physical'], dict(state='retained', sequence=2, slot=1,
                         sha256=hashlib.sha256(self.base.old).hexdigest()))
        replacement = event('later-ring-record', self.base.bindings['diag-admin-check'], sequence=20)
        data = overwritten_medium(self.base.old, self.base.new, replacement)
        overwritten = a.disk_proof(data, history)
        self.assertEqual(overwritten, dict(floor=3, generation=2, latest=130, secure_erasure=False,
                         old_physical=dict(state='overwritten', sequence=2, slot=1, replacement_sequence=130,
                                           replacement_sha256=hashlib.sha256(replacement).hexdigest())))
        decoded = a.d.log_disk(data)['decoded']
        self.assertIn(3, [entry['sequence'] for entry in decoded['entries']])
        self.assertNotIn(2, [entry['sequence'] for entry in decoded['entries']])

    def test_old_ring_replacement_requires_correct_sequence_crc_identity_and_slot(self):
        history = self.base.receipt['history']
        replacement = event('later-ring-record', self.base.bindings['diag-admin-check'], sequence=20)
        good = overwritten_medium(self.base.old, self.base.new, replacement)
        outer_crc_bad = bytearray(good);outer_crc_bad[65 * 512 + 508] ^= 1
        event_crc_bad = bytearray(replacement);event_crc_bad[112] ^= 1
        invalid_identity = bytearray(replacement);put(invalid_identity, 72, 0)
        cases = {
            'wrong-sequence-same-slot': overwritten_medium(self.base.old, self.base.new, replacement, sequence=129),
            'not-later-than-old': overwritten_medium(self.base.old, self.base.new, replacement, sequence=2),
            'outer-crc': bytes(outer_crc_bad),
            'event-crc-with-valid-sector-crc': overwritten_medium(self.base.old, self.base.new, bytes(event_crc_bad)),
            'different-device-identity': overwritten_medium(self.base.old, self.base.new, replacement, identity=18),
            'invalid-event-identity': overwritten_medium(self.base.old, self.base.new, crc(invalid_identity)),
            'wrong-physical-slot': overwritten_medium(self.base.old, self.base.new, replacement, slot=0),
        }
        missing = bytearray(good);missing[65 * 512:66 * 512] = bytes(512)
        cases['missing-is-not-overwritten'] = bytes(missing)
        for name, data in cases.items():
            with self.subTest(mutation=name):
                with self.assertRaises(ValueError):
                    a.disk_proof(data, history)

    def test_replacement_sha_binds_every_valid_raw_event_byte(self):
        history = self.base.receipt['history']
        original = event('later-ring-record', self.base.bindings['diag-admin-check'], sequence=20)
        changed = bytearray(original);put(changed, 112, 1);changed = crc(changed)
        observed = []
        for raw in (original, changed):
            proof = a.disk_proof(overwritten_medium(self.base.old, self.base.new, raw), history)
            observed.append(proof['old_physical']['replacement_sha256'])
            self.assertEqual(observed[-1], hashlib.sha256(raw).hexdigest())
        self.assertNotEqual(observed[0], observed[1])

    def test_replacement_boot_must_be_one_of_the_observed_boots_with_both_crcs_valid(self):
        history = self.base.receipt['history']
        for boot in (8, 99):
            replacement = event('later-ring-record', self.base.bindings['diag-admin-check'], sequence=20, boot=boot)
            data = overwritten_medium(self.base.old, self.base.new, replacement, boot=boot)
            self.assertFalse(a.d.log_disk(data)['decoded']['damaged'])
            with self.subTest(boot=boot):
                with self.assertRaisesRegex(ValueError, 'no valid newer same-slot replacement'):
                    a.disk_proof(data, history)
        restart_event = event('later-ring-record', self.base.bindings['diag-admin-check'], sequence=20, boot=8)
        data = overwritten_medium(self.base.old, self.base.new, restart_event, boot=8)
        self.assertEqual(a.disk_proof(data, history, allowed_boots=[7, 8])['old_physical']['state'], 'overwritten')
        with self.assertRaisesRegex(ValueError, 'no valid newer same-slot replacement'):
            a.disk_proof(data, history, allowed_boots=[7])

    def test_written_marker_must_remain_exact_and_logically_visible_after_old_overwrite(self):
        history = self.base.receipt['history']
        replacement = event('later-ring-record', self.base.bindings['diag-admin-check'], sequence=20)
        good = overwritten_medium(self.base.old, self.base.new, replacement)
        changed_marker = bytearray(self.base.new);put(changed_marker, 112, 1);changed_marker = crc(changed_marker)
        missing = bytearray(good);missing[66 * 512:67 * 512] = bytes(512)
        changed = bytearray(good);changed[66 * 512:67 * 512] = log_sector(3, changed_marker)
        hidden = overwritten_medium(self.base.old, self.base.new, replacement, sequence=258)
        for name, data in (('written-missing', bytes(missing)), ('written-changed', bytes(changed)), ('written-outside-visible-ring', hidden)):
            with self.subTest(mutation=name):
                with self.assertRaises(ValueError):
                    a.disk_proof(data, history)

    def test_rehashed_wrong_medium_still_fails_semantic_crc_verification(self):
        fixture = self.fresh()
        data = bytearray(fixture.store.read_bytes());data[3 * 512 + 508] ^= 1;fixture.store.write_bytes(data)
        fixture.receipt['medium'] = fixture.row(fixture.store)
        boot = copy.deepcopy(fixture.boots[1]);boot['disk']['sha256'] = fixture.receipt['medium']['sha256'];fixture.update_boot(1, boot)
        with self.assertRaises(ValueError):
            self.verify(fixture)

    def test_evidence_path_traversal_and_ambiguous_producer_are_rejected(self):
        for invalid in ('../escape.raw', 'C:/escape.raw', 'target\\escape.raw'):
            changed = copy.deepcopy(self.base.receipt);changed['medium']['path'] = invalid
            with self.assertRaises(ValueError):
                self.verify(receipt=changed)
        fixture = self.fresh()
        identity = copy.deepcopy(fixture.identity);identity['artifacts'].append(copy.deepcopy(identity['artifacts'][0]))
        fixture.write_json(fixture.manifest, identity)
        fixture.receipt['reader_identity'] = identity;fixture.receipt['manifest'] = fixture.row(fixture.manifest)
        with self.assertRaises(ValueError):
            self.verify(fixture)


if __name__ == '__main__':
    unittest.main(verbosity=2)
