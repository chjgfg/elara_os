"""Synthetic parser/provenance controls only; these fixtures are not VM evidence."""
from pathlib import Path
import copy
import hashlib
import importlib.util
import json
import struct
import time
from types import SimpleNamespace
import unittest
from unittest.mock import patch
import zlib

ROOT = Path(__file__).resolve().parents[2]
SPEC = importlib.util.spec_from_file_location('diagnostics_normal_log_acceptance', ROOT / 'tools/diagnostics/normal_log_acceptance.py')
n = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(n)
MARKER = 'diag-log-restart-synthetic-fixture'
BUILD = '42' * 32

def event(text=MARKER, boot=7, build=BUILD, kind=12, source=1):
    data = bytearray(256)
    data[:4] = b'ELDE'
    struct.pack_into('<HHHBBI', data, 4, 1, 256, kind, 2, source, 1)
    struct.pack_into('<I', data, 20, 97)
    for at, value in [(24, boot), (40, 9), (48, 1), (72, 3), (88, 11), (96, 1)]:
        struct.pack_into('<Q', data, at, value)
    struct.pack_into('<I', data, 84, 1)
    struct.pack_into('<H', data, 106, len(text))
    data[144:144 + len(text)] = text.encode('ascii')
    data[208:240] = bytes.fromhex(build)
    struct.pack_into('<I', data, 252, n.d.crc32c(data[:252]))
    return bytes(data)

def row(raw=None, sequence=31, text=MARKER):
    raw = event() if raw is None else raw
    return 'disk_sequence=' + str(sequence) + ' hex=' + raw.hex() + ' kind=12 text=' + text + '\n'

def disk(raw=None, sequence=31):
    raw = event() if raw is None else raw
    data = bytearray(1024 * 1024)
    start = (64 + (sequence - 1) % 128) * 512
    sector = bytearray(512)
    sector[:8] = b'ELDLOG01'
    for at, value in [(8, 1), (16, 17), (24, sequence), (32, 7)]:
        struct.pack_into('<Q', sector, at, value)
    sector[64:320] = raw
    struct.pack_into('<I', sector, 508, zlib.crc32(sector[:508]))
    data[start:start + 512] = sector
    return data

class NormalLogProofParserTests(unittest.TestCase):
    def test_foreground_split_restores_only_the_complete_original_history_row(self):
        clean = row()
        for at in (len('disk_sequence='), len('disk_sequence=31 hex=') + 256):
            # The readback exporter need not be the persisted UserLog subject
            # (PID 11). PID 91 is only the original Shell's command group.
            output = clean[:at] + 'foreground=91\n' + clean[at:]
            original = output.encode()
            record = n.history_record(output, MARKER, BUILD, 7)
            self.assertEqual(bytes.fromhex(record['hex']), event())
            self.assertEqual(record['event']['identity']['pid'], 11)
            trace = record['transport']['foreground']
            self.assertEqual(record['transport']['binding'],
                             'shell-command-group-only')
            self.assertEqual(len(trace), 1)
            self.assertEqual(trace[0]['pid'], 91)
            self.assertEqual(trace[0]['reconstructed_row'], clean.rstrip('\n'))
            self.assertEqual(output.encode(), original)
            with patch.object(n.transport, 'demultiplex_foreground',
                              side_effect=lambda text, patterns: (text, [])):
                with self.assertRaises(ValueError):
                    n.history_record(output, MARKER, BUILD, 7)

    def test_foreground_sideband_does_not_admit_arbitrary_or_damaged_history(self):
        clean = row()
        at = len('disk_sequence=31 hex=') + 256
        for inserted in ('foreground=91\nforeground=92\n',
                         'foreground=0\n', 'foreground=91',
                         'foreground=91 \n', 'arbitrary=91\n'):
            with self.subTest(inserted=inserted):
                with self.assertRaises(ValueError):
                    n.history_record(clean[:at] + inserted + clean[at:],
                                     MARKER, BUILD, 7)
        changed = bytearray(event())
        changed[112] ^= 1
        for malformed in (row(bytes(changed)), row(event(build='43' * 32)),
                          row(event(boot=8)), row(text='other'),
                          clean.replace('kind=12', 'kind=2')):
            output = malformed[:at] + 'foreground=91\n' + malformed[at:]
            with self.subTest(malformed=malformed[-30:]):
                with self.assertRaises(ValueError):
                    n.history_record(output, MARKER, BUILD, 7)

    def test_exact_manifest_diag_runtime_is_required_instead_of_kernel_build(self):
        directory = ROOT / 'target/diagnostics' / ('normal-producer-' + str(time.time_ns()))
        users = directory / 'users'
        users.mkdir(parents=True)
        elf = bytearray(256)
        elf[:6] = b'\x7fELF\x02\x01'
        struct.pack_into('<Q', elf, 32, 64)
        struct.pack_into('<HH', elf, 54, 56, 1)
        struct.pack_into('<IIQQQQQQ', elf, 64, 1, 5, 0, 0, 0, 256, 256, 4096)
        runtime = bytes(elf)
        build = hashlib.sha256(runtime).hexdigest()
        (users / 'diag').write_bytes(runtime)
        (users / 'diag.elf').write_bytes(elf)
        manifest = dict(schema='elara.diagnostics.symbols.v1', build=build,
                        images=[dict(name='diag', sha256=build, load_bias=0x40000000)])
        (directory / 'symbols-diag.json').write_text(json.dumps(manifest), encoding='utf-8')
        def artifact(path):
            raw = path.read_bytes()
            return dict(path=path.relative_to(ROOT).as_posix(), bytes=len(raw), sha256=hashlib.sha256(raw).hexdigest())
        identity = dict(build=BUILD, artifacts=[artifact(users/'diag'), artifact(users/'diag.elf'), artifact(directory/'symbols-diag.json')])
        self.assertEqual(n.writer_image(identity), build)
        actual = event(build=build)
        self.assertEqual(n.history_record(row(actual), MARKER, n.writer_image(identity), 7)['event']['build'], build)
        with self.assertRaises(ValueError):
            n.history_record(row(actual), MARKER, identity['build'], 7)
        with self.assertRaises(ValueError):
            n.history_record(row(actual), MARKER, '77'*32, 7)
        duplicate = copy.deepcopy(identity)
        duplicate['artifacts'].append(duplicate['artifacts'][0])
        with self.assertRaises(ValueError):
            n.writer_image(duplicate)
        changed = bytearray(runtime); changed[-1] ^= 1; (users/'diag').write_bytes(changed)
        with self.assertRaises(ValueError):
            n.writer_image(identity)

    def test_complete_ring3_record_retains_every_original_byte(self):
        record = n.history_record(row(), MARKER, BUILD, 7)
        self.assertEqual(record['sequence'], 31)
        self.assertEqual(bytes.fromhex(record['hex']), event())
        self.assertEqual(record['sha256'], hashlib.sha256(event()).hexdigest())
        self.assertEqual(record['event']['identity']['pid'], 11)

    def test_missing_truncated_duplicate_or_failed_rows_rejected(self):
        good = row()
        for stdout in ['', good.replace(event().hex(), event().hex()[:-2]), good + good,
                       good + 'diag error=5\n', good.replace('disk_sequence=31', 'disk_sequence=0')]:
            with self.subTest(stdout=stdout[:40]):
                with self.assertRaises(ValueError):
                    n.history_record(stdout, MARKER, BUILD, 7)

    def test_checksum_text_build_boot_and_source_are_all_required(self):
        corrupt = bytearray(event())
        corrupt[112] ^= 1
        cases = [bytes(corrupt), event(text='different'), event(build='43' * 32),
                 event(boot=8), event(kind=2), event(source=0)]
        for raw in cases:
            with self.subTest(raw=raw[8:12].hex()):
                with self.assertRaises(ValueError):
                    n.history_record(row(raw), MARKER, BUILD, 7)
        with self.assertRaises(ValueError):
            n.history_record(row(text='different display'), MARKER, BUILD, 7)

    def test_distinct_later_boot_and_identical_complete_wire_are_required(self):
        written = n.history_record(row(), MARKER, BUILD, 7)
        n.matching_restart(written, copy.deepcopy(written), 7, 8)
        for first, second in [(7, 7), (8, 7), (0, 8)]:
            with self.assertRaises(ValueError):
                n.matching_restart(written, written, first, second)
        for field, changed in [('sequence', 32), ('marker', 'other'), ('hex', '00' * 256), ('sha256', '00' * 32)]:
            recovered = copy.deepcopy(written)
            recovered[field] = changed
            with self.subTest(field=field):
                with self.assertRaises(ValueError):
                    n.matching_restart(written, recovered, 7, 8)

    def test_actual_medium_sector_must_match_ring3_bytes_and_identity(self):
        record = n.history_record(row(), MARKER, BUILD, 7)
        medium = disk()
        self.assertEqual(n.disk_identity(medium, record), 17)
        medium[(64 + 30) * 512 + 64] ^= 1
        with self.assertRaises(ValueError):
            n.disk_identity(medium, record)
        with self.assertRaises(ValueError):
            n.disk_identity(disk(event(text='different')), record)
        with self.assertRaises(ValueError):
            n.disk_identity(disk(sequence=32), record)

    def test_boot_identity_must_be_unique_prepared_and_undamaged(self):
        line = 'DIAG_STORAGE boot=7 recovery=Empty log_sequence=31 log_damaged=false sectors=2048\n'
        self.assertEqual(n.boot_identity(line), (7, 31))
        for stdout in ['', line + line, line.replace('boot=7', 'boot=0'),
                       line.replace('false', 'true'), line.replace('2048', '64')]:
            with self.assertRaises(ValueError):
                n.boot_identity(stdout)

class NormalLogSameProcessProofTests(unittest.TestCase):
    """Synthetic file-bound controls; no test invokes a guest or device."""

    def setUp(self):
        self.directory = ROOT / 'target/diagnostics' / (
            'normal-same-process-' + str(time.time_ns()))
        users = self.directory / 'users'
        users.mkdir(parents=True)
        elf = bytearray(256)
        elf[:6] = b'\x7fELF\x02\x01'
        struct.pack_into('<Q', elf, 32, 64)
        struct.pack_into('<HH', elf, 54, 56, 1)
        struct.pack_into('<IIQQQQQQ', elf, 64, 1, 5, 0, 0, 0,
                         256, 256, 4096)
        self.runtime = bytes(elf)
        self.runtime_path = users / 'diag-admin-check'
        self.elf_path = users / 'diag-admin-check.elf'
        self.runtime_path.write_bytes(self.runtime)
        self.elf_path.write_bytes(elf)
        self.build = hashlib.sha256(self.runtime).hexdigest()
        self.source = dict(files=[dict(path='synthetic-source', bytes=1,
                                      sha256='55' * 32)])
        self.identity = dict(source=self.source, build=BUILD, features=[],
                             artifacts=[self.artifact(self.runtime_path),
                                        self.artifact(self.elf_path)])
        (self.directory / 'identity.json').write_text(
            json.dumps(self.identity), encoding='utf-8')
        raw = event(build=self.build)
        record = n.history_record(row(raw), MARKER, self.build, 7)
        self.medium = self.directory / 'medium.raw'
        self.medium.write_bytes(disk(raw))
        writer_commands, restart_commands = n.commands(MARKER, 96)
        storage = ('DIAG_STORAGE boot={boot} recovery=Empty log_sequence=31 '
                   'log_damaged=false sectors=2048\n')
        writer = dict(build=BUILD, boot_id='7',
                      medium_id='ata-log-identity:17',
                      stdout=storage.format(boot=7) + row(raw),
                      uart_commands=writer_commands)
        restart = dict(build=BUILD, boot_id='8',
                       medium_id='ata-log-identity:17',
                       stdout=storage.format(boot=8) + row(raw),
                       uart_commands=restart_commands)
        self.proof = dict(producer='diag-admin-check', drain_ticks=96,
                          reader_identity=self.identity, written=record,
                          recovered=copy.deepcopy(record), writer=writer,
                          restart=restart, medium=self.artifact(self.medium),
                          writer_medium=self.artifact(self.medium))

    @staticmethod
    def artifact(path):
        """Describe an existing fixture without accepting a claimed hash."""
        raw = path.read_bytes()
        return dict(path=path.relative_to(ROOT).as_posix(), bytes=len(raw),
                    sha256=hashlib.sha256(raw).hexdigest())

    def test_exact_check_runtime_elf_and_explicit_producer_are_accepted(self):
        self.assertEqual(n.verify_proof(self.proof, self.source), self.build)
        self.assertEqual(n.writer_image(self.identity,
                                       producer='diag-admin-check'),
                         self.build)

    def test_missing_or_arbitrary_producer_cannot_select_a_legacy_bypass(self):
        for producer in (None, 'diag', 'kernel', 'other', '../diag-admin-check'):
            changed = copy.deepcopy(self.proof)
            if producer is None:
                changed.pop('producer')
            else:
                changed['producer'] = producer
            with self.subTest(producer=producer):
                with self.assertRaisesRegex(ValueError, 'producer must be'):
                    n.verify_proof(changed, self.source)
        with self.assertRaisesRegex(ValueError, 'unsupported log producer'):
            n.writer_image(self.identity, producer='../diag-admin-check')

    def test_real_uart_entry_marker_ticks_and_read_only_restart_are_fixed(self):
        mutations = [
            ('writer', []),
            ('writer', ['/bin/diag log ' + MARKER, 'exec /bin/linked']),
            ('writer', ['/bin/diag-admin-check history-write other 96',
                        'exec /bin/linked']),
            ('writer', ['/bin/diag-admin-check history-write ' + MARKER +
                        ' 97', 'exec /bin/linked']),
            ('restart', self.proof['writer']['uart_commands']),
            ('restart', self.proof['restart']['uart_commands'] + ['sleep 1']),
            ('restart', list(reversed(
                self.proof['restart']['uart_commands']))),
        ]
        for stage, commands in mutations:
            changed = copy.deepcopy(self.proof)
            changed[stage]['uart_commands'] = commands
            with self.subTest(stage=stage, commands=commands):
                with self.assertRaisesRegex(ValueError, 'actual write/read'):
                    n.verify_proof(changed, self.source)

    def test_wait_and_marker_are_strictly_bounded(self):
        for ticks in (None, True, 0, -1, 4097, '96'):
            changed = copy.deepcopy(self.proof)
            changed['drain_ticks'] = ticks
            with self.subTest(ticks=ticks):
                with self.assertRaisesRegex(ValueError, 'drain interval'):
                    n.verify_proof(changed, self.source)
        for marker in ('', 'x' * 65, 'a b', 'a;b', 'a\nb'):
            with self.subTest(marker=marker):
                with self.assertRaisesRegex(ValueError, 'bounded ASCII'):
                    n.commands(marker, 96)

    def test_check_artifacts_remain_unique_hash_bound_and_exactly_paired(self):
        duplicate = copy.deepcopy(self.identity)
        duplicate['artifacts'].append(duplicate['artifacts'][0])
        with self.assertRaisesRegex(ValueError, 'ambiguous producer'):
            n.writer_image(duplicate, producer='diag-admin-check')
        missing = copy.deepcopy(self.identity)
        missing['artifacts'].pop()
        with self.assertRaisesRegex(ValueError, 'missing or ambiguous'):
            n.writer_image(missing, producer='diag-admin-check')
        changed = bytearray(self.runtime)
        changed[-1] ^= 1
        self.runtime_path.write_bytes(changed)
        with self.assertRaisesRegex(ValueError, 'checksum mismatch'):
            n.writer_image(self.identity, producer='diag-admin-check')
        rehashed = copy.deepcopy(self.identity)
        rehashed['artifacts'][0] = self.artifact(self.runtime_path)
        with self.assertRaisesRegex(ValueError, 'runtime differs'):
            n.writer_image(rehashed, producer='diag-admin-check')
        self.runtime_path.write_bytes(self.runtime)
        self.elf_path.write_bytes(changed)
        rehashed = copy.deepcopy(self.identity)
        rehashed['artifacts'][1] = self.artifact(self.elf_path)
        with self.assertRaisesRegex(ValueError, 'runtime differs'):
            n.writer_image(rehashed, producer='diag-admin-check')

    def test_source_boot_high_water_and_original_wire_gates_still_apply(self):
        with self.assertRaisesRegex(ValueError, 'source is stale'):
            n.verify_proof(self.proof, dict(files=[]))
        changed = copy.deepcopy(self.proof)
        changed['restart']['stdout'] = changed['restart']['stdout'].replace(
            'log_sequence=31', 'log_sequence=30')
        with self.assertRaisesRegex(ValueError, 'recover the committed'):
            n.verify_proof(changed, self.source)
        for output in ('ADMIN_CHECK_FAIL stage=38 errno=110\n',
                       'diag-admin error=5\n'):
            changed = copy.deepcopy(self.proof)
            changed['writer']['stdout'] += output
            with self.subTest(output=output):
                with self.assertRaisesRegex(ValueError, 'command failed'):
                    n.verify_proof(changed, self.source)
        raw = event(build=BUILD)
        changed = copy.deepcopy(self.proof)
        changed['writer']['stdout'] = changed['writer']['stdout'].split(
            'disk_sequence=')[0] + row(raw)
        with self.assertRaisesRegex(ValueError, 'different build or boot'):
            n.verify_proof(changed, self.source)

    def test_run_emits_only_the_same_process_pair_and_explicit_producer(self):
        real_module = n.module
        calls = []
        medium = self.medium.read_bytes()

        def run(name, commands, store):
            """Replace only the VM boundary with file-bound raw fixtures."""
            self.assertEqual(name, self.directory.name)
            stage = 'writer' if not calls else 'restart'
            calls.append(list(commands))
            result = copy.deepcopy(self.proof[stage])
            result['uart_commands'] = list(commands)
            store.write_bytes(medium)
            result['disk'] = dict(sha256=hashlib.sha256(medium).hexdigest())
            return result

        def save(path, value):
            """Keep this synthetic receipt within its fixture directory."""
            path.write_text(json.dumps(value), encoding='utf-8')

        acceptance = SimpleNamespace(
            OUT=self.directory.parent, a=SimpleNamespace(
                snapshot=lambda: self.source), run=run, save=save,
            digest=lambda path: hashlib.sha256(path.read_bytes()).hexdigest())
        report = SimpleNamespace(source=lambda: self.source, row=self.artifact)
        modules = dict(acceptance=acceptance, report=report)

        def load(name):
            """Use production decoders and image binding without a VM."""
            return modules[name] if name in modules else real_module(name)

        destination = self.directory / 'synthetic-run'
        with patch.object(n, 'module', side_effect=load), patch.object(
                n.secrets, 'token_hex', return_value=MARKER[17:]):
            self.assertEqual(n.run(self.directory.name, destination, 96), 0)
        saved = json.loads((destination / 'proof.json').read_text(
            encoding='utf-8'))
        self.assertEqual(calls, list(n.commands(MARKER, 96)))
        self.assertEqual(saved['producer'], 'diag-admin-check')
        self.assertEqual(saved['proof']['producer'], 'diag-admin-check')
        self.assertEqual(saved['proof']['written']['hex'],
                         saved['proof']['recovered']['hex'])

if __name__ == '__main__':
    unittest.main(verbosity=2)
