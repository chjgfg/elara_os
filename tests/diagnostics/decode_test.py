"""Offline format, length, sequence and symbol identity guards."""
from pathlib import Path
import hashlib
import importlib.util
import json
import shutil
import subprocess
import struct
import time
import unittest
import zlib
ROOT = Path(__file__).resolve().parents[2]
SPEC = importlib.util.spec_from_file_location('diagnostics_decode', ROOT / 'tools/diagnostics/decode.py')
d = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(d)
def u64(b, at, value):
    struct.pack_into('<Q', b, at, value)
def event(sequence=1):
    b = bytearray(256)
    b[:4] = b'ELDE'
    struct.pack_into('<HHH', b, 4, 1, 256, 13)
    b[10] = 2
    u64(b, 40, sequence)
    u64(b, 48, 1)
    u64(b, 112, 0x1010)
    b[208:240] = bytes.fromhex('42' * 32)
    struct.pack_into('<I', b, 252, d.crc32c(b[:252]))
    return bytes(b)
def stream_event(sequence=1, cpu=0, generation=1, boot=0):
    b = bytearray(event(sequence))
    struct.pack_into('<H', b, 18, cpu)
    u64(b, 24, boot)
    u64(b, 48, generation)
    struct.pack_into('<I', b, 252, d.crc32c(b[:252]))
    return bytes(b)
def control(kind=2, cpu=0, generation=1, sequence=7, missed=3):
    b = bytearray(256)
    b[:8] = b'ELDS0001'
    for at, value in [(8, kind), (16, cpu), (24, generation), (32, sequence)]:
        u64(b, at, value)
    if kind == 2:
        u64(b, 40, missed)
    struct.pack_into('<I', b, 252, d.crc32c(b[:252]))
    return bytes(b)
def sample_event(reason=1, unavailable=True):
    b = bytearray(event())
    flags = 8 | 16 | 4
    if unavailable:
        flags |= 0x80 | (reason << 16)
    struct.pack_into('<I', b, 20, flags)
    for i, value in enumerate([0xffff_8000_0000_1234, 0x7fff_ffff_f000, 0x7fff_ffff_e000, 0x202]):
        u64(b, 112 + i * 8, value)
    struct.pack_into('<I', b, 252, d.crc32c(b[:252]))
    return bytes(b)
def crash():
    b = bytearray(4096)
    b[:8] = b'ELCRSH01'
    u64(b, 8, 1)
    u64(b, 16, 4096)
    u64(b, 24, 1)
    b[64:96] = bytes.fromhex('42' * 32)
    struct.pack_into('<I', b, 4092, zlib.crc32(b[:4092]))
    return bytes(b)
def elf():
    b = bytearray(512)
    b[:6] = b'\x7fELF\x02\x01'
    struct.pack_into('<H', b, 18, 62)
    u64(b, 40, 64)
    struct.pack_into('<HH', b, 58, 64, 3)
    struct.pack_into('<IIQQQQIIQQ', b, 128, 0, 2, 0, 0, 256, 24, 2, 0, 0, 24)
    struct.pack_into('<IIQQQQIIQQ', b, 192, 0, 3, 0, 0, 280, 8, 0, 0, 0, 0)
    struct.pack_into('<IBBHQQ', b, 256, 1, 2, 0, 1, 0x1000, 0x40)
    b[280:288] = b'\0timer\0\0'
    return bytes(b)

def normal_sector(sequence, identity=19, boot=7):
    b = bytearray(512)
    b[:8] = b'ELDLOG01'
    for at, value in [(8, 1), (16, identity), (24, sequence), (32, boot)]:
        u64(b, at, value)
    record = bytearray(event(sequence))
    u64(record, 24, boot)
    struct.pack_into('<I', record, 252, d.crc32c(record[:252]))
    b[64:320] = record
    struct.pack_into('<I', b, 508, zlib.crc32(b[:508]))
    return bytes(b)

def clear_header(generation, floor, high_water, identity=(19, 1)):
    b = bytearray(512)
    b[:8] = b'ELDCLR01'
    for at, value in [(8, 1), (16, identity[0]), (24, identity[1]), (32, generation),
            (40, floor), (48, high_water), (56, 0xc1ea17ed5afecafe)]:
        u64(b, at, value)
    struct.pack_into('<I', b, 508, zlib.crc32(b[:508]))
    return bytes(b)

def normal_disk(sequences=(128, 130, 131), headers=()):
    b = bytearray(192 * 512)
    for sequence in sequences:
        at = (64 + (sequence - 1) % 128) * 512
        b[at:at+512] = normal_sector(sequence)
    for generation, floor, high_water in headers:
        at = (2 + (generation - 1) % 2) * 512
        b[at:at+512] = clear_header(generation, floor, high_water)
    return b

class DecoderTests(unittest.TestCase):
    def test_mixed_stream_controls_keep_events_and_exact_frame_order(self):
        raw = (event(1) + control(sequence=7, missed=3) + event(7) +
            control(4, sequence=40) + event(40) + control(3, sequence=41))
        report = d.decode(raw)
        decoded = report['decoded']
        self.assertEqual([item['sequence'] for item in decoded['events']], [1, 7, 40])
        self.assertEqual(decoded['frames'], [dict(kind=kind, **{index: value}) for kind, index, value in [
            ('event', 'event_index', 0), ('control', 'control_index', 0),
            ('event', 'event_index', 1), ('control', 'control_index', 1),
            ('event', 'event_index', 2), ('control', 'control_index', 2)]])
        self.assertEqual(decoded['controls'], [
            dict(type=2, status='gap', cpu=0, generation=1, next_sequence=7, missed=3),
            dict(type=4, status='scan', cpu=0, generation=1, next_sequence=40),
            dict(type=3, status='end', cpu=0, generation=1, next_sequence=41)])
        self.assertEqual(d.import_json(json.loads(json.dumps(report))), raw)
        self.assertEqual(set(d.decode(event())['decoded']), {'events', 'gaps', 'ordering'})

    def test_control_first_empty_end_and_unsigned_cursor_boundaries(self):
        maximum = 2**64 - 1
        for raw in [control() + event(7), control(3, sequence=1),
                control(4, generation=maximum, sequence=maximum),
                stream_event(maximum-1, generation=maximum) +
                control(3, generation=maximum, sequence=maximum)]:
            with self.subTest(raw_length=len(raw)):
                report = d.decode(raw)
                self.assertEqual(report['kind'], 'events')
                self.assertEqual(d.import_json(json.loads(json.dumps(report))), raw)
        # Per-CPU cursors are independent; no global causality is invented.
        raw = (stream_event(8, cpu=0) + control(4, cpu=1, generation=2, sequence=1) +
            control(3, cpu=0, sequence=9) + stream_event(1, cpu=1, generation=2))
        self.assertEqual(len(d.decode(raw)['decoded']['events']), 2)

    def test_control_crc_type_cursor_reserved_and_gap_bounds_fail_closed(self):
        for kind in [0, 1, 5, 6, 8, 9, 11, 2**64-1]:
            with self.subTest(kind=kind), self.assertRaisesRegex(d.DecodeError, 'control type'):
                d.decode(control(kind))
        for raw in [control(cpu=2), control(generation=0), control(sequence=0),
                control(missed=0), control(missed=7), control(missed=2**64-1)]:
            with self.subTest(raw=raw.hex()), self.assertRaises(d.DecodeError):
                d.decode(raw)
        for kind, at in [(2, 48), (2, 251), (3, 40), (3, 251), (4, 40), (4, 251)]:
            raw = bytearray(control(kind))
            raw[at] = 1
            struct.pack_into('<I', raw, 252, d.crc32c(raw[:252]))
            with self.subTest(kind=kind, offset=at), self.assertRaisesRegex(d.DecodeError, 'reserved'):
                d.decode(raw)
        raw = bytearray(control())
        raw[32] ^= 1
        with self.assertRaisesRegex(d.DecodeError, 'checksum'):
            d.decode(raw)
        for raw in [control()[:-1], control() + b'X', b'ELDS0002' + control()[8:]]:
            with self.assertRaises(d.DecodeError): d.decode(raw, 'events')

    def test_mixed_stream_rejects_backward_or_unbound_cursor_transitions(self):
        for raw in [event(7) + control(sequence=10, missed=3),
                event(7) + control(3, sequence=7), event(7) + control(4, sequence=7),
                control(sequence=7) + event(6), control(4, sequence=8) + event(7),
                control(3, sequence=8) + event(7),
                event(7) + control(3, generation=2, sequence=8),
                control(3, sequence=1) + stream_event(1, generation=2),
                event(1) + control(4, sequence=2) + stream_event(2, boot=1),
                stream_event(1, cpu=2) + control(3), stream_event(1, generation=0) + control(3),
                event(0) + control(3), event(2**64-1) + control(3)]:
            with self.subTest(raw=raw.hex()), self.assertRaises(d.DecodeError):
                d.decode(raw)
        # Legacy event-only exports retain their established separate-key scope.
        self.assertEqual(len(d.decode(event(1) + stream_event(1, generation=2))['decoded']['events']), 2)

    def test_mixed_json_cannot_drop_reorder_or_rewrite_control_semantics(self):
        original = d.decode(control() + event(7) + control(3, sequence=8))
        for mutation in ['drop', 'reorder', 'rewrite', 'metadata']:
            report = json.loads(json.dumps(original))
            if mutation == 'drop': del report['decoded']['controls']
            elif mutation == 'reorder': report['decoded']['frames'].reverse()
            elif mutation == 'rewrite': report['decoded']['controls'][0]['missed'] += 1
            else: report['decoded']['control_scope'] = 'global'
            with self.subTest(mutation=mutation), self.assertRaises(d.DecodeError):
                d.import_json(report)

    def test_mixed_symbolization_ignores_controls_and_keeps_samples(self):
        raw = elf()
        manifest = dict(schema='elara.diagnostics.symbols.v1', build='42'*32,
            images=[dict(name='kernel', sha256=hashlib.sha256(raw).hexdigest(), load_bias=0)])
        report = d.decode(control() + event(7) + control(3, sequence=8))
        addresses = d.symbolize(report, manifest, raw, 'kernel')['addresses']
        self.assertEqual(len(addresses), 1)
        self.assertEqual(addresses[0]['symbol'], 'timer')

    def test_log_disk_legacy_identity_rotation_and_complete_raw_roundtrip(self):
        raw = normal_disk()
        report = d.log_disk(raw)
        parsed = report['decoded']
        self.assertEqual(report['kind'], 'log-disk')
        self.assertEqual(parsed['ledger']['status'], 'legacy-empty')
        self.assertEqual((parsed['floor'], parsed['earliest'], parsed['latest'], parsed['clear_generation']), (1, 4, 131, 0))
        self.assertEqual([entry['sequence'] for entry in parsed['entries']], [128, 130, 131])
        self.assertEqual(d.import_json(json.loads(json.dumps(report))), raw)
        empty = d.decode(normal_disk(()), 'log-disk')['decoded']
        self.assertEqual((empty['earliest'], empty['latest']), (1, 0))
        self.assertEqual(empty['entries'], [])

    def test_log_disk_clear_floor_hides_bytes_and_retains_high_water_after_empty(self):
        raw = normal_disk(headers=((1, 131, 130),))
        report = d.log_disk(raw)
        parsed = report['decoded']
        self.assertEqual((parsed['floor'], parsed['earliest'], parsed['high_water'], parsed['clear_generation']), (131, 131, 131, 1))
        self.assertEqual([entry['sequence'] for entry in parsed['entries']], [131])
        self.assertFalse(parsed['clear_is_secure_erasure'])
        self.assertIn(normal_sector(128).hex(), report['raw_hex'])
        self.assertEqual(d.import_json(json.loads(json.dumps(report))), raw)
        raw[3*512:4*512] = clear_header(2, 132, 131)
        empty = d.log_disk(raw)['decoded']
        self.assertEqual((empty['earliest'], empty['latest'], empty['clear_generation']), (132, 131, 2))
        self.assertEqual(empty['entries'], [])
        no_ring = d.log_disk(normal_disk((), ((1, 10, 9),)))['decoded']
        self.assertEqual((no_ring['earliest'], no_ring['high_water']), (10, 9))

    def test_log_disk_never_falls_back_from_bad_clear_copy(self):
        original = normal_disk(headers=((1, 129, 130), (2, 132, 131)))
        for at, value in [(8, 2), (16, 20), (24, 2), (32, 0), (40, 0),
                (48, 2**63), (56, 0), (64, 1)]:
            raw = bytearray(original)
            u64(raw, 3*512 + at, value)
            struct.pack_into('<I', raw, 4*512-4, zlib.crc32(raw[3*512:4*512-4]))
            with self.subTest(offset=at), self.assertRaises(d.DecodeError):
                d.log_disk(raw)
        bad_crc = bytearray(original)
        # High-water 131 -> 135 is otherwise valid: checksum is the sole gate.
        bad_crc[3*512+48] ^= 4
        with self.assertRaisesRegex(d.DecodeError, 'checksum'):
            d.log_disk(bad_crc)
        for headers in [((3, 132, 131),), ((1, 129, 130), (4, 132, 131)),
                ((1, 130, 130), (2, 129, 131)), ((1, 129, 130), (2, 129, 129))]:
            with self.subTest(headers=headers), self.assertRaises(d.DecodeError):
                d.log_disk(normal_disk(headers=headers))

    def test_log_disk_checks_ring_slot_boot_identity_and_region(self):
        for mutation in ['slot', 'boot', 'identity', 'checksum']:
            raw = normal_disk((1,))
            if mutation == 'slot':
                raw[65*512:66*512] = raw[64*512:65*512]
                raw[64*512:65*512] = bytes(512)
            elif mutation == 'identity':
                raw[65*512:66*512] = normal_sector(2, identity=20)
            elif mutation == 'boot':
                u64(raw, 64*512+32, 8)
                struct.pack_into('<I', raw, 65*512-4, zlib.crc32(raw[64*512:65*512-4]))
            else:
                raw[64*512+64] ^= 1
            with self.subTest(mutation=mutation), self.assertRaises(d.DecodeError):
                d.log_disk(raw)
        raw = normal_disk((1,), ((1, 1, 1),))
        raw[64*512:65*512] = normal_sector(1, identity=20)
        with self.assertRaises(d.DecodeError): d.log_disk(raw)
        for first, capacity in [(True, 128), (63, 128), (64, 127), (64, 0), (2**64, 128)]:
            with self.subTest(first=first, capacity=capacity), self.assertRaises(d.DecodeError):
                d.log_disk(normal_disk(), first, capacity)
        for raw in [bytes(191*512), bytes(192*512-1), bytes(d.MAX_INPUT+512)]:
            with self.assertRaises(d.DecodeError): d.log_disk(raw)

    def test_log_disk_import_rejects_semantic_and_region_tampering(self):
        original = d.log_disk(normal_disk(headers=((1, 131, 130),)))
        for target in ['floor', 'high_water', 'clear_generation']:
            report = json.loads(json.dumps(original))
            report['decoded'][target] += 1
            with self.subTest(target=target), self.assertRaises(d.DecodeError):
                d.import_json(report)
        for region in [dict(first=63, capacity=128), dict(first=64, capacity=128, extra=1), None]:
            report = dict(original, region=region)
            with self.subTest(region=region), self.assertRaises(d.DecodeError):
                d.import_json(report)

    def test_log_disk_symbolization_uses_only_visible_records(self):
        raw = elf()
        manifest = dict(schema='elara.diagnostics.symbols.v1', build='42'*32,
            images=[dict(name='kernel', sha256=hashlib.sha256(raw).hexdigest(), load_bias=0)])
        report = d.log_disk(normal_disk((1, 2), ((1, 2, 2),)))
        addresses = d.symbolize(report, manifest, raw, 'kernel')['addresses']
        self.assertEqual(len(addresses), 1)
        self.assertEqual(addresses[0]['symbol'], 'timer')

    def test_normal_log_rotation_crc_gaps_and_roundtrip(self):
        data = bytearray(128 * 512)
        for slot, sequence in [(0, 130), (1, 131), (127, 128)]:
            at = slot * 512
            data[at:at+8] = b'ELDLOG01'
            for offset, value in [(8, 1), (16, 19), (24, sequence), (32, 7)]:
                u64(data, at + offset, value)
            data[at+64:at+320] = event(sequence)
            struct.pack_into('<I', data, at+508, zlib.crc32(data[at:at+508]))
        report = d.decode(bytes(data))
        self.assertEqual([e['sequence'] for e in report['decoded']['entries']], [128, 130, 131])
        self.assertEqual(report['decoded']['gaps'], [dict(identity=19, after=128, before=130)])
        self.assertEqual(d.import_json(json.loads(json.dumps(report))), data)
        data[64] ^= 1
        bad = d.decode(bytes(data))
        self.assertEqual(bad['decoded']['damaged'], [dict(slot=0, reason='log sector checksum')])
        self.assertEqual(len(bad['decoded']['entries']), 2)
    def test_disk_commit_marker_checksum_identity_and_truncation(self):
        data = bytearray(64 * 512)
        raw = crash()
        at = 16 * 512
        data[at:at+8] = b'ELCDSK01'
        for offset, value in [(8, 1), (16, 4096), (24, 1), (32, 0), (40, 17), (48, 3), (56, zlib.crc32(raw)), (64, 0xc01117ed5afecafe)]:
            u64(data, at + offset, value)
        struct.pack_into('<I', data, at+508, zlib.crc32(data[at:at+508]))
        data[at+512:at+512+4096] = raw
        self.assertEqual(d.recover_disk(bytes(data), identity=(17, 3))['status'], 'recovered')
        self.assertEqual(d.recover_disk(bytes(data), identity=(17, 4))['status'], 'damaged')
        original = bytes(data)
        data[at+72] = 1
        struct.pack_into('<I', data, at+508, zlib.crc32(data[at:at+508]))
        self.assertEqual(d.recover_disk(bytes(data))['status'], 'damaged')
        data[:] = original
        u64(data, at+40, 0)
        struct.pack_into('<I', data, at+508, zlib.crc32(data[at:at+508]))
        self.assertEqual(d.recover_disk(bytes(data))['status'], 'damaged')
        data[:] = original
        data[at+64] ^= 1
        self.assertEqual(d.recover_disk(bytes(data))['status'], 'damaged')
        with self.assertRaises(d.DecodeError): d.recover_disk(bytes(data[:100]))
    def test_event_and_crash_roundtrip(self):
        for raw in [event(), crash()]:
            obj = d.decode(raw)
            self.assertEqual(d.import_json(json.loads(json.dumps(obj))), raw)
        raw = bytearray(512)
        raw[:8] = b'ELCTX001'
        u64(raw, 8, 4)
        u64(raw, 24, 2 | 256 | 512 | 1024 | 32 | (1 << 16))
        context = d.context(raw)
        self.assertFalse(context['availability']['vector'])
        self.assertFalse(context['availability']['error_code'])
        self.assertFalse(context['availability']['cr3'])
        self.assertEqual(context['identity_source'], 'unavailable')
        u64(raw, 24, 2 | 2048 | (1 << 16))
        self.assertEqual(d.context(raw)['identity_source'], 'cached-last-observed')
        raw = bytearray(crash())
        for flags, expected in [(8192, 'unavailable'), (4096, 'cached-last-observed')]:
            u64(raw, 40, flags)
            struct.pack_into('<I', raw, 4092, zlib.crc32(raw[:4092]))
            self.assertEqual(d.crash(raw)['resources_source'], expected)
    def test_timer_sample_reports_registers_and_stack_reason(self):
        report = d.decode(sample_event())
        sample = report['decoded']['events'][0]['sample']
        self.assertEqual(sample['instruction_pointer'], 0xffff_8000_0000_1234)
        self.assertEqual(sample['stack_pointer'], 0x7fff_ffff_f000)
        self.assertEqual(sample['frame_pointer'], 0x7fff_ffff_e000)
        self.assertEqual(sample['rflags'], 0x202)
        self.assertEqual(sample['stack_status'], 'unavailable')
        self.assertEqual(sample['stack_frames'], [])
        self.assertEqual(sample['stack_reason_code'], 1)
        self.assertEqual(sample['stack_reason'], 'IRQ path lacks validated mapping access')
        self.assertEqual(d.import_json(json.loads(json.dumps(report))), sample_event())
        self.assertEqual(d.event(sample_event(unavailable=False))['sample']['stack_reason'], None)

        for bad in [sample_event(reason=2), sample_event(reason=0)]:
            with self.assertRaises(d.DecodeError):
                d.event(bad)
        bad_kind = bytearray(sample_event())
        struct.pack_into('<H', bad_kind, 8, 4)
        struct.pack_into('<I', bad_kind, 252, d.crc32c(bad_kind[:252]))
        with self.assertRaises(d.DecodeError):
            d.event(bytes(bad_kind))
    def test_crash_stack_reason_preserves_legacy_context_layout(self):
        raw = bytearray(512)
        raw[:8] = b'ELCTX001'
        u64(raw, 8, 4)
        u64(raw, 24, 2 | (1 << 16))
        decoded = d.context(raw)
        self.assertEqual(decoded['stack_capture'], dict(status='unavailable', frames=[],
            reason_code=1, reason='capture not attempted', legacy_reason_unspecified=False))
        self.assertEqual(raw[:8], b'ELCTX001')
        self.assertEqual(d.word(raw, 24), 2 | (1 << 16))

        legacy = bytearray(raw)
        u64(legacy, 24, 2)
        self.assertTrue(d.context(legacy)['stack_capture']['legacy_reason_unspecified'])
        bad = bytearray(raw)
        u64(bad, 24, 2 | (2 << 16))
        with self.assertRaises(d.DecodeError):
            d.context(bad)

        captured = bytearray(raw)
        u64(captured, 24, 0)
        u64(captured, 304, 1)
        u64(captured, 312, 1)
        u64(captured, 320, 0xffff_8000_0000_1234)
        capture = d.context(captured)['stack_capture']
        self.assertEqual(capture['status'], 'captured')
        self.assertEqual(capture['frames'], [0xffff_8000_0000_1234])
    def test_malicious_lengths_versions_and_corruption(self):
        for raw in [event()[:-1], crash()[:-1], b'\0' * 256]:
            with self.assertRaises(d.DecodeError): d.decode(raw)
        for at in [4, 6, 40, 144, 255]:
            raw = bytearray(event()); raw[at] ^= 1
            with self.assertRaises(d.DecodeError): d.decode(bytes(raw))
    def test_sequence_gaps_and_reordering(self):
        obj = d.decode(event(1) + event(4))
        self.assertEqual(obj['decoded']['gaps'], [dict(cpu=0, generation=1, after=1, before=4)])
        with self.assertRaises(d.DecodeError): d.decode(event(4) + event(1))
    def test_json_semantic_tampering(self):
        obj = d.decode(event()); obj['decoded']['events'][0]['sequence'] = 300
        with self.assertRaises(d.DecodeError): d.import_json(obj)
    def test_serial_frames_gap_duplicate_corruption(self):
        raw = crash()
        frames = [b'ELDCR01 ' + b' '.join(('%016x' % x).encode() for x in [4, i, len(raw), len(chunk), zlib.crc32(chunk)]) + b' ' + chunk.hex().encode() for i, chunk in enumerate(raw[j:j+64] for j in range(0, len(raw), 64))]
        self.assertEqual(d.serial(b'normal stdout\n' + b'\n'.join(frames)), raw)
        for broken in [frames[:-1], frames + frames[:1], [frames[0][:-1] + b'z'] + frames[1:]]:
            with self.assertRaises(d.DecodeError): d.serial(b'\n'.join(broken))
    def test_explicit_elf_build_and_digest_binding(self):
        raw = elf()
        manifest = dict(schema='elara.diagnostics.symbols.v1', build='42' * 32, images=[dict(name='kernel', sha256=hashlib.sha256(raw).hexdigest(), load_bias=0)])
        result = d.symbolize(d.decode(event()), manifest, raw, 'kernel')
        self.assertEqual(result['addresses'][0]['symbol'], 'timer')
        self.assertEqual(result['addresses'][0]['offset'], 16)
        for bad_manifest, bad_elf in [(dict(manifest, build='41' * 32), raw), (manifest, raw + b'wrong')]:
            with self.assertRaises(d.DecodeError): d.symbolize(d.decode(event()), bad_manifest, bad_elf, 'kernel')
        capsule = bytearray(crash())
        u64(capsule, 96, 2)
        capsule[512:520] = b'ELCTX001'
        u64(capsule, 520, 3)
        u64(capsule, 536, 2 | (1 << 16))
        u64(capsule, 632, 1 << 17)
        u64(capsule, 512 + 128 + 17 * 8, 0x1010)
        struct.pack_into('<I', capsule, 4092, zlib.crc32(capsule[:4092]))
        with self.assertRaises(d.DecodeError):
            d.symbolize(d.decode(bytes(capsule)), manifest, raw, 'kernel')
        capsule[896:928] = bytes.fromhex('42' * 32)
        struct.pack_into('<I', capsule, 4092, zlib.crc32(capsule[:4092]))
        self.assertEqual(d.symbolize(d.decode(bytes(capsule)), manifest, raw, 'kernel')['addresses'][0]['symbol'], 'timer')
    def test_elf_lengths_and_non_function_addresses(self):
        raw = bytearray(elf()); u64(raw, 40, 2**64 - 1)
        with self.assertRaises(d.DecodeError): d.elf_symbols(bytes(raw))
        raw = elf()
        manifest = dict(schema='elara.diagnostics.symbols.v1', build='42' * 32, images=[dict(name='kernel', sha256=hashlib.sha256(raw).hexdigest(), load_bias=0x10000)])
        self.assertEqual(d.symbolize(d.decode(event()), manifest, raw, 'kernel')['addresses'][0]['status'], 'outside known function bounds')
class ProductionMixedStreamTests(unittest.TestCase):
    """Actual main.c/SDK, intercepted syscall: not a kernel or VM claim."""
    @classmethod
    def setUpClass(cls):
        spec = importlib.util.spec_from_file_location('mixed_cli_fixture',
            ROOT / 'tests/diagnostics/cli_retry_test.py')
        cls.fixture = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(cls.fixture)
        source = cls.fixture.native_source(cls.fixture.APP.read_text(encoding='utf-8'))
        marker = '}else if(op==EL_DIAG_HISTORY||op==EL_DIAG_EVENTS||op==EL_DIAG_TRACE_EXPORT||op==EL_DIAG_FOLLOW){'
        if source.count(marker) != 1:
            raise AssertionError('unique intercepted stream boundary changed')
        payload = r'''
    }else if((op==EL_DIAG_EVENTS||op==EL_DIAG_TRACE_EXPORT)&&
             (!strcmp(fixture_mode,"mixed")||!strcmp(fixture_mode,"control-first"))){
        unsigned first=!strcmp(fixture_mode,"control-first");
        unsigned step=call+(first?1:0);
        el_u64 sequence=first?(step<3?11:44):(step==0?11:step<3?20:53);
        if(step==1||step==3||step==5){
            el_u64 kind=step==1?2:step==3?4:3;
            if(step==5)sequence++;
            memcpy(out,"ELDS0001",8);fixture_put(out+8,kind,8);
            fixture_put(out+16,r[1],8);fixture_put(out+24,1,8);
            fixture_put(out+32,sequence,8);
            if(kind==2)fixture_put(out+40,first?3:4,8);
        }else{
            memcpy(out,"ELDE",4);fixture_put(out+4,1,2);fixture_put(out+6,256,2);
            fixture_put(out+8,12,2);fixture_put(out+18,r[1],2);
            fixture_put(out+40,sequence,8);fixture_put(out+48,1,8);
            fixture_put(out+106,1,2);out[144]='X';
        }
        fixture_put(out+252,el_diag_crc(out,252),4);result=256;
    '''
        source = source.replace(marker, payload + marker, 1)
        cls.output = ROOT / 'target/diagnostics' / ('mixed-cli-' + str(time.time_ns()))
        cls.output.mkdir(parents=True, exist_ok=False)
        compiler = shutil.which('gcc') or shutil.which('cc')
        if compiler:
            compiler = [compiler]
        else:
            zig = Path('D:/develop/workspace/rust_workspace/elara_os/target/platform-tools/zig-x86_64-windows-0.14.1/zig.exe')
            if not zig.is_file(): raise FileNotFoundError('an existing native C compiler is required')
            compiler = [str(zig), 'cc']
        cls.binary = cls.output / 'production-mixed.exe'
        path = cls.output / 'production-mixed.c'
        path.write_text(source, encoding='utf-8', newline='\n')
        cls.command = [*compiler, '-std=c11', '-O1', '-Wall', '-Wextra', '-Werror',
            '-Wno-unused-function', '-Wno-misleading-indentation', str(path), '-o', str(cls.binary)]
        result = subprocess.run(cls.command, capture_output=True, text=True, encoding='utf-8', timeout=180)
        if result.returncode:
            raise AssertionError('strict production CLI fixture compile failed:\n' + result.stdout + result.stderr)

    def test_production_events_and_trace_binary_preserve_gap_scan_order_and_roundtrip(self):
        for args in [['events'], ['trace', 'export', '--session', '1']]:
            for mode, sequences, controls, calls in [('mixed', [11, 20, 53], [20, 53], 6),
                    ('control-first', [11, 44], [11, 44], 5)]:
                with self.subTest(args=args, mode=mode):
                    r = self.fixture.CliRetryTests.run_cli(self,
                        [*args, '--cpu', '0', '--limit', '8', '--binary'],
                        mode=mode, busy=0, short=17)
                    self.assertEqual((r['exit'], r['calls'], r['stderr']), (0, calls, b''))
                    report = d.decode(r['stdout'])
                    decoded = report['decoded']
                    self.assertEqual([e['sequence'] for e in decoded['events']], sequences)
                    self.assertEqual([c['status'] for c in decoded['controls']], ['gap', 'scan'])
                    self.assertEqual([c['next_sequence'] for c in decoded['controls']], controls)
                    self.assertEqual(len(decoded['frames']), len(sequences) + 2)
                    gap_at = 0 if mode == 'control-first' else 256
                    self.assertEqual(r['stdout'][gap_at:gap_at+256],
                        control(sequence=controls[0], missed=3 if mode == 'control-first' else 4))
                    self.assertEqual(d.import_json(json.loads(json.dumps(report))), r['stdout'])
                    (self.output / (mode + '-' + args[0] + '.bin')).write_bytes(r['stdout'])
                    (self.output / (mode + '-' + args[0] + '.json')).write_text(
                        json.dumps(report, indent=2) + '\n', encoding='utf-8')

if __name__ == '__main__': unittest.main(verbosity=2)
