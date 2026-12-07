"""Check that the public C diagnostic ABI matches the Rust implementation."""
from pathlib import Path
import re
import unittest

ROOT = Path(__file__).resolve().parents[2]
HEADER = (ROOT / 'src/user_runtime/sdk/diagnostics/diagnostics.h').read_text(encoding='utf-8')
CHECKS = (ROOT / 'src/user_runtime/apps/diagnostics/checks.c').read_text(encoding='utf-8')
APP = (ROOT / 'src/user_runtime/apps/diagnostics/main.c').read_text(encoding='utf-8')
RUNTIME_TESTS = (ROOT / 'src/user_runtime/diagnostics_tests.rs').read_text(encoding='utf-8')
RUNTIME = (ROOT / 'src/user_runtime/diagnostics.rs').read_text(encoding='utf-8')
SYSCALL = (ROOT / 'src/user_runtime/syscall.rs').read_text(encoding='utf-8')
EVENT = (ROOT / 'src/diagnostics/event.rs').read_text(encoding='utf-8')
CRASH = (ROOT / 'src/diagnostics/crash.rs').read_text(encoding='utf-8')
SYSCALL_TIMINGS = (ROOT / 'src/diagnostics/syscall.rs').read_text(encoding='utf-8')
STATS = (ROOT / 'src/diagnostics/stats.rs').read_text(encoding='utf-8')


def enum_values(prefix):
    found = {}
    for body in re.findall(r'enum\s*\{([^}]*)\};', HEADER, re.S):
        values = {name: int(raw, 0) for name, raw in re.findall(
            r'\b(EL_DIAG_[A-Z0-9_]+)\s*=\s*(0x[0-9a-fA-F]+|[0-9]+)', body)}
        found.update({name: value for name, value in values.items() if name.startswith(prefix)})
    if not found:
        raise AssertionError(f'missing C enum {prefix}')
    return found


def rust_const(source, name):
    match = re.search(r'\bconst\s+' + re.escape(name) + r'\s*:\s*\w+\s*=\s*(0x[0-9a-fA-F_]+|[0-9]+)(?:\s*<<\s*([0-9]+))?', source)
    if not match:
        raise AssertionError(f'missing Rust constant {name}')
    return int(match.group(1).replace('_', ''), 0) << int(match.group(2) or '0')


def c_string(name):
    match = re.search(r'#define\s+' + re.escape(name) + r'\s+"([^"]*)"', HEADER)
    if not match:
        raise AssertionError(f'missing C string constant {name}')
    return match.group(1)


def rust_operations():
    return {name: int(value) for name, value in re.findall(
        r'pub\s+const\s+(OP_[A-Z0-9_]+)\s*:\s*u64\s*=\s*([0-9]+)\s*;', RUNTIME)}


def operation_arm_values(source, marker, ops, occurrence=0):
    start = -1
    for _ in range(occurrence + 1):
        start = source.index(marker, start + 1)
    opening = source.index('{', start)
    depth = 0
    closing = None
    for pos in range(opening, len(source)):
        if source[pos] == '{':
            depth += 1
        elif source[pos] == '}':
            depth -= 1
            if depth == 0:
                closing = pos
                break
    if closing is None:
        raise AssertionError(f'unclosed Rust match: {marker}')
    result = set()
    token = r'OP_[A-Z0-9_]+'
    arm = token + r'(?:\s*\.\.=\s*' + token + r')?'
    arms = re.findall(r'(?m)^\s*(' + arm + r'(?:\s*\|\s*' + arm + r')*)\s*=>', source[opening + 1:closing])
    for arm in arms:
        for part in arm.split('|'):
            if '..=' in part:
                first, last = (ops[value.strip()] for value in part.split('..='))
                result.update(range(first, last + 1))
            else:
                result.add(ops[part.strip()])
    return result


def rust_enum(source, name):
    match = re.search(r'pub\s+enum\s+' + re.escape(name) + r'\s*\{([^}]*)\}', source, re.S)
    if not match:
        raise AssertionError(f'missing Rust enum {name}')
    return {variant: int(value) for variant, value in re.findall(
        r'\b([A-Za-z][A-Za-z0-9_]*)\s*=\s*([0-9]+)', match.group(1))}


def rust_wire_offsets():
    offsets = {}
    aliases = {
        'clock.domain': 'CLOCK_DOMAIN', 'clock.ticks': 'CLOCK_TICKS',
        'identity.namespace': 'NAMESPACE', 'identity.pid': 'PID', 'identity.tid': 'TID',
        'identity.slot': 'SLOT', 'identity.generation': 'TASK_GENERATION',
        'text_len': 'TEXT_LENGTH',
    }
    for at, field in re.findall(r'\((\d+),\s*self\.(boot|session|sequence|generation|clock\.domain|clock\.ticks|identity\.namespace|identity\.pid|identity\.tid)\)', EVENT):
        offsets[aliases.get(field, field.upper().replace('.', '_'))] = int(at)
    for at, field in re.findall(r'put(?:16|32)\(&mut b,\s*(\d+),\s*self\.(kind|id|module|cpu|flags|identity\.slot|identity\.generation|clock\.flags|text_len)(?:\s+as\s+u16)?\)', EVENT):
        offsets[aliases.get(field, field.upper().replace('.', '_'))] = int(at)
    offsets['VERSION'] = int(re.search(r'put16\(&mut b,\s*(\d+),\s*FORMAT_VERSION\)', EVENT).group(1))
    offsets['LENGTH'] = int(re.search(r'put16\(&mut b,\s*(\d+),\s*EVENT_BYTES\s+as\s+u16\)', EVENT).group(1))
    offsets['VALUES'] = int(re.search(r'put64\(&mut b,\s*(\d+)\s*\+\s*i\s*\*\s*8', EVENT).group(1))
    offsets['TEXT'] = int(re.search(r'b\[(\d+)\.\.(\d+)\]\.copy_from_slice\(&self\.text\)', EVENT).group(1))
    offsets['BUILD'] = int(re.search(r'b\[(\d+)\.\.(\d+)\]\.copy_from_slice\(&self\.build\)', EVENT).group(1))
    return offsets


class DiagnosticsAbiTests(unittest.TestCase):
    def test_syscall_duration_domains_sources_and_missing_flags_match_rust(self):
        c = enum_values('EL_DIAG_SYSCALL_')
        names = ('CLOCK_BASE', 'BUSY', 'CLOCK_UNAVAILABLE', 'CLOCK_DOMAIN', 'CLOCK_REVERSED',
                 'EXHAUSTED', 'MISSING_UNCOUNTED', 'ZERO_DELTA', 'FLAGS_ALL',
                 'TIMING_COARSE_RUNTIME_TICKS', 'TIMING_HARDWARE_TSC')
        self.assertEqual(set(c), {'EL_DIAG_SYSCALL_' + name for name in names})
        for name in names:
            with self.subTest(constant=name):
                self.assertEqual(c['EL_DIAG_SYSCALL_' + name], rust_const(SYSCALL_TIMINGS, 'SYSCALL_' + name))
        self.assertEqual(c['EL_DIAG_SYSCALL_CLOCK_BASE'], 0x200)
        self.assertEqual(enum_values('EL_DIAG_SERVICE_'),
                         {'EL_DIAG_SERVICE_HARDWARE_CLOCK_BASE': rust_const(SYSCALL_TIMINGS, 'SYSCALL_CLOCK_BASE'),
                          'EL_DIAG_SERVICE_COARSE_CLOCK_BASE': rust_const(SYSCALL_TIMINGS, 'SERVICE_COARSE_CLOCK_BASE')})
        self.assertEqual(c['EL_DIAG_SYSCALL_FLAGS_ALL'], 127)
        self.assertEqual(c['EL_DIAG_SYSCALL_TIMING_COARSE_RUNTIME_TICKS'], 1 << 16)
        self.assertEqual(c['EL_DIAG_SYSCALL_TIMING_HARDWARE_TSC'], 1 << 17)
        generic = enum_values('EL_DIAG_TIMING_')
        self.assertEqual(generic, {'EL_DIAG_TIMING_COARSE_RUNTIME_TICKS': 1 << 16,
                                   'EL_DIAG_TIMING_HARDWARE_TSC': 1 << 17})
        for name, value in generic.items():
            self.assertEqual(value, c[name.replace('EL_DIAG_', 'EL_DIAG_SYSCALL_', 1)])
        self.assertIn('w26..30=cpu/0/0/missing/flags', HEADER)
        self.assertIn('excluding pre-Guard queueing', HEADER)

    def test_sync_io_service_appends_metric_without_reusing_async_completion(self):
        self.assertEqual(enum_values('EL_DIAG_METRIC_'), {'EL_DIAG_METRIC_SYNC_IO_SERVICE': 12})
        metrics = rust_enum(STATS, 'Metric')
        self.assertEqual(metrics['SyncIoService'], 12)
        self.assertEqual(metrics['IoComplete'], 6)
        self.assertEqual({name: value for name, value in metrics.items() if name != 'SyncIoService'},
                         dict(Runtime=0, Wait=1, Syscall=2, SyscallError=3, Irq=4, IoQueue=5, IoComplete=6,
                              PageFault=7, Reclaim=8, AllocationFailure=9, UserLog=10, Drop=11))
        self.assertIn('independent ledger is never merged', HEADER)
        self.assertIn('Original metric6 remains asynchronous completion', HEADER)

    def test_syscall_and_operation_numbers_match_handler(self):
        c = enum_values('EL_DIAG_')
        operation_names = {
            'STATUS', 'LOG', 'EVENTS', 'STATS', 'SNAPSHOT', 'TRACE_START',
            'TRACE_STOP', 'TRACE_SHOW', 'TRACE_EXPORT', 'PROFILE_START',
            'PROFILE_STOP', 'PROFILE_REPORT', 'CRASH_LIST', 'CRASH_READ',
            'CRASH_CLEAR', 'CLEAR', 'FREEZE', 'FOLLOW', 'RESTRICT', 'HISTORY', 'HISTORY_CLEAR'}
        operations = {name.removeprefix('EL_DIAG_'): value for name, value in c.items()
                      if name.removeprefix('EL_DIAG_') in operation_names}
        self.assertEqual(set(operations), operation_names)
        self.assertEqual(set(operations.values()), set(range(21)))
        rust_ops = rust_operations()
        self.assertEqual(rust_ops, {'OP_' + name: value for name, value in operations.items()})
        implementation = operation_arm_values(RUNTIME, 'match op {', rust_ops, occurrence=1)
        self.assertEqual(implementation, set(operations.values()))
        required_rights = operation_arm_values(RUNTIME, 'let required = match op {', rust_ops)
        self.assertEqual(required_rights, set(operations.values()))

        denied = re.search(r'static const el_u64 denied\[\]\s*=\s*\{([^}]*)\};', CHECKS, re.S)
        self.assertIsNotNone(denied)
        denied_names = re.findall(r'EL_DIAG_[A-Z0-9_]+', denied.group(1))
        expected_denied = {name for name in c if name in {
            'EL_DIAG_' + operation for operation in operations} and name != 'EL_DIAG_RESTRICT'}
        self.assertEqual(len(denied_names), len(set(denied_names)))
        self.assertEqual(set(denied_names), expected_denied)
        model_required = re.search(
            r'fn permission_precedes_pointer_clear_and_backend_side_effects\(\).*?let required = \[(.*?)\n    \];',
            RUNTIME_TESTS, re.S)
        self.assertIsNotNone(model_required, 'the exhaustive permission matrix must remain present')
        model_names = re.findall(r'diag_sys::(OP_[A-Z0-9_]+),', model_required.group(1))
        self.assertEqual(len(model_names), len(set(model_names)))
        self.assertEqual(set(model_names), set(rust_ops) - {'OP_RESTRICT'})

        syscall = c['EL_DIAG_SYSCALL']
        self.assertEqual(syscall, rust_const(RUNTIME, 'SYSCALL'))
        self.assertEqual(syscall, 51)
        entropy_header = (ROOT / 'src/user_runtime/sdk/entropy/entropy.h').read_text(encoding='utf-8')
        entropy_syscall = int(re.search(r'EL_ENTROPY_SYSCALL[(]([0-9]+),', entropy_header).group(1))
        self.assertEqual(entropy_syscall, 50)
        self.assertNotEqual(syscall, entropy_syscall)
        self.assertIn('let entropy = call.number == 50;', SYSCALL)
        self.assertEqual(c['EL_DIAG_VERSION'], 1)
        self.assertEqual(c['EL_DIAG_VERSION'], rust_const(RUNTIME, 'REQUEST_VERSION'))
        self.assertIn('word(&request, 0) != REQUEST_VERSION', RUNTIME)
        self.assertEqual(c['EL_DIAG_WORDS'], rust_const(RUNTIME, 'REQUEST_WORDS'))
        self.assertIn('array::from_fn::<_, REQUEST_WORDS, _>', RUNTIME)
        self.assertIn('super::diagnostics::SYSCALL => super::diagnostics::execute', SYSCALL)
        errno = re.search(r'Stale\s*=\s*(\d+)', SYSCALL)
        self.assertIsNotNone(errno)
        self.assertEqual(c['EL_DIAG_STALE'], int(errno.group(1)))

    def test_rights_bits_match_rust(self):
        c = enum_values('EL_DIAG_RIGHT_')
        rust = {
            'EL_DIAG_RIGHT_LOG': 'DIAG_LOG',
            'EL_DIAG_RIGHT_OWN': 'DIAG_OWN',
            'EL_DIAG_RIGHT_SYSTEM': 'DIAG_SYSTEM',
            'EL_DIAG_RIGHT_TRACE': 'DIAG_TRACE',
            'EL_DIAG_RIGHT_CLEAR': 'DIAG_CLEAR',
            'EL_DIAG_RIGHT_RAW': 'DIAG_RAW',
            'EL_DIAG_RIGHT_PROFILE': 'DIAG_PROFILE',
        }
        self.assertEqual(set(c), set(rust))
        for c_name, rust_name in rust.items():
            with self.subTest(right=c_name):
                self.assertEqual(c[c_name], rust_const(RUNTIME, rust_name))

    def test_wire_event_kind_and_severity_values_match_rust(self):
        c = enum_values('EL_DIAG_KIND_')
        rust = rust_enum(EVENT, 'Kind')
        pascal = lambda name: ''.join(part.title() for part in name.split('_'))
        self.assertEqual({pascal(name.removeprefix('EL_DIAG_KIND_')): value for name, value in c.items()}, rust)
        c = enum_values('EL_DIAG_SEVERITY_')
        rust = rust_enum(EVENT, 'Severity')
        self.assertEqual({name.removeprefix('EL_DIAG_SEVERITY_').title(): value for name, value in c.items()}, rust)

    def test_request_event_and_crash_wire_constants_match_rust(self):
        c = enum_values('EL_DIAG_')
        self.assertIn('words[EL_DIAG_WORDS]', HEADER)
        self.assertIn('array::from_fn::<_, REQUEST_WORDS, _>', RUNTIME)
        self.assertIn('u64::from_le_bytes', RUNTIME)
        self.assertIn('little-endian words', HEADER)
        self.assertEqual(c['EL_DIAG_REQUEST_BYTES'], rust_const(RUNTIME, 'REQUEST_BYTES'))
        self.assertEqual(c['EL_DIAG_EVENT_BYTES'], rust_const(RUNTIME, 'OUTPUT_BYTES'))
        self.assertEqual(c['EL_DIAG_EVENT_BYTES'], rust_const(EVENT, 'EVENT_BYTES'))
        self.assertEqual(c['EL_DIAG_CRASH_BYTES'], rust_const(CRASH, 'CRASH_BYTES'))
        self.assertEqual(c['EL_DIAG_CRASH_CRC_OFFSET'], c['EL_DIAG_CRASH_BYTES'] - 4)
        self.assertEqual(c['EL_DIAG_CRASH_CHECKSUM_BYTES'], c['EL_DIAG_CRASH_CRC_OFFSET'])
        self.assertEqual(c['EL_DIAG_EVENT_VERSION'], rust_const(EVENT, 'FORMAT_VERSION'))
        self.assertEqual(c['EL_DIAG_EVENT_VERSION'], c['EL_DIAG_VERSION'])
        self.assertEqual(c_string('EL_DIAG_EVENT_MAGIC'), 'ELDE')
        self.assertEqual(c_string('EL_DIAG_CRASH_MAGIC'), 'ELCRSH01')
        self.assertIn(b'ELDE'.decode(), EVENT)
        self.assertIn(b'ELCRSH01'.decode(), CRASH)
        crash_encoded = re.search(r'put\(&mut b, 8, (\d+)\);', CRASH)
        crash_decoded = re.search(r'word\(b, 8\) != (\d+)', CRASH)
        self.assertIsNotNone(crash_encoded)
        self.assertIsNotNone(crash_decoded)
        self.assertEqual(c['EL_DIAG_CRASH_VERSION'], int(crash_encoded.group(1)))
        self.assertEqual(c['EL_DIAG_CRASH_VERSION'], int(crash_decoded.group(1)))
        self.assertIn('get16(b, 4) != FORMAT_VERSION', EVENT)
        self.assertIn('put16(&mut b, 4, FORMAT_VERSION)', EVENT)

        c_crc = re.search(r'#define\s+EL_DIAG_CRC32C_REFLECTED\s+(0x[0-9a-fA-F]+)', HEADER)
        rust_crc = re.search(r'0x([0-9a-fA-F_]+)u32\.wrapping_mul', EVENT)
        self.assertIsNotNone(c_crc)
        self.assertIsNotNone(rust_crc)
        self.assertEqual(int(c_crc.group(1), 16), int(rust_crc.group(1).replace('_', ''), 16))
        c_crash_crc = re.search(r'#define\s+EL_DIAG_CRASH_CRC32_REFLECTED\s+(0x[0-9a-fA-F]+)', HEADER)
        rust_crash_crc = re.search(r'0x([0-9a-fA-F_]+)u32\s*&\s*0u32\.wrapping_sub', CRASH)
        self.assertIsNotNone(c_crash_crc)
        self.assertIsNotNone(rust_crash_crc)
        self.assertEqual(int(c_crash_crc.group(1), 16), int(rust_crash_crc.group(1).replace('_', ''), 16))
        self.assertIn('EL_DIAG_EVENT_CRC_OFFSET=252', HEADER)
        self.assertIn('EL_DIAG_EVENT_CHECKSUM_BYTES=252', HEADER)
        self.assertIn('put32(&mut b, 252, crc)', EVENT)
        self.assertIn('crc32c(&b[..252])', EVENT)
        c_offsets = enum_values('EL_DIAG_EVENT_OFF_')
        c_offsets = {name.removeprefix('EL_DIAG_EVENT_OFF_'): value for name, value in c_offsets.items()}
        rust_offsets = rust_wire_offsets()
        self.assertEqual(c_offsets, rust_offsets)
        for field, offset in {
            'KIND': 8, 'ID': 12, 'CPU': 18, 'SEQUENCE': 40, 'GENERATION': 48,
            'PID': 88, 'TID': 96, 'NAMESPACE': 72, 'SLOT': 80,
            'TASK_GENERATION': 84, 'CLOCK_TICKS': 64, 'CLOCK_DOMAIN': 56,
            'FLAGS': 20, 'VALUES': 112, 'TEXT_LENGTH': 106, 'TEXT': 144,
        }.items():
            access = f'b[{offset}+i]' if field == 'TEXT' else f'b+{offset}'
            self.assertIn(access, APP, f'C event decoder offset {field}')
            self.assertEqual(c_offsets[field], offset)


if __name__ == '__main__':
    unittest.main(verbosity=2)
