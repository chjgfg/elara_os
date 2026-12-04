"""Run actual PIC policy with host port stubs; this is not QEMU evidence."""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys
import time

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[2]
PRODUCTION = ROOT / 'src/user_runtime/baremetal/main.rs'
OUTPUT = ROOT / 'target/diagnostics/pic-policy'
POSITIVE_TESTS = sorted([
    'ap_guard_cannot_restore_stale_mask_during_bsp_trap',
    'ap_guard_does_not_touch_bsp_mask',
    'ap_restore_never_unmasks_bsp',
    'bsp_nested_ipi_preserves_outer_mask',
    'bsp_restore_programs_master_and_slave',
])

# This macro substitutes only the production IN instruction. All policy,
# ownership checks, saved-mask state and Drop behavior remain source-exact.
PREAMBLE = r'''
use std::cell::RefCell;
use std::matches;
#[derive(Default)]
struct Fixture {
    cpu: usize,
    master: u8,
    slave: u8,
    reads: usize,
    writes: Vec<(u16, u8)>,
}
std::thread_local! {
    static FIXTURE: RefCell<Fixture> = RefCell::new(Fixture::default());
}
fn setup(cpu: usize, master: u8, slave: u8) {
    FIXTURE.with(|f| *f.borrow_mut() = Fixture {
        cpu, master, slave, ..Fixture::default()
    });
}
fn cpu(value: usize) { FIXTURE.with(|f| f.borrow_mut().cpu = value); }
fn master() -> u8 { FIXTURE.with(|f| f.borrow().master) }
fn writes() -> Vec<(u16, u8)> { FIXTURE.with(|f| f.borrow().writes.clone()) }
fn reads() -> usize { FIXTURE.with(|f| f.borrow().reads) }
unsafe fn read_pic(port: u16) -> u8 {
    assert_eq!(port, 0x21);
    FIXTURE.with(|f| {
        let mut f = f.borrow_mut();
        f.reads += 1;
        f.master
    })
}
macro_rules! asm {
    ("in al, dx", in("dx") $port:expr, out("al") $mask:ident,
        options(nomem, nostack)) => { $mask = read_pic($port); };
}
mod smp {
    pub fn cpu() -> usize { super::FIXTURE.with(|f| f.borrow().cpu) }
}
mod machine {
    pub fn out8(port: u16, value: u8) {
        super::FIXTURE.with(|f| {
            let mut f = f.borrow_mut();
            match port {
                0x21 => f.master = value,
                0xa1 => f.slave = value,
                _ => panic!("unexpected PIC port"),
            }
            f.writes.push((port, value));
        });
    }
}
'''

TESTS = r'''
#[test]
fn bsp_nested_ipi_preserves_outer_mask() {
    setup(0, 0xfe, 0xff);
    let outer = TrapPicMask::enter();
    assert_eq!(master(), 255);
    let inner = TrapPicMask::enter();
    assert_eq!(reads(), 2);
    drop(inner);
    assert_eq!(master(), 255, "nested IPI unmasked outer trap");
    drop(outer);
    assert_eq!(master(), 0xfe);
    assert_eq!(writes(), std::vec![
        (0x21, 255), (0x21, 255), (0x21, 255), (0x21, 0xfe)
    ]);
}
#[test]
fn ap_guard_does_not_touch_bsp_mask() {
    setup(1, 255, 0xf7);
    let guard = TrapPicMask::enter();
    assert_eq!(reads(), 0, "AP read shared PIC mask");
    assert!(writes().is_empty(), "AP wrote shared PIC mask on entry");
    assert!(matches!(guard, TrapPicMask::NotPicOwner));
    drop(guard);
    assert_eq!(master(), 255);
    assert!(writes().is_empty(), "AP wrote shared PIC mask on exit");
}
#[test]
fn ap_restore_never_unmasks_bsp() {
    setup(1, 255, 0xf7);
    restore_pic();
    assert_eq!(master(), 255, "AP restored BSP routing");
    assert!(writes().is_empty());
}
#[test]
fn ap_guard_cannot_restore_stale_mask_during_bsp_trap() {
    setup(1, 0xfe, 0xff);
    let ap = TrapPicMask::enter();
    cpu(0);
    let bsp = TrapPicMask::enter();
    cpu(1);
    drop(ap);
    assert_eq!(master(), 255, "AP stale restore unmasked BSP trap");
    cpu(0);
    drop(bsp);
    assert_eq!(master(), 0xfe);
}
#[test]
fn bsp_restore_programs_master_and_slave() {
    setup(0, 255, 255);
    restore_pic();
    assert_eq!(writes(), std::vec![(0xa1, 0xff), (0x21, 0xfe)]);
    assert_eq!(master(), 0xfe);
}
'''

CASES = [
    ('guard-bsp-owner', 'policy', 'if smp::cpu() != 0 {',
     'if smp::cpu() != 0 && false {',
     'ap_guard_cannot_restore_stale_mask_during_bsp_trap',
     'AP stale restore unmasked BSP trap'),
    ('saved-mask-restore', 'policy', 'machine::out8(0x21, *mask);',
     'let _ = mask; restore_pic();',
     'bsp_nested_ipi_preserves_outer_mask', 'nested IPI unmasked outer trap'),
    ('routing-bsp-owner', 'restore', 'if smp::cpu() != 0 {',
     'if smp::cpu() != 0 && false {',
     'ap_restore_never_unmasks_bsp', 'AP restored BSP routing'),
]


def require(condition, message):
    if not condition:
        raise AssertionError(message)


def identity(path):
    data = path.read_bytes()
    return {'path': path.relative_to(ROOT).as_posix(), 'bytes': len(data),
            'sha256': hashlib.sha256(data).hexdigest()}


def extract(source):
    start = 'enum TrapPicMask {'
    end = 'impl Guard {'
    require(source.count(start) == source.count(end) == 1,
            'PIC policy boundaries missing or ambiguous')
    first, last = source.index(start), source.index(end)
    require(first < last, 'PIC policy boundary order changed')
    policy = source[first:last]
    start = 'fn restore_pic() {'
    require(source.count(start) == 1, 'PIC routing function missing or ambiguous')
    first = source.index(start)
    last = source.index('\n}\n', first) + 2
    restore = source[first:last]
    for required in ['impl TrapPicMask {', 'impl Drop for TrapPicMask {',
                     'return Self::NotPicOwner;', '\n        Self::Saved(mask)\n',
                     'if let Self::Saved(mask) = self {']:
        require(policy.count(required) == 1, 'PIC policy identity changed: ' + required)
    require('"in al, dx"' in policy, 'Production port read was not extracted')
    return policy, restore


def capture(command):
    command = [str(value) for value in command]
    print('COMMAND', subprocess.list2cmdline(command), flush=True)
    started = time.monotonic()
    try:
        result = subprocess.run(command, cwd=ROOT, stdout=subprocess.PIPE,
                                stderr=subprocess.STDOUT, encoding='utf-8',
                                errors='replace', timeout=120)
        entry = {'command': command, 'exit_code': result.returncode,
                 'stdout': result.stdout, 'timed_out': False}
    except subprocess.TimeoutExpired as error:
        stdout = error.stdout or ''
        if isinstance(stdout, bytes):
            stdout = stdout.decode('utf-8', errors='replace')
        entry = {'command': command, 'exit_code': None,
                 'stdout': stdout, 'timed_out': True}
    entry['seconds'] = round(time.monotonic() - started, 6)
    print(entry['stdout'], end='', flush=True)
    print('COMMAND_EXIT', entry['exit_code'], flush=True)
    return entry


def run_case(directory, report, name, policy, restore, mutation=None):
    source = directory / (name + '.rs')
    source.write_text(PREAMBLE + policy + restore + TESTS, encoding='utf-8')
    binary = directory / (name + '.exe')
    row = {'case': name, 'source': identity(source), 'mutation': mutation}
    report['results'].append(row)
    row['build'] = capture(['rustc', '--edition', '2021', '-D', 'warnings',
                            '--test', source, '-o', binary])
    require(row['build']['exit_code'] == 0, 'Strict PIC build failed: ' + name)
    row['binary'] = identity(binary)
    command = [binary, '--test-threads=1', '--nocapture']
    if mutation:
        command = [binary, mutation['test'], '--exact', '--nocapture']
    row['run'] = capture(command)
    raw = row['run']['stdout']
    if mutation:
        require(row['run']['exit_code'] == 101, 'Control did not fail: ' + name)
        require(mutation['marker'] in raw and 'left: 254' in raw and 'right: 255' in raw,
                'Control failed for a different reason: ' + name)
        require(re.findall(r'^test (\S+) \.\.\. FAILED$', raw, re.M)
                == [mutation['test']], 'Negative test identity differs: ' + name)
        require('0 passed; 1 failed; 0 ignored' in raw,
                'Negative test summary differs: ' + name)
    else:
        require(row['run']['exit_code'] == 0, 'PIC positive tests failed')
        require(re.findall(r'^test (\S+) \.\.\. ok$', raw, re.M) == POSITIVE_TESTS,
                'PIC positive test identities differ')
        require('5 passed; 0 failed; 0 ignored' in raw, 'PIC positive summary differs')


def main():
    directory = OUTPUT / ('acceptance-' + str(time.time_ns()))
    directory.mkdir(parents=True)
    report = {'schema': 'elara.diagnostics.pic-policy-audit.v1',
              'scope': 'exact-production-policy-with-host-port-io-stubs-not-qemu',
              'status': 'running', 'results': [], 'script': identity(Path(__file__).resolve())}
    try:
        report['production'] = identity(PRODUCTION)
        policy, restore = extract(PRODUCTION.read_text(encoding='utf-8'))
        report['extracted_policy'] = policy
        report['extracted_restore'] = restore
        run_case(directory, report, 'positive', policy, restore)
        for name, scope, old, new, test, marker in CASES:
            original = policy if scope == 'policy' else restore
            require(original.count(old) == 1, 'Necessary gate missing: ' + name)
            candidate = original.replace(old, new, 1)
            mutation = {'scope': scope, 'old': old, 'new': new,
                        'test': test, 'marker': marker}
            run_case(directory, report, name,
                     candidate if scope == 'policy' else policy,
                     candidate if scope == 'restore' else restore, mutation)
        require(report['production'] == identity(PRODUCTION),
                'Production source changed during PIC policy acceptance')
        require(report['script'] == identity(Path(__file__).resolve()),
                'PIC test script changed during acceptance')
        report['production_unchanged'] = True
        report['status'] = 'passed'
    except Exception as error:
        report['status'] = 'failed'
        report['error'] = {'type': type(error).__name__, 'message': str(error)}
        raise
    finally:
        path = directory / 'receipt.json'
        require(not path.exists(), 'Refuse to replace existing PIC receipt')
        path.write_text(json.dumps(report, ensure_ascii=False, indent=2) + '\n', encoding='utf-8')
        require(json.loads(path.read_text(encoding='utf-8')) == report,
                'PIC receipt JSON round-trip differs')
        print('DIAGNOSTICS_PIC_POLICY_' + report['status'].upper(), path, flush=True)


if __name__ == '__main__':
    main()
