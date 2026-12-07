"""Actual target authority/lifecycle and deterministic stale-revoker controls."""
from pathlib import Path
import hashlib
import json
import os
import re
import subprocess
import sys
import time
import unittest

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[2]
RESUME = None
RESUME_SHA256 = None
POSITIVE_ONLY = '--positive-only' in sys.argv
if POSITIVE_ONLY:
    sys.argv.remove('--positive-only')
if '--resume' in sys.argv:
    at = sys.argv.index('--resume')
    RESUME = Path(sys.argv[at + 1]).resolve()
    del sys.argv[at:at + 2]
    at = sys.argv.index('--resume-sha256')
    RESUME_SHA256 = sys.argv[at + 1]
    del sys.argv[at:at + 2]

RACE = r'''
#[cfg(test)]
mod target_race_audit {
    use super::*;
    use core::sync::atomic::AtomicU64;
    const OWNER: Identity = Identity { namespace: 19, slot: 1, generation: 3, pid: 70, tid: 71 };
    const TARGET: Identity = Identity { slot: 2, pid: 80, tid: 81, ..OWNER };
    static REPLACE: AtomicU64 = AtomicU64::new(0);
    static REPLACEMENT: AtomicU64 = AtomicU64::new(0);
    pub(super) fn after_filter(control: &TraceControl) {
        let mode = REPLACE.swap(0, Ordering::Relaxed);
        if mode == 0 { return; }
        assert_eq!(control.revoke(OWNER), Ok(true));
        let identity = if mode == 1 { Identity { generation: TARGET.generation + 1, ..TARGET } } else { TARGET };
        let generation = control.start(OWNER, Filter { identity, identity_enabled: true, ..Filter::ALL }).unwrap();
        REPLACEMENT.store(generation, Ordering::Relaxed);
    }
    #[test]
    fn target_old_generation_cannot_revoke_replacement_after_filter_read() {
        for mode in [1, 2] {
            let control = TraceControl::new();
            let old = control.start(OWNER, Filter { identity: TARGET, identity_enabled: true, ..Filter::ALL }).unwrap();
            REPLACE.store(mode, Ordering::Relaxed);
            assert!(!control.revoke_target(TARGET), "stale target teardown stopped replacement");
            let status = control.status().unwrap();
            assert!(status.active);
            assert!(status.generation > old);
            assert_eq!(status.generation, REPLACEMENT.load(Ordering::Relaxed));
            assert_eq!(status.filter.identity.generation, TARGET.generation + u32::from(mode == 1));
        }
    }
}
'''

LIFECYCLE = r'''
#[test]
fn target_audit_thread_exit_reuse_and_foreign_sibling_are_exact() {
    let (mut r, p) = setup(DIAG_ALL);
    let mut device = io();
    let base = IMAGE_END + 20 * 8192;
    r.memory.map(p.space, base, 2, Permissions::WRITE, Source::Anonymous).unwrap();
    let start = ThreadStart { entry: p.entry, stack: base + 8192 - 8, tls: base, argument: 0 };
    let first = r.create_thread(p.pid, start).unwrap();
    let sibling = r.create_thread(p.pid, start).unwrap();
    let row = r.threads.iter().flatten().find(|t| t.tid == first).copied().unwrap();
    let old = d::Identity { namespace: row.task.namespace(), slot: row.task.slot() as u32,
        generation: row.task.generation(), pid: p.pid.raw(), tid: first.raw() };
    let target_request = |id: d::Identity| {
        let mut w = request(); w[2] = id.namespace;
        w[3] = (u64::from(id.generation) << 32) | u64::from(id.slot);
        w[4] = id.pid; w[5] = id.tid; w[6] = diag_sys::FLAG_TARGET; w
    };
    assert!(invoke(&mut r, p, &mut device, diag_sys::OP_TRACE_START, target_request(old)).0.abi() > 0);
    let generation = d::TRACE.status().unwrap().generation;
    r.exit_thread(p.pid, sibling, Exit::Code(4)).unwrap();
    assert!(d::TRACE.active(), "different thread in the same process revoked target");
    assert_eq!(d::TRACE.status().unwrap().generation, generation);
    r.exit_thread(p.pid, first, Exit::Code(5)).unwrap();
    assert!(!d::TRACE.active(), "individual target thread exit retained its trace");
    assert_eq!(invoke(&mut r, p, &mut device, diag_sys::OP_TRACE_START, target_request(old)).0,
               SysResult::Error(Errno::Stale), "zombie target accepted before off-CPU reap");
    r.dispatch_on(1).unwrap(); r.enter_cpu(0).unwrap();
    assert_eq!(r.join_thread(p.pid, first), Ok(Wait::Exited(Exit::Code(5))));
    assert_eq!(r.join_thread(p.pid, sibling), Ok(Wait::Exited(Exit::Code(4))));
    let next = r.create_thread(p.pid, start).unwrap();
    let row = r.threads.iter().flatten().find(|t| t.tid == next).copied().unwrap();
    let current = d::Identity { namespace: row.task.namespace(), slot: row.task.slot() as u32,
        generation: row.task.generation(), pid: p.pid.raw(), tid: next.raw() };
    assert_eq!((current.namespace, current.slot, current.pid), (old.namespace, old.slot, old.pid));
    assert_ne!(current.generation, old.generation); assert_ne!(current.tid, old.tid);
    for stale in [old, d::Identity { generation: old.generation, ..current }, d::Identity { tid: old.tid, ..current }] {
        assert_eq!(invoke(&mut r, p, &mut device, diag_sys::OP_TRACE_START, target_request(stale)).0,
                   SysResult::Error(Errno::Stale), "old TaskKey generation or TID accepted after slot reuse");
        assert!(!d::TRACE.active());
    }
    assert!(invoke(&mut r, p, &mut device, diag_sys::OP_TRACE_START, target_request(current)).0.abi() > 0);
    assert!(!d::TRACE.revoke_target(old)); assert!(d::TRACE.active());
    r.exit_thread(p.pid, next, Exit::Code(6)).unwrap(); assert!(!d::TRACE.active());
}
'''


def stale_cas_mutant(method):
    pattern = (r'\.\s*compare_exchange\s*\(\s*(?P<expected>generation)\s*,\s*0\s*,'
               r'\s*Ordering\s*::\s*AcqRel\s*,\s*Ordering\s*::\s*Acquire\s*,?\s*\)')
    found = list(re.finditer(pattern, method))
    if len(found) != 1:
        raise ValueError('expected exactly one observed-generation CAS with AcqRel/Acquire')
    begin, end = found[0].span('expected')
    return method[:begin] + 'self.active_generation.load(Ordering::Acquire)' + method[end:]


class TargetTraceTests(unittest.TestCase):
    def test_stale_cas_locator_accepts_equivalent_rust_layouts(self):
        for arguments in ['generation, 0, Ordering::AcqRel, Ordering::Acquire',
                          'generation, 0, Ordering::AcqRel, Ordering::Acquire,',
                          'generation,\n 0,\n Ordering::AcqRel,\n Ordering::Acquire,\n',
                          '\n generation,\n 0,\n Ordering::AcqRel,\n Ordering::Acquire\n']:
            original = 'self.active_generation.compare_exchange(' + arguments + ').is_ok()'
            changed = stale_cas_mutant(original)
            self.assertEqual(changed, original.replace('generation,',
                'self.active_generation.load(Ordering::Acquire),', 1))

    def test_stale_cas_locator_rejects_different_gate_and_ambiguous_source(self):
        original = '.compare_exchange(generation, 0, Ordering::AcqRel, Ordering::Acquire)'
        for invalid in [original.replace('generation,', 'other_generation,'),
                        original.replace(', 0,', ', 1,'),
                        original.replace('AcqRel', 'Release'),
                        original.replace('Acquire', 'Relaxed'),
                        original.replace('compare_exchange', 'compare_exchange_weak'),
                        original + original, 'no CAS present']:
            with self.assertRaises(ValueError):
                stale_cas_mutant(invalid)

    def test_stale_cas_locator_preserves_surrounding_generation_reads(self):
        original = ('let generation = self.active_generation.load(Ordering::Acquire);\n'
                    'self.active_generation.compare_exchange(generation, 0, Ordering::AcqRel, Ordering::Acquire)')
        changed = stale_cas_mutant(original)
        self.assertTrue(changed.startswith(original.split(chr(10))[0] + chr(10)))
        self.assertEqual(changed.count('self.active_generation.load(Ordering::Acquire)'), 2)
        self.assertIn(', 0, Ordering::AcqRel, Ordering::Acquire)', changed)

    def test_actual_target_authority_lifecycle_and_stale_generation_controls(self):
        previous = None
        if RESUME is not None:
            self.assertTrue(RESUME.is_relative_to((ROOT / 'target/diagnostics').resolve()))
            self.assertEqual(hashlib.sha256(RESUME.read_bytes()).hexdigest(), RESUME_SHA256)
            previous = json.loads(RESUME.read_text(encoding='utf-8'))
            self.assertEqual(previous['status'], 'failed')
            self.assertIn('individual target thread exit retained its trace', previous['commands'][-1]['stdout'])
            directory = RESUME.parent
        else:
            directory = ROOT / 'target/diagnostics' / ('target-trace-native-' + str(time.time_ns()))
            directory.mkdir()
        paths = {name: ROOT / relative for name, relative in [
            ('trace', 'src/diagnostics/trace.rs'), ('runtime', 'src/user_runtime/diagnostics.rs'),
            ('threads', 'src/user_runtime/threads.rs'), ('cases', 'src/user_runtime/diagnostics_tests.rs')]}
        sources = {name: path.read_text(encoding='utf-8') for name, path in paths.items()}
        current_sources = None
        if previous is not None:
            current_sources = {name: dict(path=path.relative_to(ROOT).as_posix(),
                bytes=len(path.read_bytes()), sha256=hashlib.sha256(path.read_bytes()).hexdigest())
                for name, path in paths.items()}
            for name in sources:
                text = (directory / ('positive-' + name + '.rs')).read_text(encoding='utf-8')
                if name == 'trace':
                    self.assertTrue(text.endswith(RACE))
                    text = text[:-len(RACE)]
                    hook = '\n        #[cfg(test)] target_race_audit::after_filter(self);'
                    self.assertEqual(text.count(hook), 1)
                    text = text.replace(hook, '', 1)
                if name == 'cases':
                    self.assertTrue(text.endswith(LIFECYCLE))
                    text = text[:-len(LIFECYCLE)]
                raw = text.encode('utf-8')
                self.assertEqual(len(raw), previous['sources'][name]['bytes'], name)
                self.assertEqual(hashlib.sha256(raw).hexdigest(), previous['sources'][name]['sha256'], name)
                sources[name] = text
        commands = [] if previous is None else list(previous['commands'])
        environment=os.environ.copy()
        environment['RUST_MIN_STACK']='16777216'

        def artifact(path):
            raw = path.read_bytes()
            return dict(path=path.relative_to(ROOT).as_posix(), bytes=len(raw), sha256=hashlib.sha256(raw).hexdigest())

        def run(command):
            command = list(map(str, command))
            if previous is not None:
                cached = [item for item in previous['commands'] if item['command'] == command]
                self.assertLessEqual(len(cached), 1)
                if cached:
                    item = cached[0]
                    return subprocess.CompletedProcess(command, item['exit_code'], item['stdout'])
            done = subprocess.run(command, cwd=ROOT, env=environment, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                  text=True, encoding='utf-8', errors='replace', timeout=240)
            commands.append(dict(command=command, exit_code=done.returncode, stdout=done.stdout))
            return done

        dependencies=run(['cargo','build','--offline','--locked','--lib',
            '--message-format=json-render-diagnostics','--target-dir',ROOT/'target/diagnostics/protocol-cargo'])
        self.assertEqual(dependencies.returncode,0,dependencies.stdout)
        artifacts=[json.loads(line) for line in dependencies.stdout.splitlines() if line.startswith('{')]
        protocol=[Path(name) for item in artifacts
            if item.get('reason')=='compiler-artifact' and item.get('target',{}).get('name')=='smoltcp'
            for name in item['filenames'] if name.endswith('.rlib')]
        self.assertEqual(len(protocol),1,'exact locked smoltcp artifact required')
        library=protocol[0]
        dependency_flags=['--extern','smoltcp='+str(library),'-L','dependency='+str(library.parent)]

        def save_source(path, text):
            if path.exists():
                self.assertIsNotNone(previous, 'a fresh run must not overwrite artifacts')
                self.assertEqual(path.read_text(encoding='utf-8'), text)
            else:
                path.write_text(text, encoding='utf-8')

        def absolute_attributes(text, parent, overrides=None):
            overrides = {} if overrides is None else overrides
            return re.sub(r'#\[path = "([^"]+)"\]', lambda m: '#[path = "'
                          + overrides.get(m[1], (parent / m[1]).resolve()).as_posix() + '"]', text)

        def modules(text, parent, overrides):
            def replace(match):
                name = match['name']
                explicit = match['path']
                path = overrides.get(name, parent / (explicit if explicit else name + '.rs'))
                if not path.is_file() and explicit is None and name not in overrides:
                    path = parent / name / 'mod.rs'
                self.assertTrue(path.is_file(), str(path))
                return '#[path = "' + path.resolve().as_posix() + '"]\n' + (match['visibility'] or '') + 'mod ' + name + ';'
            return re.sub(r'(?m)^(?:#\[path = "(?P<path>[^"]+)"\]\r?\n)?(?P<visibility>pub )?mod (?P<name>[a-z_]+);$', replace, text)

        def compile_case(name, overrides):
            trace = overrides.get('trace', sources['trace'])
            begin = trace.index('    pub fn revoke_target(')
            end = trace.index('    pub fn status(', begin)
            method = trace[begin:end]
            self.assertEqual(method.count('let filter = self.filter();'), 1)
            method = method.replace('let filter = self.filter();',
                                    'let filter = self.filter();\n        #[cfg(test)] target_race_audit::after_filter(self);', 1)
            trace = trace[:begin] + method + trace[end:] + RACE
            files = {}
            for key, text in [('trace', trace), ('runtime', overrides.get('runtime', sources['runtime'])),
                              ('threads', overrides.get('threads', sources['threads'])), ('cases', sources['cases'] + LIFECYCLE)]:
                files[key] = directory / (name + '-' + key + '.rs')
                save_source(files[key], text)
            diag_parent = ROOT / 'src/diagnostics'
            diagmod = directory / (name + '-diagmod.rs')
            def wrapper(suffix, generate):
                if previous is not None:
                    return (directory / ('positive-' + suffix + '.rs')).read_text(encoding='utf-8').replace(
                        (directory / 'positive-').as_posix(), (directory / (name + '-')).as_posix())
                return generate()
            save_source(diagmod, wrapper('diagmod', lambda: modules((diag_parent / 'mod.rs').read_text(), diag_parent, {'trace': files['trace']})))
            user_parent = ROOT / 'src/user_runtime'
            usertests = directory / (name + '-usertests.rs')
            save_source(usertests, wrapper('usertests', lambda: absolute_attributes((user_parent / 'tests.rs').read_text(), user_parent,
                                                     {'diagnostics_tests.rs': files['cases']})))
            usermod = directory / (name + '-usermod.rs')
            save_source(usermod, wrapper('usermod', lambda: modules((user_parent / 'mod.rs').read_text(), user_parent,
                                      {'diagnostics': files['runtime'], 'threads': files['threads'], 'tests': usertests})))
            harness = directory / (name + '-harness.rs')
            test_parent = ROOT / 'tests/service_manager'
            save_source(harness, wrapper('harness', lambda: absolute_attributes((test_parent / 'harness.rs').read_text(), test_parent,
                               {'../../src/diagnostics/mod.rs': diagmod, '../../src/user_runtime/mod.rs': usermod})))
            binary = directory / (name + '.exe')
            done = run(['rustc', '--edition', '2021', '-D', 'warnings', *dependency_flags, '--test', harness, '-o', binary])
            self.assertEqual(done.returncode, 0, done.stdout)
            return binary

        targets = [
            'diagnostics::trace::tests::target_revoke_is_nonblocking_and_requires_the_complete_identity',
            'diagnostics::trace::tests::old_target_exit_preserves_each_replacement_identity_component',
            'diagnostics::trace::target_race_audit::target_old_generation_cannot_revoke_replacement_after_filter_read',
            'user_runtime::tests::diagnostics_tests::targeted_trace_validates_all_identity_fields_and_rejects_foreign_runtime',
            'user_runtime::tests::diagnostics_tests::trace_own_uses_shell_controller_and_target_exit_retires_only_its_session',
            'user_runtime::tests::diagnostics_tests::target_audit_thread_exit_reuse_and_foreign_sibling_are_exact',
        ]
        controls = [
            ('namespace', 'runtime', 'if target.namespace != caller.namespace {', 'if false && target.namespace != caller.namespace {', targets[3]),
            ('slot', 'runtime', '&& thread.task.slot() as u32 == target.slot', '', targets[3]),
            ('generation', 'runtime', '&& thread.task.generation() == target.generation', '', targets[3]),
            ('pid', 'runtime', '&& thread.pid.raw() == target.pid', '', targets[3]),
            ('tid', 'runtime', '&& thread.tid.raw() == target.tid', '', targets[3]),
            ('live', 'runtime', '&& !matches!(thread.state, ProcessState::Zombie { .. })', '', targets[5]),
            ('thread-exit', 'threads', 'crate::diagnostics::TRACE.revoke_target(owner);', 'let _ = owner;', targets[5]),
            ('target-revoke', 'trace', '&& filter.identity == target', '&& (filter.identity.pid == target.pid)', targets[0]),
            ('system-right', 'runtime', 'if target != caller && target != controller && rights & DIAG_SYSTEM == 0 {',
             'if false && target != caller && target != controller && rights & DIAG_SYSTEM == 0 {', targets[4]),
        ]
        if POSITIVE_ONLY:
            self.assertIsNone(previous, '--positive-only uses current sources, never resumed evidence')
            controls = []
        report = dict(schema='elara.diagnostics.target-trace-native.v1', sources={key: artifact(path) for key, path in paths.items()},
                      commands=commands, scope='actual Runtime and target control source; target-only hook replaces session after old filter read; no guest execution',
                      mode='current-source-positive-revalidation' if POSITIVE_ONLY else 'positive-and-necessary-controls',
                      test_driver=artifact(Path(__file__)),
                      test_root=artifact(ROOT/'tests/service_manager/harness.rs'),
                      dependency_manifest=artifact(ROOT/'Cargo.lock'),
                      protocol=dict(artifact=artifact(library),flags=dependency_flags),
                      planned=dict(positive=len(targets), necessary_controls=0 if POSITIVE_ONLY else 10),
                      completed=dict(positive=0, necessary_controls=0))
        if previous is not None:
            report['sources'] = previous['sources']
            report['current_source_comparison'] = current_sources
            report['recovery'] = dict(prior=artifact(RESUME), reused_commands=len(previous['commands']),
                reason='The thread-exit mutant hit its exact original custom assert message with exit 101 and one failed test. The first classifier incorrectly required the generic word assertion. That case now requires its exact business assert message; production gates and assertion bodies are unchanged. All four controlled sources are reconstructed from the saved positive snapshot and must match their original byte length and SHA256. Saved wrappers are reused; other linked dependencies remain live and this recovery is not current-production acceptance.')
        try:
            binary = compile_case('positive', {})
            for target in targets:
                done = run([binary, target, '--exact', '--test-threads=1', '--nocapture'])
                self.assertEqual(done.returncode, 0, done.stdout)
                self.assertIn('1 passed; 0 failed', done.stdout)
                report['completed']['positive'] += 1
            for name, key, old, new, target in controls:
                self.assertEqual(sources[key].count(old), 1, name)
                binary = compile_case(name, {key: sources[key].replace(old, new, 1)})
                done = run([binary, target, '--exact', '--test-threads=1', '--nocapture'])
                self.assertEqual(done.returncode, 101, name + ': ' + done.stdout)
                expected = 'individual target thread exit retained its trace' if name == 'thread-exit' else 'assertion'
                self.assertIn(expected, done.stdout)
                self.assertIn('0 passed; 1 failed', done.stdout)
                report['completed']['necessary_controls'] += 1
            if not POSITIVE_ONLY:
                begin = sources['trace'].index('    pub fn revoke_target(')
                end = sources['trace'].index('    pub fn status(', begin)
                method = sources['trace'][begin:end]
                replaced = stale_cas_mutant(method)
                binary = compile_case('stale-cas', {'trace': sources['trace'][:begin] + replaced + sources['trace'][end:]})
                done = run([binary, targets[2], '--exact', '--test-threads=1', '--nocapture'])
                self.assertEqual(done.returncode, 101, done.stdout)
                self.assertIn('stale target teardown stopped replacement', done.stdout)
                self.assertIn('0 passed; 1 failed', done.stdout)
                report['completed']['necessary_controls'] += 1
            if previous is None:
                self.assertEqual({key: artifact(path) for key, path in paths.items()}, report['sources'],
                                 'controlled production source changed during this run')
            self.assertEqual(report['completed'], report['planned'])
            report['status'] = 'passed'
        except Exception as error:
            report.update(status='failed', error=dict(type=type(error).__name__, message=str(error)))
            raise
        finally:
            receipt = directory / ('receipt-recovered-' + str(time.time_ns()) + '.json' if previous is not None else 'receipt.json')
            receipt.write_text(json.dumps(report, ensure_ascii=False, indent=2) + '\n', encoding='utf-8')
            self.assertEqual(json.loads(receipt.read_text(encoding='utf-8')), report)
            print('TARGET_TRACE_NATIVE_' + report['status'].upper(),
                  'positive=' + str(report['completed']['positive']),
                  'necessary_controls=' + str(report['completed']['necessary_controls']), artifact(receipt), flush=True)


if __name__ == '__main__':
    unittest.main(verbosity=2)
