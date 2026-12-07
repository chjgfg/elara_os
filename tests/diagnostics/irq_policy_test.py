"""Compile actual IRQ policy and require the original assertions to reject mutants."""
from pathlib import Path
import hashlib
import json
import re
import subprocess
import sys
import time
import unittest

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[2]


class IrqPolicyTests(unittest.TestCase):
    def test_production_irq_policy_and_necessary_guards(self):
        directory = ROOT / 'target/diagnostics' / ('irq-policy-native-' + str(time.time_ns()))
        directory.mkdir()
        production = ROOT / 'src/diagnostics/irq.rs'
        original = production.read_bytes()
        source = original.decode('utf-8').replace('\r\n', '\n')
        commands = []

        def artifact(path):
            raw = path.read_bytes()
            return dict(path=path.relative_to(ROOT).as_posix(), bytes=len(raw), sha256=hashlib.sha256(raw).hexdigest())

        def run(command):
            command = list(map(str, command))
            done = subprocess.run(command, cwd=ROOT, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                  text=True, encoding='utf-8', errors='replace', timeout=180)
            commands.append(dict(command=command, exit_code=done.returncode, stdout=done.stdout))
            return done

        def absolute_attributes(text, parent):
            return re.sub(r'#\[path = "([^"]+)"\]',
                          lambda m: '#[path = "' + (parent / m[1]).resolve().as_posix() + '"]', text)

        def compile_case(name, text):
            path, module, wrapper, binary = [directory / (name + suffix) for suffix in ('.rs', '-mod.rs', '-harness.rs', '.exe')]
            path.write_text(text, encoding='utf-8')
            modpath = ROOT / 'src/diagnostics/mod.rs'
            content = modpath.read_text(encoding='utf-8')
            def import_module(match):
                chosen = path if match[2] == 'irq' else modpath.parent / (match[2] + '.rs')
                return '#[path = "' + chosen.as_posix() + '"]\n' + match[0]
            content, changes = re.subn(r'(?m)^(pub )?mod ([a-z_]+);$', import_module, content)
            self.assertGreaterEqual(changes, 8)
            module.write_text(content, encoding='utf-8')
            harness = ROOT / 'src/diagnostics/harness.rs'
            text = absolute_attributes(harness.read_text(encoding='utf-8'), harness.parent)
            old = '#[path = "' + (harness.parent / 'mod.rs').as_posix() + '"]'
            self.assertEqual(text.count(old), 1)
            wrapper.write_text(text.replace(old, '#[path = "' + module.as_posix() + '"]', 1), encoding='utf-8')
            done = run(['rustc', '--edition', '2021', '-D', 'warnings', '--test', wrapper, '-o', binary])
            self.assertEqual(done.returncode, 0, done.stdout)
            return binary

        controls = [
            ('clock-domain', 'if stamp.domain != Self::clock_domain(cpu)? {',
             'if stamp.domain != Self::clock_domain(cpu)? && false {', 'wrong_clock_does_not_become_zero_duration'),
            ('clock-valid', 'if stamp.flags & STAMP_VALID == 0 {',
             'if false && stamp.flags & STAMP_VALID == 0 {', 'wrong_clock_does_not_become_zero_duration'),
            ('clock-reverse', 'end.ticks.checked_sub(token.start.ticks)',
             'Some(end.ticks.saturating_sub(token.start.ticks))', 'wrong_clock_does_not_become_zero_duration'),
            ('instance', 'if !core::ptr::eq(self, token.owner) {',
             'if false && !core::ptr::eq(self, token.owner) {', 'abandoned_and_foreign_tokens_cannot_silently_measure'),
            ('abandoned', 'if !self.finished {', 'if false && !self.finished {',
             'abandoned_and_foreign_tokens_cannot_silently_measure'),
            ('try-gate', '.compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)',
             '.compare_exchange(false, false, Ordering::Acquire, Ordering::Relaxed)', 'busy_paths_try_once_and_recover_missing_exits'),
            ('nested', 'if depth > 0 {', 'if depth > DEPTH {', 'cpu_domains_and_inclusive_nesting_are_independent'),
            ('ordered', 'if cell.depth.load(Ordering::Relaxed) != token.depth as u64 {',
             'if false && cell.depth.load(Ordering::Relaxed) != token.depth as u64 {', 'bounded_depth_and_out_of_order_tokens_are_explicit'),
            ('histogram-overflow', '.checked_add(ticks)', '.checked_add(ticks.saturating_sub(ticks))',
             'counters_and_sequences_do_not_wrap'),
        ]
        report = dict(schema='elara.diagnostics.irq-policy-native.v1', source=artifact(production), commands=commands,
                      scope='actual safe no_std IRQ module compiled with actual diagnostics harness; no guest execution')
        try:
            binary = compile_case('positive', source)
            done = run([binary, 'diagnostics::irq::tests::', '--test-threads=1', '--nocapture'])
            self.assertEqual(done.returncode, 0, done.stdout)
            self.assertIn('8 passed; 0 failed', done.stdout)
            for name, old, new, test in controls:
                self.assertEqual(source.count(old), 1, name)
                binary = compile_case(name, source.replace(old, new, 1))
                done = run([binary, 'diagnostics::irq::tests::' + test, '--exact', '--test-threads=1', '--nocapture'])
                self.assertNotEqual(done.returncode, 0, name + ': original assertion did not reject mutant')
                self.assertIn('assertion', done.stdout)
                self.assertIn('0 passed; 1 failed', done.stdout)
            self.assertEqual(production.read_bytes(), original)
            report['status'] = 'passed'
        except Exception as error:
            report.update(status='failed', error=dict(type=type(error).__name__, message=str(error)))
            raise
        finally:
            receipt = directory / 'receipt.json'
            receipt.write_text(json.dumps(report, ensure_ascii=False, indent=2) + '\n', encoding='utf-8')
            self.assertEqual(json.loads(receipt.read_text(encoding='utf-8')), report)
            print('IRQ_POLICY_NATIVE_' + report['status'].upper(), 'positive=8 strict_negative_controls=9', artifact(receipt), flush=True)


if __name__ == '__main__':
    unittest.main(verbosity=2)
