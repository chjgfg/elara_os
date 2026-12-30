"""Strict tests of the actual default/probe/control teardown policy.

Mutations compile isolated copies; production sources are never rewritten.
The complete default kernel and Ring3 failures matrix validate the wiring.
"""
from __future__ import annotations
import argparse
import hashlib
from pathlib import Path
import sys
sys.dont_write_bytecode = True
from manual_config_service_acceptance import ROOT, execute
from manual_config_io_acceptance import save

FILE = 'src/user_runtime/baremetal/external/wire_expectation/mod.rs'


def run(out):
    out = out.resolve()
    assert out.is_relative_to(ROOT/'target') and not out.exists()
    source = (ROOT/FILE).read_text(encoding='utf-8')
    adapter = (ROOT/'src/user_runtime/baremetal/external/mod.rs').read_text(encoding='utf-8')
    for gate in ['mod wire_expectation;', 'match expectation {',
        'wire_expectation::WireExpectation::OfflineConsole => {}',
        'if expectation.requires_irq(self.tx, self.rx) {',
        'assert!(self.tx > 240 && self.rx > 240, "EXTERNAL_NETWORK_REAL_WIRE");',
        'assert!(irqs > 0, "EXTERNAL_NETWORK_IRQ");', '"NO_WIRE_CONTROL"',
        '"EXTERNAL_NETWORK_REFERENCES"', 'self.stack.shutdown(runtime.dma_memory()).unwrap();']:
        assert adapter.count(gate) == 1, gate
    out.mkdir(parents=True)
    rows = []
    variants = [
        ('positive', None, None, None),
        ('without-offline-profile', 'else if default_boot {', 'else if default_boot && no_wire_control {',
            'default_console_may_exit_without_a_successful_network'),
        ('without-probe-profile', 'Self::NetworkProbe\n        }', 'Self::OfflineConsole\n        }',
            'network_probe_cannot_infer_permission_from_silence'),
        ('without-control-priority', 'if no_wire_control {', 'if no_wire_control && !default_boot {',
            'no_wire_control_precedes_the_default_console'),
        ('without-receive-irq', 'tx != 0 || rx != 0', 'tx != 0 || rx == u64::MAX',
            'default_console_may_exit_without_a_successful_network')]
    for name, old, new, guard in variants:
        selected = source
        if old:
            assert source.count(old) == 1
            selected = source.replace(old, new, 1)
        data = ('mod wire_expectation {\n'+selected+'\n}\n').encode('utf-8')
        (out/(name+'.rs')).write_bytes(data)
        binary = out/(name+'.exe')
        compiled = execute(['rustc','--edition=2021','-D','warnings','--test',
            '--crate-name','manual_wire_control','-','-o',binary], data)
        save(out/(name+'-compile.json'),compiled)
        assert compiled['exit_code'] == 0, 'strict compile '+name
        args = [binary,'--nocapture','--test-threads=1']
        if guard: args += ['wire_expectation::tests::'+guard,'--exact']
        tested = execute(args)
        save(out/(name+'-test.json'),tested)
        assert tested['exit_code'] == (101 if guard else 0), name
        assert ('0 passed; 1 failed;' if guard else '3 passed; 0 failed;') in tested['stdout']
        if guard: assert 'wire_expectation::tests::'+guard+' ... FAILED' in tested['stdout']
        rows.append(dict(name=name,old=old,replacement=new,guard=guard,
            source_sha256=hashlib.sha256(data).hexdigest(),
            binary_sha256=hashlib.sha256(binary.read_bytes()).hexdigest(),
            compile=compiled,test=tested))
    assert (ROOT/FILE).read_text(encoding='utf-8') == source
    assert (ROOT/'src/user_runtime/baremetal/external/mod.rs').read_text(encoding='utf-8') == adapter
    save(out/'controls.json',dict(status='development_passed',file=FILE,controls=rows,
        production_sha256=hashlib.sha256((ROOT/FILE).read_bytes()).hexdigest(),
        adapter_sha256=hashlib.sha256((ROOT/'src/user_runtime/baremetal/external/mod.rs').read_bytes()).hexdigest(),
        formal_acceptance=False,ring3=False,windows_configuration_changes=0))
    print('MANUAL_WIRE_CONTROLS_OK tests=3 removed=4 strict_compile=0 designated_tests=101 ring3=false',flush=True)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--out-dir',type=Path,required=True)
    run(parser.parse_args().out_dir)
