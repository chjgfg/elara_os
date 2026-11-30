"""Force a stop exactly before an unhandled int80; prove resume re-enters it."""
from __future__ import annotations
import json
import shutil
import sys


def run(a, directory):
    source = a.device.snapshot()
    root = directory/'suspended-syscall'
    shutil.copytree(a.ROOT/'src', root/'src')
    file = root/'src/user_runtime/baremetal/main.rs'
    content = file.read_text(encoding='utf-8')
    anchor = 'static PENDING_TICKS: AtomicU64 = AtomicU64::new(0);'
    a.require(content.count(anchor) == 1, 'ambiguous stopped syscall counter')
    content = content.replace(anchor, anchor+'\nstatic DEFERRED_PROBE: AtomicU64 = AtomicU64::new(0);')
    anchor = '    let vector = context.frame[15];'
    probe = r'''
    if k.shell_probe && vector == 128 && context.frame[14] == 26 && context.frame[8] > 50000 {
        if DEFERRED_PROBE.load(Ordering::Relaxed) == 0 {
            DEFERRED_PROBE.store(1, Ordering::Relaxed);
            k.runtime.signal(pid, pid.raw(), 19, false).unwrap();
            machine::print(format_args!("DEFERRED_SYSCALL_STOPPED\n"));
        } else {
            DEFERRED_PROBE.store(2, Ordering::Relaxed);
            machine::print(format_args!("DEFERRED_SYSCALL_REPLAYED\n"));
        }
    }
'''
    a.require(content.count(anchor) == 1, 'ambiguous stopped syscall trap')
    content = content.replace(anchor, anchor+probe)
    anchor = 'fn finish(k: &mut Kernel) -> usize {'
    a.require(content.count(anchor) == 1, 'ambiguous stopped syscall finish')
    content = content.replace(anchor, anchor+'\n    if k.shell_probe { assert_eq!(DEFERRED_PROBE.load(Ordering::Relaxed), 2, "DEFERRED_SYSCALL_REPLAY_REQUIRED"); }')
    file.write_text(content, encoding='utf-8')
    sys.path.insert(0, str(a.ROOT/'tools/user_runtime'))
    u = a.module('acceptance', a.ROOT/'tools/user_runtime/acceptance.py')
    a.module('device_resume_completion', a.ROOT/'tools/user_runtime/completion.py')
    u.OUTPUT = root/'build'
    u.OUTPUT.mkdir(parents=True)
    # The deterministic stop above replaces Ctrl-Z only in this target copy.
    # The normal 24-boot matrix retains the physical UART Ctrl-Z/Ctrl-C checks.
    u.UART_EVENTS = [('sleep 100000', 'DEFERRED_SYSCALL_STOPPED', b''),
                     ('fg', 'foreground=', b'\x03')]
    binary = u.build_kernel(candidate=root, output=u.OUTPUT)
    positive_build = json.loads((u.OUTPUT/'kernel-build.json').read_text(encoding='utf-8'))
    u.baremetal(candidate=binary)
    positive = json.loads((u.OUTPUT/'baremetal.json').read_text(encoding='utf-8'))
    for result in [positive['result'], positive['reboot']]:
        a.require('DEFERRED_SYSCALL_STOPPED' in result['stdout']
                  and 'DEFERRED_SYSCALL_REPLAYED' in result['stdout'], 'forced syscall resume not observed')
    old, new = 'context.frame[17] = instruction;', 'core::hint::black_box(instruction);'
    a.require(content.count(old) == 1, 'ambiguous stopped syscall replay gate')
    file.write_text(content.replace(old, new, 1), encoding='utf-8')
    binary = u.build_kernel(candidate=root, output=u.OUTPUT)
    build = json.loads((u.OUTPUT/'kernel-build.json').read_text(encoding='utf-8'))
    result = u.baremetal(candidate=binary, failure='DEFERRED_SYSCALL_REPLAY_REQUIRED')
    a.require('DEFERRED_SYSCALL_STOPPED' in result['stdout']
              and 'DEFERRED_SYSCALL_REPLAYED' not in result['stdout'], 'wrong stopped syscall failure')
    a.require(source == a.device.snapshot(), 'stopped syscall probe changed production')
    print('DEVICE_SUSPENDED_SYSCALL_CONTROL_OK', flush=True)
    return dict(kind='user-hardware', gate='suspended-int80-replay',
                assertion='DEFERRED_SYSCALL_REPLAY_REQUIRED', result=result, build=build,
                positive=dict(build=positive_build, receipt=positive),
                mutation=dict(path='user_runtime/baremetal/main.rs', old=old, new=new,
                              injected_stop='SIGSTOP before an unhandled long-sleep int80',
                              mutated_sha256=a.device.digest(file)))
