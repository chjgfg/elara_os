"""User runtime completion acceptance; never reuses an earlier source receipt."""
from __future__ import annotations
import argparse
from datetime import datetime
import json
import re
import struct
import sys
import time
sys.dont_write_bytecode = True
import acceptance as a

a.OUTPUT = a.ROOT / "target/user-runtime-completion"
a.OUTPUT.mkdir(parents=True, exist_ok=True)
a.UART_COMMANDS = a.UART_COMMANDS[:-1] + [
    'run /bin/completion',
    'echo pipeline-ok|cat|cat',
    'echo redirect-ok>/data/redirect',
    'echo append-ok>>/data/redirect',
    'cat </data/redirect',
    'mkdir /data/work', 'cd /data/work', 'pwd',
    'echo nested-ok>value', 'cat ./value', 'ls .',
    'cd /data', 'mv work moved', 'cat moved/value',
    'rm moved/value', 'rmdir moved', 'cd /',
    'sleep 100000', 'jobs', 'bg', 'jobs', 'fg',
    'sleep 2 &', 'wait', 'jobs',
    'exec /bin/linked',
]
a.UART_EVENTS = [('sleep 100000', ('JOB_WAIT_READY', 'foreground='), b'\x1a'), ('fg', 'foreground=', b'\x03')]
_capture_vm = a.capture_vm
def capture_vm(args, expected, on_line=None, timeout=180, *, shell_responses=None):
    result = _capture_vm(args, expected, on_line, timeout=timeout, shell_responses=shell_responses)
    if expected == 33 and shell_responses is None:
        out = result['stdout']
        for marker in ['IFUNC_CONSTRUCTOR_RING3_OK', 'DLOPEN_DLSYM_TLS_REOPEN_RING3_OK',
            'SIGNAL_MASK_HANDLER_SIGRETURN_RING3_OK', 'SOCKETPAIR_BIDIRECTIONAL_EOF_RING3_OK',
            'DLCLOSE_FINI_RING3_OK', 'PROGRAM_FINI_2\nPROGRAM_FINI_1', 'status=79',
            'pipeline-ok', 'redirect-ok\nappend-ok', '/data/work', 'nested-ok', 'stopped=', 'running=']:
            a.require(marker in out, 'completion marker missing: ' + marker)
        a.require(result['uart_controls'] == [0, 1], 'job control keys not consumed')
        a.require(re.findall(r'^error=(\d+)$',out,re.M) == ['2'], 'unexpected shell error')
    return result
a.capture_vm = capture_vm

BASELINE = "be67e55771ef1a0cfbbc233fc015c854ab22159c"
MARKERS = ['IFUNC_CONSTRUCTOR_RING3_OK', 'DLOPEN_DLSYM_TLS_REOPEN_RING3_OK',
    'SIGNAL_MASK_HANDLER_SIGRETURN_RING3_OK', 'SOCKETPAIR_BIDIRECTIONAL_EOF_RING3_OK',
    'PROGRAM_FINI_2\nPROGRAM_FINI_1']


def describe(path):
    data = path.read_bytes()
    u = lambda at, kind: struct.unpack_from('<' + kind, data, at)[0]
    a.require(data[:5] == b'\x7fELF\x02', 'not ELF64: ' + str(path))
    headers = [dict(zip(['type', 'flags', 'offset', 'address', 'physical', 'bytes', 'memory', 'align'],
        struct.unpack_from('<IIQQQQQQ', data, u(32, 'Q') + i * u(54, 'H')))) for i in range(u(56, 'H'))]
    def at(address):
        for h in headers:
            if h['type'] == 1 and h['address'] <= address < h['address'] + h['bytes']:
                return h['offset'] + address - h['address']
        raise AssertionError('ELF pointer outside file-backed LOAD')
    tags = {}
    for h in headers:
        if h['type'] != 2: continue
        for p in range(h['offset'], h['offset'] + h['bytes'], 16):
            tag, value = struct.unpack_from('<QQ', data, p)
            if tag == 0: break
            tags.setdefault(tag, []).append(value)
    def string(offset):
        start = at(tags[5][0]) + offset
        return data[start:data.index(0, start)].decode('utf-8')
    symbols = []
    if 4 in tags:
        count = u(at(tags[4][0]) + 4, 'I')
        for i in range(count):
            p = at(tags[6][0]) + i * 24
            symbols.append({'name': string(u(p, 'I')), 'kind': data[p+4] & 15,
                'section': u(p+6, 'H'), 'value': u(p+8, 'Q')})
    relocations = []
    for table, size in [(7, 8), (23, 2)]:
        if table not in tags: continue
        for p in range(at(tags[table][0]), at(tags[table][0]) + tags[size][0], 24):
            target, info, addend = struct.unpack_from('<QQq', data, p)
            relocations.append({'target': target, 'kind': info & 0xffffffff,
                'symbol': info >> 32, 'addend': addend})
    return {'path': path.relative_to(a.ROOT).as_posix(), 'bytes': len(data), 'sha256': a.digest(path),
        'type': u(16, 'H'), 'headers': headers, 'tags': {str(k): v for k, v in tags.items()},
        'needed': [string(v) for v in tags.get(1, [])], 'symbols': symbols, 'relocations': relocations}


def toolchain():
    source = a.snapshot()
    images = {n: describe(a.OUTPUT / 'users' / n) for n in
        ['shell', 'completion', 'life.so', 'plugin.so', 'interpreted', 'ld-elara.so']}
    a.require(all(i['bytes'] <= 16384 for i in images.values()), '16 KiB image limit')
    a.require(images['completion']['needed'] == ['life.so'], 'completion dependency graph')
    for name in ['life.so', 'plugin.so']:
        image = images[name]
        a.require(any(s['kind'] == 10 and s['section'] for s in image['symbols']), 'no actual GNU_IFUNC: ' + name)
        a.require('25' in image['tags'] and '27' in image['tags'], 'no constructor array: ' + name)
    for name in ['completion', 'plugin.so']:
        a.require('26' in images[name]['tags'] and '28' in images[name]['tags'], 'no destructor array: ' + name)
    plugin = images['plugin.so']
    a.require(any(h['type'] == 7 and h['memory'] > h['bytes'] for h in plugin['headers']), 'TLS initialized+BSS not emitted')
    for name in ['life.so', 'plugin.so', 'completion']:
        image = images[name]
        a.require(any(h['type'] == 0x6474e552 for h in image['headers']), 'RELRO missing: ' + name)
    a.save(a.OUTPUT / 'toolchain.json', {'source': source, 'images': images})
    print('COMPLETION_TOOLCHAIN_OK', {n: i['bytes'] for n, i in images.items()}, flush=True)


def negative():
    import negative as mutations
    source = a.snapshot()
    directory = a.OUTPUT / ('completion-negative-' + str(time.time_ns()))
    prefix = 'user_runtime::tests::'
    cases = [
        ('ifunc-result', 'user_runtime/lifecycle.rs', '.check_access(p.space, result, 1, Access::Execute)',
            '.check_access(p.space, result, 1, Access::Read)',
            'lifecycle_tests::ifunc_and_irelative_execute_only_through_user_callback_and_seal_after_valid_result', 'non-executable IFUNC accepted'),
        ('reverse-fini', 'user_runtime/lifecycle.rs', 'if reverse { count - 1 - at } else { at }', 'if reverse { at } else { at }',
            'lifecycle_tests::constructor_arrays_preinit_and_reverse_destructors_run_once_in_order', 'assertion'),
        ('dso-identity', 'user_runtime/dload.rs', '.filter(|d| d.id == id && !d.closing && d.loader.done(0))',
            '.filter(|d| id != 0 && !d.closing && d.loader.done(0))',
            'service_tests::dload_tests::rejected_dlopen_has_no_mapping_or_handle_publication_and_cannot_cross_instances', 'assertion'),
        ('dso-ifunc-request', 'user_runtime/dload.rs',
            'if dso.pending_symbol != self.current_tid() || dso.pending_symbol.is_none() {', 'if false {',
            'service_tests::dload_tests::dlopen_dlsym_refs_tls_and_close_use_same_process_budget_and_stale_handle_fails', 'unsolicited IFUNC acknowledgement'),
        ('dso-partial-unload', 'user_runtime/dload.rs', 'd.mappings[slot] = None;',
            'd.mappings[slot] = Some(address);',
            'service_tests::dload_tests::dlclose_resumes_partial_unmap_after_a_pinned_region_is_released', 'partial unload did not resume'),
        ('dso-close-retry', 'user_runtime/dload.rs', 'return if d.loader.done(1) {',
            'return if !d.loader.done(1) {',
            'service_tests::dload_tests::dlclose_resumes_partial_unmap_after_a_pinned_region_is_released', 'SDK close retry did not resume final commit'),
        ('tls-bss-clear', 'user_runtime/linker.rs', 'memory.write(space, start + offset as u64, &zero[..n])?;',
            'let _ = (space, start, offset, &zero[..n]);',
            'service_tests::dload_tests::dlopen_dlsym_refs_tls_and_close_use_same_process_budget_and_stale_handle_fails', 'reopened TLS BSS retained prior contents'),
        ('session-signal', 'user_runtime/signals.rs', 'if p.session != source.session {',
            'if p.session != source.session && false {',
            'signal_tests::foreign_sessions_and_nonexecutable_handlers_are_rejected_and_wait_is_interrupted', 'assertion'),
        ('wait-offcpu', 'user_runtime/signals.rs', 's.stopped && !s.stop_reported && offcpu',
            's.stopped && !s.stop_reported && (offcpu || true)',
            'signal_tests::waitpid_stop_blocks_until_child_detaches_and_continue_is_observable_once', 'reported stop before remote detach'),
        ('legacy-directory', 'user_runtime/journal.rs',
            'if legacy[bank] && (0..FILES).any(|i| r.bytes[i * RECORD + 511] != 0) {',
            'if legacy[bank] && false {',
            'journal_tests::legacy_files_upgrade_but_legacy_directory_markers_are_rejected', 'legacy directory marker accepted'),
        ('pipe-eof', 'user_runtime/ipc.rs', 'return if peer {', 'return if peer || true {',
            'ipc_tests::pipes_preserve_bytes_backpressure_eof_and_broken_peer_without_device_fallback', 'closed writer did not produce EOF'),
    ]
    result = {'source': source, 'results': []}
    for name, path, old, new, test, marker in cases:
        root = directory / name
        mutations.copy_source(root)
        mutations.change(root, path, old, new)
        binary = root / 'tests.exe'
        build = a.capture(['rustc', '--edition', '2021', '-D', 'warnings', '--test',
            root / 'src/user_runtime/harness.rs', '-o', binary])
        identity = prefix + test
        run = a.capture([binary, identity, '--exact', '--nocapture'], expected=101, timeout=60)
        a.require(marker in run['stdout'] and '0 passed; 1 failed; 0 ignored' in run['stdout'], 'wrong business assertion: ' + name)
        result['results'].append({'kind': 'policy', 'gate': name, 'test': identity,
            'mutation': {'path': path, 'old': old, 'new': new}, 'build': build, 'result': run,
            'binary_sha256': a.digest(binary)})
        a.require(a.snapshot() == source, 'production source changed')
        a.save(a.OUTPUT / 'completion-negative.json', result)
    # Retain the exact integer register return while deliberately dropping the
    # interrupted SIMD state. The handler clears XMM0; only real sigreturn can
    # restore the sentinel and avoid the dedicated status 115.
    root = directory / 'signal-fpu-restore'
    mutations.copy_source(root)
    old, new = '*context = original;', 'context.frame = original.frame; context.fs = original.fs;'
    mutations.change(root, 'user_runtime/baremetal/main.rs', old, new)
    binary = a.build_kernel(candidate=root)
    def rejected_signal(args, expected, on_line=None):
        run = _capture_vm(args, expected, on_line)
        a.require(expected == 33 and 'status=115' in run['stdout'], 'missing precise SIMD failure')
        a.require('DLOPEN_DLSYM_TLS_REOPEN_RING3_OK' in run['stdout'] and
            'SIGNAL_MASK_HANDLER_SIGRETURN_RING3_OK' not in run['stdout'], 'wrong hardware failure')
        return run
    a.capture_vm = rejected_signal
    output = a.OUTPUT
    a.OUTPUT = root
    try: run = a.baremetal(candidate=binary)
    finally:
        a.OUTPUT = output
        a.capture_vm = capture_vm
    result['results'].append({'kind': 'hardware', 'gate': 'signal-fpu-restore',
        'mutation': {'path': 'user_runtime/baremetal/main.rs', 'old': old, 'new': new},
        'build': json.loads((root / 'kernel-build.json').read_text(encoding='utf-8')), 'result': run,
        'verification': json.loads((root / 'baremetal.json').read_text(encoding='utf-8'))})
    a.require(a.snapshot() == source, 'production source changed')
    a.save(a.OUTPUT / 'completion-negative.json', result)
    print('COMPLETION_NEGATIVE_OK', len(result['results']), flush=True)


def report():
    source = a.snapshot()
    names = ['policy', 'windows', 'kernel-build', 'toolchain', 'baremetal', 'baremetal-sse',
        'linux-build', 'linux', 'completion-negative']
    stages = {n: json.loads((a.OUTPUT / (n + '.json')).read_text(encoding='utf-8')) for n in names}
    for name, stage in stages.items(): a.require(stage['source'] == source, 'stale source: ' + name)
    tests = [stages['policy']['result'], *stages['windows']['results'],
        *stages['windows']['host_regressions'], *stages['linux']['results']]
    a.require(all(t['failed'] == t['ignored'] == t['exit_code'] == 0 for t in tests), 'test failures')
    windows = [t for r in stages['windows']['results'] for t in r['test_names']]
    linux = [t for r in stages['linux']['results'] for t in r['test_names']]
    a.require(windows == linux and len(windows) == len(set(windows)), 'cross-platform identities')
    builds = [stages['policy']['build'], stages['policy']['no_std'], stages['windows']['clippy'],
        stages['windows']['build'], stages['kernel-build']['build'], stages['kernel-build']['clippy'], stages['linux-build']['clippy']]
    a.require(all(b['exit_code'] == 0 for b in builds), 'build or lint failure')
    for name in ['baremetal', 'baremetal-sse']:
        stage = stages[name]
        a.require(stage['image_sha256'] == stages['kernel-build']['artifact']['sha256'], 'VM kernel differs')
        a.require(stage['boot_volume_unchanged'], 'boot archive changed')
        for run in [stage['result'], stage['reboot']]:
            a.require(run['exit_code'] == 33 and re.findall(r'^PASS (\S+)', run['stdout'], re.M) == a.SCENARIOS, 'hardware matrix')
            a.require(all(m in run['stdout'] for m in MARKERS) and run['uart_controls'] == [0, 1], 'completion matrix')
    vm = stages['linux']
    a.require(vm['status'] == 'passed' and vm['base_unchanged'] and vm['vm_exit'] == 0 and len(vm['boot_ids']) == 1, 'unclean Linux VM')
    a.require(vm['guest_artifact_sha256'] == {n: i['sha256'] for n, i in stages['linux-build']['artifacts'].items()}, 'Linux artifact mismatch')
    controls = stages['completion-negative']['results']
    a.require(len(controls) == 12 and len({r['gate'] for r in controls}) == 12, 'negative matrix')
    for control in controls:
        if control['kind'] == 'policy':
            a.require(control['build']['exit_code'] == 0 and control['result']['exit_code'] == 101
                and '0 passed; 1 failed; 0 ignored' in control['result']['stdout'], 'invalid policy control')
        else:
            check = control['verification']
            a.require(check['source'] == source and control['build']['build']['exit_code'] == control['build']['clippy']['exit_code'] == 0, 'invalid hardware control build')
            for run in [check['result'], check['reboot']]:
                a.require(run['exit_code'] == 33 and 'status=115' in run['stdout'] and
                    'SIGNAL_MASK_HANDLER_SIGRETURN_RING3_OK' not in run['stdout'], 'SIMD control did not reject')
    result = {'schema': 'elara.user-runtime.completion.v1', 'date': datetime.now().astimezone().isoformat(),
        'baseline_commit': BASELINE, 'source': source, 'stages': stages,
        'scope': ['Ring3 IFUNC and ordered constructors/destructors', 'RTLD_NOW|RTLD_LOCAL dynamic group with TLS',
            'Ring3 Shell pipelines/redirection/job control', 'Process signals and capability stream IPC',
            'cwd and authorized persistent directory/file environment'],
        'limits': ['Elara ABI, not Linux/glibc/POSIX compatibility; bounded capacities remain explicit.',
            'One independent dlopen group per process, four dependencies, no RTLD_GLOBAL/lazy binding; load/unload require one live SDK/kernel execution context.',
            '16 KiB per image, 80 KiB executable snapshot, sixteen IFUNC fixups and sixteen hook records per lifecycle phase.',
            '31 coalesced process signals, one active trusted handler per process; no realtime signal queue or user-editable ucontext.',
            'Eight stream pairs with 512 bytes per direction; no network or System V IPC.',
            'Shell: three stages, eight jobs, sixteen arguments/stage, 512-byte command; no full POSIX grammar.',
            'Baremetal read-only boot archive plus eight durable /data entries, 4096 bytes/file; host namespace reuses DataRoot permissions.',
            'Historical exception/ATA-delay and earlier mutation receipts are preserved and are not new-source rerun evidence.']}
    target = a.ROOT / ('docs/user-runtime-completion-acceptance-' + datetime.now().strftime('%Y-%m-%d') + '.json')
    if target.exists():
        previous = json.loads(target.read_text(encoding='utf-8'))
        a.require(previous['source'] == source and previous['stages'] == stages, 'different receipt exists')
        result = previous
    else: a.save(target, result)
    a.require(json.loads(json.dumps(json.loads(target.read_text(encoding='utf-8')), ensure_ascii=False)) == result, 'JSON round trip')
    a.require(a.snapshot() == source, 'source changed during report')
    print('COMPLETION_REPORT_OK', target, target.stat().st_size, a.digest(target), flush=True)

if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("phase", choices=["smoke", "policy", "windows", "build-kernel", "toolchain", "negative", "report", "baremetal", "baremetal-sse", "linux-build", "linux"])
    phase = parser.parse_args().phase
    if phase == "smoke":
        a.build_kernel()
        a.baremetal()
    elif phase in ['toolchain', 'negative', 'report']:
        globals()[phase]()
    elif phase in ["policy", "windows", "build-kernel", "baremetal"]:
        getattr(a, phase.replace("-", "_"))()
    elif phase == "baremetal-sse":
        a.baremetal(cpu="qemu64")
    else:
        a.linux(phase)
