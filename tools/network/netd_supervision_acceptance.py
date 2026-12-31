"""Bounded real Ring3 netd/service-manager integration, QEMU user network only.

Build cache is shared; immutable run receipts and small guest disks stay in target.
No host network configuration operations. This is not HTTPS or a long-run claim.
"""
from __future__ import annotations
import argparse
import hashlib
import io
import json
import os
from pathlib import Path
import re
import shutil
import sys
import tarfile
sys.dont_write_bytecode = True
import config_ring3_acceptance as config
import compiler_memory
import build_cache

ROOT = config.ROOT
CACHE = ROOT / 'target/network-guest-build-cache'
QEMU = ROOT / 'target/platform-tools/qemu-20260811/qemu-system-x86_64.exe'
ZIG = ROOT / 'target/platform-tools/zig-x86_64-windows-0.14.1/zig.exe'
require, sha = config.n.require, config.sha
ORIGINAL_SNAPSHOT = config.u.snapshot

def source():
    # interactive.py belongs to another active session and is not imported,
    # compiled or executed by this acceptance. Keep it outside this freeze.
    value = ORIGINAL_SNAPSHOT()
    entries = dict(value['entries'])
    # Native acceptance also binds its module/SDK Markdown contracts.
    import net_service_acceptance as netd_native
    entries.update(netd_native.hashes())
    excluded = ['tools/network/interactive.py', 'tests/script_cli.rs']
    nonbuild = ['README.md', 'docs/network.md']
    # Neither the interactive tool nor the host Shell CLI test is an input to
    # this harness, these freestanding builds, or the selected guest regressions.
    # The root README belongs to another session. The capability ledger is
    # updated from completed evidence; neither is compiled or read by a gate.
    for name in excluded+nonbuild: entries.pop(name, None)
    return dict(entries=entries, files=len(entries), sha256=hashlib.sha256(json.dumps(entries, sort_keys=True, separators=(',', ':')).encode()).hexdigest(), excluded_unrelated_inputs=excluded, excluded_nonbuild_documents=nonbuild)

def save(path, value):
    config.save(path, value)

def setup(out):
    require(CACHE.is_dir() and QEMU.is_file() and ZIG.is_file(), 'existing shared cache and explicit tools')
    out.mkdir(parents=True, exist_ok=True)
    temp = out / 'compiler-temp'; temp.mkdir(exist_ok=True)
    for key in ['TEMP', 'TMP', 'TMPDIR']: os.environ[key] = str(temp)
    os.environ['RUST_MIN_STACK'] = '16777216'
    os.environ['ZIG_LOCAL_CACHE_DIR'] = str(CACHE / 'zig-local')
    os.environ['ZIG_GLOBAL_CACHE_DIR'] = str(CACHE / 'zig-global')
    a = config.u.users(QEMU, ZIG)
    a.snapshot = source
    def capture(command, **kw):
        result = config.n.run(command, env=kw.get('env', os.environ.copy()), expected=kw.get('expected', 0), timeout=kw.get('timeout', 1800))
        return dict(command=result['command'], exit_code=result['exit'], stdout=result['output'], seconds=result['seconds'])
    a.capture = capture
    return a

def definition(name='netd', *, supervised=True):
    return f'{name}|/bin/netd|daemon|notify|failure|200|15|20|80|3|10000|64|10|81920|/home|-|prepare|netd,--supervised|'+('-' if supervised else 'UNTRUSTED=1')

def commands(denied=False):
    if denied:
        return 'start netd\nwait netd 8\nassert-failed netd\nstatus netd\nresources\nquit\n'
    return '''start outsider
wait outsider 8
assert-failed outsider
resources
start netd
wait netd 3
sleep 200
status netd
start outsider
wait outsider 8
assert-failed outsider
status outsider
start netd
status netd
fault netd
wait netd 6
status netd
wait netd 3
sleep 5
status netd
stop netd
wait netd 7
sleep 100
status netd
resources
start netd
wait netd 3
sleep 5
status netd
fault netd
wait netd 6
status netd
wait netd 3
sleep 5
status netd
fault netd
wait netd 6
status netd
wait netd 3
sleep 5
status netd
fault netd
wait netd 8
assert-storm netd
status netd
resources
quit
'''

def build(out, denied):
    a = setup(out)
    feature = 'network-netd-supervision-denied-control' if denied else 'network-netd-supervision'
    binary = a.build_kernel(output=CACHE, features=[feature])
    manifest = json.loads((CACHE / 'kernel-build.json').read_text(encoding='utf-8'))
    sdk = ROOT / 'src/user_runtime/sdk'
    for name, sources in [
        ('init', [ROOT / 'src/service_manager/init.c']),
        ('service-a', [ROOT / 'src/service_manager/service.c']),
        ('netd', [sdk / 'net/dhcp/mod.c', ROOT / 'src/user_runtime/apps/net_service/policy.c', ROOT / 'src/user_runtime/apps/net_service/mod.c']),
    ]:
        a.capture([*compiler_memory.flags(ZIG), sdk / 'start.S', sdk / 'runtime.c', sdk / 'threads.c', sdk / 'thread.S', *sources, '-o', CACHE / 'users' / name])
    destination = out / ('denied' if denied else 'allowed'); destination.mkdir()
    shutil.copyfile(binary, destination / 'kernel32.elf')
    images = {}
    # Bind the boot archive to this build, never to unrelated shared-cache files.
    names = [
        'completion', 'exec_threads', 'init', 'interpreted', 'kthreads',
        'ld-elara.so', 'libfourth.so', 'libsample.so', 'libsecond.so',
        'libthird.so', 'life.so', 'linked', 'netd', 'plugin.so',
        'sdk', 'service-a', 'shell',
    ]
    for name in names:
        p = CACHE / 'users' / name
        require(p.is_file(), 'required current service boot ELF '+name)
        shutil.copyfile(p, destination / name); images[name] = sha(p)
    shutil.copyfile(CACHE / 'app/x86_64-unknown-none/release/elara-user-fixture', destination / 'prog')
    require(manifest['source'] == source(), 'source changed during build')
    save(destination / 'build.json', dict(source=manifest['source'], kernel=sha(destination / 'kernel32.elf'), images=images, manifest=manifest, prog=sha(destination / 'prog')))
    print('NETD_BUILD_OK', feature, flush=True)

def disk(out, denied, untrusted=False, cpu='max', *, init_commands=None):
    prepare = 'prepare|/bin/service-a|task|completed|never|100|15|20|80|3|10000|64|10|81920|/home|-|-|service,task|SERVICE_ENV=explicit'
    definitions = [prepare, definition(supervised=not untrusted), definition('outsider')]
    script = commands(denied or untrusted) if init_commands is None else init_commands
    entries = [('etc/services', ('\n'.join(definitions)+'\n').encode(), 0o444),
               ('etc/init.commands', script.encode(), 0o444), ('home/input', b'disk-input!\n', 0o444)]
    manifest = json.loads((out / 'build.json').read_text(encoding='utf-8'))
    for name in [*manifest['images'], 'prog']:
        entries.append((('lib/' if name.endswith('.so') else 'bin/')+name, (out / name).read_bytes(), 0o111))
    stream = io.BytesIO()
    with tarfile.open(fileobj=stream, mode='w', format=tarfile.USTAR_FORMAT) as archive:
        for name, data, mode in entries:
            info = tarfile.TarInfo(name); info.size, info.mode, info.mtime = len(data), mode, 0
            archive.addfile(info, io.BytesIO(data))
        config.u.boot_trust.add(archive, ROOT)
    volume = stream.getvalue(); config.u.boot_trust.audit(volume)
    require(len(volume) <= 1048576, 'bounded boot archive')
    path = out / (('untrusted-' if untrusted else 'services-')+cpu.replace(',', '_')+'.raw')
    require(not path.exists(), 'new disk only')
    with path.open('xb') as f:
        f.truncate(16*1048576); f.seek(1048576); f.write(volume)
        fixture = bytearray(512); fixture[:4], fixture[252] = b'ELAR', 73
        f.seek(-512, 2); f.write(fixture)
    return path, dict(bytes=len(volume), sha256=hashlib.sha256(volume).hexdigest())

def check(run, denied=False):
    text = run['output']; require(run['exit'] == 33 and not re.search(r'^FAIL|SERVICE_INIT_FAIL', text, re.M), 'successful guest exit and original assertions')
    expected = config.u.users(QEMU, ZIG).SCENARIOS[:-1]
    # The existing full kernel runs through OOM, then enters init in place of
    # the interactive Shell. No original pre-init scenario may be omitted.
    expected.insert(expected.index('dynamic_pie_dependencies_relocations_relro_tls'), 'ring3_async_device_block_irq_wake_shared_runtime')
    expected.append('service_init_ring3_supervision_reboot_reclaim')
    require(re.findall(r'^PASS (\S+)', text, re.M) == expected, 'exact complete original pre-init scenarios and service finalization')
    for marker in ['SERVICE_INIT_RING3_RUNNING', 'SERVICE_INIT_COMPLETE', 'SERVICE_ACCEPTANCE_OK', 'EXTERNAL_DMA_RECLAIM pages=3']:
        require(text.count(marker) == 1, 'unique original marker '+marker)
    # init prints individual fields through separate writes. A complete kernel
    # record can occur between those writes; consume that record before parsing
    # init's original uninterrupted token stream. Do not discard partial lines.
    records = ''.join(re.findall(r'NETD_[^\n]+\n', text))
    init = re.sub(r'NETD_[^\n]+\n', '', text)
    grants = re.findall(r'^NETD_GRANT pid=(\d+) slot=(\d+) task_generation=(\d+) runtime=(\d+) generation=(\d+) dhcp_only=true$', records, re.M)
    leases = re.findall(r'^NETD_LEASE generation=(\d+) pid=(\d+) xid=(\d+) obtained=(\d+) address=10.0.2.15 tick=(\d+)$', records, re.M)
    states = re.findall(r'^NETD_SUPERVISION phase=(\w+) generation=(\d+) tick=(\d+) deadline=(\d+) restarts=(\d+) failure=(\d+)$', records, re.M)
    if denied:
        require(not grants and not leases and all(s[0] != 'Ready' for s in states), 'denied service never grants/readies/binds')
        require('SERVICE_FAILURE_EXPLAINED' in text and 'EXTERNAL_NIC_TX' not in text, 'denial is explained and sends no wire')
        return dict(grants=0, leases=0)
    require(len(grants) == len(leases) == 5 and len({g[0] for g in grants}) == 5, 'five distinct netd lives')
    require(len({tuple(g[1:4]) for g in grants}) == 5, 'each life uses a fresh original TaskKey')
    require([int(g[4]) & 0xffffffff for g in grants] == [1,2,3,4,5], 'fresh service generations')
    require([(x[0],x[1]) for x in leases] == [(g[4],g[0]) for g in grants], 'lease belongs to exact granted instance')
    require(len({(x[2],x[3]) for x in leases}) == 1, 'every restart retains shared xid and obtained time')
    backoffs = [s for s in states if s[0] == 'Backoff']
    require([int(s[3])-int(s[2]) for s in backoffs] == [20,40,80], 'original bounded exponential backoff')
    failed = [s for s in states if s[0] == 'Failed']
    require(len(failed) == 1 and failed[0][4:] == ('3','3'), 'fourth fault reaches storm bound')
    require(states[-1][0] == 'Stopped' and states[-1][1] == failed[0][1], 'original owner-exit cleanup follows storm')
    require('SERVICE_STORM_SUPPRESSED' in text and text.count('SERVICE_RESOURCES_BALANCED') == 3, 'three requested resource checks balance')
    statuses = re.findall(r'^SERVICE_STATUS netd phase=(\d+) generation=(\d+) pid=(\d+) task=(\d+) restarts=(\d+) deadline=(\d+) exit=(\d+) failure=(\d+) owner=(\d+) cause=(\d+)$', init, re.M)
    require(len(statuses) == 11 and statuses[0] == statuses[1], 'duplicate start retains exact live identity and status')
    require(statuses[4][0] == '7' and statuses[4][2] == '0' and statuses[4][1] == statuses[3][1], 'manual stop remains stopped without a new generation')
    require(len([s for s in states if s[0] == 'Ready']) == 5, 'each authorized service readies exactly once')
    require(init.count('SERVICE_FAILURE_EXPLAINED') == 2, 'outsider is denied before and after global lease binding')
    wire = config.wire._exchange(text)
    require(wire['xid'] == int(leases[0][2]), 'independent DORA/ARP parser matches observed lease')
    return dict(grants=5, leases=5, wire=wire, backoff_ticks=[20,40,80])

def boots(out, denied, cpu, untrusted=False):
    a = setup(out); folder = out / ('denied' if denied else 'allowed')
    manifest = json.loads((folder / 'build.json').read_text(encoding='utf-8'))
    require(manifest['source'] == source(), 'frozen build source')
    require(sha(folder/'kernel32.elf') == manifest['kernel'], 'built kernel unchanged')
    require(sha(folder/'prog') == manifest['prog'], 'built original pressure fixture unchanged')
    for name, digest in manifest['images'].items(): require(sha(folder/name) == digest, 'ELF unchanged '+name)
    path, volume = disk(folder, denied, untrusted, cpu)
    for ordinal in [1,2]:
        command = config.vm_command(a, folder/'kernel32.elf', path)
        command[command.index('-cpu')+1] = cpu
        config.command_guard(list(map(str,command)), folder/'kernel32.elf', QEMU)
        run = config.n.run(command, expected=33, timeout=180, env=os.environ.copy())
        label = ('untrusted' if untrusted else 'denied' if denied else 'allowed')+'-'+cpu.replace(',','_')+'-'+str(ordinal)
        save(out/(label+'.json'), dict(source=manifest['source']['sha256'], kernel=manifest['kernel'], volume=volume, ordinal=ordinal, denied=denied or untrusted, cpu=cpu, run=run))
        result = check(run, denied or untrusted)
        require(f'SERVICE_BOOT_EPOCH {ordinal}\n' in run['output'], 'same disk durable epoch')
        require(manifest['source'] == source(), 'source changed during boot')
        print('NETD_RING3_OK', label, json.dumps(result), flush=True)

def native(out):
    setup(out)
    before = source()
    command = [sys.executable, '-X', 'utf8', '-B', '-u', ROOT/'tools/network/net_service_acceptance.py', '--out-dir', out/'netd']
    evidence = dict(source=before, netd_command=config.n.run(command, env=os.environ.copy(), timeout=1800))
    library = CACHE/'native/debug/deps/libsmoltcp-b8f74e9720517356.rlib'
    require(library.is_file(), 'existing locked protocol dependency')
    flags = ['--extern', 'smoltcp='+str(library), '-L', 'dependency='+str(library.parent)]
    evidence['dependency'] = dict(path=library.relative_to(ROOT).as_posix(), sha256=sha(library), flags=flags)
    common = ['rustc', '--edition=2021', '-D', 'warnings', *flags]
    evidence['build'] = config.n.run([*common, '--test', ROOT/'tests/service_manager/harness.rs', '-o', out/'shared.exe'], env=os.environ.copy(), timeout=1800)
    evidence['listing'] = config.n.run([out/'shared.exe', '--list', '--format', 'terse'], env=os.environ.copy())
    names = re.findall(r'^([A-Za-z0-9_:]+): test$', evidence['listing']['output'], re.M)
    require(len(names) == len(set(names)) == 1368, 'current complete shared service/network/runtime identity census')
    evidence['identities'] = names
    evidence['run'] = config.n.run([out/'shared.exe', '--test-threads=1', '--quiet'], env=os.environ.copy(), timeout=1800)
    require('1368 passed; 0 failed; 0 ignored;' in evidence['run']['output'], 'all shared tests executed')
    evidence['no_std'] = {}
    for label, name in [('network', 'src/network/standalone.rs'), ('runtime', 'src/network_runtime/harness.rs'), ('user', 'src/user_runtime/harness.rs')]:
        evidence['no_std'][label] = config.n.run([*common, '--crate-type', 'lib', ROOT/name, '-o', out/(label+'.rlib')], env=os.environ.copy(), timeout=1800)
    rust = ['src/network_runtime/harness.rs', 'src/service_manager/kernel.rs', 'src/user_runtime/baremetal/main.rs', 'src/user_runtime/baremetal/external/mod.rs', 'src/user_runtime/baremetal/external/netd.rs']
    evidence['format'] = config.n.run(['rustfmt', '--check', '--edition=2021', '--config', 'skip_children=true,reorder_modules=false', *[ROOT/p for p in rust]], env=os.environ.copy())
    environment = build_cache.native_environment(os.environ.copy(), CACHE)
    evidence['clippy'] = config.n.run(['cargo', 'clippy', '--offline', '--locked', '--lib', '--bins', '--', '-D', 'warnings'], env=environment, timeout=1800)
    require(source() == before, 'source frozen through native checks')
    save(out/'native.json', evidence)
    print('NETD_NATIVE_MATRIX_OK shared=1368 no_std=3', flush=True)

def copy_guest(binary, folder):
    folder.mkdir(parents=True)
    shutil.copyfile(binary, folder/'kernel32.elf')
    shutil.copytree(CACHE/'users', folder/'users', ignore=shutil.ignore_patterns('*.o'))
    app = folder/'app/x86_64-unknown-none/release'; app.mkdir(parents=True)
    shutil.copyfile(CACHE/'app/x86_64-unknown-none/release/elara-user-fixture', app/'elara-user-fixture')
    return folder/'kernel32.elf'

def regressions(out):
    adapter = setup(out)
    before = source()
    with build_cache._guest_build_lock(CACHE):
        binary = adapter.build_kernel(output=CACHE)
        build = json.loads((CACHE/'kernel-build.json').read_text(encoding='utf-8'))
        binary = copy_guest(binary, out/'default')
    adapter.OUTPUT = out/'default'
    for cpu in ['max', 'qemu64']: adapter.baremetal(candidate=binary, cpu=cpu)
    save(out/'default/build.json', build)
    # Run the existing interactive ip/netcfg and compiler-memory acceptance,
    # including its original Shell/job-control sequence, on the same source.
    import argparse as arguments
    a = config.users(arguments.Namespace(qemu=QEMU, zig=ZIG))
    a.snapshot, a.capture = source, adapter.capture
    with build_cache._guest_build_lock(CACHE):
        binary = a.build_kernel(output=CACHE, features=['network-config-probe'])
        build = json.loads((CACHE/'kernel-build.json').read_text(encoding='utf-8'))
        binary = copy_guest(binary, out/'config')
    a.UART_COMMANDS = config.commands()+a.UART_COMMANDS
    path, fixture, volume = config.disk(a, out/'config')
    runs = []
    for ordinal in [1, 2]:
        command = config.vm_command(a, binary, path)
        identity = dict(source_sha256=before['sha256'], kernel_sha256=sha(binary), ordinal=ordinal)
        run = config.capture(a, command, out/'config'/('observation-'+str(ordinal)+'.json'), identity)
        config.check_run(run, False, ordinal, binary, QEMU, a.UART_COMMANDS)
        with path.open('rb') as disk_file:
            disk_file.seek(-512, 2); require(disk_file.read() == fixture, 'unchanged original block fixture')
        runs.append(run)
    save(out/'config/regression.json', dict(source=before, build=build, volume=volume, runs=runs, uart_commands=a.UART_COMMANDS))
    require(before == source(), 'same frozen source through six regression boots')
    print('NETD_REGRESSIONS_OK default_boots=4 config_boots=2', flush=True)

def full(out):
    require(not out.exists(), 'new full acceptance batch')
    setup(out)
    before = source()
    native(out/'native')
    with build_cache._guest_build_lock(CACHE): build(out, False)
    for cpu in ['max', 'max,-avx,-avx2,-xsave']: boots(out, False, cpu)
    boots(out, False, 'max', True)
    with build_cache._guest_build_lock(CACHE): build(out, True)
    boots(out, True, 'max')
    regressions(out/'regressions')
    require(source() == before, 'one freeze across all applicable gates')
    files = {p.relative_to(out).as_posix(): sha(p) for p in out.rglob('*.json')}
    save(out/'full.json', dict(schema='elara.netd-supervision.v1', status='formal_results_complete_pending_independent_verification', source=before, files=files, supervision_boots=8, regression_boots=6, host_network_configuration_changes=0, public_connections=0, private_fixture_only=True, tls_verified=False, long_run_verified=False, lease_persistence_verified=False))
    print('NETD_FULL_RESULTS_OK supervision_boots=8 regression_boots=6', flush=True)

def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--out-dir', type=Path, required=True)
    p.add_argument('--stage', choices=['build','boot','verify','full'], required=True)
    p.add_argument('--denied', action='store_true'); p.add_argument('--untrusted', action='store_true')
    p.add_argument('--cpu', default='max', choices=['max','max,-avx,-avx2,-xsave'])
    args = p.parse_args(); out = (ROOT / args.out_dir).resolve()
    require(out.is_relative_to(ROOT/'target'), 'target products only')
    if args.stage == 'full': full(out)
    elif args.stage == 'build':
        with build_cache._guest_build_lock(CACHE): build(out, args.denied)
    elif args.stage == 'boot': boots(out, args.denied, args.cpu, args.untrusted)
    else:
        paths = sorted(out.glob('allowed-*.json'))+sorted(out.glob('denied-*.json'))+sorted(out.glob('untrusted-*.json'))
        require(paths, 'existing raw boot results')
        for path in paths:
            r = json.loads(path.read_text(encoding='utf-8')); check(r['run'], r['denied'])
        print('NETD_INDEPENDENT_REPLAY_OK boots='+str(len(paths)), flush=True)

if __name__ == '__main__': main()
