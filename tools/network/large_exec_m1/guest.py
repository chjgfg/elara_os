"""Six real M1 boots from canonical18 plus three exact observer sources."""
from __future__ import annotations
import struct
from common import *
import execution as x
import observer

OLD = ROOT / 'target/next-large-elf-m1-ring3-candidate-r1'
ZIG = ROOT / 'target/platform-tools/zig-x86_64-windows-0.14.1/zig.exe'
QEMU = ROOT / 'target/platform-tools/qemu-20260811/qemu-system-x86_64.exe'
BOOTS = [('allowed', 'max'), ('allowed', 'qemu64'), ('no-execute', 'max'),
         ('no-actor', 'max'), ('quota-511', 'max'), ('burst-short', 'max')]



def controller_source(source):
    """Adapt only the historically impossible map256 success expectation."""
    elf=(source/'src/user_runtime/elf.rs').read_text('utf-8')
    dload=(source/'src/user_runtime/dload.rs').read_text('utf-8')
    blocking=(source/'src/user_runtime/blocking.rs').read_text('utf-8')
    need('pub const USER_BASE: u64 = 0x4000_0000;' in elf
         and 'pub const USER_END: u64 = USER_BASE + 0x800000;' in elf
         and 'pub const STACK_PAGES: usize = 4;' in elf
         and 'pub const STACK_BASE: u64 = USER_END - STACK_PAGES as u64 * PAGE_SIZE;' in elf
         and 'pub(super) const DSO_END: u64 = super::USER_BASE + 0x720000;' in dload
         and '0 => SysResult::Return(p.heap_base.max(super::dload::DSO_END) as i64),' in blocking,
         'fixed-original-P-controller-address-contract')
    heap=0x40000000+0x720000;stack=0x40000000+0x800000-4*4096
    pages=(stack-4096-heap)//4096
    need(pages==219,'original-full-heap-window219')
    original=(OLD/'controller.c').read_bytes()
    anchor=b'    if(el_map((el_u64)heap,256)!=heap)stop(93);'
    need(original.count(anchor)==1,'one-original-controller-window-hunk')
    replacement=('    if(heap!='+hex(heap)+')stop(104);\n'
        '    if(el_map((el_u64)heap,256)!=-EL_INVALID)stop(105);\n'
        '    if(el_map((el_u64)heap,'+str(pages+1)+')!=-EL_INVALID)stop(106);\n'
        '    if(el_map((el_u64)heap,'+str(pages)+')!=heap)stop(93);').encode()
    return original.replace(anchor,replacement)


def controller_linker_argument(value,source):
    need(value=='-Wl,--build-id=none,-s,-T,'+(source/'src/user_runtime/apps/link.ld').as_posix(),
         'separate-Zig-linker-T-token-and-exact-POSIX-script')


def controller_command(source,mode,elf,controller):
    linker='-Wl,--build-id=none,-s,-T,'+(source/'src/user_runtime/apps/link.ld').as_posix()
    controller_linker_argument(linker,source)
    return [ZIG,'cc','-target','x86_64-linux-musl','-nostdlib','-ffreestanding','-fno-stack-protector',
        '-fno-unwind-tables','-fno-asynchronous-unwind-tables','-mno-red-zone','-fno-pic','-fno-pie',
        '-no-pie','-static','-Oz','-g0','-Werror','-Wall','-Wextra','-I'+str(source/'src/user_runtime/sdk'),
        '-DM1_EXPECTED_ERROR='+str(observer.MODES[mode][3]),linker,controller,'-o',elf]


def vm_command(binary, disk, cpu):
    return [QEMU, '-machine', 'pc', '-accel', 'tcg', '-cpu', cpu, '-smp', '2', '-m', '20M',
            '-object', 'memory-backend-ram,id=mem0,size=10M', '-object', 'memory-backend-ram,id=mem1,size=10M',
            '-numa', 'node,nodeid=0,cpus=0,memdev=mem0', '-numa', 'node,nodeid=1,cpus=1,memdev=mem1',
            '-numa', 'dist,src=0,dst=1,val=21', '-drive', f'file={disk},format=raw,if=ide,index=0,cache=writeback',
            '-display', 'none', '-serial', 'stdio', '-monitor', 'none', '-no-reboot', '-net', 'none',
            '-device', 'isa-debug-exit,iobase=0xf4,iosize=0x04', '-kernel', binary]


def audit_observation(result, mode, cpu):
    need(result['exit_code'] == 33 and result['timed_out'] is False, 'actual-QEMU-debug-exit33')
    text = result['stdout'].replace('\r\n', '\n'); context = 'xsave-avx' if cpu == 'max' else 'fxsave-sse'
    need(re.findall(r'^CONTEXT_MODE (\S+)\r?$', text, re.M) == [context], 'exact-original-context-CPU-path')
    expected_images = ['0', '1', '2'] if mode == 'allowed' else []
    need(re.findall(r'^M1_RING3_IMAGE index=(\d+) ', text, re.M) == expected_images
         and re.findall(r'^M1_RING3_EXACT_ENTRY index=(\d+) ', text, re.M) == expected_images, 'all-original-path-images-and-entries')
    marker = ('M1_RING3_OK mode=' + mode + ' images=' + str(len(expected_images)) +
              ' RELA_per_image=1472 original_pool_reclaimed=true heap_reclaimed=true provider_executions=0 TLS_handshakes=0')
    need(re.findall(r'^M1_RING3_OK .*$', text, re.M) == [marker], 'exact-complete-observer-result')
    need(not re.search(r'^FAIL(?:\s|$)|ATA_ERROR|panicked at', text, re.M), 'no-kernel-or-disk-failure')
    paths = re.findall(r'^M1_RING3_PATH number=(\d+) pid=\d+ issued=(\d+) settled=(\d+) result=(.+)$', text, re.M)
    if mode == 'allowed':
        need([p[0] for p in paths] == ['17', '17', '18', '18']
             and [(p[1], p[2]) for p in paths] == [('1022464', '1022464'), ('1022464', '1022464'), ('0', '0'), ('1022464', '1022464')], 'original-spawn-failed-exec-committed-exec-I/O')
        need(all(re.fullmatch(r'Return\([1-9][0-9]*\)', p[3]) for p in paths[:2])
             and paths[2][3] == 'Error(NotFound)' and paths[3][3].startswith('Replaced(Boot { pid: Pid(')
             and paths[3][3].endswith(' })'), 'exact-original-path-result-variants')
    else:
        failure = str(observer.MODES[mode][4])
        need([p[0] for p in paths] == ['17', '18']
             and all((p[1], p[2]) == (failure, failure) for p in paths), 'both-denied-paths-exact-issued-sector-cost')
        error = 'Permission' if mode in ('no-execute', 'no-actor') else 'Invalid'
        need(all(p[3] == 'Error(' + error + ')' for p in paths), 'both-paths-precise-original-typed-rejection')


def staged(source, expected):
    actual = {p.relative_to(source).as_posix() for p in source.rglob('*') if p.is_file()}
    need(actual == set(expected), 'full-staged-source-roster-no-extra-or-missing')
    for name, raw in expected.items():
        need((source / name).read_bytes() == raw, 'exact-staged-source:' + name)


def run(output):
    with x.stage(output, 'guest') as (directory, frozen, manifest, canonical, env):
        previous = read(output / 'native/native.json')
        need(previous['freeze'] == ref(output / 'freeze.json') and previous['source'] == frozen['source']
             and previous['status'] == 'native_passed_pending_guests_regressions_verify', 'fresh-same-freeze-native-required')
        need(ZIG.is_file() and QEMU.is_file(), 'existing-Zig-QEMU-tools')
        artifacts = artifacts_root(output, 'guest')
        need(not artifacts.exists(), 'fresh-guest-artifacts-only-sole-cache'); artifacts.mkdir()
        source = directory / 'source'; source.mkdir()
        expected = {}
        for row in frozen['source']:
            name = row['path']
            if name.startswith('src/') or name in ('Cargo.toml', 'Cargo.lock'):
                raw = exact(row).read_bytes(); target = source / name; target.parent.mkdir(parents=True, exist_ok=True)
                write(target, raw); expected[name] = raw
        staged(source, expected)
        controller=directory/'controller.c';write(controller,controller_source(source))
        commands = []; scenarios = []; profiles = []
        def call(name, argv, command_env=None, **kw):
            result = x.capture(directory, name, argv, command_env or env, **kw); commands.append(result['reference']); return result
        checksum = artifacts / 'checksum-tests.exe'
        call('checksum-build', ['rustc', '--edition', '2021', '--test', '-D', 'warnings', OLD / 'm1_sha256.rs', '-o', checksum])
        call('checksum-tests', [checksum, '--nocapture'])
        meta = observer.elf_metadata(); first = True
        for mode in observer.MODES:
            mode_artifacts = artifacts / mode; mode_artifacts.mkdir()
            elf = mode_artifacts / 'controller.elf'; binary = mode_artifacts / 'kernel.bin'; disk = mode_artifacts / 'disk.raw'
            flags=controller_command(source,mode,elf,controller)
            call(mode + '-controller', flags)
            need(0 < elf.stat().st_size <= 16384, 'original-small-controller-bound')
            kernel_env = dict(env, CARGO_TARGET_DIR=str(CACHE / 'kernel'), ELARA_USER_ELF=str(elf),
                              RUSTFLAGS='-C relocation-model=static -C code-model=small -C no-redzone=yes -C link-arg=--build-id=none -C link-arg=-T' + (source / 'src/memory/baremetal/link.ld').as_posix())
            common = ['--offline', '--locked', '--manifest-path', source / 'src/user_runtime/baremetal/Cargo.toml',
                      '--release', '--target', 'x86_64-unknown-none', '--target-dir', CACHE / 'kernel']
            if first:
                for label, flags in (('off', []), ('on', ['--features', 'large-exec'])):
                    b = call('profile-' + label + '-build', ['cargo', 'build', *common, *flags], kernel_env)
                    c = call('profile-' + label + '-clippy', ['cargo', 'clippy', *common, *flags, '--', '-D', 'warnings'], kernel_env)
                    profiles.append(dict(profile=label, build=b['reference'], clippy=c['reference']))
                first = False
            sources, preimages = observer.proposed_sources(mode, meta, canonical)
            need(set(preimages) == set(canonical) and preimages == canonical, 'all-eighteen-canonical-preimages-of-observers')
            for name, raw in sources.items():
                target = source / name; target.parent.mkdir(parents=True, exist_ok=True)
                if target.exists():
                    target.write_bytes(raw)
                else:
                    write(target, raw)
                expected[name] = raw
            staged(source, expected)
            source_rows = [dict(path=name, bytes=len(raw), sha256=sha(raw)) for name, raw in sorted(sources.items())]
            proposal_path = directory / (mode + '-proposal.json')
            save(proposal_path, dict(canonical_source_manifest=frozen['source_manifest'], canonical_sources=18, guest_sources=21,
                 sources=source_rows, source_closure=[dict(path=name, bytes=len(raw), sha256=sha(raw)) for name, raw in sorted(expected.items())]))
            call(mode + '-kernel', ['cargo', 'build', *common, '--features', 'large-exec-ring3-probe'], kernel_env)
            call(mode + '-clippy', ['cargo', 'clippy', *common, '--features', 'large-exec-ring3-probe', '--', '-D', 'warnings'], kernel_env)
            built = CACHE / 'kernel/x86_64-unknown-none/release/elara-user-kernel'
            write(mode_artifacts / 'kernel.elf', built.read_bytes())
            call(mode + '-objcopy', [ZIG, 'objcopy', '-O', 'binary', built, binary])
            raw = binary.read_bytes(); at = raw[:8192].find(struct.pack('<I', 0x1badb002))
            need(at >= 0 and sum(struct.unpack_from('<III', raw, at)) & 0xffffffff == 0, 'actual-Multiboot-kernel')
            archive = observer.boot_archive(observer.MODES[mode][-1]); archive_path = directory / (mode + '-boot.tar'); write(archive_path, archive)
            with disk.open('xb') as stream:
                stream.truncate(16 * 1024 * 1024); stream.seek(1048576); stream.write(archive)
            for cpu in (('max', 'qemu64') if mode == 'allowed' else ('max',)):
                result = call(mode + '-qemu-' + cpu, vm_command(binary, disk, cpu), expected=33, timeout=180)
                audit_observation(result, mode, cpu)
                with disk.open('rb') as stream:
                    stream.seek(1048576); need(stream.read(len(archive)) == archive, 'ordinary-readonly-boot-volume-unchanged')
                staged(source, expected)
                scenarios.append(dict(mode=mode, cpu=cpu, proposal=ref(proposal_path), result=result['reference'],
                     controller=ref(elf), kernel=ref(binary), kernel_elf=ref(mode_artifacts / 'kernel.elf'), archive=ref(archive_path),
                     disk=dict(path=disk.relative_to(ROOT).as_posix(), bytes=disk.stat().st_size), boot_volume_unchanged=True))
        need([(r['mode'], r['cpu']) for r in scenarios] == BOOTS, 'all-six-exact-mode-and-CPU-boots')
        save(directory / 'guest.json', dict(schema='elara.large-exec.formal-guest.v1', status='six_guests_passed_pending_regressions_verify',
             freeze=ref(output / 'freeze.json'), source=frozen['source'], controller_source=ref(controller), commands=commands, profiles=profiles, scenarios=scenarios,
             guest_boots=6, RAM='20M', smp=2, canonical_sources=18, guest_sources=21, formal_acceptance=False,
             Windows_network_configuration_changes=0, public_acceptance_connections=0, provider_executions=0, TLS_handshakes=0))
        print('M1_SIX_GUEST_CANDIDATE_EXECUTED_NOT_FORMALLY_ACCEPTED', flush=True)
