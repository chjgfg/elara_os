"""Original completion nine-stage regression; imports perform no filesystem writes."""
from __future__ import annotations
import ast
import datetime
import copy
import io
from contextlib import ExitStack, contextmanager
import shutil
import time
import types
from unittest.mock import patch
from common import *
import execution as x
import toolchain
import contracts

SCHEMA = 'elara.large-exec.original-user-regression.v1'
STAGES = ('policy', 'windows', 'kernel-build', 'toolchain', 'baremetal',
          'baremetal-sse', 'linux-build', 'linux', 'completion-negative')
ORIGINALS = ('tools/user_runtime/completion.py', 'tools/user_runtime/acceptance.py',
             'tools/user_runtime/negative.py', 'tools/memory/acceptance.py',
             'tools/memory/linux.py', 'tools/linux_acceptance.py')
CONSTANTS = (('BASELINE', 'MARKERS'), ('SCENARIOS', 'FILTERS', 'UART_COMMANDS', 'UART_EVENTS'),
             (), (), (), ('TARGET', 'GUEST', 'DOWNLOADS'))


def definitions(index):
    """Retain original function AST; exclude legacy OUTPUT/import-side effects."""
    path = ROOT / ORIGINALS[index]; tree = ast.parse(path.read_bytes())
    retained = []
    for node in tree.body:
        if isinstance(node, ast.Import):
            if not any(n.name == 'acceptance' for n in node.names):
                retained.append(node)
        elif isinstance(node, ast.ImportFrom):
            if node.module != 'acceptance':
                retained.append(node)
        elif isinstance(node, (ast.FunctionDef, ast.ClassDef)):
            retained.append(node)
        elif isinstance(node, ast.Assign) and len(node.targets) == 1:
            if isinstance(node.targets[0], ast.Name) and node.targets[0].id in CONSTANTS[index]:
                retained.append(node)
    result = types.ModuleType('m1_original_' + str(index)); result.__file__ = str(path)
    exec(compile(ast.Module(body=retained, type_ignores=[]), str(path), 'exec'), result.__dict__)
    return result


def originals():
    c, a, mutations, memory, linux, kit = [definitions(i) for i in range(6)]
    tools = ROOT / 'target/platform-tools'
    for module in (c, a, mutations, memory, linux, kit):
        module.ROOT = ROOT
    a.KERNEL = ROOT / 'src/user_runtime/baremetal'
    a.QEMU = tools / 'qemu-20260811/qemu-system-x86_64.exe'
    a.ZIG = tools / 'zig-x86_64-windows-0.14.1/zig.exe'
    a.require, a.digest = memory.require, memory.digest
    c.a = mutations.a = a; c._capture_vm = a.capture_vm
    a.capture_vm = c.capture_vm
    kit.TOOLS, kit.QEMU, kit.ZIG = tools, tools / 'qemu-20260811', a.ZIG
    kit.BASE = tools / 'ubuntu-24.04-minimal-cloudimg-amd64.img'
    tree = ast.parse((ROOT / ORIGINALS[0]).read_bytes())
    assignments = [n for n in tree.body if isinstance(n, ast.Assign) and len(n.targets) == 1
                   and isinstance(n.targets[0], ast.Attribute) and isinstance(n.targets[0].value, ast.Name)
                   and n.targets[0].value.id == 'a' and n.targets[0].attr in ('UART_COMMANDS', 'UART_EVENTS')]
    need(len(assignments) == 2, 'original-completion-UART-extensions')
    exec(compile(ast.Module(body=assignments, type_ignores=[]), str(ROOT / ORIGINALS[0]), 'exec'), c.__dict__)
    report = next(n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == 'report')
    end = next(i for i, n in enumerate(report.body) if isinstance(n, ast.Assign)
               and any(isinstance(t, ast.Name) and t.id == 'result' for t in n.targets))
    report.name = 'audit_original_report'
    report.body = report.body[:end] + [ast.Return(value=ast.Name(id='stages', ctx=ast.Load()))]
    ast.fix_missing_locations(report)
    exec(compile(ast.Module(body=[report], type_ignores=[]), str(ROOT / ORIGINALS[0]), 'exec'), c.__dict__)
    return a, c, mutations, memory, linux, kit


def cases():
    tree = ast.parse((ROOT / ORIGINALS[0]).read_bytes())
    function = next(n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == 'negative')
    assignment = next(n for n in function.body if isinstance(n, ast.Assign)
                      and any(isinstance(t, ast.Name) and t.id == 'cases' for t in n.targets))
    value = ast.literal_eval(assignment.value)
    need(len(value) == len({r[0] for r in value}) == 11, 'original-eleven-policy-gates')
    return value


def cargo_command(command):
    argv = list(map(str, command)); mirror = None
    if argv[0] != 'cargo':
        return argv, mirror
    need('--offline' in argv and '--locked' in argv, 'original-cargo-offline-locked')
    need(argv.count('--target-dir') <= 1, 'one-original-cargo-target-directory')
    if '--target-dir' in argv:
        at = argv.index('--target-dir') + 1
        need(at < len(argv), 'original-cargo-target-value')
        destination = owned(argv[at], exists=False); component = destination.name
        finals = {'app': 'elara-user-fixture', 'kernel': 'elara-user-kernel',
                  'shell-contract': 'libelara_shell_contract_ffi.a'}
        need(component in finals and (CACHE / component).is_dir(), 'existing-original-guest-component')
        argv[at] = str(CACHE / component)
        if argv[1] == 'build':
            relative = Path('x86_64-unknown-none/release') / finals[component]
            mirror = CACHE / component / relative, destination / relative
    return argv, mirror



def legacy_test(command):
    argv = list(map(str, command))
    return (Path(argv[0]).stem.lower() == 'rustc' and '--test' in argv
            and any(value.replace('\\', '/').endswith('/src/user_runtime/harness.rs') for value in argv))


def complete_test_command(command, protocol, artifacts):
    argv = list(map(str, command)); stdin = None
    if legacy_test(argv):
        indices = [i for i, value in enumerate(argv) if value.replace('\\', '/').endswith('/src/user_runtime/harness.rs')]
        need(len(indices) == 1, 'one-original-user-test-harness')
        at = indices[0]; harness = owned(argv[at]); root = harness.parents[2]
        need(root == ROOT or root.is_relative_to(artifacts), 'original-or-owned-mutant-test-root')
        stdin = contracts.file_test_root(contracts.test_tree(root), large=False, root=root)
        argv[at] = '-'; argv += protocol['extern']
    return argv, stdin

def dependencies():
    """Existence/resource check only; no downloads, tool preparation or cache creation."""
    a, _, _, _, _, kit = originals()
    paths = [CACHE, CACHE / '.guest-build.lock', *(CACHE / n for n in ('native', 'app', 'kernel', 'shell-contract')),
             *(CACHE / 'native' / n for n in ('tmp', 'zig-local-cache', 'zig-global-cache')),
             a.ZIG, a.QEMU, kit.QEMU / 'qemu-img.exe', kit.BASE, kit.TOOLS / 'python/pycdlib']
    missing = [p.relative_to(ROOT).as_posix() for p in paths if not p.exists()]
    commands = {n: shutil.which(n) for n in ('rustc', 'cargo', 'rustfmt', 'ssh', 'scp', 'ssh-keygen')}
    missing += ['command:' + n for n, path in commands.items() if path is None]
    firmware = {n: [p.relative_to(ROOT).as_posix() for p in kit.QEMU.rglob(n)]
                for n in ('edk2-x86_64-code.fd', 'edk2-i386-vars.fd')}
    missing += ['unique-firmware:' + n for n, found in firmware.items() if len(found) != 1]
    return dict(missing=missing, commands=commands, firmware=firmware,
                D_free_bytes=shutil.disk_usage(ROOT).free, minimum_D_free_bytes=40 * 1024**3,
                pinned_Linux_base_sha256=kit.DOWNLOADS[-1][2], required_Elara_boots=6, required_Linux_boots=1,
                compilers=0, VM_boots=0, formal_acceptance=False)


class Stream:
    def __init__(self, original, pieces):
        self.original, self.pieces = original, pieces

    def remember(self, line):
        self.pieces.append(line.encode('utf-8') if isinstance(line, str) else line)
        return line

    def __iter__(self):
        for line in self.original:
            yield self.remember(line)

    def read(self, *args):
        return self.remember(self.original.read(*args))

    def __getattr__(self, name):
        return getattr(self.original, name)


class Runtime:
    def __init__(self, directory, artifacts, frozen, manifest, env):
        self.directory, self.artifacts = directory, artifacts
        self.frozen, self.manifest, self.env = frozen, manifest, env
        self.commands, self.pending, self.processes, self.variants = [], {}, [], []
        self.counter = 0
        self.protocol = None

    def label(self, prefix):
        self.counter += 1
        return prefix + '-' + str(self.counter).zfill(5)

    def snapshot(self):
        import driver
        need(driver.snapshot(self.manifest) == self.frozen['source'], 'original-regression-full-source-stable')
        return self.frozen['source']

    def save(self, path, value):
        path = owned(path, exists=False)
        need(path.is_relative_to(self.artifacts), 'legacy-evidence-inside-sole-cache')
        if path.name in ('linux.json', 'completion-negative.json'):
            versions = self.pending.setdefault(path, [])
            checkpoint = path.with_name(path.stem + '-checkpoint-' + str(len(versions) + 1).zfill(4) + '.json')
            save(checkpoint, value); versions.append(checkpoint)
        else:
            save(path, value)

    def flush(self):
        for path, versions in self.pending.items():
            need(not path.exists(), 'original-final-summary-never-overwritten')
            save(path, read(versions[-1]))

    def capture(self, command, *, env=None, expected=0, timeout=1800):
        if legacy_test(command) and self.protocol is None:
            self.protocol = contracts.protocol_dependencies(self.capture(contracts.PROTOCOL_COMMAND), self.artifacts, persist=True)
        argv, stdin = complete_test_command(command, self.protocol, self.artifacts)
        argv, mirror = cargo_command(argv); selected = self.env if env is None else env
        for key in ('CARGO_TARGET_DIR', 'TEMP', 'TMP', 'TMPDIR', 'ZIG_GLOBAL_CACHE_DIR', 'ZIG_LOCAL_CACHE_DIR'):
            need(owned(selected[key]).is_relative_to(CACHE), 'original-command-cache-env:' + key)
        result = x.capture(self.directory, self.label('command'), argv, selected, expected=expected, stdin=stdin, timeout=timeout)
        self.commands.append(result['reference'])
        if mirror:
            source, destination = mirror
            need(source.is_file() and source.is_relative_to(CACHE), 'actual-original-built-component')
            destination.parent.mkdir(parents=True, exist_ok=True)
            write(destination, source.read_bytes())
        return dict(command=toolchain.resolved(argv, selected), exit_code=result['exit_code'], stdout=result['stdout'],
                    seconds=read(exact(result['reference']))['seconds'], evidence=result['reference'])

    def run_ssh(self, argv, *, timeout=1800, env=None, **kwargs):
        args = list(map(str, argv))
        need(Path(args[0]).stem.lower() == 'ssh', 'only-original-SSH-variable-exit')
        variable = args[-1] in ('true', 'sudo -n poweroff') and not kwargs.get('check')
        label = self.label('ssh-attempt')
        try:
            result = x.capture(self.directory, label, args, self.env if env is None else env, timeout=timeout)
            reference = result['reference']
        except AssertionError as error:
            need(variable and str(error) == 'actual-command-failure:' + label, 'only-original-SSH-readiness-or-shutdown-retry')
            reference = ref(self.directory / (label + '-result.json'))
        value = read(exact(reference)); self.commands.append(reference)
        need(value['failure'] is None, 'SSH-no-unrecorded-runner-exception')
        if value['timed_out']:
            need(variable, 'checked-SSH-command-timed-out')
            raise subprocess.TimeoutExpired(args, timeout)
        need(value['exit_code'] == 0 or variable and value['exit_code'] == 255, 'original-SSH-exit-contract')
        raw = exact(value['stdout']).read_bytes()
        return subprocess.CompletedProcess(args, value['exit_code'], stdout=raw.decode('utf-8', 'replace') if kwargs.get('text') else raw)

    def popen(self, argv, **kwargs):
        args = toolchain.resolved(argv, self.env)
        need(Path(args[0]).name == 'qemu-system-x86_64.exe', 'original-only-streamed-QEMU')
        if '-netdev' in args:
            net = args[args.index('-netdev') + 1]
            need(net.startswith('user,') and 'restrict=on' in net and 'hostfwd=tcp:127.0.0.1:' in net,
                 'Linux-original-loopback-restricted-network')
        else:
            need('-net' in args and args[args.index('-net') + 1] == 'none', 'Elara-original-no-network')
        label = self.label('qemu'); path = self.directory / (label + '-request.json')
        selected = kwargs.get('env', self.env)
        save(path, dict(schema='elara.large-exec.command.v1', command=args, cwd=str(ROOT),
                        expected_exit='original-VM-business-gates', timeout_seconds=1800, stdin=None,
                        environment=selected,
                        environment_sha256=sha(json.dumps(selected, sort_keys=True).encode()),
                        selected_environment=x.selected_environment(selected),
                        started_at=datetime.datetime.now(datetime.timezone.utc).isoformat()))
        kwargs.update(cwd=ROOT, env=selected)
        child = subprocess.Popen(args, **kwargs); pieces = []
        child.stdout = Stream(child.stdout, pieces)
        self.processes.append((label, path, child, pieces, time.monotonic()))
        return child

    def finish_processes(self):
        for label, request, child, pieces, started in self.processes:
            need(child.poll() is not None, 'original-VM-reaped')
            write(self.directory / (label + '.stdout.bin'), b''.join(pieces))
            path = self.directory / (label + '-result.json')
            save(path, dict(schema='elara.large-exec.command-result.v1', request=ref(request), exit_code=child.returncode,
                            timed_out=False, failure=None, stdout=ref(self.directory / (label + '.stdout.bin')),
                            seconds=round(time.monotonic() - started, 3)))
            self.commands.append(ref(path))
        self.processes.clear()


def linux_launcher_source(kit):
    """Preserve the original three commands without a Windows cmd.exe hop."""
    source = r"""use std::ffi::OsString;
use std::process::Command;

fn main() {
    let executable = std::env::current_exe().expect("current executable");
    let stem = executable.file_stem().and_then(|s| s.to_str()).expect("launcher stem");
    let arguments: Vec<OsString> = std::env::args_os().skip(1).collect();
    let mut command = match stem {
        "linux-cc" => {
            let mut child = Command::new(__ZIG__);
            child.args(["cc", "-target", "x86_64-linux-gnu.2.31"]);
            child
        }
        "linux-ar" => {
            let mut child = Command::new(__ZIG__);
            child.arg("ar");
            child
        }
        "linux-rustc" => {
            let mut child = Command::new(__PYTHON__);
            child.args(["-X", "utf8", "-B", "-u", __KIT__, "rustc-wrapper"]);
            child
        }
        _ => {
            std::eprintln!("unrecognized Linux launcher stem: {}", stem);
            std::process::exit(2);
        }
    };
    let status = command.args(arguments).status().unwrap_or_else(|error| {
        std::eprintln!("Linux launcher spawn failed: {}", error);
        std::process::exit(127);
    });
    std::process::exit(status.code().unwrap_or(127));
}
"""
    return source.replace('__ZIG__', json.dumps(kit.ZIG.as_posix())).replace(
        '__PYTHON__', json.dumps(Path(sys.executable).as_posix())
    ).replace('__KIT__', json.dumps((ROOT / ORIGINALS[5]).as_posix())).encode('utf-8')


def linux_wrapper_paths(artifacts):
    directory = artifacts / 'linux-wrappers'
    return directory, directory / 'launcher.rs', directory / 'launcher.exe', tuple(
        directory / name for name in ('linux-cc.exe', 'linux-ar.exe', 'linux-rustc.exe')
    )


def prepare_linux_wrappers(kit, artifacts, env, capture, *, readonly):
    """Record one native compiler command; cold capture only replays that row."""
    need(type(readonly) is bool, 'explicit-Linux-launcher-readonly-mode')
    directory, source, executable, aliases = linux_wrapper_paths(artifacts)
    if readonly:
        need(directory.is_dir(), 'existing-cold-Linux-launcher-directory')
    else:
        need(not directory.exists(), 'fresh-Linux-launcher-directory')
        directory.mkdir()
    raw_source = linux_launcher_source(kit)
    if readonly:
        need(source.read_bytes() == raw_source, 'cold-exact-Linux-launcher-source')
    else:
        write(source, raw_source)
    compilation = capture(['rustc', '--edition=2021', source, '-C', 'opt-level=2',
                           '-C', 'debuginfo=0', '-C', 'strip=symbols', '-o', executable], env=env)
    raw_executable = executable.read_bytes()
    need(raw_executable[:2] == b'MZ', 'actual-native-Linux-launcher-PE')
    for alias in aliases:
        if readonly:
            need(alias.read_bytes() == raw_executable, 'cold-identical-three-Linux-launchers')
        else:
            write(alias, raw_executable)
    return dict(source=ref(source), compilation=compilation, executable=ref(executable),
                aliases=[ref(alias) for alias in aliases], no_shell=True)


def cross_environment(kit, artifacts, env, *, guest_paths=True):
    directory, source, executable, aliases = linux_wrapper_paths(artifacts)
    need(directory.is_dir() and source.read_bytes() == linux_launcher_source(kit),
         'prepared-exact-Linux-launcher-source')
    raw = executable.read_bytes()
    need(raw[:2] == b'MZ' and all(alias.read_bytes() == raw for alias in aliases),
         'prepared-identical-three-native-Linux-launchers')
    cc, ar, wrapper = aliases
    selected = dict(env, CC_x86_64_unknown_linux_gnu=str(cc), AR_x86_64_unknown_linux_gnu=str(ar),
                    CRATE_CC_NO_DEFAULTS='1', CFLAGS_x86_64_unknown_linux_gnu='-fPIC',
                    CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_LINKER=str(cc))
    if guest_paths:
        selected['RUSTC_WRAPPER'] = str(wrapper)
    return selected


def linux_build(linux, kit):
    """Same original build gates, capture all JSON rather than bypassing capture."""
    wrappers = linux.prepare_wrappers()
    before = linux.snapshot()
    clippy = linux.capture(['cargo', 'clippy', '--offline', '--locked', '--target', kit.TARGET,
                           '--all-targets', '--', '-D', 'warnings'], env=kit.cross_env(guest_paths=False))
    result = linux.capture(['cargo', 'test', '--offline', '--locked', '--target', kit.TARGET, '--lib',
                            '--no-run', '--message-format=json-render-diagnostics'], env=kit.cross_env())
    artifacts, origins = {}, {}
    for line in result['stdout'].splitlines():
        try:
            item = json.loads(line)
        except json.JSONDecodeError:
            continue
        if item.get('reason') == 'compiler-artifact' and item.get('executable') and item['target']['name'] == 'elara_os':
            path = owned(item['executable'], exists=False)
            need(path.is_relative_to(CACHE), 'actual-Linux-ELF-inside-existing-cache')
            need('elara_os' not in artifacts, 'one-actual-Linux-test-ELF')
            artifacts['elara_os'] = linux.persist_artifact(path, 'elara_os')
            origins['elara_os'] = dict(reported_cache_path=path.relative_to(ROOT).as_posix(),
                                       captured_artifact=artifacts['elara_os'])
    need(set(artifacts) == {'elara_os'}, 'original-Linux-exact-test-ELF')
    need(all(exact(r).read_bytes()[:5] == b'\x7fELF\x02' for r in artifacts.values()), 'original-Linux-ELF64')
    need(before == linux.snapshot(), 'original-Linux-build-source-unchanged')
    linux.save(linux.OUTPUT / 'linux-build.json', dict(source=before, clippy=clippy, build=result,
                                                    artifacts=artifacts, artifact_origins=origins, wrappers=wrappers))


def persist_linux_artifact(artifacts, source, name):
    need(name == 'elara_os' and source.is_relative_to(CACHE), 'one-exact-captured-Linux-ELF')
    row = ref(source); raw = exact(row).read_bytes()
    destination = artifacts / 'linux-binaries' / name
    need(raw[:5] == b'\x7fELF\x02' and not destination.exists(), 'fresh-original-built-Linux-ELF64')
    destination.parent.mkdir()
    write(destination, raw)
    need(ref(source) == row and destination.read_bytes() == raw, 'complete-Linux-ELF-promoted-from-cache')
    return ref(destination)


def configure(runtime, loaded):
    a, c, mutations, memory, linux, kit = loaded
    a.OUTPUT = runtime.artifacts; a.snapshot = runtime.snapshot; a.save = runtime.save
    a.capture = memory.capture = runtime.capture; a.test = memory.test
    proxy = types.SimpleNamespace(**{name: getattr(subprocess, name) for name in dir(subprocess)})
    proxy.Popen = runtime.popen; proxy.run = runtime.run_ssh
    a.subprocess = kit.subprocess = proxy
    raw_capture_vm = c._capture_vm
    def capture_vm(args, expected, on_line=None):
        result = raw_capture_vm(args, expected, on_line)
        runtime.finish_processes()
        result['evidence'] = runtime.commands[-1]
        uart = runtime.directory / (exact(result['evidence']).name[:-len('-result.json')] + '.uart.bin')
        write(uart, result['stdout'].encode('utf-8'))
        result['uart_observation'] = ref(uart)
        return result
    c._capture_vm = capture_vm
    old_copy, old_change = mutations.copy_source, mutations.change
    def copy_source(path):
        need(path.is_relative_to(runtime.artifacts), 'mutation-copy-inside-existing-cache')
        old_copy(path)
        # Current policy and kernel roots share entropy, networking and timekeeping tests.
        for name in contracts.TEST_SUPPORT:
            if name not in ('src/user_runtime', 'src/memory', 'src/task_runtime/policy'):
                shutil.copytree(ROOT / name, path / name)
    def change(root, file, old, new):
        old_change(root, file, old, new)
        rows = []
        paths = [p for name in ('src', 'tests') for p in (root / name).rglob('*') if p.is_file()]
        for path in sorted(paths, key=lambda p: p.relative_to(root).as_posix()):
            relative = path.relative_to(root).as_posix(); production = ROOT / relative
            expected = production.read_bytes()
            if relative == 'src/' + file:
                # Path.read_text is used by the unchanged original mutation helper.
                expected = production.read_text('utf-8').replace(old, new).encode('utf-8')
                actual = path.read_text('utf-8').encode('utf-8')
            else:
                actual = path.read_bytes()
            need(actual == expected, 'exact-original-one-source-gate-mutation:' + relative)
            rows.append(dict(path=relative, copied=ref(path), production=ref(production)))
        runtime.variants.append(dict(root=root.relative_to(ROOT).as_posix(), path=file, old=old, new=new, files=rows))
    mutations.copy_source, mutations.change = copy_source, change
    for name in ('ROOT', 'OUTPUT', 'snapshot', 'save', 'capture', 'test', 'require', 'digest'):
        setattr(linux, name, getattr(a, name))
    linux.persist_artifact = lambda source, name: persist_linux_artifact(runtime.artifacts, source, name)
    linux.prepare_wrappers = lambda: prepare_linux_wrappers(kit, runtime.artifacts, runtime.env, runtime.capture, readonly=False)
    kit.cross_env = lambda **kwargs: cross_environment(kit, runtime.artifacts, runtime.env, **kwargs)
    def run(args, *, env=None, timeout=None, check=True):
        if check:
            result = runtime.capture(args, env=env, timeout=timeout or 1800)
            return subprocess.CompletedProcess(list(map(str, args)), result['exit_code'])
        return runtime.run_ssh(args, env=env, timeout=timeout or 1800)
    kit.run = run; linux.platform = lambda: kit
    a.linux = lambda phase: linux_build(linux, kit) if phase == 'linux-build' else linux.execute(filters=a.FILTERS)
    return a, c, mutations


def audit_business(stages):
    a, c, *_ = originals()
    a.snapshot = lambda: stages['policy']['source']
    class Stages:
        def __truediv__(self, name):
            need(name.endswith('.json') and name[:-5] in stages, 'only-original-nine-stage-report-inputs')
            return types.SimpleNamespace(read_text=lambda **_: json.dumps(stages[name[:-5]]))
    a.OUTPUT = Stages()
    c.audit_original_report()
    controls = stages['completion-negative']['results']; original = cases()
    need([r['gate'] for r in controls] == [r[0] for r in original] + ['signal-fpu-restore'], 'all-original-twelve-control-identities')
    for row, (name, path, old, new, identity, marker) in zip(controls, original):
        need(row['kind'] == 'policy' and row['test'] == 'user_runtime::tests::' + identity
             and row['mutation'] == dict(path=path, old=old, new=new)
             and marker in row['result']['stdout'], 'original-exact-business-assertion:' + name)
    hardware = controls[-1]
    need(hardware['kind'] == 'hardware' and hardware['mutation'] == dict(
        path='user_runtime/baremetal/main.rs', old='*context = original;',
        new='context.frame = original.frame; context.fs = original.fs;'), 'actual-original-SIMD-gate-removal')
    for run in (hardware['verification']['result'], hardware['verification']['reboot']):
        need('DLOPEN_DLSYM_TLS_REOPEN_RING3_OK' in run['stdout'] and run['uart_controls'] == [0, 1], 'SIMD-failure-only-after-actual-prior-contracts')
    for name in ('baremetal', 'baremetal-sse'):
        need(stages[name]['context'] == ('xsave-avx' if name == 'baremetal' else 'fxsave-sse'), 'both-original-hardware-context-paths')


def run(output):
    with x.stage(output, 'regression') as (directory, frozen, manifest, canonical, env):
        base_environment(frozen, env)
        resources = dependencies()
        need(not resources['missing'], 'original-regression-missing-dependencies:' + repr(resources['missing']))
        need(resources['D_free_bytes'] >= resources['minimum_D_free_bytes'], 'original-regression-40GiB-free-guard')
        artifacts = artifacts_root(output, 'regression')
        need(not artifacts.exists(), 'fresh-original-regression-artifacts-in-sole-cache'); artifacts.mkdir()
        runtime = Runtime(directory, artifacts, frozen, manifest, env)
        a, c, mutations = configure(runtime, originals())
        kit = originals()[-1]
        need(sha(kit.BASE.read_bytes()) == kit.DOWNLOADS[-1][2], 'pinned-original-Linux-base-before-execution')
        save(directory / 'dependencies.json', resources)
        save(directory / 'environment.json', env)
        phases = {}
        previous = sys.modules.get('negative')
        try:
            sys.modules['negative'] = mutations
            with patch.dict(os.environ, env, clear=True):
                actions = (a.policy, a.windows, a.build_kernel, c.toolchain,
                           a.baremetal, lambda: a.baremetal(cpu='qemu64'),
                           lambda: a.linux('linux-build'), lambda: a.linux('linux'), c.negative)
                for name, action in zip(STAGES, actions):
                    start = len(runtime.commands)
                    action(); runtime.finish_processes()
                    phases[name] = runtime.commands[start:]
            runtime.flush()
        finally:
            if previous is None:
                sys.modules.pop('negative', None)
            else:
                sys.modules['negative'] = previous
        stages = {name: read(artifacts / (name + '.json')) for name in STAGES}
        audit_business(stages)
        need(runtime.snapshot() == frozen['source'], 'original-regression-final-full-source-binding')
        value = dict(schema=SCHEMA, status='original_nine_stages_passed_pending_independent_verify',
                     freeze=ref(output / 'freeze.json'), source=frozen['source'],
                     original_runners=[ref(ROOT / p) for p in ORIGINALS],
                     stages={name: ref(artifacts / (name + '.json')) for name in STAGES},
                     commands=runtime.commands, phase_commands=phases, variants=runtime.variants, protocol_dependencies=runtime.protocol,
                     environment=ref(directory / 'environment.json'),
                     dependencies=ref(directory / 'dependencies.json'), artifacts_root=artifacts.relative_to(ROOT).as_posix(),
                     original_policy_controls=11, real_Elara_VM_boots=6, real_Linux_VM_boots=1,
                     formal_acceptance=False, Windows_network_configuration_changes=0)
        # The same pure reader is also invoked independently by the outer verify.
        verify(output, value)
        save(directory / 'regression.json', value)
        print('M1_ORIGINAL_NINE_STAGES_PASSED_PENDING_INDEPENDENT_VERIFY', flush=True)


class ReadbackDisk(io.BytesIO):
    """Replay the original boot-volume writer in RAM, checking the real disk."""
    def __init__(self, path):
        super().__init__(); self.path = path; self.length = None

    def truncate(self, length=None):
        self.length = length
        return super().truncate(length)

    def close(self):
        if not self.closed:
            raw = self.getvalue(); offset = 1024 * 1024
            need(self.length == self.path.stat().st_size == 16 * offset
                 and len(raw) > offset and raw[:offset] == b'\0' * offset,
                 'original-readback-exact-boot-disk-layout')
            with self.path.open('rb') as disk:
                disk.seek(offset)
                need(disk.read(len(raw) - offset) == raw[offset:], 'original-readback-actual-boot-volume')
        super().close()


@contextmanager
def readonly_legacy_files(artifacts):
    """Only original idempotent strip and boot archive writes are simulated."""
    original_open = Path.open
    def open_path(path, mode='r', *args, **kwargs):
        if not any(letter in mode for letter in 'wax+'):
            return original_open(path, mode, *args, **kwargs)
        need(mode == 'wb' and path.name == 'swap.raw' and path.is_relative_to(artifacts),
             'no-cold-replay-filesystem-write')
        return ReadbackDisk(path)
    def mkdir(path, *args, **kwargs):
        need(path.is_dir() and path.is_relative_to(artifacts), 'cold-replay-only-existing-artifact-directories')
    def write_bytes(path, raw):
        need(path.is_relative_to(artifacts) and path.name == 'shell' and path.parent.name == 'users'
             and path.read_bytes() == raw, 'cold-replay-only-idempotent-original-ELF-strip')
        return len(raw)
    with patch.object(Path, 'open', open_path), patch.object(Path, 'mkdir', mkdir), patch.object(Path, 'write_bytes', write_bytes):
        yield


class Replay:
    """Consume every captured command by rerunning the original business code."""
    def __init__(self, artifacts, source, environment, phases, seen, stages, variants):
        self.artifacts, self.source, self.env = artifacts, source, environment
        self.phases, self.seen, self.stages, self.variants = phases, seen, stages, variants
        self.phase = None; self.position = 0; self.saves = {}; self.consumed = []
        self.loaded = originals()
        self.a, self.c, self.mutations, self.memory, self.linux, self.kit = self.loaded
        self.vm_summaries = {}
        self.protocol = None
        def walk(node):
            if isinstance(node, dict):
                if 'uart_observation' in node:
                    key = exact(node['evidence']).name
                    need(key not in self.vm_summaries or self.vm_summaries[key] == node,
                         'one-original-UART-observation-per-VM')
                    self.vm_summaries[key] = node
                for child in node.values(): walk(child)
            elif isinstance(node, list):
                for child in node: walk(child)
        walk(stages)

    def begin(self, phase):
        if self.phase is not None:
            self.finish()
        self.phase, self.position = phase, 0

    def finish(self):
        need(self.position == len(self.phases[self.phase]), 'all-original-phase-commands-consumed:' + self.phase)

    def next(self):
        rows = self.phases[self.phase]
        need(self.position < len(rows), 'no-invented-replayed-command:' + self.phase)
        return self.seen[exact(rows[self.position]).name]

    def capture(self, command, *, env=None, expected=0, timeout=1800, variable=False):
        if legacy_test(command) and self.protocol is None:
            self.protocol = contracts.protocol_dependencies(self.capture(contracts.PROTOCOL_COMMAND), self.artifacts)
        argv, stdin = complete_test_command(command, self.protocol, self.artifacts)
        argv, _ = cargo_command(argv); selected = self.env if env is None else env
        actual = self.next(); request, result = actual['request'], actual['result']
        need((request['stdin'] is None and stdin is None)
             or stdin is not None and request['stdin'] is not None
             and exact(request['stdin']).read_bytes() == stdin.encode('utf-8'),
             'original-replayed-complete-test-root-stdin')
        need(request['command'] == toolchain.resolved(argv, selected)
             and request['environment'] == selected and request['expected_exit'] == expected,
             'original-replayed-exact-argv-effective-env-exit:' + self.phase)
        if variable:
            need(Path(argv[0]).stem.lower() == 'ssh' and argv[-1] in ('true', 'sudo -n poweroff')
                 and (result['exit_code'] in (0, 255) or result['timed_out']), 'exact-original-variable-SSH-role')
        else:
            wanted = result['exit_code'] if expected == 'original-VM-business-gates' else expected
            need(result['exit_code'] == wanted and result['timed_out'] is False, 'replayed-command-real-success')
        self.position += 1; self.consumed.append(actual['reference'])
        return dict(command=request['command'], exit_code=result['exit_code'], seconds=result['seconds'],
                    stdout=actual['stdout'], evidence=actual['reference'])

    def save(self, path, value):
        path = owned(path)
        need(path.is_relative_to(self.artifacts), 'cold-replay-summary-owned-execution')
        if path.name in ('linux.json', 'completion-negative.json'):
            count = self.saves.get(path, 0) + 1; self.saves[path] = count
            path = path.with_name(path.stem + '-checkpoint-' + str(count).zfill(4) + '.json')
        need(read(path) == value, 'original-stage-reconstructed-from-real-output:' + path.name)

    def capture_vm(self, argv, expected, on_line=None):
        actual = self.next(); request = actual['request']; recorded = request['command']
        args = list(map(str, argv)); at = args.index('-serial') + 1
        need(args[at] == 'stdio', 'original-VM-serial-contract')
        args[at] = 'chardev:uart'
        need(len(recorded) == len(args) + 2 and recorded[-2] == '-chardev'
             and re.fullmatch(r'socket,id=uart,host=127\.0\.0\.1,port=([1-9][0-9]{0,4})', recorded[-1])
             and int(recorded[-1].rsplit('=', 1)[1]) <= 65535, 'original-UART-only-dynamic-loopback-port')
        self.capture([*args, *recorded[-2:]], expected='original-VM-business-gates')
        name = exact(actual['reference']).name
        need(name in self.vm_summaries, 'real-VM-must-have-UART-observation')
        run = copy.deepcopy(self.vm_summaries[name]); a = self.a
        need(run['command'] == recorded and run['exit_code'] == expected
             and run['stdout'] == exact(run['uart_observation']).read_text('utf-8')
             and run['uart_commands'] == a.UART_COMMANDS and run['uart_controls'] == [0, 1],
             'original-exact-VM-UART-and-control-contract')
        if expected == 33:
            for marker in ('hello shell', 'disk-input!', 'error=2', 'hello data\nagain', 'status=47'):
                need(marker in run['stdout'], 'original-interactive-response:' + marker)
        return run

    def configure(self):
        a, c, mutations, memory, linux, kit = self.loaded
        a.OUTPUT = self.artifacts; a.snapshot = lambda: self.source
        a.capture = memory.capture = self.capture; a.test = memory.test; a.save = self.save
        a.capture_vm = c.capture_vm; c._capture_vm = self.capture_vm
        def forbidden(*args, **kwargs):
            raise AssertionError('cold-replay-forbids-real-process-or-VM')
        proxy = types.SimpleNamespace(**{name: getattr(subprocess, name) for name in dir(subprocess)})
        proxy.Popen = proxy.run = forbidden
        a.subprocess = kit.subprocess = proxy
        for name in ('ROOT', 'OUTPUT', 'snapshot', 'save', 'capture', 'test', 'require', 'digest'):
            setattr(linux, name, getattr(a, name))
        def captured_artifact(source, name):
            need(name == 'elara_os', 'cold-one-Linux-ELF-identity')
            manifest = self.stages['linux-build']
            row = manifest['artifacts'][name]
            need(manifest['artifact_origins'][name] == dict(
                reported_cache_path=source.relative_to(ROOT).as_posix(), captured_artifact=row)
                and exact(row) == self.artifacts / 'linux-binaries' / name,
                'cold-Linux-ELF-from-recorded-compiler-path-and-persistent-bytes')
            return row
        linux.persist_artifact = captured_artifact
        linux.prepare_wrappers = lambda: prepare_linux_wrappers(kit, self.artifacts, self.env, self.capture, readonly=True)
        kit.cross_env = lambda **kwargs: cross_environment(kit, self.artifacts, self.env, **kwargs)
        roots = [owned(row['root']) for row in self.variants]
        need(len({p.parent for p in roots}) == 1, 'one-original-negative-batch-directory')
        parent = roots[0].parent
        need(re.fullmatch(r'completion-negative-[0-9]+', parent.name) is not None,
             'original-negative-batch-identity')
        c.time = types.SimpleNamespace(time_ns=lambda: int(parent.name.rsplit('-', 1)[1]))
        def copy_source(root):
            need(root in roots, 'cold-replay-only-original-mutant-copies')
        def change(root, file, old, new):
            found = [r for r in self.variants if owned(r['root']) == root]
            need(len(found) == 1 and (file, old, new) == tuple(found[0][k] for k in ('path', 'old', 'new')),
                 'cold-replay-exact-original-mutation')
        mutations.copy_source, mutations.change = copy_source, change

    def linux_execute(self):
        """Original VM/SSH command order, ELF attestation and test parser."""
        import shlex
        import tarfile
        import uuid
        kit = self.kit; directory = self.artifacts / 'linux-vm'
        key = directory / 'test_ed25519'
        self.capture(['ssh-keygen', '-q', '-t', 'ed25519', '-N', '', '-C', 'elara-acceptance', '-f', key])
        need(key.is_file() and key.with_suffix('.pub').read_text('ascii').startswith('ssh-ed25519 '),
             'actual-original-per-execution-SSH-key')
        overlay = directory / 'system.qcow2'
        self.capture([kit.QEMU / 'qemu-img.exe', 'create', '-f', 'qcow2', '-F', 'qcow2', '-b', kit.BASE, overlay, '6G'])
        need(all((directory / name).is_file() for name in ('seed.iso', 'vars.fd', 'system.qcow2')),
             'actual-original-Linux-VM-fixtures')
        vm_commands = [self.seen[exact(row).name] for row in self.phases[self.phase]
                       if Path(self.seen[exact(row).name]['request']['command'][0]).stem.lower()
                       == 'qemu-system-x86_64']
        need(len(vm_commands) == 1, 'one-original-Linux-QEMU-command-in-phase')
        vm_record = vm_commands[0]
        command = vm_record['request']['command']
        need(command.count('-netdev') == 1, 'one-original-Linux-private-interface')
        net = command[command.index('-netdev') + 1]
        match = re.fullmatch(r'user,id=net0,restrict=on,hostfwd=tcp:127\.0\.0\.1:([1-9][0-9]{0,4})-:22', net)
        need(match is not None and int(match[1]) <= 65535, 'original-Linux-only-restricted-loopback-network')
        codes = list(kit.QEMU.rglob('edk2-x86_64-code.fd'))
        need(len(codes) == 1, 'original-Linux-exact-code-firmware')
        vm = types.SimpleNamespace(directory=directory, key=key, port=int(match[1]), code=codes[0], overlay=overlay)
        tree = ast.parse((ROOT / ORIGINALS[5]).read_bytes())
        original_vm = next(n for n in tree.body if isinstance(n, ast.ClassDef) and n.name == 'VM')
        def expression(method, target):
            function = next(n for n in original_vm.body if isinstance(n, ast.FunctionDef) and n.name == method)
            node = next(n for n in function.body if isinstance(n, ast.Assign)
                        and any(isinstance(t, ast.Name) and t.id == target or isinstance(t, ast.Attribute)
                                and t.attr == target for t in n.targets))
            return eval(compile(ast.Expression(body=node.value), str(ROOT / ORIGINALS[5]), 'eval'),
                        dict(kit.__dict__, directory=directory), dict(self=vm))
        expected_vm = expression('start', 'args')
        options = expression('__init__', 'ssh_options')
        def ssh(command):
            return ['ssh', *options, '-p', str(vm.port), 'ubuntu@127.0.0.1', command]
        readiness = []
        while self.next()['request']['command'][-1] == 'true':
            row = self.capture(ssh('true'), variable=True); readiness.append(row)
        need(readiness and readiness[-1]['exit_code'] == 0
             and all(r['exit_code'] != 0 for r in readiness[:-1]), 'original-readiness-retries-then-one-success')
        self.capture(ssh('sudo -n cloud-init status --wait'))
        self.capture(ssh('test "$(hostname)" = elara-acceptance'))
        self.capture(ssh('uname -a'))
        boot = self.capture(ssh('cat /proc/sys/kernel/random/boot_id'))['stdout'].strip()
        need(str(uuid.UUID(boot)) == boot, 'original-real-Linux-boot-UUID')
        self.capture(ssh(f'mkdir -p {kit.GUEST}'))
        bundle = directory / 'memory-binaries.tar.gz'; manifest = self.stages['linux-build']
        with tarfile.open(bundle, 'r:gz') as archive:
            members = archive.getmembers()
            need([member.name for member in members] == ['target/debug/elara_os']
                 and members[0].isfile() and members[0].mode == 0o755,
                 'original-exact-Linux-executable-bundle')
            need(archive.extractfile(members[0]).read() == exact(manifest['artifacts']['elara_os']).read_bytes(),
                 'original-bundle-contains-exact-built-Linux-ELF')
        self.capture(['scp', *options, '-P', str(vm.port), bundle, 'ubuntu@127.0.0.1:' + kit.GUEST + '/memory-binaries.tar.gz'])
        self.capture(ssh(f'tar -xzf {kit.GUEST}/memory-binaries.tar.gz -C {kit.GUEST}'))
        code = 'import pathlib,hashlib,json; p=pathlib.Path(' + repr(kit.GUEST + '/target/debug/elara_os') + "); print(json.dumps({'elara_os':hashlib.sha256(p.read_bytes()).hexdigest()}))"
        attestation = self.capture(ssh('python3 -c ' + shlex.quote(code)))
        hashes = {n: row['sha256'] for n, row in manifest['artifacts'].items()}
        need(json.loads(attestation['stdout']) == hashes, 'original-real-SSH-guest-ELF-attestation')
        report = dict(source=self.source, artifacts=manifest['artifacts'], status='running', results=[],
                      guest_artifact_sha256=hashes)
        for selected in self.a.FILTERS:
            report['results'].append(self.memory.test(ssh(f'cd {kit.GUEST} && ./target/debug/elara_os '
                + shlex.quote(selected) + ' --test-threads=1 --nocapture')))
            self.save(self.artifacts / 'linux.json', report)
        self.capture(ssh('sudo -n poweroff'), variable=True)
        self.capture(expected_vm, expected='original-VM-business-gates')
        need(vm_record['result']['exit_code'] == 0, 'original-clean-Linux-VM-shutdown')
        report.update(status='passed', passed=sum(r['passed'] for r in report['results']), boot_ids=[boot],
                      vm_exit=0, base_unchanged=sha(kit.BASE.read_bytes()) == kit.DOWNLOADS[-1][2])
        self.save(self.artifacts / 'linux.json', report)

    def execute(self):
        self.configure(); a, c = self.a, self.c
        previous = sys.modules.get('negative')
        try:
            sys.modules['negative'] = self.mutations
            with patch.dict(os.environ, self.env, clear=True), readonly_legacy_files(self.artifacts):
                actions = (a.policy, a.windows, a.build_kernel, c.toolchain, a.baremetal,
                           lambda: a.baremetal(cpu='qemu64'), lambda: linux_build(self.linux, self.kit),
                           self.linux_execute, c.negative)
                for name, action in zip(STAGES, actions):
                    self.begin(name); action(); self.finish()
        finally:
            if previous is None: sys.modules.pop('negative', None)
            else: sys.modules['negative'] = previous
        need(self.consumed == [row for name in STAGES for row in self.phases[name]],
             'all-original-commands-replayed-exactly-once-in-order')
        for path, count in self.saves.items():
            checkpoints = sorted(path.parent.glob(path.stem + '-checkpoint-*.json'))
            need(len(checkpoints) == count and read(path) == read(checkpoints[-1]),
                 'every-original-checkpoint-replayed-and-final-preserved')


def layout(output, value):
    """Current execution owns exact cache artifacts and every ordered summary."""
    need(output.parent == EXECUTION_ROOT and re.fullmatch(r'execution-[a-zA-Z0-9_-]+', output.name),
         'original-regression-current-execution')
    artifacts = artifacts_root(output, 'regression')
    need(value['artifacts_root'] == artifacts.relative_to(ROOT).as_posix(),
         'original-regression-exact-current-artifacts-root')
    need(tuple(value['stages']) == STAGES and tuple(value['phase_commands']) == STAGES,
         'original-nine-stages-exact-order')
    for name in STAGES:
        expected = (artifacts / (name + '.json')).relative_to(ROOT).as_posix()
        need(value['stages'][name]['path'] == expected, 'original-stage-exact-current-summary:' + name)
    commands = [row for name in STAGES for row in value['phase_commands'][name]]
    need(commands == value['commands'] and len(commands) == len({r['path'] for r in commands}),
         'original-nine-phase-complete-command-partition')
    return artifacts


def base_environment(frozen, environment):
    need(environment == frozen['base_environment'], 'original-regression-frozen-base-environment')
    return environment


def effective_environment(request):
    need(request['environment_sha256'] == sha(json.dumps(request['environment'], sort_keys=True).encode())
         and request['selected_environment'] == x.selected_environment(request['environment']),
         'original-command-full-effective-environment-hash')
    return request['environment']


def audit_command_exit(request, result):
    """Exact original role exceptions; business replay must still consume all."""
    argv = request['command']; stem = Path(argv[0]).stem.lower()
    need(result['failure'] is None and isinstance(result['timed_out'], bool), 'original-command-no-runner-failure')
    if request['expected_exit'] == 'original-VM-business-gates':
        need(stem == 'qemu-system-x86_64' and result['exit_code'] in (0, 33)
             and result['timed_out'] is False, 'original-VM-clean-actual-exit')
    elif result['exit_code'] != request['expected_exit'] or result['timed_out']:
        need(stem == 'ssh' and request['expected_exit'] == 0 and argv[-1] in ('true', 'sudo -n poweroff')
             and (result['timed_out'] or result['exit_code'] == 255), 'only-original-SSH-readiness-or-shutdown-retry')
    return True


def verify(output, value):
    """Cold replay of raw commands, original nine-stage predicates and mutations."""
    directory = owned(output / 'regression')
    need(value['schema'] == SCHEMA and value['status'] == 'original_nine_stages_passed_pending_independent_verify'
         and value['freeze'] == ref(output / 'freeze.json') and value['formal_acceptance'] is False
         and value['Windows_network_configuration_changes'] == 0, 'original-regression-exact-schema-freeze')
    frozen = read(exact(value['freeze'])); artifacts = owned(layout(output, value))
    need(value['source'] == frozen['source'], 'original-complete-nine-stage-same-source')
    need(value['original_runners'] == [ref(ROOT / p) for p in ORIGINALS], 'exact-original-regression-definitions')
    need(value['original_policy_controls'] == 11 and value['real_Elara_VM_boots'] == 6
         and value['real_Linux_VM_boots'] == 1, 'no-original-stage-or-hardware-case-omitted')
    stages = {name: read(exact(value['stages'][name])) for name in STAGES}
    need(all(v['source'] == value['source'] for v in stages.values()), 'all-nine-original-source-identities')
    audit_business(stages)
    seen = {}; tool = frozen['toolchain']
    for row in value['commands']:
        path = exact(row); result = read(path); reqpath = exact(result['request']); request = read(reqpath)
        need(path.parent == reqpath.parent == directory and path.name.endswith('-result.json')
             and reqpath.name == path.name.replace('-result.json', '-request.json'), 'owned-original-command-evidence')
        need(path.name not in seen and result['schema'] == 'elara.large-exec.command-result.v1'
             and result['failure'] is None, 'unique-recorded-original-command')
        rawpath = exact(result['stdout']); raw = rawpath.read_bytes()
        argv = request['command']; stem = Path(argv[0]).stem.lower()
        need(rawpath == directory / path.name.replace('-result.json', '.stdout.bin')
             and request['schema'] == 'elara.large-exec.command.v1' and request['cwd'] == str(ROOT)
             and Path(argv[0]).is_absolute()
             and isinstance(request['timeout_seconds'], (int, float)) and request['timeout_seconds'] > 0
             and isinstance(result['seconds'], (int, float)) and result['seconds'] >= 0,
             'original-exact-command-context')
        if request['stdin'] is not None:
            need(stem == 'rustc' and '--test' in argv and '-' in argv
                 and exact(request['stdin']) == directory / path.name.replace('-result.json', '.stdin.rs'),
                 'only-exact-owned-complete-test-root-stdin')
        effective_environment(request)
        env = request['selected_environment']
        need(env['RUSTUP_TOOLCHAIN'] == tool['active_toolchain'] and env['RUSTC'] == tool['files']['rustc']['path']
             and env['RUSTDOC'] == tool['files']['rustdoc']['path'] and env['PATH'].split(os.pathsep)[0] == tool['rust_bin'], 'original-command-pinned-real-Rust-toolchain')
        for key in ('CARGO_TARGET_DIR', 'TEMP', 'TMP', 'TMPDIR', 'ZIG_GLOBAL_CACHE_DIR', 'ZIG_LOCAL_CACHE_DIR'):
            need(owned(env[key]).is_relative_to(CACHE), 'original-command-only-existing-cache:' + key)
        audit_command_exit(request, result)
        if stem == 'cargo':
            need('--offline' in argv and '--locked' in argv, 'original-cold-Cargo-offline-locked')
            if '--target-dir' in argv:
                need(Path(argv[argv.index('--target-dir') + 1]) in [CACHE / n for n in ('app', 'kernel', 'shell-contract')], 'original-cold-guest-cache-component')
        seen[path.name] = dict(reference=row, request=request, result=result, stdout=raw.decode('utf-8', 'replace'))
    need(seen and {p.name for p in directory.glob('*-result.json')} == set(seen), 'complete-original-command-evidence-roster')
    used = set()
    def evidence_walk(node):
        if isinstance(node, list):
            for child in node: evidence_walk(child)
        elif isinstance(node, dict):
            if 'evidence' in node:
                result_path = exact(node['evidence']); actual = seen[result_path.name]; used.add(result_path.name)
                need(node['command'] == actual['request']['command'] and node['exit_code'] == actual['result']['exit_code'], 'original-summary-binds-actual-command-argv-exit')
                expected_stdout = actual['stdout'] if 'uart_observation' not in node else exact(node['uart_observation']).read_text('utf-8')
                need(node['stdout'] == expected_stdout, 'original-summary-binds-complete-raw-stdout')
            for child in node.values(): evidence_walk(child)
    evidence_walk(stages)
    need(used, 'original-summaries-cannot-be-detached-from-command-evidence')
    expected_files = sorted(path.relative_to(ROOT).as_posix() for path in contracts.test_source_files(ROOT))
    for variant in value['variants']:
        root = owned(variant['root']); need(root.is_relative_to(artifacts), 'original-sparse-mutation-owned-cache')
        actual_files = [p for name in ('src', 'tests') for p in (root / name).rglob('*') if p.is_file()]
        actual_files = sorted(p.relative_to(root).as_posix() for p in actual_files)
        need([r['path'] for r in variant['files']] == expected_files
             and actual_files == expected_files,
             'complete-original-mutant-source-closure')
        for row in variant['files']:
            production = exact(row['production']); copied = exact(row['copied'])
            need(production == ROOT / row['path'] and copied == root / row['path'], 'exact-original-mutation-path')
            if row['path'] == 'src/' + variant['path']:
                text = production.read_text('utf-8'); need(text.count(variant['old']) == 1, 'original-unique-production-gate')
                need(copied.read_text('utf-8') == text.replace(variant['old'], variant['new']), 'exact-original-single-gate-removal')
            else:
                need(copied.read_bytes() == production.read_bytes(), 'all-other-original-mutant-source-unchanged')
    need(len(value['variants']) == 12, 'all-original-twelve-compiled-control-sources')
    a, c, *_ = originals(); a.OUTPUT = artifacts
    need(stages['toolchain']['images'] == {name: c.describe(artifacts / 'users' / name)
         for name in ('shell', 'completion', 'life.so', 'plugin.so', 'interpreted', 'ld-elara.so')}, 'original-actual-ELF-metadata-replayed')
    kernel = stages['kernel-build']['artifact']; need(sha(owned(kernel['path']).read_bytes()) == kernel['sha256'], 'original-kernel-artifact-current-bytes')
    for row in stages['linux-build']['artifacts'].values(): exact(row)
    environment = read(exact(value['environment']))
    need(exact(value['environment']) == directory / 'environment.json', 'original-safe-base-environment-reference')
    base_environment(frozen, environment)
    replay = Replay(artifacts, value['source'], environment, value['phase_commands'], seen, stages, value['variants'])
    replay.execute()
    need(value['protocol_dependencies'] == replay.protocol, 'exact-original-protocol-transitive-artifact-identities')
    need(set(seen) == {exact(row).name for row in replay.consumed}, 'all-real-original-commands-consumed-by-business')
    return dict(status='original_nine_stages_replayed', stages=9, policy_controls=11,
                Elara_VM_boots=6, Linux_VM_boots=1, commands=len(seen), fresh_compilers=0, fresh_VM_boots=0)
