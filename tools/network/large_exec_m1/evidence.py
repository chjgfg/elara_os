"""Cold evidence readers: command records and raw stdout are rehashed."""
from __future__ import annotations
from common import *
import execution


class DiskReader:
    """The production reader. Tests may supply an explicit in-memory reader."""
    owned = staticmethod(owned)
    exact = staticmethod(exact)
    ref = staticmethod(ref)
    read = staticmethod(read)

    @staticmethod
    def raw(path):
        return owned(path).read_bytes()

    @staticmethod
    def results(path):
        return {p.name for p in path.glob('*-result.json')}

    @staticmethod
    def exists(path):
        return path.exists()


class Commands:
    def __init__(self, output, stage, value, frozen, *, reader=None):
        self.io = reader if reader is not None else DiskReader()
        self.root = self.io.owned(output / stage)
        self.value = value
        self.frozen = frozen
        self.used = []
        self.index = {}
        for row in value['commands']:
            path = self.io.exact(row)
            need(path.parent == self.root and path.name.endswith('-result.json'), 'current-stage-command-reference')
            label = path.name[:-len('-result.json')]
            need(label not in self.index, 'unique-command-label')
            self.index[label] = row

    def read(self, label, argv, *, expected=0, stdin=None, target=None, user_elf=None, rustflags=None):
        need(label in self.index and label not in self.used, 'exact-once-command:' + label)
        row = self.index[label]; result = self.io.read(self.io.exact(row))
        need(result['schema'] == 'elara.large-exec.command-result.v1' and result['exit_code'] == expected
             and result['timed_out'] is False and result['failure'] is None
             and isinstance(result['seconds'], (int, float)) and result['seconds'] >= 0, 'actual-completed-command:' + label)
        reqpath = self.io.exact(result['request'])
        need(reqpath == self.root / (label + '-request.json'), 'fresh-request-beside-result')
        request = self.io.read(reqpath)
        need(request['environment_sha256'] == sha(json.dumps(request['environment'], sort_keys=True).encode())
             and request['selected_environment'] == execution.selected_environment(request['environment']), 'whole-effective-environment-roundtrip')
        expected_environment = dict(self.frozen['base_environment'])
        if target is not None:
            expected_environment['CARGO_TARGET_DIR'] = str(target)
        if user_elf is not None:
            expected_environment['ELARA_USER_ELF'] = str(user_elf)
        if rustflags is not None:
            expected_environment['RUSTFLAGS'] = rustflags
        need(request['environment'] == expected_environment, 'exact-complete-command-environment:' + label)
        arguments = list(map(str, argv))
        if arguments[0] in self.frozen['toolchain']['files']:
            arguments[0] = self.frozen['toolchain']['files'][arguments[0]]['path']
        else:
            arguments[0] = str(Path(arguments[0]).absolute())
        need(request['schema'] == 'elara.large-exec.command.v1' and request['command'] == arguments
             and request['cwd'] == str(ROOT) and request['expected_exit'] == expected
             and isinstance(request['timeout_seconds'], int) and request['timeout_seconds'] > 0
             and re.fullmatch('[0-9a-f]{64}', request['environment_sha256']), 'exact-command-argv-and-context:' + label)
        if stdin is None:
            need(request['stdin'] is None, 'no-unexpected-command-stdin')
        else:
            need(self.io.exact(request['stdin']) == self.root / (label + '.stdin.rs')
                 and self.io.raw(self.io.exact(request['stdin'])) == stdin.encode('utf-8'), 'complete-actual-compiler-stdin:' + label)
        env = request['selected_environment']; tools = self.frozen['toolchain']
        need(env.get('CARGO_INCREMENTAL') == '0' and env.get('CARGO_PROFILE_DEV_DEBUG') == '0'
             and env.get('CARGO_PROFILE_TEST_DEBUG') == '0' and env.get('RUST_MIN_STACK') == '16777216'
             and env.get('RUST_BACKTRACE') == env.get('RUST_LIB_BACKTRACE') == '0'
             and env.get('ELARA_LARGE_ELF_PROBE') == str(ROOT / 'target/network-tls-feasibility-20261203/probe.elf'), 'exact-safe-native-test-and-probe-environment')
        need(env['RUSTUP_TOOLCHAIN'] == tools['active_toolchain'] and env['RUSTC'] == tools['files']['rustc']['path']
             and env['RUSTDOC'] == tools['files']['rustdoc']['path'] and env['PATH'].split(os.pathsep)[0] == tools['rust_bin'], 'pinned-child-compiler-environment')
        for key in ('TEMP', 'TMP', 'TMPDIR', 'ZIG_GLOBAL_CACHE_DIR', 'ZIG_LOCAL_CACHE_DIR', 'CARGO_TARGET_DIR'):
            need(owned(env[key]).is_relative_to(CACHE), 'sole-existing-cache-in-actual-request:' + key)
        if target is not None:
            need(env['CARGO_TARGET_DIR'] == str(target), 'exact-command-target-cache')
        need(env.get('ELARA_USER_ELF') == (str(user_elf) if user_elf is not None else None), 'exact-guest-APP-environment')
        need(env.get('RUSTFLAGS') == rustflags, 'exact-command-Rustflags')
        outpath = self.io.exact(result['stdout'])
        need(outpath == self.root / (label + '.stdout.bin'), 'actual-raw-stdout-file')
        self.used.append(label)
        return dict(reference=row, stdout=self.io.raw(outpath).decode('utf-8', 'replace'), exit_code=expected, timed_out=False)

    def finish(self):
        need(self.used == list(self.index), 'all-current-stage-commands-in-exact-order')
        actual = self.io.results(self.root)
        need(actual == {name + '-result.json' for name in self.index}, 'no-unreviewed-stage-command-results')


def stage(output, name, schema, status, frozen, *, reader=None):
    io = reader if reader is not None else DiskReader()
    path = io.owned(output / name / (name + '.json'))
    value = io.read(path)
    need(value['schema'] == schema and value['status'] == status
         and value['freeze'] == io.ref(output / 'freeze.json') and value['source'] == frozen['source']
         and value['formal_acceptance'] is False, 'same-new-freeze-stage:' + name)
    need(not io.exists(path.parent / 'failed.json'), 'no-failed-stage-reused')
    return value
