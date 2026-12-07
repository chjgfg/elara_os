"""Fresh Echo6 native execution; imports and specs never start compilers."""
from __future__ import annotations
from contextlib import contextmanager
import hashlib
import importlib
import json
import os
from pathlib import Path
import re
import sys

sys.dont_write_bytecode = True
ROOT = next(p for p in Path(__file__).resolve().parents if (p/'AGENTS.md').is_file())
sys.path.insert(0, str(ROOT/'tools/network'))
import build_cache
import cli_edns_native_runner_candidate as cli
import nss_edns_mainline as nss

SCHEMA = 'elara.echo6-reader-rx-native.v1'
BASE = '99c75d89435c6c3543d6500781948d1c68be127f'
PRIOR = 'docs/network-cli-edns-mainline-acceptance-2026-12-05.json'
SHARED = 'src/network_runtime/harness.rs'
SDK_C = 'src/user_runtime/sdk/net/echo6/native_tests.c'
SDK_H = 'src/user_runtime/sdk/net/echo6/echo6.h'
SDK_MARK = 'ECHO6_SDK_NATIVE_OK transport=modeled_only payload_limit=1452 metadata=4'
RUST_MIN_STACK_BYTES = 4 * 1024 * 1024
EXACT_TEST = ('network::engine::echo6::tests::'
              'echo6_ethernet_preview_preserves_mac_source_local_dad_and_mtu_gates')
require, ref = nss.require, nss.ref
ENV_KEYS = ('CARGO_TARGET_DIR', 'CARGO_INCREMENTAL', 'TEMP', 'TMP', 'TMPDIR',
            'ZIG_GLOBAL_CACHE_DIR', 'ZIG_LOCAL_CACHE_DIR')
BEHAVIOR_KEYS = ENV_KEYS + (
    'RUST_MIN_STACK','PATH','PATHEXT','SYSTEMROOT','WINDIR','COMSPEC',
    'HOME','USERPROFILE','HOMEDRIVE','HOMEPATH','APPDATA','LOCALAPPDATA',
    'LANG','TZ','CC','CXX','CPP','CFLAGS','CXXFLAGS','CPPFLAGS','LDFLAGS',
    'AR','AS','LD','NM','OBJCOPY','OBJDUMP','STRIP','INCLUDE','LIB','LIBPATH',
    'CPATH','C_INCLUDE_PATH','CPLUS_INCLUDE_PATH','COMPILER_PATH','GCC_EXEC_PREFIX',
    'CL','_CL_','LINK','_LINK_','VIRTUAL_ENV','SDKROOT','MACOSX_DEPLOYMENT_TARGET',
    'TARGET','HOST','OPT_LEVEL','DEBUG','NUM_JOBS','OUT_DIR','PROFILE',
    'NUMBER_OF_PROCESSORS','SOURCE_DATE_EPOCH')
BEHAVIOR_PREFIXES = ('CARGO_','RUST','ZIG_','CC_','CXX_','CPP_','CFLAGS_',
    'CXXFLAGS_','CPPFLAGS_','LDFLAGS_','AR_','AS_','LD_','NM_','PKG_CONFIG',
    'VCPKG','CMAKE_','MESON_','PYTHON','LC_','CONDA_','OPENSSL_','LLVM_','LLD_')
GROUPS = (
 ('engine','src/network/engine/echo6/tests.rs','network::engine::echo6::tests::',21),
 ('wire','src/network/ipv6/echo/tests.rs','network::ipv6::echo::tests::',14),
 ('sdk-policy','src/network_runtime/sockets/echo6/tests.rs','network_runtime::sockets::echo6::tests::',4),
 ('service','src/network_runtime/sockets/echo6/service_tests.rs','network_runtime::tests::socket_tests::echo6_service_tests::',6),
 ('service-rx','src/network_runtime/sockets/echo6/service_rx_tests.rs','network_runtime::tests::socket_tests::echo6_service_tests::rx_tests::',10),
 ('sdk-request','src/user_runtime/sockets/echo6/tests.rs','user_runtime::sockets::echo6::tests::',2),
 ('sdk-syscall','src/user_runtime/sockets/echo6/runtime_tests.rs','user_runtime::tests::service_tests::socket_tests::echo6_tests::',2),
)

def digest(text):
    return hashlib.sha256(text.encode('utf-8')).hexdigest()

def command_snapshot():
    """Seal command inputs while excluding only this adapter's final output."""
    entries = dict(nss.snapshot()['entries'])
    entries.pop('docs/network-echo6-rx-mainline-acceptance-2026-12-05.json', None)
    entries = dict(sorted(entries.items()))
    return dict(entries=entries, files=len(entries), sha256=digest(
        json.dumps(entries, sort_keys=True, separators=(',', ':'))))

def baseline():
    raw = nss.git('show', BASE+':'+PRIOR); value = json.loads(raw)
    names = value['native']['rust']['identities']
    require(value['status'] == 'milestone_passed' and len(names) == len(set(names)) == 1169
            and names == sorted(names), 'echo6-committed-CLI1169-exact-identities')
    return dict(commit=BASE, receipt=PRIOR, sha256=hashlib.sha256(raw).hexdigest(), identities=names)

def added():
    groups = []
    for name, path, prefix, count in GROUPS:
        text = (ROOT/path).read_text(encoding='utf-8')
        names = sorted(prefix+n for n in re.findall(r'#\[test\]\s*fn\s+(\w+)', text))
        require(len(names) == len(set(names)) == count, 'echo6-reviewed-test-source:'+path)
        groups.append(dict(name=name, source=ref(ROOT/path), identities=names))
    names = sorted(n for group in groups for n in group['identities'])
    require(len(names) == len(set(names)) == 59, 'echo6-source-exact-59-added-identities')
    return groups, names

def specs():
    prior = baseline(); groups, names = added(); base = nss.rust_context()
    require(not set(prior['identities']).intersection(names), 'echo6-no-old-identity-renaming')
    suites, controls = cli.specs(); ns, nc = nss.suite_specs(), nss.control_specs()
    require((len(suites),len(controls),len(ns),len(nc)) == (16,42,4,45), 'echo6-original-C20-controls87')
    return dict(schema=SCHEMA+'.specs', baseline=prior, added_groups=groups, added_identities=names,
        shared_source=SHARED, expected_shared=1228, no_std_sources=list(base.native_base.NO_STD),
        dependency_command=list(map(str,base.native_base.dependency_command())),
        execution_resources=dict(RUST_MIN_STACK=str(RUST_MIN_STACK_BYTES),
            shared_test_threads=1,full_library_listing_only=True,
            policy='fixed-bounded-host-resource-no-automatic-retry',
            scope='Rust child processes only; parent and C environment unchanged',
            environment_audit='request-before-execution-and-success-or-failure-receipt',
            all_environment_values='sha256-utf8-per-key-with-canonical-map-digest',
            cross_process_comparison='declared-behavior-projection-not-current-full-environment',
            behavior_keys=list(BEHAVIOR_KEYS),behavior_prefixes=list(BEHAVIOR_PREFIXES)),
        affected_exact_test=EXACT_TEST,
        full_library_commands=full_commands(),
        strict_clippy=clippy_command(),
        nss_suites=[dict(name=n,sha256=digest(s),marker=m,cases=c) for n,s,m,c in ns],
        nss_controls=[dict(case=c,sha256=digest(s)) for c,s in nc],
        cli_suites=[dict(name=n,sha256=digest(s),marker=m) for n,s,m in suites],
        cli_controls=[dict(case=c,sha256=digest(s)) for c,s in controls],
        SDK=dict(source=ref(ROOT/SDK_C),header=ref(ROOT/SDK_H),
                 support_header=ref(ROOT/'src/user_runtime/sdk/elara.h'),marker=SDK_MARK),
        compatibility=dict(command='shared.exe --test-threads=1',
            original_echo4=[n for n in prior['identities'] if 'echo' in n.lower()],
            original_udp6=[n for n in prior['identities'] if 'udp6' in n.lower()],
            original_tcp6=[n for n in prior['identities'] if 'tcp6' in n.lower()],
            original_gates=['tools/network/echo_rx_mainline.py:native/audit_native',
                            'tools/network/udp6_rx_owner_native.py:execute',
                            'tools/network/tcp6_rx_mainline.py:native',
                            'tools/network/nss_edns_mainline.py:suite_specs/control_specs/audit_program',
                            'tools/network/cli_edns_native_runner_candidate.py:specs/cli_program/audit_cli']),
        scope='Shared1169+59 executed; independent src/lib listing/identity mapping only; original C20/87 and real Echo6 C header; no full root-library execution; guest controls remain separate.')

def clippy_command():
    return list(map(str,['cargo','clippy','--offline','--locked','--all-targets',
                        '--target-dir',build_cache.CACHE_ROOT/'native','--','-D','warnings']))

def full_commands():
    command = list(map(str,['cargo','test','--offline','--locked','--lib',
                           '--target-dir',build_cache.CACHE_ROOT/'native','--']))
    return [command+['--list']]

def env_ref():
    value = nss.environment()
    return {k:value[k] for k in ENV_KEYS}

def rust_environment():
    return dict(nss.environment(),RUST_MIN_STACK=str(RUST_MIN_STACK_BYTES))

def rust_execution_ref():
    value = rust_environment()
    return dict(RUST_MIN_STACK=value['RUST_MIN_STACK'])

def environment_digest(value):
    return digest(json.dumps(dict(value),sort_keys=True,separators=(',',':')))

def environment_value_hashes(value):
    return {key:digest(item) for key,item in sorted(value.items())}

def behavior_environment(value_hashes):
    selected = set(BEHAVIOR_KEYS) | {key for key in value_hashes
                                   if key.startswith(BEHAVIOR_PREFIXES)}
    return {key:value_hashes.get(key) for key in sorted(selected)}

def command_request(out,name,command,environment,timeout,expected=0,source=None):
    value_hashes = environment_value_hashes(environment)
    parent_hashes = environment_value_hashes(os.environ)
    value = dict(schema=SCHEMA+'.command-request.v2',
        command=list(map(str,command)),cwd=str(ROOT),timeout=timeout,
        expected=expected,source=command_snapshot(),native_source=ref(Path(__file__)),
        cache_environment={k:environment[k] for k in ENV_KEYS},
        execution_environment=dict(RUST_MIN_STACK=environment.get('RUST_MIN_STACK')),
        environment_sha256=environment_digest(environment),
        environment_value_hashes=value_hashes,
        environment_map_sha256=environment_digest(value_hashes),
        behavior_environment=behavior_environment(value_hashes),
        parent_environment_sha256=environment_digest(os.environ),
        parent_environment_value_hashes=parent_hashes,
        parent_environment_map_sha256=environment_digest(parent_hashes),
        input_source_sha256=None if source is None else digest(source))
    path = out/(name+'-request.json'); nss.save(path,value)
    return path,value

def command_result(value,request_path,request,environment):
    parent_after = environment_digest(os.environ)
    parent_after_hashes = environment_value_hashes(os.environ)
    require(parent_after == request['parent_environment_sha256']
            and parent_after_hashes == request['parent_environment_value_hashes'],
            'echo6-command-never-mutates-parent-environment')
    require(environment_digest(environment) == request['environment_sha256']
            and environment_value_hashes(environment) == request['environment_value_hashes'],
            'echo6-executed-environment-remains-exact-request-copy')
    value.update(cwd=str(ROOT),cache_environment=request['cache_environment'],
        timeout=request['timeout'],expected=request['expected'],
        execution_environment=request['execution_environment'],
        execution_request=ref(request_path),environment_sha256=request['environment_sha256'],
        environment_value_hashes=request['environment_value_hashes'],
        environment_map_sha256=request['environment_map_sha256'],
        behavior_environment=request['behavior_environment'],
        source_sha256=request['source']['sha256'],
        parent_environment_before_sha256=request['parent_environment_sha256'],
        parent_environment_after_sha256=parent_after,
        parent_environment_before_map_sha256=request['parent_environment_map_sha256'],
        parent_environment_after_map_sha256=environment_digest(parent_after_hashes),
        parent_environment_unchanged=True)
    return value

def record(out,name,command,timeout=900):
    base = nss.rust_context(); base.n.OUT = out
    environment = rust_environment()
    request_path,request = command_request(out,name,command,environment,timeout)
    failures = out/'failures'
    before = set(failures.glob('*.json')) if failures.is_dir() else set()
    try:
        value = base.n.run(command,env=environment,timeout=timeout)
    except BaseException as error:
        after = set(failures.glob('*.json')) if failures.is_dir() else set()
        raw = sorted(after-before)
        value = dict(nss.read(raw[-1])) if len(raw) == 1 else dict(command=list(map(str,command)))
        value.update(status='command_failed_original_evidence_preserved',
            exception=dict(type=type(error).__name__,message=str(error)),
            raw_failures=[ref(path) for path in raw])
        nss.save(out/(name+'-failure.json'),command_result(value,request_path,request,environment))
        raise
    command_result(value,request_path,request,environment)
    nss.save(out/(name+'.json'),value)
    return value

def audit_environment_record(value,command,environment,timeout,expected,fresh_source):
    path = ROOT/value['execution_request']['path']; request = nss.read(path)
    hashes = request['environment_value_hashes']; parent_hashes = request['parent_environment_value_hashes']
    require(request['schema'] == SCHEMA+'.command-request.v2'
            and hashes and all(type(key) is str and re.fullmatch(r'[0-9a-f]{64}',item)
                               for key,item in hashes.items())
            and parent_hashes and all(type(key) is str and re.fullmatch(r'[0-9a-f]{64}',item)
                                      for key,item in parent_hashes.items()),
            'echo6-complete-environment-map-contains-only-value-digests')
    require(value['execution_request'] == ref(path)
            and request['command'] == value['command'] == list(map(str,command))
            and request['cwd'] == value['cwd'] == str(ROOT)
            and request['timeout'] == value['timeout'] == timeout
            and request['expected'] == value['expected'] == expected
            and request['source'] == fresh_source and request['native_source'] == ref(Path(__file__))
            and request['cache_environment'] == value['cache_environment'] == {k:environment[k] for k in ENV_KEYS}
            and request['execution_environment'] == value['execution_environment'] == dict(RUST_MIN_STACK=environment.get('RUST_MIN_STACK'))
            and request['environment_sha256'] == value['environment_sha256']
            and re.fullmatch(r'[0-9a-f]{64}',value['environment_sha256'])
            and hashes == value['environment_value_hashes']
            and request['environment_map_sha256'] == value['environment_map_sha256'] == environment_digest(hashes)
            and request['behavior_environment'] == value['behavior_environment'] == behavior_environment(hashes)
            and request['behavior_environment'] == behavior_environment(environment_value_hashes(environment))
            and request['parent_environment_map_sha256'] == environment_digest(parent_hashes)
            and request['parent_environment_sha256'] == value['parent_environment_before_sha256'] == value['parent_environment_after_sha256']
            and request['parent_environment_map_sha256'] == value['parent_environment_before_map_sha256'] == value['parent_environment_after_map_sha256']
            and value['parent_environment_unchanged'] is True
            and request['source']['sha256'] == value['source_sha256'],
            'echo6-preexecution-request-source-timeout-full-map-and-declared-behavior-identity')

def audit_command(value,command,timeout=900):
    require(type(value['exit']) is int and value['exit'] == 0
            and not value.get('timed_out',False) and 'exception' not in value,
            'echo6-native-command-actually-exited-zero')
    audit_environment_record(value,command,rust_environment(),timeout,0,command_snapshot())

def identities(value,listing=False):
    pattern = r'^([A-Za-z0-9_:]+): test$' if listing else r'^test ([A-Za-z0-9_:]+) \.\.\. ok$'
    names = sorted(re.findall(pattern,value['output'],re.M))
    require(names and len(names) == len(set(names)), 'echo6-unique-observed-test-identities')
    return names

def rust_run(out,frozen,include_full=True):
    base = nss.rust_context(); spec = specs(); prior = spec['baseline']['identities']
    require(frozen['baseline']['commit'] == BASE and frozen['baseline']['identities'] == prior,
            'echo6-exact-delivered-baseline')
    dep = record(out,'dependency-build',base.native_base.dependency_command())
    dependency = base.native_base.dependency_identity(dep); flags = base.native_base.dependency_flags(dependency)
    binary = out/'shared.exe'
    built = record(out,'shared-build',base.rust_command(ROOT/SHARED,binary,flags))
    listing = record(out,'shared-list',[binary,'--list'])
    exact = record(out,'shared-exact',[binary,EXACT_TEST,'--exact','--test-threads=1'])
    tested = record(out,'shared-run',[binary,'--test-threads=1'])
    value = dict(dependency_build=dep,dependency=dependency,
        shared=dict(build=built,listing=listing,exact=exact,run=tested,artifact=ref(binary)),
        identities=identities(tested),added=spec['added_identities'],no_std=[])
    require(value['identities'] == identities(listing,True) == sorted(prior+spec['added_identities']),
            'echo6-exact-original1169-plus-added59')
    for index, source in enumerate(base.native_base.NO_STD):
        dest = out/('no-std-'+str(index)+'.rlib')
        built = record(out,'no-std-'+str(index),base.rust_command(ROOT/source,dest,
                       flags if index < 2 else [],library=True))
        value['no_std'].append(dict(source=source,build=built,artifact=ref(dest)))
    value['clippy'] = record(out,'clippy',clippy_command(),1800)
    value['formatting'] = record(out,'formatting',cli.rust_format(frozen))
    value['diff_check'] = record(out,'diff-check',nss.diff_command(frozen))
    if include_full:
        commands = full_commands()
        listing = record(out,'full-library-list',commands[0],1800)
        value['full_library'] = dict(listing=listing,identities=identities(listing,True),
                                    listing_only=True,executed=False)
    audit_rust(value,frozen,include_full)
    return value

def audit_rust(value,frozen,include_full=True):
    base = nss.rust_context(); spec = specs(); prior = spec['baseline']['identities']
    require(frozen['baseline']['commit'] == BASE and frozen['baseline']['identities'] == prior,
            'echo6-replay-committed-prior')
    dependency = base.native_base.dependency_identity(value['dependency_build'])
    require(value['dependency'] == dependency, 'echo6-actual-pinned-smoltcp')
    audit_command(value['dependency_build'],base.native_base.dependency_command())
    flags = base.native_base.dependency_flags(dependency); shared = value['shared']; binary = ROOT/shared['artifact']['path']
    require(shared['artifact'] == ref(binary), 'echo6-actual-shared-artifact')
    audit_command(shared['build'],base.rust_command(ROOT/SHARED,binary,flags))
    audit_command(shared['listing'],[binary,'--list']); audit_command(shared['run'],[binary,'--test-threads=1'])
    audit_command(shared['exact'],[binary,EXACT_TEST,'--exact','--test-threads=1'])
    require(identities(shared['exact']) == [EXACT_TEST]
            and '1 passed; 0 failed; 0 ignored;' in shared['exact']['output'],
            'echo6-affected-Ethernet-admission-exact-test')
    names = identities(shared['run'])
    require(names == value['identities'] == identities(shared['listing'],True) == sorted(prior+spec['added_identities'])
            and value['added'] == spec['added_identities'] and set(prior) < set(names)
            and sorted(set(names)-set(prior)) == spec['added_identities']
            and str(len(names))+' passed; 0 failed; 0 ignored;' in shared['run']['output'],
            'echo6-exact-full-shared-roster-and-all-pass')
    require(len(value['no_std']) == len(base.native_base.NO_STD) == 3, 'echo6-three-original-no-std')
    for index,row in enumerate(value['no_std']):
        dest = ROOT/row['artifact']['path']; source = base.native_base.NO_STD[index]
        require(row['source'] == source and row['artifact'] == ref(dest), 'echo6-original-no-std-source-artifact')
        audit_command(row['build'],base.rust_command(ROOT/source,dest,flags if index < 2 else [],library=True))
    audit_command(value['clippy'],clippy_command(),1800); audit_command(value['formatting'],cli.rust_format(frozen))
    audit_command(value['diff_check'],nss.diff_command(frozen))
    if include_full:
        full = value['full_library']; commands = full_commands()
        audit_command(full['listing'],commands[0],1800)
        names = identities(full['listing'],True)
        require(names == full['identities']
                and set(spec['added_identities']).issubset(names)
                and full['listing_only'] is True and full['executed'] is False
                and 'run' not in full,
                'echo6-independent-src-lib-listing-only-not-full-execution')

def sdk_command(zig,binary):
    return list(map(str,[zig,'cc','-std=c11','-Wall','-Wextra','-Werror','-O1',ROOT/SDK_C,'-o',binary]))

@contextmanager
def c_environment_audit():
    original = nss.run
    def observed(command,destination,expected,source=None):
        destination = Path(destination); environment = nss.environment()
        request_path,request = command_request(destination.parent,destination.stem,
            command,environment,300,expected,source)
        original_environment = nss.environment
        nss.environment = lambda: dict(environment)
        try:
            value = original(command,destination,expected,source)
        except BaseException as error:
            value = dict(nss.read(destination)) if destination.is_file() else dict(command=list(map(str,command)))
            value['exception'] = dict(type=type(error).__name__,message=str(error))
            command_result(value,request_path,request,environment)
            value['raw_receipt'] = ref(destination) if destination.is_file() else None
            nss.save(destination.with_name(destination.stem+'-environment.json'),value)
            raise
        finally:
            nss.environment = original_environment
        enriched = command_result(dict(value),request_path,request,environment)
        enriched['raw_receipt'] = ref(destination)
        nss.save(destination.with_name(destination.stem+'-environment.json'),enriched)
        return value
    nss.run = observed
    try:
        yield
    finally:
        nss.run = original

def audit_c_environments(out,expected_records=None):
    fresh_source = command_snapshot()
    try:
        result = []; observed_records = []
        for path in sorted(out.glob('*-environment.json')):
            value = nss.read(path); request_path = ROOT/value['execution_request']['path']
            request = nss.read(request_path); raw_path = ROOT/value['raw_receipt']['path']
            raw = nss.read(raw_path)
            audit_environment_record(value,raw['command'],nss.environment(),300,raw['expected'],fresh_source)
            require(value['execution_request'] == ref(request_path)
                    and value['raw_receipt'] == ref(raw_path) and raw['command'] == request['command']
                    and raw['exit'] == raw['expected'] == request['expected'] and not raw['timed_out']
                    and request['source'] == fresh_source
                    and request['native_source'] == ref(Path(__file__))
                    and request['cache_environment'] == env_ref()
                    and request['execution_environment'] == dict(RUST_MIN_STACK=nss.environment().get('RUST_MIN_STACK'))
                    and value['parent_environment_unchanged'] is True,
                    'echo6-original-C-command-request-cache-environment-and-exit')
            result.append(ref(path))
            observed_records.append((raw,request['input_source_sha256']))
        if expected_records is not None:
            ordered = lambda rows: sorted(rows,key=lambda row:json.dumps(row[0]['command']))
            require(ordered(observed_records) == ordered(expected_records),
                    'echo6-C-environment-receipts-bind-exact-aggregate-commands-and-stdin-source')
        return result
    finally:
        require(command_snapshot() == fresh_source,
                'echo6-C-source-snapshot-unchanged-through-audit')

def c_environment_records(value):
    result = [(value['SDK']['build'],None),(value['SDK']['tests'],None)]
    for group in ('nss_suites','nss_controls','cli_suites','cli_controls'):
        for row in value[group]:
            source = (ROOT/row['source']['path']).read_text(encoding='utf-8')
            stdin_source = (None if group == 'cli_suites' and row['name'] == 'entropy-sdk'
                            else digest(source))
            result.extend(((row['build'],stdin_source),(row['tests'],None)))
    return result

def sdk_run(out,zig):
    binary = out/'echo6-sdk.exe'
    value = dict(source=ref(ROOT/SDK_C),header=ref(ROOT/SDK_H),
        support_header=ref(ROOT/'src/user_runtime/sdk/elara.h'),
        build=nss.run(sdk_command(zig,binary),out/'echo6-sdk-build.json',0))
    value.update(tests=nss.run([binary],out/'echo6-sdk-run.json',0),artifact=ref(binary))
    audit_sdk(value,zig); return value

def audit_sdk(value,zig):
    binary = ROOT/value['artifact']['path']
    require(value['source'] == ref(ROOT/SDK_C) and value['header'] == ref(ROOT/SDK_H)
            and value['support_header'] == ref(ROOT/'src/user_runtime/sdk/elara.h')
            and value['artifact'] == ref(binary), 'echo6-exact-real-SDK-C-headers-artifact')
    for row,cmd in [(value['build'],sdk_command(zig,binary)),(value['tests'],[str(binary)])]:
        require(row['command'] == cmd and row['exit'] == row['expected'] == 0 and not row['timed_out']
                and row['cwd'] == str(ROOT) and row['cache_environment'] == env_ref(), 'echo6-real-C-header-command-cache')
    require(re.fullmatch(re.escape(SDK_MARK)+r'\r?\n?',value['tests']['output']) is not None,
            'echo6-exact-C-header-business-marker')

def c_run(out,zig):
    value = dict(nss_suites=[],nss_controls=[],cli_suites=[],cli_controls=[])
    for name,source,marker,count in nss.suite_specs():
        row = nss.program(out,'prior-'+name,source,zig,0,marker=marker)
        row['distinct_cases'] = count; value['nss_suites'].append(row)
    for case,source in nss.control_specs():
        value['nss_controls'].append(nss.program(out,'prior-'+case['name'],source,zig,1,case=case))
    suites,controls = cli.specs()
    for name,source,marker in suites:
        value['cli_suites'].append(cli.cli_program(out,name,source,marker,zig))
    for case,source in controls:
        value['cli_controls'].append(cli.cli_program(out,'without-'+case['name'],source,'',zig,case=case))
    return value

def audit_c(value,zig):
    suites,controls = nss.suite_specs(),nss.control_specs()
    require([r['name'] for r in value['nss_suites']] == ['prior-'+s[0] for s in suites]
            and [r['name'] for r in value['nss_controls']] == ['prior-'+c['name'] for c,_ in controls],
            'echo6-exact-original-NSS4-controls45')
    for row,(_,source,marker,count) in zip(value['nss_suites'],suites):
        require(row['distinct_cases'] == count, 'echo6-original-NSS-distinct-census')
        nss.audit_program(row,source,zig,0,marker=marker)
    require(re.findall(r'^NSS_EDNS_SEEDED_CASE id=(.+)$',value['nss_suites'][3]['tests']['output'],re.M)
            == nss.modules()[3].ROSTER, 'echo6-original-seeded-NSS-case-identities')
    for row,(case,source) in zip(value['nss_controls'],controls):nss.audit_program(row,source,zig,1,case=case)
    suites,controls = cli.specs()
    require([r['name'] for r in value['cli_suites']] == [s[0] for s in suites]
            and [r['name'] for r in value['cli_controls']] == ['without-'+c['name'] for c,_ in controls],
            'echo6-exact-original-CLI16-controls42')
    for row,(_,source,marker) in zip(value['cli_suites'],suites):cli.audit_cli(row,source,marker,zig)
    for row,(case,source) in zip(value['cli_controls'],controls):cli.audit_cli(row,source,'',zig,case=case)

def run(output,frozen):
    formal = importlib.import_module('echo6_rx_mainline')
    formal.execution_gate(frozen,actual_execution=True)
    require(frozen['spec_preflight']['native'] == specs(), 'echo6-frozen-native-specs')
    output = nss.owned(output); require(not output.exists(), 'echo6-new-native-evidence'); output.mkdir()
    zig = ROOT/frozen['tools']['zig']['path']
    rust = rust_run(output,frozen)
    with c_environment_audit():
        sdk = sdk_run(output,zig); legacy = c_run(output,zig)
    value = dict(schema=SCHEMA,status='native_development_passed',source=frozen['source'],baseline=frozen['baseline'],
                 rust=rust,SDK=sdk,fresh_boots=0,
                 host_network_configuration_changes=False,public_network_connections=0)
    value.update(legacy,C_command_environments=audit_c_environments(output)); audit(value,frozen)
    require(formal.snapshot() == frozen['source'], 'echo6-native-full-source-unchanged')
    nss.save(output/'native.json',value)
    print('ECHO6_NATIVE_OK shared=1228 retained=1169 added=59 no_std=3 C_suites=20 C_controls=87 SDK=1',flush=True)
    return value

def audit(value,frozen):
    require(value['schema'] == SCHEMA and value['status'] == 'native_development_passed'
            and value['source'] == frozen['source'] and value['baseline'] == frozen['baseline']
            and frozen['spec_preflight']['native'] == specs(), 'echo6-native-source-baseline-specs')
    audit_rust(value['rust'],frozen); zig = ROOT/frozen['tools']['zig']['path']
    audit_sdk(value['SDK'],zig); audit_c(value,zig)
    references = value['C_command_environments']
    directories = {(ROOT/row['path']).parent for row in references}
    require(len(references) == 216 and len(directories) == 1,
            'echo6-all-216-original-C-commands-share-one-evidence-directory')
    require(audit_c_environments(next(iter(directories)),c_environment_records(value)) == references,
            'echo6-all-216-original-C-commands-have-environment-receipts')
    require(value['fresh_boots'] == 0 and value['host_network_configuration_changes'] is False
            and value['public_network_connections'] == 0, 'echo6-native-scope-boundary')
