"""Fresh ping6 native app evidence plus unchanged Echo6 native gates."""
from __future__ import annotations
from contextlib import contextmanager
import copy
import importlib
from pathlib import Path
import re
import sys

sys.dont_write_bytecode = True
ROOT = next(p for p in Path(__file__).resolve().parents if (p / 'AGENTS.md').is_file())
sys.path.append(str(ROOT / 'tools/network'))
import echo6_rx_native as inherited
import nss_edns_mainline as common

SCHEMA = 'elara.ping6-command-native.v1'
APP = 'src/user_runtime/apps/net_ping6/'
MARKER = ('PING6_CLI_NATIVE_OK parser_cases=46 cli_cases=53 '
          'transport=modeled_only checksum=modeled_core_filter_only')
require, ref, read, save = common.require, common.ref, common.read, common.save


def integrated():
    require(Path(__file__).resolve() == ROOT / 'tools/network/ping6_native.py',
            'ping6-target-native-cannot-execute')


def cases():
    return [dict(name='payload-match', old='if(scratch[i]!=payload[i])',
        new='if(0 && scratch[i]!=payload[i])',
        guard='PING6_ASSERT run(valid,4,WRONG_PAYLOAD)==1 && closes==1'),
        dict(name='timeout-close', old='if(descriptor>=0)el_close((el_u64)descriptor);',
        new='if(descriptor>=0)(void)descriptor;',
        guard='PING6_ASSERT run(valid,4,READ_AGAIN_ALWAYS)==28 && closes==1')]


def app_source(application=None):
    """Retain actual SDK wrappers; replace only raw syscall and host ABI types."""
    sdk = ROOT / 'src/user_runtime/sdk'
    header = (sdk / 'elara.h').read_text('utf-8')
    for old, new in [('typedef unsigned long el_u64;', 'typedef unsigned long long el_u64;'),
                     ('typedef long el_i64;', 'typedef long long el_i64;')]:
        require(header.count(old) == 1, 'ping6-one-host-ABI-conversion')
        header = header.replace(old, new, 1)
    begin = header.index('static inline el_i64 el_call(')
    end = header.index('\n}', begin) + 2
    signature = header[begin:end].split('{', 1)[0]
    header = header[:begin] + 'static el_i64 mock_call(el_u64,el_u64,el_u64,el_u64);\n' + signature + '{return mock_call(n,a,b,c);}' + header[end:]
    header = header.replace('static inline ', 'static inline __attribute__((unused)) ')
    echo = (sdk / 'net/echo6/echo6.h').read_text('utf-8').replace('#include "../../elara.h"', '')
    app = ROOT / APP
    address = (app / 'address.c').read_text('utf-8').replace('#include "address.h"', '')
    application = (application if application is not None else (app / 'mod.c').read_text('utf-8'))
    application = application.replace('#include "../../sdk/net/echo6/echo6.h"', '').replace('#include "address.h"', '')
    tests = (app / 'native_tests.c').read_text('utf-8')
    require('#undef NDEBUG' in tests and tests.index('#undef NDEBUG') < tests.index('#include <assert.h>'),
            'ping6-real-native-source-clears-NDEBUG-before-assert')
    tests = tests.replace('#include <assert.h>',
        '#ifdef NDEBUG\n#error ping6_native_assertions_must_be_enabled\n#endif\n'
        '#include <stdlib.h>\n#include <stdio.h>\n'
        '#define assert(x) do { if (!(x)) { printf("PING6_ASSERT %s\\n", #x); exit(1); } } while(0)')
    return '\n'.join(['#include <stdint.h>', header, echo,
        (app / 'address.h').read_text('utf-8'), address, application, tests])


def programs():
    original = (ROOT / APP / 'mod.c').read_text('utf-8')
    result = [(None, app_source())]
    for case in cases():
        require(original.count(case['old']) == 1, 'ping6-single-business-control-target:' + case['name'])
        result.append((case, app_source(original.replace(case['old'], case['new'], 1))))
    return result


def specs():
    return dict(schema=SCHEMA + '.specs', parser_cases=46, cli_cases=53,
        compiled_business_controls=cases(), NDEBUG_defined_on_all_three_builds=True,
        SDK_and_app_inputs=[ref(ROOT / p) for p in (
            'src/user_runtime/sdk/elara.h', 'src/user_runtime/sdk/net/echo6/echo6.h',
            *(APP + name for name in ('mod.c', 'address.c', 'address.h', 'native_tests.c')))],
        programs=[dict(case=case, sha256=inherited.digest(source)) for case, source in programs()],
        retained=inherited.specs(), transport='raw_syscall49_modeled_only',
        actual_kernel_wire_required_in_guests=True)


def legacy_freeze(frozen):
    """Preserve the old 1169->1228 identity proof, inside a new outer baseline."""
    adapted = copy.deepcopy(frozen)
    adapted['baseline'] = inherited.baseline()
    adapted['spec_preflight']['native'] = inherited.specs()
    return adapted


_strict_active = False


@contextmanager
def strict_app_commands():
    global _strict_active
    require(not _strict_active, 'ping6-native-command-scope-cannot-nest')
    original = common.c_command
    def command(zig, binary):
        result = original(zig, binary)
        require(result.count('-O1') == 1 and '-DNDEBUG' not in result,
                'ping6-original-strict-C-command')
        result.insert(result.index('-O1') + 1, '-DNDEBUG')
        return result
    _strict_active = True
    try:
        common.c_command = command
        yield
    finally:
        common.c_command = original
        _strict_active = False


def app_run(output, zig):
    require(not output.exists(), 'ping6-fresh-native-app-directory')
    output.mkdir()
    rows = []
    with strict_app_commands(), inherited.c_environment_audit():
        for case, source in programs():
            name = 'original' if case is None else 'without-' + case['name']
            row = common.program(output, name, source, zig, int(case is not None),
                case=case, marker=MARKER if case is None else None)
            rows.append(row)
    value = dict(programs=rows, command_environments=inherited.audit_c_environments(output),
        parser_cases=46, cli_cases=53, designated_controls=2,
        NDEBUG_defined_on_all_three_builds=True)
    audit_app(value, zig)
    return value


def audit_app(value, zig):
    expected = programs()
    require(len(value['programs']) == len(expected) == 3 and value['parser_cases'] == 46
        and value['cli_cases'] == 53 and value['designated_controls'] == 2
        and value['NDEBUG_defined_on_all_three_builds'] is True,
        'ping6-real-native-parser46-cli53-two-controls')
    records = []
    with strict_app_commands():
        for row, (case, source) in zip(value['programs'], expected):
            common.audit_program(row, source, zig, int(case is not None), case=case,
                marker=MARKER if case is None else None)
            require(re.fullmatch(re.escape(MARKER if case is None else case['guard']) + r'\r?\n?',
                row['tests']['output']) is not None, 'ping6-exact-native-business-output')
            require(row['build']['command'].count('-DNDEBUG') == 1,
                    'ping6-real-native-command-defines-NDEBUG')
            records.extend([(row['build'], inherited.digest(source)), (row['tests'], None)])
    references = value['command_environments']
    directories = {(ROOT / row['path']).parent for row in references}
    require(len(references) == 6 and len(directories) == 1,
            'ping6-six-new-native-environment-receipts')
    require(inherited.audit_c_environments(next(iter(directories)), records) == references,
            'ping6-exact-native-six-command-request-and-stdin-binding')


def run(output, frozen):
    integrated()
    formal = importlib.import_module('ping6_mainline')
    formal.execution_gate(frozen, actual_execution=True)
    require(not output.exists(), 'ping6-fresh-native-evidence')
    output.mkdir()
    zig = ROOT / frozen['tools']['zig']['path']
    adapted = legacy_freeze(frozen)
    with formal.source_scope():
        legacy = output / 'retained'
        legacy.mkdir()
        rust = inherited.rust_run(legacy, adapted)
        with inherited.c_environment_audit():
            sdk = inherited.sdk_run(legacy, zig)
            c = inherited.c_run(legacy, zig)
        retained = dict(schema=inherited.SCHEMA, status='native_development_passed',
            source=frozen['source'], baseline=adapted['baseline'], rust=rust, SDK=sdk,
            fresh_boots=0, host_network_configuration_changes=False, public_network_connections=0)
        retained.update(c, C_command_environments=inherited.audit_c_environments(legacy))
        inherited.audit(retained, adapted)
        app = app_run(output / 'ping6', zig)
        value = dict(schema=SCHEMA, status='native_development_passed',
            source=frozen['source'], baseline=frozen['baseline'], retained=retained,
            ping6=app, fresh_boots=0, host_network_configuration_changes=False,
            public_network_connections=0)
        audit(value, frozen)
    require(formal.snapshot() == frozen['source'], 'ping6-native-full-source-unchanged')
    save(output / 'native.json', value)
    print('PING6_NATIVE_OK retained_Rust=1228 no_std=3 C_suites=20 C_controls=87 SDK=1 parser=46 cli=53 new_controls=2', flush=True)
    return value


def audit(value, frozen):
    formal = importlib.import_module('ping6_mainline')
    require(value['schema'] == SCHEMA and value['status'] == 'native_development_passed'
        and value['source'] == frozen['source'] and value['baseline'] == frozen['baseline']
        and frozen['spec_preflight']['native'] == specs(), 'ping6-native-source-baseline-specs')
    with formal.source_scope():
        inherited.audit(value['retained'], legacy_freeze(frozen))
        require(value['retained']['rust']['identities'] == frozen['baseline']['identities']
            and len(value['retained']['rust']['identities']) == 1228,
            'ping6-all-delivered-Echo6-1228-identities-actually-reexecuted')
        audit_app(value['ping6'], ROOT / frozen['tools']['zig']['path'])
    require(value['fresh_boots'] == 0 and value['host_network_configuration_changes'] is False
        and value['public_network_connections'] == 0, 'ping6-native-host-scope')
