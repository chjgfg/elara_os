"""Compile actual probe output handling; model only raw write/ticks/sleep."""
from __future__ import annotations
from pathlib import Path
import hashlib
import net_service_acceptance as native


def run(zig, destination):
    root, require = native.ROOT, native.require
    destination = destination.resolve()
    require(destination.is_relative_to(root / 'target'), 'native output evidence only within target')
    header = (root / 'src/user_runtime/sdk/elara.h').read_text(encoding='utf-8')
    for old, new in [('typedef unsigned long el_u64;', 'typedef unsigned long long el_u64;'),
                     ('typedef long el_i64;', 'typedef long long el_i64;')]:
        require(header.count(old) == 1, 'actual LP64 scalar declaration')
        header = header.replace(old, new)
    begin = header.index('static inline el_i64 el_call(')
    end = header.index('\n}', begin)+2
    header = header[:begin] + 'static el_i64 mock_call(el_u64,el_u64,el_u64,el_u64);\nstatic inline el_i64 el_call(el_u64 n,el_u64 a,el_u64 b,el_u64 c){return mock_call(n,a,b,c);}' + header[end:]
    header = header.replace('static inline ', 'static inline __attribute__((unused)) ')
    component = root / 'src/user_runtime/apps/net_renewal'
    production = (component / 'output.h').read_text(encoding='utf-8')
    tests = (component / 'output_tests.c').read_text(encoding='utf-8')
    source = header + '\n' + production + '\n' + tests
    destination.mkdir(parents=True, exist_ok=True)
    binary = destination / 'output-tests.exe'
    flags = [zig, 'cc', '-x', 'c', '-std=c11', '-O1', '-Wall', '-Wextra', '-Werror']
    build = native.run([*flags, '-', '-o', binary], destination, text=source)
    result = native.run([binary], destination)
    require('NETD_RENEWAL_OUTPUT_NATIVE_OK checks=' in result['output'], 'actual output handling native cases passed')
    controls = []
    for name, old, new in [('partial-offset', 'data+done', 'data'),
                            ('original-deadline', 'if(now>=state->deadline)', 'if(0)'),
                            ('zero-write', 'if(actual!=-EL_AGAIN)', 'if(actual!=0&&actual!=-EL_AGAIN)')]:
        require(old in production, 'actual output gate '+name)
        changed = header + '\n' + production.replace(old, new) + '\n' + tests
        candidate = destination / (name+'.exe')
        built = native.run([*flags, '-', '-o', candidate], destination, text=changed)
        failed = native.run([candidate], destination, expected=1)
        require('OUTPUT_ASSERT line=' in failed['output'], 'compiled mutant fails actual output assertion')
        controls.append(dict(name=name, build=built, run=failed))
    artifacts = [binary, *(destination / (value['name']+'.exe') for value in controls)]
    return dict(build=build, run=result, controls=controls,
                artifacts=[dict(path=path.relative_to(root).as_posix(), sha256=hashlib.sha256(path.read_bytes()).hexdigest())
                           for path in artifacts])
