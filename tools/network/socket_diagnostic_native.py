"""Actual ss SDK/app C suites; only the syscall boundary is modeled.

No host network operations, compiler or guest is run by these source helpers.
The mainline runner must compile every control strictly before accepting its
specific business assertion failure. Native evidence does not replace Ring3.
"""
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
FILES = [
    ('src/user_runtime/sdk/net/diagnostic/diagnostic.h', '#include "../../elara.h"'),
    ('src/user_runtime/sdk/net/diagnostic/mod.c', '#include "diagnostic.h"'),
    ('src/user_runtime/apps/net_ss/mod.c', '#include "../../sdk/net/diagnostic/diagnostic.h"'),
]
TESTS = 'src/user_runtime/sdk/net/diagnostic/native_tests.c'
MARKER = r'NET_SS_NATIVE_OK checks=[0-9]+ network_operations=0 boundary=modeled_only'


def require(ok, why):
    if not ok:
        raise AssertionError(why)


def native_source():
    header = (ROOT/'src/user_runtime/sdk/elara.h').read_text('utf-8')
    for old, new in [('typedef unsigned long el_u64;', 'typedef unsigned long long el_u64;'),
                     ('typedef long el_i64;', 'typedef long long el_i64;')]:
        require(header.count(old) == 1, 'actual LP64 scalar definition')
        header = header.replace(old, new, 1)
    begin = header.index('static inline el_i64 el_call(')
    end = header.index('\n}', begin) + 2
    header = (header[:begin] + 'static el_i64 mock_call(el_u64,el_u64,el_u64,el_u64);\n'
              + 'static inline el_i64 el_call(el_u64 n,el_u64 a,el_u64 b,el_u64 c){return mock_call(n,a,b,c);}'
              + header[end:])
    header = header.replace('static inline ', 'static inline __attribute__((unused)) ')
    parts = [header]
    for name, include in FILES:
        source = (ROOT/name).read_text('utf-8')
        require(source.count(include) == 1, 'one actual diagnostic include '+name)
        parts.append(source.replace(include, '', 1))
    parts.append((ROOT/TESTS).read_text('utf-8'))
    return '\n'.join(parts)


def controls():
    """Exact single-mechanism mutations, not compiler-failure acceptance."""
    return [
        ('op13', 'el_call(49,13,(el_u64)request,sizeof(request))',
         'el_call(49,7,(el_u64)request,sizeof(request))',
         'independent op13 is the only network query'),
        ('request-reserved', 'EL_NET_DIAGNOSTIC_BYTES,0,0,0,0,0};',
         'EL_NET_DIAGNOSTIC_BYTES,1,0,0,0,0};', 'reserved request word zero'),
        ('full-validation-before-output', 'result==EL_NET_DIAGNOSTIC_BYTES&&el_net_diagnostic_valid(snapshot)?0:-EL_INVALID',
         'result==EL_NET_DIAGNOSTIC_BYTES?0:-EL_INVALID',
         'reject full snapshot before emitting header or rows'),
        ('wide-count', 'el_u64 count=el_net_diagnostic_word(b,16);',
         'unsigned count=(unsigned)el_net_diagnostic_word(b,16);',
         'wide count cannot truncate to two'),
        ('udp-state', '(protocol==1?state!=1:(state<3||state>11))',
         '(protocol==1?0:(state<3||state>11))', 'UDP is connected only'),
        ('tcp-state', '(protocol==1?state!=1:(state<3||state>11))',
         '(protocol==1?state!=1:(state>11))', 'closed listener and unknown TCP state excluded'),
        ('interface-index', '||!index||index>4||', '||!index||',
         'interface range cannot truncate'),
        ('record-reserved', '||!diagnostic_zero(p+36,4))return 0;',
         ')return 0;', 'all row reserved bytes checked'),
        ('unused-records', 'if(i>=count){if(!diagnostic_zero(p,EL_NET_DIAGNOSTIC_RECORD))return 0;continue;}',
         'if(i>=count){continue;}', 'every unused record and tail byte checked'),
        ('tail', 'return diagnostic_zero(b+EL_NET_DIAGNOSTIC_HEADER+EL_NET_DIAGNOSTIC_MAX*EL_NET_DIAGNOSTIC_RECORD,\n        EL_NET_DIAGNOSTIC_BYTES-EL_NET_DIAGNOSTIC_HEADER-EL_NET_DIAGNOSTIC_MAX*EL_NET_DIAGNOSTIC_RECORD);',
         'return 1;', 'every unused record and tail byte checked'),
        ('whole-line-write', 'if(el_write(fd,ss_line,ss_used)!=(el_i64)ss_used)',
         'if(el_write(fd,ss_line,ss_used)<0)',
         'short AGAIN zero interrupted and failed writes stop once'),
        # The earlier -l/failed-usage-write case also asserts no network query.
        # Removing this flag gate enters op13 before that case's first write;
        # native_tests.c therefore fails its line120 assertion before line125.
        ('unsupported-flags', '||!el_equal(argv[1],"-tun"))', '||0)',
         'usage output failure returns 23'),
    ]


def mutated(source, case):
    name, old, new, marker = case
    require(source.count(old) == 1, 'one exact diagnostic C mechanism '+name)
    return source.replace(old, new, 1), marker
