"""Strict shared/native evidence and same-source DHCP Shell NSS milestone join.

Native model success is development evidence. Only an aggregate with independently
replayed fixed-dispatcher Ring3 and DHCP lifetime receipts is a formal milestone.
All compiler caches remain within the already existing D-drive network cache.
"""
from __future__ import annotations

import argparse
import copy
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tomllib

sys.dont_write_bytecode = True
import build_cache
import nic_acceptance as n
import unified_irq_acceptance as u
import user_net_cli_nss_acceptance as fixed_native
import user_nss_acceptance as legacy_nss
import user_nss_edns_acceptance as edns_nss
import user_nss_selected_acceptance as selected_native
import user_http11_acceptance as http11_native
import dhcp_shell_nss_wire as wire

ROOT = n.ROOT
SCHEMA = 'elara.dhcp-shell-nss-mainline.v3'
STOP_SCHEMA = 'elara.dhcp-shell-nss-mainline.v4'
STOP_BASE = '1b456d71f9c030be7fe352972d6e166e409505ff'
STOP_BASE_RECEIPT = 'docs/network-rootdot254-mainline-acceptance-2026-12-04.json'
STOP_BASE_SHA256 = 'b389d733ecb5073f29455ae31af92700206286d7194f84098bd45b4c76dae2a1'
STOP_BASE_SOURCE = '0c725b869998b791f85a1724d774793de5217ab011ee675dbb93bcc4bbfa23bc'
BASE = 'c0e6fcc95378793803377aef775e7b9cfcb9a886'
BASE_RECEIPT = 'docs/network-rootdot253-mainline-acceptance-2026-12-04.json'
BASE_SHA256 = 'aa45d6d40d1d05d17ced1f683773880ef2dc08c59c4dddc86888550f3189a285'
IDENTITY_BASE = 'c67437a88d90ddb6f766a2b0b5c5c3bcce15ef91'
IDENTITY_RECEIPT = 'docs/network-tcp-attachment-mainline-acceptance-2026-12-04.json'
IDENTITY_SHA256 = 'a7df4e88eeeb8e245c6007a4beb186a2ebbf00c72cebca967dcec7f9ef386631'
DOMAIN_PROFILE = 'rootdot254'
CONTRACTS = ['src/user_runtime/apps/net_cli/README.md',
             'src/user_runtime/sdk/net/nss/README.md',
             'src/user_runtime/sdk/net/nss/selected/README.md']
NO_STD = ['src/network/standalone.rs', 'src/network_runtime/harness.rs',
          'src/user_runtime/harness.rs']
LIMITS = ['public Internet reachability', 'TLS/HTTPS', 'DHCP NSS file publication', 'independent daemon supervision',
          'lease persistence', 'complete network subsystem']
REPLAYS = {
    'native': ('tools/network/dhcp_shell_nss_mainline.py', 'DHCP_SHELL_NSS_NATIVE_OK'),
    'fixed': ('tools/network/dhcp_shell_nss_fixed.py',
              'DHCP_SHELL_NSS_FIXED_OK boots=2 fresh_boots=0 status=milestone_passed'),
    'dhcp': ('tools/network/dhcp_shell_nss_acceptance.py',
             'DHCP_SHELL_NSS_RECEIPT_OK boots=6 fresh_boots=0 status=milestone_passed'),
}
ADAPTER_MARKER = 'DHCP_DNS_LOOKUP_NATIVE_OK scenarios=58 checks=1076 transport=modeled_only'
LEGACY_SDK_LINES = (
    'NET_TEST dns_identity_bounds_pointers_and_no_unrelated_address OK',
    'NET_TEST dns_cname_chain_and_cycles OK',
    'NET_TEST http_fragment_framing_overflow_and_request_injection OK',
    'NET_TEST hostile_sweep_8192 OK',
    'NET_TEST client_partial_again_deadlines_eof_capacity_and_cleanup OK',
)
BRIDGE_COUNTS = (219, 34929)
SELECTED_COUNTS = (104, 2273)
NATIVE_TAMPERS = ['unfinished', 'source', 'contracts', 'public-claim', 'test-identity',
                  'filtered-shared', 'dependency', 'native-exit', 'control-compile',
                  'control-unrelated-error', 'clippy', 'domain-profile', 'domain-manifest',
                  'legacy-sdk-transcript']
CONTROL_NAMES = ['public-stderr-rejects-invalid-before-effects',
                 'selector-65-byte-bound', 'helper-target-before-dns',
                 'final-dns-absolute-deadline', 'dhcp-errors-never-fallback-or-success',
                 'http-exec-permission-diagnostic', 'dhcp-http-worker-image',
                 'sdk-dhcp-loader-rejects-fixed-before-sources']
GUEST_COUNTS = dict(fixed_guest_boots=2, fixed_positive_boots=1, fixed_necessity_boots=1,
                    dhcp_positive_boots=4, dhcp_necessity_boots=2, total_guest_boots=8,
                    successful_kernel_boots=7, designated_kernel_failures=1)
STOP_GUEST_COUNTS = dict(GUEST_COUNTS, dhcp_necessity_boots=3,total_guest_boots=9,successful_kernel_boots=8)
STOP_SCOPE = dict(daemon_reaped=True,old_ready_binding_port=53001,
                  old_send=-116,old_reopen=-11,post_stop_cli_statuses=[1,1],
                  post_stop_dns_error=8,post_stop_tx=0,inflight_tcp_revocation_verified=False)
ROOTDOT_CONTROLS = [{'name': 'rootdot-parser-accepts-root',
  'file': 'src/user_runtime/apps/net_cli/arguments.c',
  'old': 'if(!n||n>254)return 0;',
  'new': "if(!n||n>254||s[n-1]=='.')return 0;",
  'assertion': 'NET_CLI_NATIVE_FAIL rootdot getent parser preserves exact raw spelling',
  'suite': 'fixed-boundary'},
 {'name': 'rootdot-helper-accepts-root',
  'file': 'src/user_runtime/apps/net_cli/internal.h',
  'old': "while(n<255&&host[n])n++;if(!n||n>254||*path!='/')return 0;",
  'new': "while(n<255&&host[n])n++;if(!n||n>254||host[n-1]=='.'||*path!='/')return 0;",
  'assertion': 'run(3,get)==0&&loads==1&&queries==1&&!http_calls&&!fixed_calls&&opens==closes&&!strcmp(captured,expected)',
  'suite': 'bridge'},
 {'name': 'rootdot-worker-accepts-root',
  'file': 'src/user_runtime/apps/net_http/mod.c',
  'old': 'if(n==254)return 0;',
  'new': "if(n==254||(c=='.'&&!host[n+1]))return 0;",
  'assertion': 'NET_CLI_NATIVE_FAIL rootdot actual fixed curl reaches the original worker',
  'suite': 'fixed-boundary'},
 {'name': 'rootdot-parser-preserves-raw',
  'file': 'src/user_runtime/apps/net_cli/arguments.c',
  'old': 'out[i]=(char)c;',
  'new': "out[i]=(char)((c>='A'&&c<='Z')?c+32:c);",
  'assertion': 'NET_CLI_NATIVE_FAIL rootdot getent parser preserves exact raw spelling',
  'suite': 'fixed-boundary'},
 {'name': 'rootdot-parser-final-label',
  'file': 'src/user_runtime/apps/net_cli/arguments.c',
  'old': "if(!label||label>63||s[n-1]=='-')return 0;",
  'new': "if(!label||label>63||(length==n&&s[n-1]=='-'))return 0;",
  'assertion': 'NET_CLI_NATIVE_FAIL rootdot invalid getent parser rejects malformed labels and '
               'normalized254',
  'suite': 'fixed-boundary'},
 {'name': 'rootdot-helper-dns-validation',
  'file': 'src/user_runtime/apps/net_cli/internal.h',
  'old': 'el_net_dns_query(host,0,query,sizeof(query),&used)!=EL_NET_OK',
  'new': 'el_net_dns_query(host,0,query,sizeof(query),&used)==EL_NET_TOO_BIG',
  'assertion': 'config->mode==EL_NET_NSS_DHCP&&!strcmp(host,"www.baidu.com")&&p&&cap==4096&&report',
  'suite': 'bridge'},
 {'name': 'rootdot-worker-inner-label',
  'file': 'src/user_runtime/apps/net_http/mod.c',
  'old': "if(!label||label>63||host[n-1]=='-')return 0;if(!host[n+1])break;label=0;",
  'new': 'if(!label||label>63)return 0;if(!host[n+1])break;label=0;',
  'assertion': 'NET_CLI_NATIVE_FAIL rootdot direct worker target rejects malformed labels and '
               'normalized254',
  'suite': 'fixed-boundary'},
 {'name': 'rootdot254-parser-capacity',
  'file': 'src/user_runtime/apps/net_cli/arguments.c',
  'old': 'if(!n||n>254)return 0;',
  'new': 'if(!n||n>253)return 0;',
  'assertion': 'NET_CLI_NATIVE_FAIL rootdot getent parser preserves exact raw spelling',
  'suite': 'fixed-boundary'},
 {'name': 'rootdot254-helper-capacity',
  'file': 'src/user_runtime/apps/net_cli/internal.h',
  'old': "while(n<255&&host[n])n++;if(!n||n>254||*path!='/')return 0;",
  'new': "while(n<255&&host[n])n++;if(!n||n>253||*path!='/')return 0;",
  'assertion': 'run(3,get)==0&&loads==1&&queries==1&&!http_calls&&!fixed_calls&&opens==closes&&!strcmp(captured,expected)',
  'suite': 'bridge'},
 {'name': 'rootdot254-worker-capacity',
  'file': 'src/user_runtime/apps/net_http/mod.c',
  'old': 'if(n==254)return 0;',
  'new': 'if(n==253)return 0;',
  'assertion': 'NET_CLI_NATIVE_FAIL rootdot actual fixed curl reaches the original worker',
  'suite': 'fixed-boundary'},
 {'name': 'rootdot254-nss-semantic-capacity',
  'file': 'src/user_runtime/sdk/net/nss/mod.c',
  'old': 'if(!s.n||s.n>=EL_NET_NSS_NAME_BYTES)return EL_NET_INVALID;',
  'new': 'if(!s.n||s.n>253)return EL_NET_INVALID;',
  'assertion': 'el_net_nss_load(&input,&config.value,scratch,4096,&report)==EL_NET_OK&&config.value.names==1&&!strcmp(config.value.hosts[0].name,canonical)&&config.value.hosts[0].name[253]==0&&config.value.hosts[0].name[254]==0&&config.value.hosts[0].ipv4==0x01020304&&config.before[0]==0xa5&&config.before[7]==0xa5&&config.after[0]==0xa5&&config.after[7]==0xa5',
  'suite': 'fixed-chain'},
 {'name': 'rootdot254-sdk-capacity',
  'file': 'src/user_runtime/sdk/net/http/mod.c',
  'old': 'if(hn>=254)return EL_NET_INVALID;',
  'new': 'if(hn>=253)return EL_NET_INVALID;',
  'assertion': 'result==EL_NET_OK&&used==(el_u64)size&&!memcmp(guarded.bytes,expected,(size_t)size)&&guarded.before==0xa5&&guarded.after==0xa5&&guarded.bytes[used]==0xa5&&!opened&&!udp_opens&&!tcp_opens&&!execs',
  'suite': 'http11-chain'},
 {'name': 'rootdot254-parser-normalized-limit',
  'file': 'src/user_runtime/apps/net_cli/arguments.c',
  'old': "unsigned long length=n;if(s[n-1]=='.')n--;if(!n||n>253)return 0;",
  'new': "unsigned long length=n;if(s[n-1]=='.')n--;if(!n)return 0;",
  'assertion': 'NET_CLI_NATIVE_FAIL rootdot invalid getent parser rejects malformed labels and '
               'normalized254',
  'suite': 'fixed-boundary'},
 {'name': 'rootdot254-worker-normalized-limit',
  'file': 'src/user_runtime/apps/net_http/mod.c',
  'old': "if(n>253||!label||label>63||host[n-1]=='-')return 0;",
  'new': "if(!label||label>63||host[n-1]=='-')return 0;",
  'assertion': 'NET_CLI_NATIVE_FAIL rootdot direct worker target rejects malformed labels and '
               'normalized254',
  'suite': 'fixed-boundary'},
 {'name': 'rootdot254-sdk-normalized-limit',
  'file': 'src/user_runtime/sdk/net/http/mod.c',
  'old': "if(hn>253||!label||label>63||host[hn-1]=='-')return EL_NET_INVALID;",
  'new': "if(!label||label>63||host[hn-1]=='-')return EL_NET_INVALID;",
  'assertion': 'result==EL_NET_INVALID&&used==0xfeed&&!memcmp(&guarded,&saved,sizeof(guarded))&&!opened&&!udp_opens&&!tcp_opens&&!execs',
  'suite': 'http11-chain'},
 {'name': 'rootdot254-sdk-label-validation',
  'file': 'src/user_runtime/sdk/net/http/mod.c',
  'old': '    el_u64 hn=0,pn=0,label=0;\n'
         '    for(;host[hn];hn++){\n'
         '        unsigned c=(unsigned char)host[hn];if(hn>=254)return EL_NET_INVALID;\n'
         "        if(c=='.'){if(!label||label>63||host[hn-1]=='-')return "
         'EL_NET_INVALID;if(!host[hn+1])break;label=0;}\n'
         "        else{if(!((lower(c)>='a'&&lower(c)<='z')||(c>='0'&&c<='9')||(c=='-'&&label)))return "
         'EL_NET_INVALID;label++;}\n'
         '    }\n'
         "    if(hn>253||!label||label>63||host[hn-1]=='-')return EL_NET_INVALID;\n"
         "    if(host[hn]=='.')hn++;",
  'new': '    el_u64 hn=0,pn=0;\n'
         '    for(;host[hn];hn++){\n'
         '        unsigned c=(unsigned '
         "char)host[hn];if(hn>=254||!((lower(c)>='a'&&lower(c)<='z')||(c>='0'&&c<='9')||c=='.'||c=='-'))return "
         'EL_NET_INVALID;\n'
         '    }\n'
         "    if(hn>253&&host[hn-1]!='.')return EL_NET_INVALID;",
  'assertion': 'result==EL_NET_INVALID&&used==0xfeed&&!memcmp(&guarded,&saved,sizeof(guarded))&&!opened&&!udp_opens&&!tcp_opens&&!execs',
  'suite': 'http11-chain'},
 {'name': 'rootdot254-nss-raw-scan-capacity',
  'file': 'src/user_runtime/sdk/net/nss/mod.c',
  'old': 'el_u64 length=0;while(host[length])if(++length>=EL_NET_NSS_NAME_BYTES)return EL_NET_INVALID;',
  'new': 'el_u64 length=0;while(host[length])if(++length>=254)return EL_NET_INVALID;',
  'assertion': 'el_net_nss_resolve_udp_only(raw254,&config.value,scratch,sizeof(scratch),&ip,&report)==EL_NET_OK&&ip==0x01020304&&report.source==EL_NET_NSS_FILES&&!opened&&!reads&&!udp_opens&&!tcp_opens&&!execs',
  'suite': 'fixed-chain'}]
_DIGESTS = {}


def check(condition, tag):
    n.require(condition, '[' + tag + ']')


def read(path):
    return json.loads(Path(path).read_text(encoding='utf-8'))


def digest(path):
    path = Path(path).resolve()
    check(path.is_file(), 'artifact.exists')
    before = path.stat()
    token = (before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns, before.st_ctime_ns)
    cached = _DIGESTS.get(path)
    if cached is not None and cached[0] == token:
        return cached[1]
    result = hashlib.sha256(path.read_bytes()).hexdigest()
    after = path.stat()
    check((after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns, after.st_ctime_ns) == token,
          'artifact.read_drift')
    _DIGESTS[path] = token, result
    return result


def text_digest(value):
    return hashlib.sha256(value.encode('utf-8')).hexdigest()


def contracts():
    return {name: digest(ROOT/name) for name in CONTRACTS}


def ref(path):
    path = Path(path).resolve()
    check(path.is_relative_to((ROOT/'target').resolve()) and path.is_file(), 'artifact.target')
    return dict(path=path.relative_to(ROOT).as_posix(), bytes=path.stat().st_size, sha256=digest(path))


def deref(value):
    check(type(value) is dict and set(value) == {'path', 'bytes', 'sha256'}, 'artifact.reference')
    path = (ROOT/value['path']).resolve()
    check(path.is_relative_to((ROOT/'target').resolve()) and path.is_file(), 'artifact.target')
    check(path.relative_to(ROOT).as_posix() == value['path'], 'artifact.reference')
    check(path.stat().st_size == value['bytes'] and digest(path) == value['sha256'], 'artifact.digest')
    return path


def save(path, value):
    path = Path(path).resolve()
    check(path.parent.is_dir() and not path.exists(), 'receipt.new')
    with path.open('x', encoding='utf-8', newline='\n') as handle:
        handle.write(json.dumps(value, ensure_ascii=False, indent=2) + '\n')
    check(read(path) == value, 'receipt.roundtrip')


def environment():
    cache = build_cache.checked_cache(build_cache.CACHE_ROOT)/'native'
    check(cache.is_dir(), 'cache.existing_native')
    env = build_cache.native_environment(os.environ, build_cache.CACHE_ROOT)
    env.update(ZIG_GLOBAL_CACHE_DIR=str(cache), ZIG_LOCAL_CACHE_DIR=str(cache),
               TEMP=str(cache), TMP=str(cache), TMPDIR=str(cache),
               CARGO_BUILD_JOBS='2', CARGO_PROFILE_DEV_DEBUG='0')
    return env


def baseline():
    subprocess.run(['git', 'merge-base', '--is-ancestor', BASE, 'HEAD'], cwd=ROOT, check=True)
    subprocess.run(['git', 'merge-base', '--is-ancestor', IDENTITY_BASE, BASE], cwd=ROOT, check=True)
    blob = subprocess.check_output(['git', 'show', BASE + ':' + BASE_RECEIPT], cwd=ROOT)
    prior = json.loads(blob.decode('utf-8'))
    check(hashlib.sha256(blob).hexdigest() == BASE_SHA256
          and prior['schema'] == 'elara.dhcp-shell-nss-mainline.v2'
          and prior['status'] == 'milestone_passed' and prior['base'] == IDENTITY_BASE
          and prior['domain_profile'] == 'rootdot253'
          and prior['counts']['shared'] == prior['counts']['retained'] == 1069
          and prior['counts']['added'] == 0, 'baseline.committed_rootdot253')
    identity_blob = subprocess.check_output(
        ['git', 'show', IDENTITY_BASE + ':' + IDENTITY_RECEIPT], cwd=ROOT)
    identity = json.loads(identity_blob.decode('utf-8'))
    names = identity['identities']
    check(hashlib.sha256(identity_blob).hexdigest() == IDENTITY_SHA256
          and identity['schema'] == 'elara.network-tcp-attachment.v2'
          and identity['status'] == 'milestone_passed' and identity['counts']['shared'] == 1069
          and len(names) == len(set(names)) == 1069, 'baseline.committed_identities')
    files = prior['source']['entries']
    cargo = {name: files[name] for name in ('Cargo.toml', 'Cargo.lock')}
    check(cargo == {name: identity['source']['entries'][name] for name in cargo},
          'baseline.identity_cargo')
    return dict(commit=BASE, receipt=BASE_RECEIPT, sha256=hashlib.sha256(blob).hexdigest(),
                identities=names, cargo=cargo,
                identity_source=dict(commit=IDENTITY_BASE, receipt=IDENTITY_RECEIPT,
                                     sha256=hashlib.sha256(identity_blob).hexdigest()))


def dependency_command():
    return ['cargo', 'build', '--offline', '--locked', '--lib', '--message-format=json',
            '--target-dir', str(build_cache.CACHE_ROOT/'native')]


def dependency_identity(build):
    check(build['exit'] == 0 and build['command'] == dependency_command(), 'native.dependency.command')
    entries = [json.loads(line) for line in build['output'].splitlines() if line.startswith('{')]
    entries = [item for item in entries if item.get('reason') == 'compiler-artifact']
    protocol = [item for item in entries if item.get('target', {}).get('name') == 'smoltcp']
    check(len(protocol) == 1, 'native.dependency.artifact')
    item = protocol[0]
    required = tomllib.loads((ROOT/'Cargo.toml').read_text(encoding='utf-8'))['dependencies']['smoltcp']
    check(required['version'] == '=0.14.0' and required['default-features'] is False
          and item['package_id'].endswith('#smoltcp@0.14.0')
          and set(required['features']).issubset(item['features'])
          and not {'std', 'alloc', 'default', 'phy-raw_socket', 'phy-tuntap_interface'}.intersection(item['features']),
          'native.dependency.pin')
    libraries = [Path(name).resolve() for name in item['filenames'] if name.endswith('.rlib')]
    check(len(libraries) == 1, 'native.dependency.library')
    cache = build_cache.checked_cache(build_cache.CACHE_ROOT)
    files = sorted({Path(name).resolve() for artifact in entries for name in artifact['filenames']
                    if name.endswith('.rlib')})
    check(files and all(path.is_relative_to(cache) and path.is_file() for path in files),
          'native.dependency.cache')
    records = {path.relative_to(cache).as_posix(): digest(path) for path in files}
    library = libraries[0]
    check(library.is_relative_to(cache) and library.is_file(), 'native.dependency.cache')
    return dict(path=library.relative_to(cache).as_posix(), sha256=digest(library),
                package_id=item['package_id'], features=item['features'],
                requested_features=required['features'], artifacts=records)


def dependency_flags(identity):
    path = build_cache.CACHE_ROOT/identity['path']
    return ['--extern', 'smoltcp=' + str(path), '-L', 'dependency=' + str(path.parent)]


def bridge_module():
    spec = importlib.util.spec_from_file_location('dhcp_shell_bridge_native',
                ROOT/'src/user_runtime/apps/net_cli/bridge_native.py')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def c_sources():
    bridge = bridge_module()
    return [('bridge', bridge.source(), r'NET_CLI_DHCP_BRIDGE_OK cases=([0-9]+) checks=([0-9]+) transport=modeled_only'),
            ('fixed-boundary', fixed_native.native_source(boundary=True), re.escape(fixed_native.BOUNDARY)),
            ('fixed-chain', fixed_native.native_source(), re.escape(fixed_native.CHAIN)),
            ('fixed-udp-only', fixed_native.native_source(restrictions=True),
             re.escape('UDP_ONLY_RESTRICTION_OK cases=16 transport=modeled_only')),
            ('selected-sdk', selected_native.source(), re.escape(ADAPTER_MARKER) +
             r'\r?\nNSS_SELECTED_NATIVE_OK cases=([0-9]+) checks=([0-9]+) transport=modeled_only'),
            ('legacy-nss', legacy_nss.native_source(),
             re.escape('USER_NSS_NATIVE_OK cases=42 transport=modeled_only')),
            ('edns-nss', edns_nss.native_source(), re.escape(edns_nss.MARK)),
            ('http11-chain', http11_native.native_source('chain'), re.escape(http11_native.MARKERS['chain'])),
            ('http11-sdk', http11_native.native_source('sdk'), re.escape(http11_native.MARKERS['sdk'])),
            ('http-worker', http11_native.native_source('worker'), re.escape(http11_native.MARKERS['worker'])),
            ('legacy-sdk', http11_native.native_source('legacy-sdk'),
             r'\r?\n'.join(map(re.escape, (*LEGACY_SDK_LINES, http11_native.MARKERS['legacy-sdk']))))]


def mechanism_cases():
    """Retain original gates and replay each source omission in its owning suite."""
    bridge = bridge_module()
    check(callable(getattr(bridge, 'controls', None)), 'native.control.definitions')
    existing = bridge.controls()
    check([case['name'] for case in existing] == CONTROL_NAMES, 'native.control.definitions')
    allowed = {'src/user_runtime/apps/net_cli/dispatch.c',
               'src/user_runtime/apps/net_cli/dhcp.c',
               'src/user_runtime/apps/net_cli/result.c',
               'src/user_runtime/apps/net_cli/internal.h',
               'src/user_runtime/apps/net_cli/arguments.c',
               'src/user_runtime/apps/net_http/mod.c',
               'src/user_runtime/sdk/net/net.h',
               'src/user_runtime/sdk/net/http/mod.c',
               'src/user_runtime/sdk/net/nss/mod.c',
               'src/user_runtime/sdk/net/nss/selected/mod.c'}
    for case in existing + ROOTDOT_CONTROLS:
        rootdot = case in ROOTDOT_CONTROLS
        keys = {'name', 'file', 'old', 'new', 'assertion'} | ({'suite'} if rootdot else set())
        check(set(case) == keys and re.fullmatch(r'[a-z0-9-]+', case['name'])
              and case['file'] in allowed and case['assertion']
              and case['old'] != case['new'], 'native.control.definitions')
        original = (ROOT/case['file']).read_text(encoding='utf-8')
        check(original.count(case['old']) == 1, 'native.control.unique_anchor')
        overrides = {case['file']: original.replace(case['old'], case['new'], 1)}
        suite = case.get('suite')
        if suite == 'fixed-boundary':
            source = fixed_native.native_source(overrides, boundary=True)
        elif suite == 'fixed-chain':
            source = fixed_native.native_source(overrides)
        elif suite == 'http11-chain':
            source = http11_native.native_source('chain', overrides)
        elif not rootdot and case['file'].startswith('src/user_runtime/sdk/'):
            source = selected_native.source(overrides[case['file']])
        else:
            check(not rootdot or suite == 'bridge', 'native.control.builder')
            source = bridge.source(overrides)
        yield case, source


def control_failure(case):
    suite = case.get('suite')
    if suite == 'fixed-boundary':
        return re.escape(case['assertion']) + r'\r?\n?'
    if suite in ('fixed-chain', 'http11-chain'):
        return r'CLI_NSS_ASSERT ' + re.escape(case['assertion']) + r' line=[0-9]+\r?\n?'
    if not suite and case['file'].startswith('src/user_runtime/sdk/'):
        return (re.escape(ADAPTER_MARKER) + r'\r?\nDHCP_DNS_LOOKUP_FAIL ' +
                re.escape(case['assertion']) + r'\r?\n?')
    return r'CLI_BRIDGE_ASSERT ' + re.escape(case['assertion']) + r' line=[0-9]+\r?\n?'


def c_command(zig, binary):
    return [str(zig), 'cc', '-std=c11', '-Wall', '-Wextra', '-Werror', '-O1',
            '-x', 'c', '-', '-o', str(binary)]


def rust_command(root, binary, flags, *, no_std=False, index=0):
    mode = ['--crate-type=lib'] if no_std else ['--test']
    return ['rustc', '--edition=2021', '--crate-name',
            'dhcp_shell_nss_' + (str(index) if no_std else 'shared'), '-D', 'warnings',
            *mode, *flags, str(root), '-o', str(binary)]


def listed_names(output):
    names = re.findall(r'^(.+): test$', output, re.M)
    check(len(names) == len(set(names)) and names, 'native.identities')
    return sorted(names)


def executed_names(output):
    names = re.findall(r'^test (.+) \.\.\. ok$', output, re.M)
    check(len(names) == len(set(names)) and names, 'native.identities')
    return sorted(names)


def recorded_path(value, artifact):
    """Preserve historical commands while replaying copied evidence on main."""
    root = Path(value['execution_root'])
    check(root.is_absolute() and root == root.resolve(), 'native.execution_root')
    return root/artifact['path']


def native_guard(value):
    check(value['schema'] == SCHEMA + '.native' and value['status'] == 'native_development_passed', 'native.status')
    check(value['source'] == u.snapshot(), 'native.source')
    check(value['contracts'] == contracts(), 'native.contracts')
    check(value['windows_network_changes'] == value['public_connections'] == value['guest_boots'] == 0, 'native.scope')
    check(value['domain_profile'] == DOMAIN_PROFILE
          and value['domain_manifest'] == wire.domain_manifest(DOMAIN_PROFILE), 'native.domain')
    prior = baseline()
    check(value['baseline'] == prior, 'native.baseline')
    dependency = dependency_identity(value['dependency_build'])
    check(value['dependency'] == dependency, 'native.dependency')
    flags = dependency_flags(dependency)
    binary = deref(value['shared']['artifact'])
    original_binary = recorded_path(value, value['shared']['artifact'])
    root = Path(value['execution_root'])
    shared = value['shared']
    check(shared['build']['exit'] == 0 and shared['build']['command'] == rust_command(
          root/'src/network_runtime/harness.rs', original_binary, flags), 'native.shared.command')
    check(shared['list']['exit'] == shared['run']['exit'] == 0
          and shared['list']['command'] == [str(original_binary), '--list']
          and shared['run']['command'] == [str(original_binary), '--test-threads=1'], 'native.shared.command')
    names = executed_names(shared['run']['output'])
    check(names == listed_names(shared['list']['output']) == value['identities']
          and names == prior['identities'], 'native.identities')
    check(re.search(r'^test result: ok\. ' + str(len(names)) + r' passed; 0 failed; 0 ignored; 0 measured; 0 filtered out;',
                    shared['run']['output'], re.M) is not None, 'native.shared.summary')
    check(value['retained_baseline'] == prior['identities']
          and value['added_identities'] == sorted(set(names)-set(prior['identities'])), 'native.identities')
    check(len(value['no_std']) == 3, 'native.no_std.command')
    for index, (stage, name) in enumerate(zip(value['no_std'], NO_STD)):
        deref(stage['artifact'])
        expected = rust_command(root/name, recorded_path(value, stage['artifact']),
                                flags if index < 2 else [], no_std=True, index=index)
        check(stage['build']['exit'] == 0 and stage['build']['command'] == expected, 'native.no_std.command')
    cases = c_sources()
    check(len(value['c_native']) == len(cases), 'native.c.cases')
    zig = value['zig']
    check(set(zig) == {'path', 'sha256'} and digest(Path(zig['path'])) == zig['sha256'], 'native.c.compiler')
    for stage, (name, source, marker) in zip(value['c_native'], cases):
        deref(stage['artifact'])
        original = recorded_path(value, stage['artifact'])
        check(stage['name'] == name and stage['source_sha256'] == text_digest(source), 'native.c.source')
        check(stage['build']['exit'] == 0 and stage['build']['command'] == c_command(zig['path'], original), 'native.c.compile')
        match = re.fullmatch(marker + r'\r?\n?', stage['run']['output'])
        check(stage['run']['exit'] == 0 and stage['run']['command'] == [str(original)] and match is not None, 'native.c.run')
        if name == 'bridge':
            check((int(match[1]), int(match[2])) == BRIDGE_COUNTS, 'native.c.bridge_count')
        if name == 'selected-sdk':
            check((int(match[1]), int(match[2])) == SELECTED_COUNTS, 'native.c.selected_count')
    cases = list(mechanism_cases())
    check(len(value['controls']) == len(cases), 'native.control.count')
    for stage, (case, source) in zip(value['controls'], cases):
        deref(stage['artifact'])
        original = recorded_path(value, stage['artifact'])
        check(stage['mechanism'] == case and stage['source_sha256'] == text_digest(source), 'native.control.source')
        check(stage['build']['exit'] == 0 and stage['build']['command'] == c_command(zig['path'], original), 'native.control.compile')
        failure = control_failure(case)
        check(stage['run']['exit'] == 1 and stage['run']['command'] == [str(original)]
              and re.fullmatch(failure, stage['run']['output']) is not None, 'native.control.failure')
    check(value['clippy']['exit'] == 0 and value['clippy']['command'] == [
          'cargo', 'clippy', '--offline', '--locked', '--all-targets', '--target-dir',
          str(build_cache.CACHE_ROOT/'native'), '--', '-D', 'warnings'], 'native.clippy')
    check(value['diff_check']['exit'] == 0 and value['diff_check']['command'] == [
          'git', '-c', 'core.whitespace=cr-at-eol', 'diff', '--check'], 'native.diff')
    return dict(shared=len(names), retained=len(prior['identities']), added=len(value['added_identities']),
                no_std=3, native_cases=len(value['c_native']), native_controls=len(cases))


def reject_exact(guard, changed, tag, name):
    try:
        guard(changed)
    except AssertionError as error:
        check(str(error) == '[' + tag + ']', 'control.wrong_failure.' + name)
    else:
        raise AssertionError('accepted forged evidence: ' + name)


def native_receipt_controls(value):
    native_guard(value)
    cases = [
        ('unfinished', 'native.status', lambda v: v.update(status='running')),
        ('source', 'native.source', lambda v: v['source'].update(sha256='0'*64)),
        ('contracts', 'native.contracts', lambda v: v['contracts'].update({CONTRACTS[0]: '0'*64})),
        ('public-claim', 'native.scope', lambda v: v.update(public_connections=1)),
        ('test-identity', 'native.identities', lambda v: v['identities'].pop()),
        ('filtered-shared', 'native.shared.command', lambda v: v['shared']['run']['command'].append('dns')),
        ('dependency', 'native.dependency', lambda v: v['dependency'].update(sha256='0'*64)),
        ('native-exit', 'native.c.run', lambda v: v['c_native'][0]['run'].update(exit=1)),
        ('control-compile', 'native.control.compile', lambda v: v['controls'][0]['build'].update(exit=1)),
        ('control-unrelated-error', 'native.control.failure', lambda v: v['controls'][0]['run'].update(output='unrelated failure\n')),
        ('clippy', 'native.clippy', lambda v: v['clippy'].update(exit=1)),
        ('domain-profile', 'native.domain', lambda v: v.update(domain_profile='default')),
        ('domain-manifest', 'native.domain', lambda v: v.update(domain_manifest={})),
        ('legacy-sdk-transcript', 'native.c.run', lambda v: v['c_native'][-1]['run'].update(
            output=v['c_native'][-1]['run']['output'].split('\n', 1)[1])),
    ]
    for name, tag, mutate in cases:
        changed = copy.deepcopy(value)
        mutate(changed)
        reject_exact(native_guard, changed, tag, name)
    check([case[0] for case in cases] == NATIVE_TAMPERS, 'native.control.roster')
    return NATIVE_TAMPERS


def native(args):
    output = args.output_dir.resolve()
    check(output.is_relative_to((ROOT/'target').resolve()) and not output.exists(), 'native.fresh_target')
    check(args.zig.is_file(), 'native.c.compiler')
    before, docs = u.snapshot(), contracts()
    prior, sources, mechanisms = baseline(), c_sources(), list(mechanism_cases())
    check(before == u.snapshot() and docs == contracts(), 'native.source_drift')
    output.mkdir(parents=True)
    n.OUT = output
    env = environment()
    dependency_build = n.run(dependency_command(), env=env, timeout=600)
    identity = dependency_identity(dependency_build)
    flags = dependency_flags(identity)
    binary = output/'shared.exe'
    build = n.run(rust_command(ROOT/'src/network_runtime/harness.rs', binary, flags), env=env, timeout=600)
    listed = n.run([binary, '--list'], env=env)
    ran = n.run([binary, '--test-threads=1'], env=env, timeout=600)
    value = dict(schema=SCHEMA+'.native', status='native_development_passed', source=before, contracts=docs,
                 execution_root=str(ROOT.resolve()), baseline=prior, dependency_build=dependency_build,
                 dependency=identity, shared=dict(build=build, list=listed, run=ran, artifact=ref(binary)),
                 identities=executed_names(ran['output']), no_std=[], c_native=[], controls=[],
                 zig=dict(path=str(args.zig.resolve()), sha256=digest(args.zig)),
                 windows_network_changes=0, public_connections=0, guest_boots=0,
                 domain_profile=DOMAIN_PROFILE, domain_manifest=wire.domain_manifest(DOMAIN_PROFILE))
    value['retained_baseline'] = value['baseline']['identities']
    value['added_identities'] = sorted(set(value['identities'])-set(value['retained_baseline']))
    for index, name in enumerate(NO_STD):
        destination = output/('no-std-'+str(index)+'.rlib')
        result = n.run(rust_command(ROOT/name, destination, flags if index < 2 else [],
                       no_std=True, index=index), env=env, timeout=600)
        value['no_std'].append(dict(build=result, artifact=ref(destination)))
    for name, source, _marker in sources:
        destination = output/(name+'.exe')
        result = n.run(c_command(args.zig.resolve(), destination), source=source, env=env)
        ran = n.run([destination], env=env)
        value['c_native'].append(dict(name=name, source_sha256=text_digest(source), build=result,
                                      run=ran, artifact=ref(destination)))
    for case, source in mechanisms:
        destination = output/('without-'+case['name']+'.exe')
        result = n.run(c_command(args.zig.resolve(), destination), source=source, env=env)
        ran = n.run([destination], expected=1, env=env)
        value['controls'].append(dict(mechanism=case, source_sha256=text_digest(source), build=result,
                                      run=ran, artifact=ref(destination)))
    value['clippy'] = n.run(['cargo', 'clippy', '--offline', '--locked', '--all-targets',
                            '--target-dir', build_cache.CACHE_ROOT/'native', '--', '-D', 'warnings'],
                           env=env, timeout=900)
    value['diff_check'] = n.run(['git', '-c', 'core.whitespace=cr-at-eol', 'diff', '--check'], env=env)
    check(before == u.snapshot() and docs == contracts(), 'native.source_drift')
    value['counts'] = native_guard(value)
    value['receipt_controls'] = native_receipt_controls(value)
    save(output/'native.json', value)
    print('DHCP_SHELL_NSS_NATIVE_OK shared='+str(value['counts']['shared'])+' status=native_development_passed', flush=True)


def replay_command(kind, path, *, root=ROOT, python=sys.executable):
    prefix = ['native', '--verify-receipt'] if kind == 'native' else ['--verify-receipt']
    return [python, '-X', 'utf8', '-B', '-u', str(root/REPLAYS[kind][0]), *prefix, str(path)]


def replay_marker(kind,active=False):
    return REPLAYS[kind][1].replace('boots=6','boots=7') if active and kind=='dhcp' else REPLAYS[kind][1]


def active_stop_baseline():
    """Keep the delivered raw254 milestone distinct from historical test identity."""
    subprocess.run(['git','merge-base','--is-ancestor',STOP_BASE,'HEAD'],cwd=ROOT,check=True)
    blob=subprocess.check_output(['git','show',STOP_BASE+':'+STOP_BASE_RECEIPT],cwd=ROOT)
    prior=json.loads(blob.decode('utf-8'))
    check(hashlib.sha256(blob).hexdigest()==STOP_BASE_SHA256 and prior['schema']=='elara.dhcp-shell-nss-mainline.v3'
          and prior['status']=='milestone_passed' and prior['domain_profile']=='rootdot254'
          and len(prior['source']['entries'])==941 and prior['source']['sha256']==STOP_BASE_SOURCE,'baseline.committed_rootdot254')
    return dict(commit=STOP_BASE,receipt=STOP_BASE_RECEIPT,sha256=STOP_BASE_SHA256,
                schema=prior['schema'],source_files=941,source_sha256=STOP_BASE_SOURCE)


def aggregate_guard(value, *, fresh_replay=False):
    profile=value.get('execution_profile','lease');active=profile=='active-stop'
    check(profile in ('lease','active-stop'),'aggregate.execution_profile')
    check(value['schema'] == (STOP_SCHEMA if active else SCHEMA) and value['status'] == 'milestone_passed' and value['base'] == BASE, 'aggregate.status')
    if active:
        check(value['active_stop_scope']==STOP_SCOPE,'aggregate.active_stop_scope')
        check(value['delivered_baseline']==active_stop_baseline(),'aggregate.delivered_baseline')
    check(value['source'] == u.snapshot(), 'aggregate.source')
    check(value['contracts'] == contracts(), 'aggregate.contracts')
    check(value['domain_profile'] == DOMAIN_PROFILE
          and value['domain_manifest'] == wire.domain_manifest(DOMAIN_PROFILE), 'aggregate.domain')
    check(value['limits'] == LIMITS and value['windows_network_changes'] == 0
          and value['public_connections'] == 0, 'aggregate.scope')
    check(set(value['receipts']) == set(REPLAYS) and set(value['independent_replays']) == set(REPLAYS), 'aggregate.receipts')
    paths = {kind: deref(item) for kind, item in value['receipts'].items()}
    native_value = read(paths['native'])
    counts = native_guard(native_value)
    check(native_value['counts'] == counts and native_value['receipt_controls'] == NATIVE_TAMPERS,
          'aggregate.native_controls')
    counts.update(STOP_GUEST_COUNTS if active else GUEST_COUNTS)
    check(value['counts'] == counts, 'aggregate.counts')
    fixed, dhcp = read(paths['fixed']), read(paths['dhcp'])
    check(fixed['source'] == dhcp['source'] == value['source'], 'aggregate.guest_source')
    check(fixed['domain_profile'] == dhcp['domain_profile'] == DOMAIN_PROFILE
          and fixed['domain_manifest'] == dhcp['domain_manifest']
          == value['domain_manifest'], 'aggregate.guest_domain')
    check(fixed['schema'] == 'elara.dhcp-shell-nss-fixed.v1'
          and fixed['status'] == 'milestone_passed' and fixed['guest_boots'] == 2
          and fixed['successful_guest_boots'] == fixed['necessary_failure_boots'] == 1
          and fixed['host_network_configuration_changes'] is False
          and fixed['public_network_connections'] == 0, 'aggregate.fixed')
    check(dhcp['schema'] == ('elara.dhcp-shell-nss.v2' if active else 'elara.dhcp-shell-nss.v1') and dhcp['status'] == 'milestone_passed'
          and dhcp['guest_boots'] == (7 if active else 6) and dhcp['necessity_guest_control_verified'] is True
          and dhcp['http_profile_necessity_verified'] is True
          and dhcp['host_network_configuration_changes'] is False and dhcp['public_network_connections'] == 0, 'aggregate.dhcp')
    check(dhcp.get('execution_profile','lease')==profile,'aggregate.guest_execution_profile')
    if active:
        check(dhcp['active_user_stop_verified'] is True and dhcp['stop_necessity_verified'] is True
              and dhcp['stop_necessity']['derived']['application_exit']==220
              and dhcp['stop_necessity']['derived']['enabled']==1
              and [g['scenario'] for g in dhcp['groups']]==['t1','t2','nak','expiry']
              and all(g['wire']['execution_profile']=='active-stop' and g['wire']['active_stop']['post_stop_tx']==0
                      for g in dhcp['groups']),'aggregate.active_stop')
    check({name: (item['profile'], item['image_sha256'])
           for name, item in fixed['http_profiles'].items()} ==
          {name: (item['profile'], item['image_sha256'])
           for name, item in dhcp['http_profiles'].items()}, 'aggregate.http_profiles')
    for kind, path in paths.items():
        result = value['independent_replays'][kind]
        historical_root = Path(value['execution_root'])
        check(historical_root.is_absolute() and historical_root == historical_root.resolve(), 'aggregate.execution_root')
        historical = replay_command(kind, historical_root/value['receipts'][kind]['path'],
                                    root=historical_root, python=value['python'])
        check(result['exit'] == 0 and result['command'] == historical
              and replay_marker(kind,active) in result['output'], 'aggregate.replay')
        if fresh_replay:
            actual = n.run(replay_command(kind, path), env=environment(), timeout=1800)
            check(replay_marker(kind,active) in actual['output'], 'aggregate.fresh_replay')
    return True


def aggregate_controls(value):
    aggregate_guard(value)
    cases = [
        ('unfinished', 'aggregate.status', lambda v: v.update(status='native_development_passed')),
        ('source', 'aggregate.source', lambda v: v['source'].update(sha256='0'*64)),
        ('contract', 'aggregate.contracts', lambda v: v['contracts'].update({CONTRACTS[0]:'0'*64})),
        ('host-configuration', 'aggregate.scope', lambda v: v.update(windows_network_changes=1)),
        ('false-public', 'aggregate.scope', lambda v: v.update(public_connections=1)),
        ('false-tls', 'aggregate.scope', lambda v: v['limits'].remove('TLS/HTTPS')),
        ('boot-count', 'aggregate.counts', lambda v: v['counts'].update(total_guest_boots=6)),
        ('receipt-sha', 'artifact.digest', lambda v: v['receipts']['dhcp'].update(sha256='0'*64)),
        ('failed-replay', 'aggregate.replay', lambda v: v['independent_replays']['fixed'].update(exit=1)),
        ('unrelated-replay', 'aggregate.replay', lambda v: v['independent_replays']['dhcp'].update(output='unrelated success')),
        ('domain-profile', 'aggregate.domain', lambda v: v.update(domain_profile='default')),
        ('domain-manifest', 'aggregate.domain', lambda v: v.update(domain_manifest={})),
    ]
    if value.get('execution_profile')=='active-stop':
        cases.extend([('execution-profile','aggregate.execution_profile',lambda v:v.update(execution_profile='wrong')),
                      ('false-inflight-tcp','aggregate.active_stop_scope',lambda v:v['active_stop_scope'].update(inflight_tcp_revocation_verified=True)),
                      ('delivered-baseline-commit','aggregate.delivered_baseline',lambda v:v['delivered_baseline'].update(commit=BASE)),
                      ('delivered-baseline-receipt','aggregate.delivered_baseline',lambda v:v['delivered_baseline'].update(sha256='0'*64)),
                      ('delivered-baseline-source','aggregate.delivered_baseline',lambda v:v['delivered_baseline'].update(source_sha256='0'*64))])
    for name, tag, mutate in cases:
        changed = copy.deepcopy(value)
        mutate(changed)
        reject_exact(aggregate_guard, changed, tag, name)
    return [case[0] for case in cases]


def aggregate(args):
    active=args.execution_profile=='active-stop'
    source, docs = u.snapshot(), contracts()
    paths = {kind: getattr(args, kind+'_receipt').resolve() for kind in REPLAYS}
    references = {kind: ref(path) for kind, path in paths.items()}
    counts = native_guard(read(paths['native']))
    counts.update(STOP_GUEST_COUNTS if active else GUEST_COUNTS)
    replays = {}
    for kind, path in paths.items():
        replays[kind] = n.run(replay_command(kind, path), env=environment(), timeout=1800)
        check(replay_marker(kind,active) in replays[kind]['output'], 'aggregate.fresh_replay')
    value = dict(schema=STOP_SCHEMA if active else SCHEMA, status='milestone_passed', base=BASE, source=source, contracts=docs,
                 limits=LIMITS, windows_network_changes=0, public_connections=0, counts=counts,
                 execution_root=str(ROOT.resolve()), python=sys.executable,
                 receipts=references, independent_replays=replays, domain_profile=DOMAIN_PROFILE,
                 domain_manifest=wire.domain_manifest(DOMAIN_PROFILE))
    if active:value.update(execution_profile='active-stop',active_stop_scope=copy.deepcopy(STOP_SCOPE),delivered_baseline=active_stop_baseline())
    aggregate_guard(value)
    value['receipt_controls'] = aggregate_controls(value)
    destination = args.write_receipt.resolve()
    check(destination.is_relative_to((ROOT/'target').resolve()) or destination.parent == (ROOT/'docs').resolve(),
          'aggregate.destination')
    save(destination, value)
    print('DHCP_SHELL_NSS_MAINLINE_OK shared='+str(counts['shared'])+' guest_boots='+str(counts['total_guest_boots'])+' status=milestone_passed', flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    modes = parser.add_subparsers(dest='mode', required=True)
    model = modes.add_parser('native', help='build native evidence, or independently replay it')
    model.add_argument('--output-dir', type=Path)
    model.add_argument('--verify-receipt', type=Path)
    model.add_argument('--zig', type=Path, default=Path(
        'D:/develop/workspace/rust_workspace/elara_os/target/platform-tools/zig-x86_64-windows-0.14.1/zig.exe'))
    join = modes.add_parser('aggregate', help='join actual same-source native and guest receipts')
    join.add_argument('--execution-profile',choices=('lease','active-stop'),default='lease')
    for kind in REPLAYS:
        join.add_argument('--'+kind+'-receipt', type=Path, required=True)
    join.add_argument('--write-receipt', type=Path, required=True)
    verify = modes.add_parser('verify', help='read-only formal replay; never starts a new VM')
    verify.add_argument('--verify-receipt', type=Path, required=True)
    args = parser.parse_args()
    if args.mode == 'native':
        if args.verify_receipt:
            check(args.output_dir is None, 'native.read_only')
            value = read(args.verify_receipt)
            counts = native_guard(value)
            check(value['counts'] == counts and value['receipt_controls'] == native_receipt_controls(value),
                  'native.receipt_controls')
            print('DHCP_SHELL_NSS_NATIVE_OK shared='+str(counts['shared'])+' status=native_development_passed fresh_boots=0', flush=True)
        else:
            check(args.output_dir is not None, 'native.output_required')
            native(args)
    elif args.mode == 'aggregate':
        aggregate(args)
    else:
        value = read(args.verify_receipt)
        aggregate_guard(value, fresh_replay=True)
        check(value['receipt_controls'] == aggregate_controls(value), 'aggregate.receipt_controls')
        print('DHCP_SHELL_NSS_MAINLINE_RECEIPT_OK guest_boots='+str(value['counts']['total_guest_boots'])+' fresh_boots=0 status=milestone_passed', flush=True)


if __name__ == '__main__':
    main()
