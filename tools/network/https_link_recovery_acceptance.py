"""Formal producer for real Ring3 DHCP link-down/link-up HTTPS recovery.

All Ethernet and QMP traffic is confined to loopback fixtures. No public HTTPS
or production-time claim is made by this acceptance.
"""
from __future__ import annotations
import hashlib
import json
from pathlib import Path
import subprocess
import sys
sys.dont_write_bytecode = True
import https_lifecycle as lifecycle
import https_link_recovery as producer
import tls_provider as provider

ROOT = provider.ROOT
require = provider.require


def sha(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def save(path: Path, value: dict) -> None:
    with path.open('x', encoding='utf-8', newline='\n') as handle:
        json.dump(value, handle, ensure_ascii=False, indent=2)
        handle.write('\n')
        handle.flush()
    require(json.loads(path.read_text(encoding='utf-8')) == value, 'formal JSON round trip')


def run(out: Path) -> None:
    out = out.resolve()
    require(out.is_relative_to((ROOT / 'target').resolve()) and not out.exists(),
            'fresh formal output under target')
    rust = [
        'src/network/dhcp/mod.rs', 'src/network/dhcp/tests.rs',
        'src/network/engine.rs', 'src/network/engine/dhcp/mod.rs',
        'src/network_runtime/sockets/dhcp_control/mod.rs',
        'src/network_runtime/sockets/dhcp_control/tests.rs',
        'src/network_runtime/sockets/diagnostic/mod.rs',
        'src/network_runtime/sockets/diagnostic/dns_tests.rs',
        'src/network_runtime/sockets/dns_publication/tests.rs',
        'src/network_runtime/sockets/dns_query/mod.rs',
        'src/network_runtime/sockets/dns_query/tests.rs',
        'src/network_runtime/sockets/mod.rs',
        'src/user_runtime/baremetal/external/mod.rs',
    ]
    formatting = subprocess.run(['rustfmt', '--check', '--edition=2021',
        '--config', 'skip_children=true,reorder_modules=false',
        *[str(ROOT / name) for name in rust]], cwd=ROOT, check=True)
    execution_source = lifecycle.source()
    tool_paths = [
        ROOT / 'tools/network/build_cache.py',
        ROOT / 'tools/network/compiler_memory.py',
        ROOT / 'tools/network/config_acceptance.py',
        ROOT / 'tools/network/config_ring3_wire.py',
        ROOT / 'tools/network/dhcp_control_acceptance.py',
        ROOT / 'tools/network/dns_query_acceptance.py',
        ROOT / 'tools/network/https_dhcp_fixture.py',
        ROOT / 'tools/network/https_helper.py',
        ROOT / 'tools/network/https_lifecycle.py',
        ROOT / 'tools/network/https_link_recovery.py',
        ROOT / 'tools/network/https_link_recovery_acceptance.py',
        ROOT / 'tools/network/https_link_recovery_verify.py',
        ROOT / 'tools/network/https_public_acceptance.py',
        ROOT / 'tools/network/https_recovery.py',
        ROOT / 'tools/network/https_shell.py',
        ROOT / 'tools/network/netd_renewal_wire.py',
        ROOT / 'tools/network/net_service_acceptance.py',
        ROOT / 'tools/network/shell_acceptance.py',
        ROOT / 'tools/network/tls_provider.py',
        ROOT / 'tools/network/tls_provider_acceptance.py',
        ROOT / 'tools/network/user_dns_pipeline_ring3_acceptance.py',
    ]
    tools = {path.relative_to(ROOT).as_posix(): sha(path) for path in tool_paths}
    producer.run(out)
    save(out / 'formatting.json', dict(exit_code=formatting.returncode, files=rust))
    require(lifecycle.source() == execution_source, 'runtime source stayed frozen through QEMU')
    completed = subprocess.run([sys.executable, '-B', '-u',
        str(ROOT / 'tools/network/net_service_acceptance.py'),
        '--out-dir', str(out / 'netd-controls')], cwd=ROOT)
    require(completed.returncode == 0, 'netd policy, SDK and supervision controls')
    dns_runner = ROOT / 'tools/network/dns_query_acceptance.py'
    dns_out = out / 'dns-query'
    dns_relative = dns_out.relative_to(ROOT).as_posix()
    print('RUN formal shared DNS/Rust/SDK controls', flush=True)
    completed = subprocess.run([sys.executable, str(dns_runner), '--out-dir', dns_relative,
        '--cargo-target-dir', str(ROOT / 'target/network-guest-build-cache/rust')], cwd=ROOT)
    require(completed.returncode == 0, 'formal DNS query and SDK controls')
    dns_receipt = dns_out / 'dns-query-acceptance.json'
    completed = subprocess.run([sys.executable, str(dns_runner), '--verify-receipt',
        str(dns_receipt)], cwd=ROOT)
    require(completed.returncode == 0, 'independent DNS query receipt replay')
    require(lifecycle.source() == execution_source, 'runtime source stayed frozen through DNS controls')
    development = json.loads((out / 'development.json').read_text(encoding='utf-8'))
    result = development['result']
    require(result == dict(exit_code=33, private_https=2, dora_transactions=2,
        initial_ipv4='10.0.2.15', recovered_ipv4='10.0.2.15',
        initial_dns='10.0.2.3', recovered_dns='10.0.2.3', fixture_time=True,
        production_time=False, public_https=False, lease_persistence_verified=False,
        link_recovery_verified=True, windows_network_configuration_changes=0),
        'exact private link recovery result')
    source = json.loads((out / 'source.json').read_text(encoding='utf-8'))
    require(source == execution_source, 'exact execution source manifest')
    frozen = out / 'frozen'
    for relative, digest in source.items():
        original = ROOT / relative
        saved = frozen / relative
        require(original.is_file() and sha(original) == digest, 'live frozen source ' + relative)
        saved.parent.mkdir(parents=True, exist_ok=True)
        saved.write_bytes(original.read_bytes())
        require(sha(saved) == digest, 'copied frozen source ' + relative)
    for relative, digest in tools.items():
        original = ROOT / relative
        saved = frozen / relative
        require(original.is_file() and sha(original) == digest, 'live formal tool ' + relative)
        saved.parent.mkdir(parents=True, exist_ok=True)
        saved.write_bytes(original.read_bytes())
        require(sha(saved) == digest, 'copied formal tool ' + relative)
    files = {path.relative_to(out).as_posix():
             dict(bytes=path.stat().st_size, sha256=sha(path))
             for path in sorted(out.rglob('*'))
             if path.is_file() and path.name != 'formal.json'}
    full = dict(
        schema='elara.https-link-recovery.v1',
        status='formal_results_complete_pending_independent_verification',
        source=source, tools=tools, files=files, result=result,
        private_ring3_https=2, fresh_dhcp_dora=2, qmp_link_transitions=2,
        public_https=False, production_time=False, lease_persistence_verified=False,
        windows_network_configuration_changes=0, complete_p3=False)
    save(out / 'formal.json', full)
    print('HTTPS_LINK_RECOVERY_FORMAL_RESULTS_OK private_https=2 fresh_dora=2 '
          'public_https=false windows_network_configuration_changes=0', flush=True)


if __name__ == '__main__':
    import argparse
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--out-dir', type=Path, required=True)
    run((ROOT / parser.parse_args().out_dir).resolve())
