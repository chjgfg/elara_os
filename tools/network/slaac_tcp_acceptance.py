"""Exact autonomous TCP epochs on three persistent CIDRs and original buffers.

Only compilers, Git reads and in-process test executables run. No QEMU, host
network sockets, interface changes, registry changes or service operations.
"""
from __future__ import annotations
import argparse
from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys

sys.dont_write_bytecode = True
import acceptance as core
import nic_acceptance as runner
import ra_acceptance as ra
import rs_acceptance as rs
import slaac_candidate_acceptance as candidate
import slaac_udp_acceptance as udp

ROOT = core.ROOT
OUT = ROOT/'target/network-slaac-tcp'
TEST = 'network::tcp::ipv6::slaac_tests::'
BASELINE = '45f71e70eb6dd5e10eef03ab6542af4465fc9f8d'


def cases():
    epoch = TEST+'exact_address_epoch_revokes_all_capabilities_before_poll_and_equal_bytes_cannot_resurrect_them'
    wire = TEST+'revoked_autonomous_wire_owner_never_blocks_ipv4_sibling_or_becomes_transport_control'
    listener = TEST+'autonomous_shared_listener_preserves_real_completion_fifo_binary_buffers_and_ipv4_on_revocation'
    simultaneous = TEST+'ipv4_static6_and_slaac6_transfer_concurrently_with_real_retransmission_and_fin_on_three_persistent_addresses'
    return [
        ('exact-epoch', 'tcp/mod.rs', 'if let Some(address) = entry.ipv6_address {',
         'if let Some(address) = entry.ipv6_address.filter(|_| false) {', epoch,
         'revocation immediately denies old TCP state'),
        ('retire-before-maintenance', 'tcp/mod.rs', 'let address_closed = self.retire_invalid_ipv6(network)?;',
         'let address_closed = if work_limit == usize::MAX { self.retire_invalid_ipv6(network)? } else { 0 };',
         epoch, 'invalid TCP descriptor retires before maintenance even at zero work'),
        ('persistent-autonomous-cidr', 'tcp/ipv6/mod.rs', 'desired[1] = Some(IpCidr::new(IpAddress::Ipv6(ip.0.into()), prefix));',
         'desired[1] = if ip.0[0] == 0 { Some(IpCidr::new(IpAddress::Ipv6(ip.0.into()), prefix)) } else { None };',
         simultaneous, 'three persistent source identities must establish together'),
        ('preserve-ipv4-cidr', 'tcp/ipv6/mod.rs', 'addresses.retain(|cidr| matches!(cidr, IpCidr::Ipv4(_)));',
         'addresses.retain(|cidr| matches!(cidr, IpCidr::Ipv4(_)) && false);', simultaneous,
         'three persistent source identities must establish together'),
        ('relisten-exact-binding', 'tcp/mod.rs', 'entry.ipv6_address.ok_or(Failure::InvalidConfig)?,',
         'network.tcp_static_address6(self.lease)?,',
         TEST+'valid_relisten_keeps_the_exact_binding_and_explicit_ipv4_reuse_keeps_the_original_buffers',
         'relisten preserves the original exact IPv6 source'),
        ('preferred-new-binding', 'engine/ipv6_tcp/mod.rs',
         'if preferred && address.slot() == AddressSlot6::Autonomous {',
         'if preferred && address.slot() == AddressSlot6::Autonomous && false {',
         TEST+'deprecated_address_keeps_existing_tcp_but_cannot_create_new_connections_or_listeners',
         'deprecated source cannot bind a new TCP listener'),
        ('clock-before-source', 'engine/ipv6_tcp/mod.rs',
         'self.time(now)?;\n        match self.data_address6(at, ip.source) {',
         'self.time(self.now)?;\n        match self.data_address6(at, ip.source) {',
         TEST+'final_core_tcp_handoff_advances_clock_before_validating_autonomous_source',
         'expired TCP source is denied after the requested clock advance'),
        ('wire-independent-sibling', 'tcp/channels/wire/mod.rs',
         'let entry = self.transport.identity_entry(network, id)?;',
         'let entry = self.transport.entry(network, id)?;', wire,
         'invalid autonomous sibling cannot poison a valid IPv4 wire owner'),
        ('wire-revoked-control', 'tcp/channels/wire/mod.rs', 'if revoked_match {',
         'if revoked_match && false {', wire, 'revoked exact wire tuple cannot escape as transport control'),
        ('wire-retired-owner', 'tcp/channels/wire/mod.rs', 'if entry.peer == Some(peer)\n',
         'if entry.peer == Some(peer) && false\n', wire,
         'retired but unreleased autonomous tuple still cannot become transport control'),
        ('listener-epoch', 'tcp/channels/listeners/mod.rs', 'if let Some(address) = listener.ipv6_address {',
         'if let Some(address) = listener.ipv6_address.filter(|_| false) {', listener,
         'revocation immediately invalidates autonomous listener authority'),
        ('listener-retirement', 'tcp/channels/listeners/mod.rs', 'if self.listener_binding(network, at).is_err() {',
         'if self.listener_binding(network, at).is_err() && false {', listener,
         'revoked listener closes unaccepted children before further listener polling'),
        ('listener-completion-fifo', 'tcp/channels/listeners/mod.rs', '.min_by_key(|(sequence, _, _)| *sequence);',
         '.max_by_key(|(sequence, _, _)| *sequence);', listener,
         'autonomous accept FIFO follows real wire completion rather than storage slot'),
    ]


def controls(flags):
    originals = {p.relative_to(core.SOURCE).as_posix(): p.read_text(encoding='utf-8')
                 for p in core.SOURCE.rglob('*.rs')}
    results = []
    for name, file, old, new, guard, message in cases():
        sources = dict(originals)
        runner.require(sources[file].count(old) == 1, 'single exact TCP authority: '+name)
        sources[file] = sources[file].replace(old, new, 1)
        source = core.inline_source(sources)
        output = OUT/'controls'/name
        output.mkdir(parents=True, exist_ok=True)
        binary = output/'tests.exe'
        built = runner.run(['rustc', '--edition=2021', '--test', '--crate-name', 'elara_slaac_tcp_control',
                            '-D', 'warnings', *flags, '-', '-o', binary],
                           source=source, env=runner.environment(), timeout=300)
        tested = runner.run([binary, guard, '--exact', '--nocapture'], expected=101,
                            env=runner.environment(), timeout=30)
        out = tested['output']
        runner.require(built['exit'] == 0 and tested['exit'] == 101 and message in out
                       and 'panicked at ' in out and f'test {guard} ... FAILED' in out
                       and '0 passed; 1 failed' in out,
                       'compiled TCP counterexample reaches designated business assertion: '+name)
        results.append(dict(name=name, file='src/network/'+file, guard=guard, build=built, test=tested,
                            mutated_source_sha256=hashlib.sha256(source.encode()).hexdigest()))
        print('SLAAC_TCP_CONTROL_OK', name, flush=True)
    return results


def resource_probe(network, flags, output):
    source = r'''
use elara_network::network::{Network,tcp::{Service,SocketStorage,channels::Pool,CONNECTIONS},ipv6::addressing::AddressId6};
use smoltcp::{config::IFACE_MAX_ADDR_COUNT,iface::Interface,wire::IpCidr};
use std::println;
fn main() {
    println!("ADDR_CAP={} CIDR_BYTES={} IFACE_BYTES={} SOCKET_STORAGE_BYTES={} SERVICE_BYTES={} POOL_BYTES={} NETWORK_BYTES={} FOUR_SOCKETS={} ADDRESS_ID_BYTES={}",
        IFACE_MAX_ADDR_COUNT,core::mem::size_of::<IpCidr>(),core::mem::size_of::<Interface>(),core::mem::size_of::<SocketStorage<'static>>(),
        core::mem::size_of::<Service<'static>>(),core::mem::size_of::<Pool<'static>>(),core::mem::size_of::<Network>(),CONNECTIONS,core::mem::size_of::<AddressId6>());
}
'''
    built = runner.run(['rustc', '--edition=2021', '--crate-name', 'elara_slaac_tcp_resources', '-D', 'warnings',
                        '--extern', 'elara_network='+str(network), *flags, '-', '-o', output],
                       source=source, env=runner.environment(), timeout=300)
    ran = runner.run([output], env=runner.environment(), timeout=30)
    values = {name: int(value) for name, value in re.findall(r'([A-Z_]+)=(\d+)', ran['output'])}
    runner.require(len(values) == 9, 'nine actual fixed resource measurements')
    return dict(build=built, run=ran, bytes=values)


def baseline_protocol():
    """Rebuild the pinned baseline dependency without a previous worktree."""
    project = OUT/'resource-baseline'
    (project/'src').mkdir(parents=True, exist_ok=True)
    authorities = {}
    for name in ['Cargo.toml', 'Cargo.lock']:
        data = subprocess.check_output(['git', 'show', BASELINE+':'+name], cwd=ROOT)
        (project/name).write_bytes(data)
        authorities[name] = hashlib.sha256(data).hexdigest()
    (project/'src/lib.rs').write_bytes(b'#![no_std]\npub use smoltcp;\n')
    (project/'src/main.rs').write_bytes(b'fn main() {}\n')
    built = runner.run(['cargo', 'build', '--offline', '--locked', '--lib',
                        '--manifest-path', project/'Cargo.toml', '--message-format=json',
                        '--target-dir', 'target/network-ra-cargo'],
                       env=runner.environment(), timeout=600)
    artifacts = [json.loads(line) for line in built['output'].splitlines() if line.startswith('{')]
    protocol = [item for item in artifacts if item.get('reason') == 'compiler-artifact'
                and item.get('target', {}).get('name') == 'smoltcp']
    runner.require(len(protocol) == 1, 'one rebuilt official baseline protocol artifact')
    item = protocol[0]
    runner.require(item['package_id'].endswith('#smoltcp@0.14.0')
                   and not set(item['features']).intersection({
                       'alloc', 'std', 'default', 'phy-raw_socket', 'phy-tuntap_interface',
                       'iface-max-addr-count-3'}), 'pinned baseline protocol without host features')
    libraries = [Path(name) for name in item['filenames'] if name.endswith('.rlib')]
    runner.require(len(libraries) == 1 and libraries[0].is_file(),
                   'one real rebuilt baseline protocol library')
    return libraries[0], dict(authorities=authorities, build=built, features=item['features'])


def resources(flags, library):
    # Compare identical integrated sources. Historical sources lack subsequent
    # DHCP/lifecycle state and cannot isolate the cost of the official third CIDR.
    sources = {path.relative_to(core.SOURCE).as_posix(): path.read_text(encoding='utf-8')
               for path in core.SOURCE.rglob('*.rs')}
    # This memory-only variant must pass its own exact cap-2 compile-time gate;
    # the production cap-3 assertion stays unchanged on disk. No state, queue,
    # buffer or executable branch differs between the resource measurements.
    production_guard = 'const _: () = assert!(smoltcp::config::IFACE_MAX_ADDR_COUNT == IP_ADDRESS_SLOTS);'
    baseline_guard = 'const _: () = assert!(smoltcp::config::IFACE_MAX_ADDR_COUNT == 2);'
    runner.require(sources['tcp/mod.rs'].count(production_guard) == 1,
                   'one explicit production capacity compile-time authority')
    sources['tcp/mod.rs'] = sources['tcp/mod.rs'].replace(production_guard, baseline_guard, 1)
    baseline = core.inline_source(sources)
    old_protocol, protocol_build = baseline_protocol()
    old_flags = ['--extern', 'smoltcp='+str(old_protocol), '-L', 'dependency='+str(old_protocol.parent)]
    old_library = OUT/'libelara_network_before.rlib'
    before_build = runner.run(['rustc', '--edition=2021', '--crate-type=lib', '--crate-name', 'elara_network',
                               '-D', 'warnings', *old_flags, '-', '-o', old_library], source=baseline,
                              env=runner.environment(), timeout=300)
    before = resource_probe(old_library, old_flags, OUT/'resource-before-rebuilt.exe')
    after = resource_probe(library, flags, OUT/'resource-after.exe')
    runner.require(before['bytes']['ADDR_CAP'] == 2 and after['bytes']['ADDR_CAP'] == 3,
                   'official exact address capacity change from two to three')
    delta = {name: after['bytes'][name]-value for name, value in before['bytes'].items()}
    runner.require(all(delta[name] == 0 for name in
                       ['SOCKET_STORAGE_BYTES', 'NETWORK_BYTES', 'FOUR_SOCKETS', 'CIDR_BYTES', 'ADDRESS_ID_BYTES'])
                   and after['bytes']['FOUR_SOCKETS'] == 4, 'original socket storage Network and four-socket bounds')
    guard = TEST+'ipv4_static6_and_slaac6_transfer_concurrently_with_real_retransmission_and_fin_on_three_persistent_addresses'
    control_binary = OUT/'official-cap2-tests.exe'
    control_build = runner.run(['rustc', '--edition=2021', '--test', '--crate-name', 'elara_cap2_control',
                                '-D', 'warnings', *old_flags, '-', '-o', control_binary],
                               source=baseline, env=runner.environment(), timeout=300)
    control_test = runner.run([control_binary, guard, '--exact', '--nocapture'], expected=101,
                              env=runner.environment(), timeout=60)
    runner.require('Capacity' in control_test['output'] and 'panicked at ' in control_test['output']
                   and f'test {guard} ... FAILED' in control_test['output']
                   and '0 passed; 1 failed' in control_test['output'],
                   'official cap-2 builds but cannot carry all three real source identities')
    return dict(baseline_manifest_commit=BASELINE,
                comparison='same integrated state and executable branches; exact capacity compile guard is the only source substitution',
                compile_guard_substitution=dict(production=production_guard, baseline=baseline_guard),
                compared_source_sha256=hashlib.sha256(baseline.encode()).hexdigest(),
                baseline_protocol_sha256=hashlib.sha256(old_protocol.read_bytes()).hexdigest(),
                baseline_protocol_build=protocol_build,
                baseline_build=before_build, before=before, after=after, fixed_delta=delta,
                capacity_control=dict(guard=guard, build=control_build, test=control_test))


def baremetal():
    env = runner.environment()
    env['RUSTFLAGS'] = ('-D warnings -C relocation-model=static -C code-model=small -C no-redzone=yes '
                        '-C link-arg=--build-id=none -C link-arg=-T'+(ROOT/'src/memory/baremetal/link.ld').as_posix())
    results = {}
    for name, manifest, features in [
        ('device', 'src/device/baremetal/network/Cargo.toml', []),
        ('user', 'src/user_runtime/baremetal/Cargo.toml', ['network-listener6-probe']),
    ]:
        if name == 'user':
            app = ROOT/'src/user_runtime/apps'
            app_env = dict(env, RUSTFLAGS='-D warnings -C relocation-model=static -C no-redzone=yes '
                           '-C link-arg=--build-id=none -C link-arg=-T'+(app/'link.ld').as_posix())
            app_common = ['--offline', '--locked', '--release', '--target', 'x86_64-unknown-none',
                          '--manifest-path', app/'Cargo.toml', '--target-dir', OUT/'baremetal/app']
            results['user_fixture'] = dict(
                build=runner.run(['cargo', 'build', *app_common], env=app_env, timeout=600),
                clippy=runner.run(['cargo', 'clippy', *app_common, '--', '-D', 'warnings'], env=app_env, timeout=600))
            env['ELARA_USER_ELF'] = str(OUT/'baremetal/app/x86_64-unknown-none/release/elara-user-fixture')
        common = ['--offline', '--locked', '--release', '--target', 'x86_64-unknown-none',
                  '--manifest-path', ROOT/manifest, '--target-dir', OUT/'baremetal'/name]
        if features:
            common += ['--features', ','.join(features)]
        built = runner.run(['cargo', 'build', *common], env=env, timeout=600)
        lint = runner.run(['cargo', 'clippy', *common, '--', '-D', 'warnings'], env=env, timeout=600)
        binary = OUT/'baremetal'/name/'x86_64-unknown-none/release'/('elara-network-kernel' if name == 'device' else 'elara-user-kernel')
        raw = binary.read_bytes()
        runner.require(raw[:4] == b'\x7fELF' and raw[4] == 2 and int.from_bytes(raw[18:20], 'little') == 62,
                       'linked actual x86_64 baremetal ELF: '+name)
        results[name] = dict(build=built, clippy=lint, features=features, binary_sha256=hashlib.sha256(raw).hexdigest(), binary_bytes=len(raw))
    return results


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--receipt', type=Path, default=Path('target/network-slaac-tcp/acceptance.json'))
    args = parser.parse_args()
    path = (ROOT/args.receipt).resolve()
    runner.require(path.is_relative_to(ROOT.resolve()) and not path.exists(), 'new local TCP receipt only')
    OUT.mkdir(parents=True, exist_ok=True)
    # Strict baremetal builds also consume the device/user fixtures, SDK and
    # build helpers. Freeze their real inputs as well as the network core.
    suffixes = {'.rs', '.S', '.ld', '.c', '.h', '.toml', '.lock', '.py'}
    paths = sorted({ROOT/'Cargo.toml', ROOT/'Cargo.lock'} | {
        p for directory in ['src', 'tests', 'tools']
        for p in (ROOT/directory).rglob('*')
        if p.is_file() and p.suffix in suffixes})
    snapshot = lambda: {p.relative_to(ROOT).as_posix(): hashlib.sha256(p.read_bytes()).hexdigest() for p in paths}
    before = snapshot()
    # Fail on feature-specific integration errors before the expensive
    # independent mechanism controls; no successful stage is skipped.
    bare = baremetal()
    dependency, flags = ra.protocol()
    artifacts = [json.loads(line) for line in dependency['output'].splitlines() if line.startswith('{')]
    protocol = [item for item in artifacts if item.get('reason') == 'compiler-artifact' and item.get('target',{}).get('name') == 'smoltcp']
    runner.require(len(protocol) == 1 and 'iface-max-addr-count-3' in protocol[0]['features'], 'official cap-3 feature in actual protocol artifact')
    library = OUT/'libelara_network.rlib'
    no_std = runner.run(['rustc', '--edition=2021', '--crate-type=lib', '--crate-name', 'elara_network',
                         '-D', 'warnings', *flags, core.SOURCE/'standalone.rs', '-o', library],
                        env=runner.environment(), timeout=300)
    binary = OUT/'network-tests.exe'
    built = runner.run(['rustc', '--edition=2021', '--test', '--crate-name', 'elara_network',
                        '-D', 'warnings', *flags, core.SOURCE/'standalone.rs', '-o', binary], env=runner.environment(), timeout=300)
    tested = runner.run([binary, '--test-threads=1'], env=runner.environment(), timeout=300)
    identities = re.findall(r'^test (network::\S+) \.\.\. ok$', tested['output'], re.M)
    own = [name for name in identities if name.startswith(TEST)]
    runner.require(len(own) == 12 and len(identities) == len(set(identities)), 'twelve new actual TCP tests and unique full network identities')
    measured = resources(flags, library)
    udp.OUT, candidate.OUT, ra.OUT, rs.OUT = [OUT/(name+'-regression') for name in ['udp', 'candidate', 'ra', 'rs']]
    with ThreadPoolExecutor(max_workers=4) as pool:
        jobs = [pool.submit(check, flags) for check in [controls, udp.controls, candidate.controls, ra.controls, rs.controls]]
        negative, udp_negative, candidate_negative, ra_negative, rs_negative = [job.result() for job in jobs]
    lint = runner.run(['cargo', 'clippy', '--offline', '--locked', '--all-targets', '--target-dir',
                       'target/network-ra-clippy', '--', '-D', 'warnings'], env=runner.environment(), timeout=900)
    runner.require(snapshot() == before, 'all TCP and regression source authority unchanged during acceptance')
    value = dict(schema='elara.network-slaac-tcp.v1', status='bounded_core_tcp_data_plane_passed', source=before,
                 dependency=dependency, no_std=no_std, build=built, tests=tested, test_identities=identities,
                 tcp_test_identities=own, negative_controls=negative, udp_regression_controls=udp_negative,
                 candidate_regression_controls=candidate_negative, ra_regression_controls=ra_negative, rs_regression_controls=rs_negative,
                 counterexample_workers=4, resources=measured, baremetal_strict_builds=bare, all_targets_clippy=lint,
                 scope='original Service and Pool: IPv4/static6/explicit caller-IID autonomous6 persist together; real ND, handshake, loss/retransmission, deprecated valid binary transfers, FIN, bounded completion FIFO, exact epoch revocation and original caller-buffer reuse',
                 limits=dict(ip_cidr_slots=3, ipv6_slots=2, autonomous_slots=1, tcp_connections=4, packet_queue_depth=4,
                             max_caller_buffer_bytes=65535, additional_packet_queues=0, additional_socket_buffers=0),
                 not_verified=['autonomous address Ring3 ABI, NIC execution or public IPv6', 'multiple autonomous addresses or full RFC 6724 source selection',
                               'full NUD, SEND, SLAAC privacy or trusted IID/ISN entropy'],
                 host_network_configuration_changes=0, host_network_socket_operations=0, qemu_operations=0)
    with path.open('x', encoding='utf-8', newline='\n') as handle:
        json.dump(value, handle, ensure_ascii=False, indent=2)
        handle.write('\n')
    runner.require(json.loads(path.read_text(encoding='utf-8')) == value, 'complete TCP receipt JSON roundtrip')
    print('NETWORK_SLAAC_TCP_OK', 'tests='+str(len(identities)), 'tcp='+str(len(own)),
          'controls='+str(sum(map(len,[negative,udp_negative,candidate_negative,ra_negative,rs_negative]))),
          'baremetal=2', 'host_network_operations=0', flush=True)


if __name__ == '__main__':
    main()
