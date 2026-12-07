"""Frozen pure FIN+ACK TCP6 reader charging; original Runtime and private NIC.

Stages preserve Windows networking and use only the existing D: build cache.
Verification replays exact recorded artifacts without compiling or booting VMs.
"""
from __future__ import annotations
import argparse
from concurrent.futures import ThreadPoolExecutor
import copy
import hashlib
import io
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import zipfile

sys.dont_write_bytecode = True
import build_cache
import tcp6_rx_mainline as base
import cli_dns_entropy_mainline as dns
import tcp6_fin_wire as oracle

ROOT, n, s = base.ROOT, base.n, base.s
rx, old6, closure, native_base = base.rx, base.old6, base.closure, base.native_base
previous = dns.previous
read, save, sha, require = base.read, base.save, base.sha, base.check
check, ref, owned, environment = require, base.ref, base.owned, base.environment
rust_command = base.rust_command
c_adapter, c_suites, c_controls = dns.c_adapter, dns.c_suites, dns.c_controls
sdk_inputs, sdk_command, control_marker = dns.sdk_inputs, dns.sdk_command, dns.control_marker
SCHEMA = 'elara.tcp6-pure-fin-rx.v1'
BASE = 'e6ce01b37b9c48ec7e4c8df8003082900bb36c45'
PRIOR = 'docs/network-cli-dns-entropy-mainline-acceptance-2026-12-05.json'
PRIOR_SHA = '152d560c57b1e77dfb98582b6b1917ff5ed40cacd99ce409aa0b07aff3242e3f'
MARKER = 'ring3_tcp6_first_fin_rx_wait_actual_owner_and_eof'
KINDS = ['tcp6-fin-inherited', 'tcp6-fin-creator', 'tcp6-original', 'tcp4', 'udp6', 'udp4',
         'tcp6-data-control', 'tcp6-ack-control', 'tcp6-fin-preview-control', 'tcp6-fin-charge-control']
LIMITS = ['TCP6 FIN with payload, non-Established states, RST, listeners and half-open sockets',
          'TCP6 extensions/fragments and fragment reassembly ownership',
          'Echo RX ownership and CPU attribution', 'fair receive scheduling and SMP/multiqueue',
          'public IPv6, physical NICs and RA/SLAAC full user ABI',
          'process-local bound for blocking IPC or FIN confirmation (runner global timeout applies)',
          'TLS/HTTPS and remaining network coverage matrix', 'old residual directory cleanup']
RUST_FILES = ['src/network/engine/ingress/ipv6.rs',
    'src/network/tcp/channels/ingress/tests6.rs', 'src/network/tcp/channels/ingress/tests6/fin.rs',
    'src/network_runtime/mod.rs', 'src/network_runtime/tests.rs', 'src/network_runtime/sockets/mod.rs',
    'src/network_runtime/sockets/tcp_rx/ipv6_tests.rs', 'src/network_runtime/sockets/tcp_rx/fin6_tests.rs',
    'src/user_runtime/baremetal/main.rs', 'src/user_runtime/baremetal/socket_probe.rs',
    'src/user_runtime/baremetal/socket_probe/tcp6_rx/mod.rs']
ADDED_RUST = ['network::tcp::channels::ingress::tests6::fin::tcp6_pure_fin_duplicate_pending_and_local_closing_keep_worker',
 'network::tcp::channels::ingress::tests6::fin::tcp6_pure_fin_keeps_extension_local_address_filter_and_link_gates',
 'network::tcp::channels::ingress::tests6::fin::tcp6_pure_fin_keeps_identity_epoch_address_and_full_tuple_gates',
 'network::tcp::channels::ingress::tests6::fin::tcp6_pure_fin_preview_is_read_only_until_the_original_poll',
 'network::tcp::channels::ingress::tests6::fin::tcp6_pure_fin_requires_empty_payload_and_exact_low_twelve_flags',
 'network::tcp::channels::ingress::tests6::fin::tcp6_pure_fin_uses_real_header_length_checksum_and_options_parser',
 'network_runtime::tests::ingress_observer_denied_is_silent_and_preserves_credit',
 'network_runtime::tests::ingress_observer_preflight_failure_is_silent_before_admission',
 'network_runtime::tests::ingress_observer_reports_actual_admission_owner_once_even_for_parse_failure',
 'network_runtime::tests::ingress_observer_wait_is_silent_and_same_frame_retry_has_one_witness',
 'network_runtime::tests::socket_tests::tcp6_rx_tests::fin::tcp6_pure_fin_description_revoke_and_foreign_runtime_keep_original_guards',
 'network_runtime::tests::socket_tests::tcp6_rx_tests::fin::tcp6_pure_fin_dup_fork_and_creator_exit_charge_live_inherited_reader',
 'network_runtime::tests::socket_tests::tcp6_rx_tests::fin::tcp6_pure_fin_each_pre_poll_arrival_charges_reader_then_close_wait_uses_worker',
 'network_runtime::tests::socket_tests::tcp6_rx_tests::fin::tcp6_pure_fin_exhausted_worker_cannot_block_reader_credit',
 'network_runtime::tests::socket_tests::tcp6_rx_tests::fin::tcp6_pure_fin_invalid_sequence_does_not_publish_eof',
 'network_runtime::tests::socket_tests::tcp6_rx_tests::fin::tcp6_pure_fin_local_closing_uses_worker_credit',
 'network_runtime::tests::socket_tests::tcp6_rx_tests::fin::tcp6_pure_fin_missing_frame_budget_never_charges_or_advances',
 'network_runtime::tests::socket_tests::tcp6_rx_tests::fin::tcp6_pure_fin_reader_wait_preserves_frame_and_cached_tail_before_eof',
 'network_runtime::tests::socket_tests::tcp6_rx_tests::fin::tcp6_pure_fin_write_only_description_uses_worker_credit']
MECHANISM_CASES = [{'name': 'tcp6-dispatch',
  'file': 'src/network_runtime/sockets/mod.rs',
  'old': 'return self.tcp6_rx_attribution(runtime, ingress, control);',
  'new': 'if bytes.is_empty() { return self.tcp6_rx_attribution(runtime, ingress, control); }',
  'test': 'network_runtime::tests::socket_tests::tcp6_rx_tests::established_tcp6_data_owner_wait_keeps_original_frame_and_charges_exactly_once',
  'assertion': 'TCP RX must wait for its readable socket task, not borrow worker credit'},
 {'name': 'ack-preview',
  'file': 'src/network/engine/ingress/ipv6.rs',
  'old': 'if packet.syn() || packet.rst() || !packet.ack() {',
  'new': 'if packet.payload().is_empty() { return Ok(None); }\n'
         '        if packet.syn() || packet.rst() || !packet.ack() {',
  'test': 'network_runtime::tests::socket_tests::tcp6_rx_tests::established_tcp6_pure_ack_wait_preserves_full_protocol_state_and_retransmit_cost',
  'assertion': 'RxAttribution::Stream6'},
 {'name': 'actual-runtime-charge',
  'file': 'src/network_runtime/sockets/mod.rs',
  'old': 'let charged_owner = self\n'
         '            .rx_attribution(runtime, interface, bytes, owner)\n'
         '            .owner();',
  'new': 'let charged_owner = owner;',
  'test': 'network_runtime::tests::socket_tests::tcp6_rx_tests::established_tcp6_data_owner_wait_keeps_original_frame_and_charges_exactly_once',
  'assertion': 'TCP RX must wait for its readable socket task, not borrow worker credit'},
 {'name': 'peer-tuple',
  'file': 'src/network/tcp/channels/ingress/ipv6.rs',
  'old': '|| socket.remote_endpoint().map(Peer::from) != Some(peer)',
  'new': '|| { let _ = peer; false }',
  'test': 'network::tcp::channels::ingress::tests6::tcp6_ingress_full_tuple_and_cross_family_do_not_alias',
  'assertion': 'TCP6 RX complete port tuple'},
 {'name': 'transport-epoch',
  'file': 'src/network/tcp/channels/ingress/ipv6.rs',
  'old': '|| ingress.epoch != self.transport.lease.epoch',
  'new': '|| { let _ = ingress.epoch; false }',
  'test': 'network::tcp::channels::ingress::tests6::tcp6_ingress_rejects_identity_epoch_and_address_generation',
  'assertion': 'TCP6 RX transport epoch'},
 {'name': 'exact-address-metadata',
  'file': 'src/network/tcp/channels/ingress/ipv6.rs',
  'old': 'if entry.ipv6_address != Some(ingress.address) {',
  'new': 'if false && entry.ipv6_address != Some(ingress.address) {',
  'test': 'network::tcp::channels::ingress::tests6::addresses::tcp6_ingress_matching_socket_requires_exact_address_metadata',
  'assertion': 'TCP6 RX matching tuple still requires exact address metadata'},
 {'name': 'unique-established',
  'file': 'src/network/tcp/channels/ingress/ipv6.rs',
  'old': 'if found.is_some() {',
  'new': 'if false && found.is_some() {',
  'test': 'network::tcp::channels::ingress::tests6::tcp6_ingress_duplicate_pending_and_closing_stay_control',
  'assertion': 'TCP6 RX duplicate metadata cannot select first match'},
 {'name': 'established-state',
  'file': 'src/network/tcp/channels/ingress/ipv6.rs',
  'old': 'Slot::Active(id) if socket.state() == State::Established => {',
  'new': 'Slot::Active(id) if { let _ = socket.state(); true } => {',
  'test': 'network::tcp::channels::ingress::tests6::tcp6_ingress_duplicate_pending_and_closing_stay_control',
  'assertion': 'TCP6 RX closing state retains worker'},
 {'name': 'tcp-options',
  'file': 'src/network/engine/ingress/ipv6.rs',
  'old': 'TcpRepr::parse(\n'
         '            &packet,\n'
         '            &source,\n'
         '            &destination,\n'
         '            &ChecksumCapabilities::default(),\n'
         '        )\n'
         '        .map_err(|_| PacketError::Tcp)?;',
  'new': 'let _ = (&source, &destination);',
  'test': 'network::tcp::channels::ingress::tests6::tcp6_ingress_checksum_options_and_control_flags_keep_worker_fallback',
  'assertion': 'TCP6 RX complete options parser'},
 {'name': 'tcp-wire-validation',
  'file': 'src/network/ipv6/wire.rs',
  'old': 'if transport_checksum(ip.source, ip.destination, 6, ip.data) != 0 {',
  'new': 'if false && transport_checksum(ip.source, ip.destination, 6, ip.data) != 0 {',
  'test': 'network::tcp::channels::ingress::tests6::tcp6_ingress_checksum_options_and_control_flags_keep_worker_fallback',
  'assertion': 'TCP6 RX checksum must validate',
  'additional_changes': [{'file': 'src/network/engine/ingress/ipv6.rs',
                          'old': '&ChecksumCapabilities::default(),',
                          'new': '&{ let mut caps = ChecksumCapabilities::default(); caps.tcp = '
                                 'smoltcp::phy::Checksum::None; caps },'}]},
 {'name': 'tcp-control-flags',
  'file': 'src/network/engine/ingress/ipv6.rs',
  'old': 'if packet.syn() || packet.rst() || !packet.ack() {',
  'new': 'if false && (packet.syn() || packet.rst() || !packet.ack()) {',
  'test': 'network::tcp::channels::ingress::tests6::tcp6_ingress_checksum_options_and_control_flags_keep_worker_fallback',
  'assertion': 'TCP6 RX control flags retain worker'},
 {'name': 'deprecated-valid-binding',
  'file': 'src/network/tcp/channels/ingress/ipv6.rs',
  'old': '.tcp_binding6(self.transport.lease, ingress.address, false)',
  'new': '.tcp_binding6(self.transport.lease, ingress.address, true)',
  'test': 'network::tcp::channels::ingress::tests6::addresses::tcp6_ingress_deprecated_valid_established_address_remains_usable',
  'assertion': 'TCP6 RX deprecated but valid established address'},
 {'name': 'unrelated-retired-sibling',
  'file': 'src/network/tcp/channels/ingress/ipv6.rs',
  'old': 'let entry = self.transport.identity_entry(network, id)?;',
  'new': 'let entry = self.transport.entry(network, id)?;',
  'test': 'network::tcp::channels::ingress::tests6::addresses::tcp6_ingress_revoked_ipv4_sibling_does_not_hide_healthy_flow_before_or_after_poll',
  'assertion': 'TCP6 RX unrelated revoked IPv4 binding before poll'},
 {'name': 'description-eligibility',
  'file': 'src/network_runtime/sockets/tcp_rx/mod.rs',
  'old': 'if d.references == 0\n'
         '            || !d.read\n'
         '            || d.policy.protocol != Protocol::Tcp6\n'
         '            || !matches!(d.access, TcpAccess::Allowed)\n'
         '            || !d.policy.allows_endpoint6(ingress.peer())\n'
         '            || !(d.policy.local[0]..=d.policy.local[1]).contains(&ingress.local().port)\n'
         '            || !matches!(self.stream_peer_access(d), Ok(TcpAccess::Allowed))\n'
         '        {',
  'new': 'if false && (d.references == 0\n'
         '            || !d.read\n'
         '            || d.policy.protocol != Protocol::Tcp6\n'
         '            || !matches!(d.access, TcpAccess::Allowed)\n'
         '            || !d.policy.allows_endpoint6(ingress.peer())\n'
         '            || !(d.policy.local[0]..=d.policy.local[1]).contains(&ingress.local().port)\n'
         '            || !matches!(self.stream_peer_access(d), Ok(TcpAccess::Allowed)))\n'
         '        {',
  'test': 'network_runtime::tests::socket_tests::tcp6_rx_tests::established_tcp6_description_guards_fail_closed_without_guessing_a_reader',
  'assertion': 'TCP6 description gate 0 must retain explicit worker ownership'},
 {'name': 'owned-read-reference',
  'file': 'src/user_runtime/sockets/ownership/mod.rs',
  'old': 'handle.read\n                    } else {',
  'new': 'handle.read || handle.write\n                    } else {',
  'test': 'user_runtime::tests::service_tests::socket_tests::ownership_tests::only_owned_authorized_network_references_can_supply_a_task',
  'assertion': 'RX ownership requires a live owned read reference'},
 {'name': 'fin-preview-allowed',
  'file': 'src/network/engine/ingress/ipv6.rs',
  'old': 'if packet.syn() || packet.rst() || !packet.ack() {',
  'new': 'if packet.syn() || packet.fin() || packet.rst() || !packet.ack() {',
  'test': 'network::tcp::channels::ingress::tests6::fin::tcp6_pure_fin_requires_empty_payload_and_exact_low_twelve_flags',
  'assertion': 'exact FIN+ACK'},
 {'name': 'fin-empty-payload',
  'file': 'src/network/engine/ingress/ipv6.rs',
  'old': '!packet.payload().is_empty()',
  'new': 'false',
  'test': 'network::tcp::channels::ingress::tests6::fin::tcp6_pure_fin_requires_empty_payload_and_exact_low_twelve_flags',
  'assertion': 'TCP6 FIN payload must stay worker owned'},
 {'name': 'fin-exact-low-flags',
  'file': 'src/network/engine/ingress/ipv6.rs',
  'old': 'ip.data[13] != 0x11',
  'new': 'false',
  'test': 'network::tcp::channels::ingress::tests6::fin::tcp6_pure_fin_requires_empty_payload_and_exact_low_twelve_flags',
  'assertion': 'mixed FIN flags cannot select a reader'},
 {'name': 'fin-reserved-and-ns',
  'file': 'src/network/engine/ingress/ipv6.rs',
  'old': 'ip.data[12] & 0x0f != 0',
  'new': 'false',
  'test': 'network::tcp::channels::ingress::tests6::fin::tcp6_pure_fin_requires_empty_payload_and_exact_low_twelve_flags',
  'assertion': 'mixed FIN flags cannot select a reader'},
 {'name': 'fin-post-close-wait',
  'file': 'src/network/tcp/channels/ingress/ipv6.rs',
  'old': 'Slot::Active(id) if socket.state() == State::Established => {',
  'new': 'Slot::Active(id) if { let _ = socket.state(); true } => {',
  'test': 'network::tcp::channels::ingress::tests6::fin::tcp6_pure_fin_preview_is_read_only_until_the_original_poll',
  'assertion': 'the same FIN in CloseWait must return to the worker'},
 {'name': 'fin-actual-reader-charge',
  'file': 'src/network_runtime/sockets/mod.rs',
  'old': 'let charged_owner = self\n'
         '            .rx_attribution(runtime, interface, bytes, owner)\n'
         '            .owner();',
  'new': 'let selected_owner = self\n'
         '            .rx_attribution(runtime, interface, bytes, owner)\n'
         '            .owner();\n'
         '        let pure_fin6 = |ip: &[u8]| {\n'
         '            if ip.len() < 60 || ip[0] >> 4 != 6 || ip[6] != 6 {\n'
         '                return false;\n'
         '            }\n'
         '            let payload_len = usize::from(u16::from_be_bytes([ip[4], ip[5]]));\n'
         '            let header_len = usize::from(ip[52] >> 4) * 4;\n'
         '            (20..=60).contains(&header_len)\n'
         '                && payload_len == header_len\n'
         '                && ip.len() >= 40 + header_len\n'
         '                && ip[52] & 0x0f == 0\n'
         '                && ip[53] == 0x11\n'
         '        };\n'
         '        let actual_pure_fin6 = match self.network.config(interface).map(|config| config.link) '
         '{\n'
         '            Ok(crate::network::Link::Loopback) => pure_fin6(bytes),\n'
         '            Ok(crate::network::Link::Ethernet(_)) => {\n'
         '                bytes.get(12..14) == Some(&[0x86, 0xdd][..])\n'
         '                    && bytes.get(14..).is_some_and(pure_fin6)\n'
         '            }\n'
         '            Err(_) => false,\n'
         '        };\n'
         '        let charged_owner = if actual_pure_fin6 { owner } else { selected_owner };',
  'test': 'network_runtime::tests::socket_tests::tcp6_rx_tests::fin::tcp6_pure_fin_reader_wait_preserves_frame_and_cached_tail_before_eof',
  'assertion': 'TCP6 FIN waits for reader credit without borrowing worker credit'},
 {'name': 'fin-options-parser',
  'file': 'src/network/engine/ingress/ipv6.rs',
  'old': 'TcpRepr::parse(\n'
         '            &packet,\n'
         '            &source,\n'
         '            &destination,\n'
         '            &ChecksumCapabilities::default(),\n'
         '        )\n'
         '        .map_err(|_| PacketError::Tcp)?;',
  'new': 'let _ = (&source, &destination);',
  'test': 'network::tcp::channels::ingress::tests6::fin::tcp6_pure_fin_uses_real_header_length_checksum_and_options_parser',
  'assertion': 'TCP6 FIN complete options parser'}]


def prior():
    subprocess.run(['git', 'merge-base', '--is-ancestor', BASE, 'HEAD'], cwd=ROOT, check=True)
    raw = subprocess.check_output(['git', 'show', BASE+':'+PRIOR], cwd=ROOT)
    value = json.loads(raw)
    require(hashlib.sha256(raw).hexdigest() == PRIOR_SHA and value['status'] == 'milestone_passed',
            'exact committed DNS entropy prior milestone')
    names = value['native']['identities']
    require(len(names) == len(set(names)) == 1096, '1096 committed prior shared identities')
    return dict(commit=BASE, receipt=PRIOR, sha256=PRIOR_SHA, identities=names)


def snapshot():
    return dns.snapshot()


def artifacts(directory):
    return base.artifacts(directory)


def format_command():
    return ['rustfmt', '--check', '--edition=2021', '--config',
            'reorder_modules=false,skip_children=true', *[ROOT/path for path in RUST_FILES]]


def cases():
    return copy.deepcopy(MECHANISM_CASES)


def freeze(output):
    require(not output.exists(), 'fresh formal output root')
    before = snapshot()
    protected = read(previous.PROTECTED)
    previous.protection(protected)
    require(ADDED_RUST and len(ADDED_RUST) == len(set(ADDED_RUST)), 'reviewed new Rust identities')
    c_suites()
    c_controls()
    output.mkdir(parents=True)
    bundle_path = output/'frozen-sources.zip'
    with zipfile.ZipFile(bundle_path, 'w', compression=zipfile.ZIP_DEFLATED) as bundle:
        for path, digest in before['entries'].items():
            data = (ROOT/path).read_bytes()
            require(hashlib.sha256(data).hexdigest() == digest, 'stable source during freeze')
            bundle.writestr(path, data)
    save(output/'frozen.json', dict(schema=SCHEMA+'.freeze', source=before, prior=prior(),
         protected_shell=protected, added_rust=ADDED_RUST, archive=base.ref(bundle_path)))
    frozen(output)
    print('TCP6_FIN_FREEZE_OK files='+str(before['files'])+' source='+before['sha256'], flush=True)


def frozen(output):
    value = read(output/'frozen.json')
    require(value['schema'] == SCHEMA+'.freeze' and value['source'] == snapshot()
            and value['prior'] == prior() and value['added_rust'] == ADDED_RUST,
            'current exact frozen source and prior')
    previous.protection(value['protected_shell'])
    path = ROOT/value['archive']['path']
    require(value['archive'] == base.ref(path), 'frozen source ZIP artifact')
    with zipfile.ZipFile(path) as bundle:
        require(bundle.namelist() == list(value['source']['entries']), 'exact source ZIP members')
        for name, digest in value['source']['entries'].items():
            require(hashlib.sha256(bundle.read(name)).hexdigest() == digest, 'source original-byte round trip')
    return value


def native(output):
    before = snapshot()
    env, n = base.environment(), base.n
    n.OUT = output
    dependency_build = n.run(base.native_base.dependency_command(), env=env, timeout=900)
    dependency = base.native_base.dependency_identity(dependency_build)
    flags = base.native_base.dependency_flags(dependency)
    binary = output/'shared.exe'
    built = n.run(base.rust_command(ROOT/'src/network_runtime/harness.rs', binary, flags), env=env, timeout=900)
    listed = n.run([binary, '--list'], env=env)
    ran = n.run([binary, '--test-threads=1'], env=env, timeout=900)
    names = base.native_base.executed_names(ran['output'])
    require(names == base.native_base.listed_names(listed['output'])
            and set(prior()['identities']).issubset(names)
            and sorted(set(names)-set(prior()['identities'])) == sorted(ADDED_RUST),
            'exact retained 1096 and reviewed new shared identities')
    value = dict(schema=SCHEMA+'.native', status='native_development_passed', source=before,
                 baseline=prior(), dependency_build=dependency_build, dependency=dependency,
                 shared=dict(build=built, listing=listed, run=ran, artifact=base.ref(binary)),
                 identities=names, added=sorted(ADDED_RUST), no_std=[], c_native=[], c_controls=[])
    for index, source in enumerate(base.native_base.NO_STD):
        dest = output/('no-std-'+str(index)+'.rlib')
        result = n.run(base.rust_command(ROOT/source, dest, flags if index < 2 else [], library=True),
                       env=env, timeout=900)
        value['no_std'].append(dict(build=result, artifact=base.ref(dest)))
    for name, source, marker in c_suites():
        dest = output/(name+'.exe')
        if name == 'entropy-sdk':
            for path, text in sdk_inputs(output).items():
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(text, encoding='utf-8', newline='')
                require(path.read_text('utf-8') == text, 'native entropy original header readback')
            built = n.run(sdk_command(output, dest), env=env)
        else:
            built = n.run(base.native_base.c_command(base.rx.ZIG, dest), source=source, env=env)
        ran = n.run([dest], env=env)
        require(re.fullmatch(marker+r'\r?\n?', ran['output']), 'C business suite '+name)
        value['c_native'].append(dict(name=name, marker=marker, build=built, run=ran,
            artifact=base.ref(dest), source_sha256=hashlib.sha256(source.encode()).hexdigest()))
    for case, source in c_controls():
        dest = output/('without-'+case['name']+'.exe')
        built = n.run(base.native_base.c_command(base.rx.ZIG, dest), source=source, env=env)
        ran = n.run([dest], expected=1, env=env)
        require(re.fullmatch(control_marker(case), ran['output']), 'compiled designated C failure '+case['name'])
        value['c_controls'].append(dict(case=case, build=built, run=ran, artifact=base.ref(dest),
            source_sha256=hashlib.sha256(source.encode()).hexdigest()))
    value['clippy'] = n.run(['cargo', 'clippy', '--offline', '--locked', '--all-targets',
        '--target-dir', build_cache.CACHE_ROOT/'native', '--', '-D', 'warnings'], env=env, timeout=1800)
    value['formatting'] = n.run(format_command(), env=env)
    value['diff_check'] = n.run(['git', '-c', 'core.safecrlf=false', '-c', 'core.whitespace=cr-at-eol',
        'diff', '--check'], env=env)
    require(before == snapshot(), 'native source unchanged')
    audit_native(value, before)
    save(output/'native.json', value)
    print('TCP6_FIN_NATIVE_OK shared='+str(len(names))+' retained=1096 added='+str(len(ADDED_RUST))
          +' no_std=3 c_suites='+str(len(value['c_native']))+' c_controls='+str(len(value['c_controls'])), flush=True)


def audit_native(value, source):
    require(value['schema'] == SCHEMA+'.native' and value['status'] == 'native_development_passed'
            and value['source'] == source and value['baseline'] == prior(), 'native current source and prior')
    shared = value['shared']
    names = base.native_base.executed_names(shared['run']['output'])
    require(names == value['identities'] == base.native_base.listed_names(shared['listing']['output'])
            and set(prior()['identities']).issubset(names)
            and value['added'] == sorted(ADDED_RUST) == sorted(set(names)-set(prior()['identities'])),
            'native exact retained and added identities')
    identity = base.native_base.dependency_identity(value['dependency_build'])
    require(identity == value['dependency'], 'actual pinned native dependency')
    flags = base.native_base.dependency_flags(identity)
    binary = ROOT/shared['artifact']['path']
    require(shared['artifact'] == base.ref(binary)
            and shared['build']['command'] == list(map(str, base.rust_command(ROOT/'src/network_runtime/harness.rs', binary, flags)))
            and shared['run']['command'] == [str(binary), '--test-threads=1']
            and shared['listing']['command'] == [str(binary), '--list']
            and all(shared[k]['exit'] == 0 for k in ['build', 'run', 'listing'])
            and f'{len(names)} passed; 0 failed; 0 ignored;' in shared['run']['output'], 'strict complete shared harness')
    require(len(value['no_std']) == 3, 'three no_std builds')
    for index, record in enumerate(value['no_std']):
        dest = ROOT/record['artifact']['path']
        require(record['artifact'] == base.ref(dest) and record['build']['exit'] == 0
                and record['build']['command'] == list(map(str, base.rust_command(
                    ROOT/base.native_base.NO_STD[index], dest, flags if index < 2 else [], library=True))),
                'strict no_std source command and artifact')
    suites, controls = c_suites(), c_controls()
    require(len(c_adapter().c_sources()) == 11 and len(c_adapter().mechanism_cases()) == 25
            and len(value['c_native']) == len(suites) and len(value['c_controls']) == len(controls),
            'retained C suites controls and precise increment')
    for record, (name, text, marker) in zip(value['c_native'], suites):
        dest = ROOT/record['artifact']['path']
        expected_command = sdk_command(dest.parent, dest) if name == 'entropy-sdk' else base.native_base.c_command(base.rx.ZIG, dest)
        if name == 'entropy-sdk':
            require(all(path.read_text('utf-8') == text for path, text in sdk_inputs(dest.parent).items()),
                    'exact original SDK37 headers and tests')
        require(record['name'] == name and record['marker'] == marker
                and record['source_sha256'] == hashlib.sha256(text.encode()).hexdigest()
                and re.fullmatch(marker+r'\r?\n?', record['run']['output'])
                and record['build']['exit'] == record['run']['exit'] == 0
                and record['build']['command'] == list(map(str, expected_command))
                and record['run']['command'] == [str(dest)] and record['artifact'] == base.ref(dest),
                'exact compiled C business source command and artifact')
    for record, (case, text) in zip(value['c_controls'], controls):
        dest = ROOT/record['artifact']['path']
        require(record['case'] == case and record['source_sha256'] == hashlib.sha256(text.encode()).hexdigest()
                and record['build']['exit'] == 0 and record['run']['exit'] == 1
                and re.fullmatch(control_marker(case), record['run']['output'])
                and record['build']['command'] == list(map(str, base.native_base.c_command(base.rx.ZIG, dest)))
                and record['run']['command'] == [str(dest)] and record['artifact'] == base.ref(dest),
                'exact compiled designated C mechanism failure')
    require(value['formatting']['exit'] == 0
            and value['formatting']['command'] == list(map(str, format_command())), 'scoped strict Rust formatting')
    require(value['clippy']['exit'] == value['diff_check']['exit'] == 0
            and value['clippy']['command'] == list(map(str, ['cargo', 'clippy', '--offline', '--locked', '--all-targets',
                '--target-dir', build_cache.CACHE_ROOT/'native', '--', '-D', 'warnings']))
            and value['diff_check']['command'] == ['git', '-c', 'core.safecrlf=false', '-c',
                'core.whitespace=cr-at-eol', 'diff', '--check'], 'strict Clippy and diff commands')


def control_case(output, tree, flags, case):
    changed = dict(tree)
    for edit in [case, *case.get('additional_changes', [])]:
        source = changed[edit['file']]
        check(source.count(edit['old']) == 1, 'unique real gate '+case['name'])
        changed[edit['file']] = source.replace(edit['old'], edit['new'], 1)
    expanded = closure.inline(changed)
    dest = output/(case['name']+'.exe')
    built = n.run(rust_command('-', dest, flags), source=expanded, env=environment(), timeout=900)
    ran = n.run([dest, case['test'], '--exact', '--nocapture'], expected=101, env=environment())
    check(case['test'] in ran['output'] and case['assertion'] in ran['output']
          and '0 passed; 1 failed' in ran['output'], 'designated compiled business failure '+case['name'])
    return dict(case=case, build=built, run=ran, artifact=ref(dest),
                source_sha256=hashlib.sha256(expanded.encode()).hexdigest())


def controls(output, native_path):
    before = snapshot()
    native_value = read(native_path)
    check(native_value['schema'] == SCHEMA+'.native' and native_value['source'] == before,
          'current same-source native evidence before controls')
    identity = native_value['dependency']
    flags = native_base.dependency_flags(identity)
    tree = closure.source_tree()
    def execute(case):
        return control_case(output, tree, flags, case)
    results = []
    # Each compiler receives its own immutable stdin candidate and output path.
    # Bound parallelism while preserving reviewed case order in the evidence.
    with ThreadPoolExecutor(max_workers=3) as executor:
        for result in executor.map(execute, cases()):
            results.append(result)
            save(output/'progress.json', results)
    check(before == snapshot(), 'controls mutate only in-memory candidate')
    save(output/'controls.json', dict(source=before, results=results))
    print('TCP6_FIN_CONTROLS_OK compiled='+str(len(results))+' designated_failures='+str(len(results)), flush=True)


def settings(kind):
    require(kind in KINDS, 'explicit known guest kind')
    if kind == 'tcp6-fin-creator':
        return ['network-tcp6-fin-creator-probe', 'network-msix-probe'], 'msix', 'core2duo', None
    if kind == 'tcp6-fin-inherited':
        return ['network-tcp6-fin-rx-probe'], 'intx', 'max', None
    if kind in ['tcp6-fin-preview-control', 'tcp6-fin-charge-control']:
        return ['network-tcp6-fin-rx-probe'], 'intx', 'max', 'TCP6_RX_INJECTED_MUST_WAIT kind=fin'
    return base.settings(kind)


def guest_case(kind):
    name = {'tcp6-data-control': 'tcp6-dispatch', 'tcp6-ack-control': 'ack-preview',
            'tcp6-fin-preview-control': 'fin-preview-allowed',
            'tcp6-fin-charge-control': 'fin-actual-reader-charge'}.get(kind)
    require(name is not None, 'designated failure guest case')
    return next(c for c in cases() if c['name'] == name)


def builder(kind):
    app = base.builder(kind)
    if kind.startswith('tcp6-fin-'):
        capture = app.capture
        def compile_fin(command, *args, **kwargs):
            if any(Path(str(arg)).name == 'network_tcp6.c' for arg in command):
                command = [*command, '-DELARA_TCP6_FIN_RX_PROBE']
                if kind == 'tcp6-fin-creator':
                    command += ['-DELARA_TCP6_FIN_CREATOR']
            return capture(command, *args, **kwargs)
        app.capture = compile_fin
    return app


def guest(output, kind):
    before = snapshot()
    features, mode, cpu, failure = settings(kind)
    app = build_cache.wrap_guest_capture(builder(kind), build_cache.CACHE_ROOT)
    candidate = None
    if failure:
        candidate = output/'source'
        s.source_copy(candidate)
        case = guest_case(kind)
        path = candidate/case['file']
        text = path.read_text(encoding='utf-8')
        check(text.count(case['old']) == 1, 'real designated guest necessity gate')
        path.write_text(text.replace(case['old'], case['new'], 1), encoding='utf-8')
        save(output/'mutation.json', case)
    built = output/'build-artifacts'
    app.build_kernel(candidate=candidate, output=built, features=features)
    shutil.copytree(built/'users', output/'users')
    relative = Path('app/x86_64-unknown-none/release/elara-user-fixture')
    (output/relative).parent.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(built/relative, output/relative)
    for name in ['kernel.bin', 'kernel-build.json']:
        shutil.copyfile(built/name, output/name)
    shutil.copyfile(built/'kernel/x86_64-unknown-none/release/elara-user-kernel', output/'kernel.elf')
    raw, capture_vm = [], app.capture_vm
    def capture(command, expected):
        result = capture_vm(command, expected)
        raw.append(copy.deepcopy(result))
        save(output/'raw-guests.json', raw)
        return result
    app.capture_vm = capture
    old_wire, old_marker = s.wire, s.EXTRA
    if kind.startswith('tcp6'):
        s.wire, s.EXTRA = ((old6.oracle.wire, old6.EXTRA) if kind == 'tcp6-original'
                          else (lambda text: dict(wire=oracle.wire(text), controls=oracle.controls(text)), MARKER))
    elif kind == 'tcp4':
        s.wire, s.EXTRA = rx.tcp.wire, rx.tcp.MARKER
    elif kind == 'udp6':
        s.wire, s.EXTRA = lambda text: dict(udp6_rx=rx.udp.wire(text), oracle_controls=rx.udp.oracle_controls(text)), rx.udp.MARKER
    else:
        s.wire, s.EXTRA = rx.tcp.rx.wire, rx.tcp.rx.MARKER
    try:
        result = s.guests(app, output/'kernel.bin', output, mode, cpu=cpu, failure=failure)
    finally:
        s.wire, s.EXTRA = old_wire, old_marker
    check(before == snapshot(), 'guest frozen source unchanged')
    value = dict(schema=SCHEMA+'.guest', status='designated_failure' if failure else 'development_guest_passed',
                 source=before, kind=kind, features=features, result=result, raw=raw,
                 build=read(output/'kernel-build.json'), elf_layout=s.entry_layout(output/'kernel.elf'),
                 artifacts=artifacts(output), windows_network_changes=0, public_connections=0)
    # The retained TCP4 wire oracle returns (sequence, payload) tuples. Freeze
    # their JSON representation before the strict durable round-trip check.
    save(output/'guest.json', oracle.canonical(value))
    print('TCP6_FIN_GUEST_OK kind='+kind+' boots='+str(len(raw))+' status='+value['status'], flush=True)

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--stage', choices=['freeze', 'native', 'controls', 'guest', 'aggregate', 'verify'], required=True)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--kind', choices=KINDS)
    parser.add_argument('--receipt', type=Path)
    args = parser.parse_args()
    output = owned(args.output)
    build_cache.checked_cache(build_cache.CACHE_ROOT)
    n.environment = environment
    if args.stage == 'freeze':
        freeze(output)
        return
    frozen(output)
    if args.stage in ['aggregate', 'verify']:
        oracle.formal(args.stage, output, args.receipt)
        return
    require((args.stage == 'guest') == bool(args.kind), 'guest kind only for guest stage')
    destination = output/(args.kind if args.stage == 'guest' else args.stage)
    require(not destination.exists(), 'fresh execution stage')
    destination.mkdir()
    n.OUT = destination
    if args.stage == 'native':
        native(destination)
    elif args.stage == 'controls':
        controls(destination, output/'native/native.json')
    else:
        guest(destination, args.kind)
    frozen(output)
    print('TCP6_FIN_STAGE_OK stage='+args.stage+(' kind='+args.kind if args.kind else ''), flush=True)


if __name__ == '__main__':
    main()
