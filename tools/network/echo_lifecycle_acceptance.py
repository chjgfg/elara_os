"""Native shared-core/Runtime Echo and applied-DHCP composition evidence.

Does not start a VM, open host sockets or change Windows networking. Kernel
Ring3 wire evidence remains a separate echo_ring3_acceptance.py milestone.
"""
from __future__ import annotations
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import sys

sys.dont_write_bytecode = True
import nic_acceptance as n

ROOT = n.ROOT
NEW_TESTS = {
    'network::engine::egress::tests::echo_retirement_removes_exact_identifier_queues_and_sent_history',
    *('network_runtime::tests::socket_tests::echo_tests::' + name for name in [
        'echo_default_deny_prefix_direction_and_single_interface_owner',
        'echo_single_outstanding_strict_sequence_and_nonconsuming_short_buffer',
        'echo_foreign_source_identifier_and_sequence_cannot_block_valid_reply',
        'echo_last_close_purges_queued_frames_reply_and_identifiers_never_reuse',
        'echo_real_syscall_usercopy_dup_fork_wire_owner_and_exit_cleanup',
    ]),
    *('network_runtime::sockets::dns_publication::tests::echo_dhcp_tests::' + name for name in [
        'echo_dhcp_stop_and_same_address_reacquisition_never_revive_old_reply',
        'echo_dhcp_same_address_lease_change_purges_queued_request_without_dns_dependency',
        'echo_dhcp_expiry_and_nak_revoke_before_pending_reply_delivery',
    ]),
}


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output-dir', type=Path, default=ROOT/'target/network-echo-lifecycle')
    args = parser.parse_args()
    output = args.output_dir.resolve()
    n.require(output.is_relative_to((ROOT/'target').resolve()) and not output.exists(), 'fresh target-only output')
    output.mkdir(parents=True)
    n.OUT = output
    environment = n.environment()
    source = n.snapshot()
    build = n.run(['cargo', 'test', '--offline', '--locked', '--lib', '--no-run', '--message-format=json'],
                  env=environment, timeout=600)
    rows = [json.loads(line) for line in build['output'].splitlines() if line.startswith('{')]
    artifacts = [row for row in rows if row.get('reason') == 'compiler-artifact']
    tests = [Path(row['executable']) for row in artifacts
             if row.get('executable') and row.get('target', {}).get('name') == 'elara_os']
    n.require(len(tests) == 1 and tests[0].is_file(), 'one compiled root-library test binary')
    dependencies = [row for row in artifacts if row.get('target', {}).get('name') == 'smoltcp']
    n.require(len(dependencies) == 1, 'one pinned protocol artifact')
    dependency = dependencies[0]
    n.require(dependency['package_id'].endswith('#smoltcp@0.14.0'), 'pinned protocol version')
    n.require(not {'alloc', 'std', 'default', 'phy-raw_socket', 'phy-tuntap_interface'}.intersection(dependency['features']),
              'protocol has no host socket or allocation feature')
    libraries = [Path(name) for name in dependency['filenames'] if name.endswith('.rlib')]
    n.require(len(libraries) == 1 and libraries[0].is_file(), 'one real protocol rlib')
    flags = ['--extern', 'smoltcp='+str(libraries[0]), '-L', 'dependency='+str(libraries[0].parent)]
    no_std = n.run(['rustc', '--edition=2021', '--crate-type=lib', '-D', 'warnings', *flags,
                    ROOT/'src/network_runtime/harness.rs', '-o', output/'runtime.rlib'], env=environment, timeout=300)
    results = {}
    identities = []
    for group in ['network::', 'network_runtime::', 'user_runtime::']:
        result = n.run([tests[0], group, '--test-threads=1'], env=environment, timeout=300)
        found = re.findall(r'^test (\S+) \.\.\. ok$', result['output'], re.M)
        n.require(found and len(found) == len(set(found)), 'unique complete group identities')
        n.require('test result: ok. '+str(len(found))+' passed; 0 failed; 0 ignored' in result['output'], 'exact group result')
        identities.extend(found)
        results[group] = result
    n.require(len(identities) == len(set(identities)) and NEW_TESTS.issubset(identities), 'all nine named new guards execute once')
    lint = n.run(['cargo', 'clippy', '--offline', '--locked', '--all-targets', '--', '-D', 'warnings'],
                 env=environment, timeout=600)
    n.require(n.snapshot() == source, 'all production inputs stay frozen')
    value = {'schema': 'elara.network-echo-lifecycle.v1', 'status': 'native_development_passed',
             'source': source, 'new_test_identities': sorted(NEW_TESTS), 'test_identities': identities,
             'group_counts': {key: len(re.findall(r'^test (\S+) \.\.\. ok$', item['output'], re.M)) for key, item in results.items()},
             'build': build, 'no_std': no_std, 'results': results, 'clippy': lint,
             'test_binary_sha256': digest(tests[0].read_bytes()), 'fresh_boots': 0,
             'public_echo_proven': False, 'windows_network_configuration_changes': 0}
    path = output/'acceptance.json'
    with path.open('x', encoding='utf-8', newline='\n') as handle:
        json.dump(value, handle, ensure_ascii=False, indent=2)
        handle.write('\n'); handle.flush(); os.fsync(handle.fileno())
    n.require(json.loads(path.read_text(encoding='utf-8')) == value, 'receipt roundtrip')
    print('NETWORK_ECHO_LIFECYCLE_OK new=9 groups='+json.dumps(value['group_counts'])+' qemu=0 sha256='+digest(path.read_bytes()), flush=True)


if __name__ == '__main__':
    main()
