"""Compile-successful business controls on the original NUD and Runtime roots."""
from pathlib import Path
import argparse
import hashlib
import json
import re
import sys
sys.dont_write_bytecode = True
import acceptance as core
import nic_acceptance as runner

ROOT = runner.ROOT
CACHE = 'network::engine::ipv6_nud::tests::'
SAMPLE = 'network::ipv6::nud::sampling::tests::'
SERVICE = 'network_runtime::tests::socket_tests::'
ADDRESS = 'network::engine::ipv6_addressing::data_tests::'
CASES = [
    ('expiry', 'network/ipv6/nud/mod.rs', 'if now >= until => State::Stale', 'if now >= until || true => State::Stale', 'network::ipv6::nud::tests::reachable_expiry_is_passive_and_first_stale_use_starts_delay'),
    ('count', 'network/ipv6/nud/mod.rs', 'accepted: accepted + 1', 'accepted: accepted + 2', CACHE+'original_multicast_resolution_needs_real_acceptance_and_survives_queue_age'),
    ('last-wait', 'network/ipv6/nud/mod.rs', 'accepted == MAX_UNICAST_PROBES', 'accepted == MAX_UNICAST_PROBES - 1', CACHE+'three_accepted_unicast_probes_finish_last_wait_without_new_application_send'),
    ('unpublished', 'network/engine/ipv6_nud/mod.rs', 'published: false,', 'published: true,', CACHE+'original_multicast_resolution_needs_real_acceptance_and_survives_queue_age'),
    ('override', 'network/engine/ipv6_nud/mod.rs', 'if !override_mac && changed {', 'if false && !override_mac && changed {', CACHE+'override_clear_preserves_old_mac_and_unsolicited_override_is_only_stale'),
    ('solicited', 'network/engine/ipv6_nud/mod.rs', 'if solicited {\n                        reachable.confirm(mac, now, timers)?;', 'if solicited || true {\n                        reachable.confirm(mac, now, timers)?;', CACHE+'override_clear_preserves_old_mac_and_unsolicited_override_is_only_stale'),
    ('mac-purge', 'network/engine/ipv6_nud/mod.rs', 'self.purge_nud_transmit(at)?;\n        Ok(Receive::NeighborLearned)', 'Ok(Receive::NeighborLearned)', CACHE+'changed_mac_invalidates_old_queued_data_before_original_backend_or_budget'),
    ('router-flag', 'network/engine/ipv6_nud/mod.rs', 'if replace\n            && !router', 'if replace\n            && false\n            && !router', CACHE+'router_flag_withdrawal_reselects_real_ra_route_and_purges_old_mac_data'),
    ('modulo-rejection', 'network/ipv6/nud/sampling/mod.rs', 'if word < threshold {', 'if word < threshold && false {', SAMPLE+'integer_bounds_and_zero_word_do_not_invent_a_fallback'),
    ('sample-expiry', 'network/ipv6/nud/sampling/mod.rs', 'SamplingStatus::Required { .. } => Err(Error::NeighborTimersExpired),', 'SamplingStatus::Required { .. } => Ok(self.reachable_ms),', SAMPLE+'refresh_boundary_and_reverse_clock_fail_before_confirmation_mutates'),
    ('ra-resampling', 'network/ipv6/nud/sampling/mod.rs', 'if parameters.base_ms != previous.base_ms {', 'if parameters.base_ms != previous.base_ms && false {', SAMPLE+'advertised_zero_retransmit_and_base_changes_have_distinct_effects'),
    ('refresh-snapshot', 'network/engine/ipv6_nud/mod.rs', 'if i.neighbor_detection6 != Mode::Detect(expected) {', 'if i.neighbor_detection6 != Mode::Detect(expected) && false {', CACHE+'managed_refresh_preserves_live_confirmation_fifo_and_accepted_probes'),
    ('packet-identity', 'network_runtime/sockets/nud_entropy/mod.rs', 'return Err(PacketError::Identity);', 'if false { return Err(PacketError::Identity); }', SERVICE+'nud_entropy_tests::every_seed_header_field_and_identity_is_checked_before_installation'),
    ('packet-reserved', 'network_runtime/sockets/nud_entropy/mod.rs', '|| packet[42..48] != [0; 6]', '|| (packet[42..48] != [0; 6] && false)', SERVICE+'nud_entropy_tests::every_seed_header_field_and_identity_is_checked_before_installation'),
    ('runtime-charge', 'network_runtime/sockets/nud_entropy/mod.rs', '.admission_bytes;', '.admission_bytes - 1;', SERVICE+'nud_entropy_tests::original_seed_packet_zero_and_periodic_refresh_pay_original_runtime_owner'),
    ('bounded-rejection', 'network_runtime/sockets/nud_entropy/mod.rs', 'for _ in 0..MAX_SAMPLES {', 'for _ in 0..MAX_SAMPLES - 1 {', SERVICE+'nud_entropy_tests::missing_approval_unavailable_and_rejection_exhaustion_never_install_defaults'),
    ('source-epoch', 'network/engine/ipv6_nud/mod.rs', '&& self.address_binding6(source).is_ok()', '&& (self.address_binding6(source).is_ok() || true)', ADDRESS+'detect_final_probe_gate_checks_original_source_epoch_even_when_wire_address_is_live'),
    ('source-retirement', 'network/engine/ipv6_nud/mod.rs', 'if reason == Retirement6::Unreachable {', 'if reason == Retirement6::Unreachable || true {', ADDRESS+'detect_source_retirement_is_not_evidence_that_a_learned_router_is_unreachable'),
    ('service-maintenance', 'network_runtime/sockets/mod.rs', 'self.network.maintain_neighbors6(now_ms)?;', 'if false { self.network.maintain_neighbors6(now_ms)?; }', SERVICE+'udp6_nud_tests::service_advance_alone_drives_three_unicast_probes_last_wait_and_fresh_resolution'),
]


def sha(data):
    return hashlib.sha256(data).hexdigest()


def save(path, value):
    path.write_text(json.dumps(value, ensure_ascii=False, indent=2)+'\n', encoding='utf-8')


def runtime_overlay(folder, *, mutation=None, worker=None):
    module = mutation[0].split('/')[0] if mutation else 'network_runtime'
    assert module in ('network_runtime', 'user_runtime')
    overlay = folder/module
    for p in (ROOT/'src'/module).rglob('*.rs'):
        target = overlay/p.relative_to(ROOT/'src'/module)
        target.parent.mkdir(parents=True, exist_ok=True)
        data = p.read_bytes()
        if module == 'user_runtime':
            # External entropy, service policy and shared tests stay at their original roots.
            data = re.sub(rb'#\[path = "(\.\./[^"]+)"\]', lambda m: b'#[path = '+
                          json.dumps((p.parent/m[1].decode()).resolve().as_posix()).encode()+b']', data)
        target.write_bytes(data)
    if mutation:
        file, old, new = mutation
        target = folder/file
        text = target.read_text('utf-8')
        assert text.count(old) == 1
        target.write_text(text.replace(old, new, 1), encoding='utf-8', newline='\n')
    if worker:
        template = (Path(__file__).with_name('ipv6_nud_worker_harness.rs')).read_text('utf-8')
        assert template.count('__WORKER_SOURCE__') == 1
        tests = overlay/'tests.rs'
        tests.write_text(tests.read_text('utf-8')+'\n#[cfg(test)] mod worker_profile {\n'+
                         template.replace('__WORKER_SOURCE__', worker.as_posix())+'\n}\n',
                         encoding='utf-8', newline='\n')
    harness = (ROOT/'src/network_runtime/harness.rs').read_text('utf-8')
    def rewrite(match):
        p = (ROOT/'src/network_runtime'/match[1]).resolve()
        if p == ROOT/'src'/module/'mod.rs': p = overlay/'mod.rs'
        assert p.is_file()
        return '#[path = '+json.dumps(p.as_posix())+']'
    return re.sub(r'#\[path = "([^"]+)"\]', rewrite, harness)


def run(out, library, part=None, *, roster=CASES):
    out, library = out.resolve(), library.resolve()
    assert out.is_relative_to(ROOT/'target/network-manual-apply') and library.is_file()
    last = (len(roster)-1)//7
    assert part is None or 0 <= part <= last
    if part in (None, 0):
        assert not out.exists(); out.mkdir()
    else:
        assert out.is_dir() and (out/('controls-'+str(part-1)+'.json')).is_file()
    runner.OUT = out
    files = sorted((ROOT/'src').rglob('*.rs'))
    sources = {p.relative_to(ROOT).as_posix(): sha(p.read_bytes()) for p in files}
    state = dict(status='running', guest=False, sources=sources, controls=[],
                 host_stack_bytes=16777216, dependency=dict(path=str(library), sha256=sha(library.read_bytes())))
    target = out/('controls.json' if part is None else 'controls-'+str(part)+'.json')
    assert not target.exists()
    def persist(): save(target, state)
    persist()
    compiler = ['rustc', '--edition=2021', '--crate-name', 'elara_nud_control', '-D', 'warnings',
                '--extern', 'smoltcp='+str(library), '-L', 'dependency='+str(library.parent)]
    env = runner.environment(); env['RUST_MIN_STACK'] = '16777216'
    network = {p.relative_to(core.SOURCE).as_posix(): p.read_text('utf-8') for p in core.SOURCE.rglob('*.rs')}
    try:
        cases = roster if part is None else roster[part*7:(part+1)*7]
        for name, file, old, new, guard in cases:
            folder = out/name; folder.mkdir()
            original = (ROOT/'src'/file).read_text('utf-8')
            assert original.count(old) == 1, (name, original.count(old))
            if file.startswith('network/'):
                changed = dict(network); changed[file.removeprefix('network/')] = original.replace(old, new, 1)
                source = core.inline_source(changed)
            else:
                source = runtime_overlay(folder, mutation=(file, old, new))
            (folder/'root.rs').write_text(source, encoding='utf-8', newline='\n')
            build = runner.run([*compiler, '--test', '-', '-o', folder/'mutant.exe'], source=source, env=env, timeout=600)
            test = runner.run([folder/'mutant.exe', guard, '--exact', '--nocapture'], expected=101, env=env, timeout=90)
            assert '0 passed; 1 failed' in test['output'] and 'test '+guard+' ... FAILED' in test['output']
            state['controls'].append(dict(name=name, file=file, old=old, new=new, guard=guard,
                                         source_sha256=sha(source.encode()), build=build, test=test))
            persist()
        original = (ROOT/'src/user_runtime/baremetal/external/nud/mod.rs').read_text('utf-8')
        old, new = '        self.enabled\n    }', '        true\n    }'
        assert original.count(old) == 1
        guard = 'network_runtime::tests::worker_profile::external::actual_worker_missing_source_is_bounded_and_never_downgrades'
        workers = [('worker-original', original, 0), ('worker-no-return-gate', original.replace(old, new, 1), 101)] if part in (None, last) else []
        for name, text, code in workers:
            folder = out/name; folder.mkdir()
            worker = folder/'worker.rs'; worker.write_text(text, encoding='utf-8', newline='\n')
            source = runtime_overlay(folder, worker=worker)
            (folder/'root.rs').write_text(source, encoding='utf-8', newline='\n')
            build = runner.run([*compiler, '--test', '-', '-o', folder/'test.exe'], source=source, env=env, timeout=600)
            test = runner.run([folder/'test.exe', guard, '--exact', '--nocapture'], expected=code, env=env, timeout=90)
            assert ('1 passed; 0 failed' if not code else '0 passed; 1 failed') in test['output']
            if code: assert 'NUD_WORKER_NO_FALLBACK' in test['output']
            state[name] = dict(build=build, test=test, guard=guard, source_sha256=sha(source.encode()), worker_sha256=sha(text.encode()))
            persist()
        assert sources == {p.relative_to(ROOT).as_posix(): sha(p.read_bytes()) for p in files}
        state['status'] = 'business_controls_passed'; persist()
        if part == last:
            prior = [json.loads((out/('controls-'+str(i)+'.json')).read_bytes()) for i in range(last)]
            assert all(row['status'] == 'business_controls_passed' and row['sources'] == sources and
                       row['dependency'] == state['dependency'] for row in prior)
            state['controls'] = [case for row in prior+[state] for case in row['controls']]
            assert [row['name'] for row in state['controls']] == [case[0] for case in roster]
            save(out/'controls.json', state)
        print('NUD_BUSINESS_CONTROLS_OK part='+str(part)+' controls='+str(len(cases))+' compiled_first=true guest=false', flush=True)
    except BaseException as error:
        state.update(status='failed', error=repr(error)); persist(); raise
    return state


if __name__ == '__main__':
    parser = argparse.ArgumentParser(); parser.add_argument('--out-dir', type=Path, required=True)
    parser.add_argument('--library', type=Path, required=True); args = parser.parse_args()
    run(args.out_dir, args.library)
