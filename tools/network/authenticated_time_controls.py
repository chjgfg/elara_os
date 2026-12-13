"""Compiled necessity controls against the owning protocol and Runtime gates."""
from __future__ import annotations
import hashlib
import json
import sys
sys.dont_write_bytecode=True
import build_cache
import config_acceptance as base
import nic_acceptance as native
import tls_provider as provider
import tls_provider_acceptance as shared

ROOT=provider.ROOT
require=provider.require


def protocol_source(target=None, changed=None):
    path=ROOT/'src/timekeeping/roughtime/mod.rs'
    source=changed if path==target else path.read_text(encoding='utf-8')
    original='mod tests;'
    require(source.count(original)==1,'one protocol test module')
    return source.replace(original,'#[path='+json.dumps((path.parent/'tests.rs').as_posix())+'] mod tests;')


def run(out):
    require(not out.exists(),'fresh controls output');out.mkdir(parents=True)
    base.OUT=out
    env=build_cache.native_environment(provider.environment(),provider.CACHE)
    env['RUST_MIN_STACK']='16777216'
    cargo=shared.command(['cargo','build','--offline','--locked','--lib',
        '--manifest-path',ROOT/'src/timekeeping/roughtime/Cargo.toml','--message-format=json'],env,show_output=False)
    messages=[json.loads(line) for line in cargo['output'].splitlines() if line.startswith('{')]
    libraries={}
    for name in ['ed25519_dalek','sha2','elara_roughtime']:
        rows=[m for m in messages if m.get('reason')=='compiler-artifact' and m['target']['name']==name
              and m['target']['kind']==['lib']]
        require(len(rows)==1,'exact Cargo protocol dependency '+name)
        files=[p for p in rows[0]['filenames'] if p.endswith('.rlib')]
        require(len(files)==1,'one actual dependency artifact '+name);libraries[name]=files[0]
    dependencies=provider.CACHE/'native/trusted-entropy/dependencies/debug/deps'
    smoltcp=list(dependencies.glob('libsmoltcp-*.rlib'))
    require(len(smoltcp)==1,'one original smoltcp')
    common=['rustc','--edition=2021','-D','warnings','--test','-','-L',
        'dependency='+str(provider.CACHE/'native/debug/deps')]
    for name,path in libraries.items():common+=['--extern',name+'='+path]
    common+=['--extern','smoltcp='+str(smoltcp[0]),'-L','dependency='+str(dependencies)]
    proto='src/timekeeping/roughtime/mod.rs';abi='src/user_runtime/time/mod.rs'
    policy_test=('network_runtime::tests::socket_tests::policy_set_tests::'
        'authenticated_time_grant_keeps_dns_bounds_and_existing_udp_authority')
    policy_bounds_test=('network_runtime::tests::socket_tests::policy_set_tests::'
        'authenticated_time_udp_policy_rejects_dns_and_adjacent_ports')
    signature='key.verify_strict(\n        &signed[..context.len() + message.len()],\n        &Signature::from_bytes(sig),\n    )'
    ordinary=('ed25519_dalek::Verifier::verify(&key, &signed[..context.len() + message.len()], '
             '&Signature::from_bytes(sig)).map_err(|_| Error::InvalidSignature)')
    prefix='user_runtime::tests::authenticated_time_tests::'
    cases=[
      ('signature-strict',proto,signature+'\n    .map_err(|_| Error::InvalidSignature)',ordinary,
       'tests::weak_delegated_key_requires_strict_signature_verification','protocol'),
      ('nonce',proto,'if reply.fixed::<32>(b"NONC")? != nonce {',
       'if false && reply.fixed::<32>(b"NONC")? != nonce {',
       'tests::signatures_nonce_server_and_proof_are_necessary','protocol'),
      ('proof',proto,'if index != 0 || response.fixed::<32>(b"ROOT")? != &root {',
       'if false && (index != 0 || response.fixed::<32>(b"ROOT")? != &root) {',
       'tests::signatures_nonce_server_and_proof_are_necessary','protocol'),
      ('radius',proto,'if radius > policy.max_radius_seconds {','if false && radius > policy.max_radius_seconds {',
       'tests::radius_delay_and_delegation_cover_the_whole_interval','protocol'),
      ('delay',proto,'if round_trip_ns > policy.max_round_trip_ns {','if false && round_trip_ns > policy.max_round_trip_ns {',
       'tests::radius_delay_and_delegation_cover_the_whole_interval','protocol'),
      ('delegation',proto,'if min > max || low < min || high > max || high > 253_402_300_799 {',
       'if false && (min > max || low < min || high > max || high > 253_402_300_799) {',
       'tests::radius_delay_and_delegation_cover_the_whole_interval','protocol'),
      ('authority',abi,'if handle.kind != super::ipc::Kind::External || !handle.read || !handle.write {',
       'if false && (handle.kind != super::ipc::Kind::External || !handle.read || !handle.write) {',
       prefix+'authenticated_exchange_requires_rw_handle_exact_length_and_full_access_before_io','runtime'),
      ('output',abi,'let access = if output { Access::Write } else { Access::Read };',
       'let access = if output { Access::Read } else { Access::Read };',
       prefix+'authenticated_exchange_checks_both_pages_and_readonly_response_input','runtime'),
      ('budget',abi,'r.io.admit(task, AUTHENTICATED_COST, r.now())','r.io.admit(task, 1, r.now())',
       prefix+'authenticated_exchange_uses_original_budget_and_close_revokes_control','runtime'),
      ('request-drift','src/timekeeping/authenticated/mod.rs',
       'u128::from(1_000_000 - policy.drift_ppm)','u128::from(1_000_000u32)',
       'timekeeping::authenticated::tests::authenticated_clock_bootstraps_without_trusting_rtc_and_expires','authenticated'),
      ('udp-time-class','src/network_runtime/sockets/mod.rs',
       'matches!(self.protocol, Protocol::Udp | Protocol::UdpTime)',
       'self.protocol == Protocol::Udp',policy_test,'runtime'),
      ('udp-time-dns-isolation','src/network_runtime/sockets/mod.rs',
       '[2002; 2], rights)?;','[53, 2002], rights)?;',policy_bounds_test,'runtime'),
    ]
    rows=[]
    for name,relative,old,new,test,kind in cases:
        path=ROOT/relative;source=path.read_text(encoding='utf-8')
        require(source.count(old)==1,'exact owning gate '+name);changed=source.replace(old,new,1)
        if name=='udp-time-dns-isolation':
            # Both route selection and the grant bound must be absent for DNS
            # to reach the authenticated-time socket through this control.
            route='if request.peer.port == 2002 {'
            require(source.count(route)==1,'exact UDP time port-class dispatch gate')
            changed=changed.replace(route,'if (53..=2002).contains(&request.peer.port) {',1)
        if name=='budget':
            complete='r.io.complete(permit, AUTHENTICATED_COST)'
            require(changed.count(complete)==1,'same completion charge gate')
            changed=changed.replace(complete,'r.io.complete(permit, 1)',1)
        text=protocol_source(path,changed) if kind=='protocol' else base.harness(path,changed)
        flags=['--cfg','feature="authenticated-time"'] if kind=='authenticated' else []
        binary=out/(name+'.exe')
        build=base.run([*common,*flags,'-o',binary],source=text)
        failed=native.run([binary,test,'--exact','--nocapture'],env=env,expected=101)
        # The byte-coverage fixture names its failed byte in the panic payload.
        business_failure=('assertion' in failed['output'] or
                          'accepted tampered byte ' in failed['output'] or
                          'left: ' in failed['output'] or
                          'authenticated-time failure must not publish a partial response' in failed['output'] or
                          'dedicated authenticated-time UDP grant must remain usable' in failed['output'] or
                          ('Result::unwrap()' in failed['output'] and 'Err value' in failed['output']))
        require('0 passed; 1 failed;' in failed['output'] and business_failure
                and 'test '+test+' ... FAILED' in failed['output'],'designated business assertion '+name)
        require('time admission' not in failed['output'],'no accounting panic substitution')
        rows.append(dict(name=name,path=relative,test=test,build=build,failed=failed,
            original_sha256=provider.digest(path),mutated_utf8_sha256=hashlib.sha256(changed.encode()).hexdigest(),
            binary_sha256=provider.digest(binary)))
        print('AUTHENTICATED_TIME_NECESSITY_OK gate='+name,flush=True)
    provider.save(out/'controls.json',dict(cargo=cargo,libraries=libraries,cases=rows))
    return rows
