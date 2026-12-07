"""Reusable TCP channels; exact old tests and real internal-hub regressions."""
from __future__ import annotations
import argparse
import hashlib
import json
import re
from pathlib import Path
import sys

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT/'tools/network'))
import census
import socket_acceptance as s

OUT = ROOT/'target/network-stream'

def inline_preflight(flags):
    formatting = s.n.run(['rustfmt','--check','--edition=2021',ROOT/'src/network/mod.rs',
                          ROOT/'src/network/standalone.rs',ROOT/'src/network/harness.rs'],env=s.n.environment())
    sources = {p.relative_to(s.core.SOURCE).as_posix():p.read_text(encoding='utf-8')
               for p in s.core.SOURCE.rglob('*.rs')}
    binary = OUT/'inline-preflight.exe'
    build = s.n.run(['rustc','--edition=2021','--test','-D','warnings',*flags,'-','-o',binary],
                    source=s.core.inline_source(sources),env=s.n.environment())
    result = s.n.run([binary,'--test-threads=1'],env=s.n.environment())
    identities = re.findall(r'^test (\S+) \.\.\. ok$',result['output'],re.M)
    expected = {name for name in census.expected() if name.startswith('network::')}
    s.n.require(census.validate_network(identities)==len(expected),
                'inline controls compile every original and new network test before recursive builds')
    return {'formatting':formatting,'build':build,'result':result,'identities':identities}

def historical():
    value = s.historical()
    value[census.BASE_RECEIPT] = hashlib.sha256((ROOT/census.BASE_RECEIPT).read_bytes()).hexdigest()
    return value

def controls(flags):
    prefix = 'network::tcp::channels::tests::'
    cases = [
        ('open-capacity', 'tcp/channels/mod.rs', 'buffers.len() != storage.len()',
         '(buffers.len() != storage.len() && false)',
         prefix+'failed_pool_open_keeps_all_external_buffers_and_original_transport_available'),
        ('active-identity', 'tcp/channels/mod.rs', '*slot == Slot::Active(channel.0)',
         'core::matches!(*slot, Slot::Active(id) | Slot::Free(id) if id == channel.0)',
         prefix+'release_requires_active_identity_and_reuses_registered_buffers_without_reusing_tokens'),
        ('original-passive-slot', 'tcp/channels/mod.rs', 'entry.passive && entry.port == port',
         'entry.passive && entry.port == port && false',
         prefix+'passive_port_rearm_chooses_original_slot_after_unrelated_earlier_slot_is_free'),
        ('passive-port-history', 'tcp/mod.rs', 'if !entry.passive || entry.port != port || entry.shared {',
         'if (!entry.passive || entry.port != port || entry.shared) && false {',
         'network::tcp::tests::reserved_tests::prebound_passive_buffers_survive_failed_open_rearm_and_stale_generation'),
    ]
    results = []
    for name, relative, old, new, guard in cases:
        output = OUT/'controls'/name
        root = output/'source'
        s.source_copy(root)
        path = root/'src/network'/relative
        text = path.read_text(encoding='utf-8')
        s.n.require(text.count(old) == 1, 'unique stream authority: '+name)
        path.write_text(text.replace(old,new,1),encoding='utf-8')
        binary = output/'tests.exe'
        build = s.n.run(['rustc','--edition=2021','--test','-D','warnings',*flags,
                         root/'src/network/standalone.rs','-o',binary],env=s.n.environment())
        result = s.n.run([binary,guard,'--exact','--nocapture'],expected=101,env=s.n.environment())
        s.n.require(guard in result['output'] and 'assertion' in result['output']
                    and '0 passed; 1 failed' in result['output'],'designated stream assertion: '+name)
        results.append({'name':name,'file':'src/network/'+relative,'guard':guard,
                        'build':build,'test':result})
    return results

def probe(flags):
    source = ROOT/'src/network/tcp/channels/harness.rs'
    formatting = s.n.run(['rustfmt','--check','--edition=2021',source],env=s.n.environment())
    library = OUT/'libelara_network.rlib'
    compiled = s.n.run(['rustc','--edition=2021','--crate-name','elara_network',
                        '--crate-type','lib','-D','warnings',*flags,
                        ROOT/'src/network/standalone.rs','-o',library],env=s.n.environment())
    binary = OUT/'stream-probe.exe'
    build = s.n.run(['rustc','--edition=2021','-D','warnings',*flags,'--extern',
                     'elara_network='+str(library),source,'-o',binary],env=s.n.environment())
    result = s.n.run([binary],env=s.n.environment())
    s.n.require('TCP_CHANNEL_STREAM_OK sent=20 reply=15 tx_capacity=16' in result['output'],
                'actual partial stream, EOF and original buffer reuse')
    wire = s.core.independent_tcp(result['output'])
    return {'formatting':formatting,'no_std':compiled,'build':build,'result':result,
            'independent_wire':wire,'binary_sha256':hashlib.sha256(binary.read_bytes()).hexdigest()}

def hardware_control(args):
    output = OUT/'hardware-controls'/'channel-send'
    root = output/'source'
    s.source_copy(root)
    path = root/'src/network/tcp/channels/mod.rs'
    text = path.read_text(encoding='utf-8')
    old = 'self.transport.send(network, channel.0, bytes)'
    new = 'if !bytes.is_empty() { return Err(Failure::InvalidState); } '+old
    s.n.require(text.count(old)==1,'unique real channel send authority')
    path.write_text(text.replace(old,new,1),encoding='utf-8')
    binary, build = s.n.kernel(args.zig,root,output)
    result = s.n.vm(args.qemu,binary,'irq',expected=35)
    out = result['output']
    s.n.require('NIC TCP write Err(InvalidState)' in out and 'FAIL ' in out
                and 'PASS virtio_arp_udp_real_dma_roundtrip' in out
                and 'PASS virtio_icmp_real_dma_roundtrip' in out
                and 'NIC_TCP_CHANNEL_POOL' not in out,
                'real TCP channel send assertion after original UDP/ICMP; no unrelated crash')
    return {'name':'channel-send','file':'src/network/tcp/channels/mod.rs',
            'build':build,'result':result}

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--qemu',type=Path)
    parser.add_argument('--zig',type=Path)
    parser.add_argument('--development-only',action='store_true')
    parser.add_argument('--receipt',type=Path,default=Path('target/network-stream/acceptance.json'))
    args = parser.parse_args()
    OUT.mkdir(parents=True,exist_ok=True)
    before, history = s.u.snapshot(),historical()
    census_command = s.n.run([sys.executable,'-X','utf8','-B','-u',
                              ROOT/'tools/network/census_tests.py'],env=s.n.environment())
    census_controls = json.loads((OUT/'census-controls.json').read_text(encoding='utf-8'))
    runner_command = s.n.run([sys.executable,'-X','utf8','-B','-u',
                              ROOT/'tools/network/runner_tests.py'],env=s.n.environment())
    runner = json.loads((OUT/'runner-controls/evidence.json').read_text(encoding='utf-8'))
    s.n.require(runner['status']=='passed' and runner['runner_sha256']==
                hashlib.sha256((ROOT/'tools/network/nic_acceptance.py').read_bytes()).hexdigest(),
                'same runner passes active, hard-wall and owned-process-tree controls')
    dependency, flags = s.core.protocol_dependency()
    inlined = inline_preflight(flags)
    executable = probe(flags)
    negative = controls(flags)
    s.n.require(len(negative)==4,'four strictly compiled necessary stream authorities')
    if args.development_only:
        s.n.require(before == s.u.snapshot() and history == historical(),'development source drift')
        print('NETWORK_STREAM_DEVELOPMENT_OK controls=4 binary_stream=20,15',flush=True)
        return
    s.n.require(args.qemu and args.zig and args.qemu.is_file() and args.zig.is_file(),
                'existing QEMU and Zig required for complete regression')
    command = s.n.run_chain([sys.executable,'-X','utf8','-B','-u',ROOT/'tools/network/socket_acceptance.py',
                       '--qemu',args.qemu,'--zig',args.zig,
                       '--receipt','target/network-stream/socket-acceptance.json'],
                      silence_timeout=300,env=s.n.environment())
    base = json.loads((OUT/'socket-acceptance.json').read_text(encoding='utf-8'))
    s.n.require(base['status']=='milestone_passed' and base['source']==before,
                'entire original Socket, IRQ, DMA, protocol and block regressions on current sources')
    groups = census.validate(base['evidence']['shared']['test_identities'])
    base_runs = s.qemu_runs(base['evidence'])
    channel_guests = []
    marker = 'NIC_TCP_CHANNEL_POOL released=2 old_tokens_rejected=true passive_rearmed=true'
    for mode in ['normal','irq']:
        matches = [run for run in base_runs if 'network='+mode in run['command']
                   and run.get('exit_code',run.get('exit'))==33]
        s.n.require(len(matches)==1 and marker in matches[0]['output'],
                    'real channel buffers, exact old-token rejection and passive rearm: '+mode)
        channel_guests.append({'mode':mode,'independent_wire':s.n.independent_wire(matches[0]['output'])})
    hardware = hardware_control(args)
    s.n.require(before==s.u.snapshot() and history==historical() and len(history)==12,
                'same final source and twelve immutable historical receipts')
    evidence = {'census_command':census_command,'census_controls':census_controls,
                'runner_command':runner_command,'runner_controls':runner,
                'dependency':dependency,'inline_preflight':inlined,'probe':executable,'controls':negative,
                'socket_command':command,'socket_base':base,'channel_guests':channel_guests,
                'hardware_control':hardware}
    runs = s.qemu_runs(evidence)
    codes = [run.get('exit_code',run.get('exit')) for run in runs]
    s.n.require(len(runs)==59 and codes.count(33)==41 and codes.count(35)==18,
                '58 complete old regressions plus one necessary actual TCP-channel hardware control')
    value = {'schema':'elara.network-stream.v1','date':'2026-11-30','status':'milestone_passed',
             'source':before,'scope':'caller-owned reusable TCP channels; full network in_progress',
             'shared_tests':census.TOTAL,'test_groups':groups,
             'evidence':evidence,'historical_receipts':history,
             'host_network_configuration_changes':0,
             'host_network_backend':'in-process bytes or QEMU internal hubport only',
             'not_verified':['Runtime TCP ABI and listener backlog require the outer Ring3 acceptance stage',
                             'this inner stage does not exercise the shared listener Ring3 program',
                             'fixed fixture seeds do not establish secure system entropy',
                             'this inner stage proves channels on polled/INTx VirtIO, not Ring3 TCP',
                             'remaining full-network coverage matrix remains in_progress']}
    path = (ROOT/args.receipt).resolve()
    s.n.require(path.is_relative_to(ROOT.resolve()) and path not in {(ROOT/p).resolve() for p in history},
                'new receipt inside this worktree')
    path.parent.mkdir(parents=True,exist_ok=True)
    path.write_text(json.dumps(value,ensure_ascii=False,indent=2)+'\n',encoding='utf-8')
    s.n.require(json.loads(path.read_text(encoding='utf-8'))==value,'stream receipt field-by-field roundtrip')
    print('NETWORK_STREAM_ACCEPTANCE_OK shared='+str(census.TOTAL)+' tcp_channel_guards='+str(len(census.STREAM_TESTS))+' controls=4 hardware_controls=1 qemu=59 binary_stream=20,15 source='+before['sha256'],flush=True)

if __name__=='__main__':
    main()
