"""Static Ethernet UDP6/ND/DAD acceptance on original sources; no host sockets."""
from __future__ import annotations
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import struct
import sys
sys.dont_write_bytecode = True
import dns_edns_acceptance as edns
import ipv6_acceptance as foundation
import census
n, s, u, ROOT = edns.n, edns.s, edns.u, edns.ROOT
OUT = ROOT/'target/network-ipv6-nd'
TEST = 'network::ipv6::nd::tests::'


def cases():
    wire, engine = 'ipv6/nd/mod.rs', 'engine/ipv6_nd/mod.rs'
    malformed = 'malformed_nd_hop_code_checksum_target_and_options_cannot_poison_dad'
    dad = 'dad_never_completes_from_queue_age_failed_budget_or_backend_backpressure'
    na = 'unsolicited_unpublished_expired_and_missing_option_na_never_learn_neighbors'
    config = 'configuration_requires_static_unicast_ethernet_mtu_and_unique_scoped_identity'
    return [
        ('ipv6-min-mtu',engine,'i.config.mtu < 1280','(i.config.mtu < 1280 && false)',config),
        ('dad-initial-delay',engine,'if now >= not_before =>','if now >= not_before || true =>',config),
        ('dad-preferred-source',engine,'_ => Err(Error::AddressTentative),','_ => Ok(a.config.address),',dad),
        ('dad-wait-duration',engine,'if now >= until =>','if now >= until || true =>',dad),
        ('dad-handoff-state',engine,'a.state = AddressState6::ProbeSubmitted;','a.state = AddressState6::ProbeQueued;',dad),
        ('dad-purge-reprobe',engine,'a.state = AddressState6::ProbeNeeded { not_before: 0 };','a.state = AddressState6::ProbeQueued;',
         'policy_purge_and_link_cycle_require_a_new_dad_handoff'),
        ('dad-conflict',engine,'i.ipv6.as_mut().expect("configured IPv6").state = AddressState6::Duplicate;',
         'i.ipv6.as_mut().expect("configured IPv6").state = AddressState6::Preferred;',
         'tentative_conflicts_from_valid_ns_or_na_disable_address_and_purge_own_wire'),
        ('nd-hop-limit',wire,'ip.hop_limit != 255','(ip.hop_limit != 255 && false)',malformed),
        ('nd-code',wire,'data[1] != 0','(data[1] != 0 && false)',malformed),
        ('nd-checksum',wire,'wire::transport_checksum(ip.source, ip.destination, 58, data) != 0',
         'wire::transport_checksum(ip.source, ip.destination, 58, data) != 0 && false',malformed),
        ('nd-target-unicast',wire,'!target.unicast()','(!target.unicast() && false)',malformed),
        ('nd-option-length',wire,'size > data.len() - cursor','(size > data.len() - cursor && false)',malformed),
        ('nd-duplicate-option',wire,'if size != 8 || option.is_some() {','if size != 8 || (option.is_some() && false) {',
         'nd_unknown_options_are_skipped_but_duplicate_known_and_mac_mismatch_fail'),
        ('nd-link-identity',wire,'mac != source_mac','(mac != source_mac && false)',
         'nd_unknown_options_are_skipped_but_duplicate_known_and_mac_mismatch_fail'),
        ('nd-dad-no-slla',wire,'ip.destination != target.solicited_node() || option.is_some()',
         'ip.destination != target.solicited_node() || (option.is_some() && false)',malformed),
        ('nd-multicast-solicited',wire,'ip.destination.0[0] == 0xff && solicited',
         'ip.destination.0[0] == 0xff && solicited && false',
         'nd_unknown_options_are_skipped_but_duplicate_known_and_mac_mismatch_fail'),
        ('nd-multicast-mac',engine,'frame.destination == ip.destination.multicast_mac()',
         '(frame.destination == ip.destination.multicast_mac() || true)',
         'multicast_l2_mapping_membership_and_ipv6_destination_are_exact'),
        ('nd-actual-publication',engine,'n.address == target && n.published && matches!',
         'n.address == target && (n.published || true) && matches!',na),
        ('nd-absolute-expiry',engine,'if now < expires)))','if now < expires || true)))',na),
        ('nd-solicited-admission',engine,'|| !solicited','|| (!solicited && false)',na),
        ('udp6-before-resolution-policy',engine,'if decision.action == Action::Drop {',
         'if decision.action == Action::Drop && false {',
         'intended_udp_policy_blocks_before_probe_and_ingress_policy_blocks_learning'),
        ('udp6-interface-mtu',engine,'if packet.len > i.config.mtu {','if packet.len > i.config.mtu && false {',
         'minimum_mtu_and_ethernet_source_and_destination_gates_apply_before_delivery'),
    ]


def controls(flags):
    originals = {p.relative_to(s.core.SOURCE).as_posix():p.read_text(encoding='utf-8') for p in s.core.SOURCE.rglob('*.rs')}
    result = []
    for name,file,old,new,suffix in cases():
        n.require(originals[file].count(old) == 1, 'unique ND authority anchor: '+name)
        sources = dict(originals)
        sources[file] = sources[file].replace(old,new,1)
        source = s.core.inline_source(sources)
        binary = OUT/'controls'/(name+'.exe')
        binary.parent.mkdir(parents=True,exist_ok=True)
        build = n.run(['rustc','--edition=2021','--test','--crate-name','ipv6_nd_control','-D','warnings',*flags,'-','-o',binary],
                      source=source,env=n.environment(),timeout=300)
        guard = TEST+suffix
        run = n.run([binary,guard,'--exact','--nocapture'],expected=101,env=n.environment(),timeout=30)
        n.require(guard in run['output'] and 'assertion' in run['output'] and '0 passed; 1 failed' in run['output'],
                  'compiled designated ND business assertion: '+name)
        result.append({'name':name,'file':'src/network/'+file,'guard':guard,'build':build,'test':run,
                       'mutated_source_sha256':hashlib.sha256(source.encode()).hexdigest()})
    return result


def independent_wire(binary):
    def address(last): return bytes.fromhex('20010db8000000000000000000000000')[:-1]+bytes([last])
    def mac(last): return bytes([2,0,0,0,0,last])
    def sn(last): return bytes.fromhex('ff0200000000000000000001ff000000')[:-1]+bytes([last])
    def multicast(ip): return bytes([0x33,0x33])+ip[-4:]
    def packet(source,destination,protocol,hop,body):
        return struct.pack('!IHBB16s16s',0x60000000,len(body),protocol,hop,source,destination)+body
    def segment(source,destination,protocol,body,offset):
        pseudo=source+destination+struct.pack('!I3xB',len(body),protocol)
        check=s.core.checksum(pseudo+body)
        if protocol==17: check=check or 65535
        return body[:offset]+struct.pack('!H',check)+body[offset+2:]
    def ethernet(body,source,destination): return (destination+source+bytes.fromhex('86dd')+body).ljust(60,b'\0')
    def nd(source,destination,target,kind,flags,option=None):
        body=struct.pack('!BBHI16s',kind,0,0,flags<<24,target)+(option or b'')
        return packet(source,destination,58,255,segment(source,destination,58,body,2))
    def udp(source,destination,sp,dp,payload):
        body=struct.pack('!HHHH',sp,dp,len(payload)+8,0)+payload
        return packet(source,destination,17,64,segment(source,destination,17,body,6))
    a,b=address(1),address(2)
    dad=ethernet(nd(bytes(16),sn(2),b,135,0),mac(2),multicast(sn(2)))
    ns=ethernet(nd(b,sn(1),a,135,0,bytes([1,1])+mac(2)),mac(2),multicast(sn(1)))
    na=ethernet(nd(a,b,a,136,0x60,bytes([2,1])+mac(1)),mac(1),mac(2))
    results=[]
    for name,payload in [('empty',b''),('binary-odd',b'IPv6\0ND\xff!'),('maximum',bytes(i%256 for i in range(1452)))]:
        incoming=ethernet(udp(a,b,1234,4321,payload),mac(1),mac(2))
        run=n.run([binary,'--ipv6-nd',incoming.hex(),na.hex()],env=n.environment())
        fields=dict(line.split('=',1) for line in run['output'].splitlines() if line.startswith('IPV6_ND_') and '_HEX=' in line)
        expected={'IPV6_ND_DAD_HEX':dad,'IPV6_ND_NS_HEX':ns,'IPV6_ND_UDP_HEX':ethernet(udp(b,a,4321,1234,payload),mac(2),mac(1)),
                  'IPV6_ND_RECEIVED_HEX':payload}
        n.require(set(fields)==set(expected) and all(bytes.fromhex(fields[k])==v for k,v in expected.items()),'independent exact DAD/NS/NA/UDP6 Ethernet bytes: '+name)
        n.require('IPV6_ND_WIRE_OK bytes='+str(len(payload)) in run['output'],'original-core wire roundtrip')
        results.append({'name':name,'input_hex':incoming.hex(),'na_hex':na.hex(),'expected_hex':{k:v.hex() for k,v in expected.items()},'result':run})
    return results


def historical():
    previous=ROOT/'docs/network-dns-edns-acceptance-2026-12-02.json'
    result=dict(json.loads(previous.read_text(encoding='utf-8'))['historical_receipts'])
    result[previous.relative_to(ROOT).as_posix()]=hashlib.sha256(previous.read_bytes()).hexdigest()
    n.require(len(result)==17 and all(hashlib.sha256((ROOT/p).read_bytes()).hexdigest()==h for p,h in result.items()),'seventeen immutable historical receipts')
    return result


def verify(path):
    v=json.loads(path.read_text(encoding='utf-8'))
    n.require(v['schema']=='elara.ipv6-ethernet-nd.v1' and v['status']=='milestone_passed','formal ND milestone')
    n.require(v['source']==u.snapshot() and v['historical_receipts']==historical(),'current complete source and unchanged historical bytes')
    evidence=v['evidence']
    census.validate(evidence['shared']['test_identities'])
    actual=re.findall(r'^test (\S+) \.\.\. ok$',evidence['shared']['tests']['output'],re.M)
    n.require(actual==evidence['shared']['test_identities'],'all shared identities actually executed')
    for key,count in [('nd_controls',len(cases())),('ipv6_controls',24),('edns_controls',14),('pipeline_controls',10)]:
        n.require(len(evidence[key])==count and len({x['name'] for x in evidence[key]})==count,'all distinct '+key)
        for item in evidence[key]:
            n.require(item['build']['exit']==0 and item['test']['exit']==101 and 'assertion' in item['test']['output'] and '0 passed; 1 failed' in item['test']['output'],'compiled failing business assertion')
    wanted = {
        'nd_controls': {(name,'src/network/'+file,TEST+suffix) for name,file,_,_,suffix in cases()},
        'ipv6_controls': {(name,'src/network/'+file,guard) for name,file,_,_,guard in foundation.cases()},
        'edns_controls': {(name,'src/network/'+file,edns.TEST+suffix) for name,file,_,_,suffix in edns.cases()},
        'pipeline_controls': {(name,edns.p.SOURCE,edns.p.TEST+suffix) for name,_,_,suffix in edns.p.cases()},
    }
    for key,expected in wanted.items():
        n.require({(x['name'],x['file'],x['guard']) for x in evidence[key]}==expected,'all exact named guards: '+key)
    for key in ['formatting','no_std','test_build','network_tests','harness_build','demo','root_network']:
        n.require(evidence[key]['exit']==0,'successful '+key)
    n.require(evidence['shared']['clippy']['exit']==0 and evidence['shared']['no_std']['exit']==0,'strict root lint and shared no_std')
    n.require(len(evidence['wire'])==3 and len(evidence['loopback_wire'])==5,'all independent Ethernet and loopback wire vectors')
    for vector in evidence['wire']:
        run=vector['result']
        fields=dict(line.split('=',1) for line in run['output'].splitlines() if line.startswith('IPV6_ND_') and '_HEX=' in line)
        n.require(run['exit']==0 and fields==vector['expected_hex'],'exact independently checked vector bytes')
    n.require(v['shared_tests']==census.TOTAL and evidence['shared']['test_groups']==census.GROUPS,'complete declared shared census')
    n.require(v['fresh_qemu_boots']==0 and v['host_socket_operations']==0,'no new hardware/Internet proof')
    print(f'IPV6_ND_RECEIPT_OK shared={census.TOTAL} nd_controls={len(cases())} original_controls=48 fresh_boots=0',flush=True)


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--full',action='store_true')
    parser.add_argument('--controls',action='store_true')
    parser.add_argument('--receipt',type=Path,default=OUT/'development.json')
    parser.add_argument('--verify-receipt',type=Path)
    args=parser.parse_args()
    if args.verify_receipt: verify(args.verify_receipt);return
    OUT.mkdir(parents=True,exist_ok=True)
    n.require(not args.full or not args.receipt.exists(),'never overwrite a formal receipt')
    before,history=u.snapshot(),historical()
    dependency,flags=edns.p.dependency(not args.full)
    paths=['mod.rs','types.rs','engine.rs','engine/ipv6.rs','engine/ipv6_nd/mod.rs','ipv6/mod.rs','ipv6/wire.rs','ipv6/nd/mod.rs','ipv6/nd/tests.rs','ipv6/nd/harness.rs','harness.rs']
    formatting=n.run(['rustfmt','--check','--edition=2021','--config','reorder_modules=false,skip_children=true',*[ROOT/'src/network'/p for p in paths]],env=n.environment())
    library=OUT/'libelara_network.rlib'
    build=n.run(['rustc','--edition=2021','--crate-name','elara_network','--crate-type','lib','-D','warnings',*flags,ROOT/'src/network/standalone.rs','-o',library],env=n.environment())
    binary=OUT/'tests.exe'
    compiled=n.run(['rustc','--edition=2021','--test','-D','warnings',*flags,ROOT/'src/network/standalone.rs','-o',binary],env=n.environment(),timeout=300)
    tests=n.run([binary,'--test-threads=1'],env=n.environment())
    names=re.findall(r'^test (\S+) \.\.\. ok$',tests['output'],re.M)
    census.validate_network(names)
    harness=OUT/'network-demo.exe'
    harness_build=n.run(['rustc','--edition=2021','-D','warnings',*flags,ROOT/'src/network/harness.rs','--extern','elara_network='+str(library),'-o',harness],env=n.environment())
    demo=n.run([harness,'--ipv6-nd'],env=n.environment())
    n.require('IPV6_ETHERNET_ND_DAD_OK' in demo['output'],'two original stacks run ND and Ethernet UDP')
    evidence={'dependency':dependency,'formatting':formatting,'no_std':build,'test_build':compiled,'network_tests':tests,'test_identities':names,'harness_build':harness_build,'demo':demo,'wire':independent_wire(harness),'loopback_wire':foundation.independent_wire(harness)}
    if args.full or args.controls:
        evidence['nd_controls']=controls(flags)
        evidence['ipv6_controls']=foundation.controls(flags)
        evidence['edns_controls']=edns.controls(flags)
        evidence['pipeline_controls']=edns.p.controls(flags)
    if args.full:
        evidence['shared']=s.policy(flags)
        root=n.run(['cargo','test','--offline','--locked','--lib','network::','--target-dir','target/network-cargo','--','--test-threads=1'],env=n.environment(),timeout=300)
        actual=re.findall(r'^test (\S+) \.\.\. ok$',root['output'],re.M)
        n.require(actual==names,'same exact root and standalone network identities')
        evidence['root_network']=root
    n.require(u.snapshot()==before and historical()==history,'unchanged source and historical receipts during verification')
    value={'schema':'elara.ipv6-ethernet-nd.v1','status':'milestone_passed' if args.full else 'development_passed','source':before,'historical_receipts':history,'evidence':evidence,'shared_tests':census.TOTAL if args.full else None,'scope':'static single-address Ethernet UDP6, shared 8-neighbor pool, bounded NS/NA and explicit one-probe DAD','fresh_qemu_boots':0,'host_network_configuration_changes':False,'host_socket_operations':0,'not_verified':['full RFC4861 NUD and packet-wait queue','RA/SLAAC/MLD and multiple IPv6 addresses','TCP6 and UDP6 Runtime/Ring3','IPv6 extension headers, fragmentation, ICMPv6 errors and PMTU','IPv6 QEMU/physical NIC/public Internet','remaining network matrix and userspace NET']}
    path=(ROOT/args.receipt).resolve()
    n.require(path.is_relative_to(ROOT.resolve()) and path not in {(ROOT/p).resolve() for p in history},'new local receipt only')
    n.require(args.full or path.is_relative_to((ROOT/'target').resolve()),'development evidence stays in target')
    path.parent.mkdir(parents=True,exist_ok=True)
    with path.open('x' if args.full else 'w',encoding='utf-8') as output:
        output.write(json.dumps(value,ensure_ascii=False,indent=2)+'\n')
        output.flush()
        os.fsync(output.fileno())
    n.require(json.loads(path.read_text(encoding='utf-8'))==value,'complete receipt JSON roundtrip')
    print(f'IPV6_ND_OK status={value["status"]} shared={value["shared_tests"]} new_tests=23 nd_controls={len(evidence.get("nd_controls",[]))} original_controls={48 if args.full or args.controls else 0} wire=3 fresh_boots=0',flush=True)


if __name__=='__main__': main()

