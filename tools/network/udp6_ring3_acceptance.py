"""Real connected UDP6 Ring3 on the original Runtime and private QEMU hub.

No user/TAP/bridge backend or host network administration. All build products
stay in target/. A development run is not full delivery evidence.
"""
from __future__ import annotations
import argparse
from collections import Counter
import hashlib
import json
import os
from pathlib import Path
import re
import struct
import sys
sys.dont_write_bytecode = True
import udp6_runtime_acceptance as runtime

n, s, u, ROOT = runtime.n, runtime.s, runtime.u, runtime.ROOT
OUT = ROOT/'target/network-udp6-ring3'
PREVIOUS = ROOT/'docs/network-udp6-runtime-acceptance-2026-12-02.json'
EXTRA = 'ring3_udp6_ethernet_dad_nd_capability_fork_exec_reclaim'


def historical():
    previous = json.loads(PREVIOUS.read_text(encoding='utf-8'))
    history = dict(previous['historical_receipts'])
    history[PREVIOUS.relative_to(ROOT).as_posix()] = hashlib.sha256(PREVIOUS.read_bytes()).hexdigest()
    n.require(previous['status']=='milestone_passed' and len(history)==19, 'nineteen immutable network receipts')
    n.require(all(hashlib.sha256((ROOT/p).read_bytes()).hexdigest()==h for p,h in history.items()), 'history bytes')
    return history


def unchanged_runtime():
    previous = json.loads(PREVIOUS.read_text(encoding='utf-8'))
    allowed = {'README.md', 'docs/network.md', 'src/user_runtime/baremetal/main.rs',
               'src/user_runtime/baremetal/socket_probe.rs', 'src/user_runtime/baremetal/Cargo.toml'}
    entries = {p:h for p,h in previous['source']['entries'].items() if p not in allowed}
    n.require(all(hashlib.sha256((ROOT/p).read_bytes()).hexdigest()==h for p,h in entries.items()),
              'original Network, Service, ABI, SDK, policies and guards remain byte-identical')
    return {'receipt_sha256':hashlib.sha256(PREVIOUS.read_bytes()).hexdigest(),
            'source_sha256':previous['source']['sha256'], 'unchanged_files':len(entries),
            'historical_shared_tests':660, 'historical_controls':23, 'historical_controls_rerun':False}


def users(qemu, zig):
    a = s.users(qemu, zig)
    original = a.build_users
    def build_users(root, output):
        original(root, output)
        sdk = root/'src/user_runtime/sdk'
        flags = [zig, 'cc', '-std=c11', '-target', 'x86_64-linux-musl', '-nostdlib', '-ffreestanding',
                 '-fno-stack-protector', '-fno-unwind-tables', '-fno-asynchronous-unwind-tables',
                 '-mno-red-zone', '-Oz', '-g0', '-Werror', '-Wall', '-Wextra', '-fPIC',
                 '-ffunction-sections', '-fdata-sections', '-fvisibility=hidden', '-shared',
                 '-Wl,-e,_start,--gc-sections,-s,--hash-style=sysv,-z,now,-z,relro,--build-id=none,-z,max-page-size=4096']
        a.capture([*flags, sdk/'start.S', sdk/'runtime.c', sdk/'threads.c', sdk/'thread.S',
                   root/'src/user_runtime/apps/network6.c', '-o', output/'users/network'])
        n.require((output/'users/network').stat().st_size <= 16*1024, 'bounded real UDP6 Ring3 ELF')
    a.build_users = build_users
    return a


def build(a, root, output, mode):
    output.mkdir(parents=True,exist_ok=True)
    features = ['network-udp6-probe']+(['network-msix-probe'] if mode=='msix' else [])
    binary = a.build_kernel(candidate=None if root==ROOT else root, output=output, features=features)
    result = json.loads((output/'kernel-build.json').read_text(encoding='utf-8'))
    n.require(result['build']['exit_code']==result['clippy']['exit_code']==0, 'strict UDP6 guest build')
    result['entry_layout'] = s.entry_layout(output/'kernel/x86_64-unknown-none/release/elara-user-kernel')
    return binary,result


def wire(out):
    frames = list(re.finditer(r'^SOCKET_NIC_TX index=([01]) hex=([0-9a-f]+)$',out,re.M))
    addresses = [bytes.fromhex('20010db8000000000000000000000001'),
                 bytes.fromhex('20010db8000000000000000000000002')]
    datagrams, dads, solicitations, advertisements = [[],[]], [0,0], [0,0], [0,0]
    first_udp, dad_offsets, total = len(out), [None,None], 0
    for match in frames:
        side,frame = int(match[1]),bytes.fromhex(match[2])
        total += len(frame)
        own,peer = addresses[side],addresses[1-side]
        mac,other = bytes([2,0,0,0,0,side+1]),bytes([2,0,0,0,0,2-side])
        n.require(62<=len(frame)<=1514 and frame[6:12]==mac and frame[12:14]==b'\x86\xdd', 'exact UDP6 Ethernet source and protocol')
        ip = frame[14:]
        first,length,protocol,hop,source,destination = struct.unpack_from('!IHBB16s16s',ip)
        n.require(first==0x60000000 and len(ip)==40+length, 'exact unfragmented IPv6 header and length')
        segment = ip[40:]
        pseudo = source+destination+struct.pack('!I3xB',length,protocol)
        n.require(n.checksum(pseudo+segment)==0, 'independent IPv6 transport checksum')
        if protocol==17:
            first_udp = min(first_udp,match.start())
            n.require(source==own and destination==peer and hop==64 and frame[:6]==other, 'exact connected IPv6 wire tuple')
            n.require(len(segment)>=8, 'bounded UDP6 header')
            local,remote,size,check = struct.unpack_from('!HHHH',segment)
            n.require(local==22000+side and remote==22001-side and size==length and check!=0, 'exact UDP6 ports length and mandatory checksum')
            datagrams[side].append(segment[8:])
        else:
            n.require(protocol==58 and hop==255 and len(segment)>=24 and segment[1]==0, 'ND next header hop limit and code')
            target = segment[8:24]
            if segment[0]==135:
                n.require(segment[4:8]==bytes(4), 'NS reserved fields')
                if source==bytes(16):
                    n.require(target==own and len(segment)==24, 'exact DAD target and absent source option')
                    dads[side]+=1
                    dad_offsets[side]=match.start()
                else:
                    n.require(source==own and target==peer and segment[24:]==bytes([1,1])+mac, 'exact neighbor solicitation address and option')
                    solicitations[side]+=1
                multicast = bytes.fromhex('ff0200000000000000000001ff')+target[-3:]
                n.require(destination==multicast and frame[:6]==bytes([0x33,0x33,0xff])+target[-3:], 'exact solicited-node L3 and L2 mapping')
            else:
                n.require(segment[0]==136 and source==own and destination==peer and target==own
                          and segment[4:8]==bytes([0x60,0,0,0]) and segment[24:]==bytes([2,1])+mac
                          and frame[:6]==other, 'exact solicited neighbor advertisement and option')
                advertisements[side]+=1
    payload = bytes(i^0x5a for i in range(96))
    n.require(datagrams==[[payload,b'',b'!'],[payload,b'']], 'five exact bidirectional UDP6 messages including empty datagrams')
    n.require(dads==[1,1] and all(solicitations) and all(advertisements), 'both real DAD probes and both neighbor resolutions')
    for side in [0,1]:
        queued = re.findall(r'RING3_UDP6_DAD index='+str(side)+r' state=ProbeQueued now_ms=([0-9]+)',out)
        waiting = list(re.finditer(r'RING3_UDP6_DAD index='+str(side)+r' state=Waiting [{] until: ([0-9]+) [}] now_ms=([0-9]+)',out))
        preferred = list(re.finditer(r'RING3_UDP6_DAD index='+str(side)+r' state=Preferred now_ms=([0-9]+)',out))
        n.require(len(queued)==len(waiting)==len(preferred)==1, 'unique real DAD lifecycle')
        until,anchored = map(int,waiting[0].groups())
        n.require(until==anchored+1000 and int(queued[0])<=anchored
                  and int(preferred[0][1])>=until
                  and dad_offsets[side]<waiting[0].start()<preferred[0].start()<first_udp, 'DAD really waits one second after backend handoff before UDP6')
    for suffix in ['EXEC_CLOEXEC_OK','FORK_EXEC_OK','CLIENT_OK','SERVER_OK']:
        n.require(out.count('RING3_UDP6_'+suffix)==1, 'unique real UDP6 user marker: '+suffix)
    lifecycle = re.findall(r'RING3_SOCKET_LIFECYCLE actors=0 sockets=0 references=0 tx=([0-9]+) rx=([0-9]+)',out)
    n.require(len(lifecycle)==1 and tuple(map(int,lifecycle[0]))==(total,total), 'UDP6 lifecycle and exact wire byte totals')
    return {'frames':len(frames),'wire_bytes':total,'dad_probes':dads, 'solicitations':solicitations,
            'advertisements':advertisements,'udp_datagrams':[len(x) for x in datagrams],
            'actual_fork_exec_cloexec':True, 'final_actors':0,'final_sockets':0,'final_references':0}


def wire_controls(out):
    frame = next(m for m in re.finditer(r'^SOCKET_NIC_TX index=([01]) hex=([0-9a-f]+)$',out,re.M)
                 if bytes.fromhex(m[2])[20]==17)
    broken = bytearray.fromhex(frame[2])
    broken[-1] ^= 1
    changed = out[:frame.start(2)]+broken.hex()+out[frame.end(2):]
    preferred = re.search(r'(RING3_UDP6_DAD index=0 state=Preferred now_ms=)([0-9]+)',out)
    early = out[:preferred.start(2)]+'0'+out[preferred.end(2):]
    controls = [(changed,'independent IPv6 transport checksum'),
                (early,'DAD really waits one second after backend handoff before UDP6')]
    results=[]
    for candidate,reason in controls:
        try:
            wire(candidate)
        except AssertionError as error:
            n.require(str(error)==reason, 'designated independent UDP6 oracle rejection')
            results.append({'rejected':reason})
        else:
            raise AssertionError('missing UDP6 wire authority: '+reason)
    return results


def guests(a,binary,output,mode,*,cpu='max',failure=None):
    original_wire,extra = s.wire,s.EXTRA
    s.wire = lambda out: {'udp6':wire(out),'oracle_controls':wire_controls(out)}
    s.EXTRA = EXTRA
    try:
        return s.guests(a,binary,output,mode,cpu=cpu,failure=failure)
    finally:
        s.wire,s.EXTRA = original_wire,extra


def hardware_controls(args):
    cases = [('sdk-address-order','src/user_runtime/sdk/elara.h',
              'el_u64 r[8]={5,port,high,low,rights,', 'el_u64 r[8]={5,port,low,high,rights,'),
             ('actual-open-dispatch','src/user_runtime/sockets/mod.rs',
              '5 => sockets.open_udp6(pid, udp6::request(header)),',
              '5 => if false { sockets.open_udp6(pid, udp6::request(header)) } else { Err(Errno::NotImplemented) },')]
    results=[]
    for name,file,old,new in cases:
        output=OUT/'controls'/name
        root=output/'source'
        s.source_copy(root)
        path=root/file
        text=path.read_text(encoding='utf-8')
        n.require(text.count(old)==1, 'unique actual Ring3 UDP6 authority: '+name)
        path.write_text(text.replace(old,new,1),encoding='utf-8')
        a=users(args.qemu,args.zig)
        binary,compiled=build(a,root,output,'intx')
        result=guests(a,binary,output,'intx',failure='RING3_SOCKET_PROGRAM')
        results.append({'name':name,'file':file,'build':compiled,'guest':result})
    return results


def assert_runs(value):
    runs=s.qemu_runs(value['evidence'])
    n.require(len(runs)==16 and Counter(r.get('exit_code',r.get('exit')) for r in runs)=={33:14,35:2}, 'fourteen positive and two designated negative boots')
    for run in runs:
        for at,arg in enumerate(run['command']):
            if arg=='-netdev': n.require(run['command'][at+1].startswith('hubport,'), 'only internal QEMU hub networking')
            if arg in ['-nic','-net']: n.require(run['command'][at+1]=='none', 'no implicit host network')
    positives=value['evidence']['udp6']
    n.require(len(positives)==4 and {(x['guests']['mode'],x['guests']['cpu']) for x in positives}
              =={(m,c) for m in ['intx','msix'] for c in ['max','core2duo']}, 'all four distinct CPU and IRQ paths')
    for group in positives:
        guests=group['guests']
        n.require(group['build']['build']['exit_code']==group['build']['clippy']['exit_code']==0
                  and len(guests['runs'])==2, 'strict build and fresh/reboot pair')
        for index,run in enumerate(guests['runs']):
            out=run['stdout']
            n.require(run['exit_code']==33 and 'USER_ACCEPTANCE_OK' in out
                      and ('DATA_CREATED' if index==0 else 'DATA_RETAINED') in out, 'actual complete fresh/reboot guest')
            n.require(run['independent_wire']['socket']=={'udp6':wire(out),'oracle_controls':wire_controls(out)},
                      'recheck original UART bytes with independent IPv6 and DAD oracles')
    controls=value['evidence']['controls']
    n.require({c['name'] for c in controls}=={'sdk-address-order','actual-open-dispatch'} and len(controls)==2,
              'both named actual Ring3 hardware controls')
    for control in controls:
        n.require(control['build']['build']['exit_code']==control['build']['clippy']['exit_code']==0,
                  'control compile failure never counts as evidence')
        n.require(len(control['guest']['runs'])==1, 'one designated failure boot')
        run=control['guest']['runs'][0]
        n.require(run['exit_code']==35 and 'FAIL ' in run['stdout']
                  and 'RING3_SOCKET_PROGRAM' in run['stdout'] and 'USER_ACCEPTANCE_OK' not in run['stdout'],
                  'actual Ring3 control assertion, never a timeout')
    regressions=value['evidence']['regressions']
    n.require(len(regressions)==3 and {r['kind'] for r in regressions}=={'udp','tcp','listener'},
              'same-source UDP4 TCP4 and shared listener regressions')


def verify(path):
    value=json.loads(path.read_text(encoding='utf-8'))
    n.require(value['schema']=='elara.udp6-ring3.v1' and value['status']=='milestone_passed', 'formal real UDP6 Ring3 receipt')
    n.require(value['source']==u.snapshot() and value['historical_receipts']==historical()
              and value['unchanged_runtime']==unchanged_runtime(), 'same exact source and history')
    shared=value['evidence']['shared']
    identities=re.findall(r'^test (\S+) \.\.\. ok$',shared['tests']['output'],re.M)
    runtime.census.validate(identities)
    n.require(identities==shared['test_identities'] and shared['tests']['exit']==0, 'all exact shared tests really executed')
    for key in ['formatting','no_std','user_no_std','clippy','compile_tests']:
        n.require(shared[key]['exit']==0, 'successful shared '+key)
    n.require(all(r['exit']==0 for r in shared['roots']), 'both root-library regressions')
    assert_runs(value)
    n.require(value['public_network_connections']==0 and value['host_network_configuration_changes'] is False, 'private hardware scope')
    print('UDP6_RING3_RECEIPT_OK shared=660 boots=16 udp6_boots=8 regressions=6 hardware_controls=2',flush=True)


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--stage',choices=['probe','controls','full'],default='probe')
    parser.add_argument('--mode',choices=['intx','msix'],default='intx')
    parser.add_argument('--cpu',choices=['max','core2duo'],default='max')
    parser.add_argument('--qemu',type=Path)
    parser.add_argument('--zig',type=Path)
    parser.add_argument('--receipt',type=Path,default=OUT/'development.json')
    parser.add_argument('--verify-receipt',type=Path)
    args=parser.parse_args()
    if args.verify_receipt:
        verify(args.verify_receipt)
        return
    formal=args.stage=='full'
    path=(ROOT/args.receipt).resolve()
    n.require(args.qemu and args.zig and args.qemu.is_file() and args.zig.is_file(), 'existing QEMU and Zig required')
    n.require(path.is_relative_to(ROOT.resolve()) and not (formal and path.exists()), 'new local formal receipt only')
    n.require(formal or path.is_relative_to((ROOT/'target').resolve()), 'development stays in target')
    OUT.mkdir(parents=True,exist_ok=True)
    before,history,unchanged=u.snapshot(),historical(),unchanged_runtime()
    evidence={'formatting':n.run(['rustfmt','--check','--edition=2021','--config',
        'reorder_modules=false,skip_children=true',ROOT/'src/user_runtime/baremetal/socket_probe.rs',
        ROOT/'src/user_runtime/baremetal/socket_probe/udp6/mod.rs',ROOT/'src/user_runtime/baremetal/main.rs'],env=n.environment())}
    if formal:
        dependency,flags=runtime.p.dependency(False)
        evidence['dependency']=dependency
        evidence['shared']=s.policy(flags)
    if args.stage!='controls':
        matrix=[(m,c) for m in ['intx','msix'] for c in ['max','core2duo']] if formal else [(args.mode,args.cpu)]
        evidence['udp6']=[]
        for mode,cpu in matrix:
            output=OUT/(mode+'-'+cpu)
            a=users(args.qemu,args.zig)
            binary,compiled=build(a,ROOT,output,mode)
            result=guests(a,binary,output,mode,cpu=cpu)
            evidence['udp6'].append({'build':compiled,'guests':result})
    if args.stage in ['controls','full']:
        evidence['controls']=hardware_controls(args)
    if formal:
        import listener_acceptance as listener
        evidence['regressions']=[]
        for kind,mode in [('udp','intx'),('tcp','msix'),('listener','intx')]:
            output=OUT/('regression-'+kind)
            a=s.users(args.qemu,args.zig)
            binary,compiled=s.build(a,ROOT,output,mode,tcp=kind=='tcp',listener=kind=='listener')
            run=s.guests if kind=='udp' else s.tcp_guests if kind=='tcp' else listener.guests
            evidence['regressions'].append({'kind':kind,'build':compiled,'guests':run(a,binary,output,mode)})
    n.require(u.snapshot()==before and historical()==history and unchanged_runtime()==unchanged, 'unchanged source during complete acceptance')
    value={'schema':'elara.udp6-ring3.v1','status':'milestone_passed' if formal else 'development_passed',
           'source':before,'historical_receipts':history,'unchanged_runtime':unchanged,'evidence':evidence,
           'shared_tests':660 if formal else None,'scope':'real Ring3 connected UDP6, Ethernet DAD and ND, original Runtime/VirtIO/DMA/IRQ',
           'public_network_connections':0,'host_network_configuration_changes':False,
           'not_verified':['IPv6 public Internet or physical NIC','TCP6/RA/SLAAC/full NUD','per-socket wire attribution/fair/SMP queues','TLS and remaining network matrix']}
    if formal: assert_runs(value)
    path.parent.mkdir(parents=True,exist_ok=True)
    with path.open('x' if formal else 'w',encoding='utf-8',newline='\n') as f:
        f.write(json.dumps(value,ensure_ascii=False,indent=2)+'\n')
        f.flush()
        os.fsync(f.fileno())
    n.require(json.loads(path.read_text(encoding='utf-8'))==value, 'full JSON roundtrip')
    print('UDP6_RING3_OK status='+value['status']+' boots='+str(len(s.qemu_runs(evidence)))+' public_network_connections=0',flush=True)


if __name__=='__main__':
    main()
