"""Real selected DHCP NSS and withdrawal; QEMU private user backend only."""
from __future__ import annotations
import argparse
import ast
import hashlib
import io
import json
import os
from pathlib import Path
import re
import shutil
import sys
import tarfile
sys.dont_write_bytecode=True
import dhcp_dns_ring3_acceptance as prior
import dhcp_dns_resolver_acceptance as native
ROOT=prior.ROOT
require=prior.require

def users(qemu,zig):
    app=prior.users(qemu,zig);original=app.build_users
    def build(root,output):
        original(root,output)
        linked=output/'nss-selected-elf'
        app.capture([sys.executable,'-X','utf8','-B','-u',ROOT/'tools/network/user_nss_selected_acceptance.py',
                     '--out-dir',linked,'--zig',zig,'--elf-only','--application','--separate-objects'])
        require(native.elf_report(linked/'nss-selected.elf')['bytes']<=16384,'original actual app ELF limit')
        shutil.copy2(linked/'nss-selected.elf',output/'users/network')
    app.build_users=build;return app

def disk(app,output):
    path,volume,fixture=prior.sockets.socket_disk(app,output);stream=io.BytesIO()
    entries=[('etc/nss-dns.conf',b'dhcp 1 0\n',0o444),
             ('etc/nsswitch.conf',b'hosts: files dns\n',0o444),
             ('etc/hosts',b'203.0.113.9 local.elara\n',0o444),
             # Unreadable and malformed: successful DHCP NSS cannot use this.
             ('etc/resolv.conf',b'INVALID MUST NOT BE READ\n',0)]
    with tarfile.open(fileobj=stream,mode='w',format=tarfile.USTAR_FORMAT) as archive:
        with tarfile.open(fileobj=io.BytesIO(volume),mode='r') as old:
            for member in old.getmembers():archive.addfile(member,old.extractfile(member))
        for name,body,permissions in entries:
            info=tarfile.TarInfo(name);info.size,info.mode,info.mtime=len(body),permissions,0
            archive.addfile(info,io.BytesIO(body))
    volume=stream.getvalue();require(len(volume)<=1024*1024,'original boot archive limit')
    with path.open('r+b') as stream:stream.seek(1024*1024);stream.write(volume)
    return path,volume,fixture

def wire(text):
    markers=['NSS_SELECTED_CONFIG_OK static_resolv=unread','DHCP_RING3_BOUND ticks=',
             'NSS_SELECTED_ADDRESS hex=','DHCP_RING3_STOPPED ticks=',
             'NSS_SELECTED_WITHDRAWN_OK no_send=true']
    require(all(text.count(m)==1 for m in markers),'unique selected NSS and DHCP markers')
    bound,answer,stop=text.index(markers[1]),text.index(markers[2]),text.index(markers[3])
    require(bound<answer<stop<text.index(markers[4]),'bound lookup then stop and rejected lookup')
    require(text.index(markers[0])<answer,'actual fixed guest configuration precedes result')
    events=list(re.finditer(r'^EXTERNAL_NIC_(TX|RX) hex=([0-9a-f]+)$',text,re.M))
    require(events,'actual independently captured NIC frames')
    dhcp=[];queries=[];answers=[];arp=0
    for event in events:
        direction,encoded=event.groups();frame=bytes.fromhex(encoded)
        require(len(frame)>=14,'actual Ethernet header')
        if direction=='TX':require(event.start()<stop,'no frame after configuration withdrawal')
        if frame[12:14]==b'\x08\x06':arp+=1;continue
        packet=prior.parse_udp(frame);ports=(packet['source_port'],packet['target_port'])
        if ports in [(68,67),(67,68)]:
            item=prior.dhcp_options(packet['payload'])
            require(item['xid']==prior.XID and item['chaddr']==prior.MAC,'actual DHCP transaction identity')
            require(event.start()<bound,'DHCP acquisition precedes publication')
            dhcp.append((direction,item));continue
        require(ports in [(53000,53),(53,53000)],'only selected DNS UDP flow')
        require(bound<event.start()<answer,'DNS frames belong to the live applied publication')
        if direction=='TX':
            require(ports==(53000,53) and packet['source_ip']==prior.CLIENT and packet['target_ip']==prior.DNS,'published DNS peer and DHCP client route')
            queries.append(prior.parse_dns(packet['payload']))
        else:
            require(ports==(53,53000) and packet['source_ip']==prior.DNS and packet['target_ip']==prior.CLIENT,'bound DNS return flow')
            answers.append(prior.parse_dns(packet['payload']))
    stages=[(direction,item['type']) for direction,item in dhcp]
    require(stages==[('TX',1),('RX',2),('TX',3),('RX',5)],'complete exact DHCP DORA')
    ack=dhcp[-1][1]
    require(ack['yiaddr']==prior.CLIENT and prior.option_ip(ack['options'],6)==[prior.DNS],'ACK publishes actual client and DNS')
    require(prior.option_ip(ack['options'],3)==[prior.GATEWAY],'ACK publishes gateway')
    require(len(queries)==len(answers)==1,'one actual bound lookup transaction')
    q,a=queries[0],answers[0]
    require(q['id']==0x4453 and q['questions']==[('www.baidu.com',1,1)],'approved host A question and nonce')
    require(a['id']==q['id'] and a['questions']==q['questions'] and a['flags']&0x8000 and a['flags']&15==0,'actual matching successful DNS response')
    address=re.search(r'^NSS_SELECTED_ADDRESS hex=([0-9a-f]{8})$',text,re.M)
    require(address is not None,'one full actual NSS IPv4 result')
    reported='.'.join(str(b) for b in bytes.fromhex(address[1]))
    aliases={owner:value for owner,value,_ in a['answers'] if not re.fullmatch(r'[0-9.]+',value)}
    reachable={'www.baidu.com'};current='www.baidu.com'
    for _ in range(8):
        if current in aliases:current=aliases[current];reachable.add(current)
    require(any(owner in reachable and value==reported for owner,value,_ in a['answers']),'NSS result belongs to captured DNS answer chain')
    return {'frames':len(events),'arp':arp,'dhcp_stages':[list(stage) for stage in stages],'dns_transactions':1,'resolved_address':reported,
            'static_resolv_read':False,'post_withdrawal_frames':0,'public_origin_reachability_proven':False}

def controls(text):
    event=next(m for m in re.finditer(r'^EXTERNAL_NIC_TX hex=([0-9a-f]+)$',text,re.M) if prior.parse_control_dns(m[1]))
    anchor=re.search(r'^DHCP_RING3_STOPPED ticks=[0-9]+\n',text,re.M).group()
    cases=[('post-withdrawal-wire',text.replace(anchor,anchor+event[0]+'\n',1),'no frame after configuration withdrawal'),
           ('false-result',re.sub(r'(?m)^NSS_SELECTED_ADDRESS hex=[0-9a-f]{8}$','NSS_SELECTED_ADDRESS hex=00000000',text),'NSS result belongs to captured DNS answer chain')]
    result=[]
    for name,changed,expected in cases:
        require(changed!=text,'exact oracle counterexample '+name)
        try:wire(changed)
        except AssertionError as error:
            require(str(error)==expected,'designated wire rejection '+name);result.append({'name':name,'rejected':expected})
        else:raise AssertionError('accepted wire counterexample '+name)
    return result

def boot(app,binary,output,index):
    path,volume,fixture=disk(app,output)
    args=[app.QEMU,'-machine','pc','-accel','tcg','-cpu','max','-smp','2','-m','20M',
          '-object','memory-backend-ram,id=mem0,size=10M','-object','memory-backend-ram,id=mem1,size=10M',
          '-numa','node,nodeid=0,cpus=0,memdev=mem0','-numa','node,nodeid=1,cpus=1,memdev=mem1',
          '-numa','dist,src=0,dst=1,val=21','-drive',f'file={path},format=raw,if=none,id=asyncblock,cache=writeback',
          '-device','virtio-blk-pci,disable-legacy=on,drive=asyncblock,addr=4','-display','none','-serial','stdio',
          '-monitor','none','-no-reboot','-nic','none','-device','isa-debug-exit,iobase=0xf4,iosize=0x04','-kernel',binary,
          '-netdev','user,id=external,net=10.0.2.0/24,host=10.0.2.2,dns=10.0.2.3,dhcpstart=10.0.2.15,ipv6=off',
          '-device','virtio-net-pci,disable-legacy=on,netdev=external,mac=02:00:00:00:00:01,addr=5']
    result=app.capture_vm(args,33)
    raw=output/('raw-boot-'+str(index)+'.json')
    with raw.open('x',encoding='utf-8',newline='\n') as stream:
        json.dump(result,stream,ensure_ascii=False,indent=2);stream.write('\n');stream.flush();os.fsync(stream.fileno())
    require(json.loads(raw.read_text(encoding='utf-8'))==result,'immediate complete raw boot roundtrip')
    text=result['stdout']
    for marker in ['USER_ACCEPTANCE_OK','PASS ring3_dhcp_dns_applied_query_binding_revocation','NSS_SELECTED_WITHDRAWN_OK no_send=true']:
        require(marker in text,'actual complete guest acceptance '+marker)
    require('FAIL ' not in text,'no guest failure')
    result['selected_wire']=wire(text);result['wire_controls']=controls(text)
    with path.open('rb') as f:
        f.seek(1024*1024);require(f.read(len(volume))==volume,'unchanged boot volume')
        f.seek(-512,2);require(f.read(512)==fixture,'unchanged disk fixture')
    return result

def verify(path):
    value=json.loads(path.read_text(encoding='utf-8'))
    require(value['schema']=='elara.network-nss-selected-ring3.v1' and value['fresh_boots']==2,'actual two-boot receipt')
    require(value['host_network_configuration_changes'] is False and value['backend']=='QEMU user only','private backend boundary')
    before=value['source']['entries'];now=prior.unified.snapshot()['entries']
    changed=[key for key in set(before)|set(now) if before.get(key)!=now.get(key)]
    if changed:
        self_name=Path(__file__).relative_to(ROOT).as_posix()
        require(changed==[self_name],'no production or other tool drift')
        frozen=path.parent/'frozen-runner.py'
        require(frozen.is_file() and native.digest(frozen)==before[self_name],'exact recorded runner source preserved')
        old=frozen.read_text(encoding='utf-8');current=Path(__file__).read_text(encoding='utf-8')
        normalized=old.replace("'dhcp_stages':stages,","'dhcp_stages':[list(stage) for stage in stages],")
        require(normalized!=old,'one tuple/list serialization correction')
        old_functions={f.name:ast.dump(f,include_attributes=False) for f in ast.parse(normalized).body if isinstance(f,ast.FunctionDef)}
        new_functions={f.name:ast.dump(f,include_attributes=False) for f in ast.parse(current).body if isinstance(f,ast.FunctionDef)}
        for name in ['users','disk','wire','controls','boot']:
            require(old_functions[name]==new_functions[name],'same executed boundary/oracle after JSON representation fix '+name)
    require(native.elf_report(path.parent/'users/network')==value['elf'],'actual bounded executed app artifact')
    require(native.digest(path.parent/'kernel.bin')==value['kernel_sha256'],'actual kernel artifact')
    require(len(value['boots'])==2,'two preserved raw boots')
    for result in value['boots']:
        require(result['exit_code']==33 and 'USER_ACCEPTANCE_OK' in result['stdout'] and 'FAIL ' not in result['stdout'],'actual complete accepted boot')
        require(wire(result['stdout'])==result['selected_wire'],'independent raw wire replay')
        require(controls(result['stdout'])==result['wire_controls'],'independent necessity oracle replay')
        require('EXTERNAL_NETWORK_LIFECYCLE actors=0 sockets=0 references=0' in result['stdout'] and 'EXTERNAL_DMA_RECLAIM pages=3' in result['stdout'],'zero original lifecycle and DMA reclaim')
    require(json.loads(json.dumps(value,ensure_ascii=False))==value,'JSON primitive roundtrip')
    print('NSS_SELECTED_RING3_VERIFIED boots=2 fresh_boots=0 runner_serialization_fix='+str(bool(changed)).lower(),flush=True)

def main():
    platform=Path('D:/develop/workspace/rust_workspace/elara_os/target/platform-tools')
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--out-dir',type=Path)
    p.add_argument('--verify-receipt',type=Path)
    p.add_argument('--zig',type=Path,default=platform/'zig-x86_64-windows-0.14.1/zig.exe')
    p.add_argument('--qemu',type=Path,default=platform/'qemu-20260811/qemu-system-x86_64.exe')
    p.add_argument('--mode',choices=['intx','msix'],default='intx');args=p.parse_args()
    if args.verify_receipt:verify(args.verify_receipt.resolve());return
    require(args.out_dir is not None,'explicit fresh target output directory')
    out=(ROOT/args.out_dir).resolve();require(out.is_relative_to((ROOT/'target').resolve()) and not out.exists(),'fresh target evidence')
    require(args.zig.is_file() and args.qemu.is_file(),'actual compiler and QEMU paths');out.mkdir(parents=True)
    before=prior.unified.snapshot();app=users(args.qemu,args.zig);app.QEMU=args.qemu;app.ZIG=args.zig
    features=['network-dhcp-dns-probe']+(['network-msix-probe'] if args.mode=='msix' else [])
    binary=app.build_kernel(output=out,features=features)
    manifest=json.loads((out/'kernel-build.json').read_text(encoding='utf-8'))
    require(manifest['build']['exit_code']==manifest['clippy']['exit_code']==0,'strict kernel build and clippy')
    require(prior.unified.snapshot()==before,'same source before boots')
    boots=[boot(app,binary,out,index) for index in [1,2]]
    require(prior.unified.snapshot()==before,'same source after boots')
    e={'schema':'elara.network-nss-selected-ring3.v1','scope':'development_passed','source':before,'fresh_boots':2,
       'mode':args.mode,'host_network_configuration_changes':False,'backend':'QEMU user only','build':manifest,
       'elf':native.elf_report(out/'users/network'),'kernel_sha256':native.digest(binary),'boots':boots,
       'not_claimed':['getent/curl integration','mixed fixed/DHCP CLI ELF','TLS/HTTPS','public origin access','physical NIC']}
    path=out/'acceptance.json'
    with path.open('x',encoding='utf-8',newline='\n') as stream:
        json.dump(e,stream,ensure_ascii=False,indent=2);stream.write('\n');stream.flush();os.fsync(stream.fileno())
    require(json.loads(path.read_text(encoding='utf-8'))==e,'complete receipt roundtrip')
    print('NSS_SELECTED_RING3_OK boots=2 mode='+args.mode+' elf='+str(e['elf']['bytes']),flush=True)

if __name__=='__main__':main()
