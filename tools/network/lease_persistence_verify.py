"""Independent raw-disk/wire/TLS audit and streaming archive re-import."""
from __future__ import annotations
import argparse
import copy
import hashlib
import json
from pathlib import Path, PurePosixPath
import re
import sys
import tarfile
sys.dont_write_bytecode=True
import netd_renewal_wire as wire
import https_link_recovery_verify as wire_audit
import lease_persistence_artifacts as artifacts

ROOT=Path(__file__).resolve().parents[2]


def require(value,reason):
    if not value: raise AssertionError(reason)


def sha(data): return hashlib.sha256(data).hexdigest()
def word(data,at): return int.from_bytes(data[at:at+8],'little')


def fnv(data):
    result=0xcbf29ce484222325
    for byte in data: result=((result^byte)*0x100000001b3)&0xffffffffffffffff
    return result


def journal(data):
    require(len(data)==74752,'two complete real journal banks')
    banks=[]
    for bank in range(2):
        start=bank*37376;header=data[start:start+512];payload=data[start+512:start+37376]
        if not any(header) and not any(payload): continue
        require(header[:8]==b'ELARAD04' and word(header,8)>0 and not any(header[32:]) and
                word(header,16)==fnv(payload) and word(header,24)==fnv(header[:24]),'journal atomic snapshot checksums')
        entries={}
        for index in range(8):
            item=payload[index*4608:(index+1)*4608];n=word(item,0);size=word(item,8)
            if not n:
                require(not any(item),'unused journal item entirely zero');continue
            require(7<=n<256 and size<=4096 and item[511] in (0,1) and
                    not any(item[16+n:511]) and not any(item[512+size:]),'bounded complete journal item')
            name=item[16:16+n].decode('utf-8')
            require(name.startswith('/data/') and name not in entries,'unique data path')
            entries[name]=(item[511],item[512:512+size])
        banks.append((word(header,8),entries))
    require(len({b[0] for b in banks})==len(banks),'distinct journal sequences')
    return sorted(banks)


def saved(data):
    require(len(data)==160 and data[:8]==b'ENDL0001','saved record version and length')
    require(word(data,8)==160 and word(data,16)>0 and word(data,24)==1 and word(data,32)==1 and
            word(data,40) in (0,1) and not any(data[128:152]),'saved record identity and reconfirm policy')
    require(word(data,152)==fnv(data[:152]),'saved record checksum')
    if word(data,40):
        require(word(data,48)==1 and 0<data[56]<224 and data[56]!=127 and data[60]<=32 and
                data[61]<=7 and not any(data[62:64]) and not any(data[112:128]) and
                word(data,80)<word(data,88)<word(data,96)<word(data,104),'historical lease fields and times')
    else: require(not any(data[48:128]),'tombstone cannot resurrect prior lease')
    return dict(sequence=word(data,16),present=word(data,40),address=data[56:60],
                obtained=word(data,80),expires=word(data,104))


def saved_matches(data,boot,server):
    saved(data)
    ack=wire_audit.dhcp_rows(server['events'])[-1]
    options=ack['options'];raw=wire_audit.FRAME.sub('',boot['stdout'])
    observations=re.findall(r'^NETD_LEASE generation=[0-9]+ pid=[0-9]+ xid=([0-9]+) obtained=([0-9]+) address=([0-9.]+) tick=[0-9]+$',raw,re.M)
    require(len(observations)==1,'one actual committed lease observation')
    xid,obtained,address=observations[0];obtained=int(obtained)
    require(int(xid)==ack['xid'] and address=='.'.join(map(str,ack['yiaddr'])),
            'committed lease belongs to this boot ACK')
    expected=bytearray(80);expected[:8]=(1).to_bytes(8,'little');expected[8:12]=ack['yiaddr']
    mask=int.from_bytes(options[1],'big');prefix=mask.bit_count()
    require(mask==((0xffffffff<<(32-prefix))&0xffffffff),'contiguous ACK mask')
    expected[12]=prefix
    for bit,offset,value in [(0,16,options.get(3,b'')[:4]),(1,20,options.get(6,b'')[:4]),
                             (2,24,options.get(6,b'')[4:8])]:
        if value: expected[13]|=1<<bit;expected[offset:offset+4]=value
    expected[28:32]=options[54]
    duration=int.from_bytes(options[51],'big')
    for offset,seconds in [(32,0),(40,int.from_bytes(options.get(58,(duration//2).to_bytes(4,'big')),'big')),
                           (48,int.from_bytes(options.get(59,(duration*7//8).to_bytes(4,'big')),'big')),(56,duration)]:
        expected[offset:offset+8]=(obtained+seconds*1000).to_bytes(8,'little')
    require(data[48:128]==expected,'all persisted lease fields match this boot ACK and monotonic clock')


def boot_check(boot,server,epoch,hint):
    raw=boot['stdout'];text=wire_audit.FRAME.sub('',raw)
    require(boot['exit_code']==33 and 'SERVICE_INIT_FAIL' not in text,'real guest/init success')
    for marker in ['USER_ACCEPTANCE_OK','SERVICE_RESOURCES_BALANCED',
                   'HTTPS_LIFECYCLE_FINAL actors=0 sockets=0 references=0','EXTERNAL_DMA_RECLAIM pages=3',
                   'HTTPS_LIFECYCLE_SHELL_COMPLETE status=47','SERVICE_BOOT_EPOCH '+str(epoch)+'\n']:
        require(text.count(marker)==1,'unique guest completion '+marker)
    require('EXTERNAL_GUEST_CONFIG ipv4=unconfigured gateway=none' in text and
            'dhcp_only=true' in text and 'dhcp_control=false query=true tcp443=true' in text,
            'no saved static configuration; split real authority')
    require('TLS_TIME_SOURCE source=rtc quality=unverified policy=fixture_operator_assertion' in text,
            'explicit fixture time, no production claim')
    command=boot['command'];netdev=command[command.index('-netdev')+1]
    require(command[command.index('-nic')+1]=='none' and
            re.fullmatch(r'socket,id=external,connect=127[.]0[.]0[.]1:[1-9][0-9]{0,4}',netdev),
            'loopback-only QEMU Ethernet fixture')
    for direction in ('TX','RX'):
        require([encoded for d,encoded in wire_audit.FRAME.findall(raw) if d==direction] ==
                [event['hex'] for event in server['events'] if event['direction']==direction],
                'independent backend/UART complete '+direction)
    rows=wire_audit.dhcp_rows(server['events'])
    require([row['kind'] for row in rows]==[1,2,3,5] and
            [row['direction'] for row in rows]==['TX','RX','TX','RX'] and
            len({row['xid'] for row in rows})==1,'each boot requires new complete on-wire DORA')
    discover,offer,request,ack=rows
    require(discover['ciaddr']==bytes(4) and discover['options'].get(50)==hint and
            54 not in discover['options'],'DISCOVER uses exact persisted hint only')
    require(request['options'][50]==offer['yiaddr']==ack['yiaddr'] and
            request['options'][54]==offer['options'][54]==ack['options'][54], 'fresh selected server and address')
    probe=[]
    for index,event in enumerate(server['events']):
        data=bytes.fromhex(event['hex'])
        if event['direction']!='TX': continue
        if index<=ack['ordinal'] and data[12:14]==b'\x08\x00':
            require(data[26:30]==bytes(4),'no IPv4 restored before new ACK')
        if data[12:14]==b'\x08\x06' and data[28:32]==bytes(4) and data[38:42]==ack['yiaddr']:
            probe.append(index)
    require(probe and min(probe)>ack['ordinal'],'new ACK requires original ARP conflict probing')
    require(not server['errors'] and len(server['rows'])==1,'one actual TLS server exchange')
    row=server['rows'][0]
    require(row['tls'] in ('TLSv1.2','TLSv1.3') and row['source']==ack['yiaddr'].hex() and row['port']==54000,
            'actual encrypted TLS exchange under newly confirmed address')
    require(bytes.fromhex(row['request_hex']).startswith(b'GET /robots.txt HTTP/1.1\r\nHost: fixture.elara\r\n') and
            bytes.fromhex(row['response_hex']).endswith(b'ELARA_REAL_RING3_TLS_FIXTURE_OK\n'), 'actual HTTPS request/response')
    part=text.split('PUBLIC_CURL_BEGIN\n',1)[1].split('PUBLIC_CURL_END\n',1)[0]
    require('HTTP/1.1 200 OK' in part and 'ELARA_REAL_RING3_TLS_FIXTURE_OK' in part and
            re.search(r'^0$',part,re.M),'verified HTTPS body/status/curl zero')
    details=re.findall(r'^net: https detail (.*)$',part,re.M)
    require(len(details)==1,'one TLS completion')
    detail={key:int(value) for key,value in re.findall(r'([a-z_]+)=(-?[0-9]+)',details[0])}
    require(all(detail.get(key)==0 for key in ['result','transfer','tls','system','cleanup','verify_flags',
        'entropy','live_bytes','slot_exhaustions','byte_limit_exhaustions','allocator_failures']), 'TLS validation/cleanup')
    require(0<detail['peak_bytes']<=131072,'original TLS heap bound')
    dns=[]
    for event in server['events']:
        frame=bytes.fromhex(event['hex'])
        if event['direction']=='TX' and frame[12:14]==b'\x08\x00' and frame[23]==17 and frame[36:38]==b'\x00\x35':
            packet=wire.packet(frame);query=wire.dns(packet['payload'])
            require(packet['source']==ack['yiaddr'] and packet['target']==ack['options'][6][:4] and
                    query['host']=='fixture.elara','real DNS uses freshly ACKed configuration')
            dns.append(query)
    require(dns,'real DNS resolution before HTTPS')
    return dict(epoch=epoch,address=ack['yiaddr'].hex(),hint=hint.hex() if hint else None,private_https=1)


class Evidence:
    def __init__(self,folder=None,archive=None):
        self.folder=folder;self.cache={};self.files={}
        if folder is not None:
            for path in sorted(folder.rglob('*')):
                if path.is_file():
                    with path.open('rb') as stream: digest=hashlib.file_digest(stream,'sha256').hexdigest()
                    self.files[path.relative_to(folder).as_posix()]=dict(bytes=path.stat().st_size,sha256=digest)
        else:
            with tarfile.open(archive,'r|gz') as package:
                for member in package:
                    name=PurePosixPath(member.name)
                    require(name.parts and name.parts[0]=='evidence' and '..' not in name.parts and
                            not member.issym() and not member.islnk(),'safe re-imported archive path')
                    if member.isdir(): continue
                    require(member.isfile(),'regular archive file')
                    relative=PurePosixPath(*name.parts[1:]).as_posix()
                    require(relative not in self.files,'unique re-imported file')
                    stream=package.extractfile(member);digest=hashlib.sha256();count=0
                    keep=(relative.endswith('.json') or relative.startswith('journal-') or relative in
                          {'unified-irq.raw','users/init','users/netd','net_https.elf','fixture-roots.bin',
                           'frozen/tools/user_runtime/acceptance.py'})
                    data=bytearray() if keep else None
                    for block in iter(lambda:stream.read(1048576),b''):
                        count+=len(block);digest.update(block)
                        if keep: data.extend(block)
                    require(count==member.size,'complete re-imported file')
                    self.files[relative]=dict(bytes=count,sha256=digest.hexdigest())
                    if keep: self.cache[relative]=bytes(data)
    def read(self,name):
        return (self.folder/name).read_bytes() if self.folder is not None else self.cache[name]
    def load(self,name): return json.loads(self.read(name).decode('utf-8'))


def audit(evidence,current=False):
    full=evidence.load('formal.json')
    require(full['schema']=='elara.lease-persistence.v1' and
            full['status']=='formal_results_complete_pending_independent_verification','formal identity')
    require({name:value for name,value in evidence.files.items() if name!='formal.json'}==full['files'],
            'complete formal file census and hashes')
    require(full['lease_boots']==full['private_https']==5 and full['regression_boots']==6 and full['total_boots']==11 and
            full['lease_persistence_verified'] is True and full['public_https'] is False and
            full['production_time'] is False and full['complete_p3'] is False and
            full['configurable_policy_persistence'] is False and full['windows_network_configuration_changes']==0,
            'precise scope and remaining P3 work')
    require(evidence.load('source.json')==full['source'],'source identity')
    for relative,digest in full['source'].items():
        require(evidence.files['frozen/'+relative]['sha256']==digest,'frozen source '+relative)
        if current: require(sha((ROOT/relative).read_bytes())==digest,'current source '+relative)
    rows=[];previous=None
    for epoch in range(1,6):
        before=journal(evidence.read('journal-before-'+str(epoch)+'.bin'))
        if epoch==1: require(not before,'initial data volume is empty')
        elif epoch==2:
            prior=saved(before[-1][1]['/data/netd.lease'][1])
            require(prior==previous,'same actual saved record survives reboot')
        else:
            bad=before[-1][1]['/data/netd.lease'][1]
            try: saved(bad)
            except AssertionError as error:
                expected={3:'saved record checksum',4:'saved record identity and reconfirm policy',5:'saved record version and length'}[epoch]
                require(str(error)==expected,'designated damaged record rejected')
            else: raise AssertionError('damaged record accepted')
        hint=previous['address'] if epoch==2 else None
        result=boot_check(evidence.load('boot-'+str(epoch)+'.json'),evidence.load('backend-'+str(epoch)+'.json'),epoch,hint)
        after=journal(evidence.read('journal-after-'+str(epoch)+'.bin'))
        current_saved=saved(after[-1][1]['/data/netd.lease'][1])
        saved_matches(after[-1][1]['/data/netd.lease'][1],evidence.load('boot-'+str(epoch)+'.json'),
                      evidence.load('backend-'+str(epoch)+'.json'))
        require(current_saved['present']==1 and current_saved['address'].hex()==result['address'] and
                current_saved['sequence']==(2 if epoch==2 else 1),'exact one new persisted lease per boot')
        require(after[-1][0]> (before[-1][0] if before else 0),'real durable journal sequence advanced')
        previous=current_saved;rows.append(result)
    native=evidence.load('native/native.json')
    require(len(native['identities'])==len(set(native['identities']))==1392 and
            '1392 passed; 0 failed;' in native['run']['output'] and native['run']['exit_code']==0 and
            len(native['no_std'])==4 and all(row['exit_code']==0 for row in native['no_std'].values()) and
            native['clippy']['exit_code']==native['format']['exit_code']==0,'shared native/no_std/strict Clippy gates')
    netd=evidence.load('netd/net-service-acceptance.json')
    require(netd['checks']==3841 and len(netd['controls'])==31 and len(netd['supervision_controls'])==5,
            'all actual netd assertions and gate controls')
    for row in netd['controls']+netd['supervision_controls']:
        require(row['build']['exit']==0 and row['failed']['exit']==1 and
                'NET_SERVICE_NATIVE_FAIL ' in row['failed']['output'],'netd designated compiled control '+row['name'])
    sdk=evidence.load('dhcp-sdk/dhcp-control-acceptance.json')
    require(sdk['native_build']['exit']==sdk['native']['exit']==sdk['freestanding_build']['exit']==0 and
            'NET_DHCP_NATIVE_OK checks=1010 ' in sdk['native']['output'] and len(sdk['native_controls'])==3,
            'actual netcfg SDK and strict freestanding regression')
    require(all(row['build']['exit']==0 and row['failed']['exit']==1 and
                'NET_DHCP_NATIVE_FAIL ' in row['failed']['output'] for row in sdk['native_controls']),
            'three compiled netcfg necessity controls')
    controls=evidence.load('rust-controls/controls.json')['cases']
    require(len(controls)==6 and all(row['build']['exit']==0 and row['failed']['exit']==101 and
                '0 passed; 1 failed;' in row['failed']['output'] for row in controls),'six compiled Rust necessity controls')
    for row in controls:
        require(row['failed']['command'][1:]==[row['test'],'--exact','--nocapture'] and
                'test '+row['test']+' ... FAILED' in row['failed']['output'] and
                'assertion' in row['failed']['output'] and row['original_sha256']==full['source'][row['path']] and
                row['binary_sha256']==evidence.files['rust-controls/'+row['name']+'.exe']['sha256'],
                'designated owning Rust business assertion '+row['name'])
        if row['name']=='preferred-budget':
            require('left: Return(256)' in row['failed']['output'] and 'right: Error(Permission)' in row['failed']['output'],
                    'budget control fails at admission rather than accounting panic')
    kernel=evidence.load('kernel-build.json')
    require(kernel['build']['exit_code']==kernel['clippy']['exit_code']==0,'actual kernel strict build')
    require(evidence.load('init-build.json')['exit_code']==evidence.load('netd-build.json')['exit_code']==0,
            'actual init and netd strict builds')
    config=evidence.load('regressions/config/regression.json')
    require(len(config['runs'])==2 and all('USER_ACCEPTANCE_OK' in row['stdout'] for row in config['runs']),
            'original configuration cold/warm regression')
    for name,cpu in [('baremetal.json','max'),('baremetal-sse.json','qemu64')]:
        default=evidence.load('regressions/default/'+name)
        require(default['cpu']==cpu and len(default['scenarios'])==19 and default['boot_volume_unchanged'],
                'all original default scenarios and unchanged boot volume')
        for stage in ('result','reboot'):
            row=default[stage]
            require(row['exit_code']==33 and row['stdout'].count('USER_ACCEPTANCE_OK')==1 and
                    row['uart_controls']==[0,1], 'default cold/warm real guest completion '+name+'/'+stage)
    return dict(boots=rows,files=len(full['files']),bytes=sum(v['bytes'] for v in full['files'].values()),
                rust_tests=1392,artifacts=artifacts.audit(evidence))


def tamper(evidence):
    boot=evidence.load('boot-2.json');server=evidence.load('backend-2.json')
    hint=bytes((10,0,2,15));rows=[]
    for name,expected in [('missing-persisted-hint','DISCOVER uses exact persisted hint only'),
                          ('wrong-epoch','unique guest completion SERVICE_BOOT_EPOCH 3\n'),
                          ('tls-error','TLS validation/cleanup'),('missing-arp','new ACK requires original ARP conflict probing')]:
        changed_boot=copy.deepcopy(boot);changed_server=copy.deepcopy(server);epoch=2;actual_hint=hint
        if name=='missing-persisted-hint': actual_hint=bytes((10,0,2,99))
        elif name=='wrong-epoch': epoch=3
        elif name=='tls-error': changed_boot['stdout']=changed_boot['stdout'].replace('verify_flags=0','verify_flags=1')
        else:
            removed=[]
            for event in changed_server['events']:
                frame=bytes.fromhex(event['hex'])
                if event['direction']=='TX' and frame[12:14]==b'\x08\x06' and frame[28:32]==bytes(4):
                    changed_boot['stdout']=changed_boot['stdout'].replace('EXTERNAL_NIC_TX hex='+event['hex']+'\n','')
                else: removed.append(event)
            changed_server['events']=removed
        try: boot_check(changed_boot,changed_server,epoch,actual_hint)
        except AssertionError as error:
            require(str(error)==expected,'intended independent tamper gate '+name+': '+str(error))
            rows.append(dict(name=name,rejected=str(error)))
        else: raise AssertionError('evidence tamper accepted '+name)
    for offset in (0,32,56,152):
        data=bytearray(journal(evidence.read('journal-after-2.bin'))[-1][1]['/data/netd.lease'][1]);data[offset]^=1
        try: saved(data)
        except AssertionError as error: rows.append(dict(name='saved-byte-'+str(offset),rejected=str(error)))
        else: raise AssertionError('corrupt saved bytes accepted')
    for offset in (68,80):
        data=bytearray(journal(evidence.read('journal-after-2.bin'))[-1][1]['/data/netd.lease'][1]);data[offset]^=1
        data[152:160]=fnv(data[:152]).to_bytes(8,'little')
        try: saved_matches(data,boot,server)
        except AssertionError as error:
            require(str(error)=='all persisted lease fields match this boot ACK and monotonic clock',
                    'designated recomputed-checksum lease mismatch')
            rows.append(dict(name='saved-recomputed-byte-'+str(offset),rejected=str(error)))
        else: raise AssertionError('foreign boot lease fields accepted')
    return rows


def run(out,roundtrip,receipt):
    require(out.is_relative_to(ROOT/'target') and roundtrip.is_relative_to(ROOT/'target') and
            not roundtrip.exists() and not receipt.exists(),'fresh owned evidence export and receipt')
    original=Evidence(folder=out);result=audit(original,True);negative=tamper(original)
    roundtrip.mkdir(parents=True);archive=roundtrip/'evidence.tar.gz'
    with tarfile.open(archive,'w:gz') as package: package.add(out,arcname='evidence')
    imported=Evidence(archive=archive)
    require(imported.files==original.files and audit(imported)==result,'full streaming archive re-import and semantic audit')
    with archive.open('rb') as stream: digest=hashlib.file_digest(stream,'sha256').hexdigest()
    value=dict(schema='elara.lease-persistence-acceptance.v1',status='milestone_passed',
        formal_acceptance=True,result=result,controls=negative,archive=archive.relative_to(ROOT).as_posix(),
        archive_sha256=digest,archive_files=len(imported.files),roundtrip=True,
        private_https=5,total_boots=11,lease_persistence_verified=True,public_https=False,production_time=False,
        configurable_policy_persistence=False,complete_p3=False,windows_network_configuration_changes=0)
    with receipt.open('x',encoding='utf-8',newline='\n') as handle:
        json.dump(value,handle,ensure_ascii=False,indent=2);handle.write('\n')
    require(json.loads(receipt.read_text(encoding='utf-8'))==value,'acceptance receipt JSON round trip')
    print('LEASE_PERSISTENCE_EVIDENCE_OK boots=11 private_https=5 roundtrip=true complete_p3=false',flush=True)


if __name__ == '__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ('out-dir','roundtrip','receipt'): parser.add_argument('--'+name,type=Path,required=True)
    args=parser.parse_args()
    run((ROOT/args.out_dir).resolve(),(ROOT/args.roundtrip).resolve(),(ROOT/args.receipt).resolve())
