"""Independent Roughtime wire audit, raw-image identity, and archive roundtrip."""
from __future__ import annotations
import argparse
import ast
import copy
import hashlib
import io
import json
from pathlib import Path, PurePosixPath
import re
import shutil
import tarfile
import sys
import cryptography
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.exceptions import InvalidSignature

ROOT=Path(__file__).resolve().parents[2]
PIN=bytes.fromhex('881563c60ff58fbcb5fa44144c161d4da6f10a9a5eb14ff4ec3e0f303264d960')
CERT_CONTEXT=b'RoughTime v1 delegation signature--\0'
RESPONSE_CONTEXT=b'RoughTime v1 response signature\0'
FRAME=re.compile(r'^EXTERNAL_NIC_(TX|RX) hex=([0-9a-f]+)$',re.M)
MAX_PACKET=4096

def require(value,why):
    if not value:raise AssertionError(why)

def digest(data):return hashlib.sha256(data).hexdigest()
def file_hash(path):
    with path.open('rb') as stream:return hashlib.file_digest(stream,'sha256').hexdigest()

def checksum(data):
    if len(data)%2:data+=b'\0'
    total=sum(int.from_bytes(data[at:at+2],'big') for at in range(0,len(data),2))
    while total>>16:total=(total&0xffff)+(total>>16)
    return (~total)&0xffff

def tlv(data):
    require(len(data)>=8 and len(data)%4==0,'bounded aligned Roughtime message')
    count=int.from_bytes(data[:4],'little')
    require(1<=count<=32 and count*8<=len(data),'bounded TLV count')
    payload=count*8;tags=[];ends=[];last=0
    previous_tag=None
    for i in range(count):
        tag=data[4*count+4*i:4*count+4*i+4]
        tag_value=int.from_bytes(tag,'little')
        require(len(tag)==4 and (previous_tag is None or previous_tag<tag_value),'sorted unique numeric TLV tags')
        previous_tag=tag_value
        end=(int.from_bytes(data[4+4*i:8+4*i],'little') if i+1<count else len(data)-payload)
        require(last<=end<=len(data)-payload and end%4==0,'bounded TLV offsets')
        tags.append(tag);ends.append(end);last=end
    result={};last=0
    for tag,end in zip(tags,ends):
        result[tag]=data[payload+last:payload+end];last=end
    return result

def field(fields,name,width=None):
    value=fields[name]
    require(width is None or len(value)==width,'Roughtime field width '+name.decode('ascii','replace'))
    return value

def verify_response(packet,nonce):
    require(12<=len(packet)<=MAX_PACKET and packet[:8]==b'ROUGHTIM' and
            int.from_bytes(packet[8:12],'little')==len(packet)-12,'Roughtime framing')
    reply=tlv(packet[12:])
    require(int.from_bytes(field(reply,b'VER\0',4),'little') in (0x80000008,0x8000000b),
            'supported signed Roughtime version')
    require(field(reply,b'NONC',32)==nonce,'wire nonce binding')
    cert=tlv(field(reply,b'CERT'));delegation_bytes=field(cert,b'DELE')
    Ed25519PublicKey.from_public_bytes(PIN).verify(field(cert,b'SIG\0',64),CERT_CONTEXT+delegation_bytes)
    delegation=tlv(delegation_bytes)
    online=field(delegation,b'PUBK',32)
    statement=field(reply,b'SREP')
    Ed25519PublicKey.from_public_bytes(online).verify(field(reply,b'SIG\0',64),RESPONSE_CONTEXT+statement)
    signed=tlv(statement)
    midpoint=int.from_bytes(field(signed,b'MIDP',8),'little')
    radius=int.from_bytes(field(signed,b'RADI',4),'little')
    low,high=midpoint-radius,midpoint+radius
    minimum=int.from_bytes(field(delegation,b'MINT',8),'little')
    maximum=int.from_bytes(field(delegation,b'MAXT',8),'little')
    require(radius<=5,'production signed radius bound')
    require(minimum<=low<=high<=maximum and high<=253402300799,'whole signed interval within delegation')
    index=int.from_bytes(field(reply,b'INDX',4),'little');path=field(reply,b'PATH')
    require(len(path)%32==0 and len(path)<=32*32,'bounded nonce Merkle path')
    root=hashlib.sha512(b'\0'+nonce).digest()[:32]
    for at in range(0,len(path),32):
        sibling=path[at:at+32]
        root=(hashlib.sha512(b'\1'+(root+sibling if index&1==0 else sibling+root)).digest()[:32])
        index>>=1
    require(index==0 and field(signed,b'ROOT',32)==root,'complete nonce Merkle proof')
    return dict(midpoint=midpoint,radius=radius,delegation_min=minimum,delegation_max=maximum,
                version=int.from_bytes(reply[b'VER\0'],'little'),packet_sha256=digest(packet))

def udp_rows(serial):
    rows=[]
    for direction,encoded in FRAME.findall(serial):
        frame=bytes.fromhex(encoded)
        if len(frame)<42 or frame[12:14]!=b'\x08\x00' or frame[23]!=17:continue
        ip=frame[14:];ihl=(ip[0]&15)*4
        if ihl<20 or len(ip)<ihl+8:continue
        total=int.from_bytes(ip[2:4],'big')
        require(ihl==20 and total==len(ip) and checksum(ip[:ihl])==0 and
                int.from_bytes(ip[6:8],'big')&0x3fff==0,'complete unfragmented checksummed IPv4')
        udp=ip[ihl:total];source=int.from_bytes(udp[:2],'big');target=int.from_bytes(udp[2:4],'big')
        length=int.from_bytes(udp[4:6],'big')
        if source!=2002 and target!=2002:continue
        pseudo=ip[12:20]+bytes((0,17))+length.to_bytes(2,'big')+udp
        require(length==len(udp) and length>=8 and int.from_bytes(udp[6:8],'big')!=0 and
                checksum(pseudo)==0,'exact checksummed UDP datagram')
        rows.append(dict(direction=direction,source=source,target=target,source_ip=ip[12:16],
                         target_ip=ip[16:20],payload=udp[8:]))
    return rows

def has_tcp_443(serial):
    for _,encoded in FRAME.findall(serial):
        frame=bytes.fromhex(encoded)
        if len(frame)<58 or frame[12:14]!=b'\x08\x00' or frame[23]!=6:continue
        ip=frame[14:];ihl=(ip[0]&15)*4
        if len(ip)<ihl+4:continue
        tcp=ip[ihl:];source=int.from_bytes(tcp[:2],'big');target=int.from_bytes(tcp[2:4],'big')
        if source==443 or target==443:return True
    return False

def tls_sni_names(serial):
    names=[]
    for direction,encoded in FRAME.findall(serial):
        if direction!='TX':continue
        frame=bytes.fromhex(encoded)
        if len(frame)<34 or frame[12:14]!=b'\x08\x00':continue
        ip=frame[14:];ihl=(ip[0]&15)*4;total=int.from_bytes(ip[2:4],'big')
        if ip[9]!=6 or ihl<20 or total>len(ip) or total<ihl+20:continue
        tcp=ip[ihl:total]
        if int.from_bytes(tcp[2:4],'big')!=443:continue
        tcp_size=(tcp[12]>>4)*4
        if tcp_size<20 or tcp_size>len(tcp):continue
        payload=tcp[tcp_size:]
        if len(payload)<9 or payload[0]!=22 or payload[5]!=1:continue
        record_size=int.from_bytes(payload[3:5],'big')
        hello_size=int.from_bytes(payload[6:9],'big')
        if record_size+5>len(payload) or hello_size+9>record_size+5:continue
        hello=payload[9:9+hello_size]
        if len(hello)<35:continue
        at=34;session_size=hello[at];at+=1
        if at+session_size+2>len(hello):continue
        at+=session_size;suite_size=int.from_bytes(hello[at:at+2],'big');at+=2
        if suite_size%2 or at+suite_size+1>len(hello):continue
        at+=suite_size;compression_size=hello[at];at+=1
        if at+compression_size+2>len(hello):continue
        at+=compression_size;extension_size=int.from_bytes(hello[at:at+2],'big');at+=2
        end=at+extension_size
        if end>len(hello):continue
        while at+4<=end:
            kind=int.from_bytes(hello[at:at+2],'big');size=int.from_bytes(hello[at+2:at+4],'big');at+=4
            extension=hello[at:at+size];at+=size
            if len(extension)!=size or kind!=0 or len(extension)<2:continue
            list_size=int.from_bytes(extension[:2],'big')
            if list_size+2>len(extension):continue
            pos=2;list_end=2+list_size
            while pos+3<=list_end:
                name_type=extension[pos];name_size=int.from_bytes(extension[pos+1:pos+3],'big');pos+=3
                if pos+name_size>list_end:break
                if name_type==0:
                    try:names.append(extension[pos:pos+name_size].decode('ascii').lower())
                    except UnicodeDecodeError:pass
                pos+=name_size
    return names

def source_snapshot(folder,current=True):
    source=json.loads((folder/'source.json').read_text(encoding='utf-8'))
    require(source and all(isinstance(v,str) and re.fullmatch('[0-9a-f]{64}',v) for v in source.values()),
            'frozen source digest map')
    for relative,expected in source.items():
        path=(ROOT/relative).resolve()
        require(path.is_relative_to(ROOT.resolve()) and (not current or (path.is_file() and file_hash(path)==expected)),
                'current frozen source '+relative)
        frozen=folder/'frozen'/relative
        require(frozen.is_file() and file_hash(frozen)==expected,'copied frozen source '+relative)
    return source

def time_exchange(serial,control=None):
    requests=re.findall(r'^AUTHENTICATED_TIME_REQUEST tick=([0-9]+) disposition=(New|Replaced) nonce=([0-9a-f]{64})$',serial,re.M)
    require(len({nonce for _,_,nonce in requests})==len(requests),'fresh unique logged request nonces')
    request_ticks={nonce:int(tick) for tick,_,nonce in requests}
    timeouts=re.findall(r'^AUTHENTICATED_TIME_TIMEOUT attempt=([1-3]) local_port=([0-9]+)$',serial,re.M)
    require(len(set(timeouts))==len(timeouts) and all(int(port)==54999+int(attempt) for attempt,port in timeouts),
            'unique bounded timeout attempts and exact ports')
    frames=udp_rows(serial);sent={};replies={};pairs=[]
    for row in frames:
        if row['direction']=='TX':
            port=row['source'];request=row['payload']
            require(row['target']==2002 and 55000<=port<=55002 and port not in sent,'unique authorized request tuple')
            require(len(request)==1024 and request[:8]==b'ROUGHTIM' and
                    int.from_bytes(request[8:12],'little')==1012,'padded framed Roughtime request')
            fields=tlv(request[12:]);nonce=field(fields,b'NONC',32)
            require(nonce.hex() in request_ticks,'wire nonce has exact logged request')
            require(not any(field(fields,b'ZZZZ')),'zero-padded request filler')
            require(field(fields,b'SRV\0',32)==hashlib.sha512(b'\xff'+PIN).digest()[:32],
                    'pinned server identifier in actual UDP request')
            sent[port]=(row,nonce)
        else:
            port=row['target']
            require(port in sent and port not in replies,'one response after its matching request')
            tx,nonce=sent[port]
            require(row['source']==2002 and row['source_ip']==tx['target_ip'] and row['target_ip']==tx['source_ip'],
                    'exact authorized time socket and reversed reply tuple')
            proof=verify_response(row['payload'],nonce);replies[port]=proof
            pairs.append(dict(local_port=port,nonce=nonce.hex(),request_sha256=digest(tx['payload']),**proof))
    timed_ports={int(port) for _,port in timeouts}
    if control=='timeout':
        require(not frames and len(requests)==3 and [r[1] for r in requests]==['New','Replaced','Replaced'] and
                timed_ports=={55000,55001,55002},'suppressed-TX fixture has three bounded receive timeouts')
    else:
        require(set(sent)-set(replies)==timed_ports and not set(replies)&timed_ports,
                'every unanswered request has its own timeout; every reply belongs to a live request')
        require(list(sent)==list(range(55000,55000+len(sent))),'bounded sequential attempt ports')
        require(len(requests)==len(sent)+(1 if control is None else 0),'exact request records including unsent nonce control')
    return requests,pairs,timeouts

def check_volume(folder,control,roots):
    for name in ['init-build.json','netd-build.json']:
        require(json.loads((folder/name).read_text(encoding='utf-8'))['exit_code']==0,'strict userspace build '+name)
    disk=(folder/'unified-irq.raw').read_bytes()
    with tarfile.open(fileobj=io.BytesIO(disk[1048576:2097152])) as package:
        names=package.getnames()
        require(len(names)==len(set(names)) and 'etc/resolv.conf' not in names,'unique boot volume entries and DHCP DNS')
        for name,path in [('bin/init',folder/'users/init'),('bin/netd',folder/'users/netd'),
                          ('lib/net-https',folder/'net_https.elf'),
                          ('etc/tls/server-auth-roots.bin',roots)]:
            require(package.extractfile(name).read()==path.read_bytes(),'executed boot volume image '+name)
        require(package.getmember('etc/tls/server-auth-roots.bin').mode==0o444,'read-only production trust roots')
        middle={None:b'network-time\nnetwork-shell\n',
                'entropy':b'network-time-unavailable\nnetwork-time-tls-denied\n',
                'timeout':b'network-time\nnetwork-time-tls-denied\n',
                'expired':b'network-time\nnetwork-time-expired\nnetwork-time-tls-denied\n'}[control]
        require(package.extractfile('etc/init.commands').read()==
                b'start netd\nwait netd 3\nnetwork-ready\n'+middle+b'stop netd\nwait netd 7\nresources\nquit\n',
                'exact authenticated-time startup command policy')
        for name,expected in [('etc/nss-dns.conf',b'dhcp 1 0\n'),('etc/nsswitch.conf',b'hosts: dns\n'),('etc/hosts',b'')]:
            require(package.extractfile(name).read()==expected,'exact boot DNS policy '+name)

def public_transport(serial,host):
    require(host.lower() in tls_sni_names(serial),'real installed-time public TLS SNI matches requested host')
    require(serial.count('PUBLIC_CURL_BEGIN\n')==serial.count('PUBLIC_CURL_END\n')==1,'one public curl window')
    part=serial.split('PUBLIC_CURL_BEGIN\n',1)[1].split('PUBLIC_CURL_END\n',1)[0]
    require('HTTP/1.1 200 OK' in part and 'net: https error=' not in part and re.search(r'^0$',part,re.M),
            'actual requested public HTTPS completed')
    details=re.findall(r'^net: https detail (.*)$',part,re.M)
    require(len(details)==1,'one actual public TLS completion')
    detail={k:int(v) for k,v in re.findall(r'([a-z_]+)=(-?[0-9]+)',details[0])}
    require(all(detail.get(k)==0 for k in ['result','transfer','tls','system','cleanup','verify_flags',
            'entropy','live_bytes','slot_exhaustions','byte_limit_exhaustions','allocator_failures']) and
            0<detail['peak_bytes']<=131072,'public TLS authentication and original resource bounds')

def control_case(row,source,folder):
    expected={
        'signature-strict':('weak_delegated_key_requires_strict_signature_verification','strict verification must reject'),
        'nonce':('signatures_nonce_server_and_proof_are_necessary','accepted tampered byte 48'),
        'proof':('signatures_nonce_server_and_proof_are_necessary','accepted tampered byte 168'),
        'radius':('radius_delay_and_delegation_cover_the_whole_interval','right: Err(Uncertain)'),
        'delay':('radius_delay_and_delegation_cover_the_whole_interval','right: Err(Uncertain)'),
        'delegation':('radius_delay_and_delegation_cover_the_whole_interval','right: Err(DelegationRange)'),
        'authority':('authenticated_exchange_requires_rw_handle_exact_length_and_full_access_before_io','right: Error(Permission)'),
        'output':('authenticated_exchange_checks_both_pages_and_readonly_response_input','authenticated-time failure must not publish a partial response'),
        'budget':('authenticated_exchange_uses_original_budget_and_close_revokes_control','right: Error(Again)'),
        'request-drift':('authenticated_clock_bootstraps_without_trusting_rtc_and_expires','right: 1130012002'),
        'udp-time-class':('authenticated_time_grant_keeps_dns_bounds_and_existing_udp_authority','dedicated authenticated-time UDP grant must remain usable'),
        'udp-time-dns-isolation':('authenticated_time_udp_policy_rejects_dns_and_adjacent_ports','authenticated-time grant must exclude DNS and adjacent UDP ports')}
    test,marker=expected[row['name']];output=row['failed']['output']
    require(row['test'].split('::')[-1]==test and marker in output and
            row['build']['exit']==0 and row['failed']['exit']==101 and
            row['failed']['command'][1:]==[row['test'],'--exact','--nocapture'] and
            '0 passed; 1 failed;' in output and 'test '+row['test']+' ... FAILED' in output and
            'time admission' not in output and row['original_sha256']==source[row['path']] and
            row['binary_sha256']==file_hash(folder/(row['name']+'.exe')),
            'compiled designated owning business failure '+row['name'])
    return row['name']

def regression_audit(folder,source):
    import config_ring3_acceptance as config
    tree=ast.parse((folder/'frozen/tools/user_runtime/acceptance.py').read_text(encoding='utf-8'))
    rows=[ast.literal_eval(node.value) for node in tree.body if isinstance(node,ast.Assign) and
          any(isinstance(target,ast.Name) and target.id=='SCENARIOS' for target in node.targets)]
    require(len(rows)==1 and len(rows[0])==19,'frozen complete original default scenarios')
    scenarios=rows[0]
    first=json.loads((folder/'guest/public/kernel-build.json').read_text(encoding='utf-8'))
    original=(ROOT/first['artifact']['path']).resolve().parents[2]
    def subset(snapshot):
        require(snapshot['entries'] and all(source.get(k)==v for k,v in snapshot['entries'].items()),
                'regression source belongs to formal freeze')
    def command_image(command,build,local):
        require(Path(command[command.index('-kernel')+1]).resolve()==original/local.relative_to(folder) and
                file_hash(local)==build['artifact']['sha256'],'regression executed kernel identity')
    default_build=json.loads((folder/'regressions/default/build.json').read_text(encoding='utf-8'))
    subset(default_build['source'])
    require(default_build['build']['exit_code']==default_build['clippy']['exit_code']==0,'strict default kernel build')
    for name,cpu in [('baremetal.json','max'),('baremetal-sse.json','qemu64')]:
        value=json.loads((folder/'regressions/default'/name).read_text(encoding='utf-8'));subset(value['source'])
        require(value['cpu']==cpu and value['scenarios']==scenarios and value['boot_volume_unchanged'] is True and
                value['image_sha256']==file_hash(folder/'regressions/default/kernel32.elf'),'exact default regression matrix')
        for stage,marker in [('result','DATA_CREATED'),('reboot','DATA_RETAINED')]:
            row=value[stage];raw=row['stdout'];command_image(row['command'],default_build,folder/'regressions/default/kernel32.elf')
            require(row['exit_code']==33 and row['uart_controls']==[0,1] and marker in raw and
                    re.findall(r'^PASS (\S+)',raw,re.M)==scenarios and raw.count('USER_ACCEPTANCE_OK')==1 and
                    'CONTEXT_MODE '+value['context'] in raw,'all actual default cold/warm scenarios '+name+'/'+stage)
    value=json.loads((folder/'regressions/config/regression.json').read_text(encoding='utf-8'))
    subset(value['source']);subset(value['build']['source'])
    require(value['build']['build']['exit_code']==value['build']['clippy']['exit_code']==0 and
            len(value['runs'])==2,'strict configuration build and two real boots')
    with (folder/'regressions/config/unified-irq.raw').open('rb') as disk:
        disk.seek(1048576);volume=disk.read(value['volume']['bytes'])
    require(digest(volume)==value['volume']['sha256'],'configuration boot volume identity')
    for epoch,row in enumerate(value['runs'],1):
        kernel=Path(row['command'][row['command'].index('-kernel')+1])
        command_image(row['command'],value['build'],folder/'regressions/config/kernel32.elf')
        require(set(row)==config.RESULT_KEYS and row['exit_code']==33 and row['uart_controls']==[0,1] and
                row['uart_commands']==value['uart_commands'],'complete original configuration boot capture')
        config.command_guard(row['command'],kernel,Path(row['command'][0]))
        old=json.loads((folder/'frozen/docs/network-shell-acceptance-2026-12-02.json').read_text(encoding='utf-8'))
        expected=re.findall(r'^PASS (\S+)',old['evidence']['shell'][0]['boots'][0]['boot']['stdout'],re.M)
        expected=[name.replace('ring3_shell_getent_curl_inherited_network','ring3_shell_ip_dhcp_control_inherited_network') for name in expected]
        require(len(expected)==21 and re.findall(r'^PASS (\S+)',row['stdout'],re.M)==expected and
                ('DATA_CREATED' if epoch==1 else 'DATA_RETAINED') in row['stdout'] and
                'USER_ACCEPTANCE_OK' in row['stdout'] and 'EXTERNAL_DMA_RECLAIM pages=3' in row['stdout'] and
                'DEVICE_ASYNC_COMPLETED 2 irq=' in row['stdout'] and 'CONTEXT_MODE xsave-avx' in row['stdout'],
                'all original configuration scenarios and device lifecycle')
        config.shell.memory_guard(row['stdout']);config.wire.verify(row['stdout'],denied=False);config.wire.controls(row['stdout'],denied=False)
        observation=json.loads((folder/('regressions/config/observation-'+str(epoch)+'.json')).read_text(encoding='utf-8'))
        config.observation_guard(observation,row,observation['identity'])
        require(observation['identity']['kernel_sha256']==file_hash(folder/'regressions/config/kernel32.elf'),
                'configuration raw capture binds exact executed kernel')

def tamper(folder):
    serial=(folder/'guest/boot-1/serial.log').read_text(encoding='utf-8');rejected=[]
    def rejects(name,call):
        try:call()
        except (AssertionError,KeyError,InvalidSignature,ValueError):rejected.append(name)
        else:raise AssertionError('accepted corrupted evidence '+name)
    tx=next(row for row in udp_rows(serial) if row['direction']=='TX')
    rx=next(row for row in udp_rows(serial) if row['direction']=='RX')
    nonce=field(tlv(tx['payload'][12:]),b'NONC',32)
    for name,offset in [('bad-signature',68),('bad-nonce',rx['payload'].find(nonce))]:
        data=bytearray(rx['payload']);data[offset]^=1
        rejects(name,lambda data=data:verify_response(bytes(data),nonce))
    rejects('foreign-request-nonce',lambda:verify_response(rx['payload'],bytes(32)))
    first_rx=next(m.group(0) for m in FRAME.finditer(serial) if m.group(1)=='RX' and
                  bytes.fromhex(m.group(2))[23:24]==bytes([17]) and
                  bytes.fromhex(m.group(2))[34:36]==(2002).to_bytes(2,'big'))
    rejects('missing-reply',lambda:time_exchange(serial.replace(first_rx+'\n','',1)))
    rejects('duplicate-reply',lambda:time_exchange(serial.replace(first_rx,first_rx+'\n'+first_rx,1)))
    rejects('missing-nonce-record',lambda:time_exchange(re.sub(r'^AUTHENTICATED_TIME_REQUEST .*\n','',serial,count=1,flags=re.M)))
    timed=re.search(r'^AUTHENTICATED_TIME_TIMEOUT .*\n',serial,re.M)
    if timed:rejects('unaccounted-timeout',lambda:time_exchange(serial.replace(timed[0],'')))
    else:rejects('fabricated-timeout',lambda:time_exchange(serial+'AUTHENTICATED_TIME_TIMEOUT attempt=1 local_port=55000\n'))
    rejects('wrong-public-host',lambda:public_transport(serial,'wrong.invalid'))
    rejects('invalid-certificate-result',lambda:public_transport(serial.replace('verify_flags=0','verify_flags=1'),'www.baidu.com'))
    source=json.loads((folder/'source.json').read_text(encoding='utf-8'))
    row=copy.deepcopy(json.loads((folder/'controls/controls.json').read_text(encoding='utf-8'))['cases'][0])
    row['failed']['output']=row['failed']['output'].replace('strict verification must reject','unrelated panic')
    rejects('unrelated-necessity-panic',lambda:control_case(row,source,folder/'controls'))
    return rejected

def sni_boundaries(serial):
    line=next(m for m in FRAME.finditer(serial) if tls_sni_names(m[0]))
    frame=bytes.fromhex(line[2]);ip=frame[14:];ihl=(ip[0]&15)*4;tcp=ip[ihl:]
    start=14+ihl+(tcp[12]>>4)*4
    require(tls_sni_names(line[0])==['www.baidu.com'],'real complete ClientHello positive')
    count=0
    for length in range(len(frame)-start):
        data=bytearray(frame[:start+length]);data[16:18]=(len(data)-14).to_bytes(2,'big')
        if length>=9:
            data[start+3:start+5]=(length-5).to_bytes(2,'big')
            data[start+6:start+9]=(length-9).to_bytes(3,'big')
        require(not tls_sni_names('EXTERNAL_NIC_TX hex='+data.hex()),'truncated ClientHello cannot yield SNI')
        count+=1
    return count

def check_boot(folder,source,host=None,control=None,prior_journal=None,evidence=None):
    boot=json.loads((folder/'boot.json').read_text(encoding='utf-8'))
    serial=(folder/'serial.log').read_text(encoding='utf-8')
    require(boot['exit_code']==33 and boot['stdout']==serial,'exact real guest exit and serial capture')
    command=boot['command']
    builddir=(folder.parent/'public') if folder.name.startswith('boot-') else folder
    build=builddir/'kernel-build.json'
    require(build.is_file(),'captured kernel build receipt')
    record=json.loads(build.read_text(encoding='utf-8'))
    kernel=builddir/'kernel.bin';disk=builddir/'unified-irq.raw'
    original_kernel=(ROOT/record['artifact']['path']).resolve()
    require(Path(command[command.index('-kernel')+1]).resolve()==original_kernel and
            Path(command[command.index('-drive')+1].split(',',1)[0][5:]).resolve()==original_kernel.parent/'unified-irq.raw',
            'actual QEMU command binds the captured kernel and disk')
    require(record['source']==source and 'network-authenticated-time' in record['features'] and
            record['build']['exit_code']==record['clippy']['exit_code']==0 and
            record['artifact']['sha256']==file_hash(kernel),'successful exact feature build and kernel identity')
    require(command[command.index('-m')+1]=='20M' and command[command.index('-smp')+1]=='2' and
            command[command.index('-cpu')+1]=='max' and command[command.index('-nic')+1]=='none' and
            command[command.index('-netdev')+1]=='user,id=external,net=10.0.2.0/24,host=10.0.2.2,dns=10.0.2.3,dhcpstart=10.0.2.15,ipv6=off',
            'original dual-core bounded public QEMU user backend')
    evidence=evidence or folder.parent.parent
    check_volume(builddir,control,evidence/'frozen/src/user_runtime/sdk/tls/roots/server-auth-roots.bin')
    tree=ast.parse((evidence/'frozen/tools/user_runtime/acceptance.py').read_text(encoding='utf-8'))
    scenarios=next(ast.literal_eval(node.value) for node in tree.body if isinstance(node,ast.Assign) and
                   any(isinstance(target,ast.Name) and target.id=='SCENARIOS' for target in node.targets))[:-2]
    scenarios.insert(11,'ring3_async_device_block_irq_wake_shared_runtime')
    scenarios.append('service_init_ring3_supervision_reboot_reclaim')
    require(re.findall(r'^PASS (\S+)',serial,re.M)==scenarios,'all original service guest scenarios')
    require('SERVICE_RESOURCES_BALANCED' in serial and 'USER_ACCEPTANCE_OK' in serial and
            'EXTERNAL_DMA_RECLAIM pages=3' in serial,'guest and DMA reclamation')
    require('TLS_TIME_SOURCE source=none quality=uninitialized policy=roughtime-pinned rtc_reads=0 rtc_writes=0' in serial,
            'authenticated profile never initializes or approves RTC')
    require('fixture_operator_assertion' not in serial,'no fixture time authority')
    requests,pairs,timeouts=time_exchange(serial,control)
    installed=re.findall(r'^AUTHENTICATED_TIME_INSTALLED tick=([0-9]+) unix=([0-9]+) uncertainty_ns=([0-9]+) source=roughtime rtc_approved=false$',serial,re.M)
    if installed:
        require(len(installed)==1 and pairs,'one atomic installation with a verified response')
        tick,center,error=map(int,installed[0]);accepted=pairs[-1]
        nonce_ticks={nonce:int(request_tick) for request_tick,_,nonce in requests}
        require(accepted['nonce'] in nonce_ticks,'installed response has an exact logged nonce')
        request_tick=nonce_ticks[accepted['nonce']]
        elapsed=tick-request_tick
        require(elapsed>=0,'monotonic request/response interval')
        quantized=((elapsed*11932*1_000_000_000+1193182-1)//1193182)+2*((11932*1_000_000_000+1193182-1)//1193182)
        widened=(quantized*1_000_000+999000-1)//999000
        require(widened<=10_000_000_000,'production round-trip bound including clock uncertainty')
        require(center==accepted['midpoint'] and error==accepted['radius']*1_000_000_000+widened,
                'installed UTC and exact RTT/quantization/drift uncertainty')
    if control is None:
        require(len(pairs)==2 and len(requests)>=3 and len(installed)==1,
                'one control response and one installed response with bounded retries')
        for marker in ['boundary=passed','response=passed','installed_replay=denied']:
            require(serial.count('AUTHENTICATED_TIME_CONTROLS '+marker)==1,'unique real Ring3 '+marker)
        public_transport(serial,host)
    else:
        require('AUTHENTICATED_TIME_TLS_DENIED helper_status=1 before_tcp=true' in serial and
                'net: https error=13' in serial,'time-unavailable helper denies before TCP')
        require(not has_tcp_443(serial),'no TCP/TLS-denied wire traffic')
        require('HTTP/1.1 200 OK' not in serial,'denied profile has no HTTPS response')
        if control=='entropy':
            require('AUTHENTICATED_TIME_ENTROPY_DENIED request=unchanged tls=uninitialized' in serial and
                    not requests and not pairs and not installed,'unapproved entropy prevents network request')
        elif control=='timeout':
            require(serial.count('AUTHENTICATED_TIME_TIMEOUT attempt=')==3 and
                    'AUTHENTICATED_TIME_TIMEOUT_CONTROL attempts=3 sockets=closed tls=uninitialized' in serial and not installed,
                    'three real bounded receive timeouts and closes')
        elif control=='expired':
            require('AUTHENTICATED_TIME_EXPIRED tls=denied errno=116' in serial and len(installed)==1,
                    'expired lease denies helper after successful install')
    return dict(exit_code=33,host=host,control=control,requests=len(requests),verified_replies=pairs,timeouts=timeouts,
                kernel_sha256=file_hash(kernel),disk_sha256=file_hash(disk),journal_before=digest((folder/'journal-before.bin').read_bytes()),
                journal_after=digest((folder/'journal-after.bin').read_bytes()))

def audit(folder,current=True):
    formal=json.loads((folder/'formal.json').read_text(encoding='utf-8'))
    require(formal['schema']=='elara.authenticated-time.v1' and
            formal['status']=='formal_results_complete_pending_independent_verification',
            'formal batch identity')
    require(formal['guest_boots']==7 and formal['public_https']==4 and
            formal['negative_profiles']==3 and formal['native_tests']==1398 and
            formal['protocol_tests']==6 and formal['authenticated_clock_tests']==16 and
            formal['no_std_feature_check'] is True and formal['authenticated_feature_clippy'] is True and
            formal['regression_boots']==6,
            'formal matrix counts and required check declarations')
    actual={p.relative_to(folder).as_posix():dict(bytes=p.stat().st_size,sha256=file_hash(p))
            for p in sorted(folder.rglob('*')) if p.is_file() and p.name!='formal.json' and
            'compiler-temp' not in p.parts and 'fixture-src' not in p.parts}
    require(actual==formal['files'],'complete formal evidence census')
    source=source_snapshot(folder,current)
    require(source==formal['source'] and formal['windows_configuration_changes']==0 and
            formal['production_time'] is True and formal['complete_p3'] is False,
            'frozen scope and explicit incomplete P3 boundary')
    require(formal['cryptography_version']==cryptography.__version__,'independent verifier crypto implementation version')
    for name,expected in formal['tools'].items():
        require(file_hash(ROOT/name)==expected,'pinned QEMU/Zig bytes '+name)
    results=[];previous=None;prior_journal=None
    for index,host in enumerate(['www.baidu.com','ping.chinaz.com','www.baidu.com','ping.chinaz.com'],1):
        case=folder/'guest'/('boot-'+str(index))
        result=check_boot(case,source,host=host,prior_journal=prior_journal)
        if previous:require(result['journal_before']==previous,'same-disk journal transition across reboot')
        require((case/'serial.log').read_text(encoding='utf-8').count('SERVICE_BOOT_EPOCH '+str(index)+'\n')==1,
                'same-disk service epoch across reboot')
        prior_journal=previous=result['journal_after'];results.append(result)
    controls=[]
    for name in ['entropy','timeout','expired']:
        controls.append(check_boot(folder/'guest'/name,source,control=name))
    checks=json.loads((folder/'native-checks.json').read_text(encoding='utf-8'))
    protocol=checks['protocol'];clock=checks['clock'];nostd=checks['nostd'];clippy=checks['clippy']
    require(protocol['exit_code']==0 and '6 passed; 0 failed; 0 ignored;' in protocol['output'] and
            clock['exit_code']==0 and '16 passed; 0 failed; 0 ignored;' in clock['output'],
            'six protocol and sixteen authenticated-clock tests passed')
    require(nostd['exit_code']==0 and '--no-default-features' in nostd['command'] and
            'authenticated-time' in nostd['command'],
            'authenticated-time no_std feature build passed')
    require(clippy['exit_code']==0 and '-D' in clippy['command'] and 'warnings' in clippy['command'],
            'authenticated-time strict feature Clippy passed')
    controls_file=json.loads((folder/'controls/controls.json').read_text(encoding='utf-8'))
    require(len(controls_file['cases'])==12,'all protocol, authorization, resource and transport necessity controls')
    names=[control_case(row,source,folder/'controls') for row in controls_file['cases']]
    require(len(set(names))==12,'distinct complete necessity gates')
    native=json.loads((folder/'native/native.json').read_text(encoding='utf-8'))
    require(len(native['identities'])==formal['native_tests']==1398 and native['run']['exit_code']==0 and
            '1398 passed; 0 failed; 0 ignored;' in native['run']['output'],
            'complete shared large-exec native test identity and result')
    require(len(set(native['identities']))==1398 and native['identities']==
            re.findall(r'^([A-Za-z0-9_:]+): test$',native['listing']['output'],re.M) and
            all(native[key]['exit_code']==0 for key in ['compile','listing','run','format','clippy']) and
            len(native['no_std'])==4 and all(row['exit_code']==0 for row in native['no_std'].values()) and
            native['binary_sha256']==file_hash(folder/'native/shared.exe'),'exact shared executable, census and checks')
    regression_audit(folder,source)
    return dict(public_boots=results,negative_profiles=controls,native_tests=formal['native_tests'],
                source_files=len(source),files=len(actual),bytes=sum(x['bytes'] for x in actual.values()),
                production_time=True,complete_p3=False)

def roundtrip(folder,destination,receipt):
    folder=folder.resolve();destination=destination.resolve();receipt=receipt.resolve()
    require(folder.is_relative_to(ROOT/'target') and not destination.exists() and
            destination.is_relative_to(ROOT/'target') and not receipt.exists() and
            receipt.is_relative_to(ROOT/'docs'),'fresh owned evidence roundtrip and receipt')
    result=audit(folder)
    negative=tamper(folder)
    truncated=sni_boundaries((folder/'guest/boot-1/serial.log').read_text(encoding='utf-8'))
    archive=destination/'evidence.tar.gz';restored=destination/'restored';destination.mkdir(parents=True)
    with tarfile.open(archive,'x:gz') as package:
        for relative in sorted(json.loads((folder/'formal.json').read_text(encoding='utf-8'))['files']):
            package.add(folder/relative,arcname='evidence/'+relative,recursive=False)
        package.add(folder/'formal.json',arcname='evidence/formal.json',recursive=False)
    restored.mkdir()
    seen=set()
    with tarfile.open(archive,'r|gz') as package:
        for member in package:
            path=PurePosixPath(member.name)
            require(path.parts and path.parts[0]=='evidence' and '..' not in path.parts and
                    not member.issym() and not member.islnk() and member.isfile(),'safe regular archive member')
            relative=PurePosixPath(*path.parts[1:]).as_posix()
            require(relative not in seen,'unique archive member');seen.add(relative)
            target=restored/relative;target.parent.mkdir(parents=True,exist_ok=True)
            with package.extractfile(member) as source,target.open('xb') as output:shutil.copyfileobj(source,output)
    require('formal.json' in seen,'reimported formal manifest')
    restored_result=audit(restored,current=False)
    require(restored_result==result,'reimported evidence independently re-audits')
    require(tamper(restored)==negative,'reimported evidence independently rejects tampering')
    value=dict(schema='elara.authenticated-time-acceptance.v1',status='milestone_passed',result=result,
        archive=archive.relative_to(ROOT).as_posix(),archive_sha256=file_hash(archive),
        archive_members=len(seen),controls=negative,sni_truncations_rejected=truncated,
        roundtrip=True,production_time=True,complete_p3=False,
        windows_configuration_changes=0)
    receipt.write_text(json.dumps(value,ensure_ascii=False,indent=2)+'\n',encoding='utf-8',newline='\n')
    require(json.loads(receipt.read_text(encoding='utf-8'))==value,'receipt JSON roundtrip')
    print('AUTHENTICATED_TIME_EVIDENCE_OK boots=7 public_https=4 roundtrip=true complete_p3=false',flush=True)

if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--out-dir',type=Path,required=True);parser.add_argument('--roundtrip',type=Path,required=True)
    parser.add_argument('--receipt',type=Path,required=True);args=parser.parse_args()
    roundtrip((ROOT/args.out_dir).resolve(),(ROOT/args.roundtrip).resolve(),(ROOT/args.receipt).resolve())
