"""Independent decoder for private Ring3 persistent/pipelined DNS TCP traces."""
from __future__ import annotations
import hashlib
import re
import struct
from external_wire import checksum, dns_records, join_stream, require

PASS='ring3_dns_persistent_pipeline_permission_cancel_reclaim'
HOSTS=['www.baidu.com','www.youtube.com','www.baidu.com']
IPS=['203.0.113.7','203.0.113.8','203.0.113.9']


def query(index):
    question=b''.join(bytes([len(s)])+s.encode('ascii') for s in HOSTS[index].split('.'))+b'\0\0\1\0\1'
    return struct.pack('!HHHHHH',0x1234+index,0x100,1,0,0,0)+question


def framed(message):return struct.pack('!H',len(message))+message


def messages(stream):
    result=[];at=0
    while at<len(stream):
        require(at+2<=len(stream),'complete DNS frame prefix')
        length=struct.unpack_from('!H',stream,at)[0];at+=2
        require(length>=12 and at+length<=len(stream),'complete bounded DNS frame')
        result.append(stream[at:at+length]);at+=length
    return result


def verify(out,deny):
    frames=re.findall(r'^SOCKET_NIC_TX index=([01]) hex=([0-9a-f]+)$',out,re.M)
    require(frames,'real original NIC frames')
    streams=[[],[]];udp=[[],[]];bases={};synacks={};acks=[set(),set()]
    seen=[{},{}];segments=[[],[]];total=0;tcp_frames=0;frame_sizes=[]
    for order,(label,encoded) in enumerate(frames):
        side=int(label);raw=bytes.fromhex(encoded);total+=len(raw);frame_sizes.append((side,len(raw)))
        require(len(raw)>=14,'complete Ethernet header')
        kind=struct.unpack_from('!H',raw,12)[0]
        if kind==0x806:require(len(raw)>=42,'complete ARP header');continue
        require(kind==0x800,'only expected private IPv4 traffic')
        ip=raw[14:];require(len(ip)>=20 and ip[0]==0x45,'IPv4 minimum header')
        size=struct.unpack_from('!H',ip,2)[0]
        require(20<=size<=len(ip) and checksum(ip[:20])==0,'IPv4 length/checksum')
        require(struct.unpack_from('!H',ip,6)[0]&0x3fff==0,'no IP fragments')
        source,destination=ip[12:16],ip[16:20]
        require(source==bytes([10,0,0,side+1]) and destination==bytes([10,0,0,2-side]),'exact private endpoint addresses')
        proto=ip[9];p=ip[20:size]
        require(len(p)>=8,'transport width')
        require(checksum(source+destination+b'\0'+bytes([proto])+struct.pack('!H',len(p))+p)==0,'transport checksum')
        ports=struct.unpack_from('!HH',p)
        if proto==17:
            require(deny and ports==((53000,53) if side==0 else (53,53000)),'only declared denied-image UDP control')
            require(struct.unpack_from('!H',p,4)[0]==len(p),'UDP exact length');udp[side].append(p[8:]);continue
        require(proto==6 and not deny,'denied TCP53 emits zero TCP')
        require(ports==((54000,53) if side==0 else (53,54000)),'one authorized persistent TCP tuple')
        require(len(p)>=20,'TCP width');header=(p[12]>>4)*4
        require(20<=header<=len(p),'TCP data offset');tcp_frames+=1
        seq,ack=struct.unpack_from('!II',p,4);flags=p[13]
        if flags&2:
            base=(seq+1)&0xffffffff
            require(side not in bases or bases[side]==base,'one connection and consistent SYN retransmissions')
            bases[side]=base
            if side:require(flags&16,'server SYNACK');synacks[side]=ack
        if flags&16:acks[side].add(ack)
        if p[header:]:
            require(side in bases,'handshake before application data')
            data=p[header:];offset=(seq-bases[side])&0xffffffff
            require(offset+len(data)<=65536,'bounded stream extent')
            streams[side].append((seq,data));segments[side].append((offset,len(data),order))
            for i in range(offset,offset+len(data)):seen[side].setdefault(i,order)
    if deny:
        require(not bases and not tcp_frames,'no hidden TCP connect on permission failure')
        boundary='RING3_DNS_PIPE_UDP_CONTROL_BEGIN'
        require(out.count(boundary)==1 and 'SOCKET_NIC_TX' not in out.split(boundary)[0],'permission denial before all network output')
        require(all(udp) and all(p==b'P'*160 for batch in udp for p in batch),'independent explicitly labeled UDP control bytes')
        for marker in ['RING3_DNS_PIPE_DENIED_OK errno=-13 no_tcp=1',
                       'RING3_DNS_PIPE_UDP_CONTROL_OK bytes=160',
                       'RING3_DNS_PIPE_SERVER_OK tcp=denied udp_control=160']:
            require(out.count(marker)==1,'actual typed permission result and independent control')
        require('RING3_DNS_PIPE_BATCH' not in out and 'RING3_DNS_PIPE_CANCEL_OK' not in out,'no successful pipeline invented for denied image')
        request=response=b''
    else:
        require(set(bases)=={0,1} and synacks.get(1)==bases[0] and bases[1] in acks[0],'both sides of one real TCP handshake')
        request=join_stream(streams[0],bases[0]);response=join_stream(streams[1],bases[1])
        require(messages(request)==[query(i) for i in range(3)],'three exact questions, no cancelled fourth query')
        replies=messages(response)
        require(len(replies)==3 and [struct.unpack_from('!H',p)[0] for p in replies]==[0x1235,0x1234,0x1236],
                'first batch out of order and second batch on same connection')
        for message,index in zip(replies,[1,0,2]):
            require(dns_records(query(index),message,HOSTS[index])=={IPS[index]},'independent full question and DNS RR result')
        first_queries=sum(len(framed(query(i))) for i in [0,1])
        first_replies=sum(len(framed(p)) for p in replies[:2]);first_reply=len(framed(replies[0]))
        require(max(seen[0][i] for i in range(first_queries))<min(seen[1].values()),'both first-batch questions emitted before any reply byte')
        require(max(seen[1][i] for i in range(first_replies))<seen[0][first_queries],'second batch follows both first-batch answers')
        require(seen[1][0]<seen[1][1] and any(start==0 and size==1 for start,size,_ in segments[1]),'actual two-byte prefix split across wire segments')
        require(any(start<first_reply and start+size>first_reply+1 for start,size,_ in segments[1]),'one TCP payload crosses DNS message boundary')
        reports=re.findall(r'^RING3_DNS_PIPE_BATCH batch=(\d+) responses=(\d+) fd_same=1 tcp_read=(\d+) tcp_write=(\d+)$',out,re.M)
        require(reports==[('1','2',str(first_replies),str(first_queries)),('2','3',str(len(response)),str(len(request)))],
                'real application cumulative counts equal independently reassembled wire')
        answers=re.findall(r'^RING3_DNS_PIPE_ANSWER id=(\d+) ipv4=([\d.]+) fixture_only=1$',out,re.M)
        require(answers==[(str(0x1234+i),IPS[i]) for i in range(3)],'actual user parser results for both names and batches')
        for marker in ['RING3_DNS_PIPE_CANCEL_OK id=4663 unsent=1 fd_closed=1',
                       'RING3_DNS_PIPE_CLIENT_OK responses=3 connection=1 fixture_only=1',
                       'RING3_DNS_PIPE_SERVER_OK queries=3 replies=3 connection=1']:
            require(out.count(marker)==1,'actual user lifecycle and cancellation result')
    charges=re.findall(r'^SOCKET_WIRE_CHARGE index=([01]) class=(creator|inherited|control) task=(\d+) charged=(\d+) detail=(.*)$',out,re.M)
    require(len(charges)==len(frames),'one original Runtime charge per frame')
    for (side,size),charge in zip(frame_sizes,charges):
        require(int(charge[0])==side and int(charge[3])==size,'exact original per-frame side and byte charge')
    life=re.findall(r'^RING3_SOCKET_LIFECYCLE actors=0 sockets=0 references=0 tx=(\d+) rx=(\d+)$',out,re.M)
    require(len(life)==1 and int(life[0][0])==total and int(life[0][1])>240,'zero original references and exact total TX charge')
    account=re.findall(r'^RING3_SOCKET_WIRE_ACCOUNT socket_charged=(\d+) socket_completed=(\d+) control_charged=(\d+) control_completed=(\d+)$',out,re.M)
    require(len(account)==1 and int(account[0][1])>0 and int(account[0][1])+int(account[0][3])==total,
            'original socket/control completion accounting equals emitted bytes')
    require('PASS '+PASS in out and 'USER_ACCEPTANCE_OK' in out,'original complete Ring3/Shell/block/IRQ/DMA acceptance')
    return dict(frames=len(frames),tcp_frames=tcp_frames,tcp_connections=0 if deny else 1,
                questions=0 if deny else 3,responses=0 if deny else 3,cancelled_query_emitted=False,
                tcp_denied=deny,wire_bytes=total,request_bytes=len(request),response_bytes=len(response),
                request_sha256=hashlib.sha256(request).hexdigest(),response_sha256=hashlib.sha256(response).hexdigest(),
                fixture_only=True,local_retirement='AbortUnconfirmed')


def controls(out,deny):
    changes={
        'missing-wire':re.sub(r'^SOCKET_NIC_TX index=[01] hex=[0-9a-f]+\n','',out,flags=re.M),
        'missing-lifecycle':out.replace('RING3_SOCKET_LIFECYCLE','HIDDEN_LIFECYCLE',1),
        'wrong-runtime-charge':re.sub(r'(SOCKET_WIRE_CHARGE index=[01] class=\w+ task=\d+ charged=)(\d+)',lambda m:m[1]+str(int(m[2])+1),out,count=1),
    }
    if deny:
        changes['missing-permission-result']=out.replace('RING3_DNS_PIPE_DENIED_OK','HIDDEN_PERMISSION',1)
        changes['missing-explicit-control-boundary']=out.replace('RING3_DNS_PIPE_UDP_CONTROL_BEGIN','HIDDEN_BOUNDARY',1)
    else:
        changes['forged-user-address']=out.replace('ipv4=203.0.113.7 fixture_only=1','ipv4=1.2.3.4 fixture_only=1',1)
        changes['missing-cancel']=out.replace('RING3_DNS_PIPE_CANCEL_OK','HIDDEN_CANCEL',1)
        changes['forged-reuse-count']=out.replace('batch=2 responses=3 fd_same=1','batch=2 responses=2 fd_same=1',1)
        changes['wrong-wire-question']=rewrite_byte(out,0,15)
        changes['duplicate-wire-id']=rewrite_byte(out,1,3)
    rejected=[]
    for name,changed in changes.items():
        require(changed!=out,'nonempty original trace mutation: '+name)
        try:verify(changed,deny)
        except (AssertionError,ValueError,KeyError,struct.error):rejected.append(name)
        else:raise AssertionError('ineffective independent wire guard: '+name)
    return rejected


def rewrite_byte(out,selected,target):
    """Mutate an actual payload and repair checksums, not only its integrity tag."""
    bases={}
    for label,encoded in re.findall(r'^SOCKET_NIC_TX index=([01]) hex=([0-9a-f]+)$',out,re.M):
        raw=bytes.fromhex(encoded)
        if len(raw)>=54 and raw[23]==6 and raw[47]&2:bases[int(label)]=(struct.unpack_from('!I',raw,38)[0]+1)&0xffffffff
    def replace(match):
        side=int(match[1]);raw=bytearray.fromhex(match[2])
        if side!=selected or side not in bases or len(raw)<54 or raw[23]!=6:return match[0]
        size=struct.unpack_from('!H',raw,16)[0];tcp=bytearray(raw[34:14+size]);header=(tcp[12]>>4)*4
        offset=(struct.unpack_from('!I',tcp,4)[0]-bases[side])&0xffffffff
        if not offset<=target<offset+len(tcp)-header:return match[0]
        tcp[header+target-offset]^=1
        tcp[16:18]=b'\0\0';pseudo=raw[26:34]+b'\0\6'+struct.pack('!H',len(tcp))
        tcp[16:18]=struct.pack('!H',checksum(pseudo+tcp));raw[34:14+size]=tcp
        return 'SOCKET_NIC_TX index='+str(side)+' hex='+raw.hex()
    return re.sub(r'^SOCKET_NIC_TX index=([01]) hex=([0-9a-f]+)$',replace,out,flags=re.M)


def selftest():
    """Synthetic decoder tests only. Never report this as captured NIC evidence."""
    def response(index):
        p=bytearray(query(index));p[2:4]=b'\x81\x80';p[6:8]=b'\0\1'
        return bytes(p)+b'\xc0\x0c\0\1\0\1\0\0\0\1\0\4'+bytes([203,0,113,7+index])
    first_queries=b''.join(framed(query(i)) for i in [0,1]);last_query=framed(query(2))
    first_replies=framed(response(1))+framed(response(0));last_reply=framed(response(2))
    def transcript(deny):
        lines=[];total=0;socket=0;seq=[101,901]
        def packet(side,proto,payload,*,flags=24,offset=0):
            nonlocal total,socket
            source=bytes([10,0,0,side+1]);destination=bytes([10,0,0,2-side])
            ports=(53000,53) if side==0 else (53,53000)
            if proto==17:p=bytearray(struct.pack('!HHHH',*ports,8+len(payload),0)+payload);check=6
            else:
                ports=(54000,53) if side==0 else (53,54000)
                sequence=(seq[side]+offset-(1 if flags&2 else 0))&0xffffffff
                p=bytearray(struct.pack('!HHIIBBHHH',*ports,sequence,seq[1-side],5<<4,flags,4096,0,0)+payload);check=16
            pseudo=source+destination+b'\0'+bytes([proto])+struct.pack('!H',len(p))
            p[check:check+2]=struct.pack('!H',checksum(pseudo+p))
            ip=bytearray(struct.pack('!BBHHHBBH4s4s',0x45,0,20+len(p),0,0,64,proto,0,source,destination))
            ip[10:12]=struct.pack('!H',checksum(ip));raw=bytes.fromhex('0200000000020200000000010800')+ip+p
            total+=len(raw);socket+=len(raw)
            lines.extend(['SOCKET_NIC_TX index='+str(side)+' hex='+raw.hex(),
                          'SOCKET_WIRE_CHARGE index='+str(side)+' class=creator task='+str(side)+' charged='+str(len(raw))+' detail=SYNTHETIC_ONLY'])
        if deny:
            lines+=['RING3_DNS_PIPE_DENIED_OK errno=-13 no_tcp=1','RING3_DNS_PIPE_UDP_CONTROL_BEGIN']
            packet(0,17,b'P'*160);packet(1,17,b'P'*160)
            lines+=['RING3_DNS_PIPE_UDP_CONTROL_OK bytes=160','RING3_DNS_PIPE_SERVER_OK tcp=denied udp_control=160']
        else:
            packet(0,6,b'',flags=2);packet(1,6,b'',flags=18);packet(0,6,b'',flags=16)
            packet(0,6,first_queries);packet(1,6,first_replies[:1]);packet(1,6,first_replies[1:],offset=1)
            packet(0,6,last_query,offset=len(first_queries));packet(1,6,last_reply,offset=len(first_replies))
            lines+=['RING3_DNS_PIPE_BATCH batch=1 responses=2 fd_same=1 tcp_read='+str(len(first_replies))+' tcp_write='+str(len(first_queries)),
                    'RING3_DNS_PIPE_ANSWER id=4660 ipv4=203.0.113.7 fixture_only=1',
                    'RING3_DNS_PIPE_ANSWER id=4661 ipv4=203.0.113.8 fixture_only=1',
                    'RING3_DNS_PIPE_BATCH batch=2 responses=3 fd_same=1 tcp_read='+str(len(first_replies)+len(last_reply))+' tcp_write='+str(len(first_queries)+len(last_query)),
                    'RING3_DNS_PIPE_ANSWER id=4662 ipv4=203.0.113.9 fixture_only=1',
                    'RING3_DNS_PIPE_CANCEL_OK id=4663 unsent=1 fd_closed=1',
                    'RING3_DNS_PIPE_CLIENT_OK responses=3 connection=1 fixture_only=1',
                    'RING3_DNS_PIPE_SERVER_OK queries=3 replies=3 connection=1']
        lines+=['RING3_SOCKET_WIRE_ACCOUNT socket_charged='+str(socket)+' socket_completed='+str(socket)+' control_charged=0 control_completed=0',
                'RING3_SOCKET_LIFECYCLE actors=0 sockets=0 references=0 tx='+str(total)+' rx='+str(total),
                'PASS '+PASS,'USER_ACCEPTANCE_OK']
        return '\n'.join(lines)+'\n'
    result=[]
    for deny in [False,True]:
        out=transcript(deny);result.append(dict(deny=deny,synthetic_only=True,verified=verify(out,deny),rejected=controls(out,deny)))
    require([len(item['rejected']) for item in result]==[8,5],'exact synthetic oracle mutation census')
    return result
