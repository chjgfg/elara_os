"""Independent UDP/TCP DNS decoder for the private Ring3 fallback probe."""
from __future__ import annotations
import hashlib
import re
import struct
from external_wire import checksum, dns_records, join_stream, require

HOST = b'www.baidu.com'
QUESTION = b'\x03www\x05baidu\x03com\0\0\1\0\1'
QUERY = b'\x12\x34\x01\0\0\1'+bytes(6)+QUESTION


def verify(out, deny):
    frames = re.findall(r'^SOCKET_NIC_TX index=([01]) hex=([0-9a-f]+)$',out,re.M)
    require(frames,'actual original-service NIC trace')
    udp = [[],[]];streams = [[],[]];bases = {};syn_acks = {};acks = [set(),set()]
    tc_position = [];syn_position = [];total = 0;tcp_frames = 0
    for order,(label,encoded) in enumerate(frames):
        side = int(label);frame = bytes.fromhex(encoded);total += len(frame)
        require(len(frame)>=14,'Ethernet width')
        kind = struct.unpack_from('!H',frame,12)[0]
        if kind == 0x806:
            require(len(frame)>=42,'ARP width');continue
        require(kind == 0x800,'IPv4 private probe')
        ip=frame[14:];require(len(ip)>=20 and ip[0]==0x45,'IPv4 minimum header')
        size=struct.unpack_from('!H',ip,2)[0]
        require(20<=size<=len(ip) and checksum(ip[:20])==0,'IPv4 length and checksum')
        require(struct.unpack_from('!H',ip,6)[0]&0x3fff==0,'no IP fragments')
        source,dest=ip[12:16],ip[16:20]
        require(source==bytes([10,0,0,side+1]) and dest==bytes([10,0,0,2-side]),'exact independent private addresses')
        proto=ip[9];p=ip[20:size]
        require(len(p)>=8,'transport minimum width')
        pseudo=source+dest+b'\0'+bytes([proto])+struct.pack('!H',len(p))
        require(checksum(pseudo+p)==0,'real complete transport checksum')
        ports=struct.unpack_from('!HH',p)
        if proto==17:
            require(ports==((53000,53) if side==0 else (53,53000)),'exact independently authorized UDP tuple')
            require(struct.unpack_from('!H',p,4)[0]==len(p),'UDP datagram length')
            message=p[8:];udp[side].append(message)
            if side==1:tc_position.append(order)
            continue
        require(proto==6 and not deny,'no TCP frame when the original service denied TCP53')
        require(ports==((54000,53) if side==0 else (53,54000)),'exact independently authorized TCP tuple')
        require(len(p)>=20,'TCP minimum header');header=(p[12]>>4)*4
        require(20<=header<=len(p),'TCP header bound');tcp_frames+=1
        seq,ack=struct.unpack_from('!II',p,4);flags=p[13]
        if flags&2:
            base=(seq+1)&0xffffffff
            require(side not in bases or bases[side]==base,'consistent original SYN sequence')
            bases[side]=base
            if side==0:syn_position.append(order)
            else:
                require(flags&16,'server SYN acknowledges client');syn_acks[side]=ack
        if flags&16:acks[side].add(ack)
        if p[header:]:streams[side].append((seq,p[header:]))
    require(udp[0] and udp[1] and all(p==QUERY for p in udp[0]),'actual emitted transaction and complete www.baidu.com A/IN question')
    tc=bytearray(QUERY);tc[2]=0x83;tc[3]=0x80
    require(all(p==tc for p in udp[1]),'identity-matched UDP TC response including complete question')
    result=re.findall(r'^RING3_USER_DNS_RESULT code=(\d+) transport=(\d+) fallback=(\d+) udp=(\d+) tcp_read=(\d+) tcp_write=(\d+)$',out,re.M)
    require(len(result)==1,'one actual user resolver report')
    if deny:
        require(not bases and result==[('10','1','1','1','0','0')],'typed denied result with zero TCP transfer')
        require('RING3_USER_DNS_DENIED_OK errno=-13 tcp_http80_only=1' in out,'real original service denial errno')
        request=response=b''
    else:
        require(set(bases)=={0,1} and syn_acks.get(1)==bases[0] and bases[1] in acks[0],
                'both sides of the original TCP handshake')
        require(tc_position and syn_position and min(tc_position)<min(syn_position),'TCP begins only after the actual UDP TC')
        request=join_stream(streams[0],bases[0]);response=join_stream(streams[1],bases[1])
        require(request==struct.pack('!H',len(QUERY))+QUERY,'TCP query preserves exact original transaction and question')
        require(len(response)>514 and struct.unpack_from('!H',response)[0]==len(response)-2,'complete >512-byte DNS framed response')
        require(dns_records(QUERY,response[2:],HOST.decode())=={'203.0.113.7'},'independent full DNS record walk')
        require(result==[('0','2','1','1',str(len(response)),str(len(request)))],
                'application byte counts equal actual reassembled wire')
        require('RING3_USER_DNS_CLIENT_OK host=www.baidu.com ipv4=203.0.113.7 fixture_only=1' in out,
                'actual parser result explicitly labeled private fixture')
    life=re.findall(r'^RING3_SOCKET_LIFECYCLE actors=0 sockets=0 references=0 tx=(\d+) rx=(\d+)$',out,re.M)
    require(len(life)==1 and int(life[0][0])==total and int(life[0][1])>240,'original lifecycle and exact TX-byte accounting')
    charge=re.findall(r'^SOCKET_WIRE_CHARGE index=([01]) class=(creator|inherited|control) task=(\d+) charged=(\d+) detail=(.*)$',out,re.M)
    require(len(charge)==len(frames) and sum(int(c[3]) for c in charge)==total,'one original task/service charge per frame')
    require('PASS ring3_dns_udp_tc_tcp_explicit_permission_and_reclaim' in out and 'USER_ACCEPTANCE_OK' in out,
            'original Ring3 lifetime, DMA, block, Shell and complete acceptance')
    return dict(frames=len(frames),tcp_frames=tcp_frames,udp_queries=len(udp[0]),udp_tc_replies=len(udp[1]),
                wire_bytes=total,dns_tcp_bytes=len(response),query_sha256=hashlib.sha256(request).hexdigest(),
                response_sha256=hashlib.sha256(response).hexdigest(),tcp_denied=deny,fixture_only=True,
                local_retirement='AbortUnconfirmed; no claim of peer-confirmed local FIN')


def controls(out,deny):
    changes={
        'missing-wire':re.sub(r'^SOCKET_NIC_TX index=[01] hex=[0-9a-f]+\n','',out,flags=re.M),
        'wrong-result':out.replace('RING3_USER_DNS_RESULT code=','RING3_USER_DNS_RESULT code=9',1),
        'missing-lifecycle':out.replace('RING3_SOCKET_LIFECYCLE','HIDDEN_LIFECYCLE',1),
    }
    if not deny:
        changes['forged-address']=out.replace('ipv4=203.0.113.7 fixture_only=1','ipv4=1.2.3.4 fixture_only=1',1)
    rejected=[]
    for name,changed in changes.items():
        require(changed!=out,'nonempty original-trace mutation')
        try:verify(changed,deny)
        except (AssertionError,ValueError,KeyError):rejected.append(name)
        else:raise AssertionError('ineffective independent wire guard: '+name)
    return rejected
