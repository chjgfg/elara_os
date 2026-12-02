"""Independent two-flow IPv6 and actual OOM-capacity evidence decoder."""
import re
import struct
import nic_acceptance as n

FRAMES=r'^SOCKET_NIC_TX index=([01]) hex=([0-9a-f]+)$'
def address(side):return bytes.fromhex('20010db8000000000000000000000000')[:-1]+bytes([side+1])
def expected(flow,side):return bytes(i^(0x5a if side==0 else 0xa5)^((17 if side==0 else 19)*flow) for i in range(256 if side==0 else 192))



def capacity(out):
    lows = list(re.finditer(r'^RING3_OOM_CAPACITY phase=lows free=(\d+) working=(\d+) tasks=2$', out, re.M))
    high = list(re.finditer(r'^RING3_OOM_CAPACITY phase=high free=(\d+) working=(\d+)$', out, re.M))
    actual = list(re.finditer(r'^RING3_OOM victims=(\d+) survivors=(\d+) retries=(\d+) completed=0x7 free=(\d+)$', out, re.M))
    n.require(len(lows) == len(high) == len(actual) == 1, 'listener6 actual pressure capacity evidence')
    low_free, low_work = map(int, lows[0].groups())
    high_free, high_work = map(int, high[0].groups())
    victims, survivors, retries, reclaimed = map(int, actual[0].groups())
    n.require(low_work == high_work == 256 + 250 and low_free >= 2 * low_work,
              'listener6 both unchanged low working sets fit')
    n.require(high_free < high_work and low_free - high_free >= 2 * low_work,
              'listener6 third unchanged working set requires OOM')
    n.require(victims >= 1 and survivors >= 1 and victims + survivors == 3 and retries >= 1
              and reclaimed >= low_free and lows[0].start() < high[0].start() < actual[0].start(),
              'listener6 actual OOM stop retry and reclaim')
    return dict(low_free=low_free, high_free=high_free, pages_per_task=low_work,
                victims=victims, survivors=survivors, retries=retries, reclaimed=reclaimed)


def wire(out):
    pressure = capacity(out)
    frames=list(re.finditer(FRAMES,out,re.M))
    n.require(bool(frames),'listener6 actual hardware frames')
    dads,ns,na=[0,0],[0,0],[0,0]
    dad_offsets=[None,None]
    flows=[dict(data=[{},{}],syn=[[],[]],fin=[[],[]],acks=[[],[]],segments=[0,0],first_data=[len(out),len(out)]) for _ in range(2)]
    total,first_tcp=0,len(out)
    for match in frames:
        side,frame=int(match[1]),bytes.fromhex(match[2]);total+=len(frame)
        own,peer=address(side),address(1-side)
        mac,other=bytes([2,0,0,0,0,side+1]),bytes([2,0,0,0,0,2-side])
        n.require(74<=len(frame)<=1514 and frame[6:12]==mac and frame[12:14]==b'\x86\xdd','listener6 Ethernet identity')
        first,length,protocol,hop,source,destination=struct.unpack_from('!IHBB16s16s',frame,14)
        n.require(first==0x60000000 and len(frame)==54+length,'listener6 IPv6 exact length')
        body=frame[54:];pseudo=source+destination+struct.pack('!I3xB',length,protocol)
        n.require(n.checksum(pseudo+body)==0,'listener6 independent checksum')
        if protocol==58:
            n.require(hop==255 and len(body)>=24 and body[1]==0,'listener6 ND header')
            target=body[8:24]
            if body[0]==135:
                multicast=bytes.fromhex('ff0200000000000000000001ff')+target[-3:]
                n.require(destination==multicast and frame[:6]==b'\x33\x33\xff'+target[-3:] and body[4:8]==bytes(4),'listener6 solicited-node mapping')
                if source==bytes(16):
                    n.require(target==own and len(body)==24,'listener6 exact DAD')
                    dads[side]+=1;dad_offsets[side]=match.start()
                else:
                    n.require(source==own and target==peer and body[24:]==bytes([1,1])+mac,'listener6 exact NS')
                    ns[side]+=1
            else:
                n.require(body[0]==136 and source==target==own and destination==peer and frame[:6]==other and body[4:8]==b'\x60\0\0\0' and body[24:]==bytes([2,1])+mac,'listener6 exact NA')
                na[side]+=1
            continue
        first_tcp=min(first_tcp,match.start())
        n.require(protocol==6 and hop==64 and source==own and destination==peer and frame[:6]==other,'listener6 complete TCP6 addresses')
        n.require(len(body)>=20,'listener6 complete TCP header')
        sport,dport,seq,ack,control,_,_,urgent=struct.unpack_from('!HHIIHHHH',body)
        client_port=sport if side==0 else dport
        n.require((dport if side==0 else sport)==23001 and client_port in [23000,22998],'listener6 exact two authorized tuples')
        flow=0 if client_port==23000 else 1;item=flows[flow]
        header,flags=(control>>12)*4,control&511
        n.require(20<=header<=len(body) and not flags&4 and not urgent,'listener6 TCP bounds without reset')
        if flags&2:item['syn'][side].append((seq,match.start(),ack,bool(flags&16)))
        if flags&16:item['acks'][side].append((ack,match.start()))
        payload=body[header:]
        for offset,byte in enumerate(payload):
            at=(seq+bool(flags&2)+offset)&0xffffffff
            n.require(at not in item['data'][side] or item['data'][side][at]==byte,'listener6 identical retransmission bytes')
            item['data'][side][at]=byte
        if payload:
            n.require(len(payload)<=128,'listener6 original 128-byte caller buffers')
            item['segments'][side]+=1;item['first_data'][side]=min(item['first_data'][side],match.start())
        if flags&1:item['fin'][side].append(((seq+len(payload))&0xffffffff,match.start()))
    n.require(dads==[1,1] and all(ns) and all(na),'listener6 both DAD and bidirectional ND')
    for side in [0,1]:
        queued=re.findall(r'RING3_TCP6_DAD index='+str(side)+r' state=ProbeQueued now_ms=(\d+)',out)
        waiting=list(re.finditer(r'RING3_TCP6_DAD index='+str(side)+r' state=Waiting [{] until: (\d+) [}] now_ms=(\d+)',out))
        preferred=list(re.finditer(r'RING3_TCP6_DAD index='+str(side)+r' state=Preferred now_ms=(\d+)',out))
        n.require(len(queued)==len(waiting)==len(preferred)==1,'listener6 unique DAD lifecycle')
        until,handoff=map(int,waiting[0].groups())
        n.require(until==handoff+1000 and int(queued[0])<=handoff and int(preferred[0][1])>=until and dad_offsets[side]<waiting[0].start()<preferred[0].start()<first_tcp,'listener6 DAD waits after backend handoff')
    # All flow structures are checked before cross-direction ACKs, so missing
    # FIN is diagnosed directly even if its frame carried another flow ACK.
    for flow,item in enumerate(flows):
        for side in [0,1]:
            n.require(len(item['syn'][side])==len(item['fin'][side])==1,'listener6 one SYN and FIN for each flow direction')
            initial=(item['syn'][side][0][0]+1)&0xffffffff
            data=expected(flow,side)
            n.require(item['data'][side]=={(initial+i)&0xffffffff:b for i,b in enumerate(data)} and item['fin'][side][0][0]==(initial+len(data))&0xffffffff,'listener6 exact independent binary streams')
    ready=list(re.finditer(r'^RING3_LISTENER6_LISTEN_READY$',out,re.M))
    n.require(len(ready)==1 and ready[0].start()<first_tcp,'listener6 listen readiness before both SYNs')
    closed=list(re.finditer(r'^RING3_LISTENER6_LISTENER_CLOSED accepted=2$',out,re.M))
    n.require(len(closed)==1 and all(closed[0].start()<min(item['first_data']) for item in flows),'listener6 payload after last listener close')
    for flow,item in enumerate(flows):
        for side in [0,1]:
            end,position=item['fin'][side][0]
            n.require(any(ack==(end+1)&0xffffffff and at>position for ack,at in item['acks'][1-side]),'listener6 opposite direction ACK after each FIN')
        syn=item['syn'];acks=item['acks']
        n.require(syn[0][0][1]<syn[1][0][1] and syn[1][0][3] and syn[1][0][2]==(syn[0][0][0]+1)&0xffffffff and any(ack==(syn[1][0][0]+1)&0xffffffff and at>syn[1][0][1] for ack,at in acks[0]),'listener6 two actual three-way handshakes')
        eof=list(re.finditer(r'^RING3_LISTENER6_SERVER_EOF flow='+str(flow)+r' bytes=256$',out,re.M))
        n.require(len(eof)==1 and item['fin'][0][0][1]<eof[0].start()<item['first_data'][1],'listener6 each reply follows peer EOF')
        n.require(out.count('RING3_LISTENER6_PARTIAL_WRITE flow='+str(flow)+' first=128 total=256\n')==1 and all(count>=2 for count in item['segments']),'listener6 partial writes in both streams')
    for marker in ['POLICY_OK side=0','POLICY_OK side=1','CLIENT_OK streams=2 request=512 reply=384','SERVER_OK streams=2 request=512 reply=384']:
        n.require(out.count('RING3_LISTENER6_'+marker+'\n')==1,'listener6 real Ring3 assertion '+marker)
    life=re.findall(r'RING3_SOCKET_LIFECYCLE actors=0 sockets=0 references=0 tx=(\d+) rx=(\d+)',out)
    n.require(len(life)==1 and tuple(map(int,life[0]))==(total,total),'listener6 zero references and exact wire cost')
    return dict(pressure=pressure,frames=len(frames),wire_bytes=total,dad=dads,ns=ns,na=na,flows=2,request_bytes=512,reply_bytes=384,
                fin_acks=[[True,True],[True,True]],segments=[item['segments'] for item in flows],
                final_actors=0,final_sockets=0,final_references=0,backend='real_ring3_virtio_private_hub')


def repaired(frame):
    frame[70:72]=b'\0\0'
    frame[70:72]=struct.pack('!H',n.checksum(frame[22:54]+struct.pack('!I3xB',len(frame)-54,6)+frame[54:]))
    return frame.hex()


def controls(out):
    frames=list(re.finditer(FRAMES,out,re.M))
    data=next(m for m in frames if bytes.fromhex(m[2])[20]==6 and len(bytes.fromhex(m[2]))>54+(bytes.fromhex(m[2])[66]>>4)*4)
    cases=[]
    for name,reason in [('checksum','listener6 independent checksum'),('valid-payload','listener6 exact independent binary streams'),('valid-port','listener6 exact two authorized tuples')]:
        frame=bytearray.fromhex(data[2]);frame[55 if name=='valid-port' else 54+(frame[66]>>4)*4]^=1
        value=frame.hex() if name=='checksum' else repaired(frame)
        cases.append((name,out[:data.start(2)]+value+out[data.end(2):],reason))
    early=re.search(r'(RING3_TCP6_DAD index=0 state=Preferred now_ms=)(\d+)',out)
    cases.append(('early-dad',out[:early.start(2)]+'0'+out[early.end(2):],'listener6 DAD waits after backend handoff'))
    for marker,reason in [('RING3_LISTENER6_LISTEN_READY\n','listener6 listen readiness before both SYNs'),('RING3_LISTENER6_LISTENER_CLOSED accepted=2\n','listener6 payload after last listener close')]:
        cases.append(('missing-'+marker.split()[0],out.replace(marker,''),reason))
    server_fin=next(m for m in frames if m[1]=='1' and bytes.fromhex(m[2])[20]==6 and bytes.fromhex(m[2])[67]&1 and struct.unpack_from('!H',bytes.fromhex(m[2]),56)[0]==22998)
    cases.append(('missing-second-fin',out[:server_fin.start()]+out[server_fin.end():],'listener6 one SYN and FIN for each flow direction'))
    client_fin=next(m for m in frames if m[1]=='0' and bytes.fromhex(m[2])[20]==6 and bytes.fromhex(m[2])[67]&1 and struct.unpack_from('!H',bytes.fromhex(m[2]),54)[0]==22998)
    raw=bytes.fromhex(client_fin[2]);end=(struct.unpack_from('!I',raw,58)[0]+len(raw)-54-(raw[66]>>4)*4+1)&0xffffffff
    def wrong_ack(match):
        frame=bytearray.fromhex(match[2])
        if match[1]=='1' and frame[20]==6 and struct.unpack_from('!H',frame,56)[0]==22998 and frame[67]&16 and struct.unpack_from('!I',frame,62)[0]==end:
            struct.pack_into('!I',frame,62,(end-1)&0xffffffff)
            return match[0][:match.start(2)-match.start()]+repaired(frame)
        return match[0]
    cases.append(('missing-second-fin-ack',re.sub(FRAMES,wrong_ack,out,flags=re.M),'listener6 opposite direction ACK after each FIN'))
    cases.append(('missing-pressure-capacity', re.sub(r'^RING3_OOM_CAPACITY phase=high[^\n]*\n', '', out, flags=re.M),
                  'listener6 actual pressure capacity evidence'))
    cases.append(('insufficient-low-capacity', re.sub(r'(RING3_OOM_CAPACITY phase=lows free=)\d+', r'\g<1>0', out),
                  'listener6 both unchanged low working sets fit'))
    cases.append(('third-working-set-fits', re.sub(r'(RING3_OOM_CAPACITY phase=high free=)\d+', r'\g<1>506', out),
                  'listener6 third unchanged working set requires OOM'))
    cases.append(('missing-actual-oom', re.sub(r'(^RING3_OOM victims=)\d+', r'\g<1>0', out, flags=re.M),
                  'listener6 actual OOM stop retry and reclaim'))
    result=[]
    for name,changed,reason in cases:
        n.require(changed!=out,'listener6 oracle mutation changes bytes '+name)
        try:wire(changed)
        except AssertionError as error:
            n.require(str(error)==reason,'listener6 exact oracle rejection '+name+': '+str(error))
            result.append(dict(name=name,rejected=reason))
        else:raise AssertionError('listener6 oracle accepted '+name)
    return result
