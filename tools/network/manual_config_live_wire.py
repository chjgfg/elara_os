"""Independent raw UART/Ethernet/TCP/DNS auditor; does not call the live peer."""
import re
import struct
import manual_config_apply_verify as common
import default_boot_verify as default

require = common.require
HTTP, DNS, INITIAL = bytes((10,0,2,80)), bytes((10,0,2,3)), bytes((10,0,2,42))


def checksum(raw):
    if len(raw)%2: raw += b'\0'
    value = sum(int.from_bytes(raw[i:i+2],'big') for i in range(0,len(raw),2))
    while value >> 16: value = (value & 65535)+(value >> 16)
    return (~value)&65535


def packet(raw):
    require(len(raw) >= 42, 'complete Ethernet frame')
    if raw[12:14] == b'\x08\x06': return None
    require(raw[12:14] == b'\x08\x00', 'only IPv4 or ARP')
    ip=raw[14:]; width=(ip[0]&15)*4; length=int.from_bytes(ip[2:4],'big')
    require(ip[0]>>4 == 4 and 20 <= width <= length <= len(ip) and checksum(ip[:width]) == 0
        and not int.from_bytes(ip[6:8],'big')&0x3fff,'complete checked unfragmented IPv4')
    body=ip[width:length]; protocol=ip[9]; source,target=ip[12:16],ip[16:20]
    require(protocol in (6,17),'only TCP/UDP')
    pseudo=source+target+struct.pack('!BBH',0,protocol,len(body))
    require(len(body) >= (20 if protocol == 6 else 8),'transport bound')
    first,second=struct.unpack_from('!HH',body)
    if protocol == 6:
        header=(body[12]>>4)*4
        require(20 <= header <= len(body) and checksum(pseudo+body) == 0,'TCP header and checksum')
        return dict(protocol=protocol,source=source,target=target,first=first,second=second,
            seq=int.from_bytes(body[4:8],'big'),ack=int.from_bytes(body[8:12],'big'),flags=body[13],payload=body[header:])
    require(int.from_bytes(body[4:6],'big') == len(body) and
        (body[6:8] == b'\0\0' or checksum(pseudo+body) == 0),'UDP length and checksum')
    return dict(protocol=protocol,source=source,target=target,first=first,second=second,payload=body[8:])


def flow(rows,port,address,start,end,graceful,payload_end=None, *, initiator='TX',payloads=None):
    selected=[]
    for r in rows:
        p=r['packet']
        if p is None or p['protocol'] != 6: continue
        tx=r['direction'] == 'TX'
        if (p['first'] if tx else p['second']) == port:
            require(p['source' if tx else 'target'] == address and
                p['target' if tx else 'source'] == HTTP and
                p['second' if tx else 'first'] == 80,'exact TCP tuple/source')
            selected.append(r)
    require(selected,'nonempty TCP exchange')
    state={'TX':{},'RX':{}}; origins={}; fins={}; rst=[]; handshake=[]; maximum={}
    if payloads is None:
        payloads={'TX':b'manual-live-after' if graceful else b'manual-live-before',
            'RX':b'peer-live-after' if graceful else b'peer-live-before'}
    for r in selected:
        p=r['packet']; direction=r['direction']; other='RX' if direction == 'TX' else 'TX'
        flags=p['flags']; seq=p['seq']; data=p['payload']
        if flags&4:
            require(not graceful and not data and 'TX' in origins and 'RX' in origins,'bounded old-flow reset')
            rst.append(r); continue
        require(start < r['position'] < end,'wire exchange belongs to exact lifetime window')
        if payload_end is not None and (data or flags&2):
            require(r['position'] < payload_end,'old handshake/payload completes before HELD')
        require(flags in (2,0x12,0x10,0x18,0x11),'bounded ordinary TCP flags')
        if flags&2:
            require(not data and ((direction == initiator and flags == 2) or
                (direction != initiator and flags == 0x12 and initiator in origins and p['ack'] == origins[initiator])),
                'real ordered SYN/SYN-ACK')
            if direction in origins: require(seq+1 == origins[direction] and not state[direction],'identical SYN retransmission')
            else:
                origins[direction]=seq+1; maximum[direction]=seq+1;handshake.append(direction)
            continue
        require(set(origins) == {'TX','RX'} and flags&16 and
            origins[other] <= p['ack'] <= maximum[other],'ack only real peer sequence')
        require(origins[direction] <= seq <= maximum[direction],'no TCP input gap')
        for i,byte in enumerate(data):
            require(seq+i not in state[direction] or state[direction][seq+i] == byte,'identical retransmitted payload')
            state[direction][seq+i]=byte
        maximum[direction]=max(maximum[direction],seq+len(data))
        if flags&1:
            require(graceful and seq+len(data) == origins[direction]+len(payloads[direction]),'only complete new stream may FIN')
            fins[direction]=seq+len(data);maximum[direction]=fins[direction]+1
    require(handshake == [initiator,'RX' if initiator == 'TX' else 'TX'],'one real bidirectional handshake')
    for direction in ('TX','RX'):
        require(state[direction] == dict(enumerate(payloads[direction],origins[direction])),
            'exact gap-free independent TCP payload '+direction)
        last=next(r['packet'] for r in reversed(selected) if r['direction'] == direction and not r['packet']['flags']&4)
        other='RX' if direction == 'TX' else 'TX'
        require(last['ack'] == origins[other]+len(payloads[other])+(1 if graceful else 0),'peer received all payload/FIN')
    require(set(fins) == ({'TX','RX'} if graceful else set()),'held old stream versus graceful new stream')
    return dict(source=address.hex(),port=port,request_hex=payloads['TX'].hex(),response_hex=payloads['RX'].hex())


def audit(raw,backend,scenario, *, accepted=False):
    require(scenario in ('same','address','clear'),'known live scenario')
    events=common.frames(raw)
    require(not backend['errors'],'independent peer error-free')
    for direction in ('TX','RX'):
        require([e['hex'] for e in events if e['direction'] == direction] ==
            [e['hex'] for e in backend['events'] if e['direction'] == direction],'exact ordered UART/peer '+direction)
    for i,e in enumerate(backend['events']): require(e['ordinal'] == i,'complete peer ordinal roster')
    markers=['@@MANUAL_PREPARE_BEGIN@@','@@MANUAL_PREPARE_END@@','@@MANUAL_LIVE_BEGIN@@',
        '@@MANUAL_LIVE_HELD@@','@@MANUAL_LIVE_REVOKED@@',
        'MANUAL_ACCEPTED_ACCEPTANCE_OK' if accepted else 'MANUAL_LIVE_ACCEPTANCE_OK','@@MANUAL_LIVE_END@@']
    require(all(raw.count(m) == 1 for m in markers),'unique complete live phase/held/revoked/success markers')
    positions=[raw.index(m) for m in markers]
    require(positions == sorted(positions),'ordered live state transitions')
    prepared=common.window(raw,'PREPARE'); live=common.window(raw,'LIVE')
    address=bytes((10,0,2,{'same':42,'address':43,'clear':15}[scenario]));metric=100 if scenario == 'clear' else 322
    for part,ip,cost in [(prepared,'10.0.2.42',321),(live,'.'.join(map(str,address)),metric)]:
        require(part.count('    inet '+ip+'/24\n') == 1 and
            len(re.findall(r'^    inet ',part,re.M)) == 1,'actual unique address readback')
        require(re.findall(r'^default via (.*)$',part,re.M) == ['10.0.2.2 dev net1 metric '+str(cost)],'actual unique route readback')
        require(list(map(int,re.findall(r'status=(\d+)\n',part))) == [0,0,0],'exact CLI exit roster')
    for m in ['MANUAL_LIVE_UDP_REASON unavailable_disabled','MANUAL_LIVE_UDP_RETIREMENT closed','MANUAL_LIVE_UDP_IO stale']:
        require(raw.count(m) == 1 and positions[3] < raw.index(m) < positions[4],'typed original binding retirement')
    require('MANUAL_LIVE_ERROR' not in raw and 'AUTHENTICATED_TIME_INSTALLED ' not in raw,'no failed probe or fixture time approval')
    rows=[]
    for m in re.finditer(common.FRAME,raw):
        direction,encoded=m.groups(); p=packet(bytes.fromhex(encoded))
        if p is not None:
            require(b'stale-must-not-send' not in p['payload'],'no stale marker on wire')
            if p['protocol'] == 6:
                require((p['first'] if direction == 'TX' else p['second']) in
                    ((54000,54001,54002) if accepted else (54000,54002)),'no unauthorized port wire/reuse')
        rows.append(dict(direction=direction,packet=p,position=m.start()))
    # Ring3 receive can complete before the transport's pure ACK is flushed.
    # HELD bounds payload, not that ACK. REVOKED bounds all non-reset old wire.
    expected=[flow(rows,54000,INITIAL,positions[2],positions[4],False,positions[3]),
        flow(rows,54002,address,positions[4],positions[5],True)]
    require(backend['rows'] == expected,'independent real peer exchange roster')
    if accepted:
        marker='MANUAL_ACCEPTED_PEER_AND_DUP_OK'
        require(raw.count(marker) == 1 and positions[2] < raw.index(marker) < positions[3],'accepted peer/dup before HELD')
        payloads={'TX':b'manual-accepted-beforemanual-accepted-dup','RX':b'peer-accepted-beforepeer-accepted-dup'}
        flow(rows,54001,INITIAL,positions[2],positions[4],False,positions[3],initiator='RX',payloads=payloads)
        require(backend['accepted_rows'] == [dict(source=INITIAL.hex(),port=54001,stage=i,
            request_hex=request.hex(),response_hex=response.hex()) for i,(request,response) in enumerate([
                (b'manual-accepted-before',b'peer-accepted-before'),(b'manual-accepted-dup',b'peer-accepted-dup')])],
            'exact independent accepted stage roster')
    question=bytes.fromhex('01000001000000000000')+b'\x07fixture\x05elara\x00\x00\x01\x00\x01'
    transactions=[(1,INITIAL,positions[2],positions[3]),(2,address,positions[4],positions[5])]
    if accepted:transactions.append((3,INITIAL,positions[2],positions[3]))
    for identifier,ip,start,end in transactions:
        selected=[]
        for r in rows:
            p=r['packet']; tx=r['direction'] == 'TX'
            if p is None or p['protocol'] != 17 or (p['first'] if tx else p['second']) != 53000: continue
            if p['payload'][:2] != bytes((0x5e,identifier)): continue
            require(start < r['position'] < end and p['source' if tx else 'target'] == ip and
                p['target' if tx else 'source'] == DNS and (p['second'] if tx else p['first']) == 53,'exact live DNS tuple/window')
            payload=bytes((0x5e,identifier))+(question if tx else
                bytes.fromhex('81800001000100000000')+question[10:]+bytes.fromhex('c00c000100010000000a0004')+HTTP)
            require(p['payload'] == payload,'exact complete DNS transaction bytes')
            selected.append(r['direction'])
        require(selected == ['TX','RX'],'one complete live DNS query/answer')
    dns_rows=[r for r in rows if r['packet'] and r['packet']['protocol'] == 17 and
        (r['packet']['first'] if r['direction'] == 'TX' else r['packet']['second']) == 53000]
    require(len(dns_rows) == (6 if accepted else 4),'no extra stale DNS traffic')
    if accepted:
        trigger=[r['position'] for r in dns_rows if r['packet']['payload'][:2]==b'\x5e\x03']
        passive=[r['position'] for r in rows if r['packet'] and r['direction']=='RX' and
            r['packet']['protocol']==6 and r['packet']['second']==54001 and r['packet']['flags']==2]
        require(len(passive)==1 and trigger[0]<trigger[1]<passive[0],
            'real inbound SYN follows complete exact DNS trigger')
    if scenario == 'clear': common.fresh_dhcp(common.frames(raw[positions[3]:positions[4]]))
    else: require(not common.dora(common.frames(raw[positions[3]:positions[6]])),'manual replacement suppresses DHCP')
    return dict(tcp_exchanges=3 if accepted else 2,dns_exchanges=3 if accepted else 2,
        held_listener_only=not accepted,accepted_stream=accepted,ipv6_sibling=False)
