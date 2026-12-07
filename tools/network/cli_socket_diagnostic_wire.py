"""Independent full-wire, actual process and exact ss-output verification."""
from __future__ import annotations
import copy
import re
import cli_socket_diagnostic_fixture as peer
import netd_renewal_wire as raw
import tcp_dhcp_recovery_fixture as tcp
import tcp_port_profile

require = raw.require
MODES = ('allow', 'query-only', 'diag-only')
HEADER = 'Netid State LocalAddress:Port PeerAddress:Port Interface\n'
GRANTS = {
    'allow': 'mode=allow socket=true query=false diagnostic=true inherited=true',
    'query-only': 'mode=query-only socket=true query=true diagnostic=false inherited=true',
    'diag-only': 'mode=diag-only socket=false query=false diagnostic=true inherited=true',
}


def one(out, pattern, gate):
    found = list(re.finditer(pattern, out, re.M))
    require(len(found) == 1, gate)
    return found[0]


def windows(out, mode):
    require(mode in MODES, 'ss-mode')
    begin = one(out, r'^NET_SS_FIXTURE_BEGIN mode='+mode+r'$', 'ss-begin')
    done = one(out, r'^NET_SS_FIXTURE_DONE mode='+mode+r'$', 'ss-done')
    require('NET_SS_FIXTURE_ERROR' not in out, 'ss-helper-error')
    grant = re.findall(r'^SHELL_DIAGNOSTIC_GRANT (.*)$', out, re.M)
    require(grant == [GRANTS[mode]], 'ss-grant')
    closed = one(out, r'^NET_SS_FIXTURE_SOCKETS_CLOSED$', 'ss-close')
    spans, parents, children, previous = {}, [], [], begin.end()
    for phase in ('LIVE', 'CLOSED'):
        a = one(out, r'^NET_SS_FIXTURE_'+phase+r'_BEGIN parent=([0-9]+)$', 'ss-process-begin')
        b = one(out, r'^NET_SS_FIXTURE_'+phase+r'_END child=([0-9]+) status=([0-9]+)$', 'ss-process-end')
        require(previous < a.start() < a.end() < b.start() < done.start(), 'ss-process-order')
        require(int(a[1]) > 0 and int(b[1]) > 0 and int(b[2]) == (1 if mode == 'query-only' else 0), 'ss-child-status')
        spans[phase] = dict(begin=a.end()+1, end=b.start(), output=out[a.end()+1:b.start()])
        parents.append(int(a[1])); children.append(int(b[1])); previous=b.end()
    require(parents[0] == parents[1] and len(set(children)) == 2 and parents[0] not in children, 'ss-process-identities')
    require(spans['LIVE']['end'] < closed.start() < closed.end() < spans['CLOSED']['begin'], 'ss-local-close-between-children')
    require(re.search(r'^NET_SS_FIXTURE_DONE mode='+mode+r'\n(?:shell>\n|foreground=[0-9]+\n)*0\n', out, re.M), 'ss-helper-shell-status')
    expected_query = 'ALLOW' if mode == 'query-only' else 'DENIED'
    query = one(out, r'^NET_SS_FIXTURE_QUERY_'+expected_query+r'$', 'ss-op7-result')
    require(out.count('NET_SS_FIXTURE_QUERY_') == 1 and begin.end() < query.start() < spans['LIVE']['begin'], 'ss-op7-order')
    if mode == 'diag-only':
        denied = one(out, r'^NET_SS_FIXTURE_OPEN_DENIED udp=13 tcp=13$', 'ss-open-denied')
        require(begin.end() < denied.start() < query.start() and 'ROUNDTRIP_OK' not in out, 'ss-diag-only-no-roundtrip')
    else:
        require('NET_SS_FIXTURE_OPEN_DENIED' not in out, 'ss-socket-authority')
    return spans, children, begin.end(), query.end()


def verify(out, backend, rows, mode):
    spans, children, start, query_end = windows(out, mode)
    frames = list(raw.FRAME.finditer(out))
    require(len(frames) == out.count('EXTERNAL_NIC_TX hex=')+out.count('EXTERNAL_NIC_RX hex='), 'ss-complete-nic-records')
    require(all(set(v) == {'ordinal','direction','elapsed_ns','hex'} for v in backend)
            and [v['ordinal'] for v in backend] == list(range(len(backend)))
            and all(v['direction'] in ('TX','RX') and type(v['elapsed_ns']) is int and v['elapsed_ns'] >= 0 for v in backend)
            and all(a['elapsed_ns'] <= b['elapsed_ns'] for a,b in zip(backend, backend[1:])), 'ss-backend-chronology')
    for direction in ('TX','RX'):
        require([v[2] for v in frames if v[1] == direction] == [v['hex'] for v in backend if v['direction'] == direction], 'ss-backend-bytes:'+direction)
    lifecycle = one(out, r'^EXTERNAL_NETWORK_LIFECYCLE actors=0 sockets=0 references=0 tx=([0-9]+) rx=([0-9]+) dropped=([0-9]+) irq=([0-9]+)$', 'ss-network-lifecycle')
    require(out.count('EXTERNAL_NETWORK_LIFECYCLE ') == 1, 'ss-unique-lifecycle')
    totals = {d:sum(len(bytes.fromhex(m[2])) for m in frames if m[1] == d) for d in ('TX','RX')}
    require(list(map(int,lifecycle.groups()[:2])) == [totals['TX'],totals['RX']] and int(lifecycle[3]) == 0, 'ss-exact-nic-accounting')
    if mode == 'diag-only':
        require(not frames and not backend and not rows and totals == {'TX':0,'RX':0}, 'ss-diag-only-zero-wire')
        require(all(spans[p]['output'] == HEADER for p in spans), 'ss-diag-only-empty-output')
        return dict(mode=mode, children=children, frames=0, dns_roundtrips=0, tcp_port=None, http_requests=0, tx_bytes=0, rx_bytes=0, close='local-description-retired')
    require(min(totals.values()) > 0 and int(lifecycle[4]) > 0, 'ss-original-nic-irq')
    udp_done = one(out,r'^NET_SS_FIXTURE_UDP_ROUNDTRIP_OK$', 'ss-udp-completion')
    tcp_done = one(out,r'^NET_SS_FIXTURE_TCP_ROUNDTRIP_OK$', 'ss-tcp-completion')
    require(query_end < udp_done.start() < tcp_done.start() < spans['LIVE']['begin'], 'ss-roundtrip-before-live')
    ordinals = {d:iter([v['ordinal'] for v in backend if v['direction']==d]) for d in ('TX','RX')}
    dns, packets, pending = [], [], {}
    for match in frames:
        direction=match[1]; frame=bytes.fromhex(match[2]); ordinal=next(ordinals[direction])
        require(query_end < match.start(), 'ss-wire-after-authority-check')
        require((frame[6:12] == peer.MAC and frame[:6] in (peer.PEER,bytes((255,))*6)) if direction=='TX'
                else (frame[6:12]==peer.PEER and frame[:6]==peer.MAC), 'ss-private-ethernet-identities')
        if frame[12:14] == bytes.fromhex('0806'):
            body=frame[14:42]
            require(len(frame)==60 and not any(frame[42:]) and body[:6]==bytes.fromhex('000108000604'), 'ss-arp-shape')
            if direction=='TX':
                require(body[6:8]==b'\x00\x01' and body[8:14]==peer.MAC and body[14:18]==peer.ADDRESS
                        and body[18:24]==bytes(6) and body[24:28] in (peer.DNS,peer.HTTP), 'ss-arp-request')
                key=body[24:28]; require(key not in pending,'ss-arp-single-pending'); pending[key]=ordinal
            else:
                key=body[14:18]
                require(body[6:8]==b'\x00\x02' and body[8:14]==peer.PEER and body[18:24]==peer.MAC
                        and body[24:28]==peer.ADDRESS and key in pending and pending.pop(key)<ordinal,'ss-arp-causal-response')
            continue
        value=tcp.packet(frame)
        if value is not None:
            value.update(direction=direction,ordinal=ordinal,offset=match.start()); packets.append(value); continue
        value=raw.packet(frame); require(value is not None, 'ss-only-udp-tcp-arp')
        require((value['source'],value['target'],value['first'],value['second']) == ((peer.ADDRESS,peer.DNS,53000,53) if direction=='TX' else (peer.DNS,peer.ADDRESS,53,53000)), 'ss-dns-tuple')
        require(value['payload']==(peer.QUERY if direction=='TX' else peer.ANSWER), 'ss-dns-literal-bytes')
        require(match.start()<udp_done.start(), 'ss-dns-precedes-completion')
        dns.append((direction,ordinal,match.start()))
    require(not pending and [v[0] for v in dns]==['TX','RX'] and dns[0][1]<dns[1][1], 'ss-one-causal-dns-roundtrip')
    syns=[p for p in packets if p['direction']=='TX' and p['flags']==2]
    require(syns and len({(p['first'],p['seq']) for p in syns})==1, 'ss-real-single-syn')
    port=syns[0]['first']; profile=tcp_port_profile.profile()
    require(profile['first']<=port<=profile['last'], 'ss-port-trusted-profile')
    cbase=(syns[0]['seq']+1)&0xffffffff; sbase=None; handshake=False; request=b''; response=b''; response_ordinal=None
    for p in sorted(packets,key=lambda v:v['ordinal']):
        outgoing=p['direction']=='TX'
        require((p['source'],p['target'],p['first'],p['second']) == ((peer.ADDRESS,peer.HTTP,port,80) if outgoing else (peer.HTTP,peer.ADDRESS,80,port)), 'ss-tcp-tuple')
        require(p['offset']>udp_done.end() and p['ordinal']>dns[-1][1], 'ss-tcp-after-dns')
        flags=p['flags']; data=p['payload']
        require(not flags&5 or p['offset']>spans['LIVE']['end'], 'ss-established-through-live')
        if outgoing and flags==2:
            require(not data and p['seq']==(cbase-1)&0xffffffff,'ss-syn-shape'); continue
        if not outgoing and flags==0x12:
            require(not data and p['ack']==cbase and (sbase is None or sbase==(p['seq']+1)&0xffffffff),'ss-synack')
            sbase=(p['seq']+1)&0xffffffff; continue
        require(sbase is not None and flags&16, 'ss-handshake-required')
        if outgoing:
            offset=(p['seq']-cbase)&0xffffffff
            require(offset<=len(request) and p['ack'] in (sbase,(sbase+len(response))&0xffffffff),'ss-client-sequence-ack')
            overlap=min(len(data),len(request)-offset)
            require(request[offset:offset+overlap]==data[:overlap],'ss-identical-retransmission')
            request+=data[overlap:]
            require(peer.REQUEST.startswith(request),'ss-http-request-bytes'); handshake=True
        else:
            require(handshake and p['ack']==(cbase+len(request))&0xffffffff,'ss-server-ack')
            offset=(p['seq']-sbase)&0xffffffff
            require(offset<=len(response),'ss-response-sequence')
            overlap=min(len(data),len(response)-offset)
            require(response[offset:offset+overlap]==data[:overlap],'ss-response-retransmission')
            if data:
                require(request==peer.REQUEST and p['offset']<tcp_done.start(),'ss-response-before-completion')
                response+=data[overlap:]; response_ordinal=p['ordinal']
            require(b'X'.startswith(response),'ss-one-byte-response')
    require(handshake and request==peer.REQUEST and response==b'X' and response_ordinal is not None,'ss-complete-real-tcp-roundtrip')
    require(rows==[dict(path='/ss',request_hex=peer.REQUEST.hex(),response_hex='58',sent=True)], 'ss-backend-http-row')
    if mode=='query-only':
        require(all(spans[p]['output']=='ss: query error=13\n' for p in spans),'ss-query-only-refusal')
    else:
        live=HEADER+'udp CONNECTED 10.0.2.15:53000 10.0.2.3:53 net1\n'+f'tcp ESTAB 10.0.2.15:{port} 10.0.2.100:80 net1\n'
        require(spans['LIVE']['output']==live,'ss-exact-live-output')
        require(spans['CLOSED']['output']==HEADER,'ss-exact-closed-output')
    return dict(mode=mode,children=children,frames=len(frames),dns_roundtrips=1,tcp_port=port,http_requests=1,tx_bytes=totals['TX'],rx_bytes=totals['RX'],close='local-description-retired')


def controls(out, backend, rows, mode):
    verify(out,backend,rows,mode)
    cases=[]
    def add(name,gate,text=None,events=None,records=None): cases.append((name,gate,out if text is None else text,backend if events is None else events,rows if records is None else records))
    add('child-status','ss-child-status',re.sub(r'(NET_SS_FIXTURE_LIVE_END child=[0-9]+ status=)[0-9]+',r'\g<1>256',out))
    add('grant','ss-grant',out.replace('SHELL_DIAGNOSTIC_GRANT mode=','SHELL_DIAGNOSTIC_GRANT changed=',1))
    add('helper-error','ss-helper-error',out+'NET_SS_FIXTURE_ERROR code=1 tick=1\n')
    if mode=='diag-only':
        add('empty-header','ss-diag-only-empty-output',out.replace(HEADER,HEADER+'udp CONNECTED invented\n',1))
        add('open-denied','ss-open-denied',out.replace('OPEN_DENIED udp=13 tcp=13','OPEN_DENIED udp=0 tcp=13'))
    else:
        changed=copy.deepcopy(backend); changed[0]['ordinal']=9
        add('backend-ordinal','ss-backend-chronology',events=changed)
        changed=copy.deepcopy(backend); changed[0]['hex']='00'+changed[0]['hex'][2:]
        add('backend-frame','ss-backend-bytes:'+changed[0]['direction'],events=changed)
        add('http-row','ss-backend-http-row',records=[])
        if mode=='allow':
            add('live-state','ss-exact-live-output',out.replace('tcp ESTAB ','tcp CLOSED ',1))
            at=out.index('NET_SS_FIXTURE_CLOSED_BEGIN'); pos=out.index(HEADER,at)
            add('closed-row','ss-exact-closed-output',out[:pos]+out[pos:].replace(HEADER,HEADER+'udp CONNECTED invented\n',1))
        else: add('query-fabricated-header','ss-query-only-refusal',out.replace('ss: query error=13\n',HEADER,1))
    rejected=[]
    for name,gate,text,events,records in cases:
        require((text,events,records)!=(out,backend,rows),'effective ss control:'+name)
        try: verify(text,events,records,mode)
        except AssertionError as error:
            require(str(error)==gate,'ss designated rejection '+name+': '+str(error)); rejected.append(dict(name=name,gate=gate))
        else: raise AssertionError('accepted ss mutation:'+name)
    return rejected


def self_test():
    """Run positive and targeted negative oracles without sockets, files or VMs."""
    import netd_renewal_fixture as ethernet
    port=tcp_port_profile.profile()['first']
    def sent(frame): return frame[:6]+peer.MAC+frame[12:]
    exchanges=[('TX',sent(ethernet.udp(peer.ADDRESS,peer.DNS,53000,53,peer.QUERY,peer.PEER))),
               ('RX',ethernet.udp(peer.DNS,peer.ADDRESS,53,53000,peer.ANSWER)),
               ('TX',tcp.tcp(peer.ADDRESS,peer.HTTP,port,80,100,0,2,destination=peer.PEER,sender=peer.MAC)),
               ('RX',tcp.tcp(peer.HTTP,peer.ADDRESS,80,port,500,101,0x12)),
               ('TX',tcp.tcp(peer.ADDRESS,peer.HTTP,port,80,101,501,0x10,destination=peer.PEER,sender=peer.MAC)),
               ('TX',tcp.tcp(peer.ADDRESS,peer.HTTP,port,80,101,501,0x18,peer.REQUEST,destination=peer.PEER,sender=peer.MAC)),
               ('RX',tcp.tcp(peer.HTTP,peer.ADDRESS,80,port,501,101+len(peer.REQUEST),0x18,b'X'))]
    results={}
    for mode in MODES:
        wire=[] if mode=='diag-only' else exchanges
        events=[dict(ordinal=i,direction=d,elapsed_ns=i,hex=f.hex()) for i,(d,f) in enumerate(wire)]
        rows=[] if mode=='diag-only' else [dict(path='/ss',request_hex=peer.REQUEST.hex(),response_hex='58',sent=True)]
        text='SHELL_DIAGNOSTIC_GRANT '+GRANTS[mode]+'\nNET_SS_FIXTURE_BEGIN mode='+mode+'\n'
        if mode=='diag-only': text+='NET_SS_FIXTURE_OPEN_DENIED udp=13 tcp=13\n'
        text+='NET_SS_FIXTURE_QUERY_'+('ALLOW' if mode=='query-only' else 'DENIED')+'\n'
        for i,(d,f) in enumerate(wire):
            text+='EXTERNAL_NIC_'+d+' hex='+f.hex()+'\n'
            if i==1: text+='NET_SS_FIXTURE_UDP_ROUNDTRIP_OK\n'
        if wire: text+='NET_SS_FIXTURE_TCP_ROUNDTRIP_OK\n'
        text+='NET_SS_FIXTURE_LIVE_BEGIN parent=10\n'
        if mode=='query-only': text+='ss: query error=13\n'
        else:
            text+=HEADER
            if mode=='allow': text+='udp CONNECTED 10.0.2.15:53000 10.0.2.3:53 net1\n'+f'tcp ESTAB 10.0.2.15:{port} 10.0.2.100:80 net1\n'
        status=1 if mode=='query-only' else 0
        text+=f'NET_SS_FIXTURE_LIVE_END child=11 status={status}\nNET_SS_FIXTURE_SOCKETS_CLOSED\nNET_SS_FIXTURE_CLOSED_BEGIN parent=10\n'
        text+=('ss: query error=13\n' if mode=='query-only' else HEADER)
        text+=f'NET_SS_FIXTURE_CLOSED_END child=12 status={status}\nNET_SS_FIXTURE_DONE mode={mode}\n0\n'
        total={d:sum(len(f) for edge,f in wire if edge==d) for d in ('TX','RX')}
        text+=f'EXTERNAL_NETWORK_LIFECYCLE actors=0 sockets=0 references=0 tx={total["TX"]} rx={total["RX"]} dropped=0 irq={int(bool(wire))}\n'
        results[mode]=dict(derived=verify(text,events,rows,mode),controls=controls(text,events,rows,mode))
    return results
