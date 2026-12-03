"""Independent raw Ethernet and Ring3 assertions for DHCP TCP4 recovery."""
from __future__ import annotations
import copy
import re
import struct
import netd_renewal_wire as renewal
import tcp_dhcp_recovery_fixture as peer

require = renewal.require
NL = chr(10)


def packet(frame):
    """Decode checksummed TCP independently of production and peer receiver."""
    if frame[12:14]!=bytes.fromhex('0800'):return None
    ip=frame[14:];require(len(ip)>=20 and ip[0]==0x45 and renewal.checksum(ip[:20])==0,'independent IPv4 header')
    total=int.from_bytes(ip[2:4],'big');require(20<=total<=len(ip) and not int.from_bytes(ip[6:8],'big')&0x3fff,'independent complete IPv4')
    if ip[9]!=6:return None
    body=ip[20:total];require(len(body)>=20,'independent bounded TCP')
    width=(body[12]>>4)*4;require(20<=width<=len(body) and not body[12]&15,'independent TCP header width and reserved bits')
    require(renewal.checksum(ip[12:20]+struct.pack('!BBH',0,6,len(body))+body)==0,'independent TCP checksum')
    first,second,seq,ack=struct.unpack_from('!HHII',body)
    return dict(source=ip[12:16],target=ip[16:20],first=first,second=second,seq=seq,ack=ack,flags=body[13],payload=body[width:])


def verify(out, scenario, backend):
    require(scenario in peer.SCENARIOS, 'one exact TCP DHCP recovery scenario')
    initial = re.findall(r'^TCP_RECOVERY_INITIAL generation=([0-9]+) address=([0-9]+) obtained=([0-9]+) renew=([0-9]+) rebind=([0-9]+) expires=([0-9]+)$', out, re.M)
    recovered = re.findall(r'^TCP_RECOVERY_RECOVERED generation=([0-9]+) changed=([01]) old_send=bad-handle old_receive=bad-handle old_shutdown=bad-handle old_quiescence=bad-handle new_stream=fin-acknowledged$', out, re.M)
    withdrawal = re.findall(r'^TCP_RECOVERY_WITHDRAWN detail=([0-9]+) tick=([0-9]+) old_send=bad-handle old_receive=bad-handle$', out, re.M)
    require(len(initial) == len(recovered) == len(withdrawal) == 1, 'one initial, withdrawn and recovered user identity')
    generation, address, obtained, renew, rebind, expires = map(int, initial[0])
    new_generation, changed = map(int, recovered[0])
    require(address == int.from_bytes(peer.INITIAL, 'big') and (renew-obtained, rebind-obtained, expires-obtained) == (3000,6000,10000), 'unscaled initial lease and source')
    require(new_generation > generation and changed == int(scenario.endswith('change')), 'new identity and exact changed address case')
    require(int(withdrawal[0][0]) == (0x202 if scenario.startswith('nak') else 0x201), 'real typed NAK or expiry loss')
    require(out.index('TCP_RECOVERY_INITIAL ') < out.index('TCP_RECOVERY_WITHDRAWN ') < out.index('TCP_RECOVERY_RECOVERED '), 'ordered real user lifecycle')
    marker='TCP_RECOVERY_ACCEPTANCE_OK scenario='+scenario
    require(out.count(marker)==1 and 'TCP_RECOVERY_ERROR' not in out, 'app completes recovery')
    suffix=out.split(marker+NL)[1].splitlines()
    while suffix and (suffix[0]=='shell>' or suffix[0].startswith('foreground=')):suffix.pop(0)
    require(suffix and suffix[0]=='0','real Shell status zero')
    records=[(mode,*map(int,values)) for mode,*values in renewal.RECORD.findall(out)]
    require(records and records[0][0]=='disabled' and records[-1][0]=='stopped','separate netd runs to stop')
    start=records[0][-1]
    require(all(r[-1]==start for r in records) and records[-1][1]>=start+2300,'unchanged netd deadline')
    require(any(r[0]=='renewing' and r[2]>=renew for r in records),'real T1 poll')
    require(any(r[0]=='backoff' for r in records),'real loss and DHCP retry')
    if scenario.startswith('expiry'):require(any(r[0]=='rebinding' and r[2]>=rebind for r in records),'real T2 before expiry')
    frames=list(renewal.FRAME.finditer(out))
    require(len(frames)==out.count('EXTERNAL_NIC_TX hex=')+out.count('EXTERNAL_NIC_RX hex='),'complete original NIC trace')
    require([e['ordinal'] for e in backend]==list(range(len(backend))) and all(a['elapsed_ns']<=b['elapsed_ns'] for a,b in zip(backend,backend[1:])),'independent backend ordinal and time sequence')
    for direction in ('TX','RX'):
        require([m[2] for m in frames if m[1]==direction]==[e['hex'] for e in backend if e['direction']==direction],'original NIC and independent backend '+direction)
    streams,messages=[],[]
    for event in backend:
        frame=bytes.fromhex(event['hex']); require(60<=len(frame)<=1514 and (frame[6:12]==peer.MAC if event['direction']=='TX' else frame[:6] in (peer.MAC,bytes((255,))*6)),'complete guest Ethernet direction');value=packet(frame)
        if value is not None:
            value.update(direction=event['direction'],ordinal=event['ordinal']);streams.append(value);continue
        value=renewal.packet(frame)
        if value is not None:
            require((value['first'],value['second'])==((68,67) if event['direction']=='TX' else (67,68)),'only DHCP outside TCP')
            message=renewal.dhcp(value['payload'],event['direction']);message.update(value)
            message.update(direction=event['direction'],ordinal=event['ordinal']);messages.append(message)
    first=messages[:4]
    require([(v['direction'],v['kind']) for v in first]==[('TX',1),('RX',2),('TX',3),('RX',5)],'initial real DORA')
    xid=first[0]['xid'];require(all(v['xid']==xid for v in first),'initial transaction binding')
    require(first[1]['source']==first[1]['options'].get(54)==peer.SERVER and first[2]['options'].get(54)==peer.SERVER and first[2]['options'].get(50)==peer.INITIAL,'initial selected offer and request')
    replacement=peer.CHANGED if changed else peer.INITIAL
    acks=[v for v in messages if v['direction']=='RX' and v['kind']==5]
    require(len(acks)==2 and [v['yiaddr'] for v in acks]==[peer.INITIAL,replacement],'exact original and replacement ACK addresses')
    require(acks[1]['xid']==xid+2 and acks[1]['source']==peer.SERVER,'fresh replacement transaction')
    for i,ack in enumerate(acks):
        require(ack['source']==ack['options'].get(54)==peer.SERVER and ack['target']==peer.BROADCAST,'current server ACK destination')
        require(ack['options'].get(1)==bytes((255,255,255,0)) and ack['options'].get(3)==peer.SERVER and ack['options'].get(6)==peer.DNS,'exact applied subnet, router and DNS')
        require(tuple(int.from_bytes(ack['options'].get(k,b''),'big') for k in (51,58,59))==((10,3,6) if i==0 else (40,25,35)),'unscaled wire lease, T1 and T2')
    recovery=[v for v in messages if v['xid']==xid+2]
    require([(v['direction'],v['kind']) for v in recovery]==[('TX',1),('RX',2),('TX',3),('RX',5)],'full recovered DORA')
    require(recovery[1]['source']==recovery[1]['options'].get(54)==peer.SERVER and recovery[2]['options'].get(54)==peer.SERVER and recovery[2]['options'].get(50)==replacement,'recovery selects exact offered replacement and server')
    renewals=[v for v in messages if v['direction']=='TX' and v['kind']==3 and 50 not in v['options']]
    require(renewals and all(v['source']==peer.INITIAL and v['ciaddr']==peer.INITIAL and v['xid']==xid+1 for v in renewals),'renewal old source and separate xid')
    naks=[v for v in messages if v['direction']=='RX' and v['kind']==6]
    require(len(naks)==int(scenario.startswith('nak')),'NAK received only in NAK case')
    if naks:
        require(naks[0]['xid']==xid+1 and naks[0]['source']==naks[0]['options'].get(54)==peer.SERVER and renewals[0]['ordinal']<naks[0]['ordinal']<recovery[0]['ordinal'],'current-server causal NAK')
    else:require(any(v['target']==peer.BROADCAST for v in renewals),'expiry includes T2 broadcast')
    require(all(not v['flags']&4 for v in streams),'no reset fakes completion')
    summary=[]
    for port,source in ((54000,peer.INITIAL),(54001,replacement)):
        flow=[v for v in streams if (v['first'] if v['direction']=='TX' else v['second'])==port]
        require(flow and all((v['source'],v['target'],v['first'],v['second'])==((source,peer.HTTP,port,80) if v['direction']=='TX' else (peer.HTTP,source,80,port)) for v in flow),'exact stream endpoints')
        syn=[v for v in flow if v['flags']&2]
        require(len(syn)==2 and [(v['direction'],v['flags']) for v in syn]==[('TX',2),('RX',18)],'real SYN and SYNACK')
        client,server=syn[0]['seq']+1,syn[1]['seq']+1
        require(syn[1]['ack']==client,'server acknowledges guest SYN')
        for direction,sequence,payload in (('TX',client,peer.REQUESTS[port]),('RX',server,peer.RESPONSES[port])):
            data=[v for v in flow if v['direction']==direction and v['payload']];require(data,'both actual TCP payload directions');committed=0
            for v in data:
                offset=v['seq']-sequence
                require(0<=offset<=committed and v['payload']==payload[offset:offset+len(v['payload'])],'exact TCP sequence and payload')
                committed=max(committed,offset+len(v['payload']))
            require(committed==len(payload),'full application payload on wire')
        if port==54000:
            require(all(v['ordinal']<renewals[0]['ordinal'] for v in flow),'old stream emits nothing at renewal, loss or recovery')
            require(not any(v['flags']&1 for v in flow),'old stream live before retirement')
        else:
            require(all(v['ordinal']>acks[1]['ordinal'] for v in flow),'new stream follows replacement ACK')
            fins=[v for v in flow if v['flags']&1]
            require(len(fins)==2 and [v['direction'] for v in fins]==['TX','RX'],'replacement bidirectional FIN')
            require(fins[0]['seq']==client+len(peer.REQUESTS[port]) and fins[1]['seq']==server+len(peer.RESPONSES[port]) and fins[1]['ack']==fins[0]['seq']+1,'FIN seq and reverse ACK')
            require(any(v['direction']=='TX' and v['ack']==fins[1]['seq']+1 and v['ordinal']>fins[1]['ordinal'] for v in flow),'final ACK reaches backend')
        summary.append(dict(port=port,tx=len(peer.REQUESTS[port]),rx=len(peer.RESPONSES[port]),source=source.hex()))
    require(len(streams)==sum(sum(1 for v in streams if (v['first'] if v['direction']=='TX' else v['second'])==p) for p in (54000,54001)),'no hidden extra streams')
    return dict(scenario=scenario,frames=len(frames),streams=summary,old_user_handle_bad_handle=True,new_tcp_exchange=True,changed=bool(changed))


def verify_blocked(out,backend):
    """A compiled missing-reapplication gate fails only after working TCP and NAK."""
    require(out.count('TCP_RECOVERY_ERROR code=206 tick=')==1 and 'TCP_RECOVERY_RECOVERED' not in out,'precise recovery deadline business failure')
    require('TCP_RECOVERY_WITHDRAWN detail=514 ' in out and 'old_send=bad-handle old_receive=bad-handle' in out,'NAK still retires original user stream')
    records=[(mode,*map(int,values)) for mode,*values in renewal.RECORD.findall(out)]
    require(records and records[0][0]=='disabled' and records[-1][0]=='stopped','same netd runs through controlled failure')
    start=records[0][-1];require(all(r[-1]==start for r in records) and records[-1][1]>=start+2300 and any(r[0]=='apply-blocked' for r in records),'real ApplyBlocked and original absolute daemon lifetime')
    frames=list(renewal.FRAME.finditer(out))
    require(len(frames)==out.count('EXTERNAL_NIC_TX hex=')+out.count('EXTERNAL_NIC_RX hex='),'complete controlled NIC trace')
    require([e['ordinal'] for e in backend]==list(range(len(backend))),'complete controlled backend')
    for direction in ('TX','RX'):require([m[2] for m in frames if m[1]==direction]==[e['hex'] for e in backend if e['direction']==direction],'controlled independent NIC '+direction)
    streams,messages=[],[]
    for event in backend:
        frame=bytes.fromhex(event['hex']);value=packet(frame)
        if value is not None:value.update(direction=event['direction'],ordinal=event['ordinal']);streams.append(value);continue
        value=renewal.packet(frame)
        if value is not None:
            require((value['first'],value['second'])==((68,67) if event['direction']=='TX' else (67,68)),'only DHCP in controlled UDP')
            message=renewal.dhcp(value['payload'],event['direction']);message.update(value);message.update(direction=event['direction'],ordinal=event['ordinal']);messages.append(message)
    first=messages[:4];require([(v['direction'],v['kind']) for v in first]==[('TX',1),('RX',2),('TX',3),('RX',5)],'controlled original DORA')
    xid=first[0]['xid'];recovery=[v for v in messages if v['xid']==xid+2]
    require([(v['direction'],v['kind']) for v in recovery]==[('TX',1),('RX',2),('TX',3),('RX',5)] and recovery[-1]['yiaddr']==peer.INITIAL,'server delivers full replacement DORA despite blocked application')
    naks=[v for v in messages if v['direction']=='RX' and v['kind']==6]
    require(len(naks)==1 and naks[0]['xid']==xid+1 and naks[0]['source']==naks[0]['options'].get(54)==peer.SERVER,'controlled real current-server NAK')
    require(streams and all((v['first'] if v['direction']=='TX' else v['second'])==54000 and v['ordinal']<naks[0]['ordinal'] and not v['flags']&5 for v in streams),'old flow remains silent after loss and replacement never opens')
    syn=[v for v in streams if v['flags']&2];require(len(syn)==2 and [v['flags'] for v in syn]==[2,18] and syn[1]['ack']==syn[0]['seq']+1,'controlled original real TCP handshake')
    for direction,payload in (('TX',peer.REQUESTS[54000]),('RX',peer.RESPONSES[54000])):
        data=[v for v in streams if v['direction']==direction and v['payload']];require(len(data)==1 and data[0]['payload']==payload,'controlled original real bidirectional application data')
    return dict(application_exit=206,apply_blocked=True,old_tcp_exchange=True,replacement_dora=True,new_tcp_frames=0,frames=len(frames))


def controls(out,scenario,backend):
    verify(out,scenario,backend);results=[]
    variants={'missing-withdrawal':NL.join(line for line in out.split(NL) if not line.startswith('TCP_RECOVERY_WITHDRAWN ')),
              'old-handle-revived':out.replace('old_send=bad-handle old_receive=bad-handle old_shutdown=bad-handle old_quiescence=bad-handle','old_send=ready old_receive=bad-handle old_shutdown=bad-handle old_quiescence=bad-handle'),
              'wrong-user-status':out.replace('TCP_RECOVERY_ACCEPTANCE_OK scenario='+scenario,'TCP_RECOVERY_ACCEPTANCE_BAD scenario='+scenario)}
    for name,text in variants.items():
        try:verify(text,scenario,backend)
        except (AssertionError,IndexError):results.append(name)
        else:raise AssertionError('accepted changed user evidence '+name)
    for name in ('wrong-new-source','wrong-new-sequence','missing-new-final-ack'):
        events=copy.deepcopy(backend);text=out
        selected=next((e for e in events if e['direction']=='TX' and (p:=packet(bytes.fromhex(e['hex']))) is not None and p['first']==54001 and (p['payload'] if name!='missing-new-final-ack' else p['flags']==16 and p['ack']==10000+54001+2+len(peer.RESPONSES[54001]))),None)
        require(selected is not None,'actual replacement frame for '+name)
        value=packet(bytes.fromhex(selected['hex']));original=selected['hex']
        if name=='missing-new-final-ack':
            events.remove(selected);text=text.replace('EXTERNAL_NIC_TX hex='+original+NL,'',1)
            for i,e in enumerate(events):e['ordinal']=i
        else:
            source=peer.CHANGED if value['source']==peer.INITIAL else peer.INITIAL
            modified=peer.tcp(source if name=='wrong-new-source' else value['source'],value['target'],value['first'],value['second'],value['seq']+1 if name=='wrong-new-sequence' else value['seq'],value['ack'],value['flags'],value['payload'],destination=peer.PEER,sender=peer.MAC)
            require(packet(modified) is not None,'mutant valid independent checksums')
            selected['hex']=modified.hex();text=text.replace(original,selected['hex'],1)
        try:verify(text,scenario,events)
        except (AssertionError,IndexError):results.append(name)
        else:raise AssertionError('accepted changed actual wire '+name)
    events=copy.deepcopy(backend);original=next(e for e in events if e['direction']=='TX' and (p:=packet(bytes.fromhex(e['hex']))) is not None and p['first']==54000 and p['payload'])
    late=copy.deepcopy(original);late['ordinal']=len(events);late['elapsed_ns']=events[-1]['elapsed_ns']+1;events.append(late)
    text=out+'EXTERNAL_NIC_TX hex='+late['hex']+NL
    try:verify(text,scenario,events)
    except AssertionError as error:
        require(str(error)=='old stream emits nothing at renewal, loss or recovery','late old frame reaches exact retired-flow timing gate');results.append('old-flow-emits-after-recovery')
    else:raise AssertionError('accepted retired old flow frame after recovery')
    return results
