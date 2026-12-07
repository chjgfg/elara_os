"""Independent bytes, full IoOwner, actual callback and original-frame replay."""
from __future__ import annotations
import copy
import re
from echo_rx_fixture import ADDRESS, TARGET, MAC, PEER, CASES, checksum, require

OWNER = r'IoOwner \{ pid: Pid\(([0-9]+)\), task: TaskKey \{ namespace: ([0-9]+), slot: ([0-9]+), generation: ([0-9]+) \} \}'


def hash64(frame):
    value=0xcbf29ce484222325
    for byte in frame: value=((value ^ byte)*0x100000001b3)&0xffffffffffffffff
    return format(value,'016x')


def packet(frame, *, incoming):
    require(len(frame)==74 and frame[:6]==(MAC if incoming else PEER) and frame[6:12]==(PEER if incoming else MAC)
            and frame[12:14]==bytes.fromhex('0800'),'echo-wire-ethernet')
    ip,icmp=frame[14:34],frame[34:]
    require(ip[0]==0x45 and int.from_bytes(ip[2:4],'big')==60 and ip[9]==1 and checksum(ip)==0,'echo-wire-ipv4')
    require(icmp[8:12]==b'ERX1' and icmp[13:16]==bytes(3) and icmp[32:]==bytes(range(0x98,0xa0)), 'echo-wire-exact-payload')
    return dict(case=int.from_bytes(ip[4:6],'big')-0xe000,source=ip[12:16],target=ip[16:20],
        fragment=int.from_bytes(ip[6:8],'big'),kind=icmp[0],code=icmp[1],valid=checksum(icmp)==0,
        identifier=int.from_bytes(icmp[4:6],'big'),sequence=int.from_bytes(icmp[6:8],'big'),
        phase=icmp[12],actor=int.from_bytes(icmp[16:24],'little'),creator=int.from_bytes(icmp[24:32],'little'),payload=icmp[8:])


def verify(raw,events):
    require(isinstance(raw,str) and isinstance(events,list),'echo-wire-input-types')
    streams={direction:[bytes.fromhex(event['hex']) for event in events if event['direction']==direction] for direction in ('TX','RX')}
    require([event['ordinal'] for event in events]==list(range(len(events)))
            and all(event['direction'] in streams and type(event['elapsed_ns']) is int and event['elapsed_ns']>=0 for event in events), 'echo-wire-backend-order')
    for direction in streams:
        observed=[bytes.fromhex(value) for value in re.findall(r'^EXTERNAL_NIC_'+direction+r' hex=([0-9a-f]+)$',raw,re.M)]
        require(observed==streams[direction],'echo-wire-actual-backend-uart:'+direction)
    arp_tx=[frame for frame in streams['TX'] if frame[12:14]==bytes.fromhex('0806')]; arp_rx=[frame for frame in streams['RX'] if frame[12:14]==bytes.fromhex('0806')]
    require(len(arp_tx)==len(arp_rx)==1 and len(arp_tx[0])==len(arp_rx[0])==60,'echo-wire-original-arp')
    require(arp_tx[0][14:22]==bytes.fromhex('0001080006040001') and arp_tx[0][22:32]==MAC+ADDRESS and arp_tx[0][38:42]==TARGET
            and arp_rx[0][:22]==MAC+PEER+bytes.fromhex('08060001080006040002')
            and arp_rx[0][22:42]==PEER+TARGET+MAC+ADDRESS,'echo-wire-arp-exact-tuple')
    requests=[packet(frame,incoming=False) for frame in streams['TX'] if frame[12:14]!=bytes.fromhex('0806')]
    frames=[frame for frame in streams['RX'] if frame[12:14]!=bytes.fromhex('0806')]
    replies=[packet(frame,incoming=True) for frame in frames]
    require([row['phase'] for row in requests]==list(range(1,7)),'echo-wire-six-original-requests')
    require(sorted(row['case'] for row in replies)==list(CASES),'echo-wire-complete-case-roster')
    for row,seq in zip(requests,(101,102,201,301,401,501)):
        require(row['source']==ADDRESS and row['target']==TARGET and row['fragment']==0x4000 and row['kind']==8
                and row['code']==0 and row['valid'] and row['identifier']>0 and row['sequence']==seq
                and row['actor']>0 and row['creator']>0,'echo-wire-request-values')
    require(len({row['identifier'] for row in requests})==5 and requests[0]['identifier']==requests[1]['identifier'],'echo-wire-dup-and-reopen-identifiers')
    by_phase={row['phase']:row for row in requests}; by_case={row['case']:row for row in replies}
    for case,row in by_case.items():
        phase=case if case in range(1,7) else 1 if case in range(11,21) else 2 if case==21 else 5
        request=by_phase[phase]
        require(row['payload']==request['payload'] and row['source']==(bytes((10,0,2,101)) if case==11 else bytes((10,0,2,102)) if case==19 else TARGET)
                and row['target']==(bytes((10,0,2,16)) if case==18 else ADDRESS)
                and row['fragment']==(0x2000 if case==17 else 0) and row['kind']==(13 if case==14 else 0)
                and row['code']==(1 if case==15 else 0) and row['valid']==(case!=16)
                and row['identifier']==((request['identifier']+1)&65535 if case==12 else request['identifier'])
                and row['sequence']==(request['sequence']-1 if case==13 else request['sequence']),'echo-wire-independently-decoded-case:'+str(case))
    apps=re.findall(r'^ECHO_RX_APP name=([a-z-]+) pid=([0-9]+) creator=([0-9]+)$',raw,re.M)
    require([row[0] for row in apps]==['creator','dup','dup-received','inherited','creator-exiting','creator-exited','write-only','write-closed','reopened','done'],'echo-wire-app-process-lifecycle')
    app={name:(int(pid),int(creator)) for name,pid,creator in apps}
    for phase,name in enumerate(('creator','dup','inherited','creator-exited','write-only','reopened'),1):
        require((by_phase[phase]['actor'],by_phase[phase]['creator'])==app[name],'echo-wire-real-payload-process:'+name)
    require(app['creator-exiting'][0]==app['creator-exited'][1] and app['creator-exited'][0]!=app['creator-exited'][1]
            and app['inherited'][0]!=app['inherited'][1],'echo-wire-inherited-processes')
    charges=re.findall(r'^ECHO_RX_CHARGE case=([0-9]+) bytes=([0-9]+) hash=([0-9a-f]+) expected=('+OWNER+r') actual=('+OWNER+r') worker=('+OWNER+r') attr=(.*?) result=(.*?)$',raw,re.M)
    require(len(charges)==len(CASES),'echo-wire-actual-callback-roster')
    result=[]; seen=set(); owners={}
    for row in charges:
        case,size,digest=int(row[0]),int(row[1]),row[2]
        expected,actual,worker=row[3],row[8],row[13]; attr,outcome=row[18],row[19]
        require(case in by_case and case not in seen,'echo-wire-one-callback-per-frame'); seen.add(case)
        frame=frames[[item['case'] for item in replies].index(case)]
        require(size==len(frame)==74 and digest==hash64(frame),'echo-wire-full-frame-charge')
        require(expected==actual and outcome.startswith('Processed {') and 'charged: 74' in outcome,'echo-wire-actual-owner-completion')
        decoded=by_case[case]; positive=case in (1,2,3,4,6)
        if positive:
            require(expected!=worker and int(row[4])==decoded['actor'] and attr.startswith('Echo {')
                    and ('inherited: '+('true' if case in (3,4) else 'false')) in attr,'echo-wire-original-reader-owner')
            owners[case]=actual
        else:
            reason={5:'NoReadRight',11:'ReplyMismatch',12:'ReplyMismatch',13:'ReplyMismatch',14:'Transport(NotReply)',
                15:'Transport(InvalidCode)',16:'Transport(Checksum)',17:'Transport(Fragmented)',18:'Transport(NotLocal)',
                19:'Transport(Filtered)',20:'ReplyMismatch',21:'NotWaiting',22:'MissingDescription'}[case]
            require(expected==worker and attr.startswith('EchoControl {') and ('reason: '+reason+' }') in attr,'echo-wire-worker-fallback')
        require(int(row[5])>0 and int(row[7])>0 and int(row[15])>0 and int(row[17])>0,'echo-wire-full-owner-generations')
        result.append(dict(case=case,bytes=size,hash=digest,owner=actual,worker=worker,attribution=attr))
    require(owners[1]==owners[2] and owners[3]!=owners[1] and owners[4]!=owners[1] and owners[3]!=owners[4],'echo-wire-real-reader-selection')
    wait=re.findall(r'^ECHO_RX_WAIT case=1 bytes=74 hash=([0-9a-f]+) frame=true state=true budget=true totals=true callback=0 consume=0$',raw,re.M)
    require(wait==[hash64(frames[[row['case'] for row in replies].index(1)])],'echo-wire-original-frame-wait-retry')
    require(raw.count('ECHO_RX_REAP exit=83 original_runtime=true\n')==1 and raw.count('ECHO_RX_RESULT frames=18 full_wire=74 wait_retry=1 inherited=2 orphan_reaped=1\n')==1,'echo-wire-reap-and-completion')
    require(raw.index('ECHO_RX_WAIT case=1')<raw.index('ECHO_RX_CHARGE case=1 ') and raw.index('ECHO_RX_APP name=dup-received ')<raw.index('ECHO_RX_CHARGE case=21 ')
            and raw.index('ECHO_RX_APP name=write-closed ')<raw.index('ECHO_RX_CHARGE case=22 '),'echo-wire-actual-state-order')
    return dict(requests=6,replies=18,wire_bytes=18*74,wait_retry=1,creator=3,inherited=2,worker=13,charges=result)


def controls(raw,events):
    verify(raw,events); rejected=[]
    examples=[('callback','ECHO_RX_CHARGE case=1 ','HIDDEN_CHARGE case=1 ','echo-wire-actual-callback-roster'),
        ('wire-cost','ECHO_RX_CHARGE case=1 bytes=74','ECHO_RX_CHARGE case=1 bytes=32','echo-wire-full-frame-charge'),
        ('wait','callback=0 consume=0','callback=1 consume=0','echo-wire-original-frame-wait-retry'),
        ('reap','ECHO_RX_REAP exit=83','ECHO_RX_REAP exit=82','echo-wire-reap-and-completion')]
    for name,old,new,gate in examples:
        changed=raw.replace(old,new,1); require(changed!=raw,'echo-wire-effective-control')
        try: verify(changed,events)
        except AssertionError as error:
            require(str(error)==gate,'echo-wire-designated-control:'+name+':'+str(error)); rejected.append(dict(name=name,gate=gate))
        else: raise AssertionError('echo-wire-accepted-control:'+name)
    line=next(line for line in raw.splitlines() if line.startswith('ECHO_RX_CHARGE case=1 '))
    owner=re.search('actual=('+OWNER+')',line)[1]
    changed=raw.replace('actual='+owner,'actual='+owner.replace('generation: ', 'generation: 9',1),1)
    try: verify(changed,events)
    except AssertionError as error:
        require(str(error)=='echo-wire-actual-owner-completion','echo-wire-designated-owner-control'); rejected.append(dict(name='actual-owner-generation',gate=str(error)))
    else: raise AssertionError('echo-wire-accepted-actual-owner-control')
    changed=copy.deepcopy(events); index=next(i for i,e in enumerate(changed) if e['direction']=='RX' and bytes.fromhex(e['hex'])[12:14]==bytes.fromhex('0800'))
    changed[index]['hex']=changed[index]['hex'][:-2]+'00'
    try: verify(raw,changed)
    except AssertionError as error:
        require(str(error)=='echo-wire-actual-backend-uart:RX','echo-wire-designated-backend-control'); rejected.append(dict(name='backend',gate=str(error)))
    else: raise AssertionError('echo-wire-accepted-backend-control')
    return rejected
