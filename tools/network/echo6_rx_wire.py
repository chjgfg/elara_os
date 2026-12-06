"""Echo6 candidate: independent bytes plus original-owner/callback contracts.

Requires real kernel/DMA/pipeline integration; this module alone is not acceptance.
ND markers and Echo6 callback tags below are explicit pending integration contracts.
"""
from __future__ import annotations
import copy
import re
import struct
from echo6_rx_fixture import LOCAL, TARGET, MAC, PEER, CASES


def require(ok, why):
    if not ok: raise AssertionError(why)


def checksum(data):
    # Independent decoder checksum, not the fixture/production implementation.
    total=0
    for at in range(0,len(data),2):
        total+=(data[at]<<8)|(data[at+1] if at+1<len(data) else 0)
    while total>>16:total=(total&65535)+(total>>16)
    return (~total)&65535

OWNER = r'IoOwner \{ pid: Pid\(([0-9]+)\), task: TaskKey \{ namespace: ([0-9]+), slot: ([0-9]+), generation: ([0-9]+) \} \}'


def hash64(frame):
    value=0xcbf29ce484222325
    for byte in frame: value=((value ^ byte)*0x100000001b3)&0xffffffffffffffff
    return format(value,'016x')


def packet(frame, *, incoming):
    require(len(frame) in (94,102) and frame[:6]==(MAC if incoming else PEER) and frame[6:12]==(PEER if incoming else MAC)
            and frame[12:14]==bytes.fromhex('86dd'),'echo6-wire-ethernet')
    first,length,protocol,hop,source,target=struct.unpack_from('!IHBB16s16s',frame,14)
    require(first>>28==6 and len(frame)==54+length and hop==64,'echo6-wire-ipv6')
    flow=first&0xfffff; case=flow-0xe6000 if incoming else 0
    require((incoming and case in CASES) or (not incoming and flow==0),'echo6-wire-case-label')
    if protocol==60:
        require(case==17 and frame[54:62]==bytes((58,0,1,4,0,0,0,0)),'echo6-wire-real-extension')
        icmp=frame[62:];extension=True
    else:
        require(protocol==58 and len(frame)==94,'echo6-wire-direct-ICMPv6')
        icmp=frame[54:];extension=False
    require(len(icmp)==40 and icmp[8:12]==b'E6X1' and icmp[13:16]==bytes(3) and icmp[32:]==bytes(range(0x98,0xa0)), 'echo6-wire-exact-payload')
    pseudo=source+target+struct.pack('!I3xB',len(icmp),58)
    return dict(case=case,source=source,target=target,extension=extension,kind=icmp[0],code=icmp[1],valid=checksum(pseudo+icmp)==0,
        identifier=int.from_bytes(icmp[4:6],'big'),sequence=int.from_bytes(icmp[6:8],'big'),
        phase=icmp[12],actor=int.from_bytes(icmp[16:24],'little'),creator=int.from_bytes(icmp[24:32],'little'),payload=icmp[8:])


def neighbor(raw,streams):
    dads=[];solicitations=[];advertisements=[]
    for direction in ('TX','RX'):
        for frame in streams[direction]:
            if len(frame)==94 and frame[20]==58 and frame[54] in (128,129):
                require(direction=='RX' or frame[54]==128,'echo6-wire-TX-only-request');continue
            if len(frame)==102 and frame[20]==60:
                require(direction=='RX','echo6-wire-extension-only-RX');continue
            require(len(frame) in (78,86) and frame[12:14]==bytes.fromhex('86dd'),'echo6-wire-only-echo-and-ND')
            first,length,protocol,hop,source,target=struct.unpack_from('!IHBB16s16s',frame,14)
            body=frame[54:]
            require(first==0x60000000 and len(frame)==54+length and protocol==58 and hop==255 and body[1]==0
                and checksum(source+target+struct.pack('!I3xB',len(body),58)+body)==0,'echo6-wire-ND-header-and-checksum')
            subject=body[8:24]
            if direction=='TX':
                require(frame[6:12]==MAC and body[0]==135 and body[4:8]==bytes(4),'echo6-wire-ND-solicitation')
                multicast=bytes.fromhex('ff0200000000000000000001ff')+subject[-3:]
                require(target==multicast and frame[:6]==bytes.fromhex('3333ff')+subject[-3:],'echo6-wire-ND-multicast')
                if source==bytes(16):
                    require(subject==LOCAL and len(body)==24,'echo6-wire-DAD-no-source-option');dads.append(frame)
                else:
                    require(source==LOCAL and subject==TARGET and body[24:]==bytes((1,1))+MAC,'echo6-wire-neighbor-option');solicitations.append(frame)
            else:
                require(frame[:12]==MAC+PEER and body[0]==136 and source==TARGET and target==LOCAL and subject==TARGET
                    and body[4:8]==bytes((0x60,0,0,0)) and body[24:]==bytes((2,1))+PEER,'echo6-wire-solicited-advertisement');advertisements.append(frame)
    require(len(dads)==len(solicitations)==len(advertisements)==1,'echo6-wire-complete-DAD-ND-roster')
    queued=list(re.finditer(r'^ECHO6_RX_DAD state=ProbeQueued now_ms=([0-9]+)$',raw,re.M))
    waiting=list(re.finditer(r'^ECHO6_RX_DAD state=Waiting [{] until: ([0-9]+) [}] now_ms=([0-9]+)$',raw,re.M))
    preferred=list(re.finditer(r'^ECHO6_RX_DAD state=Preferred now_ms=([0-9]+)$',raw,re.M))
    require(len(queued)==len(waiting)==len(preferred)==1,'echo6-wire-unique-real-DAD-lifecycle')
    until,anchor=map(int,waiting[0].groups())
    dad_line=raw.index('EXTERNAL_NIC_TX hex='+dads[0].hex())
    first_echo=min(m.start() for m in re.finditer(r'^EXTERNAL_NIC_TX hex=([0-9a-f]+)$',raw,re.M)
        if len(bytes.fromhex(m[1]))==94 and bytes.fromhex(m[1])[54]==128)
    require(until==anchor+1000 and int(queued[0][1])<=anchor and int(preferred[0][1])>=until
        and dad_line<waiting[0].start()<preferred[0].start()<first_echo,'echo6-wire-real-DAD-wait-before-Echo')
    return dict(dad=1,NS=1,NA=1)


def verify(raw,events):
    require(isinstance(raw,str) and isinstance(events,list),'echo6-wire-input-types')
    streams={direction:[bytes.fromhex(event['hex']) for event in events if event['direction']==direction] for direction in ('TX','RX')}
    require([event['ordinal'] for event in events]==list(range(len(events)))
            and all(event['direction'] in streams and type(event['elapsed_ns']) is int and event['elapsed_ns']>=0 for event in events)
            and all(a['elapsed_ns']<=b['elapsed_ns'] for a,b in zip(events,events[1:])), 'echo6-wire-backend-order')
    for direction in streams:
        observed=[bytes.fromhex(value) for value in re.findall(r'^EXTERNAL_NIC_'+direction+r' hex=([0-9a-f]+)$',raw,re.M)]
        require(len(observed)==raw.count('EXTERNAL_NIC_'+direction+' hex=') and observed==streams[direction],'echo6-wire-actual-backend-uart:'+direction)
    nd=neighbor(raw,streams)
    # Compare causal order within each observer; never mix UART offsets
    # with backend ordinals or assume a shared cross-observer clock.
    provenance={}
    for direction in streams:
        observed=list(re.finditer(r'^EXTERNAL_NIC_'+direction+r' hex=([0-9a-f]+)$',raw,re.M))
        actual=[event for event in events if event['direction']==direction]
        require(len(observed)==len(actual),'echo6-wire-causal-complete-provenance')
        provenance[direction]={}
        for match,event in zip(observed,actual):
            frame=bytes.fromhex(match[1])
            require(frame not in provenance[direction],'echo6-wire-causal-unique-frame')
            provenance[direction][frame]=(match.start(),event['ordinal'])
    def request_before_reply(sent,received,gate):
        require(all(a<b for a,b in zip(provenance['TX'][sent],provenance['RX'][received])),gate)
    ns=next(frame for frame in streams['TX'] if len(frame)==86 and frame[54]==135)
    na=next(frame for frame in streams['RX'] if len(frame)==86 and frame[54]==136)
    request_before_reply(ns,na,'echo6-wire-NS-before-NA')
    requests=[packet(frame,incoming=False) for frame in streams['TX'] if len(frame)==94 and frame[54]==128]
    frames=[frame for frame in streams['RX'] if len(frame) in (94,102)]
    replies=[packet(frame,incoming=True) for frame in frames]
    require([row['phase'] for row in requests]==list(range(1,7)),'echo6-wire-six-original-requests')
    require(sorted(row['case'] for row in replies)==list(CASES),'echo6-wire-complete-case-roster')
    for row,seq in zip(requests,(101,102,201,301,401,501)):
        require(row['source']==LOCAL and row['target']==TARGET and not row['extension'] and row['kind']==128
                and row['code']==0 and row['valid'] and row['identifier']>0 and row['sequence']==seq
                and row['actor']>0 and row['creator']>0,'echo6-wire-request-values')
    require(len({row['identifier'] for row in requests})==5 and requests[0]['identifier']==requests[1]['identifier'],'echo6-wire-dup-and-reopen-identifiers')
    by_phase={row['phase']:row for row in requests}; by_case={row['case']:row for row in replies}
    request_frames={packet(frame,incoming=False)['phase']:frame for frame in streams['TX'] if len(frame)==94 and frame[54]==128}
    reply_frames={packet(frame,incoming=True)['case']:frame for frame in frames}
    for case,row in by_case.items():
        phase=case if case in range(1,7) else 1 if case in range(11,21) else 2 if case==21 else 5
        request=by_phase[phase]
        request_before_reply(request_frames[phase],reply_frames[case],'echo6-wire-request-before-reply:'+str(case))
        require(row['payload']==request['payload'] and row['source']==(TARGET[:-1]+bytes((3,)) if case==11 else TARGET[:-1]+bytes((4,)) if case==19 else TARGET)
                and row['target']==(LOCAL[:-1]+bytes((16,)) if case==18 else LOCAL)
                and row['extension']==(case==17) and row['kind']==(128 if case==14 else 129)
                and row['code']==(1 if case==15 else 0) and row['valid']==(case!=16)
                and row['identifier']==((request['identifier']+1)&65535 if case==12 else request['identifier'])
                and row['sequence']==(request['sequence']-1 if case==13 else request['sequence']),'echo6-wire-independently-decoded-case:'+str(case))
    apps=re.findall(r'^ECHO6_RX_APP name=([a-z-]+) pid=([0-9]+) creator=([0-9]+)$',raw,re.M)
    require([row[0] for row in apps]==['creator','dup','dup-received','inherited','creator-exiting','creator-exited','write-only','write-closed','reopened','done'],'echo6-wire-app-process-lifecycle')
    app={name:(int(pid),int(creator)) for name,pid,creator in apps}
    for phase,name in enumerate(('creator','dup','inherited','creator-exited','write-only','reopened'),1):
        require((by_phase[phase]['actor'],by_phase[phase]['creator'])==app[name],'echo6-wire-real-payload-process:'+name)
    require(app['creator-exiting'][0]==app['creator-exited'][1] and app['creator-exited'][0]!=app['creator-exited'][1]
            and app['inherited'][0]!=app['inherited'][1],'echo6-wire-inherited-processes')
    charges=re.findall(r'^ECHO6_RX_CHARGE case=([0-9]+) bytes=([0-9]+) hash=([0-9a-f]+) expected=('+OWNER+r') actual=('+OWNER+r') worker=('+OWNER+r') attr=(.*?) result=(.*?)$',raw,re.M)
    require(len(charges)==len(CASES),'echo6-wire-actual-callback-roster')
    result=[]; seen=set(); owners={}
    for row in charges:
        case,size,digest=int(row[0]),int(row[1]),row[2]
        expected,actual,worker=row[3],row[8],row[13]; attr,outcome=row[18],row[19]
        require(case in by_case and case not in seen,'echo6-wire-one-callback-per-frame'); seen.add(case)
        frame=frames[[item['case'] for item in replies].index(case)]
        require(size==len(frame)==(102 if case==17 else 94) and digest==hash64(frame),'echo6-wire-full-frame-charge')
        require(expected==actual and outcome.startswith('Processed {') and ('charged: '+str(size)) in outcome,'echo6-wire-actual-owner-completion')
        decoded=by_case[case]; positive=case in (1,2,3,4,6)
        if positive:
            require(expected!=worker and int(row[4])==decoded['actor'] and attr.startswith('Echo6 {')
                    and ('inherited: '+('true' if case in (3,4) else 'false')) in attr,'echo6-wire-original-reader-owner')
            owners[case]=actual
        elif case==17:
            require(expected==worker and attr=='Control { owner: '+worker+', candidate: None }',
                'echo6-wire-original-generic-control-for-non-Echo')
        else:
            reason={5:'NoReadRight',11:'ReplyMismatch',12:'ReplyMismatch',13:'ReplyMismatch',14:'Transport(NotReply)',
                15:'Transport(Packet(Icmp))',16:'Transport(Packet(Checksum))',18:'Transport(NotLocal)',
                19:'Transport(Filtered)',20:'ReplyMismatch',21:'NotWaiting',22:'MissingDescription'}[case]
            require(expected==worker and attr.startswith('Echo6Control {') and ('reason: '+reason+' }') in attr,'echo6-wire-worker-fallback')
        require(int(row[5])>0 and int(row[7])>0 and int(row[15])>0 and int(row[17])>0,'echo6-wire-full-owner-generations')
        result.append(dict(case=case,bytes=size,hash=digest,owner=actual,worker=worker,attribution=attr))
    require(owners[1]==owners[2] and owners[3]!=owners[1] and owners[4]!=owners[1] and owners[3]!=owners[4],'echo6-wire-real-reader-selection')
    wait=re.findall(r'^ECHO6_RX_WAIT case=1 bytes=94 hash=([0-9a-f]+) frame=true state=true budget=true totals=true callback=0 consume=0$',raw,re.M)
    require(wait==[hash64(frames[[row['case'] for row in replies].index(1)])],'echo6-wire-original-frame-wait-retry')
    require(raw.count('ECHO6_RX_REAP exit=83 original_runtime=true\n')==1 and raw.count('ECHO6_RX_RESULT frames=18 full_wire_min=94 full_wire_max=102 wait_retry=1 inherited=2 orphan_reaped=1\n')==1,'echo6-wire-reap-and-completion')
    require(raw.index('ECHO6_RX_WAIT case=1')<raw.index('ECHO6_RX_CHARGE case=1 ') and raw.index('ECHO6_RX_APP name=dup-received ')<raw.index('ECHO6_RX_CHARGE case=21 ')
            and raw.index('ECHO6_RX_APP name=write-closed ')<raw.index('ECHO6_RX_CHARGE case=22 '),'echo6-wire-actual-state-order')
    return dict(requests=6,replies=18,wire_bytes=sum(len(frame) for frame in frames),neighbor=nd,wait_retry=1,creator=3,inherited=2,worker=13,charges=result)


def controls(raw,events):
    verify(raw,events); rejected=[]
    examples=[('callback','ECHO6_RX_CHARGE case=1 ','HIDDEN_CHARGE case=1 ','echo6-wire-actual-callback-roster'),
        ('wire-cost','ECHO6_RX_CHARGE case=1 bytes=94','ECHO6_RX_CHARGE case=1 bytes=32','echo6-wire-full-frame-charge'),
        ('wait','callback=0 consume=0','callback=1 consume=0','echo6-wire-original-frame-wait-retry'),
        ('reap','ECHO6_RX_REAP exit=83','ECHO6_RX_REAP exit=82','echo6-wire-reap-and-completion')]
    for name,old,new,gate in examples:
        changed=raw.replace(old,new,1); require(changed!=raw,'echo6-wire-effective-control')
        try: verify(changed,events)
        except AssertionError as error:
            require(str(error)==gate,'echo6-wire-designated-control:'+name+':'+str(error)); rejected.append(dict(name=name,gate=gate))
        else: raise AssertionError('echo6-wire-accepted-control:'+name)
    line=next(line for line in raw.splitlines() if line.startswith('ECHO6_RX_CHARGE case=1 '))
    owner=re.search('actual=('+OWNER+')',line)[1]
    changed=raw.replace('actual='+owner,'actual='+owner.replace('generation: ', 'generation: 9',1),1)
    try: verify(changed,events)
    except AssertionError as error:
        require(str(error)=='echo6-wire-actual-owner-completion','echo6-wire-designated-owner-control'); rejected.append(dict(name='actual-owner-generation',gate=str(error)))
    else: raise AssertionError('echo6-wire-accepted-actual-owner-control')
    changed=copy.deepcopy(events); index=next(i for i,e in enumerate(changed) if e['direction']=='RX' and len(bytes.fromhex(e['hex'])) in (94,102))
    changed[index]['hex']=changed[index]['hex'][:-2]+'00'
    try: verify(raw,changed)
    except AssertionError as error:
        require(str(error)=='echo6-wire-actual-backend-uart:RX','echo6-wire-designated-backend-control'); rejected.append(dict(name='backend',gate=str(error)))
    else: raise AssertionError('echo6-wire-accepted-backend-control')
    return rejected


def verify_failure_prefix(raw, events):
    """Decode the actual pre-panic wire; final case1 is not consumed/logged.

    This validates only wire and callback provenance. The caller must retain
    the strict compiled mutation, exit35 and designated assertion checks.
    """
    require(isinstance(raw, str) and isinstance(events, list), 'echo6-partial-input-types')
    require(len(events) == 14 and all(isinstance(event, dict)
        and set(event) == {'ordinal', 'elapsed_ns', 'direction', 'hex'}
        and type(event['ordinal']) is int and event['ordinal'] == index
        and type(event['elapsed_ns']) is int and event['elapsed_ns'] >= 0
        and event['direction'] in ('TX', 'RX') and isinstance(event['hex'], str)
        and re.fullmatch('[0-9a-f]+', event['hex']) is not None
        for index, event in enumerate(events))
        and all(a['elapsed_ns'] <= b['elapsed_ns'] for a, b in zip(events, events[1:])),
        'echo6-partial-backend-order')
    streams = {direction: [bytes.fromhex(event['hex']) for event in events
                          if event['direction'] == direction] for direction in ('TX', 'RX')}
    require(len(streams['TX']) == 3 and len(streams['RX']) == 11,
            'echo6-partial-exact-prefix-frame-counts')
    provenance = {}
    for direction in streams:
        lines = list(re.finditer(r'^EXTERNAL_NIC_' + direction + r' hex=([0-9a-f]+)$', raw, re.M))
        observed = [bytes.fromhex(match[1]) for match in lines]
        expected = streams[direction] if direction == 'TX' else streams[direction][:-1]
        require(len(lines) == raw.count('EXTERNAL_NIC_' + direction + ' hex=')
                and observed == expected, 'echo6-partial-backend-uart:' + direction)
        uart_positions = {bytes.fromhex(match[1]): match.start() for match in lines}
        provenance[direction] = {}
        for frame, event in zip(streams[direction],
                                (event for event in events if event['direction'] == direction)):
            require(frame not in provenance[direction], 'echo6-partial-unique-frame')
            provenance[direction][frame] = (uart_positions.get(frame), event['ordinal'])
    nd = neighbor(raw, streams)

    def before_reply(sent, received, gate):
        tx_uart, tx_backend = provenance['TX'][sent]
        rx_uart, rx_backend = provenance['RX'][received]
        require(tx_uart is not None and tx_backend < rx_backend
                and (rx_uart is None or tx_uart < rx_uart), gate)

    ns = next(frame for frame in streams['TX'] if len(frame) == 86 and frame[54] == 135)
    na = next(frame for frame in streams['RX'] if len(frame) == 86 and frame[54] == 136)
    before_reply(ns, na, 'echo6-partial-NS-before-NA')
    requests = [frame for frame in streams['TX'] if len(frame) == 94 and frame[54] == 128]
    replies = [frame for frame in streams['RX'] if len(frame) in (94, 102)]
    require(len(requests) == 1 and len(replies) == 10, 'echo6-partial-one-request-ten-replies')
    request_frame = requests[0]
    dad = next(frame for frame in streams['TX'] if len(frame) == 78 and frame[54] == 135)
    require(all(a < b for a, b in zip(provenance['TX'][dad], provenance['TX'][ns]))
            and all(a < b for a, b in zip(provenance['RX'][na], provenance['TX'][request_frame])),
            'echo6-partial-neighbor-before-Echo')
    request = packet(request_frame, incoming=False)
    require(request['phase'] == 1 and request['source'] == LOCAL and request['target'] == TARGET
            and request['kind'] == 128 and request['code'] == 0 and request['valid']
            and request['identifier'] > 0 and request['sequence'] == 101
            and request['actor'] == request['creator'] > 0, 'echo6-partial-original-request')
    actors = re.findall(r'^ECHO6_RX_APP name=creator pid=([0-9]+) creator=([0-9]+)$', raw, re.M)
    require(actors == [(str(request['actor']), str(request['creator']))],
            'echo6-partial-original-creator')
    decoded = [packet(frame, incoming=True) for frame in replies]
    require([row['case'] for row in decoded] == [*range(11, 20), 1]
            and streams['RX'][-1] == replies[-1], 'echo6-partial-nine-consumed-case1-trigger')
    for row, frame in zip(decoded, replies):
        case = row['case']
        before_reply(request_frame, frame, 'echo6-partial-request-before-reply:' + str(case))
        require(row['payload'] == request['payload']
            and row['source'] == (TARGET[:-1] + bytes((3,)) if case == 11 else TARGET[:-1] + bytes((4,)) if case == 19 else TARGET)
            and row['target'] == (LOCAL[:-1] + bytes((16,)) if case == 18 else LOCAL)
            and row['extension'] == (case == 17) and row['kind'] == (128 if case == 14 else 129)
            and row['code'] == (1 if case == 15 else 0) and row['valid'] == (case != 16)
            and row['identifier'] == ((request['identifier'] + 1) & 65535 if case == 12 else request['identifier'])
            and row['sequence'] == (request['sequence'] - 1 if case == 13 else request['sequence']),
            'echo6-partial-decoded-case:' + str(case))
    charges = re.findall(r'^ECHO6_RX_CHARGE case=([0-9]+) bytes=([0-9]+) hash=([0-9a-f]+) expected=(' + OWNER + r') actual=(' + OWNER + r') worker=(' + OWNER + r') attr=(.*?) result=(.*?)$', raw, re.M)
    require([int(row[0]) for row in charges] == list(range(11, 20))
            and len(charges) == raw.count('ECHO6_RX_CHARGE '),
            'echo6-partial-original-callback-roster')
    results = []
    for row, frame in zip(charges, replies[:-1]):
        case, size, digest = int(row[0]), int(row[1]), row[2]
        expected, actual, worker, attr, outcome = row[3], row[8], row[13], row[18], row[19]
        require(size == len(frame) == (102 if case == 17 else 94) and digest == hash64(frame),
                'echo6-partial-full-frame-charge')
        require(expected == actual == worker and outcome.startswith('Processed {')
                and ('charged: ' + str(size)) in outcome
                and all(int(row[index]) > 0 for index in (4, 5, 7, 9, 10, 12, 14, 15, 17)),
                'echo6-partial-original-worker-completion')
        if case == 17:
            require(attr == 'Control { owner: ' + worker + ', candidate: None }',
                    'echo6-partial-original-generic-control')
        else:
            reason = {11: 'ReplyMismatch', 12: 'ReplyMismatch', 13: 'ReplyMismatch',
                14: 'Transport(NotReply)', 15: 'Transport(Packet(Icmp))',
                16: 'Transport(Packet(Checksum))', 18: 'Transport(NotLocal)',
                19: 'Transport(Filtered)'}[case]
            require(attr == 'Echo6Control { owner: ' + worker + ', reason: ' + reason + ' }',
                    'echo6-partial-original-worker-fallback')
        results.append(dict(case=case, bytes=size, hash=digest, owner=actual))
    require('ECHO6_RX_WAIT case=1 ' not in raw and 'ECHO6_RX_CHARGE case=1 ' not in raw
            and 'ECHO6_RX_RESULT' not in raw and 'ECHO6_RX_REAP' not in raw,
            'echo6-partial-case1-unconsumed-uncompleted')
    return dict(requests=1, replies=10, consumed_echo_replies=9,
                unconsumed_trigger_case=1, full_wire_charged=854,
                neighbor=nd, charges=results)


def failure_prefix_controls(raw, events):
    """Reject observer/order/callback mutations of a real negative prefix."""
    verify_failure_prefix(raw, events)
    rejected = []

    def rejects(name, text, records, gate):
        try:
            verify_failure_prefix(text, records)
        except AssertionError as error:
            require(str(error) == gate, 'echo6-partial-designated-control:' + name + ':' + str(error))
            rejected.append(dict(name=name, gate=gate))
        else:
            raise AssertionError('echo6-partial-accepted-control:' + name)

    def reorder_uart(records):
        trigger = events[-1]['hex']
        lines = ['EXTERNAL_NIC_' + event['direction'] + ' hex=' + event['hex']
                 for event in records if event['hex'] != trigger]
        counter = iter(lines)
        changed = re.sub(r'^EXTERNAL_NIC_(?:TX|RX) hex=[0-9a-f]+$',
                         lambda match: next(counter), raw, flags=re.M)
        require(next(counter, None) is None, 'echo6-partial-effective-UART-reorder')
        return changed

    def reorder_events(records):
        changed = copy.deepcopy(records)
        for index, event in enumerate(changed):
            event['ordinal'] = index
            event['elapsed_ns'] = events[index]['elapsed_ns']
        return changed

    bad = events[:3] + [event for event in events[3:] if event['direction'] == 'RX'] + [event for event in events[3:] if event['direction'] == 'TX']
    echo_raw, echo_events = reorder_uart(bad), reorder_events(bad)
    for name, text, records in (
            ('Echo-both-observers', echo_raw, echo_events),
            ('Echo-UART-only', echo_raw, events),
            ('Echo-backend-only', raw, echo_events)):
        rejects(name, text, records, 'echo6-partial-request-before-reply:11')
    bad = events[:1] + [events[2], events[1]] + events[3:]
    nd_raw, nd_events = reorder_uart(bad), reorder_events(bad)
    for name, text, records in (
            ('NS-NA-both-observers', nd_raw, nd_events),
            ('NS-NA-UART-only', nd_raw, events),
            ('NS-NA-backend-only', raw, nd_events)):
        rejects(name, text, records, 'echo6-partial-NS-before-NA')
    duplicate = copy.deepcopy(events)
    duplicate[1]['ordinal'] = duplicate[0]['ordinal']
    rejects('duplicate-ordinal', raw, duplicate, 'echo6-partial-backend-order')
    boolean = copy.deepcopy(events)
    boolean[0]['ordinal'] = False
    rejects('boolean-ordinal', raw, boolean, 'echo6-partial-backend-order')
    backwards = copy.deepcopy(events)
    backwards[1]['elapsed_ns'] = backwards[2]['elapsed_ns'] + 1
    rejects('clock-backwards', raw, backwards, 'echo6-partial-backend-order')
    rejects('callback', raw.replace('ECHO6_RX_CHARGE case=11 ', 'HIDDEN_CHARGE case=11 ', 1),
            events, 'echo6-partial-original-callback-roster')
    rejects('wire-cost', raw.replace('ECHO6_RX_CHARGE case=11 bytes=94',
            'ECHO6_RX_CHARGE case=11 bytes=32', 1), events, 'echo6-partial-full-frame-charge')
    line = next(line for line in raw.splitlines() if line.startswith('ECHO6_RX_CHARGE case=11 '))
    owner = re.search('actual=(' + OWNER + ')', line)[1]
    rejects('actual-owner-generation', raw.replace('actual=' + owner,
            'actual=' + owner.replace('generation: ', 'generation: 9', 1), 1),
            events, 'echo6-partial-original-worker-completion')
    line = next(line for line in raw.splitlines() if line.startswith('ECHO6_RX_CHARGE case=17 '))
    worker = re.search('worker=(' + OWNER + ')', line)[1]
    changed = raw.replace('attr=Control { owner: ' + worker + ', candidate: None }',
            'attr=Echo6Control { owner: ' + worker + ', reason: Transport(NotEcho) }', 1)
    rejects('generic-control-case17', changed, events, 'echo6-partial-original-generic-control')
    bad_trigger = copy.deepcopy(events)
    frame = bytearray(bytes.fromhex(bad_trigger[-1]['hex']))
    frame[56] ^= 1
    bad_trigger[-1]['hex'] = frame.hex()
    rejects('trigger-checksum', raw, bad_trigger, 'echo6-partial-decoded-case:1')
    rejects('trigger-consume-log', raw + 'EXTERNAL_NIC_RX hex=' + events[-1]['hex'] + '\n',
            events, 'echo6-partial-backend-uart:RX')
    return rejected
