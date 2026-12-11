"""Independent wire oracle for real getent across DHCP lease transitions.

Imports only the established byte-level UDP/DHCP/DNS parser. No production
NSS implementation, coordinator, socket or QEMU runner is trusted here.
"""
from __future__ import annotations
import copy
import hashlib
import re
import struct
import netd_renewal_wire as raw
import tcp_dhcp_recovery_wire as tcp
import tcp_port_profile
import user_http11_ring3_acceptance as http

require = raw.require
PHASE = re.compile(r'^DHCP_SHELL_NSS_BEGIN phase=(initial|withdrawn|recovered|http) host=([A-Za-z0-9.]+)$', re.M)
END = re.compile(r'^DHCP_SHELL_NSS_END phase=(initial|withdrawn|recovered|http) status=([0-9]+) child=([0-9]+)$', re.M)



DOMAIN_PROFILES=('default','rootdot253','rootdot254')
ROOTDOT_HOST='A'*63+'.'+'B'*63+'.'+'C'*63+'.'+'D'*60+'.'
RAW254_HOST='A'*63+'.'+'B'*63+'.'+'C'*63+'.'+'D'*61+'.'
ROOTDOT254_HOST=RAW254_HOST
RAW255_HOST='A'*63+'.'+'B'*63+'.'+'C'*63+'.'+'D'*62+'.'
RAW254_PLAIN_HOST=RAW255_HOST[:-1]
INVALID_CASES=(('GETENT_DOUBLE','WWW.BAIDU.COM..'),('CURL_DOUBLE','WWW.BAIDU.COM..'),
               ('GETENT_RAW254',RAW254_HOST),('CURL_RAW254',RAW254_HOST))
INVALID254_CASES=(('GETENT_DOUBLE','WWW.BAIDU.COM..'),('CURL_DOUBLE','WWW.BAIDU.COM..'),
                  ('GETENT_RAW255',RAW255_HOST),('CURL_RAW255',RAW255_HOST),
                  ('GETENT_RAW254_PLAIN',RAW254_PLAIN_HOST),('CURL_RAW254_PLAIN',RAW254_PLAIN_HOST))
USAGE='usage: /bin/getent hosts NAME | /bin/curl [--http1.1] [-i] http://NAME/PATH\nHTTP only; HTTPS/TLS is unavailable.\n'


def domain_manifest(profile):
    require(profile in DOMAIN_PROFILES,'known explicit domain profile')
    if profile=='rootdot254':
        return dict(schema='elara.net-cli-domain-manifest.v2',profile=profile,
                    fixed=dict(local='LOCAL.ELARA.',dns=ROOTDOT254_HOST,http=ROOTDOT254_HOST,
                               dns253=ROOTDOT_HOST,http253=ROOTDOT_HOST),
                    dhcp_t2=dict(initial=ROOTDOT_HOST,recovered=ROOTDOT254_HOST,http=ROOTDOT254_HOST),
                    invalid=[dict(kind=kind,host=host,status=2) for kind,host in INVALID254_CASES],
                    boundary=dict(raw=ROOTDOT254_HOST,raw_bytes=254,canonical_bytes=253,
                                  qname_bytes=255,question_bytes=271,
                                  invalid_raw=RAW255_HOST,invalid_raw_bytes=255,
                                  invalid_unrooted=RAW254_PLAIN_HOST,invalid_unrooted_bytes=254,
                                  regression=dict(raw=ROOTDOT_HOST,raw_bytes=253,canonical_bytes=252,
                                                  qname_bytes=254,question_bytes=270)))
    rooted=profile=='rootdot253'
    return dict(schema='elara.net-cli-domain-manifest.v1',profile=profile,
                fixed=dict(local='LOCAL.ELARA.' if rooted else 'local.elara',
                           dns=ROOTDOT_HOST if rooted else 'www.baidu.com',
                           http=ROOTDOT_HOST if rooted else 'www.youtube.com'),
                dhcp_t2=dict(initial='WWW.BAIDU.COM.' if rooted else 'www.baidu.com',
                             recovered=ROOTDOT_HOST if rooted else 'www.youtube.com',
                             http=ROOTDOT_HOST if rooted else 'www.youtube.com'),
                invalid=[dict(kind=kind,host=host,status=2) for kind,host in INVALID_CASES] if rooted else [],
                boundary=dict(raw=ROOTDOT_HOST,raw_bytes=253,canonical_bytes=252,
                              qname_bytes=254,question_bytes=270,invalid_raw=RAW254_HOST,invalid_raw_bytes=254) if rooted else None)


def phase_host(profile,scenario,phase):
    manifest=domain_manifest(profile)
    if scenario=='t2' and phase in manifest['dhcp_t2']:return manifest['dhcp_t2'][phase]
    return 'www.youtube.com' if phase in ('recovered','http') else 'www.baidu.com'


def dns_question(host,nonce):
    # Independent byte oracle: exactly one optional root is removed; labels
    # are encoded explicitly rather than trusting the decoded host string.
    canonical=(host[:-1] if host.endswith('.') else host).lower()
    labels=canonical.encode('ascii').split(b'.')
    require(labels and all(0<len(label)<=63 for label in labels),'independent expected nonempty DNS labels')
    qname=b''.join(bytes((len(label),))+label for label in labels)+b'\0'
    return struct.pack('!HHHHHH',nonce,0x100,1,0,0,0)+qname+b'\0\1\0\1'


def dns_question_guard(query,host):
    expected=dns_question(host,query['nonce'])
    require(query['payload']==expected,'exact original DNS label and complete question bytes')
    if host==ROOTDOT_HOST:
        require(len(expected)==270 and len(expected[12:-4])==254,'raw253 rootdot question retains exact 270-byte boundary')
    if host==ROOTDOT254_HOST:
        require(len(expected)==271 and len(expected[12:-4])==255,'raw254 rootdot question retains exact 271-byte boundary')


def dns_question_controls(query,host):
    dns_question_guard(query,host);rejected=[]
    expected=query['payload']
    for name,payload in (('uppercase-wire-label',expected[:13]+expected[13:14].upper()+expected[14:]),
                         ('double-wire-root',expected[:-4]+b'\0'+expected[-4:]),
                         ('truncated-wire-question',expected[:-1])):
        require(payload!=expected,'DNS byte mutation changes the actual question: '+name)
        changed=dict(query,payload=payload)
        try:dns_question_guard(changed,host)
        except AssertionError as error:
            require(str(error)=='exact original DNS label and complete question bytes','DNS byte control reaches exact raw-question predicate')
            rejected.append('domain-question:'+name)
        else:raise AssertionError('accepted altered domain question: '+name)
    return rejected


def invalid_output_guard(part):
    clean=re.sub(r'^EXTERNAL_NIC_(?:TX|RX) hex=[0-9a-f]+\n','',part,flags=re.M)
    require(clean.count(USAGE)==1 and not re.search(r'^net: |^10\.0\.2\.80 ',clean,re.M),
            'invalid dispatcher prints exact usage without resolver/HTTP output')
    for match in raw.FRAME.finditer(part):
        data=bytes.fromhex(match[2]);require(tcp.packet(data) is None,'invalid command emits zero TCP frames')
        packet=raw.packet(data)
        require(packet is None or (packet['first'],packet['second']) in ((68,67),(67,68)),
                'invalid command emits zero DNS datagrams; background DHCP alone is allowed')


def invalid_windows(out,profile,scenario=None,children=()):
    manifest=domain_manifest(profile)
    required=profile!='default' and (scenario is None or scenario=='t2')
    begin=list(re.finditer(r'^DHCP_SHELL_NSS_INVALID_BEGIN kind=([A-Z0-9_]+) host=([A-Za-z0-9.]+)$',out,re.M))
    end=list(re.finditer(r'^DHCP_SHELL_NSS_INVALID_END kind=([A-Z0-9_]+) status=([0-9]+) child=([0-9]+)$',out,re.M))
    expected=[(item['kind'],item['host']) for item in manifest['invalid']] if required else []
    require([(m[1],m[2]) for m in begin]==expected and [m[1] for m in end]==[v[0] for v in expected]
            and out.count('DHCP_SHELL_NSS_INVALID_BEGIN')==len(expected) and out.count('DHCP_SHELL_NSS_INVALID_END')==len(expected),
            'exact profile-specific invalid command roster and original raw hosts')
    used=list(children);windows=[]
    for left,right in zip(begin,end):
        require(left.end()<right.start() and int(right[2])==2 and int(right[3])>0,
                'invalid domain rejects with dispatcher status2 before selector access')
        require(not windows or windows[-1]['end']<left.start(),'invalid command windows do not overlap')
        used.append(int(right[3]));part=out[left.end():right.start()]
        invalid_output_guard(part)
        windows.append(dict(kind=left[1],begin=left.end(),end=right.start(),child=int(right[3]),status=2))
    require(len(set(used))==len(used),'invalid and valid commands are distinct production children')
    return windows


def invalid_controls(out,profile,scenario=None,children=()):
    windows=invalid_windows(out,profile,scenario,children)
    if not windows:return []
    rejected=[];first=windows[0]
    wrong=out.replace('DHCP_SHELL_NSS_INVALID_END kind=GETENT_DOUBLE status=2','DHCP_SHELL_NSS_INVALID_END kind=GETENT_DOUBLE status=0',1)
    dns_payload=dns_question('www.baidu.com',123)
    # Valid checksummed datagram inserted only in the rejected-command window;
    # the semantic invalid-window gate is exercised independently of the ledger.
    import netd_renewal_fixture as fixture
    datagram=fixture.udp(raw.ADDRESS,raw.DNS1,53000,53,dns_payload)
    injected=out[:first['begin']]+'\nEXTERNAL_NIC_TX hex='+datagram.hex()+'\n'+out[first['begin']:]
    candidates=[('status2-required',wrong),('zero-dns-required',injected)]
    stream=next((m for m in raw.FRAME.finditer(out) if tcp.packet(bytes.fromhex(m[2])) is not None),None)
    if stream is not None:candidates.append(('zero-tcp-required',out[:first['begin']]+'\n'+stream[0]+'\n'+out[first['begin']:]))
    for name,value in candidates:
        try:invalid_windows(value,profile,scenario,children)
        except AssertionError as error:
            expected={'status2-required':'invalid domain rejects with dispatcher status2 before selector access','zero-dns-required':'invalid command emits zero DNS datagrams; background DHCP alone is allowed','zero-tcp-required':'invalid command emits zero TCP frames'}[name]
            require(str(error)==expected,'invalid-window counterexample reaches its exact predicate')
            rejected.append('domain-invalid:'+name)
        else:raise AssertionError('accepted invalid-domain evidence: '+name)
    return rejected


def segments(out, scenario, permission_control=False,domain_profile='default'):

    beginnings, ends = list(PHASE.finditer(out)), list(END.finditer(out))
    phases = ['initial', 'withdrawn', 'recovered','http'] if scenario in ('nak', 'expiry') else ['initial', 'recovered','http']
    require([m[1] for m in beginnings] == [m[1] for m in ends] == phases and out.count('DHCP_SHELL_NSS_BEGIN')==out.count('DHCP_SHELL_NSS_END')==len(phases), 'actual getent execution at every required lease phase')
    values = {}
    for begin, end in zip(beginnings, ends):
        require(begin.end() < end.start() and int(end[3]) > 0, 'one completed real child per phase')
        phase = begin[1]
        require(int(end[2]) == (1 if phase == 'withdrawn' or
                (permission_control and phase=='http') else 0),
                'actual getent status tracks applied publication availability')
        expected_host = phase_host(domain_profile,scenario,phase)
        require(begin[2] == expected_host, 'phase query host is explicit')
        part = out[begin.end():end.start()]
        windows=re.findall(r'^DHCP_SHELL_NSS_WINDOW phase='+phase+r' service_before=([0-9]+) service_after=([0-9]+) state_before=([0-9]+) state_after=([0-9]+)$',out,re.M)
        require(len(windows)==1,'one observed publication window for real child: '+phase)
        service_before,service_after,state_before,state_after=map(int,windows[0])
        require(service_after>=service_before and state_before==state_after==(2 if phase=='withdrawn' else 1),'same actual publication availability before and after child: '+phase)
        if phase == 'withdrawn':
            require('net: dns error=8\n' in part and '10.0.2.80 ' not in part, 'withdrawn getent exposes IO failure without fabricated answer')
        elif phase!='http':
            require(part.count('10.0.2.80 ' + expected_host + '\n') == 1 and 'net: dns error=' not in part, 'actual command prints exact private fixture address')
        values[phase] = dict(begin=begin.end(), end=end.start(), host=expected_host, child=int(end[3]), status=int(end[2]),service_before=service_before,service_after=service_after)
    require(len({x['child'] for x in values.values()}) == len(values), 'each getent is a distinct production process')
    return values


def verify(out, scenario, backend,http_rows,permission_control=False,domain_profile='default',execution_profile='lease',stop_control=False):
    domain_manifest(domain_profile)
    require(execution_profile in ('lease','active-stop'),'known explicit execution profile')
    require(not stop_control or (execution_profile=='active-stop' and not permission_control),'Stop control has explicit active-stop scope')
    require(scenario in ('t1', 't2', 'nak', 'expiry'), 'known DHCP scenario')
    if permission_control:
        require(scenario=='t1' and re.fullmatch(
            r'DHCP_SHELL_NSS_ERROR code=217 tick=[0-9]+',
            '\n'.join(re.findall(r'^DHCP_SHELL_NSS_ERROR.*$',out,re.M)))
            is not None and 'DHCP_SHELL_NSS_ACCEPTANCE_OK' not in out,
            'wide HTTP profile fails only at the actual curl coordinator gate')
    elif stop_control:
        require(re.fullmatch(r'DHCP_SHELL_NSS_ERROR code=220 tick=[0-9]+','\n'.join(re.findall(r'^DHCP_SHELL_NSS_ERROR.*$',out,re.M))) is not None
                and 'DHCP_SHELL_NSS_ACCEPTANCE_OK' not in out,'omitted Stop reaches only independent enabled-status failure 220')
    else:
        require(out.count('DHCP_SHELL_NSS_ACCEPTANCE_OK scenario=' + scenario) == 1 and 'DHCP_SHELL_NSS_ERROR' not in out, 'coordinator completed the exact lifecycle')
    phases = segments(out, scenario,permission_control,domain_profile)
    invalid=invalid_windows(out,domain_profile,scenario,[v['child'] for v in phases.values()])
    stop=stop_verify(out,phases,[v['child'] for v in invalid],omitted=stop_control) if execution_profile=='active-stop' and not permission_control else None
    if execution_profile=='lease':require('DHCP_SHELL_NSS_STOP_' not in out,'lease profile cannot claim active user Stop')
    require(all(phases['initial']['end']<v['begin']<v['end']<phases['recovered']['begin'] for v in invalid),'invalid commands remain independent between initial and recovered getent')
    initial = re.findall(r'^DHCP_SHELL_NSS_INITIAL generation=([0-9]+) obtained=([0-9]+) renew=([0-9]+) rebind=([0-9]+) expires=([0-9]+)$', out, re.M)
    replacement = re.findall(r'^DHCP_SHELL_NSS_REPLACED generation=([0-9]+) obtained=([0-9]+) old_identity=stale$', out, re.M)
    require(len(initial) == len(replacement) == 1, 'one original and replacement applied publication')
    generation, obtained, renew, rebind, expires = map(int, initial[0])
    newer, replaced_at = map(int, replacement[0])
    require((renew-obtained, rebind-obtained, expires-obtained) == (3000, 6000, 10000), 'unscaled wire lease deadlines')
    require(newer > generation and replaced_at >= renew, 'replacement has fresh generation after T1')
    records = [(mode, *map(int, values)) for mode, *values in raw.RECORD.findall(out)]
    require(len(records) >= 5 and records[0][0] == 'disabled' and records[-1][0] == 'stopped', 'one production netd lifespan')
    require(out.count('netd state=') == len(records), 'all netd records complete')
    start = records[0][-1]
    require(all(r[-1] == start and r[1] >= start for r in records), 'one netd tick origin')
    require(all(a[1] <= b[1] and a[2] <= b[2] for a,b in zip(records,records[1:])), 'tick and service clocks monotonic')
    require(all(r[1] < start+2300 for r in records[:-1]) and records[-1][1] >= start+2300, 'unchanged 2300-tick netd duration')
    require(all(r[0] in ('disabled','selecting','requesting','probing','bound','renewing','rebinding','backoff','budget-wait','stopped') for r in records), 'no hidden netd error or apply-blocked branch')
    require(any(r[0] == 'renewing' and r[2] >= renew for r in records), 'real production T1')
    if scenario in ('t2','expiry'):
        require(any(r[0] == 'rebinding' and r[2] >= rebind for r in records), 'real production T2')
    losses = re.findall(r'^DHCP_SHELL_NSS_WITHDRAWN detail=([0-9]+) tick=([0-9]+)$',out,re.M)
    require(len(losses) == (1 if scenario in ('nak','expiry') else 0), 'required loss phase only')
    if losses:
        require(int(losses[0][0]) == (0x202 if scenario == 'nak' else 0x201), 'typed NAK or expiry withdrawal')
        require(any(r[0] == 'backoff' for r in records), 'original loss backoff')
        if scenario == 'expiry': require(replaced_at >= expires+4000, 'expiry retains four-second retry')
    frames = list(raw.FRAME.finditer(out))
    require(len(frames) == out.count('EXTERNAL_NIC_TX hex=')+out.count('EXTERNAL_NIC_RX hex='), 'all raw NIC frames complete')
    require([v['ordinal'] for v in backend] == list(range(len(backend))) and all(a['elapsed_ns'] <= b['elapsed_ns'] for a,b in zip(backend,backend[1:])), 'complete backend causal order')
    for direction in ('TX','RX'):
        require([m[2] for m in frames if m[1] == direction] == [v['hex'] for v in backend if v['direction'] == direction], 'UART bytes equal independent backend: '+direction)
    ordinals = {d:iter([v['ordinal'] for v in backend if v['direction'] == d]) for d in ('TX','RX')}
    messages, queries, replies, tcp_frames = [], [], [], []
    for match in frames:
        direction, encoded = match.groups(); data=bytes.fromhex(encoded); ordinal=next(ordinals[direction])
        require(data[6:12] == raw.MAC if direction == 'TX' else data[:6] in (raw.MAC,bytes((255,))*6), 'Ethernet endpoint identity')
        stream=tcp.packet(data)
        if stream is not None:
            stream.update(direction=direction,ordinal=ordinal,offset=match.start());tcp_frames.append(stream);continue
        packet=raw.packet(data)
        if packet is None: continue
        if (packet['first'],packet['second']) in ((68,67),(67,68)):
            require((packet['first'] == 68) == (direction == 'TX'), 'DHCP port direction')
            item=raw.dhcp(packet['payload'],direction); item.update(packet); item.update(direction=direction,ordinal=ordinal); messages.append(item)
        else:
            require((packet['first'],packet['second']) == ((53000,53) if direction == 'TX' else (53,53000)), 'only production command DNS port; no stale or fixed fallback tuple')
            item=raw.dns(packet['payload']); item.update(packet); item.update(offset=match.start(),ordinal=ordinal)
            (queries if direction == 'TX' else replies).append(item)
    require(len(queries) == len(replies) == 3, 'two real getent DNS exchanges plus real curl DNS')
    require([q['host'] for q in queries] == [phase_host(domain_profile,scenario,p).rstrip('.').lower() for p in ('initial','recovered','http')], 'DNS originates in two getent requests and production curl')
    require([(q['host'],q['nonce']) for q in queries] == [(q['host'],q['nonce']) for q in replies], 'exact transaction and question matched replies')
    require(len({q['nonce'] for q in queries}) == 3, 'separate real command transaction identities')
    require(queries[0]['target'] == raw.DNS1 and all(q['target']==(raw.DNS2 if scenario == 't2' else raw.DNS1) for q in queries[1:]), 'both getent and curl follow current DHCP DNS without static fallback')
    for phase,query,reply in zip(('initial','recovered','http'),queries,replies):
        segment=phases[phase]
        dns_question_guard(query,segment['host'])
        require(reply['payload'][12:len(query['payload'])]==query['payload'][12:],'reply preserves exact complete original question bytes')
        require(segment['begin'] < query['offset'] < reply['offset'] < segment['end'], 'actual query and answer occur inside getent execution: '+phase)
        require(query['flags'] == 0x0100 and reply['flags'] == 0x8180 and query['source'] == reply['target'] == raw.ADDRESS and reply['source'] == query['target'] and query['ordinal'] < reply['ordinal'], 'causal DNS request/reply peers: '+phase)
    if 'withdrawn' in phases:
        segment=phases['withdrawn']
        require(not any(segment['begin'] < q['offset'] < segment['end'] for q in queries+replies), 'withdrawn getent sends and receives zero DNS datagrams')
    first=messages[:4]
    require([(v['direction'],v['kind']) for v in first] == [('TX',1),('RX',2),('TX',3),('RX',5)], 'initial wire DORA')
    xid=first[0]['xid']; require(all(v['xid'] == xid for v in first) and all(a['ordinal'] < b['ordinal'] for a,b in zip(first,first[1:])), 'initial transaction and causal order')
    require(first[1]['source'] == first[1]['options'].get(54) == raw.SERVER1 and first[2]['options'].get(54) == raw.SERVER1 and first[2]['options'].get(50) == raw.ADDRESS, 'initial selected server and address')
    acks=[v for v in messages if v['direction'] == 'RX' and v['kind'] == 5]
    require(len(acks) == 2 and all(v['yiaddr'] == raw.ADDRESS for v in acks), 'two applied ACKs')
    for i,ack in enumerate(acks):
        require(tuple(int.from_bytes(ack['options'][key],'big') for key in (51,58,59)) == ((10,3,6) if i == 0 else (40,25,35)), 'actual lease/T1/T2 options')
        server=raw.SERVER2 if i == 1 and scenario == 't2' else raw.SERVER1
        require(ack['source'] == ack['options'].get(54) == server and ack['options'].get(6) == (raw.DNS2 if i == 1 and scenario == 't2' else raw.DNS1), 'ACK publisher and DNS option')
    renewals=[v for v in messages if v['direction'] == 'TX' and v['kind'] == 3 and 50 not in v['options']]
    require(renewals and all(v['source'] == v['ciaddr'] == raw.ADDRESS and v['xid'] == xid+1 for v in renewals), 'bound address renewal transaction')
    require(renewals[0]['target'] == raw.SERVER1 and acks[0]['ordinal'] < queries[0]['ordinal'] < renewals[0]['ordinal'] and acks[1]['ordinal'] < queries[1]['ordinal'], 'getent queries bracket real lease replacement')
    if scenario in ('t1','t2'):
        require(acks[1]['xid'] == xid+1 and any(v['target'] == (raw.SERVER1 if scenario == 't1' else raw.BROADCAST) and v['ordinal'] < acks[1]['ordinal'] for v in renewals), 'ACK follows matching renewal or rebind')
    if scenario in ('t2','expiry'): require(any(v['target'] == raw.BROADCAST for v in renewals), 'real T2 broadcast')
    naks=[v for v in messages if v['direction'] == 'RX' and v['kind'] == 6]
    require(len(naks) == (1 if scenario == 'nak' else 0), 'NAK appears only in NAK scenario')
    if scenario in ('nak','expiry'):
        recovery=[v for v in messages if v['xid'] == xid+2]
        require([(v['direction'],v['kind']) for v in recovery] == [('TX',1),('RX',2),('TX',3),('RX',5)] and all(a['ordinal'] < b['ordinal'] for a,b in zip(recovery,recovery[1:])), 'loss recovery uses a fresh complete DORA')
        require(acks[-1]['xid'] == xid+2, 'recovery does not revive old transaction')
        if scenario == 'nak':
            require(naks[0]['xid'] == xid+1 and naks[0]['source'] == naks[0]['options'].get(54) == raw.SERVER1 and renewals[0]['ordinal'] < naks[0]['ordinal'] < recovery[0]['ordinal'], 'NAK belongs to selected server and renewal')
    if permission_control:
        part=out[phases['http']['begin']:phases['http']['end']]
        require(re.findall(r'^net: .*$',part,re.M)==['net: http error=10']
                and http.BODY.decode() not in part,
                'real overbroad HTTP profile returns only typed Permission')
        require(not tcp_frames and not http_rows,
                'overbroad HTTP profile emits zero TCP and no HTTP exchange')
        http_result=dict(permission_error=10,tcp_frames=0,http_requests=0)
    else:
        require(tcp_frames and all(p['ordinal']>replies[2]['ordinal'] for p in tcp_frames),'actual curl DNS answer causally precedes every HTTP TCP frame')
        http_result=http_verify(out,phases['http'],http_rows,tcp_frames,phases['http']['host'])
    totals={direction:sum(len(bytes.fromhex(m[2])) for m in frames if m[1]==direction) for direction in ('TX','RX')}
    lifecycle=re.findall(r'^EXTERNAL_NETWORK_LIFECYCLE actors=0 sockets=0 references=0 tx=([0-9]+) rx=([0-9]+) dropped=([0-9]+) irq=([0-9]+)$',out,re.M)
    require(len(lifecycle)==1 and list(map(int,lifecycle[0][:2]))==[totals['TX'],totals['RX']] and int(lifecycle[0][3])>0,'complete original zero-resource IRQ lifecycle and exact mixed wire byte accounting')
    result=dict(domain_profile=domain_profile,domain_manifest=domain_manifest(domain_profile),invalid_commands=len(invalid),invalid_dns_datagrams=0,invalid_tcp_frames=0,scenario=scenario,frames=len(frames),dns_queries=3,withdrawn_getent=('withdrawn' in phases),withdrawn_dns_datagrams=0,original_generation=generation,replacement_generation=newer,dns_transactions=[q['nonce'] for q in queries],command_children=[v['child'] for v in phases.values()],http=http_result,wire_sha256=hashlib.sha256(''.join(m[2] for m in frames).encode()).hexdigest())
    if stop is not None:result.update(execution_profile=execution_profile,active_stop=stop)
    return result


def controls(out,scenario,backend,http_rows,domain_profile='default',execution_profile='lease'):
    verify(out,scenario,backend,http_rows,domain_profile=domain_profile,execution_profile=execution_profile)
    candidates={
        'missing-getent-phase':(out.replace('DHCP_SHELL_NSS_BEGIN phase=initial','BROKEN_BEGIN phase=initial',1),backend),
        'failed-getent-claimed-success':(out.replace('DHCP_SHELL_NSS_END phase=initial status=0','DHCP_SHELL_NSS_END phase=initial status=1',1),backend),
        'reused-publication':(re.sub(r'(DHCP_SHELL_NSS_REPLACED generation=)[0-9]+',lambda m:m[1]+re.search(r'DHCP_SHELL_NSS_INITIAL generation=([0-9]+)',out)[1],out),backend),
        'missing-real-curl':(out.replace('DHCP_SHELL_NSS_BEGIN phase=http','MISSING_CURL_BEGIN phase=http',1),backend),
        'wrong-real-http-body':(out.replace(http.BODY.decode(),'WRONG_HTTP_BODY\n',1),backend),
    }
    if scenario in ('nak','expiry'):
        candidates['missing-withdrawn-query']=(re.sub(r'^DHCP_SHELL_NSS_(BEGIN|END) phase=withdrawn[^\n]*\n','',out,flags=re.M),backend)
    if scenario == 't2':
        candidates['static-dns-after-t2']=mutate_query_peer(out,backend,raw.DNS1)
    rejected=[]
    for name,(text,events) in candidates.items():
        try: verify(text,scenario,events,http_rows,domain_profile=domain_profile,execution_profile=execution_profile)
        except (AssertionError,KeyError,ValueError): rejected.append(name)
        else: raise AssertionError('accepted damaged DHCP Shell NSS evidence: '+name)
    phase=segments(out,scenario,domain_profile=domain_profile)['http'];part=out[phase['begin']:phase['end']]
    rejected.extend(invalid_controls(out,domain_profile,scenario,[v['child'] for v in segments(out,scenario,domain_profile=domain_profile).values()]))
    if domain_profile=='rootdot253' and scenario=='t2':
        for match in raw.FRAME.finditer(out):
            if match[1]=='TX' and (packet:=raw.packet(bytes.fromhex(match[2]))) is not None and packet['first']==53000:
                query=raw.dns(packet['payload']);query.update(packet)
                if query['host']==ROOTDOT_HOST[:-1].lower():rejected.extend(dns_question_controls(query,ROOTDOT_HOST));break
        for name,changed,selected in (('raw-root-required',out.replace('host='+ROOTDOT_HOST,'host='+ROOTDOT_HOST[:-1],1),domain_profile),('profile-required',out,'default')):
            try:segments(changed,scenario,domain_profile=selected)
            except AssertionError:rejected.append('domain-profile:'+name)
            else:raise AssertionError('accepted wrong raw domain/profile: '+name)
    if domain_profile=='rootdot254' and scenario=='t2':
        for host in (ROOTDOT_HOST,ROOTDOT254_HOST):
            query=next((dict(raw.dns(packet['payload']),**packet) for match in raw.FRAME.finditer(out)
                        if match[1]=='TX' and (packet:=raw.packet(bytes.fromhex(match[2]))) is not None
                        and packet['first']==53000 and raw.dns(packet['payload'])['host']==host[:-1].lower()),None)
            require(query is not None,'each raw253/raw254 boundary has actual DHCP DNS question')
            rejected.extend('raw'+str(len(host))+':'+name for name in dns_question_controls(query,host))
            changed=out.replace('host='+host+'\n','host='+host[:-1]+'\n',1)
            require(changed!=out,'raw253/raw254 root mutation changes actual phase evidence')
            try:segments(changed,scenario,domain_profile=domain_profile)
            except AssertionError:rejected.append('domain-profile:raw'+str(len(host))+'-root-required')
            else:raise AssertionError('accepted omitted raw boundary root')
        try:segments(out,scenario,domain_profile='rootdot253')
        except AssertionError:rejected.append('domain-profile:rootdot254-required')
        else:raise AssertionError('accepted old profile for raw254 execution')
    if domain_profile!='default' and scenario=='t2':
        try:http_verify(out,phase,http_rows,None,phase['host'][:-1])
        except AssertionError as error:
            require(str(error)=='production dispatcher and result helper preserve HTTP1.1 host/path/flags on real wire','DHCP root Host control reaches exact request bytes')
            rejected.append('domain-http:raw-root-required')
        else:raise AssertionError('accepted DHCP HTTP Host without original root')
    rejected.extend('http-closing-wire:'+name for name in http.closing_wire_controls(part,lambda value:http_verify(value,dict(begin=0,end=len(value)),http_rows,None,phase['host']),local_port=http_rows[0]['source_port']))
    if execution_profile=='active-stop':rejected.extend(stop_controls(out,segments(out,scenario,domain_profile=domain_profile),[v['child'] for v in invalid_windows(out,domain_profile,scenario)]))
    return rejected


def stop_verify(out,phases,invalid_children=(),*,omitted=False):
    """Observe real user Stop separately from the unchanged four lease phases."""
    def one(pattern,tag):
        found=list(re.finditer('^'+pattern+'$',out,re.M));require(len(found)==1,tag);return found[0]
    cap=one(r'DHCP_SHELL_NSS_STOP_CAP anchor=([0-9]+) lookup=([0-9]+) stop=([0-9]+)','one original anchor with unchanged lookup and separate Stop cap')
    anchor,lookup,limit=map(int,cap.groups())
    require(anchor<=(1<<64)-1-2800 and lookup==anchor+2100 and limit==anchor+2800,'Stop cap is computed once from original anchor without extending lookup deadline')
    start=one(r'DHCP_SHELL_NSS_START scenario=(?:t1|t2|nak|expiry) child=([0-9]+)','one original daemon child')
    reap=one(r'DHCP_SHELL_NSS_STOP_REAP child=([0-9]+) status=0','real daemon wait/reap precedes user Stop')
    stopped=list(re.finditer(r'^netd state=stopped .+$',out,re.M))
    ready=one(r'DHCP_SHELL_NSS_STOP_READY handle=([0-9]+) port=53001 index=([0-9]+) ticket0=([0-9]+) ticket1=([0-9]+) ticket2=([0-9]+) ticket3=([0-9]+) state=1 retirement=1','real Ready applied ticket and active UDP53001 binding')
    begin=one(r'DHCP_SHELL_NSS_STOP_BEGIN tick=([0-9]+)','one explicit user Stop wire boundary')
    status=one(r'DHCP_SHELL_NSS_STOP_STATUS enabled=([01])','one independent DHCP status after user Stop')
    require(len(stopped)==1 and cap.start()<start.start()<phases['http']['end']<stopped[0].start()<reap.start()<ready.start()<begin.start()<status.start() and reap[1]==start[1],'HTTP quiescence and same actual stopped daemon reaped before Ready and user Stop')
    stopped_tick=int(re.search(r' tick=([0-9]+)',stopped[0][0])[1]);begin_tick=int(begin[1])
    require(anchor<=stopped_tick<=begin_tick<limit,'user Stop begins after actual daemon stop and before same absolute cap')
    require(all(int(ready[i])>0 for i in range(1,7)) and 1<=int(ready[2])<=4,'nonzero complete Ready ticket and owned binding handle')
    replacement=re.search(r'^DHCP_SHELL_NSS_REPLACED generation=([0-9]+) obtained=[0-9]+ old_identity=stale$',out,re.M)
    require(replacement is not None and ready[6]==replacement[1],'Stop binding captures the actual replacement applied generation')
    require(not any(m[1]=='TX' and m.start()>begin.start() for m in raw.FRAME.finditer(out)),'zero TX from user Stop boundary through complete kernel shutdown')
    if omitted:
        require(status[1]=='1' and 'DHCP_SHELL_NSS_STOP_BINDING' not in out and 'DHCP_SHELL_NSS_STOP_CLI_' not in out and 'DHCP_SHELL_NSS_STOP_OK' not in out,'omitted Stop independently observes DHCP still enabled before business failure')
        failed=one(r'DHCP_SHELL_NSS_ERROR code=220 tick=([0-9]+)','omitted Stop has designated timed business failure')
        require(begin_tick<=int(failed[1])<limit,'omitted Stop fails within original absolute Stop cap')
        return dict(omitted=True,enabled=1,application_exit=220,post_stop_tx=0)
    require(status[1]=='0','actual user Stop independently disables DHCP')
    binding=one(r'DHCP_SHELL_NSS_STOP_BINDING state=2 detail=1 retirement=3','old binding is Unavailable Disabled and Closed')
    old=one(r'DHCP_SHELL_NSS_STOP_OLD send=-116 reopen=-11','old binding send Stale and old ticket reopen Again exactly')
    closed=one(r'DHCP_SHELL_NSS_STOP_CLOSED handle=([0-9]+) status=-9','old binding close completes and handle becomes BadHandle')
    require(status.start()<binding.start()<old.start()<closed.start() and closed[1]==ready[1],'old owned binding operations occur in order on the same handle')
    begins=list(re.finditer(r'^DHCP_SHELL_NSS_STOP_CLI_BEGIN kind=(GETENT|CURL) host=www.youtube.com$',out,re.M))
    ends=list(re.finditer(r'^DHCP_SHELL_NSS_STOP_CLI_END kind=(GETENT|CURL) status=1 child=([0-9]+)$',out,re.M))
    windows=list(re.finditer(r'^DHCP_SHELL_NSS_STOP_WINDOW kind=(GETENT|CURL) enabled_before=0 enabled_after=0 state_before=2 state_after=2 detail_before=1 detail_after=1 tick_before=([0-9]+) tick_after=([0-9]+)$',out,re.M))
    require([m[1] for m in begins]==[m[1] for m in ends]==[m[1] for m in windows]==['GETENT','CURL'] and out.count('DHCP_SHELL_NSS_STOP_CLI_BEGIN')==out.count('DHCP_SHELL_NSS_STOP_CLI_END')==out.count('DHCP_SHELL_NSS_STOP_WINDOW')==2,'two real production CLI failures with independent Disabled windows')
    children=[int(m[2]) for m in ends];prior=[v['child'] for v in phases.values()]+list(invalid_children)+[int(start[1])]
    require(all(c>0 and c not in prior for c in children) and len(set(children))==2,'post-Stop commands are two distinct fresh production children')
    previous=closed.end();previous_tick=begin_tick
    for first,last,window in zip(begins,ends,windows):
        require(previous<first.start()<last.start()<window.start(),'post-Stop CLI and Disabled window causal order')
        require(previous_tick<=int(window[2])<=int(window[3])<limit,'both production Stop CLI children complete before same absolute cap')
        part=re.sub(r'^EXTERNAL_NIC_(?:TX|RX) hex=[0-9a-f]+\n','',out[first.end()+1:last.start()],flags=re.M)
        require(part=='net: dns error=8\n','post-Stop production CLI exposes only DNS IO8 without fabricated success')
        previous=window.end();previous_tick=int(window[3])
    final=one(r'DHCP_SHELL_NSS_STOP_OK enabled=0 state=2 detail=1 tick=([0-9]+)','final independent Disabled observation')
    require(previous<final.start()<out.index('DHCP_SHELL_NSS_ACCEPTANCE_OK'),'final Disabled precedes successful coordinator completion')
    require(previous_tick<=int(final[1])<limit,'complete user Stop phase finishes before same absolute cap')
    expected=15
    require(out.count('DHCP_SHELL_NSS_STOP_')==expected,'complete exact active Stop marker roster')
    return dict(omitted=False,anchor_tick=anchor,lookup_deadline=lookup,stop_deadline=limit,stop_begin_tick=begin_tick,stop_finish_tick=int(final[1]),daemon_child=int(start[1]),binding_handle=int(ready[1]),local_port=53001,ticket=[int(ready[i]) for i in range(2,7)],enabled=0,binding_state=2,binding_detail=1,retirement=3,old_send=-116,old_reopen=-11,closed_status=-9,command_children=children,command_statuses=[1,1],dns_error=8,post_stop_tx=0)


def stop_controls(out,phases,invalid_children=()):
    stop_verify(out,phases,invalid_children);cases=[]
    def case(name,old,new,tag):
        require(old in out and old!=new,'actual Stop evidence mutation '+name);cases.append((name,out.replace(old,new,1),tag))
    cap=re.search(r'^DHCP_SHELL_NSS_STOP_CAP anchor=([0-9]+) lookup=([0-9]+) stop=([0-9]+)$',out,re.M)
    case('unique-anchor-required',cap[0],cap[0]+'\n'+cap[0],'one original anchor with unchanged lookup and separate Stop cap')
    case('original-anchor-required',cap[0],cap[0].replace('anchor='+cap[1],'anchor='+str(int(cap[1])+1)),'Stop cap is computed once from original anchor without extending lookup deadline')
    case('lookup-deadline-unchanged',cap[0],cap[0].replace('lookup='+cap[2],'lookup='+str(int(cap[2])+1)),'Stop cap is computed once from original anchor without extending lookup deadline')
    end=re.search(r'^DHCP_SHELL_NSS_STOP_OK.* tick=([0-9]+)$',out,re.M)
    case('finish-cap-required',end[0],end[0].replace('tick='+end[1],'tick='+cap[3]),'complete user Stop phase finishes before same absolute cap')
    window=re.search(r'^DHCP_SHELL_NSS_STOP_WINDOW kind=CURL.* tick_after=([0-9]+)$',out,re.M)
    case('child-cap-required',window[0],window[0].replace('tick_after='+window[1],'tick_after='+cap[3]),'both production Stop CLI children complete before same absolute cap')
    case('reap-required','DHCP_SHELL_NSS_STOP_REAP','MISSING_REAP','real daemon wait/reap precedes user Stop')
    reap=re.search(r'^DHCP_SHELL_NSS_STOP_REAP.*\n',out,re.M);ready=re.search(r'^DHCP_SHELL_NSS_STOP_READY.*\n',out,re.M)
    cases.append(('reap-order',out[:reap.start()]+ready[0]+out[reap.end():ready.start()]+reap[0]+out[ready.end():],'HTTP quiescence and same actual stopped daemon reaped before Ready and user Stop'))
    case('disabled-required','DHCP_SHELL_NSS_STOP_STATUS enabled=0','DHCP_SHELL_NSS_STOP_STATUS enabled=1','actual user Stop independently disables DHCP')
    case('closed-required','state=2 detail=1 retirement=3','state=2 detail=1 retirement=2','old binding is Unavailable Disabled and Closed')
    case('unavailable-required','state=2 detail=1 retirement=3','state=1 detail=1 retirement=3','old binding is Unavailable Disabled and Closed')
    case('stale-required','send=-116 reopen=-11','send=-11 reopen=-11','old binding send Stale and old ticket reopen Again exactly')
    case('again-required','send=-116 reopen=-11','send=-116 reopen=-116','old binding send Stale and old ticket reopen Again exactly')
    case('cli-failure-required','STOP_CLI_END kind=GETENT status=1','STOP_CLI_END kind=GETENT status=0','two real production CLI failures with independent Disabled windows')
    case('window-required','DHCP_SHELL_NSS_STOP_WINDOW kind=CURL','MISSING_WINDOW kind=CURL','two real production CLI failures with independent Disabled windows')
    child=re.search(r'STOP_CLI_END kind=GETENT status=1 child=([0-9]+)',out)[1]
    case('fresh-child-required','STOP_CLI_END kind=CURL status=1 child='+re.search(r'STOP_CLI_END kind=CURL status=1 child=([0-9]+)',out)[1],'STOP_CLI_END kind=CURL status=1 child='+child,'post-Stop commands are two distinct fresh production children')
    begin=re.search(r'^DHCP_SHELL_NSS_STOP_BEGIN.*$',out,re.M);insert=begin.end()+1
    for kind in ('dns','tcp','dhcp'):
        selected=None
        for frame in raw.FRAME.finditer(out):
            if frame[1]!='TX':continue
            data=bytes.fromhex(frame[2]);stream=tcp.packet(data);packet=None if stream is not None else raw.packet(data)
            if (kind=='tcp' and stream is not None) or (packet is not None and ((kind=='dhcp' and packet['first']==68) or (kind=='dns' and packet['first']==53000))):selected=frame[0];break
        require(selected is not None,'actual valid-checksum TX counterexample '+kind)
        cases.append(('zero-'+kind+'-tx',out[:insert]+selected+'\n'+out[insert:],'zero TX from user Stop boundary through complete kernel shutdown'))
    rejected=[]
    for name,changed,tag in cases:
        try:stop_verify(changed,phases,invalid_children)
        except AssertionError as error:require(str(error)==tag,'Stop mutation reaches exact owning predicate '+name);rejected.append('active-stop:'+name)
        else:raise AssertionError('accepted damaged active Stop evidence '+name)
    return rejected


def http_verify(out,phase,rows,all_packets,host='www.youtube.com'):
    """Reuse delivered stream, checksum and full FIN/ACK oracles for real curl."""
    part=out[phase['begin']:phase['end']]
    parsed=[]
    for match in raw.FRAME.finditer(part):
        value=tcp.packet(bytes.fromhex(match[2]))
        if value is not None:value['direction']=match[1];parsed.append(value)
    require(parsed,'actual curl emits TCP on the same private NIC')
    if all_packets is not None:
        require(len(parsed)==len(all_packets) and all(phase['begin']<p['offset']<phase['end'] for p in all_packets),'all TCP traffic belongs to actual curl child window')
    profile=tcp_port_profile.profile();ports={p['first'] if p['direction']=='TX' else p['second'] for p in parsed}
    require(len(ports)==1 and profile['first']<=next(iter(ports))<=min(profile['last'],54001),'one existing explicitly granted bounded CLI TCP source port')
    port=next(iter(ports));require(len(rows)==1,'one independently observed HTTP server exchange')
    require(rows[0]['source_port']==port and rows[0]['sent'] is True,'backend row identifies the exact completed TCP stream')
    for p in parsed:
        require((p['source'],p['target'],p['first'],p['second'])==((raw.ADDRESS,bytes((10,0,2,80)),port,80) if p['direction']=='TX' else (bytes((10,0,2,80)),raw.ADDRESS,80,port)),'TCP uses actual DNS answer and unchanged explicit peer grant')
    packets=[(p['direction'],dict(seq=p['seq'],ack=p['ack'],flags=p['flags'],data=p['payload'])) for p in parsed]
    bases={}
    for direction,p in packets:
        if p['flags']&2:bases[direction]=(p['seq']+1)&0xffffffff
    require(set(bases)=={'TX','RX'} and any(d=='RX' and p['flags']&18==18 and p['ack']==bases['TX'] for d,p in packets),'real curl SYN/SYNACK and acknowledgement')
    streams={direction:http.join_stream([(p['seq'],p['data']) for d,p in packets if d==direction and p['data']],bases[direction]) for direction in ('TX','RX')}
    request=b'GET /chunked HTTP/1.1\r\nHost: '+host.encode('ascii')+b'\r\nUser-Agent: ElaraOS\r\nConnection: close\r\nAccept: */*\r\n\r\n'
    require(streams['TX']==request and rows[0]['request_hex']==request.hex() and rows[0]['path']=='/chunked','production dispatcher and result helper preserve HTTP1.1 host/path/flags on real wire')
    require(streams['RX']==http.REPLIES['/chunked']==bytes.fromhex(rows[0]['response_hex']),'same complete delivered private chunked HTTP fixture response')
    close=http.graceful_close(packets,bases,streams)
    clean=re.sub(r'EXTERNAL_NIC_(?:TX|RX) hex=[0-9a-f]+\n','',part)
    require(http.BODY.decode() in clean and 'HTTP/1.1 200 OK\nTransfer-Encoding: chunked\n\n' in clean and '6\nELARA_' not in clean and 'net: http error=' not in clean and 'net: dns error=' not in clean,'real curl -i stdout includes headers and decoded complete chunked body')
    return dict(source_port=port,request_sha256=hashlib.sha256(streams['TX']).hexdigest(),response_sha256=hashlib.sha256(streams['RX']).hexdigest(),close=close,close_controls=http.close_controls(packets,bases,streams))


def mutate_query_peer(out,backend,peer):
    """Change both records and recompute valid IP/UDP checksums."""
    matches=[m for m in raw.FRAME.finditer(out) if m[1] == 'TX' and (data:=bytes.fromhex(m[2]))[12:14]==bytes.fromhex('0800') and data[23]==17 and (p:=raw.packet(data)) is not None and p['first'] == 53000]
    match=matches[-1]; data=bytearray.fromhex(match[2]); data[30:34]=peer
    data[24:26]=bytes(2);data[24:26]=raw.checksum(bytes(data[14:34])).to_bytes(2,'big')
    length=int.from_bytes(data[38:40],'big');data[40:42]=bytes(2)
    check=raw.checksum(bytes(data[26:34])+struct.pack('!BBH',0,17,length)+bytes(data[34:34+length])) or 65535
    data[40:42]=check.to_bytes(2,'big');encoded=data.hex()
    events=copy.deepcopy(backend); tx_before=sum(1 for m in raw.FRAME.finditer(out[:match.start()]) if m[1] == 'TX')
    item=[v for v in events if v['direction'] == 'TX'][tx_before];item['hex']=encoded
    return out[:match.start(2)]+encoded+out[match.end(2):],events
