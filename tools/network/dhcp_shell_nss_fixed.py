"""Actual common fixed dispatcher regression, with a zero-wire selector control.

The unchanged allowed kernel requires real traffic at finalization. Therefore
the missing-selector boot is a designated EXTERNAL_NETWORK_REAL_WIRE failure
(exit 35), never reported as a successful kernel lifecycle. Host sockets bind
only 127.0.0.1; no Windows network configuration or public connection is used.
"""
from __future__ import annotations
import argparse
import copy
import hashlib
import io
import json
from pathlib import Path
import re
import sys
import tarfile
sys.dont_write_bytecode=True
import build_cache
import config_ring3_acceptance as config
import dhcp_shell_nss_acceptance as shared
import dhcp_shell_nss_fixture as fixture
import dhcp_shell_nss_wire as wire
import netd_renewal_acceptance as renewal
import netd_renewal_wire as raw
import shell_acceptance as sh
import user_http11_ring3_acceptance as http

ROOT=sh.ROOT
require,sha,save=shared.require,shared.sha,shared.save
SCHEMA='elara.dhcp-shell-nss-fixed.v1'
MODES=('fixed','selector-missing')
CASES=(('LOCAL','/bin/getent hosts local.elara','203.0.113.9 local.elara\n'),
       ('LITERAL','/bin/getent hosts 10.0.2.80','10.0.2.80 10.0.2.80\n'),
       ('DNS','/bin/getent hosts www.baidu.com','10.0.2.80 www.baidu.com\n'),
       ('HTTP','/bin/curl -i --http1.1 http://www.youtube.com/chunked',None))
IMAGES={'net_cli':('bin/getent','bin/curl'),
        'net_cli_fixed':('lib/net-cli-fixed',),'net_cli_dhcp':('lib/net-cli-dhcp',),
        'net_cli_result':('lib/net-cli-result',),'net_http':('lib/net-http',),
        'net_http_dhcp':('lib/net-http-dhcp',),
        'compiler_memory':('bin/compiler_memory',),'compiler_memory_override':('bin/compiler_memory_override',)}
LIMITS=dict(successful_guest_boots=1,necessary_failure_boots=1,negative_kernel_exit=35,
            negative_failure='EXTERNAL_NETWORK_REAL_WIRE',negative_full_kernel_lifecycle=False,
            dhcp_lifecycle_verified=False,tls_verified=False)


def cases(domain_profile='default'):
    manifest=wire.domain_manifest(domain_profile)
    if domain_profile=='default':return CASES
    names=manifest['fixed'];values=[]
    for name,command,expected in CASES:
        if name=='LOCAL':command='/bin/getent hosts '+names['local'];expected='203.0.113.9 '+names['local']+'\n'
        elif name=='DNS':command='/bin/getent hosts '+names['dns'];expected='10.0.2.80 '+names['dns']+'\n'
        elif name=='HTTP':command='/bin/curl -i --http1.1 http://'+names['http']+'/chunked'
        values.append((name,command,expected))
    if domain_profile=='rootdot254':
        values.extend((('GETENT253','/bin/getent hosts '+names['dns253'],'10.0.2.80 '+names['dns253']+'\n'),
                       ('HTTP253','/bin/curl -i --http1.1 http://'+names['http253']+'/chunked',None)))
    for item in manifest['invalid']:
        command='/bin/getent hosts '+item['host'] if item['kind'].startswith('GETENT') else '/bin/curl -i --http1.1 http://'+item['host']+'/chunked'
        values.append((item['kind'],command,wire.USAGE))
    return tuple(values)


def lookup_cases(domain_profile):
    """Declare every real fixed DNS transaction in command order."""
    names=wire.domain_manifest(domain_profile)['fixed']
    values=(('DNS',names['dns']),('HTTP',names['http']))
    return values+(('GETENT253',names['dns253']),('HTTP253',names['http253'])) if domain_profile=='rootdot254' else values


def http_cases(domain_profile):
    """Bind each distinct actual HTTP row to its command and raw Host."""
    names=wire.domain_manifest(domain_profile)['fixed']
    return (('HTTP',names['http']),('HTTP253',names['http253'])) if domain_profile=='rootdot254' else (('HTTP',names['http']),)


def http_rows(rows,name,domain_profile):
    roster=[item[0] for item in http_cases(domain_profile)]
    require(len(rows)==len(roster),'one independent fixed backend row per actual HTTP command')
    at=roster.index(name)
    return rows[at:at+1]


def command_list(domain_profile='default'):
    values=['echo NET_SHELL_MEMORY_BEGIN','/bin/compiler_memory','status','echo NET_SHELL_MEMORY_END',
            'echo NET_SHELL_MEMORY_OVERRIDE_BEGIN','/bin/compiler_memory_override','status','echo NET_SHELL_MEMORY_OVERRIDE_END']
    for name,command,_ in cases(domain_profile):values+=['echo FIXED_NSS_'+name+'_BEGIN',command,'status','echo FIXED_NSS_'+name+'_END']
    return values


def segment(out,name):
    begin,end='FIXED_NSS_'+name+'_BEGIN\n','FIXED_NSS_'+name+'_END\n'
    require(out.count(begin)==out.count(end)==1,'unique actual fixed command window: '+name)
    start=out.index(begin)+len(begin);finish=out.index(end)
    require(start<finish,'ordered actual command window: '+name)
    return out[start:finish],dict(begin=start,end=finish)


def archive(path):
    with path.open('rb') as stream:stream.seek(1024*1024);data=stream.read(1024*1024);stream.seek(-512,2);tail=stream.read()
    entries={}
    with tarfile.open(fileobj=io.BytesIO(data),mode='r:') as volume:
        members=volume.getmembers();require(len(members)==len({m.name for m in members}),'no duplicate or shadowed original archive member')
        for member in members:
            payload=volume.extractfile(member).read() if member.isfile() else b''
            entries[member.name]=dict(bytes=member.size,mode=member.mode,type=member.type.hex(),linkname=member.linkname,
                                      uid=member.uid,gid=member.gid,mtime=member.mtime,uname=member.uname,gname=member.gname,sha256=hashlib.sha256(payload).hexdigest())
    return data,entries,tail


def descriptor(path):
    data,entries,tail=archive(path)
    return dict(disk=path.relative_to(ROOT).as_posix(),bytes=len(data),sha256=hashlib.sha256(data).hexdigest(),entries=entries,tail_sha256=hashlib.sha256(tail).hexdigest(),initial_disk_sha256=sha(path))


def prepare(app,output):
    positive,block=sh.disk(app,output)
    before,entries,_=archive(positive);require('etc/nss-dns.conf' in entries,'common Shell image supplies selector itself')
    stream=io.BytesIO()
    with tarfile.open(fileobj=io.BytesIO(before),mode='r:') as original,tarfile.open(fileobj=stream,mode='w',format=tarfile.USTAR_FORMAT) as changed:
        for member in original.getmembers():
            if member.name!='etc/nss-dns.conf':changed.addfile(member,original.extractfile(member) if member.isfile() else None)
    volume=stream.getvalue();require(len(volume)<=1024*1024,'original one-MiB missing-selector archive limit')
    image=bytearray(positive.read_bytes());image[1024*1024:2*1024*1024]=volume+bytes(1024*1024-len(volume))
    negative=output/'selector-missing.raw';negative.write_bytes(image)
    positive_bytes=positive.read_bytes()
    require(image[:1024*1024]==positive_bytes[:1024*1024] and image[2*1024*1024:]==positive_bytes[2*1024*1024:],'both preboot volumes identical outside the one modified archive')
    volumes={mode:descriptor(path) for mode,path in zip(MODES,(positive,negative))}
    require({k:v for k,v in volumes['fixed']['entries'].items() if k!='etc/nss-dns.conf'}==volumes['selector-missing']['entries'],'negative removes only selector, all original members remain byte-identical')
    require(archive(negative)[2]==block,'original async block fixture unchanged before both boots')
    return volumes


def volume_guard(value,images,missing):
    path=shared.artifact(value['disk']);data,entries,tail=archive(path)
    require(value['bytes']==len(data)==1024*1024 and hashlib.sha256(data).hexdigest()==value['sha256'] and entries==value['entries'],'exact whole original archive and every member frozen')
    expected=bytearray(512);expected[:4],expected[252]=b'ELAR',73
    require(tail==expected and hashlib.sha256(tail).hexdigest()==value['tail_sha256'],'original async block fixture remains intact')
    for executable,paths in IMAGES.items():
        image=shared.artifact(images[executable]['path']);payload=image.read_bytes()
        for name in paths:
            expected_entry=dict(bytes=len(payload),mode=0o111,type=tarfile.REGTYPE.hex(),linkname='',uid=0,gid=0,mtime=0,uname='',gname='',sha256=hashlib.sha256(payload).hexdigest())
            require(entries[name]==expected_entry,'actual common dispatcher/helper image: '+name)
    with tarfile.open(fileobj=io.BytesIO(data),mode='r:') as archive_file:
        for name,payload in sh.FIXED_NSS.items():
            if name=='etc/nss-dns.conf' and missing:
                require(name not in entries,'actual missing selector has no archive shadow');continue
            member=archive_file.getmember(name)
            require(member.isfile() and member.mode==0o444 and archive_file.extractfile(member).read()==payload,'actual common fixed configuration: '+name)


def panic_contract():
    path=ROOT/'src/user_runtime/baremetal/external/mod.rs';lines=path.read_text(encoding='utf-8').splitlines()
    positions=[i for i,line in enumerate(lines) if 'assert!(self.tx > 240 && self.rx > 240, "EXTERNAL_NETWORK_REAL_WIRE");' in line]
    require(len(positions)==1,'unchanged original full-traffic kernel finalization assertion')
    index=positions[0]
    return dict(path=path.relative_to(ROOT).as_posix(),sha256=sha(path),line=index+1,column=lines[index].index('assert!')+1,message='EXTERNAL_NETWORK_REAL_WIRE')


def kernel_guard(run,missing):
    out=run['stdout'];require(run['uart_controls']==[0,1],'all original actual interactive controls consumed')
    require('SHELL_NETWORK_GRANT explicit_udp53_tcp80 inherited=true' in out,'same allowed original static UDP/TCP grant in both boots')
    sh.memory_guard(out)
    if not missing:
        http.kernel_guard(run,False)
        return
    contract=panic_contract();expected=http.expected_passes(False)
    require(expected[-2:]==['ring3_shell_getent_curl_inherited_network','interactive_user_shell_uart_cat_spawn_exec'],'exact original successful final two scenario identities')
    require(run['exit_code']==35 and re.findall(r'^PASS (\S+)',out,re.M)==expected[:-2],'same kernel reaches exact prior scenario roster then designated failure exit 35')
    failures=re.findall(r'^FAIL panicked at ([^\n]+)\n([^\n]+)',out,re.M)
    require(len(failures)==1,'one exact designated unchanged kernel assertion failure')
    location,text=failures[0]
    require(location.replace(chr(92),'/').endswith('external/mod.rs:'+str(contract['line'])+':'+str(contract['column'])+':') and text==contract['message'],'exact original panic location and traffic assertion message')
    require('USER_ACCEPTANCE_OK' not in out and 'EXTERNAL_DMA_RECLAIM' not in out and 'EXTERNAL_NETWORK_LIFECYCLE' not in out,'designated failure never reported as successful full lifecycle')


def raw_guard(value,run,identity,expected):
    require(value['schema']==SCHEMA+'.raw' and value['status']=='capture_returned' and value['expected_exit']==expected and value['identity']==identity,'honest actual expected kernel status and frozen identity')
    require(set(run)==config.RESULT_KEYS and value['result']==run and run['exit_code']==expected and value['uart'] and run['stdout'].startswith(value['uart']),'complete immutable raw capture and actual returned result')
    requested=list(value['requested_command']);actual=run['command']
    require(requested.count('-serial')==1 and '-chardev' not in requested and requested[requested.index('-serial')+1]=='stdio','original serial stdio request')
    require(len(actual)==len(requested)+2 and actual[-2]=='-chardev' and re.fullmatch(r'socket,id=uart,host=127\.0\.0\.1,port=([1-9][0-9]{0,4})',actual[-1]),'only bounded loopback UART capture rewrite')
    require(int(actual[-1].rsplit('=',1)[1])<65536,'valid private UART listener port')
    requested[requested.index('-serial')+1]='chardev:uart';require(actual[:-2]==requested,'requested and executed actual QEMU commands match')


def capture(app,command,path,identity,expected):
    lines=[];value=dict(schema=SCHEMA+'.raw',identity=identity,requested_command=list(map(str,command)),expected_exit=expected)
    try:result=app.capture_vm(command,expected,lines.append)
    except BaseException as error:
        value.update(status='capture_raised',uart=''.join(lines),exception=dict(type=type(error).__name__,message=str(error)))
        save(path,value);raise
    value.update(status='capture_returned',uart=''.join(lines),result=copy.deepcopy(result));save(path,value)
    raw_guard(value,result,identity,expected)
    return result


def raw_controls(value,run,identity,expected):
    rejected=[]
    for name in sorted(config.RESULT_KEYS)+['expected-exit','source-identity']:
        changed=copy.deepcopy(value)
        if name in config.RESULT_KEYS:del changed['result'][name]
        elif name=='expected-exit':changed['expected_exit']=0
        else:changed['identity']['source_sha256']='0'*64
        try:raw_guard(changed,run,identity,expected)
        except (AssertionError,KeyError,ValueError):rejected.append(name)
        else:raise AssertionError('accepted incomplete or altered actual fixed raw capture: '+name)
    return rejected


def kernel_controls(run,missing):
    if not missing:return http.kernel_controls(run,False)
    rejected=[]
    for name in ('exit','prior-scenario','failure-message','false-full-lifecycle','uart-controls'):
        changed=copy.deepcopy(run)
        if name=='exit':changed['exit_code']=33
        elif name=='prior-scenario':changed['stdout']=changed['stdout'].replace('PASS ','HIDDEN ',1)
        elif name=='failure-message':changed['stdout']=changed['stdout'].replace('EXTERNAL_NETWORK_REAL_WIRE','OTHER_FAILURE',1)
        elif name=='false-full-lifecycle':changed['stdout']+='USER_ACCEPTANCE_OK\n'
        else:changed['uart_controls']=[0]
        try:kernel_guard(changed,True)
        except (AssertionError,KeyError,ValueError):rejected.append(name)
        else:raise AssertionError('accepted false designated original kernel failure: '+name)
    return rejected


def verify_wire(out,backend,rows,missing,domain_profile='default'):
    manifest=wire.domain_manifest(domain_profile)
    frames=list(raw.FRAME.finditer(out))
    require(len(frames)==out.count('EXTERNAL_NIC_TX hex=')+out.count('EXTERNAL_NIC_RX hex='),'every original NIC record complete')
    require([v['ordinal'] for v in backend]==list(range(len(backend))) and all(a['elapsed_ns']<=b['elapsed_ns'] for a,b in zip(backend,backend[1:])),'complete independent backend causal ordering')
    for direction in ('TX','RX'):require([m[2] for m in frames if m[1]==direction]==[v['hex'] for v in backend if v['direction']==direction],'exact backend and original NIC bytes: '+direction)
    windows={}
    expected_roster=[name for name,_,_ in cases(domain_profile)]
    require(re.findall(r'^FIXED_NSS_([A-Z0-9_]+)_BEGIN$',out,re.M)==re.findall(r'^FIXED_NSS_([A-Z0-9_]+)_END$',out,re.M)==expected_roster,'exact profile-specific actual fixed command roster')
    for name,_,expected in cases(domain_profile):
        part,window=segment(out,name);windows[name]=window
        invalid=name in {item['kind'] for item in manifest['invalid']}
        require(re.findall(r'^[0-9]+$',part,re.M)==['2' if invalid else '1' if missing else '0'],'exact actual command status: '+name)
        if invalid:
            wire.invalid_output_guard(part)
            require(not list(raw.FRAME.finditer(part)),'invalid fixed command emits zero NIC frames: '+name)
            continue
        if missing:
            require(re.findall(r'^net: dns error=([0-9]+)$',part,re.M)==['8'] and 'net: exec error=' not in part,'missing selector fails in real dispatcher before helper/network: '+name)
            require(not re.search(r'^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+ ',part,re.M) and http.BODY.decode() not in part,'failed command fabricates no answer or body')
        elif expected is not None:
            require(part.count(expected)==1 and 'net: dns error=' not in part,'exact actual fixed command stdout: '+name)
        if missing or name in ('LOCAL','LITERAL'):require(not list(raw.FRAME.finditer(part)),'local/literal or rejected command emits zero frames: '+name)
    if missing:
        require(not frames and not backend and not rows,'missing selector boot produces zero NIC/backend traffic and HTTP requests')
        return dict(domain_profile=domain_profile,domain_manifest=manifest,invalid_commands=len(manifest['invalid']),invalid_dns_datagrams=0,invalid_tcp_frames=0,commands=len(cases(domain_profile)),dns_queries=0,frames=0,http_requests=0,selector_required=True)
    # Snapshot each direction now: lazy generators would capture the final d.
    direction_ordinals={d:iter([v['ordinal'] for v in backend if v['direction']==d]) for d in ('TX','RX')}
    queries,replies,packets=[],[],[]
    for match in frames:
        direction=match[1];data=bytes.fromhex(match[2]);ordinal=next(direction_ordinals[direction])
        require(data[6:12]==raw.MAC if direction=='TX' else data[:6]==raw.MAC,'exact static private Ethernet endpoint')
        value=wire.tcp.packet(data)
        if value is not None:value.update(direction=direction,ordinal=ordinal,offset=match.start());packets.append(value);continue
        value=raw.packet(data)
        if value is None:continue
        require((value['first'],value['second'])==((53000,53) if direction=='TX' else (53,53000)),'fixed lookup emits only declared DNS UDP, never DHCP')
        message=raw.dns(value['payload']);message.update(value);message.update(offset=match.start(),ordinal=ordinal)
        (queries if direction=='TX' else replies).append(message)
    lookups=lookup_cases(domain_profile)
    require(len(queries)==len(replies)==len(lookups) and [q['host'] for q in queries]==[host.rstrip('.').lower() for _,host in lookups],'real getent and curl each perform one DNS lookup')
    for (name,host),query,reply in zip(lookups,queries,replies):
        window=windows[name]
        wire.dns_question_guard(query,host)
        require(reply['payload'][12:len(query['payload'])]==query['payload'][12:],'reply preserves exact original fixed DNS question bytes')
        require(window['begin']<query['offset']<reply['offset']<window['end'] and query['ordinal']<reply['ordinal'],'real DNS request/reply occurs inside command window: '+name)
        require((query['source'],query['target'],reply['source'],reply['target'])==(raw.ADDRESS,raw.DNS1,raw.DNS1,raw.ADDRESS),'fixed resolver uses only original configured DNS1')
        require(query['flags']==0x100 and reply['flags']==0x8180 and (query['host'],query['nonce'])==(reply['host'],reply['nonce']),'exact DNS transaction and question: '+name)
    exchanges={};owned=0
    for name,host in http_cases(domain_profile):
        window=windows[name];selected=[p for p in packets if window['begin']<p['offset']<window['end']]
        answer=replies[[item[0] for item in lookups].index(name)]
        require(selected and all(p['ordinal']>answer['ordinal'] for p in selected),'real curl DNS answer causally precedes all HTTP TCP')
        exchanges[name]=wire.http_verify(out,window,http_rows(rows,name,domain_profile),selected,host);owned+=len(selected)
    require(owned==len(packets),'all fixed TCP frames belong to actual HTTP child windows')
    totals={d:sum(len(bytes.fromhex(m[2])) for m in frames if m[1]==d) for d in ('TX','RX')}
    lifecycle=re.findall(r'^EXTERNAL_NETWORK_LIFECYCLE actors=0 sockets=0 references=0 tx=([0-9]+) rx=([0-9]+) dropped=([0-9]+) irq=([0-9]+)$',out,re.M)
    require(len(lifecycle)==1 and list(map(int,lifecycle[0][:2]))==[totals['TX'],totals['RX']] and int(lifecycle[0][3])>0,'successful original zero-resource IRQ lifecycle has exact complete wire byte accounting')
    result=dict(domain_profile=domain_profile,domain_manifest=manifest,invalid_commands=len(manifest['invalid']),invalid_dns_datagrams=0,invalid_tcp_frames=0,commands=len(cases(domain_profile)),dns_queries=len(lookups),frames=len(frames),http_requests=len(exchanges),http=exchanges['HTTP'])
    if domain_profile=='rootdot254':result['http253']=exchanges['HTTP253']
    return result


def backend_causal_controls(out,events,rows,domain_profile='default'):
    rejected=[]
    for name,_ in lookup_cases(domain_profile):
        part,_=segment(out,name)
        dns_frames=[m for m in raw.FRAME.finditer(part)
                    if (data:=bytes.fromhex(m[2]))[12:14]==bytes.fromhex('0800') and data[23]==17]
        require(len(dns_frames)==2 and [m[1] for m in dns_frames]==['TX','RX'],'one actual request/reply for backend causal control: '+name)
        positions=[next(i for i,event in enumerate(events) if (event['direction'],event['hex'])==(match[1],match[2])) for match in dns_frames]
        first,last=positions;require(first<last,'original independent backend query precedes reply: '+name)
        changed=copy.deepcopy(events);changed[first],changed[last]=changed[last],changed[first]
        for index in positions:changed[index].update(ordinal=events[index]['ordinal'],elapsed_ns=events[index]['elapsed_ns'])
        for direction in ('TX','RX'):
            require([e['hex'] for e in changed if e['direction']==direction]==[e['hex'] for e in events if e['direction']==direction],'causal mutation preserves all directional bytes and checksums: '+name)
        try:verify_wire(out,changed,rows,False,domain_profile)
        except AssertionError as error:
            require(str(error)=='real DNS request/reply occurs inside command window: '+name,'backend mutation reaches the exact strict DNS causal gate: '+name)
            rejected.append('backend-source-causality:'+name)
        else:raise AssertionError('accepted backend reply before its real DNS query: '+name)
    return rejected


def wire_controls(out,events,rows,missing,domain_profile='default'):
    verify_wire(out,events,rows,missing,domain_profile);rejected=[]
    manifest=wire.domain_manifest(domain_profile)
    part,window=segment(out,'LOCAL')
    changed=re.sub(r'^1$' if missing else r'^0$','0' if missing else '1',part,count=1,flags=re.M)
    cases={'wrong-command-status':out[:window['begin']]+changed+out[window['end']:]}
    if missing:cases['wrong-error']=out.replace('net: dns error=8\n','net: dns error=10\n',1)
    else:
        cases['wrong-local-answer']=out.replace('203.0.113.9 '+manifest['fixed']['local']+'\n','203.0.113.8 '+manifest['fixed']['local']+'\n',1)
        cases['wrong-http-body']=out.replace(http.BODY.decode(),'WRONG_HTTP_BODY\n',1)
    for name,changed in cases.items():
        require(changed!=out,'mutation changes actual command evidence: '+name)
        try:verify_wire(changed,events,rows,missing,domain_profile)
        except (AssertionError,KeyError,ValueError):rejected.append(name)
        else:raise AssertionError('accepted altered fixed dispatcher wire: '+name)
    if not missing:
        rejected.extend(backend_causal_controls(out,events,rows,domain_profile))
        # Closing mutations reach semantic FIN predicates directly; an unchanged
        # backend transcript is deliberately not an earlier rejection gate.
        for command,host in http_cases(domain_profile):
            part,_=segment(out,command);selected_rows=http_rows(rows,command,domain_profile)
            prefix='http-closing-wire:' if command=='HTTP' else 'http253-closing-wire:'
            rejected.extend(prefix+name for name in http.closing_wire_controls(part,lambda value:wire.http_verify(value,dict(begin=0,end=len(value)),selected_rows,None,host),local_port=selected_rows[0]['source_port']))
    if domain_profile!='default':
        part,window=segment(out,'GETENT_DOUBLE')
        changed=re.sub(r'^2$','0',part,count=1,flags=re.M)
        try:verify_wire(out[:window['begin']]+changed+out[window['end']:],events,rows,missing,domain_profile)
        except AssertionError as error:
            require(str(error)=='exact actual command status: GETENT_DOUBLE','invalid status counterexample reaches actual dispatcher status gate')
            rejected.append('domain-invalid:status2-required')
        else:raise AssertionError('accepted invalid fixed domain status')
        import netd_renewal_fixture as private
        datagram=private.udp(raw.ADDRESS,raw.DNS1,53000,53,wire.dns_question('www.baidu.com',123))
        try:wire.invalid_output_guard(part+'EXTERNAL_NIC_TX hex='+datagram.hex()+'\n')
        except AssertionError as error:
            require(str(error)=='invalid command emits zero DNS datagrams; background DHCP alone is allowed','fixed invalid counterexample reaches actual zero-DNS predicate')
            rejected.append('domain-invalid:zero-dns-required')
        else:raise AssertionError('accepted DNS inside invalid fixed domain')
        if not missing:
            stream=next(m for m in raw.FRAME.finditer(out) if wire.tcp.packet(bytes.fromhex(m[2])) is not None)
            try:wire.invalid_output_guard(part+stream[0]+'\n')
            except AssertionError as error:
                require(str(error)=='invalid command emits zero TCP frames','fixed invalid counterexample reaches actual zero-TCP predicate')
                rejected.append('domain-invalid:zero-tcp-required')
            else:raise AssertionError('accepted TCP inside invalid fixed domain')
            boundaries=(('DNS',manifest['fixed']['dns']),) if domain_profile=='rootdot253' else (('DNS',manifest['fixed']['dns']),('GETENT253',manifest['fixed']['dns253']))
            for command,host in boundaries:
                part,_=segment(out,command)
                query=None
                for match in raw.FRAME.finditer(part):
                    if match[1]=='TX' and (packet:=raw.packet(bytes.fromhex(match[2]))) is not None and packet['first']==53000:
                        query=raw.dns(packet['payload']);query.update(packet);break
                require(query is not None,'each raw253/raw254 boundary has actual fixed DNS question')
                prefix='' if domain_profile=='rootdot253' else 'raw'+str(len(host))+':'
                rejected.extend(prefix+name for name in wire.dns_question_controls(query,host))
            for command,host in http_cases(domain_profile):
                _,window=segment(out,command)
                try:wire.http_verify(out,window,http_rows(rows,command,domain_profile),None,host[:-1])
                except AssertionError as error:
                    require(str(error)=='production dispatcher and result helper preserve HTTP1.1 host/path/flags on real wire','root Host control reaches exact request bytes')
                    rejected.append('domain-http:raw-root-required' if domain_profile=='rootdot253' else 'domain-http:raw'+str(len(host))+'-root-required')
                else:raise AssertionError('accepted HTTP Host without original root')
    return rejected


def validate(value):
    profile=value['domain_profile'];require(value['domain_manifest']==wire.domain_manifest(profile),'exact explicit fixed domain profile manifest')
    require(value['schema']==SCHEMA and value['status']=='milestone_passed' and value['guest_boots']==2,'exact two real fixed dispatcher boots')
    require(all(type(value[key]) is type(expected) and value[key]==expected for key,expected in LIMITS.items()),'precise successful and designated failure limits')
    require(value['source']==sh.u.snapshot() and 'tools/network/dhcp_shell_nss_fixed.py' in value['source']['entries'],'whole same-source production and acceptance closure')
    require(value['host_network_configuration_changes'] is False and value['public_network_connections']==0,'strict private fixture scope')
    require(value['build_cache']==str(build_cache.checked_cache(build_cache.CACHE_ROOT)),'reuse only existing D-drive network cache')
    shared.execution_root(value['execution_root'])
    shared.http_profile_guard(value)
    require(value['cache_environment']==shared.cache_environment(build_cache.CACHE_ROOT),'both Zig caches explicitly use only the existing D-drive native cache')
    require(value['panic_contract']==panic_contract(),'unchanged original finalization failure source and location')
    build=value['build'];kernel=shared.artifact(build['artifact']['path'])
    require(build['source']==value['source'] and build['features']==['network-shell-probe'] and build['build']['exit_code']==build['clippy']['exit_code']==0 and sha(kernel)==build['artifact']['sha256'],'same original strict allowed kernel and exact artifact')
    require(set(value['apps'])==set(IMAGES),'all eight exact common CLI and memory images')
    for name,item in value['apps'].items():
        path=shared.artifact(item['path']);require(sha(path)==item['sha256'] and config.elf.elf_audit(path.read_bytes())==item['audit'],'same audited original bounded ELF: '+name)
    require(value['original_uart_commands']==sh.u.users(None,None).UART_COMMANDS,'all current original Shell commands preserved')
    require([g['mode'] for g in value['groups']]==list(MODES),'positive and actual missing-selector negative in exact order')
    normal,changed=[g['volume']['entries'] for g in value['groups']]
    require('etc/nss-dns.conf' in normal and {k:v for k,v in normal.items() if k!='etc/nss-dns.conf'}==changed,'both frozen volumes differ only by absent selector')
    for group in value['groups']:
        missing=group['mode']=='selector-missing';expected=35 if missing else 33
        volume_guard(group['volume'],value['apps'],missing)
        observed=shared.artifact(group['observation']['path']);require(sha(observed)==group['observation']['sha256'],'immutable complete actual boot observation')
        record=json.loads(observed.read_text(encoding='utf-8'))
        require(record['schema']==SCHEMA+'.observation' and record['source']==value['source'] and record['build']==build and record['apps']==value['apps'] and record['volume']==group['volume'] and record['mode']==group['mode'] and record['execution_root']==value['execution_root'] and record['cache_environment']==value['cache_environment'] and record['http_profiles']==value['http_profiles'] and record['domain_profile']==profile and record['domain_manifest']==value['domain_manifest'],'same frozen source, historical execution root, cache environment, profiles, images and prepared volume in actual observation')
        require(not record['fixture_errors'] and record['host_network_configuration_changes'] is False and record['public_network_connections']==0,'actual private fixture has no protocol or transport errors')
        run=record['run'];identity=dict(domain_profile=profile,domain_manifest=value['domain_manifest'],mode=group['mode'],source_sha256=value['source']['sha256'],kernel_sha256=build['artifact']['sha256'],volume_sha256=group['volume']['sha256'],initial_disk_sha256=group['volume']['initial_disk_sha256'])
        require(record['identity']==identity,'actual raw identity independently derived from prepared images')
        raw_path=shared.artifact(record['raw_observation']['path']);require(sha(raw_path)==record['raw_observation']['sha256'],'unaltered real raw UART capture')
        raw_value=json.loads(raw_path.read_text(encoding='utf-8'));raw_guard(raw_value,run,identity,expected)
        require(group['raw_controls']==raw_controls(raw_value,run,identity,expected),'every raw capture field and build identity independently protected')
        renewal.command_guard(run['command'][:-2],shared.execution_path(value['execution_root'],build['artifact']['path']),Path(run['command'][0]),record['port'],shared.execution_path(value['execution_root'],group['volume']['disk']))
        require(run['uart_commands']==command_list(profile)+value['original_uart_commands'],'every actual fixed command and complete original command sequence consumed')
        kernel_guard(run,missing)
        require(group['kernel_controls']==kernel_controls(run,missing),'original full positive and exact designated failure controls replay')
        require(group['wire']==verify_wire(run['stdout'],record['backend_events'],record['http_rows'],missing,profile) and group['wire_controls']==wire_controls(run['stdout'],record['backend_events'],record['http_rows'],missing,profile),'independent actual command/DNS/HTTP and closing counterexample replay')


def tamper(value):
    rejected=[]
    for name in ('source','grade','boot-count','failure-count','false-success','public','host-change','helper','missing-volume-selector','panic','wire','execution-root','zig-cache','domain-profile','domain-manifest'):
        changed=copy.deepcopy(value)
        if name=='source':changed['source']['sha256']='0'*64
        elif name=='grade':changed['status']='development_passed'
        elif name=='boot-count':changed['guest_boots']=1
        elif name=='failure-count':changed['necessary_failure_boots']=0
        elif name=='false-success':changed['negative_full_kernel_lifecycle']=True
        elif name=='public':changed['public_network_connections']=1
        elif name=='host-change':changed['host_network_configuration_changes']=True
        elif name=='helper':changed['apps']['net_cli_fixed']['sha256']='0'*64
        elif name=='missing-volume-selector':changed['groups'][1]['volume']['entries']['etc/nss-dns.conf']=changed['groups'][0]['volume']['entries']['etc/nss-dns.conf']
        elif name=='panic':changed['panic_contract']['message']='OTHER_FAILURE'
        elif name=='wire':changed['groups'][0]['wire']['dns_queries']=0
        elif name=='execution-root':changed['execution_root']=str(Path(value['execution_root']).parent/'wrong-execution-root')
        elif name=='zig-cache':changed['cache_environment']['ZIG_LOCAL_CACHE_DIR']=str(ROOT/'target')
        elif name=='domain-profile':changed['domain_profile']='default' if value['domain_profile']=='rootdot253' else 'rootdot253'
        else:changed['domain_manifest']['fixed']['dns']='wrong.example'
        try:validate(changed)
        except (AssertionError,KeyError,ValueError):rejected.append(name)
        else:raise AssertionError('accepted forged fixed dispatcher formal receipt: '+name)
    return rejected


def replay(path):
    value=json.loads(Path(path).read_text(encoding='utf-8'));validate(value)
    require(value['replay_controls']==tamper(value),'all independent formal receipt counterexamples reject')
    print('DHCP_SHELL_NSS_FIXED_OK boots=2 fresh_boots=0 status=milestone_passed',flush=True)
    return value


def main():
    parser=argparse.ArgumentParser(description=__doc__);platform=Path('D:/develop/workspace/rust_workspace/elara_os/target/platform-tools')
    parser.add_argument('--output-dir',type=Path);parser.add_argument('--verify-receipt',type=Path)
    parser.add_argument('--domain-profile',choices=wire.DOMAIN_PROFILES,default='default')
    parser.add_argument('--cache-root',type=Path,default=build_cache.CACHE_ROOT)
    parser.add_argument('--zig',type=Path,default=platform/'zig-x86_64-windows-0.14.1/zig.exe')
    parser.add_argument('--qemu',type=Path,default=platform/'qemu-20260811/qemu-system-x86_64.exe')
    parser.add_argument('--build-only',action='store_true');args=parser.parse_args()
    if args.verify_receipt:replay(args.verify_receipt);return
    require(args.output_dir is not None,'explicit fresh fixed gate output required')
    args.output_dir=args.output_dir.resolve();require(args.output_dir.is_relative_to((ROOT/'target').resolve()) and not args.output_dir.exists(),'new immutable products under this worktree target')
    cache=build_cache.checked_cache(args.cache_root);environment=shared.configure_build_cache(cache);args.output_dir.mkdir(parents=True)
    source=sh.u.snapshot();app=build_cache.wrap_guest_capture(sh.users(args.qemu,args.zig),cache)
    output=args.output_dir/'guest';output.mkdir();kernel=app.build_kernel(output=output,features=['network-shell-probe'])
    build=json.loads((output/'kernel-build.json').read_text(encoding='utf-8'))
    images={name:dict(path=(output/'users'/name).relative_to(ROOT).as_posix(),sha256=sha(output/'users'/name),audit=config.elf.elf_audit((output/'users'/name).read_bytes())) for name in IMAGES}
    profiles=shared.http_profiles(app,output)
    volumes=prepare(app,output)
    if args.build_only:print('DHCP_SHELL_NSS_FIXED_BUILD_OK volumes=2 images=8',flush=True);return
    profile=args.domain_profile;manifest=wire.domain_manifest(profile)
    original=list(app.UART_COMMANDS);app.UART_COMMANDS=command_list(profile)+original;groups=[]
    for mode in MODES:
        volume=volumes[mode];disk=shared.artifact(volume['disk']);missing=mode=='selector-missing';expected=35 if missing else 33
        require(sha(disk)==volume['initial_disk_sha256'],'both prepared images frozen before actual execution')
        with fixture.Server('t1') as server:
            server.domain_profile=profile
            command=config.vm_command(app,kernel,disk);command[command.index('-netdev')+1]='socket,id=external,connect=127.0.0.1:'+str(server.port)
            renewal.command_guard(list(map(str,command)),kernel,args.qemu,server.port,disk)
            identity=dict(domain_profile=profile,domain_manifest=manifest,mode=mode,source_sha256=source['sha256'],kernel_sha256=sha(kernel),volume_sha256=volume['sha256'],initial_disk_sha256=volume['initial_disk_sha256'])
            raw_path=args.output_dir/(mode+'-raw.json');run=capture(app,command,raw_path,identity,expected)
        record=dict(schema=SCHEMA+'.observation',domain_profile=profile,domain_manifest=manifest,mode=mode,source=source,build=build,apps=images,volume=volume,identity=identity,run=run,port=server.port,backend_events=server.events,http_rows=server.rows,fixture_errors=server.errors,peer_closed=server.peer_closed,execution_root=str(ROOT.resolve()),cache_environment=environment,http_profiles=profiles,
                    raw_observation=dict(path=raw_path.relative_to(ROOT).as_posix(),sha256=sha(raw_path)),host_network_configuration_changes=False,public_network_connections=0)
        path=args.output_dir/(mode+'.json');save(path,record)
        require(not server.errors,'error-free existing private DHCP-free Ethernet fixture: '+repr(server.errors))
        kernel_guard(run,missing);derived=verify_wire(run['stdout'],server.events,server.rows,missing,profile)
        raw_value=json.loads(raw_path.read_text(encoding='utf-8'))
        groups.append(dict(mode=mode,volume=volume,wire=derived,wire_controls=wire_controls(run['stdout'],server.events,server.rows,missing,profile),kernel_controls=kernel_controls(run,missing),raw_controls=raw_controls(raw_value,run,identity,expected),observation=dict(path=path.relative_to(ROOT).as_posix(),sha256=sha(path))))
        require(source==sh.u.snapshot(),'whole source closure frozen through actual fixed dispatcher boot')
        print('DHCP_SHELL_NSS_FIXED_BOOT_OK mode='+mode+' expected_kernel_exit='+str(expected),flush=True)
    value=dict(schema=SCHEMA,domain_profile=profile,domain_manifest=manifest,status='milestone_passed',source=source,build=build,apps=images,groups=groups,guest_boots=2,original_uart_commands=original,panic_contract=panic_contract(),build_cache=str(cache),execution_root=str(ROOT.resolve()),cache_environment=environment,http_profiles=profiles,host_network_configuration_changes=False,public_network_connections=0,**LIMITS)
    value['replay_controls']=tamper(value);receipt=args.output_dir/'acceptance.json';save(receipt,value);replay(receipt)


if __name__=='__main__':main()
