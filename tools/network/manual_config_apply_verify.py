"""Independent manual-Apply artifact, journal, wire and roundtrip audit.

Never builds, configures Windows, mutates Git, or reclassifies failed batches.
Development summaries are not used as proof of guest behavior.
"""
from __future__ import annotations
import argparse
import copy
import hashlib
import io
import json
from pathlib import Path, PurePosixPath
import re
import shutil
import sys
import tarfile
import tomllib
sys.dont_write_bytecode = True
import manual_config_apply_formal as contract
import manual_config_foundation_verify as old
import default_boot_verify as default
import lease_persistence_verify as lease
import netd_renewal_wire as dhcp_wire
import user_dns_pipeline_ring3_acceptance as loader
ROOT, require, code, text = contract.ROOT, old.require, old.code, old.text
STEPS = {'phase-controls','shared','focused','initial-focused','initial-controls','clear-controls','wire-controls',
    'io','reconcile','request-cli','netd-apply','cli-compat','netd-read-compat','netd-compat','guest','regressions'}
FRAME = re.compile(r'EXTERNAL_NIC_(TX|RX) hex=([0-9a-f]+)\n')
BODY = b'ELARA_MANUAL_HTTP_FIXTURE_OK\n'


def sha(data): return hashlib.sha256(data).hexdigest()


class Evidence:
    def __init__(self,folder,overrides=None):
        self.folder = folder.resolve(); self.overrides = overrides or {}; self.frozen = None
        self.files = json.loads((folder/'inventory.json').read_text(encoding='utf-8'))

    def read(self,name):
        if name in self.overrides:
            value = self.overrides[name]
            return value if isinstance(value,bytes) else json.dumps(value).encode('utf-8')
        if name.startswith('frozen/'):
            if self.frozen is None:
                with tarfile.open(self.folder/'frozen-inputs.tar.gz') as archive:
                    self.frozen = {m.name:archive.extractfile(m).read() for m in archive if m.isfile()}
            return self.frozen[name[7:]]
        return (self.folder/name).read_bytes()

    def load(self,name): return json.loads(self.read(name))


def census(e,current):
    actual = {p.relative_to(e.folder).as_posix() for p in e.folder.rglob('*') if p.is_file()}
    require(actual == set(e.files)|{'inventory.json'},'complete artifact census')
    for name,value in e.files.items():
        path = (e.folder/name).resolve()
        require(path.is_relative_to(e.folder) and not path.is_symlink() and path.is_file(), 'regular bounded artifact')
        require(path.stat().st_size == value['bytes'] and contract.digest(path) == value['sha256'],'artifact bytes '+name)
    frozen = e.load('inputs.json')
    with tarfile.open(e.folder/'frozen-inputs.tar.gz') as archive:
        members = archive.getmembers()
        require(len(members) == len(frozen) and {m.name for m in members} == set(frozen),'unique complete frozen inputs')
        for member in members:
            require(member.isfile() and not member.issym() and not member.islnk(),'regular frozen input')
            raw = archive.extractfile(member).read()
            require(len(raw) == frozen[member.name]['bytes'] and sha(raw) == frozen[member.name]['sha256'],'frozen bytes')
            if current: require((ROOT/member.name).read_bytes() == raw,'unchanged current input '+member.name)
    if current:
        for name,value in e.load('ownership.json')['protected'].items():
            require(contract.digest(ROOT/name) == value,'protected input unchanged '+name)


def controls(e,path,count,failure,positive=True):
    rows = e.load(path)['controls']
    if positive:
        require(len(rows) == count+1 and rows[0]['name'] == 'positive' and
            code(rows[0]['compile']) == code(rows[0]['test']) == 0,'strict positive '+path)
        failed = rows[1:]
    else: failed = rows
    old.controls(failed,count,failure)
    base = path.rsplit('/',1)[0]
    for row in rows:
        if 'source_sha256' in row:
            suffix = '.rs' if failure == 101 else '.c'
            require(e.files[base+'/'+row['name']+suffix]['sha256'] == row['source_sha256'],'actual generated control source')
        if 'binary_sha256' in row:
            require(e.files[base+'/'+row['name']+'.exe']['sha256'] == row['binary_sha256'],'actual control binary')
        if row.get('expected_assertion'):
            require(row['expected_assertion'] in text(row['test']),'designated C assertion')
    return rows


def native(e):
    value = e.load('native/native.json')
    names = re.findall(r'^([A-Za-z0-9_:]+): test$',text(value['listing']),re.M)
    require(names == value['identities'] and len(names) == len(set(names)) == 1434 and
        '1434 passed; 0 failed; 0 ignored;' in text(value['run']),'all real shared identities')
    for guard in ['initial_tcp_configuration_manual_without_dns_attaches_original_deferred_pool',
            'manual_config_clear_retains_original_retirement_through_fresh_dora_and_tcp']:
        require(sum(n.endswith('::'+guard) for n in names) == 1,'new production-rooted guard')
    for row in [value['compile'],value['listing'],value['run'],value['format'],value['clippy'],*value['no_std'].values()]:
        require(code(row) == 0,'strict shared command')
    require(set(value['no_std']) == {'network','runtime','user','user-large'} and
        value['binary_sha256'] == e.files['native/shared.exe']['sha256'],'actual shared/no_std artifacts')
    dependency=value['dependency']
    require(e.files['native/smoltcp.rlib']['sha256'] == dependency['sha256'] and
        'smoltcp='+str((ROOT/dependency['path']).resolve()) in value['compile']['command'],
        'immutable actual linked native dependency')
    packages=tomllib.loads(e.read('frozen/Cargo.lock').decode('utf-8'))['package']
    require([p['version'] for p in packages if p['name'] == 'smoltcp'] == ['0.14.0'],'locked protocol version')
    require('29 passed; 0 failed; 0 ignored;' in e.read('focused.log').decode('utf-8') and
        '1 passed; 0 failed; 0 ignored;' in e.read('initial-focused.log').decode('utf-8'),'focused production tests')
    for label in ['initial-controls','clear-controls']:
        rows = controls(e,label+'/controls.json',1,101)
        require(rows[0]['identity'] == rows[1]['identity'] and
            e.load(label+'/controls.json')['expected_assertion'] in text(rows[1]['test']),'exact removed-gate failure')
    wire=controls(e,'wire-controls/controls.json',4,101)
    require('3 passed; 0 failed;' in text(wire[0]['test']),'complete policy positive test roster')
    for folder,name,checks,count,binary in [('io','io.json',5286,5,'io-probe.elf'),
            ('reconcile','reconcile.json',77,7,'reconcile-probe.elf'),
            ('request-cli','cli.json',2590,5,'netcfg.elf')]:
        path=folder+'/'+name; record=e.load(path)
        require(record['checks'] == checks and code(record['freestanding']) == 0,'all actual C checks '+folder)
        controls(e,path,count,1)
        audit = loader.elf_audit(e.read(folder+'/'+binary))
        require(audit == record['elf'] and audit['bytes'] <= 16384 and not audit['wx'] and
            not audit['needed'] and not audit['undefined'],'actual bounded C executable '+folder)
    controls(e,'netd-apply/netd.json',5,1)
    netd = e.load('netd-apply/netd.json')
    require(netd['checks'] == 1813,'all daemon Apply checks')
    for name,filename in [('main','netd'),('library','net-manual.so')]:
        raw=e.read('netd-apply/'+filename);record=netd['elf'][name]
        require(len(raw) == record['bytes'] <= 16384 and sha(raw) == record['sha256'],'original daemon ELF bound')
    require(code(netd['elf']['main_build']) == code(netd['elf']['library_build']) == 0 and
        netd['elf']['dependency'] == 'net-manual.so','strict real eager pair link')
    cli=e.load('cli-compat/controls.json')
    require(code(cli['positive_compile']) == code(cli['positive']) == 0 and 'checks=1545' in text(cli['positive']),'original CLI compatibility')
    controls(e,'cli-compat/controls.json',4,1,False)
    read=e.load('netd-read-compat/netd.json')
    require(read['checks'] == 317 and code(read['native_compile']) == code(read['native']) == 0 and
        loader.elf_audit(e.read('netd-read-compat/netd.elf')) == read['elf'],'original Read-only daemon compatibility')
    controls(e,'netd-read-compat/netd.json',4,1,False)
    compat=e.load('netd-compat/net-service-acceptance.json')
    require('checks=4793' in text(compat['native']) and code(compat['native']) == 0,'all original DHCP-only checks')
    old.controls(compat['controls'],37,1);old.controls(compat['supervision_controls'],5,1)
    for row in compat['supervision_controls']:
        require(row['scoped_matches'] == 1 and row['source_sha256'] ==
            e.files['netd-compat/'+row['name']+'.c']['sha256'],'actual scoped supervision mutation')
        if row['name'].startswith('notify-'):
            require(row['mutation_scope'] == 'dhcp-authorized-ready','notify mutation stays in original active profile')


def volume(e):
    manifest=e.load('image/image.json');kernel=e.load('image/kernel-build.json');frozen=e.load('inputs.json')
    source=e.load('image/manual-inputs.json')
    require(kernel['features'] == ['network-authenticated-time','network-default-boot'] and
        code(kernel['build']) == code(kernel['clippy']) == 0 and kernel['source'] and
        all(n in frozen and frozen[n]['sha256'] == h for n,h in kernel['source'].items()) and
        all(n in frozen and frozen[n]['sha256'] == h for n,h in source.items()),'actual strict frozen default kernel')
    require(kernel['artifact']['sha256'] == manifest['kernel_sha256'] == e.files['image/'+manifest['kernel']]['sha256'],
        'actual default kernel bytes')
    disk=e.read('image/'+manifest['disk']);startup=disk[1048576:2097152]
    require(sha(startup) == manifest['boot_volume_sha256'],'immutable actual boot volume')
    with tarfile.open(fileobj=io.BytesIO(startup)) as package:
        names=package.getnames();files=[m.name for m in package if m.isfile()]
        require(len(names) == len(set(names)) and sorted(files) == manifest['files'] and len(files) == 25,'exact release inventory')
        bindings={'bin/init':'image/users/init','bin/netd':'image/users/netd',
            'bin/shell':'image/users/shell','bin/diag':'image/users/diag','bin/ip':'image/users/ip',
            'bin/netcfg':'image/users/netcfg.elf','lib/net-manual.so':'image/users/net-manual.so',
            'lib/net-https':'image/net_https.elf',
            'etc/tls/server-auth-roots.bin':'frozen/src/user_runtime/sdk/tls/roots/server-auth-roots.bin'}
        for name,binary in [('bin/getent','net_cli_https'),('bin/curl','net_cli_https'),
                ('lib/net-cli-fixed','net_cli_fixed'),('lib/net-cli-dhcp','net_cli_dhcp'),
                ('lib/net-cli-result','net_cli_result'),('lib/net-http','net_http'),('lib/net-http-dhcp','net_http_dhcp'),
                ('lib/net-cli-fixed-https','net_cli_fixed_https'),('lib/net-cli-dhcp-https','net_cli_dhcp_https'),
                ('lib/net-cli-result-https','net_cli_result_https')]: bindings[name]='image/users/'+binary
        for name,path in bindings.items():
            raw=package.extractfile(name).read(); require(sha(raw) == sha(e.read(path)),'executed image/root '+name)
            # TLS/init already use the delivered large-exec profile. Only the
            # new manual pair/CLI must satisfy this increment's original cap.
            if name in ['bin/netd','bin/netcfg','lib/net-manual.so','bin/ip']:
                require(len(raw) <= 16384,'unchanged manual single-ELF bound')
        policies={'etc/init.commands':b'network-console\nresources\nquit\n','etc/nss-dns.conf':b'dhcp 1 0\n',
            'etc/nsswitch.conf':b'hosts: dns\n','etc/hosts':b'',
            'etc/services':b'netd|/bin/netd|daemon|notify|failure|200|15|20|80|3|10000|64|10|81920|/home|-|-|netd,--supervised|-\n'}
        for name,raw in policies.items(): require(package.extractfile(name).read() == raw,'original startup policy '+name)
        require(package.getmember('etc/tls/server-auth-roots.bin').mode == 0o444,'read-only production roots')
    require('-DEL_NETD_MANUAL_APPLY=1' in e.load('image/users/netd-build.json')['command'] and
        '-DEL_MANUAL_REQUEST_CLI=1' in e.load('image/users/freestanding.json')['command'],'actual Apply/file-CLI build profile')
    return manifest


def frames(raw):
    found=FRAME.findall(raw)
    for direction in ['TX','RX']:
        require(len([h for d,h in found if d == direction]) == raw.count('EXTERNAL_NIC_'+direction+' hex='),'complete UART markers')
    require(all(len(h)%2 == 0 and 42 <= len(h)//2 <= 1514 for _,h in found),'complete bounded Ethernet bytes')
    return [dict(direction=d,hex=h) for d,h in found]


def window_bounds(raw,name):
    # Independent state machine: explicit framing belongs to one echo argument,
    # while the following newline may be delayed by concurrent init output.
    active=None;spans={}
    for token in re.finditer(r'@@MANUAL_([A-Z][A-Z0-9_]*?)_(BEGIN|END)@@',raw):
        label,edge=token.groups()
        if edge == 'BEGIN':
            require(active is None and label not in spans,'unique nonnested phase')
            active=(label,token.end(),token.start())
        else:
            require(active is not None and active[0] == label,'matching ordered phase')
            spans[label]=(active[1],token.start(),active[2]);active=None
    require(active is None and name in spans,'complete framed phase '+name)
    return spans[name]


def window(raw,name):
    begin,end,_=window_bounds(raw,name)
    return raw[begin:end]


def dora(events):
    result=[]
    for i,event in enumerate(events):
        raw=bytes.fromhex(event['hex'])
        if raw[12:14] == b'\x08\x00' and raw[23] == 17 and raw[34:38] in (b'\x00D\x00C',b'\x00C\x00D'):
            packet=dhcp_wire.packet(raw);require(packet is not None,'independent DHCP packet')
            result.append(dict(ordinal=i,**dhcp_wire.dhcp(packet['payload'],event['direction'])))
    return result


def fresh_dhcp(events):
    rows=dora(events)
    require([r['kind'] for r in rows] == [1,2,3,5] and len({r['xid'] for r in rows}) == 1,'fresh complete DORA')
    ack=rows[-1]
    require(ack['yiaddr'] == bytes((10,0,2,15)) and any(i > ack['ordinal'] and event['direction'] == 'TX' and
        bytes.fromhex(event['hex'])[12:14] == b'\x08\x06' and bytes.fromhex(event['hex'])[28:32] == bytes(4) and
        bytes.fromhex(event['hex'])[38:42] == ack['yiaddr'] for i,event in enumerate(events)),'ACK before original zero-source ARP')


def phase(raw,name,address,dns,metric,http=True):
    part=window(raw,name);clean=FRAME.sub('',part)
    require('    inet '+address+'/24\n' in clean,'actual op7 IPv4 '+name)
    if metric is not None: require(re.search(r'^default via 10[.]0[.]2[.]2 dev net[0-9]+ metric '+str(metric)+'$',clean,re.M),'actual route metric')
    statuses=list(map(int,re.findall(r'status=(\d+)\n',clean)))
    require(len(statuses) == (6 if 'desired saved' in clean else 5) and not any(statuses[:-2]),'complete command exit roster')
    tx=[bytes.fromhex(r['hex']) for r in frames(part) if r['direction'] == 'TX']
    queries=[f for f in tx if f[12:14] == b'\x08\x00' and f[23] == 17 and f[34:38] == b'\xcf\x08\x005']
    syns=[f for f in tx if f[12:14] == b'\x08\x00' and f[23] == 6 and f[47]&2]
    source=bytes(map(int,address.split('.')))
    if dns:
        server=bytes(map(int,dns.split('.')))
        require(statuses[-2:] == [0,0] and '10.0.2.80 fixture.elara\n' in clean,'real successful NSS')
        require(len(queries) == 2 and all(f[26:30] == source and f[30:34] == server for f in queries),'actual current DNS source/server')
        require(len(syns) == int(http) and all(f[26:30] == source and f[30:34] == bytes((10,0,2,80)) for f in syns),'actual current HTTP source')
        if http: require('HTTP/1.1 200 OK\n' in clean and BODY.decode() in clean,'actual HTTP200 body')
        else: require(clean.count('10.0.2.80 fixture.elara\n') == 2,'both DNS-only NSS calls')
    else:
        require(statuses[-2:] == [1,1] and clean.count('net: dns error=8\n') == 2 and not queries and not syns and
            'HTTP/1.1 200' not in clean,'NoDNS cannot reuse stale configuration')


def manual(data,kind,address=None,dns=None,metric=None):
    require(len(data) == 192 and data[:8] == b'EMAN0001' and lease.word(data,8) == 192 and
        lease.word(data,16) == kind and lease.word(data,184) == lease.fnv(data[:184]),'exact persisted desired codec')
    if kind == 2: require(not any(data[24:184]),'Clear tombstone payload');return
    expected=bytearray(160);expected[:8]=(1).to_bytes(8,'little');expected[8:16]=(160).to_bytes(8,'little')
    expected[16:20]=bytes(map(int,address.split('.')));expected[20]=24
    expected[21]=1;expected[24:28]=bytes(map(int,dns.split('.')))
    route=32+7*16;expected[route+5]=3;expected[route+6:route+8]=metric.to_bytes(2,'little');expected[route+8:route+12]=bytes((10,0,2,2))
    require(data[24:184] == expected,'all desired fields and sparse route slot')


def peer_http(events,peer):
    streams={}
    for event in events:
        raw=bytes.fromhex(event['hex'])
        if raw[12:14] != b'\x08\x00' or raw[23] != 6: continue
        ihl=(raw[14]&15)*4;at=14+ihl;end=14+int.from_bytes(raw[16:18],'big')
        header=(raw[at+12]>>4)*4
        require(ihl >= 20 and header >= 20 and at+header <= end <= len(raw),'complete real TCP frame')
        tx=event['direction'] == 'TX'
        first,second=int.from_bytes(raw[at:at+2],'big'),int.from_bytes(raw[at+2:at+4],'big')
        source=(raw[26:30] if tx else raw[30:34]).hex();port=first if tx else second
        require((second if tx else first) == 80 and 54000 <= port <= 54001,'original HTTP port grant')
        key=(source,port);state=streams.setdefault(key,dict(TX={},RX={},syn=False))
        if tx and raw[at+13]&2: state['syn']=True
        payload=raw[at+header:end]
        if payload:
            seq=int.from_bytes(raw[at+4:at+8],'big');parts=state[event['direction']]
            for i,value in enumerate(payload):
                require(seq+i not in parts or parts[seq+i] == value,'identical TCP retransmission bytes')
                parts[seq+i]=value
    require(len(streams) == len(peer['rows']),'exact real HTTP exchange roster')
    for row in peer['rows']:
        state=streams[(row['source'],row['port'])];require(state['syn'],'real HTTP handshake')
        for direction,field in [('TX','request_hex'),('RX','response_hex')]:
            parts=state[direction];positions=sorted(parts)
            require(positions and positions == list(range(positions[0],positions[-1]+1)),'no HTTP stream gaps')
            payload=bytes(parts[i] for i in positions)
            require(payload.hex() == row[field],'exact independent peer/TCP stream bytes')
            if direction == 'TX': require(payload.startswith(b'GET /robots.txt HTTP/1.') and b'Host: fixture.elara\r\n' in payload,'actual HTTP request')
            else: require(payload.startswith(b'HTTP/1.1 200 OK\r\n') and payload.endswith(BODY),'actual HTTP200 wire body')


def guest(e,base,manifest,private=False,owned=False):
    row=e.load(base+'/boot.json');raw=row['stdout'];default.guest(row,[7,0])
    require(e.read(base+'/boot-serial.log').decode('utf-8') == raw,'exact raw UART capture')
    command=row['command'];original=Path(e.load('guest-execution.json')['command'][-3]).resolve()
    # The worker argument is ... --out-dir <batch> --worker guest.
    require(original.is_relative_to(ROOT/'target'),'bounded executed batch')
    kernel=(original/'image'/manifest['kernel']).resolve()
    disk=(original/(base+'/owned.raw') if owned else original/'image'/manifest['disk']).resolve()
    require(Path(command[command.index('-kernel')+1]).resolve() == kernel and
        command[command.index('-drive')+1].split(',',1)[0] == 'file='+str(disk),'exact executed kernel and disk paths')
    for flag,value in [('-m','20M'),('-smp','2'),('-cpu','max'),('-nic','none')]:
        require(command[command.index(flag)+1] == value,'unchanged guest limit '+flag)
    require(contract.digest(Path(command[0])) == manifest['qemu_sha256'],'exact QEMU binary')
    require(('socket,id=external,connect=127.0.0.1:' in command[command.index('-netdev')+1]) == private,'separate private/public network backend')
    events=frames(raw)
    if private:
        peer=e.load(base+'/backend.json');require(not peer['errors'],'independent peer errors')
        for direction in ['TX','RX']:
            require([r['hex'] for r in events if r['direction'] == direction] ==
                [r['hex'] for r in peer['events'] if r['direction'] == direction],'exact ordered peer/UART '+direction)
        peer_http(events,peer)
    require(len(re.findall(r'NETD_MANUAL_GRANT pid=\d+ generation=\d+ inherited=false query=false sockets=false\n',raw)) == 1 and
        'dhcp_only=false' in raw and 'query=denied udp=denied tcp443=denied' in raw,'actual supervised authority and socket isolation')
    return raw,events,lease.journal(e.read(base+'/journal-before.bin')),lease.journal(e.read(base+'/journal-after.bin'))


def guests(e,manifest):
    plans=[('apply-replace',[('DNS1','10.0.2.42','10.0.2.3',321),('DNS2','10.0.2.42','10.0.2.5',322,False),
        ('NO_DNS','10.0.2.43',None,323),('ADDRESS','10.0.2.43','10.0.2.5',324)]),
        ('restore-clear',[('RESTORED','10.0.2.43','10.0.2.5',324),('CLEARED','10.0.2.15','10.0.2.3',None)]),
        ('tombstone',[('TOMBSTONE','10.0.2.15','10.0.2.3',None)])]
    previous=None
    for label,phases in plans:
        base='nss/'+label;raw,events,before,after=guest(e,base,manifest,True)
        if previous is None: require(not before,'fresh first journal')
        else: require(e.read(base+'/journal-before.bin') == previous,'same-disk NSS persistence')
        for args in phases: phase(raw,*args)
        require('AUTHENTICATED_TIME_INSTALLED ' not in raw,'private HTTP cannot approve time')
        if label == 'apply-replace': manual(after[-1][1]['/data/netd.manual'][1],1,'10.0.2.43','10.0.2.5',324)
        else:
            manual(after[-1][1]['/data/netd.manual'][1],2)
            fresh_dhcp(events)
        if label == 'restore-clear':
            manual(before[-1][1]['/data/netd.manual'][1],1,'10.0.2.43','10.0.2.5',324)
            require(not dora(frames(raw[:window_bounds(raw,'CLEARED')[2]])),'restored Apply suppresses DHCP until Clear')
        previous=e.read(base+'/journal-after.bin')
    for label in ['apply','restore']:
        base='public/'+label;raw,events,before,after=guest(e,base,manifest)
        require(e.read(base+'/journal-before.bin') == previous,'same disk into public reboot')
        actual=window(raw,'PUBLIC');require('    inet 10.0.2.42/24\n' in actual and
            re.search(r'^default via 10[.]0[.]2[.]2 dev net\d+ metric 321$',actual,re.M),'public actual manual source and route')
        exits=list(map(int,re.findall(r'status=(\d+)\n',actual)))
        require(exits == [0]*(4 if label == 'apply' else 3),'actual public CLI exit roster')
        require(default.public(raw) == 2 and default.exchanges(raw),'real public TLS and independently verified authenticated time')
        for host in ['www.baidu.com','ping.chinaz.com']:
            part=default.public_window(raw,host)
            tcp=[bytes.fromhex(f['hex']) for f in frames(part) if f['direction'] == 'TX' and
                bytes.fromhex(f['hex'])[12:14] == b'\x08\x00' and bytes.fromhex(f['hex'])[23] == 6]
            require(tcp and all(f[26:30] == bytes((10,0,2,42)) and f[36:38] == b'\x01\xbb' for f in tcp),'only real applied source/original TCP443')
        if label == 'restore': require(not dora(events),'restored Apply does not start DHCP')
        manual(after[-1][1]['/data/netd.manual'][1],1,'10.0.2.42','10.0.2.3',321)
        previous=e.read(base+'/journal-after.bin')
    disk=e.read('image/'+manifest['disk'])
    require(disk[4096*512:4096*512+74752] == previous,'final original disk equals final public journal')
    for kind in ['checksum','version','length','topology']:
        base='failures/'+kind;raw,events,before,after=guest(e,base,manifest,True,True)
        damaged=before[-1][1]['/data/netd.manual'][1]
        seed=lease.journal(e.read('nss/apply-replace/journal-after.bin'))
        require(len(before) == len(seed) == 2,'both retained failure banks')
        for (seq,records),(original_seq,original_records) in zip(before,seed):
            require(seq == original_seq and records.keys() == original_records.keys() and
                records['/data/netd.manual'][0] == original_records['/data/netd.manual'][0] == 0 and
                all(value == original_records[name] for name,value in records.items() if name != '/data/netd.manual'),
                'only manual record changes in either seeded bank')
            record=records['/data/netd.manual'][1];original=original_records['/data/netd.manual'][1]
            if kind == 'checksum': expected=original[:40]+bytes([original[40]^1])+original[41:]
            elif kind == 'length': expected=original[:191]
            else:
                expected=bytearray(original)
                if kind == 'version': expected[:8]=b'EMAN0002'
                else: expected[40:44]=bytes((127,0,0,1))
                expected[184:192]=lease.fnv(expected[:184]).to_bytes(8,'little');expected=bytes(expected)
            require(record == expected,'exact single intended failure mutation in both banks')
        if kind == 'checksum': require(lease.word(damaged,184) != lease.fnv(damaged[:184]),'actual damaged inner checksum')
        elif kind == 'version': require(damaged[:8] == b'EMAN0002' and lease.word(damaged,184) == lease.fnv(damaged[:184]),'valid checksum unknown version')
        elif kind == 'length': require(len(damaged) == 191,'actual short retained record')
        else: manual(damaged,1,'127.0.0.1','10.0.2.5',324)
        part=window(raw,'FAILURE');statuses=list(map(int,re.findall(r'status=(\d+)\n',part)))
        states=re.findall(r'NETD_SUPERVISION phase=(\w+) generation=(\d+) tick=(\d+) deadline=(\d+) restarts=(\d+) failure=(\d+)\n',raw)
        if kind == 'topology':
            require(statuses == [0,0,0,1,1] and '    inet ' not in part and 'default via ' not in part and not events,'topology fails closed before network')
            starts=[s for s in states if s[0] == 'Starting'];failed=[s for s in states if s[0] == 'Failed']
            require(len(starts) == len(failed) == 1 and starts[0][1] == failed[0][1] and failed[0][4:] == ('0','105') and
                not any(s[0] in ['Ready','Backoff'] for s in states),'original pre-Ready single launch failure, not runtime restarts')
            require('EXTERNAL_NETWORK_LIFECYCLE actors=0 sockets=0 references=0 tx=0 rx=0 dropped=0 irq=0' in raw,'silent production teardown')
        else:
            require(statuses == [65,0,0,0,0] and '    inet 10.0.2.15/24\n' in part and
                'HTTP/1.1 200 OK\n' in part and BODY.decode() in part,'corrupt desired ignored then real DHCP/NSS/HTTP')
            fresh_dhcp(events)
        copied=e.read(base+'/owned.raw')
        require(sha(copied[1048576:2097152]) == manifest['boot_volume_sha256'] and
            copied[4096*512:4096*512+74752] == e.read(base+'/journal-after.bin'),'owned disk and journal identity')


def phase_controls(e):
    record=e.load('phase-controls/controls.json');rows=record['cases']
    names={'normal','delayed-newline','adjacent-phases','missing-begin','missing-end',
        'duplicate','reversed','nested','mismatched-end','truncated-frame','split-token','legacy-unframed'}
    require(record['original_boot_reclassified'] is False and len(rows)==12 and
        {r['name'] for r in rows}==names,'complete phase refusal roster')
    accepted=refused=0
    for row in rows:
        try: actual=window(row['raw'],'A')
        except AssertionError:
            require(row['expected'] is None,'valid framed phase rejected');refused+=1
        else:
            require(row['expected'] is not None and actual==row['expected'],'invalid framed phase accepted');accepted+=1
    require((accepted,refused)==(3,9),'independently replayed phase controls')
    uart=record['uart'];commands=['first','second','third']
    require(uart['model_only'] is True and uart['commands']==commands and
        uart['positive']['uart_commands']==uart['positive']['sent']==commands and
        uart['positive']['stdout']==uart['raw'] and uart['positive']['exit_code']==33 and
        uart['removed']['sent']==commands[:2] and uart['removed']['error']=='interactive commands not consumed',
        'actual shared UART dispatch and old-gate necessity model')
    require(len(uart['negatives'])==4 and {r['name'] for r in uart['negatives']}==
        {'missing','truncated','duplicate','suffix'} and all(r['sent']==commands[:2] and
        r['error']=='interactive commands not consumed' for r in uart['negatives']),'strict UART refusal model')
    require(uart['source_sha256']==e.load('inputs.json')['tools/user_runtime/acceptance.py']['sha256'],
        'actual frozen shared UART dispatcher')
    https=record['https'];accepted=refused=0
    require(len(https)==9 and {r['name'] for r in https}=={'normal','delayed-newline','legacy',
        'missing-begin','duplicate','reversed','nested','truncated','mixed'},'complete HTTPS boundary controls')
    for row in https:
        try: actual=default.public_window(row['raw'],'www.baidu.com')
        except (AssertionError,RuntimeError):
            require(row['expected'] is None,'HTTPS valid boundary');refused+=1
        else:
            require(row['expected'] is not None and actual==row['expected'],'HTTPS invalid boundary');accepted+=1
    require((accepted,refused)==(3,6),'independent exact HTTPS boundary replay')
    for name,value in record['sources'].items():
        require(e.load('inputs.json')[name]['sha256']==value,'frozen phase reader source')


def audit(e,current=False,physical=True):
    if physical: census(e,current)
    formal=e.load('formal.json')
    require(formal['schema'] == 'elara.manual-apply-results.v1' and formal['status'] == 'results_passed' and
        formal['baseline'] == contract.BASELINE,'passed exact increment')
    require(formal['guest_boots'] == 9 and formal['regression_boots'] == 6 and formal['public_https'] == 4 and
        formal['private_http'] == 8 and formal['native_tests'] == 1434 and formal['manual_apply_ring3'] is True and
        formal['complete_category_3_4'] is False and formal['complete_network_plan'] is False and
        formal['windows_configuration_changes'] == 0,'precise unexpanded acceptance scope')
    steps={n[:-15] for n in e.files if n.endswith('-execution.json') and '/' not in n}
    require(steps == STEPS,'exact complete formal steps')
    for name in STEPS:
        row=e.load(name+'-execution.json')
        require(row['name'] == name and row['exit_code'] == 0 and row['log'] == name+'.log' and
            row['log_sha256'] == e.files[name+'.log']['sha256'],'actual completed step '+name)
    phase_controls(e);native(e);manifest=volume(e);guests(e,manifest)
    observer=e.load('traffic-controls/controls.json')
    require(observer['original_boot_reclassified'] is False and len(observer['controls']) == 8 and
        all(r['rejected'] for r in observer['controls']),'all exact UART refusal controls')
    default.regressions(e,{n:r['sha256'] for n,r in e.load('inputs.json').items()})
    return dict(rust_tests=1434,focused_tests=30,guest_boots=15,public_https=4,private_http=8,
        manual_apply_ring3=True,complete_category_3_4=False,complete_network_plan=False)


def tamper(e):
    cases=[]
    def changed(name,path,mutate):
        value=e.load(path);mutate(value);cases.append((name,{path:value}))
    changed('scope','formal.json',lambda v:v.update(complete_category_3_4=True))
    changed('identities','native/native.json',lambda v:v['identities'].pop())
    changed('clear-removal','clear-controls/controls.json',lambda v:v['controls'][1]['test'].update(exit_code=0))
    changed('kernel-clippy','image/kernel-build.json',lambda v:v['clippy'].update(exit_code=1))
    changed('kernel-features','image/kernel-build.json',lambda v:v['features'].pop())
    changed('kernel-source','image/kernel-build.json',lambda v:v['source'].__setitem__(next(iter(v['source'])),'0'*64))
    for name,base,old_text,new_text in [
        ('actual-address','nss/apply-replace','    inet 10.0.2.42/24','    inet 10.0.2.99/24'),
        ('http-body','nss/apply-replace',BODY.decode(),'REMOVED_BODY\n'),
        ('public-tls','public/apply','verify_flags=0','verify_flags=1'),
        ('pre-ready','failures/topology','phase=Failed','phase=Ready')]:
        path=base+'/boot.json';value=e.load(path);raw=value['stdout'];require(old_text in raw,'nonvacuous semantic control')
        value['stdout']=raw.replace(old_text,new_text,1)
        cases.append((name,{path:value,base+'/boot-serial.log':value['stdout'].encode('utf-8')}))
    peer=e.load('nss/apply-replace/backend.json');peer['events'].pop()
    cases.append(('peer-frame',{'nss/apply-replace/backend.json':peer}))
    base='nss/apply-replace';value=e.load(base+'/boot.json');peer=e.load(base+'/backend.json')
    part=window(value['stdout'],'DNS2')
    encoded=next(r['hex'] for r in frames(part) if r['direction'] == 'TX' and
        bytes.fromhex(r['hex'])[34:38] == b'\xcf\x08\x005')
    damaged=bytearray.fromhex(encoded);damaged[30:34]=bytes((10,0,2,3));changed_hex=damaged.hex()
    value['stdout']=value['stdout'].replace('EXTERNAL_NIC_TX hex='+encoded+'\n','EXTERNAL_NIC_TX hex='+changed_hex+'\n',1)
    index=next(i for i,r in enumerate(peer['events']) if r['direction'] == 'TX' and r['hex'] == encoded)
    peer['events'][index]['hex']=changed_hex
    cases.append(('stale-dns',{base+'/boot.json':value,base+'/boot-serial.log':value['stdout'].encode('utf-8'),base+'/backend.json':peer}))
    data=e.read('nss/restore-clear/journal-before.bin')
    cases.append(('journal',{'nss/restore-clear/journal-before.bin':data[:-1]}))
    rejected=[]
    for name,overrides in cases:
        try: audit(Evidence(e.folder,overrides),physical=False)
        except (AssertionError,KeyError,ValueError): rejected.append(name)
        else: raise AssertionError('semantic corruption accepted '+name)
    return rejected


def run(folder,roundtrip,receipt):
    folder,roundtrip,receipt=folder.resolve(),roundtrip.resolve(),receipt.resolve()
    require(folder.is_relative_to(ROOT/'target') and roundtrip.is_relative_to(ROOT/'target') and
        receipt.is_relative_to(ROOT/'docs') and not roundtrip.exists() and not receipt.exists(),'fresh bounded roundtrip and receipt')
    evidence=Evidence(folder);result=audit(evidence,current=True);refused=tamper(evidence)
    roundtrip.mkdir(parents=True);archive_path=roundtrip/'evidence.tar.gz'
    with tarfile.open(archive_path,'w:gz') as archive:
        for p in sorted(folder.rglob('*')):
            if p.is_file(): archive.add(p,arcname=p.relative_to(folder).as_posix(),recursive=False)
    imported=roundtrip/'imported';imported.mkdir();names=set()
    with tarfile.open(archive_path) as archive:
        for member in archive:
            name=PurePosixPath(member.name);target=imported.joinpath(*name.parts).resolve()
            require(member.isfile() and not member.issym() and not member.islnk() and not name.is_absolute() and
                '..' not in name.parts and target.is_relative_to(imported) and member.name not in names,'safe unique regular reimport')
            names.add(member.name);target.parent.mkdir(parents=True,exist_ok=True)
            with archive.extractfile(member) as source,target.open('xb') as destination:
                shutil.copyfileobj(source,destination,1048576)
    require(audit(Evidence(imported)) == result,'complete reimported semantic audit')
    contract.save(receipt,dict(schema='elara.manual-apply-acceptance.v1',status='milestone_passed',**result,
        formal=folder.relative_to(ROOT).as_posix(),roundtrip=roundtrip.relative_to(ROOT).as_posix(),
        archive_sha256=contract.digest(archive_path),archive_members=len(names),semantic_refusals=refused,
        windows_configuration_changes=0))
    print('MANUAL_APPLY_EVIDENCE_OK rust_tests=1434 boots=15 public_https=4 roundtrip=true complete_category_3_4=false',flush=True)


if __name__ == '__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--out-dir',type=Path,required=True)
    parser.add_argument('--roundtrip',type=Path,required=True)
    parser.add_argument('--receipt',type=Path,required=True)
    args=parser.parse_args();run(args.out_dir,args.roundtrip,args.receipt)
