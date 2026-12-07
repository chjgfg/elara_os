"""Real Ring3 necessity control: omit the production DHCP selector branch."""
from __future__ import annotations
import ast
import hashlib
import io
import json
from pathlib import Path
import re
import tarfile
import netd_renewal_fixture as fixture
import netd_renewal_wire as wire

ANCHOR='    const char *path=mode==1?"/lib/net-cli-fixed":"/lib/net-cli-dhcp";'
REPLACEMENT='    mode=1; const char *path=mode==1?"/lib/net-cli-fixed":"/lib/net-cli-dhcp";'


def disk_layout(acceptance):
    """Lock the existing kernel's three bounded disk windows and reboot writes."""
    sources={
        'src/user_runtime/baremetal/main.rs':(
            'type Processes = Runtime<Swapping<paging::Paging, BootDisk, 16>, 32768, 128, 2048, 8>;',
            'let backend = Swapping::new(paging, SwapStore::new(open_disk(), 16).unwrap());',
            'BootArchive::mount_writable(open_disk(), 2048, 2048, 4096)'),
        'src/memory/swap.rs':(
            '.checked_add((S as u64).checked_mul(9).ok_or(BackendError::Capacity)?)',
            'let sector = self.first + slot as u64 * 9;',
            'h[..8].copy_from_slice(b"ELSWAP01");',
            '[self.id, slot as u64, generation, hash]',
            'h[40..48].copy_from_slice(&hash.to_le_bytes());'),
        'src/user_runtime/journal.rs':(
            'const FILES: usize = 8;', 'pub const FILE_BYTES: usize = 4096;',
            'const RECORD: usize = 512 + FILE_BYTES;',
            'const BYTES: usize = RECORD * FILES;',
            'const BANK: u64 = 1 + BYTES as u64 / 512;',
            'pub const DATA_SECTORS: u64 = BANK * 2;',
            'const MAGIC: &[u8; 8] = b"ELARAD04";',
            'let sequence = self.sequence.checked_add(1).ok_or(Errno::Io)?;',
            'let bank = 1 - self.bank;',
            'if prior == size {\n            return Ok(());\n        }',
            'self.commit(disk, next)?;\n        Ok(data.len())',
            'pub fn sync(&mut self, disk: &mut impl SectorDevice) -> Result<(), Errno> {\n        self.live()?;\n        self.cost.flushes += 1;\n        if disk.flush().is_err() {',
            'next[at + 16 + to.len()..at + 16 + n].copy_from_slice(suffix);\n            }\n        }\n        self.commit(disk, next)'),
        'src/user_runtime/archive.rs':(
            'Ok(_) if o.0 & super::OPEN_EXCLUSIVE != 0 => return Err(Errno::Exists),',
            'if o.0 & super::OPEN_TRUNCATE != 0 {',
            'data.truncate(&mut self.disk, index, 0)?;',
            'let n = data.write_file(&mut self.disk, d.entry - 32, position, bytes)?;'),
        'src/user_runtime/apps/sdk.c':(
            r'trace("DATA_RETAINED\n");',
            'fd=open_retry("/data/scratch",EL_READ|EL_WRITE|EL_CREATE|EL_TRUNCATE);',
            'el_write_wait((el_u64)fd,"abcdef",6)',
            'el_truncate((el_u64)fd,3)'),
        'src/user_runtime/sdk/runtime.c':(
            'el_u64 n=size-done;if(n>256)n=256;',
            'el_i64 r=el_write_wait(h,bytes+done,n);'),
        'src/user_runtime/syscall.rs':(
            'IoAdmission::Wait { .. } => return SysResult::Error(Errno::Again),',
            'io.write(h.object, &buffer[..count])'),
        'src/user_runtime/apps/shell_pipeline.c':(
            'EL_WRITE|EL_CREATE|(append?EL_APPEND:EL_TRUNCATE)',
            'el_write_all((el_u64)fd,value,size)',
            r'el_write_all((el_u64)fd,"\n",1)',
            r'say(a[i]);}say("\n");'),
    }
    identities={}
    for name,anchors in sources.items():
        path=acceptance.ROOT/name;text=path.read_text(encoding='utf-8')
        acceptance.require(all(text.count(anchor)==1 for anchor in anchors),
                           'original bounded disk layout and write-path source: '+name)
        identities[name]=acceptance.sha(path)
    writes=[('put /data/shell "hello data"',3),('append /data/shell again',2),
            ('echo redirect-ok>/data/redirect',3),('echo append-ok>>/data/redirect',2),
            ('mkdir /data/work',1),('echo nested-ok>value',3),
            ('mv work moved',1),('rm moved/value',1),('rmdir moved',1)]
    # Parse the original list construction without executing completion.py's mkdir.
    commands=[]
    for name,target in [('tools/user_runtime/acceptance.py','UART_COMMANDS'),
                        ('tools/user_runtime/completion.py','a.UART_COMMANDS')]:
        path=acceptance.ROOT/name;text=path.read_text(encoding='utf-8')
        nodes=[node.value for node in ast.parse(text).body if isinstance(node,ast.Assign)
               and len(node.targets)==1 and ast.unparse(node.targets[0])==target]
        acceptance.require(len(nodes)==1,'one original static UART command list: '+name)
        node=nodes[0]
        if commands:
            acceptance.require(isinstance(node,ast.BinOp) and isinstance(node.op,ast.Add)
                and ast.unparse(node.left)=='a.UART_COMMANDS[:-1]',
                'original completion appends to original commands except final exec')
            commands=commands[:-1]+ast.literal_eval(node.right)
        else:commands=ast.literal_eval(node)
        identities[name]=acceptance.sha(path)
    acceptance.require(len(commands)==33,'all original Shell commands retained')
    acceptance.require([commands[i] for i in (3,4,9,10,12,15,19,21,22)]==
                       [name for name,_ in writes],
                       'original persistent Shell commands determine exact reboot commits')
    return dict(sources=identities,swap_sectors=[16,160],archive_sectors=[2048,4096],
                journal_sectors=[4096,4242],journal_bank_sectors=73,
                sdk_scratch_commits=3,shell_commits=dict(writes),
                reboot_commits=3+sum(count for _,count in writes))


def fnv(data):
    value=0xcbf29ce484222325
    for byte in data:value=((value^byte)*0x100000001b3)&0xffffffffffffffff
    return value


def word(data,at):
    return int.from_bytes(data[at:at+8],'little')


def journal_state(payload,acceptance):
    records={}
    for i in range(8):
        record=payload[i*4608:(i+1)*4608];n=word(record,0);size=word(record,8)
        if not n:
            acceptance.require(not any(record),'original empty journal record is zero')
            continue
        acceptance.require(7<=n<256 and size<=4096 and record[511] in (0,1) and
            not any(record[16+n:511]) and not any(record[512+size:]) and
            (not record[511] or not size),'original complete bounded journal record')
        path=record[16:16+n].decode('utf-8')
        acceptance.require(path not in records,'original distinct journal paths')
        records[path]=(bool(record[511]),record[512:512+size])
    return records


def disk_guard(original,changed,acceptance):
    """Validate postboot writes without treating source-defined swap as immutable."""
    require=acceptance.require;layout=disk_layout(acceptance)
    require(len(original)==len(changed)==16*1024*1024,'original exact disk length')
    windows=[(a*512,b*512) for a,b in
             (layout['swap_sectors'],layout['archive_sectors'],layout['journal_sectors'])]
    position=0
    for first,last in windows:
        require(original[position:first]==changed[position:first],
                'all bytes outside original swap archive journal windows unchanged')
        position=last
    require(original[position:]==changed[position:],
            'all bytes outside original swap archive journal windows unchanged')
    generations=[];sequences=[]
    retained={'/data/reboot':(False,b'durable-ring3\0'),
              '/data/scratch':(False,b'abc'),
              '/data/shell':(False,b'hello data\nagain\n'),
              '/data/redirect':(False,b'redirect-ok\nappend-ok\n')}
    for index,data in enumerate((original,changed)):
        stores=[];live=[]
        for slot in range(16):
            at=(layout['swap_sectors'][0]+slot*9)*512
            header=data[at:at+512];page=data[at+512:at+9*512]
            require(header[:8]==b'ELSWAP01' and word(header,8)>0 and
                    word(header,16)==slot and word(header,24)>0 and
                    not any(header[48:]),'original valid complete swap slot header')
            require(word(header,40)==fnv(header[:40]),'original swap header checksum')
            require(word(header,32)==fnv(page),'original swap page checksum')
            stores.append(word(header,8));live.append(word(header,24))
        require(len(set(stores))==1 and len(set(live))==16,
                'one actual swap store and distinct live slot generations')
        generations.append(live);banks=[]
        for bank in range(2):
            at=(layout['journal_sectors'][0]+bank*layout['journal_bank_sectors'])*512
            header=data[at:at+512];payload=data[at+512:at+73*512]
            require(header[:8]==b'ELARAD04' and word(header,8)>0 and
                    not any(header[32:]),'original valid complete journal bank header')
            require(word(header,24)==fnv(header[:24]) and
                    word(header,16)==fnv(payload),'original journal checksums')
            banks.append(word(header,8))
            if index==1:
                require(payload==original[at+512:at+73*512],
                        'original journal payload unchanged in each bank')
            expected=dict(retained)
            if bank==0:expected['/data/moved']=(True,b'')
            require(journal_state(payload,acceptance)==expected,
                    'original exact retained SDK and Shell state determines reboot commits')
        require(banks[1]==banks[0]+1 and banks[0]%2==1,
                'original alternating consecutive journal bank sequence')
        sequences.append(banks)
    require(sequences[1]==[n+layout['reboot_commits'] for n in sequences[0]],
            'exact original SDK and Shell reboot journal sequence advance')
    return dict(layout=layout,swap_slot_generations=generations,
                journal_sequences=sequences)


def disk_controls(original,changed,acceptance):
    """All corruptions stay in memory and must reach their exact owning gate."""
    derived=disk_guard(original,changed,acceptance);cases=[]
    outside='all bytes outside original swap archive journal windows unchanged'
    for name,offset,tag in [('prefix-outside-window',0,outside),
        ('swap-page',17*512,'original swap page checksum'),
        ('swap-header',16*512+40,'original swap header checksum'),
        ('suffix-outside-window',len(changed)-1,outside)]:
        data=bytearray(changed);data[offset]^=1;cases.append((name,data,tag))
    start=4096*512
    data=bytearray(changed);data[start+512+520]^=1
    data[start+16:start+24]=fnv(data[start+512:start+73*512]).to_bytes(8,'little')
    data[start+24:start+32]=fnv(data[start:start+24]).to_bytes(8,'little')
    cases.append(('journal-payload-with-valid-checksums',data,
                  'original journal payload unchanged in each bank'))
    for name,sequences in [('journal-forged-forward',[n+2 for n in derived['journal_sequences'][1]]),
                           ('journal-backward',[n-2 for n in derived['journal_sequences'][0]])]:
        data=bytearray(changed)
        for bank,sequence in enumerate(sequences):
            at=(4096+bank*73)*512;data[at+8:at+16]=sequence.to_bytes(8,'little')
            data[at+24:at+32]=fnv(data[at:at+24]).to_bytes(8,'little')
        cases.append((name,data,'exact original SDK and Shell reboot journal sequence advance'))
    rejected=[]
    for name,data,tag in cases:
        try:disk_guard(original,data,acceptance)
        except AssertionError as error:
            acceptance.require(str(error)==tag,'disk mutation reaches exact owning gate: '+name)
            rejected.append(name)
        else:raise AssertionError('accepted corrupt actual postboot disk: '+name)
    return dict(derived=derived,rejected=rejected)


def image(path):
    data=path.read_bytes()
    with tarfile.open(fileobj=io.BytesIO(data[1024*1024:2*1024*1024]),mode='r:') as archive:
        members=archive.getmembers()
        values={m.name:(m.mode,m.type,m.linkname,archive.extractfile(m).read() if m.isfile() else b'') for m in members}
    return data,values,len(members)


def verify(value,acceptance,normal):
    require=acceptance.require;config=acceptance.renewal.config
    require(value['schema']=='elara.dhcp-shell-nss-necessity.v1' and value['host_network_configuration_changes'] is False and value['public_network_connections']==0,'exact private necessity scope')
    require(value['candidate']['original']=='src/user_runtime/apps/net_cli/dispatch.c','counterexample changes only real public dispatcher source')
    candidate=acceptance.artifact(value['candidate']['path']);production=acceptance.ROOT/value['candidate']['original']
    source=production.read_text(encoding='utf-8')
    require(source.count(ANCHOR)==1 and acceptance.sha(production)==value['candidate']['original_sha256'],'one frozen real dispatcher selector')
    require(candidate.read_text(encoding='utf-8')==source.replace(ANCHOR,REPLACEMENT,1) and acceptance.sha(candidate)==value['candidate']['sha256'],'only DHCP selector branch omitted in candidate')
    elf=acceptance.artifact(value['elf']['path'])
    require(acceptance.sha(elf)==value['elf']['sha256'] and config.elf.elf_audit(elf.read_bytes())==value['elf']['audit'] and elf.stat().st_size<=16384,'actual compiled control ELF within unchanged loader limit')
    require(value['build']['exit_code']==0,'mechanism counterexample compiles successfully')
    acceptance.execution_root(value['execution_root'])
    require(value['cache_environment']==acceptance.cache_environment(acceptance.build_cache.CACHE_ROOT),'control build uses the same existing D-drive Zig cache')
    command=value['build']['command'];sdk=acceptance.execution_path(value['execution_root'],'src/user_runtime/sdk')
    original_source=acceptance.execution_path(value['execution_root'],value['candidate']['original'])
    expected=[*config.compiler_memory.flags(Path(command[0])),'-I',original_source.parent,sdk/'start.S',sdk/'runtime.c',sdk/'threads.c',sdk/'thread.S',original_source.parent/'arguments.c',acceptance.execution_path(value['execution_root'],value['candidate']['path']),'-o',acceptance.execution_path(value['execution_root'],value['elf']['path'])]
    require(command==list(map(str,expected)),'actual control compile uses only original flags, SDK and one dispatcher variant')
    control_disk=acceptance.artifact(value['volume']['disk']);normal_disk=acceptance.artifact(normal['disk'])
    changed,entries,count=image(control_disk);original,prior,prior_count=image(normal_disk)
    require(value['built_not_installed']==acceptance.BUILT_NOT_INSTALLED and
            value['volume']['archive_capacity']==acceptance.archive_preflight(changed[1024*1024:2*1024*1024]),
            'selector control independently retains original archive capacity and installation scope')
    require(count==len(entries)==prior_count==len(prior) and set(entries)==set(prior),'identical archive entry identities in control')
    disk_evidence=disk_controls(original,changed,acceptance)
    require([name for name in entries if entries[name]!=prior[name]]==['bin/getent'] and entries['bin/getent']==(0o111,tarfile.REGTYPE,'',elf.read_bytes()),'only production dispatcher bytes replaced; all helpers and configuration intact')
    length=value['volume']['bytes'];require(type(length) is int and 0<length<=1024*1024,'bounded control boot archive')
    require(changed[1024*1024+length:2*1024*1024]==bytes(1024*1024-length),
            'original zero archive padding retained')
    require(hashlib.sha256(changed[1024*1024:1024*1024+length]).hexdigest()==value['volume']['sha256'],'exact executed control volume')
    prepared=bytearray(original);prepared[1024*1024:2*1024*1024]=changed[1024*1024:1024*1024+length]+bytes(1024*1024-length)
    require(hashlib.sha256(prepared).hexdigest()==value['identity']['boot_disk_sha256'],'reconstructed exact initial control disk; original writable persistence may change during boot')
    expected=bytearray(512);expected[:4],expected[252]=b'ELAR',73
    require(changed[-512:]==original[-512:]==expected,'original async block tail unchanged in both disks')
    run=value['run'];out=run['stdout'];acceptance.kernel_guard(run)
    require(value['identity']==dict(scenario='dhcp-selector-omitted',source_sha256=value['source']['sha256'],kernel_sha256=value['kernel']['sha256'],candidate_elf_sha256=value['elf']['sha256'],boot_disk_sha256=hashlib.sha256(prepared).hexdigest()),'control raw identity independently derived from actual source, images and initial disk')
    require(not value['fixture_errors'],'counterexample private fixture has no errors')
    require(out.count('DHCP_SHELL_NSS_ERROR code=209 tick=')==1 and 'DHCP_SHELL_NSS_ACCEPTANCE_OK' not in out,'real initial getent fails with DHCP selection omitted')
    require(re.search(r'DHCP_SHELL_NSS_END phase=initial status=1 child=[0-9]+\n',out) and 'DHCP_SHELL_NSS_BEGIN phase=recovered' not in out,'actual child failure prevents false recovery')
    require('net: dns error=10\n' in out and 'net: exec error=' not in out,'real fixed helper fails unreadable resolver configuration with typed permission error')
    section=out.split('DHCP_SHELL_NSS_LIFETIME_BEGIN\n',1)[-1].split('DHCP_SHELL_NSS_LIFETIME_END\n',1)[0]
    require(re.search(r'\nshell>\n209\n',section),'Shell reports actual failing coordinator status')
    frames=list(wire.FRAME.finditer(out))
    require(len(frames)==out.count('EXTERNAL_NIC_TX hex=')+out.count('EXTERNAL_NIC_RX hex='),'complete control UART NIC records')
    for direction in ('TX','RX'):
        require([m[2] for m in frames if m[1]==direction]==[v['hex'] for v in value['backend_events'] if v['direction']==direction],'exact independent control wire: '+direction)
    messages=[]
    for match in frames:
        packet=wire.packet(bytes.fromhex(match[2]))
        if packet is None:continue
        require((packet['first'],packet['second']) in ((68,67),(67,68)),'control emits zero DNS packets despite live DHCP lease')
        messages.append((match[1],wire.dhcp(packet['payload'],match[1])['kind']))
    require(messages[:4]==[('TX',1),('RX',2),('TX',3),('RX',5)] and 'DHCP_SHELL_NSS_INITIAL generation=' in out,'control obtains real initial DHCP publication before failing lookup')
    raw=acceptance.artifact(value['raw_observation']['path']);require(acceptance.sha(raw)==value['raw_observation']['sha256'],'immutable actual control capture')
    config.observation_guard(json.loads(raw.read_text(encoding='utf-8')),run,value['identity'])
    acceptance.renewal.command_guard(run['command'][:-2],acceptance.execution_path(value['execution_root'],value['kernel']['path']),Path(run['command'][0]),value['port'],acceptance.execution_path(value['execution_root'],value['volume']['disk']))
    require(run['uart_commands']==acceptance.commands('t1')+value['original_uart_commands'],'same actual coordinator and original Shell commands')
    return dict(application_exit=209,kernel_exit=33,dns_datagrams=0,dhcp_selector_required=True,
                disk=disk_evidence)


def compile_control(args,app,destination,acceptance):
    config=acceptance.renewal.config;root=acceptance.ROOT;require=acceptance.require
    production=root/'src/user_runtime/apps/net_cli/dispatch.c';text=production.read_text(encoding='utf-8')
    require(text.count(ANCHOR)==1,'single real dispatcher selection anchor')
    candidate=destination/'dispatch.c';candidate.write_text(text.replace(ANCHOR,REPLACEMENT,1),encoding='utf-8',newline=chr(10))
    sdk=root/'src/user_runtime/sdk';elf=destination/'getent-fixed-only'
    compile_result=app.capture([*config.compiler_memory.flags(args.zig),'-I',production.parent,sdk/'start.S',sdk/'runtime.c',sdk/'threads.c',sdk/'thread.S',production.parent/'arguments.c',candidate,'-o',elf])
    audit=config.elf.elf_audit(elf.read_bytes())
    require(elf.stat().st_size<=16384,'original unchanged control ELF loader bound')
    return production,candidate,elf,compile_result,audit


def run(args,app,kernel,output,original,source,apps,build,acceptance):
    config=acceptance.renewal.config;root=acceptance.ROOT;require=acceptance.require
    destination=args.output_dir/'necessity-control';destination.mkdir()
    production,candidate,elf,compile_result,audit=compile_control(args,app,destination,acceptance)
    normal_disk=output/'unified-irq.raw';data,_,_=image(normal_disk);data=bytearray(data);stream=io.BytesIO();found=0
    with tarfile.open(fileobj=stream,mode='w',format=tarfile.USTAR_FORMAT) as archive:
        with tarfile.open(fileobj=io.BytesIO(data[1024*1024:2*1024*1024]),mode='r:') as prior:
            for member in prior.getmembers():
                payload=prior.extractfile(member).read() if member.isfile() else None
                if member.name=='bin/getent':found+=1;payload=elf.read_bytes();member.size=len(payload)
                archive.addfile(member,io.BytesIO(payload) if payload is not None else None)
    volume=stream.getvalue();require(found==1 and len(volume)<=1024*1024,'single bounded dispatcher replacement')
    capacity=acceptance.archive_preflight(volume)
    data[1024*1024:2*1024*1024]=volume+bytes(1024*1024-len(volume));disk=destination/'unified.raw';disk.write_bytes(data)
    app.UART_COMMANDS=acceptance.commands('t1')+original
    with fixture.Fixture('t1') as server:
        command=config.vm_command(app,kernel,disk);command[command.index('-netdev')+1]='socket,id=external,connect=127.0.0.1:'+str(server.port)
        acceptance.renewal.command_guard(list(map(str,command)),kernel,args.qemu,server.port,disk)
        identity=dict(scenario='dhcp-selector-omitted',source_sha256=source['sha256'],kernel_sha256=acceptance.sha(kernel),candidate_elf_sha256=acceptance.sha(elf),boot_disk_sha256=acceptance.sha(disk))
        raw=destination/'raw.json';observed=config.capture(app,command,raw,identity)
    value=dict(schema='elara.dhcp-shell-nss-necessity.v1',source=source,apps=apps,kernel=build['artifact'],identity=identity,run=observed,port=server.port,backend_events=server.events,fixture_errors=server.errors,peer_closed=server.peer_closed,execution_root=str(root.resolve()),cache_environment=acceptance.cache_environment(args.cache_root),
               raw_observation=dict(path=raw.relative_to(root).as_posix(),sha256=acceptance.sha(raw)),candidate=dict(path=candidate.relative_to(root).as_posix(),sha256=acceptance.sha(candidate),original=production.relative_to(root).as_posix(),original_sha256=acceptance.sha(production)),
               elf=dict(path=elf.relative_to(root).as_posix(),sha256=acceptance.sha(elf),audit=audit),volume=dict(bytes=len(volume),sha256=hashlib.sha256(volume).hexdigest(),disk=disk.relative_to(root).as_posix(),archive_capacity=capacity),built_not_installed=list(acceptance.BUILT_NOT_INSTALLED),build=compile_result,original_uart_commands=original,host_network_configuration_changes=False,public_network_connections=0)
    path=destination/'observation.json';acceptance.save(path,value)
    derived=verify(value,acceptance,dict(disk=normal_disk.relative_to(root).as_posix()))
    require(config.u.snapshot()==source,'control leaves production source unchanged')
    print('DHCP_SHELL_NSS_NECESSITY_OK app_exit=209 guest_exit=33 dns_datagrams=0',flush=True)
    return dict(path=path.relative_to(root).as_posix(),sha256=acceptance.sha(path),derived=derived)


def replay(receipt,acceptance):
    item=receipt['necessity'];path=acceptance.artifact(item['path'])
    acceptance.require(acceptance.sha(path)==item['sha256'],'immutable necessity evidence')
    value=json.loads(path.read_text(encoding='utf-8'))
    acceptance.require(value['source']==receipt['source'] and value['apps']==receipt['apps'] and value['kernel']==receipt['build']['artifact'] and value['original_uart_commands']==receipt['original_uart_commands'] and value['execution_root']==receipt['execution_root'] and value['cache_environment']==receipt['cache_environment'],'same source, historical execution root, cache environment, complete helper chain and original Shell commands in negative boot')
    group=json.loads(acceptance.artifact(receipt['groups'][0]['observation']['path']).read_text(encoding='utf-8'))
    acceptance.require(verify(value,acceptance,group['volume'])==item['derived'],'independent necessity replay')


def profile_wire_controls(out,events,rows,acceptance,execution_profile='lease'):
    """Reject unrelated failures instead of accepting any failing curl."""
    oracle=acceptance.wire.verify;require=acceptance.require
    oracle(out,'t1',events,rows,True,execution_profile=execution_profile)
    cases={
        'io-is-not-permission':out.replace('net: http error=10\n',
                                         'net: http error=8\n',1),
        'exec-is-not-http':out.replace('net: http error=10\n',
                                      'net: exec error=10\n',1),
        'missing-real-curl':out.replace('DHCP_SHELL_NSS_BEGIN phase=http',
                                       'MISSING_CURL_BEGIN phase=http',1),
        'wrong-child-status':out.replace('phase=http status=1 ',
                                         'phase=http status=2 ',1),
        'unrelated-coordinator':out.replace('ERROR code=217 tick=',
                                            'ERROR code=209 tick=',1),
    }
    tags={
        'io-is-not-permission':'real overbroad HTTP profile returns only typed Permission',
        'exec-is-not-http':'real overbroad HTTP profile returns only typed Permission',
        'missing-real-curl':'actual getent execution at every required lease phase',
        'wrong-child-status':'actual getent status tracks applied publication availability',
        'unrelated-coordinator':'wide HTTP profile fails only at the actual curl coordinator gate',
    }
    rejected=[]
    for name,changed in cases.items():
        require(changed!=out,'actual narrow-profile evidence mutation: '+name)
        try:oracle(changed,'t1',events,rows,True,execution_profile=execution_profile)
        except AssertionError as error:
            require(str(error)==tags[name],'profile mutation reaches exact owning gate: '+name)
            rejected.append(name)
        else:raise AssertionError('accepted unrelated HTTP profile failure: '+name)
    try:oracle(out,'t1',events,[dict(sent=False)],True,execution_profile=execution_profile)
    except AssertionError as error:
        require(str(error)=='overbroad HTTP profile emits zero TCP and no HTTP exchange',
                'HTTP exchange mutation reaches exact no-TCP/no-HTTP gate')
        rejected.append('fabricated-http-exchange')
    else:raise AssertionError('accepted HTTP exchange for rejected profile')
    return rejected


def profile_verify(value,acceptance,normal):
    """Replay one real boot with only the trusted port interval widened."""
    require=acceptance.require;config=acceptance.renewal.config
    execution_profile=value.get('execution_profile','lease')
    execution_fields=acceptance.execution_fields(execution_profile)
    require(value['schema']=='elara.dhcp-shell-nss-http-profile.v1' and
            value['host_network_configuration_changes'] is False and
            value['public_network_connections']==0,'exact private HTTP profile control scope')
    production=acceptance.ROOT/'src/user_runtime/apps/net_http/mod.c'
    require(value['source_file']==dict(path=production.relative_to(
        acceptance.ROOT).as_posix(),sha256=acceptance.sha(production)),
        'control compiles unchanged real production HTTP worker source')
    require(value['profile']==acceptance.tcp_port_profile.profile() and
            value['omitted_profile']==acceptance.tcp_port_profile.dhcp_profile(),
            'only original trusted narrow interval replaced by original wide interval')
    root=acceptance.execution_root(value['execution_root'])
    elf=acceptance.artifact(value['elf']['path']);build=value['build']
    require(acceptance.sha(elf)==value['elf']['sha256'] and
            config.elf.elf_audit(elf.read_bytes())==value['elf']['audit'] and
            elf.stat().st_size<=16384,'strict audited control ELF retains original loader bound')
    require(build['exit_code']==0 and build['command']==acceptance.http_command(
        Path(build['command'][0]),root,root/value['elf']['path'],
        value['profile'],True),
        'strict actual profile control build preserves executable identity and every non-port flag')
    require(value['cache_environment']==acceptance.cache_environment(
        acceptance.build_cache.CACHE_ROOT),'profile control uses same existing D-drive native cache')
    changed,entries,count=image(acceptance.artifact(value['volume']['disk']))
    require(value['built_not_installed']==acceptance.BUILT_NOT_INSTALLED and
            value['volume']['archive_capacity']==acceptance.archive_preflight(changed[1024*1024:2*1024*1024]),
            'profile control independently retains original archive capacity and installation scope')
    original,prior,prior_count=image(acceptance.artifact(normal['disk']))
    require(count==len(entries)==prior_count==len(prior) and
            set(entries)==set(prior),'profile control preserves every archive entry identity')
    require([name for name in entries if entries[name]!=prior[name]]==
            ['lib/net-http-dhcp'] and entries['lib/net-http-dhcp']==
            (0o111,tarfile.REGTYPE,'',elf.read_bytes()),
            'only trusted DHCP HTTP worker bytes replaced; dispatcher helpers and configuration unchanged')
    disk_evidence=disk_controls(original,changed,acceptance)
    length=value['volume']['bytes']
    require(type(length) is int and 0<length<=1024*1024 and
            hashlib.sha256(changed[1024*1024:1024*1024+length]).hexdigest()==
            value['volume']['sha256'],'exact bounded executed profile-control volume')
    require(changed[1024*1024+length:2*1024*1024]==bytes(1024*1024-length),
            'original zero archive padding retained')
    prepared=bytearray(original)
    prepared[1024*1024:2*1024*1024]=changed[1024*1024:1024*1024+length]+bytes(1024*1024-length)
    expected=bytearray(512);expected[:4],expected[252]=b'ELAR',73
    require(changed[-512:]==original[-512:]==expected,
            'profile control retains original async block fixture')
    require(value['identity']==dict(scenario='dhcp-http-profile-omitted',
        source_sha256=value['source']['sha256'],kernel_sha256=value['kernel']['sha256'],
        candidate_elf_sha256=value['elf']['sha256'],
        boot_disk_sha256=hashlib.sha256(prepared).hexdigest(),**execution_fields),
        'actual profile-control identity independently reconstructed')
    run=value['run'];out=run['stdout'];acceptance.kernel_guard(run)
    require(not value['fixture_errors'],'profile control private fixture has no errors')
    section=out.split('DHCP_SHELL_NSS_LIFETIME_BEGIN\n',1)[-1].split(
        'DHCP_SHELL_NSS_LIFETIME_END\n',1)[0]
    require(re.search(r'\nshell>\n217\n',section),
            'Shell reports actual curl-failing coordinator status 217')
    derived=acceptance.wire.verify(out,'t1',value['backend_events'],
                                    value['http_rows'],True,execution_profile=execution_profile)
    require(value['wire_controls']==profile_wire_controls(out,
        value['backend_events'],value['http_rows'],acceptance,execution_profile),
        'independent exact HTTP profile failure controls replay')
    raw=acceptance.artifact(value['raw_observation']['path'])
    require(acceptance.sha(raw)==value['raw_observation']['sha256'],
            'immutable complete actual HTTP profile boot capture')
    raw_value=json.loads(raw.read_text(encoding='utf-8'))
    config.observation_guard(raw_value,run,value['identity'])
    require(value['observation_controls']==config.observation_controls(
        raw_value,run,value['identity']),'profile control raw capture controls replay')
    acceptance.renewal.command_guard(run['command'][:-2],
        root/value['kernel']['path'],Path(run['command'][0]),value['port'],
        root/value['volume']['disk'])
    require(run['uart_commands']==acceptance.commands('t1')+
            value['original_uart_commands'],'original real coordinator and Shell commands preserved')
    return dict(application_exit=217,kernel_exit=33,dns_queries=derived['dns_queries'],
        tcp_frames=0,http_requests=0,permission_error=10,
        narrow_http_profile_required=True,disk=disk_evidence)


def profile_run(args,app,kernel,output,original,source,apps,build,acceptance):
    """Strictly build the one-profile variant and run it on the original kernel."""
    config=acceptance.renewal.config;root=acceptance.ROOT
    execution_profile=getattr(args,'execution_profile','lease')
    execution_fields=acceptance.execution_fields(execution_profile)
    destination=args.output_dir/'http-profile-control';destination.mkdir()
    profile=acceptance.tcp_port_profile.profile()
    elf=destination/'net-http-wide-profile'
    built=app.capture(acceptance.http_command(args.zig,root,elf,profile,True))
    audit=config.elf.elf_audit(elf.read_bytes())
    acceptance.require(elf.stat().st_size<=16384,'unchanged profile control ELF limit')
    normal=output/'unified-irq.raw';data,_,_=image(normal)
    data=bytearray(data);stream=io.BytesIO();found=0
    with tarfile.open(fileobj=stream,mode='w',format=tarfile.USTAR_FORMAT) as archive:
        with tarfile.open(fileobj=io.BytesIO(data[1024*1024:2*1024*1024]),mode='r:') as prior:
            for member in prior.getmembers():
                payload=prior.extractfile(member).read() if member.isfile() else None
                if member.name=='lib/net-http-dhcp':
                    found+=1;payload=elf.read_bytes();member.size=len(payload)
                archive.addfile(member,io.BytesIO(payload) if payload is not None else None)
    volume=stream.getvalue()
    acceptance.require(found==1 and len(volume)<=1024*1024,
                       'one bounded trusted HTTP profile image replacement')
    capacity=acceptance.archive_preflight(volume)
    data[1024*1024:2*1024*1024]=volume+bytes(1024*1024-len(volume))
    disk=destination/'unified.raw';disk.write_bytes(data)
    app.UART_COMMANDS=acceptance.commands('t1')+original
    with acceptance.fixture.Server('t1') as server:
        command=config.vm_command(app,kernel,disk)
        command[command.index('-netdev')+1]='socket,id=external,connect=127.0.0.1:'+str(server.port)
        acceptance.renewal.command_guard(list(map(str,command)),kernel,args.qemu,server.port,disk)
        identity=dict(scenario='dhcp-http-profile-omitted',source_sha256=source['sha256'],
            kernel_sha256=acceptance.sha(kernel),candidate_elf_sha256=acceptance.sha(elf),
            boot_disk_sha256=acceptance.sha(disk),**execution_fields)
        raw=destination/'raw.json';run=config.capture(app,command,raw,identity)
    production=root/'src/user_runtime/apps/net_http/mod.c'
    raw_value=json.loads(raw.read_text(encoding='utf-8'))
    value=dict(schema='elara.dhcp-shell-nss-http-profile.v1',source=source,**execution_fields,
        apps=apps,kernel=build['artifact'],identity=identity,run=run,port=server.port,
        backend_events=server.events,http_rows=server.rows,fixture_errors=server.errors,
        peer_closed=server.peer_closed,execution_root=str(root.resolve()),
        cache_environment=acceptance.cache_environment(args.cache_root),
        raw_observation=dict(path=raw.relative_to(root).as_posix(),sha256=acceptance.sha(raw)),
        source_file=dict(path=production.relative_to(root).as_posix(),sha256=acceptance.sha(production)),
        elf=dict(path=elf.relative_to(root).as_posix(),sha256=acceptance.sha(elf),audit=audit),
        volume=dict(bytes=len(volume),sha256=hashlib.sha256(volume).hexdigest(),
                    disk=disk.relative_to(root).as_posix(),archive_capacity=capacity),
        built_not_installed=list(acceptance.BUILT_NOT_INSTALLED),build=built,profile=profile,
        omitted_profile=acceptance.tcp_port_profile.dhcp_profile(),
        original_uart_commands=original,host_network_configuration_changes=False,
        public_network_connections=0)
    path=destination/'observation.json'
    try:
        value['wire_controls']=profile_wire_controls(run['stdout'],server.events,
                                                     server.rows,acceptance,execution_profile)
        value['observation_controls']=config.observation_controls(raw_value,run,identity)
    finally:
        acceptance.save(path,value)
    derived=profile_verify(value,acceptance,dict(disk=normal.relative_to(root).as_posix()))
    acceptance.require(config.u.snapshot()==source,'profile control production source frozen')
    print('DHCP_SHELL_NSS_HTTP_PROFILE_NECESSITY_OK app_exit=217 guest_exit=33 dns_queries=3 tcp_frames=0',flush=True)
    return dict(path=path.relative_to(root).as_posix(),sha256=acceptance.sha(path),derived=derived)


def profile_replay(receipt,acceptance):
    """Read-only replay binds the sixth boot to the same production batch."""
    item=receipt['http_profile_necessity'];path=acceptance.artifact(item['path'])
    acceptance.require(acceptance.sha(path)==item['sha256'],'immutable profile-control evidence')
    value=json.loads(path.read_text(encoding='utf-8'))
    acceptance.require(value.get('execution_profile','lease')==receipt.get('execution_profile','lease'),
        'same explicit coordinator execution profile in HTTP profile control')
    acceptance.require(value['source']==receipt['source'] and
        value['apps']==receipt['apps'] and value['kernel']==receipt['build']['artifact'] and
        value['original_uart_commands']==receipt['original_uart_commands'] and
        value['execution_root']==receipt['execution_root'] and
        value['cache_environment']==receipt['cache_environment'],
        'same source kernel production apps cache and original commands in profile control')
    normal=json.loads(acceptance.artifact(receipt['groups'][0]['observation']['path']).read_text(encoding='utf-8'))
    acceptance.require(profile_verify(value,acceptance,normal['volume'])==item['derived'],
                       'independent narrow HTTP profile necessity replay')


def stop_compile(args,app,destination,acceptance):
    """Build the exact coordinator with only its actual Stop call removed."""
    driver=acceptance.driver;root=acceptance.ROOT
    source=destination/'dhcp_shell_nss.c';exports=destination/'dhcp_shell_nss.exports';elf=destination/'dhcp_shell_nss'
    source.write_text(driver.active_stop_source(args.domain_profile,omit_stop=True),encoding='utf-8',newline=chr(10))
    exports.write_text('{ global: _start; local: *; };',encoding='ascii')
    built=app.capture(acceptance.driver_command(args.zig,root,source,exports,elf,'active-stop'))
    audit=acceptance.renewal.config.elf.elf_audit(elf.read_bytes())
    acceptance.require(built['exit_code']==0 and elf.stat().st_size<=16384,'omitted Stop strictly compiles and passes unchanged ELF bound')
    return source,exports,elf,built,audit


def stop_failure_controls(out,events,rows,acceptance,profile):
    oracle=acceptance.wire;rejected=[]
    cases=(('unrelated-business-error',out.replace('DHCP_SHELL_NSS_ERROR code=220','DHCP_SHELL_NSS_ERROR code=221',1),'omitted Stop reaches only independent enabled-status failure 220'),
           ('independent-enabled-required',out.replace('DHCP_SHELL_NSS_STOP_STATUS enabled=1','DHCP_SHELL_NSS_STOP_STATUS enabled=0',1),'omitted Stop independently observes DHCP still enabled before business failure'))
    for name,changed,tag in cases:
        acceptance.require(changed!=out,'actual omitted Stop evidence mutation '+name)
        try:oracle.verify(changed,'t1',events,rows,domain_profile=profile,execution_profile='active-stop',stop_control=True)
        except AssertionError as error:acceptance.require(str(error)==tag,'omitted Stop mutation reaches exact predicate '+name);rejected.append(name)
        else:raise AssertionError('accepted unrelated omitted Stop failure '+name)
    return rejected


def stop_verify(value,acceptance,normal):
    require=acceptance.require;config=acceptance.renewal.config;root=acceptance.execution_root(value['execution_root']);driver=acceptance.driver
    require(value['schema']=='elara.dhcp-shell-nss-user-stop-necessity.v1' and value['execution_profile']=='active-stop' and value['host_network_configuration_changes'] is False and value['public_network_connections']==0,'exact private omitted user Stop scope')
    profile=value['domain_profile'];require(value['domain_manifest']==acceptance.wire.domain_manifest(profile),'omitted Stop binds explicit domain profile')
    candidate=acceptance.artifact(value['candidate']['path']);production=acceptance.artifact(value['candidate']['original'])
    require(acceptance.sha(production)==value['candidate']['original_sha256'] and production.read_text(encoding='utf-8')==driver.source(profile,'active-stop'),'omitted Stop freezes actual positive coordinator source')
    require(acceptance.sha(candidate)==value['candidate']['sha256'] and candidate.read_text(encoding='utf-8')==driver.active_stop_source(profile,omit_stop=True) and production.read_text(encoding='utf-8').replace(driver.STOP_CALL,driver.STOP_OMISSION,1)==candidate.read_text(encoding='utf-8'),'only actual user Stop omitted; independent DHCP status retained')
    elf=acceptance.artifact(value['elf']['path']);exports=acceptance.artifact(value['exports']['path'])
    require(acceptance.sha(elf)==value['elf']['sha256'] and config.elf.elf_audit(elf.read_bytes())==value['elf']['audit'] and elf.stat().st_size<=16384,'omitted Stop actual ELF identity audit and original loader bound')
    require(acceptance.sha(exports)==value['exports']['sha256'] and exports.read_text(encoding='ascii')=='{ global: _start; local: *; };','omitted Stop preserves original export boundary')
    require(value['build']['exit_code']==0 and value['build']['command']==acceptance.driver_command(Path(value['build']['command'][0]),root,root/value['candidate']['path'],root/value['exports']['path'],root/value['elf']['path'],'active-stop'),'omitted Stop strictly compiles exact SDK binding and DHCP sources')
    require(value['cache_environment']==acceptance.cache_environment(acceptance.build_cache.CACHE_ROOT),'omitted Stop uses same existing D-drive cache')
    changed,entries,count=image(acceptance.artifact(value['volume']['disk']));original,prior,prior_count=image(acceptance.artifact(normal['disk']))
    require(value['built_not_installed']==acceptance.BUILT_NOT_INSTALLED and value['volume']['archive_capacity']==acceptance.archive_preflight(changed[1024*1024:2*1024*1024]),'omitted Stop retains original 32-file archive gate')
    require(count==len(entries)==prior_count==len(prior) and set(entries)==set(prior) and [name for name in entries if entries[name]!=prior[name]]==['bin/dhcp_shell_nss'] and entries['bin/dhcp_shell_nss']==(0o111,tarfile.REGTYPE,'',elf.read_bytes()),'omitted Stop replaces only the existing coordinator slot')
    disk_evidence=disk_controls(original,changed,acceptance);length=value['volume']['bytes']
    require(type(length) is int and 0<length<=1024*1024 and hashlib.sha256(changed[1024*1024:1024*1024+length]).hexdigest()==value['volume']['sha256'] and changed[1024*1024+length:2*1024*1024]==bytes(1024*1024-length),'immutable bounded omission volume and zero padding')
    prepared=bytearray(original);prepared[1024*1024:2*1024*1024]=changed[1024*1024:1024*1024+length]+bytes(1024*1024-length)
    require(value['identity']==dict(scenario='dhcp-user-stop-omitted',execution_profile='active-stop',domain_profile=profile,domain_manifest=value['domain_manifest'],source_sha256=value['source']['sha256'],kernel_sha256=value['kernel']['sha256'],candidate_elf_sha256=value['elf']['sha256'],boot_disk_sha256=hashlib.sha256(prepared).hexdigest()),'omitted Stop raw identity binds source domain coordinator ELF kernel and initial disk')
    run=value['run'];out=run['stdout'];acceptance.kernel_guard(run);require(not value['fixture_errors'],'omitted Stop private fixture has no error')
    section=out.split('DHCP_SHELL_NSS_LIFETIME_BEGIN\n',1)[-1].split('DHCP_SHELL_NSS_LIFETIME_END\n',1)[0]
    require(re.search(r'\nshell>\n220\n',section),'omitted Stop Shell status is designated business failure 220')
    result=acceptance.wire.verify(out,'t1',value['backend_events'],value['http_rows'],domain_profile=profile,execution_profile='active-stop',stop_control=True)
    require(value['wire_controls']==stop_failure_controls(out,value['backend_events'],value['http_rows'],acceptance,profile),'omitted Stop exact business failure controls replay')
    raw=acceptance.artifact(value['raw_observation']['path']);require(acceptance.sha(raw)==value['raw_observation']['sha256'],'immutable omitted Stop raw observation')
    raw_value=json.loads(raw.read_text(encoding='utf-8'));config.observation_guard(raw_value,run,value['identity'])
    require(value['observation_controls']==config.observation_controls(raw_value,run,value['identity']),'omitted Stop raw observation controls replay')
    acceptance.renewal.command_guard(run['command'][:-2],root/value['kernel']['path'],Path(run['command'][0]),value['port'],root/value['volume']['disk'])
    require(run['uart_commands']==acceptance.commands('t1')+value['original_uart_commands'],'omitted Stop preserves original real production CLI and Shell sequence')
    return dict(application_exit=220,kernel_exit=33,enabled=1,actual_user_stop_required=True,dns_queries=result['dns_queries'],post_stop_tx=0,disk=disk_evidence)


def stop_run(args,app,kernel,output,original,source,apps,build,acceptance):
    """One explicit real-VM necessity entry; never accepts compile or timeout failure."""
    require=acceptance.require;config=acceptance.renewal.config;root=acceptance.ROOT
    destination=args.output_dir/'user-stop-control';destination.mkdir()
    candidate,exports,elf,built,audit=stop_compile(args,app,destination,acceptance)
    normal=output/'unified-irq.raw';data,_,_=image(normal);data=bytearray(data);stream=io.BytesIO();found=0
    with tarfile.open(fileobj=stream,mode='w',format=tarfile.USTAR_FORMAT) as archive:
        with tarfile.open(fileobj=io.BytesIO(data[1024*1024:2*1024*1024]),mode='r:') as prior:
            for member in prior.getmembers():
                payload=prior.extractfile(member).read() if member.isfile() else None
                if member.name=='bin/dhcp_shell_nss':found+=1;payload=elf.read_bytes();member.size=len(payload)
                archive.addfile(member,io.BytesIO(payload) if payload is not None else None)
    volume=stream.getvalue();require(found==1 and len(volume)<=1024*1024,'one bounded existing coordinator replacement')
    capacity=acceptance.archive_preflight(volume);data[1024*1024:2*1024*1024]=volume+bytes(1024*1024-len(volume))
    disk=destination/'unified.raw';disk.write_bytes(data);profile=args.domain_profile;manifest=acceptance.wire.domain_manifest(profile)
    app.UART_COMMANDS=acceptance.commands('t1')+original
    with acceptance.fixture.Server('t1') as server:
        server.domain_profile=profile;command=config.vm_command(app,kernel,disk);command[command.index('-netdev')+1]='socket,id=external,connect=127.0.0.1:'+str(server.port)
        acceptance.renewal.command_guard(list(map(str,command)),kernel,args.qemu,server.port,disk)
        identity=dict(scenario='dhcp-user-stop-omitted',execution_profile='active-stop',domain_profile=profile,domain_manifest=manifest,source_sha256=source['sha256'],kernel_sha256=acceptance.sha(kernel),candidate_elf_sha256=acceptance.sha(elf),boot_disk_sha256=acceptance.sha(disk))
        raw=destination/'raw.json';run=config.capture(app,command,raw,identity)
    production=output/'users/dhcp_shell_nss.c';path=destination/'observation.json'
    value=dict(schema='elara.dhcp-shell-nss-user-stop-necessity.v1',execution_profile='active-stop',domain_profile=profile,domain_manifest=manifest,source=source,apps=apps,kernel=build['artifact'],identity=identity,run=run,port=server.port,backend_events=server.events,http_rows=server.rows,fixture_errors=server.errors,peer_closed=server.peer_closed,execution_root=str(root.resolve()),cache_environment=acceptance.cache_environment(args.cache_root),raw_observation=dict(path=raw.relative_to(root).as_posix(),sha256=acceptance.sha(raw)),candidate=dict(path=candidate.relative_to(root).as_posix(),sha256=acceptance.sha(candidate),original=production.relative_to(root).as_posix(),original_sha256=acceptance.sha(production)),exports=dict(path=exports.relative_to(root).as_posix(),sha256=acceptance.sha(exports)),elf=dict(path=elf.relative_to(root).as_posix(),sha256=acceptance.sha(elf),audit=audit),volume=dict(bytes=len(volume),sha256=hashlib.sha256(volume).hexdigest(),disk=disk.relative_to(root).as_posix(),archive_capacity=capacity),built_not_installed=list(acceptance.BUILT_NOT_INSTALLED),build=built,original_uart_commands=original,host_network_configuration_changes=False,public_network_connections=0)
    try:
        value['wire_controls']=stop_failure_controls(run['stdout'],server.events,server.rows,acceptance,profile)
        value['observation_controls']=config.observation_controls(json.loads(raw.read_text(encoding='utf-8')),run,identity)
    finally:acceptance.save(path,value)
    derived=stop_verify(value,acceptance,dict(disk=normal.relative_to(root).as_posix()))
    require(config.u.snapshot()==source,'omitted Stop production source remains frozen')
    print('DHCP_SHELL_NSS_USER_STOP_NECESSITY_OK app_exit=220 guest_exit=33 enabled=1',flush=True)
    return dict(path=path.relative_to(root).as_posix(),sha256=acceptance.sha(path),derived=derived)


def stop_replay(receipt,acceptance):
    item=receipt['stop_necessity'];path=acceptance.artifact(item['path']);acceptance.require(acceptance.sha(path)==item['sha256'],'immutable omitted Stop necessity evidence')
    value=json.loads(path.read_text(encoding='utf-8'))
    acceptance.require(all(value[key]==receipt[key] for key in ('source','apps','original_uart_commands','execution_root','cache_environment','domain_profile','domain_manifest','execution_profile')) and value['kernel']==receipt['build']['artifact'],'same source production apps domain execution cache kernel and commands in Stop omission boot')
    normal=json.loads(acceptance.artifact(receipt['groups'][0]['observation']['path']).read_text(encoding='utf-8'))
    acceptance.require(stop_verify(value,acceptance,normal['volume'])==item['derived'],'independent real user Stop necessity replay')
