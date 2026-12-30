"""Self-contained independent live-handle evidence audit and safe roundtrip."""
from pathlib import Path,PurePosixPath
import argparse
import copy
import io
import json
import re
import shutil
import sys
import tarfile
sys.dont_write_bytecode=True
import manual_config_live_formal as contract
import manual_config_live_wire as wire
import manual_config_live_controls as negative
import manual_config_apply_verify as common
import default_boot_verify as default
import user_dns_pipeline_ring3_acceptance as loader
ROOT,require,sha=contract.ROOT,common.require,common.sha
APP='src/user_runtime/apps/net_manual_live/mod.c'
JOURNAL_START,JOURNAL_SIZE=4096*512,146*512
STEPS={'shared','focused','initial-focused','guest','regressions'}


class Evidence(common.Evidence):
    def __init__(self,folder,overrides=None):
        super().__init__(folder,overrides);self.original=None

    def original_sources(self):
        if self.original is None:
            frozen=self.load('selected-origin/inputs.json');self.original={}
            with tarfile.open(fileobj=io.BytesIO(self.read('selected-origin/frozen-inputs.tar.gz'))) as archive:
                members=archive.getmembers()
                require(len(members) == len(frozen) and {m.name for m in members} == set(frozen),'complete unique original frozen inputs')
                for m in members:
                    require(m.isfile() and not m.issym() and not m.islnk(),'original regular frozen input')
                    raw=archive.extractfile(m).read()
                    require(len(raw) == frozen[m.name]['bytes'] and sha(raw) == frozen[m.name]['sha256'],'actual original frozen bytes')
                    self.original[m.name]=raw
        return self.original


def native(e):
    value=e.load('native/native.json');text=common.text;code=common.code
    names=re.findall(r'^([A-Za-z0-9_:]+): test$',text(value['listing']),re.M)
    require(names == value['identities'] and len(names) == len(set(names)) == 1434 and
        '1434 passed; 0 failed; 0 ignored;' in text(value['run']),'all unique current shared identities')
    for r in [value['compile'],value['listing'],value['run'],value['format'],value['clippy'],*value['no_std'].values()]:
        require(code(r) == 0,'strict shared command')
    require(set(value['no_std']) == {'network','runtime','user','user-large'} and
        value['binary_sha256'] == sha(e.read('native/shared.exe')) and
        value['dependency']['sha256'] == sha(e.read('native/smoltcp.rlib')),'actual no_std/shared/dependency bytes')
    require('-D' in value['compile']['command'] and 'warnings' in value['compile']['command'] and
        'smoltcp='+str((ROOT/value['dependency']['path']).resolve()) in value['compile']['command'],'strict actual native dependency')
    require('29 passed; 0 failed; 0 ignored;' in e.read('focused.log').decode('utf-8') and
        '1 passed; 0 failed; 0 ignored;' in e.read('initial-focused.log').decode('utf-8'),'actual thirty focused tests')
    for guard in ['initial_tcp_configuration_manual_without_dns_attaches_original_deferred_pool',
            'manual_config_clear_retains_original_retirement_through_fresh_dora_and_tcp']:
        require(sum(n.endswith('::'+guard) for n in names) == 1,'existing production-rooted gate retained')


def volume(raw):
    with tarfile.open(fileobj=io.BytesIO(raw)) as archive:
        rows={};directories={};names=set()
        for m in archive:
            require(m.name not in names and not m.issym() and not m.islnk(),'unique nonlinked boot member')
            names.add(m.name)
            if m.isdir():
                require(m.size == 0,'empty read-only boot directory')
                directories[m.name]=m.mode;continue
            require(m.isfile(),'regular boot payload')
            rows[m.name]=(m.mode,archive.extractfile(m).read())
        require(directories == {'etc':0o555,'etc/tls':0o555},'exact original read-only trust directories')
    return rows


def images(e, *, live='live',probe='probe',program='net-manual-live',app=APP):
    selected=e.load('selection.json');require(selected['origin'] == contract.ORIGIN and
        selected['selected_only'] is True and selected['complete_original_package'] is False and
        set(selected['files']) == set(contract.SELECTED),'explicit original selection, not full old package')
    old_inventory=e.load('selected-origin/inventory.json')
    for n,v in selected['files'].items():
        raw=e.read('selected-origin/'+n)
        require(v == dict(bytes=len(raw),sha256=sha(raw)),'selected origin exact bytes')
        if n != 'inventory.json':require(old_inventory[n] == v,'selected origin bound to original inventory')
    manifest=e.load('selected-origin/image/image.json');build=e.load('selected-origin/image/kernel-build.json')
    require(build['features'] == ['network-authenticated-time','network-default-boot'] and
        common.code(build['build']) == common.code(build['clippy']) == 0 and build['source'],'original strict default kernel')
    frozen=e.load('inputs.json');original=e.original_sources();line_endings=[]
    for n,h in build['source'].items():
        raw=e.read('frozen/'+n);before=original[n]
        require(sha(before) == h and sha(raw) == frozen[n]['sha256'] and
            raw.replace(b'\r\n',b'\n') == before.replace(b'\r\n',b'\n'),'same actual kernel source '+n)
        if raw != before:line_endings.append(n)
    reuse=e.load(live+'/image/reuse.json')
    require(reuse['kernel_source'] == build['source'] and reuse['crlf_lf_equivalent'] == line_endings and
        reuse['data_reset_on_copy_only'] is True and reuse['boot_volume_modified_on_copy_only'] is True,'recorded source and copy-only boundaries')
    kernel=e.read('selected-origin/image/'+manifest['kernel'])
    require(sha(kernel) == manifest['kernel_sha256'] == build['artifact']['sha256'] == reuse['kernel_sha256'] and
        e.read(live+'/image/kernel') == kernel,'actual reused executed kernel bytes')
    original_disk=e.read('selected-origin/image/'+manifest['disk']);disk=e.read(live+'/image/disk.raw')
    require(len(disk) == len(original_disk) == 16*1048576 and sha(original_disk) == reuse['original_disk_sha256'],'actual original disk identity')
    before=original_disk[1048576:2097152];startup=disk[1048576:2097152]
    require(sha(before) == manifest['boot_volume_sha256'],'original boot volume digest')
    old=volume(before);new=volume(startup)
    require(sorted(old) == manifest['files'] and len(old) == 25 and len(new) == 26 and
        set(new)-set(old) == {'bin/'+program} and all(new[n] == v for n,v in old.items()),'only one new executable, all original boot modes/bytes unchanged')
    raw=e.read(probe+'/'+program);record=e.load(probe+'/build.json');audit=loader.elf_audit(raw)
    require(new['bin/'+program] == (0o111,raw) and len(raw) <= 16384 and not audit['wx'] and
        not audit['needed'] and not audit['undefined'] and record['elf'] == audit and
        sha(raw) == record['elf_sha256'] == reuse['probe_sha256'] and
        sha(e.read('frozen/'+app)) == record['source_sha256'] == reuse['probe_source_sha256'],'actual executed bounded probe and W^X/source identity')
    sources=record['source_files'];headers={n for n in frozen if n.startswith('src/user_runtime/sdk/') and n.endswith('.h')}
    # New batches share the unchanged observer helpers. Historical packages
    # remain self-contained and retain their pre-extraction input roster.
    support='src/user_runtime/apps/net_manual_live/support.h'
    if support in frozen:headers.add(support)
    require(set(record['actual_sources']) == set(sources)|headers and len(sources) == 10 and app in sources,'all actual probe C/S and header inputs')
    for n,h in record['actual_sources'].items():require(sha(e.read('frozen/'+n)) == h == frozen[n]['sha256'],'actual probe input '+n)
    command=e.load(probe+'/build-command.json');args=command['command']
    require(common.code(command) == 0 and all(flag in args for flag in ['-Werror','-Wall','-Wextra','-ffreestanding',
        '-nostdlib','-Oz','-fno-stack-protector','-mno-red-zone','-shared']) and
        any('--no-undefined' in flag and '-z,now,-z,relro' in flag for flag in args),'strict freestanding command')
    require([str(ROOT/n) for n in sources] == args[-12:-2] and args[-2] == '-o','exact actual probe source command')
    return manifest,disk


def guests(e,manifest,disk, *, live='live',accepted=False):
    previous=bytes(JOURNAL_SIZE)
    execution=e.load('guest-execution.json')['command']
    original=Path(execution[execution.index('--out-dir')+1]).resolve()
    require(original.is_relative_to(ROOT/'target/network-manual-apply'),'bounded originally executed batch')
    for epoch,scenario in enumerate(['same','address','clear'],1):
        base=live+'/'+scenario;row=e.load(base+'/boot.json');raw=row['stdout'];default.guest(row,[7,0])
        require(e.read(base+'/boot-serial.log').decode('utf-8') == raw,'exact complete raw serial capture')
        require('SERVICE_BOOT_EPOCH '+str(epoch)+'\n' in raw,'real same-disk boot epoch')
        require(len(re.findall(r'NETD_MANUAL_GRANT pid=\d+ generation=\d+ inherited=false query=false sockets=false\n',raw)) == 1 and
            'query=denied udp=denied tcp443=denied' in raw,'original supervisor authority/isolation')
        command=row['command'];require(Path(command[command.index('-kernel')+1]).resolve() == original/live/'image/kernel' and
            command[command.index('-drive')+1].split(',',1)[0] == 'file='+str(original/live/'image/disk.raw'),'actual executed kernel/disk paths')
        for flag,value in [('-m','20M'),('-smp','2'),('-cpu','max'),('-nic','none')]:require(command[command.index(flag)+1] == value,'original guest limit '+flag)
        require(re.fullmatch(r'socket,id=external,connect=127[.]0[.]0[.]1:[0-9]+',command[command.index('-netdev')+1]) and
            contract.digest(Path(command[0])) == manifest['qemu_sha256'],'exact QEMU and private loopback transport')
        wire.audit(raw,e.load(base+'/backend.json'),scenario,accepted=accepted)
        before=e.read(base+'/journal-before.bin');after=e.read(base+'/journal-after.bin')
        require(before == previous and len(after) == JOURNAL_SIZE,'same real journal connects every boot')
        banks=common.lease.journal(after);require(len(banks) == 2,'both real snapshot banks readable')
        require('/data/netd.manual' in banks[-1][1],'actual desired file persisted')
        common.manual(banks[-1][1]['/data/netd.manual'][1],2 if scenario == 'clear' else 1,
            '10.0.2.42' if scenario == 'same' else '10.0.2.43','10.0.2.3',322)
        previous=after
    require(disk[JOURNAL_START:JOURNAL_START+JOURNAL_SIZE] == previous,'final actual disk/journal identity')


def controls(e):
    value=e.load('controls/controls.json');raw=e.read('live/same/boot-serial.log').decode('utf-8');peer=e.load('live/same/backend.json')
    require(value['status'] == 'controls_passed' and value['peer_positive'] is True and
        value['identical_retransmission_positive'] is True and value['wire_positive'] is True and value['ring3'] is False and
        value['original_boot_reclassified'] is False,'precise non-Ring3 controls scope')
    require(value['source'] == {n:sha(e.read('live/same/'+n)) for n in ['boot-serial.log','backend.json']},'controls use actual formal boot')
    require(value['peer_refusals'] == negative.peer_controls(peer['events']) and len(value['peer_refusals']) == 10 and
        value['wire_refusals'] == negative.wire_controls(raw,peer) and len(value['wire_refusals']) == 13,'reexecuted nonvacuous peer/wire controls')


def audit(e,current=False,physical=True):
    if physical:common.census(e,current)
    result=e.load('formal.json')
    require(result == dict(schema='elara.manual-live-results.v1',status='results_passed',baseline=contract.BASELINE,
        guest_boots=3,regression_boots=6,rust_tests=1434,focused_tests=30,public_https=0,private_tcp=6,private_dns=6,
        accepted_stream=False,ipv6_sibling=False,complete_category_3_4=False,complete_network_plan=False,
        windows_configuration_changes=0),'exact accepted increment scope')
    require({n[:-15] for n in e.files if n.endswith('-execution.json') and '/' not in n} == STEPS,'complete matrix')
    for n in STEPS:
        value=e.load(n+'-execution.json')
        require(value['name'] == n and value['exit_code'] == 0 and value['log'] == n+'.log' and
            value['log_sha256'] == sha(e.read(n+'.log')),'actual completed matrix step '+n)
    native(e);manifest,disk=images(e);guests(e,manifest,disk);controls(e)
    default.regressions(e,{n:v['sha256'] for n,v in e.load('inputs.json').items()})
    return dict(rust_tests=1434,focused_tests=30,guest_boots=9,private_tcp=6,private_dns=6,public_https=0,
        held_listener_only=True,accepted_stream=False,ipv6_sibling=False,complete_category_3_4=False,complete_network_plan=False)


def tamper(e):
    cases=[]
    def changed(name,path,mutate):
        value=e.load(path);mutate(value);cases.append((name,{path:value}))
    changed('scope','formal.json',lambda v:v.update(complete_category_3_4=True))
    changed('shared-identities','native/native.json',lambda v:v['identities'].pop())
    changed('kernel-features','selected-origin/image/kernel-build.json',lambda v:v['features'].pop())
    changed('kernel-source','live/image/reuse.json',lambda v:v['kernel_source'].__setitem__(next(iter(v['kernel_source'])),'0'*64))
    changed('probe-header','probe/build.json',lambda v:v['actual_sources'].pop(next(n for n in v['actual_sources'] if n.endswith('.h'))))
    changed('controls','controls/controls.json',lambda v:v['peer_refusals'].pop())
    changed('original-completeness','selection.json',lambda v:v.update(complete_original_package=True))
    # Reach the owning feature gate, not an earlier selection-hash mismatch.
    name,overrides=cases[2];path='image/kernel-build.json'
    raw=json.dumps(overrides['selected-origin/'+path]).encode('utf-8')
    entry=dict(bytes=len(raw),sha256=sha(raw));inventory=e.load('selected-origin/inventory.json');inventory[path]=entry
    selection=e.load('selection.json');selection['files'][path]=entry
    inventory_raw=json.dumps(inventory).encode('utf-8')
    selection['files']['inventory.json']=dict(bytes=len(inventory_raw),sha256=sha(inventory_raw))
    overrides.update({'selected-origin/'+path:raw,'selected-origin/inventory.json':inventory_raw,'selection.json':selection})
    # Mutate only a real directory's mode, recomputing its TAR checksum.
    disk=bytearray(e.read('live/image/disk.raw'))
    with tarfile.open(fileobj=io.BytesIO(disk[1048576:2097152])) as archive:offset=1048576+archive.getmember('etc/tls').offset
    disk[offset+100:offset+108]=b'0000755\0';disk[offset+148:offset+156]=b'        '
    disk[offset+148:offset+156]=('%06o\0 '%sum(disk[offset:offset+512])).encode('ascii')
    cases.append(('trust-directory-mode',{'live/image/disk.raw':bytes(disk)}))
    base='live/same';raw=e.read(base+'/boot-serial.log').decode('utf-8');backend=e.load(base+'/backend.json')
    for name,modified,peer in negative.wire_cases(raw,backend):
        row=e.load(base+'/boot.json');row['stdout']=modified
        cases.append((name,{base+'/boot.json':row,base+'/boot-serial.log':modified.encode('utf-8'),base+'/backend.json':peer}))
    journal=e.read('live/address/journal-before.bin')
    cases.append(('journal-continuity',{'live/address/journal-before.bin':journal[:-1]}))
    refused=[]
    reasons={r['name']:r['reason'] for r in negative.wire_controls(raw,backend)}
    reasons.update({'scope':'exact accepted increment scope','shared-identities':'all unique current shared identities',
        'kernel-features':'original strict default kernel','kernel-source':'recorded source and copy-only boundaries',
        'probe-header':'all actual probe C/S and header inputs','controls':'reexecuted nonvacuous peer/wire controls',
        'original-completeness':'explicit original selection, not full old package',
        'trust-directory-mode':'exact original read-only trust directories','journal-continuity':'same real journal connects every boot'})
    for name,overrides in cases:
        fork=Evidence(e.folder,overrides);fork.frozen=e.frozen;fork.original=e.original
        try:audit(fork,physical=False)
        except AssertionError as error:
            require(str(error) == reasons[name],'semantic control reached wrong gate '+name+': '+str(error))
            refused.append(name)
        else:raise AssertionError('semantic corruption accepted '+name)
    return refused


def run(folder,roundtrip,receipt, *, audit_fn=audit,tamper_fn=tamper,
        schema='elara.manual-live-acceptance.v1',
        success='MANUAL_LIVE_EVIDENCE_OK rust_tests=1434 boots=9 private_tcp=6 private_dns=6 roundtrip=true complete_category_3_4=false'):
    folder,roundtrip,receipt=folder.resolve(),roundtrip.resolve(),receipt.resolve()
    require(folder.is_relative_to(ROOT/'target/network-manual-apply') and roundtrip.is_relative_to(ROOT/'target/network-manual-apply')
        and receipt.is_relative_to(ROOT/'docs') and not roundtrip.exists() and not receipt.exists(),'fresh bounded roundtrip and receipt')
    evidence=Evidence(folder);result=audit_fn(evidence,current=True);refused=tamper_fn(evidence)
    roundtrip.mkdir(parents=True);archive_path=roundtrip/'evidence.tar.gz'
    with tarfile.open(archive_path,'w:gz') as archive:
        for p in sorted(folder.rglob('*')):
            if p.is_file():archive.add(p,arcname=p.relative_to(folder).as_posix(),recursive=False)
    imported=roundtrip/'imported';imported.mkdir();names=set()
    with tarfile.open(archive_path) as archive:
        for m in archive:
            n=PurePosixPath(m.name);target=imported.joinpath(*n.parts).resolve();key=m.name.casefold()
            require(m.isfile() and not m.issym() and not m.islnk() and not n.is_absolute() and '..' not in n.parts and
                ':' not in m.name and '\\' not in m.name and target.is_relative_to(imported) and key not in names,'safe unique regular reimport')
            names.add(key);target.parent.mkdir(parents=True,exist_ok=True)
            with archive.extractfile(m) as source,target.open('xb') as destination:shutil.copyfileobj(source,destination,1048576)
    require(audit_fn(Evidence(imported)) == result,'complete reimported semantic audit without old origin access')
    contract.save(receipt,dict(schema=schema,status='milestone_passed',**result,
        formal=folder.relative_to(ROOT).as_posix(),roundtrip=roundtrip.relative_to(ROOT).as_posix(),
        archive_sha256=contract.digest(archive_path),archive_members=len(names),semantic_refusals=refused,windows_configuration_changes=0))
    print(success,flush=True)


if __name__ == '__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    for n in ['out-dir','roundtrip','receipt']:parser.add_argument('--'+n,type=Path,required=True)
    args=parser.parse_args();run(args.out_dir,args.roundtrip,args.receipt)
