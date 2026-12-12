"""Independent executed-image and complete original regression audit."""
import ast
import hashlib
import io
import re
from pathlib import Path
import tarfile
import config_ring3_acceptance as config
import https_link_recovery_verify as wire_audit
ROOT=Path(__file__).resolve().parents[2]

def audit(e):
    full=e.load('formal.json');source=full['source'];files=full['files']
    def digest(name):return files[name]['sha256']
    def subset(snapshot):
        assert snapshot['entries'] and all(source.get(k)==v for k,v in snapshot['entries'].items())
    first=e.load('boot-1.json')['command'];folder=Path(first[first.index('-kernel')+1]).resolve().parent
    kernel=e.load('kernel-build.json')
    assert kernel['source']==source and kernel['features']==['network-https-lifecycle-probe']
    assert kernel['artifact']['sha256']==digest('kernel.bin')
    archive=e.load('boot-volume.json');disk=e.read('unified-irq.raw')
    volume=disk[1048576:1048576+archive['bytes']]
    assert hashlib.sha256(volume).hexdigest()==archive['sha256']
    with tarfile.open(fileobj=io.BytesIO(volume)) as package:
        names=package.getnames();assert len(names)==len(set(names)) and 'etc/resolv.conf' not in names
        for name,value in [('etc/nss-dns.conf',b'dhcp 1 0\n'),('etc/nsswitch.conf',b'hosts: dns\n'),
                ('etc/hosts',b''),('etc/services',b'netd|/bin/netd|daemon|notify|failure|200|15|20|80|3|10000|64|10|81920|/home|-|-|netd,--supervised|-\n'),
                ('etc/init.commands',b'start netd\nwait netd 3\nnetwork-ready\nnetwork-shell\nstop netd\nwait netd 7\nresources\nquit\n')]:
            assert package.extractfile(name).read()==value,name
        for name,relative in [('bin/init','users/init'),('bin/netd','users/netd'),
                ('lib/net-https','net_https.elf'),('etc/tls/server-auth-roots.bin','fixture-roots.bin')]:
            assert package.extractfile(name).read()==e.read(relative),name
        assert package.getmember('etc/tls/server-auth-roots.bin').mode==0o444
    tree=ast.parse(e.read('frozen/tools/user_runtime/acceptance.py').decode('utf-8'))
    scenarios=[ast.literal_eval(node.value) for node in tree.body if isinstance(node,ast.Assign) and
               any(isinstance(target,ast.Name) and target.id=='SCENARIOS' for target in node.targets)]
    assert len(scenarios)==1 and len(scenarios[0])==19
    scenarios=scenarios[0];expected=scenarios[:-2]
    expected.insert(11,'ring3_async_device_block_irq_wake_shared_runtime')
    expected.append('service_init_ring3_supervision_reboot_reclaim')
    for epoch in range(1,6):
        boot=e.load('boot-'+str(epoch)+'.json');raw=wire_audit.FRAME.sub('',boot['stdout']);command=boot['command']
        assert re.findall(r'^PASS (\S+)',raw,re.M)==expected
        assert command[command.index('-m')+1]=='20M' and command[command.index('-smp')+1]=='2'
        assert command[command.index('-cpu')+1]=='max'
        assert Path(command[command.index('-kernel')+1]).resolve()==folder/'kernel.bin'
        drive=command[command.index('-drive')+1]
        assert Path(drive.split(',',1)[0][5:]).resolve()==folder/'unified-irq.raw'
        assert boot['uart_controls']==[0,1] and 'SERVICE_INIT_COMPLETE' in raw
        assert boot['uart_commands'][:5]==['echo PUBLIC_CURL_BEGIN','run /bin/curl -i https://fixture.elara/robots.txt',
                'status','echo PUBLIC_CURL_END','echo PUBLIC_HTTPS_END']
        assert re.search(r'SERVICE_ACCEPTANCE_OK tasks=0 pages=[1-9][0-9]* fd=0 ipc=0 device=0 timers=0',raw)
    native=e.load('native/native.json')
    assert native['identities']==re.findall(r'^([A-Za-z0-9_:]+): test$',native['listing']['output'],re.M)
    for key in ['compile','listing','run','format','clippy']:assert native[key]['exit_code']==0
    assert native['binary_sha256']==digest('native/shared.exe')
    assert hashlib.sha256((ROOT/native['dependency']['path']).read_bytes()).hexdigest()==native['dependency']['sha256']
    for name in ['baremetal.json','baremetal-sse.json']:
        value=e.load('regressions/default/'+name);subset(value['source'])
        assert value['image_sha256']==digest('regressions/default/kernel32.elf') and value['scenarios']==scenarios
        for stage,marker in [('result','DATA_CREATED'),('reboot','DATA_RETAINED')]:
            row=value[stage];raw=row['stdout']
            assert marker in raw and re.findall(r'^PASS (\S+)',raw,re.M)==scenarios
            assert 'CONTEXT_MODE '+value['context'] in raw
    configuration=e.load('regressions/config/regression.json');subset(configuration['source'])
    for build in [e.load('regressions/default/build.json'),configuration['build']]:
        subset(build['source']);assert build['build']['exit_code']==build['clippy']['exit_code']==0
    for epoch,row in enumerate(configuration['runs'],1):
        command=row['command'];image=Path(command[command.index('-kernel')+1])
        config.check_run(row,False,epoch,image,Path(command[0]),configuration['uart_commands'])
        observation=e.load('regressions/config/observation-'+str(epoch)+'.json')
        config.observation_guard(observation,row,observation['identity'])
        assert observation['identity']['kernel_sha256']==digest('regressions/config/kernel32.elf')
    return dict(boots=11,private_https=5,executed_images_verified=True,complete_scenarios=True,
                frozen_inputs=len(source),complete_p3=False,windows_network_configuration_changes=0)
