"""Independent managed netd boot-volume, build, native and raw wire review."""
import io
import json
import re
import tarfile
import zlib
import cli_socket_diagnostic_acceptance as private
import compiler_memory
import ipv6_managed_native as native
import ipv6_managed_wire as wire
import ipv6_nud_volume as volume
import netd_supervision_acceptance as boot
from netd_renewal_wire import require

ROOT, sha = boot.ROOT, volume.sha
NAMES = ('completion', 'exec_threads', 'init', 'interpreted', 'kthreads', 'ld-elara.so', 'libfourth.so',
         'libsample.so', 'libsecond.so', 'libthird.so', 'life.so', 'linked', 'netd', 'plugin.so', 'sdk', 'service-a', 'shell')
SCRIPT = ('start netd\nwait netd 3\nsleep 1600\nstatus netd\nfault netd\nwait netd 6\nwait netd 3\n'
          'sleep 1200\nstatus netd\nstop netd\nwait netd 7\nstatus netd\nresources\nquit\n')
DENIED = 'start netd\nwait netd 8\nassert-failed netd\nstatus netd\nresources\nquit\n'


def check_native(e):
    root = 'managed-native/'
    path = e.folder/root
    data = e.load(root+'managed-native.json')
    sources = native.original.hashes()
    require(data['modeled_only'] is True and data['sources'] == sources == {n: sha(e.frozen[n]) for n in sources},
            'managed exact original C sources')
    source = native.fixture()
    def check(row, name, code, output):
        exe = str(path/(name+'.exe'))
        flags = [str(boot.ZIG), 'cc', '-x', 'c', '-std=c11', '-O1', '-Wall', '-Wextra', '-Werror']
        if name != 'compat': flags.append(native.FLAG)
        require(row['build']['command'] == flags+['-', '-o', exe] and row['build']['exit'] == 0 and
                row['test']['command'] == [exe] and row['test']['exit'] == code and row['test']['output'].strip() == output,
                'managed compiled native business result')
    for name, count in [('compat', 4793), ('managed', 5110)]:
        require(data[name]['checks'] == count, 'managed exact C census')
        check(data[name], name, 0, f'NET_SERVICE_NATIVE_OK checks={count} host_network_operations=0 boundary=modeled_only')
    require(len(data['controls']) == len(native.CONTROLS) == 5, 'managed exact C controls')
    for row, (name, old, new, reason) in zip(data['controls'], native.CONTROLS):
        require(row['name'] == name and source.count(old) == 1 and
                row['source_sha256'] == sha(source.replace(old, new, 1).encode()), 'managed exact C mutation')
        check(row, name, 1, 'NET_SERVICE_NATIVE_FAIL '+reason)
    elf = e.read(root+'netd.elf')
    command = [*compiler_memory.flags(boot.ZIG), native.FLAG, *native.sources(), '-o', path/'netd.elf']
    require(data['elf_build']['command'] == list(map(str, command)) and data['elf_build']['exit'] == 0 and
            elf[:6] == b'\x7fELF\x02\x01' and len(elf) == data['elf_bytes'] <= 16384 and sha(elf) == data['elf_sha256'], 'managed freestanding ELF')
    return elf


def image(e, root, guest, denied, elf):
    path = e.folder/root
    feature = 'network-netd-ipv6-denied-control' if denied else 'network-netd-ipv6-probe'
    kernel = e.load(root+'image/kernel-build.json')
    volume_build = e.load(root+'volume/build.json')
    source = kernel['source']; entries = source['entries']
    require(len(entries) == source['files'] and all(sha(e.frozen[n]) == h for n, h in entries.items()) and
            set(native.original.hashes()).issubset(entries) and
            source['sha256'] == sha(json.dumps(entries, sort_keys=True, separators=(',', ':')).encode()) and
            all(n in entries for n in e.load('ownership.json')['files'] if n.startswith(('src/', 'tests/'))), 'managed kernel source closure')
    command = ['--offline','--locked','--manifest-path', str(ROOT/'src/user_runtime/baremetal/Cargo.toml'), '--release',
               '--target','x86_64-unknown-none','--target-dir',str(boot.CACHE/'kernel'),'--features',feature]
    require(guest['feature'] == feature and kernel['features'] == [feature] and
            kernel['build']['command'] == ['cargo','build',*command] and kernel['clippy']['command'] == ['cargo','clippy',*command,'--','-D','warnings'] and
            kernel['build']['exit_code'] == kernel['clippy']['exit_code'] == 0 and kernel['artifact']['path'] == (path/'image/kernel.bin').relative_to(ROOT).as_posix() and
            sha(e.read(root+'image/kernel.bin')) == kernel['artifact']['sha256'] == guest['kernel'] == volume_build['kernel'], 'managed strict kernel and profile')
    require(set(volume_build['builds']) == {'init','service-a','netd'} and set(volume_build['images']) == set(NAMES), 'managed original image roster')
    for name, files in [('init',[ROOT/'src/service_manager/init.c']), ('service-a',[ROOT/'src/service_manager/service.c']),
                        ('netd',[native.FLAG, *native.sources()[4:]])]:
        build = volume_build['builds'][name]
        command = [*compiler_memory.flags(boot.ZIG), *native.sources()[:4], *files, '-o', path/'image/users'/name]
        require(build['exit_code'] == 0 and build['command'] == list(map(str, command)), 'managed actual init and netd compiler')
    disk = zlib.decompress(e.read(root+'volume/disk.raw.zlib'))
    window = disk[volume.BLOCK:2*volume.BLOCK]
    fixture = bytearray(512); fixture[:4], fixture[252] = b'ELAR', 73
    require(len(disk) == 16*volume.BLOCK and disk[:volume.BLOCK] == bytes(volume.BLOCK) and
            not any(disk[2*volume.BLOCK:-512]) and disk[-512:] == fixture and sha(disk) == guest['disk_before'] and
            guest['disk_before'] != guest['disk_after'], 'managed actual fresh disk')
    rows, boundary, regular = volume.inspect(window)
    archive_bytes = ((boundary+1024+10239)//10240)*10240
    require(guest['archive'] == dict(bytes=archive_bytes, sha256=sha(window[:archive_bytes])) and regular == 22 and len(rows) == 24,
            'managed exact boot archive')
    boot.config.u.boot_trust.audit(window)
    commands = DENIED if denied else SCRIPT
    prepare = 'prepare|/bin/service-a|task|completed|never|100|15|20|80|3|10000|64|10|81920|/home|-|-|service,task|SERVICE_ENV=explicit'
    definitions = '\n'.join([prepare, boot.definition(), boot.definition('outsider')])+'\n'
    with tarfile.open(fileobj=io.BytesIO(window), mode='r:') as archive:
        for name, data in [('etc/services',definitions.encode()), ('etc/init.commands',commands.encode()), ('home/input',b'disk-input!\n')]:
            require(archive.getmember(name).mode == 0o444 and archive.extractfile(name).read() == data, 'managed original read-only boot instructions')
        for name in (*NAMES, 'prog'):
            item = ('lib/' if name.endswith('.so') else 'bin/')+name
            data = archive.extractfile(item).read()
            require(archive.getmember(item).mode == 0o111 and data[:4] == b'\x7fELF' and len(data) <= 16384, 'managed original executable bounds')
            if name == 'prog':
                require(sha(data) == volume_build['prog'] == kernel['app_sha256'], 'managed pressure fixture')
            else:
                require(data == e.read(root+'image/users/'+name) and sha(data) == volume_build['images'][name], 'managed actual linked binaries')
        require(archive.extractfile('bin/netd').read() == elf and sha(elf) == guest['netd'], 'managed matched native and guest netd')
    cmd = guest['run']['command']
    endpoint = re.fullmatch(r'socket,id=external,connect=127\.0\.0\.1:(\d+)', cmd[cmd.index('-netdev')+1])
    require(endpoint and cmd == private.vm_command(boot.QEMU, path/'image/kernel.bin', path/'volume/services-max.raw', int(endpoint[1]), 'max'),
            'managed private two CPU VM identity')
    return commands


def audit(e):
    elf = check_native(e)
    scenarios = boot.config.u.users(boot.QEMU, boot.ZIG).SCENARIOS[:-1]
    scenarios.insert(scenarios.index('dynamic_pie_dependencies_relocations_relro_tls'), 'ring3_async_device_block_irq_wake_shared_runtime')
    scenarios.append('service_init_ring3_supervision_reboot_reclaim')
    summaries = {}; rejected = 0
    for name, denied in [('managed6',False), ('denied6',True)]:
        root = name+'/'
        guest = e.load(root+'guest.json')
        commands = image(e, root, guest, denied, elf)
        summaries[name] = wire.verify(guest, denied, commands, scenarios)
        require(guest['wire'] == summaries[name], 'managed independent wire summary')
        rejected += wire.controls(guest, denied, commands, scenarios)
    require(e.load('managed6/image/kernel-build.json')['source'] == e.load('denied6/image/kernel-build.json')['source'], 'managed shared frozen inputs')
    return summaries, rejected
