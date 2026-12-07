"""Real public CLI VFS refusal with independent authorized UDP progress.

Cold and warm boots reuse one disk. Restoring only resolv.conf permissions
must fail the final VFS predicate after complete kernel and wire gates.
Production, Shell, resolver, and historical schemas remain unchanged.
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

sys.dont_write_bytecode = True

import build_cache
import cli_vfs_denied_fixture as fixture
import cli_vfs_denied_wire as wire
import compiler_memory
import config_ring3_acceptance as config
import dhcp_shell_nss_acceptance as shared
import dhcp_shell_nss_fixed as fixed
import netd_renewal_acceptance as renewal
import shell_acceptance as sh
import user_http11_ring3_acceptance as http

ROOT = sh.ROOT
SCHEMA = 'elara.cli-vfs-denied-guest.v1'
MODES = ('cold', 'warm', 'restored')
ECHO_NAME = 'net_vfs_echo'
ECHO_MEMBER = 'bin/' + ECHO_NAME
RESOLV = 'etc/resolv.conf'
PREDICATE = 'VFS_DENIED_EXPECTATION'
IMAGES = dict(fixed.IMAGES, net_vfs_echo=(ECHO_MEMBER,))
MIB = 1024 * 1024
EXPORTS = '{ global: _start; local: *; };'
require, sha, save = shared.require, shared.sha, shared.save
LIMITS = dict(
    successful_guest_boots=3, necessary_failure_boots=1,
    negative_kernel_exit=33, negative_full_kernel_lifecycle=True,
    negative_failure=PREDICATE, dhcp_lifecycle_verified=False,
    tls_verified=False, added_rust_tests=0,
)

ECHO_SOURCE = r'''
#include "elara.h"
static el_u64 output, deadline;
static unsigned char sent[160], received[160];
static int trace(const char *s) {
    el_u64 n=el_strlen(s);
    return el_write_all(output,s,n)==(el_i64)n;
}
static int pause_once(void) {
    return el_ticks()<deadline && !el_sleep_until(el_ticks()+1);
}
static int finish(el_i64 fd,int code) {
    if(el_close((el_u64)fd))return 216;
    return code;
}
int el_main(el_u64 argc,char **argv,char **env) {
    (void)argv;
    if(argc!=1)return 200;
    for(unsigned i=0;env[i];i++) {
        const char *s=env[i];
        if(el_strlen(s)<13||el_memcmp(s,"ELARA_STDOUT=",13))continue;
        if(output)return 201;
        s+=13;if(!*s)return 202;
        while(*s>='0'&&*s<='9') {
            el_u64 digit=(el_u64)(*s++-'0');
            if(output>(~(el_u64)0-digit)/10)return 203;
            output=output*10+digit;
        }
        if(*s||!output)return 204;
    }
    if(!output)return 205;
    el_u64 now=el_ticks();
    if(now>~(el_u64)0-600)return 206;
    deadline=now+600;
    if(!trace("VFS_ECHO_BEGIN\n"))return 207;
    el_i64 fd=el_udp_open(53000,0x0a000203,53,EL_READ|EL_WRITE,1);
    if(fd<0)return 208;
    for(unsigned round=0;round<2;round++) {
        for(unsigned i=0;i<sizeof(sent);i++)sent[i]='P';
        el_memset(received,0,sizeof(received));
        el_i64 count;
        for(;;) {
            if(el_ticks()>=deadline)return finish(fd,209);
            count=el_udp_send((el_u64)fd,sent,sizeof(sent),0);
            if(count!=-EL_AGAIN)break;
            if(!pause_once())return finish(fd,210);
        }
        if(count!=(el_i64)sizeof(sent))return finish(fd,211);
        for(;;) {
            if(el_ticks()>=deadline)return finish(fd,212);
            count=el_udp_receive((el_u64)fd,received,sizeof(received),0);
            if(count!=-EL_AGAIN)break;
            if(!pause_once())return finish(fd,213);
        }
        if(count!=(el_i64)sizeof(received))return finish(fd,214);
        for(unsigned i=0;i<sizeof(received);i++)
            if(received[i]!='P')return finish(fd,215);
        if(!trace(round?
            "VFS_ECHO_ROUND round=2 sent=160 received=160\n":
            "VFS_ECHO_ROUND round=1 sent=160 received=160\n"))
            return finish(fd,217);
    }
    if(el_close((el_u64)fd))return 216;
    if(!trace("VFS_ECHO_CLOSE status=0\n"))return 218;
    if(!trace("VFS_ECHO_OK\n"))return 219;
    return 0;
}
'''


def artifact(path):
    """Describe an immutable product by canonical repository path."""
    return dict(path=Path(path).relative_to(ROOT).as_posix(), sha256=sha(path))


def checked_artifact(value):
    """Resolve a recorded artifact and verify its exact bytes."""
    path = shared.artifact(value['path'])
    require(sha(path) == value['sha256'], 'immutable product: ' + value['path'])
    return path


def echo_command(zig, root, source, exports, image):
    """Return one strict resolver-free freestanding echo build."""
    sdk = Path(root) / 'src/user_runtime/sdk'
    return list(map(str, [
        *compiler_memory.flags(zig), '-I', sdk,
        '-Wl,--version-script=' + str(exports), sdk / 'start.S',
        sdk / 'runtime.c', sdk / 'threads.c', sdk / 'thread.S',
        source, '-o', image,
    ]))


def users(args):
    """Extend the original eight-image builder with one isolated probe."""
    app = sh.users(args.qemu, args.zig)
    original = app.build_users

    def build_users(root, output):
        """Build original users, then audit the ninth ELF."""
        original(root, output)
        source = output / 'users/net_vfs_echo.c'
        exports = output / 'users/net_vfs_echo.exports'
        image = output / 'users' / ECHO_NAME
        source.write_text(ECHO_SOURCE, encoding='utf-8', newline='')
        exports.write_text(EXPORTS, encoding='ascii', newline='')
        command = echo_command(args.zig, root, source, exports, image)
        result = app.capture(command)
        config.elf.elf_audit(image.read_bytes())
        require(image.stat().st_size <= 16384, 'original 16-KiB ELF limit')
        app.VFS_ECHO_BUILD = dict(
            source=artifact(source), exports=artifact(exports),
            image=artifact(image), zig=str(args.zig), result=result,
        )

    app.build_users = build_users
    return app


def set_resolv_mode(data, mode):
    """Change only one USTAR mode field and its dependent checksum."""
    require(mode in (0, 0o444), 'only the two named permission values')
    with tarfile.open(fileobj=io.BytesIO(data), mode='r:') as archive:
        member = archive.getmember(RESOLV)
        require(member.isfile(), 'resolv.conf is one actual regular file')
        offset = member.offset
    changed = bytearray(data)
    changed[offset + 100:offset + 108] = ('%07o\0' % mode).encode('ascii')
    changed[offset + 148:offset + 156] = b'        '
    checksum = sum(changed[offset:offset + 512])
    changed[offset + 148:offset + 156] = (
        '%06o\0 ' % checksum
    ).encode('ascii')
    allowed = set(range(offset + 100, offset + 108))
    allowed.update(range(offset + 148, offset + 156))
    require(all(a == b or i in allowed
                for i, (a, b) in enumerate(zip(data, changed))),
            'permission control changes only mode and checksum bytes')
    return bytes(changed)


def append_echo(data, payload):
    """Preserve every original member and append one executable."""
    stream = io.BytesIO()
    with tarfile.open(fileobj=io.BytesIO(data), mode='r:') as prior:
        require(ECHO_MEMBER not in prior.getnames(), 'no echo shadow member')
        with tarfile.open(fileobj=stream, mode='w',
                          format=tarfile.USTAR_FORMAT) as archive:
            for member in prior.getmembers():
                archive.addfile(member, prior.extractfile(member))
            member = tarfile.TarInfo(ECHO_MEMBER)
            member.size, member.mode, member.mtime = len(payload), 0o111, 0
            archive.addfile(member, io.BytesIO(payload))
    result = stream.getvalue()
    shared.archive_preflight(result)
    return result + bytes(MIB - len(result))


def prepare(app, output):
    """Prepare one real reboot disk and a mode-only restored control."""
    base, block = sh.disk(app, output)
    original = base.read_bytes()
    data, entries, _ = fixed.archive(base)
    require(len(entries) == 29, 'exact original fixed 29-member volume')
    common = bytearray(original)
    common[MIB:2 * MIB] = append_echo(
        data, (output / 'users' / ECHO_NAME).read_bytes())
    denied = bytearray(common)
    denied[MIB:2 * MIB] = set_resolv_mode(common[MIB:2 * MIB], 0)
    products = {
        'common': ('common-initial.raw', common),
        'denied_initial': ('denied-initial.raw', denied),
        'denied': ('vfs-denied.raw', denied),
        'restored': ('vfs-restored.raw', common),
    }
    volumes = {'baseline': fixed.descriptor(base)}
    for name, (filename, payload) in products.items():
        path = output / filename
        path.write_bytes(payload)
        volumes[name] = fixed.descriptor(path)
    require(fixed.archive(base)[2] == block, 'original block fixture intact')
    return volumes


def sha_bytes(data):
    """Hash in-memory immutable bytes without scratch files."""
    return hashlib.sha256(data).hexdigest()


def volume_guard(value):
    """Check frozen archive and tail while permitting original data writes."""
    path = shared.artifact(value['disk'])
    data, entries, tail = fixed.archive(path)
    require(value['bytes'] == len(data) == MIB
            and sha_bytes(data) == value['sha256']
            and entries == value['entries'], 'exact frozen archive members')
    expected = bytearray(512)
    expected[:4], expected[252] = b'ELAR', 73
    require(tail == expected and sha_bytes(tail) == value['tail_sha256'],
            'original async block fixture remains unchanged')
    require(shared.archive_preflight(data)['regular_files'] == len(entries),
            'every recorded member is one supported regular file')
    return path


def preparation_guard(volumes, apps):
    """Prove 29-to-30 preservation and the sole permission intervention."""
    require(set(volumes) == {
        'baseline', 'common', 'denied_initial', 'denied', 'restored',
    }, 'exact preparation product roster')
    paths = {name: volume_guard(item) for name, item in volumes.items()}
    fixed.volume_guard(volumes['baseline'], apps, False)
    baseline = volumes['baseline']['entries']
    common = volumes['common']['entries']
    require(len(baseline) == 29 and len(common) == 30,
            'unchanged 32-entry capacity contains exactly 29 plus one')
    require({k: v for k, v in common.items() if k != ECHO_MEMBER} == baseline,
            'all original 29 members remain byte and metadata identical')
    payload = checked_artifact(apps[ECHO_NAME]).read_bytes()
    expected = dict(
        bytes=len(payload), mode=0o111, type=tarfile.REGTYPE.hex(),
        linkname='', uid=0, gid=0, mtime=0, uname='', gname='',
        sha256=sha_bytes(payload),
    )
    require(common[ECHO_MEMBER] == expected, 'ninth ELF installed exactly')
    denied = copy.deepcopy(common)
    denied[RESOLV]['mode'] = 0
    for name in ('denied_initial', 'denied'):
        require(volumes[name]['entries'] == denied,
                'only resolv.conf mode is zero: ' + name)
    require(volumes['restored']['entries'] == common,
            'restored control preserves all same 30 members')
    initial = paths['common'].read_bytes()
    changed = paths['denied_initial'].read_bytes()
    require(sha_bytes(initial) == volumes['common']['initial_disk_sha256']
            and sha_bytes(changed)
            == volumes['denied_initial']['initial_disk_sha256'],
            'complete pristine initial disk snapshots remain immutable')
    require(initial[:MIB] == changed[:MIB]
            and initial[2 * MIB:] == changed[2 * MIB:]
            and set_resolv_mode(initial[MIB:2 * MIB], 0)
            == changed[MIB:2 * MIB],
            'initial whole disks differ only by resolv mode and checksum')
    prior = paths['baseline'].read_bytes()
    require(prior[:MIB] == initial[:MIB]
            and prior[2 * MIB:] == initial[2 * MIB:],
            'adding echo preserves original disk outside archive')
    require(volumes['denied']['initial_disk_sha256'] == sha_bytes(changed)
            and volumes['restored']['initial_disk_sha256']
            == sha_bytes(initial), 'boot disks use exact prepared bytes')


def disk_state(path):
    """Record whole-disk, archive, and async-tail identities."""
    payload = path.read_bytes()
    return dict(bytes=len(payload), sha256=sha_bytes(payload),
                archive_sha256=sha_bytes(payload[MIB:2 * MIB]),
                tail_sha256=sha_bytes(payload[-512:]))


def raw_guard(value, result, identity):
    """Bind every original capture field and exact private command."""
    require(value['schema'] == SCHEMA + '.raw'
            and value['status'] == 'capture_returned'
            and value['expected_exit'] == 33
            and value['identity'] == identity, 'exact original raw identity')
    require(set(result) == config.RESULT_KEYS and value['result'] == result
            and result['exit_code'] == 33 and value['uart']
            and result['stdout'].startswith(value['uart']),
            'complete immutable original capture result and UART')
    requested = list(value['requested_command'])
    actual = result['command']
    require(requested.count('-serial') == 1 and '-chardev' not in requested
            and requested[requested.index('-serial') + 1] == 'stdio',
            'original stdio request before private UART capture rewrite')
    require(len(actual) == len(requested) + 2 and actual[-2] == '-chardev'
            and re.fullmatch(
                r'socket,id=uart,host=127\.0\.0\.1,port=([1-9][0-9]{0,4})',
                actual[-1])
            and int(actual[-1].rsplit('=', 1)[1]) < 65536,
            'only bounded loopback UART rewrite')
    requested[requested.index('-serial') + 1] = 'chardev:uart'
    require(actual[:-2] == requested, 'requested and executed QEMU match')


def capture(app, command, path, identity):
    """Persist actual raw observation before evaluating any predicate."""
    lines = []
    value = dict(schema=SCHEMA + '.raw', identity=copy.deepcopy(identity),
                 requested_command=list(map(str, command)), expected_exit=33)
    try:
        result = app.capture_vm(command, 33, lines.append)
    except BaseException as error:
        value.update(status='capture_raised', uart=''.join(lines),
                     exception=dict(type=type(error).__name__,
                                    message=str(error)))
        save(path, value)
        raise
    value.update(status='capture_returned', uart=''.join(lines),
                 result=copy.deepcopy(result))
    save(path, value)
    raw_guard(value, result, identity)
    return result


def raw_controls(value, result, identity):
    """Reject every result-field removal and raw identity corruption."""
    rejected = []
    for name in sorted(config.RESULT_KEYS) + ['expected-exit', 'identity']:
        changed = copy.deepcopy(value)
        if name in config.RESULT_KEYS:
            del changed['result'][name]
        elif name == 'expected-exit':
            changed['expected_exit'] = 35
        else:
            changed['identity']['source_sha256'] = '0' * 64
        try:
            raw_guard(changed, result, identity)
        except (AssertionError, KeyError, ValueError):
            rejected.append(name)
        else:
            raise AssertionError('accepted altered VFS raw capture: ' + name)
    return rejected


def kernel_guard(result, mode):
    """Require original full successful lifecycle on every boot."""
    http.kernel_guard(result, False)
    out = result['stdout']
    require('SHELL_NETWORK_GRANT explicit_udp53_tcp80 inherited=true' in out,
            'same original explicit inherited socket grant')
    sh.memory_guard(out)
    persistence = re.findall(r'^DATA_(CREATED|RETAINED)$', out, re.M)
    require(persistence == ['RETAINED' if mode == 'warm' else 'CREATED'],
            'actual same-disk cold/warm persistence: ' + mode)


def business_result(out, restored):
    """Call the named VFS predicate after every invariant passes."""
    try:
        value = wire.vfs_denied_expectation(out)
    except AssertionError as error:
        require(restored and str(error) == PREDICATE,
                'only the named restored-permission failure is accepted')
        return dict(outcome='expected_failure', predicate=PREDICATE,
                    message=str(error), kernel_exit=33,
                    full_kernel_lifecycle=True)
    require(not restored, 'restored permission unexpectedly passed ' + PREDICATE)
    return dict(outcome='passed', predicate=PREDICATE, derived=value)


def echo_build_guard(value, apps, execution_root):
    """Replay exact source, export map, strict command, and ELF identity."""
    source = checked_artifact(value['source'])
    exports = checked_artifact(value['exports'])
    image = checked_artifact(value['image'])
    require(source.read_bytes() == ECHO_SOURCE.encode('utf-8')
            and exports.read_bytes() == EXPORTS.encode('ascii'),
            'exact echo source and only _start export')
    require(value['image'] == {k: apps[ECHO_NAME][k]
                               for k in ('path', 'sha256')}
            and image.stat().st_size <= 16384, 'same ninth bounded ELF')
    command = echo_command(
        value['zig'], Path(execution_root),
        shared.execution_path(execution_root, value['source']['path']),
        shared.execution_path(execution_root, value['exports']['path']),
        shared.execution_path(execution_root, value['image']['path']),
    )
    require(Path(value['zig']).is_absolute()
            and value['result']['exit_code'] == 0
            and value['result']['command'] == command,
            'actual strict resolver-free ninth-image compilation')


def identity_for(value, mode, before):
    """Bind one boot to full source and its actual starting disk state."""
    volume = value['volumes']['restored' if mode == 'restored' else 'denied']
    return dict(mode=mode, boot_ordinal=MODES.index(mode),
                source_sha256=value['source']['sha256'],
                kernel_sha256=value['build']['artifact']['sha256'],
                volume_sha256=volume['sha256'],
                initial_disk_sha256=volume['initial_disk_sha256'],
                before_disk_sha256=before['sha256'])


def run_boot(args, app, kernel, value, mode):
    """Retain one complete original boot before deriving its verdict."""
    volume = value['volumes']['restored' if mode == 'restored' else 'denied']
    disk = volume_guard(volume)
    before = disk_state(disk)
    if mode == 'warm':
        expected_before = value['groups'][-1]['disk_after']
    else:
        initial_key = 'common' if mode == 'restored' else 'denied_initial'
        expected_before = disk_state(shared.artifact(
            value['volumes'][initial_key]['disk']))
    require(before == expected_before, 'exact actual preboot disk state: ' + mode)
    identity = identity_for(value, mode, before)
    raw_path = args.output_dir / (mode + '-raw.json')
    with fixture.Server() as server:
        command = config.vm_command(app, kernel, disk)
        command[command.index('-netdev') + 1] = (
            'socket,id=external,connect=127.0.0.1:' + str(server.port))
        renewal.command_guard(list(map(str, command)), kernel, args.qemu,
                              server.port, disk)
        result = capture(app, command, raw_path, identity)
    after = disk_state(disk)
    snapshot = args.output_dir / (mode + '-after.raw')
    snapshot.write_bytes(disk.read_bytes())
    record = dict(
        schema=SCHEMA + '.observation', mode=mode, source=value['source'],
        build=value['build'], apps=value['apps'], volume=volume,
        echo_build=value['echo_build'], identity=identity, run=result,
        disk_before=before, disk_after=after, disk_snapshot=artifact(snapshot),
        raw_observation=artifact(raw_path), port=server.port,
        backend_events=server.events, http_rows=server.rows,
        fixture_errors=server.errors, peer_closed=server.peer_closed,
        execution_root=value['execution_root'],
        cache_environment=value['cache_environment'],
        http_profiles=value['http_profiles'],
        host_network_configuration_changes=False, public_network_connections=0,
    )
    observation = args.output_dir / (mode + '.json')
    save(observation, record)
    require(not server.errors, 'private fixture errors: ' + repr(server.errors))
    kernel_guard(result, mode)
    volume_guard(volume)
    restored = mode == 'restored'
    derived = wire.invariant_guard(result['stdout'], server.events, server.rows,
                                   restored)
    raw_value = json.loads(raw_path.read_text(encoding='utf-8'))
    group = dict(
        mode=mode, volume_key='restored' if restored else 'denied',
        disk_before=before, disk_after=after, observation=artifact(observation),
        raw_controls=raw_controls(raw_value, result, identity),
        kernel_controls=http.kernel_controls(result, False), wire=derived,
        wire_controls=wire.controls(result['stdout'], server.events,
                                    server.rows, restored),
    )
    group['vfs_expectation'] = business_result(result['stdout'], restored)
    require(value['source'] == sh.u.snapshot(), 'frozen source through boot')
    print('CLI_VFS_DENIED_BOOT_OK mode=' + mode
          + ' kernel_exit=33 vfs=' + group['vfs_expectation']['outcome'],
          flush=True)
    return group


def group_guard(value, group):
    """Recompute nonbusiness evidence before the final named VFS gate."""
    mode = group['mode']
    restored = mode == 'restored'
    require(group['volume_key'] == ('restored' if restored else 'denied'),
            'cold and warm select one exact disk')
    record_path = checked_artifact(group['observation'])
    record = json.loads(record_path.read_text(encoding='utf-8'))
    require(record['schema'] == SCHEMA + '.observation'
            and record['mode'] == mode, 'same actual observation identity')
    for key in ('source', 'build', 'apps', 'echo_build', 'execution_root',
                'cache_environment', 'http_profiles'):
        require(record[key] == value[key], 'same frozen observation ' + key)
    volume = value['volumes'][group['volume_key']]
    require(record['volume'] == volume
            and record['disk_before'] == group['disk_before']
            and record['disk_after'] == group['disk_after'],
            'exact prepared volume and observed persistence state')
    require(not record['fixture_errors']
            and record['peer_closed'] in ('eof', 'reset')
            and record['host_network_configuration_changes'] is False
            and record['public_network_connections'] == 0,
            'closed private fixture with no protocol or host-network errors')
    state = disk_state(checked_artifact(record['disk_snapshot']))
    require(state == group['disk_after'], 'actual post-boot disk snapshot')
    for phase in ('disk_before', 'disk_after'):
        require(group[phase]['archive_sha256'] == volume['sha256']
                and group[phase]['tail_sha256'] == volume['tail_sha256'],
                'archive and original async tail unchanged throughout')
    result = record['run']
    identity = identity_for(value, mode, group['disk_before'])
    require(record['identity'] == identity, 'independently derived boot identity')
    raw_path = checked_artifact(record['raw_observation'])
    raw_value = json.loads(raw_path.read_text(encoding='utf-8'))
    raw_guard(raw_value, result, identity)
    require(group['raw_controls'] == raw_controls(raw_value, result, identity),
            'every original capture key independently protected')
    renewal.command_guard(
        result['command'][:-2],
        shared.execution_path(value['execution_root'],
                              value['build']['artifact']['path']),
        Path(result['command'][0]), record['port'],
        shared.execution_path(value['execution_root'], volume['disk']),
    )
    require(result['uart_commands']
            == wire.command_list() + value['original_uart_commands'],
            'real public commands precede all original Shell commands')
    kernel_guard(result, mode)
    require(group['kernel_controls'] == http.kernel_controls(result, False),
            'all original full-kernel counterexamples replay')
    require(group['wire'] == wire.invariant_guard(
        result['stdout'], record['backend_events'], record['http_rows'],
        restored), 'independent wire and exact byte accounting replay')
    require(group['wire_controls'] == wire.controls(
        result['stdout'], record['backend_events'], record['http_rows'],
        restored), 'strict wire counterexamples replay')
    return result['stdout']


def validate(value):
    """Validate all artifacts and invariants before the final VFS predicate."""
    require(value['schema'] == SCHEMA and value['status'] == 'guest_passed'
            and value['guest_boots'] == 3, 'exact real three-boot guest grade')
    require(all(type(value[k]) is type(v) and value[k] == v
                for k, v in LIMITS.items()), 'precise three-boot scope limits')
    require(value['source'] == sh.u.snapshot()
            and 'tools/network/cli_vfs_denied_acceptance.py'
            in value['source']['entries'], 'whole-source frozen closure')
    require(value['host_network_configuration_changes'] is False
            and value['public_network_connections'] == 0,
            'private loopback Ethernet only')
    shared.execution_root(value['execution_root'])
    require(value['build_cache']
            == str(build_cache.checked_cache(build_cache.CACHE_ROOT)),
            'only existing D-drive shared network cache')
    require(value['cache_environment']
            == shared.cache_environment(build_cache.CACHE_ROOT),
            'compiler temporary and Zig cache paths remain in D cache')
    shared.http_profile_guard(value)
    require(value['fixture_controls'] == fixture.controls(),
            'exact narrow echo and unchanged DNS fixture controls replay')
    build = value['build']
    kernel = checked_artifact(build['artifact'])
    require(build['source'] == value['source']
            and build['features'] == ['network-shell-probe']
            and build['build']['exit_code'] == build['clippy']['exit_code'] == 0,
            'one unchanged strict allowed kernel for all three boots')
    require(set(value['apps']) == set(IMAGES), 'exact original eight plus echo')
    for name, item in value['apps'].items():
        path = checked_artifact(item)
        require(item['audit'] == config.elf.elf_audit(path.read_bytes())
                and path.stat().st_size <= 16384, 'bounded audited ELF: ' + name)
    echo_build_guard(value['echo_build'], value['apps'], value['execution_root'])
    preparation_guard(value['volumes'], value['apps'])
    require(value['original_uart_commands']
            == sh.u.users(None, None).UART_COMMANDS,
            'complete original Shell command roster preserved')
    groups = value['groups']
    require([group['mode'] for group in groups] == list(MODES),
            'cold, same-disk warm, restored control in exact order')
    cold, warm, restored = groups
    require(cold['disk_before'] == disk_state(shared.artifact(
        value['volumes']['denied_initial']['disk']))
        and warm['disk_before'] == cold['disk_after']
        and restored['disk_before'] == disk_state(shared.artifact(
            value['volumes']['common']['disk'])),
        'warm reuses actual cold-post disk; restored starts pristine')
    require(disk_state(shared.artifact(value['volumes']['denied']['disk']))
            == warm['disk_after']
            and disk_state(shared.artifact(value['volumes']['restored']['disk']))
            == restored['disk_after'], 'final live disks match observations')
    require(kernel.is_file(), 'same compiled kernel remains available')
    outputs = [group_guard(value, group) for group in groups]
    for group, out in zip(groups, outputs):
        require(group['vfs_expectation']
                == business_result(out, group['mode'] == 'restored'),
                'final named VFS predicate and designated control replay')


def tamper(value):
    """Reject forged scope, source, images, permissions, and reboot claims."""
    rejected = []
    names = ('source', 'grade', 'boots', 'negative-exit', 'negative-lifecycle',
             'public', 'host-change', 'image', 'mode', 'reboot-chain',
             'selector', 'denied-mode', 'wire', 'business', 'cache')
    for name in names:
        changed = copy.deepcopy(value)
        if name == 'source':
            changed['source']['sha256'] = '0' * 64
        elif name == 'grade':
            changed['status'] = 'development_passed'
        elif name == 'boots':
            changed['guest_boots'] = 2
        elif name == 'negative-exit':
            changed['negative_kernel_exit'] = 35
        elif name == 'negative-lifecycle':
            changed['negative_full_kernel_lifecycle'] = False
        elif name == 'public':
            changed['public_network_connections'] = 1
        elif name == 'host-change':
            changed['host_network_configuration_changes'] = True
        elif name == 'image':
            changed['apps'][ECHO_NAME]['sha256'] = '0' * 64
        elif name == 'mode':
            changed['groups'][1]['volume_key'] = 'restored'
        elif name == 'reboot-chain':
            changed['groups'][1]['disk_before']['sha256'] = '0' * 64
        elif name == 'selector':
            del changed['volumes']['denied']['entries']['etc/nss-dns.conf']
        elif name == 'denied-mode':
            changed['volumes']['denied']['entries'][RESOLV]['mode'] = 0o444
        elif name == 'wire':
            changed['groups'][0]['wire'] = {}
        elif name == 'business':
            changed['groups'][2]['vfs_expectation']['outcome'] = 'passed'
        else:
            changed['cache_environment']['ZIG_LOCAL_CACHE_DIR'] = str(ROOT)
        try:
            validate(changed)
        except (AssertionError, KeyError, ValueError):
            rejected.append(name)
        else:
            raise AssertionError('accepted forged VFS guest receipt: ' + name)
    return rejected


def replay(path):
    """Replay one saved guest receipt without starting a VM."""
    value = json.loads(Path(path).read_text(encoding='utf-8'))
    validate(value)
    require(value['replay_controls'] == tamper(value),
            'all formal guest receipt counterexamples reject')
    print('CLI_VFS_DENIED_GUEST_OK boots=3 fresh_boots=0 status=guest_passed',
          flush=True)
    return value


def run(args):
    """Build once and capture three serial boots into a new product folder."""
    args.output_dir = Path(args.output_dir).resolve()
    require(args.output_dir.is_relative_to((ROOT / 'target').resolve())
            and not args.output_dir.exists(), 'fresh explicit guest output')
    args.zig, args.qemu = Path(args.zig).resolve(), Path(args.qemu).resolve()
    require(args.zig.is_file() and args.qemu.is_file(), 'actual build/VM tools')
    cache = build_cache.checked_cache(args.cache_root)
    environment = shared.configure_build_cache(cache)
    args.output_dir.mkdir(parents=True)
    source = sh.u.snapshot()
    app = build_cache.wrap_guest_capture(users(args), cache)
    output = args.output_dir / 'build'
    output.mkdir()
    kernel = app.build_kernel(output=output, features=['network-shell-probe'])
    build = json.loads((output / 'kernel-build.json').read_text('utf-8'))
    apps = {name: dict(artifact(output / 'users' / name),
                       audit=config.elf.elf_audit(
                           (output / 'users' / name).read_bytes()))
            for name in IMAGES}
    value = dict(
        schema=SCHEMA, status='guest_passed', source=source, build=build,
        apps=apps, echo_build=app.VFS_ECHO_BUILD, volumes=prepare(app, output),
        guest_boots=3, groups=[], original_uart_commands=list(app.UART_COMMANDS),
        build_cache=str(cache), execution_root=str(ROOT.resolve()),
        cache_environment=environment,
        http_profiles=shared.http_profiles(app, output),
        fixture_controls=fixture.controls(),
        host_network_configuration_changes=False, public_network_connections=0,
        **LIMITS,
    )
    preparation_guard(value['volumes'], apps)
    echo_build_guard(value['echo_build'], apps, value['execution_root'])
    if getattr(args, 'build_only', False):
        save(args.output_dir / 'build-only.json', value)
        print('CLI_VFS_DENIED_BUILD_OK images=9 entries=30 elf_limit=16384',
              flush=True)
        return value
    app.UART_COMMANDS = wire.command_list() + value['original_uart_commands']
    for mode in MODES:
        value['groups'].append(run_boot(args, app, kernel, value, mode))
    validate(value)
    value['replay_controls'] = tamper(value)
    path = args.output_dir / 'guest.json'
    save(path, value)
    replay(path)
    return value


def main():
    """Run the explicit producer or replay one existing guest receipt."""
    parser = argparse.ArgumentParser(description=__doc__)
    platform = ROOT / 'target/platform-tools'
    parser.add_argument('--output-dir', type=Path)
    parser.add_argument('--verify', '--verify-receipt', dest='verify', type=Path)
    parser.add_argument('--cache-root', type=Path, default=build_cache.CACHE_ROOT)
    parser.add_argument('--zig', type=Path,
                        default=platform / 'zig-x86_64-windows-0.14.1/zig.exe')
    parser.add_argument('--qemu', type=Path,
                        default=platform / 'qemu-20260811/qemu-system-x86_64.exe')
    parser.add_argument('--build-only', action='store_true')
    args = parser.parse_args()
    if args.verify:
        replay(args.verify)
        return
    require(args.output_dir is not None, 'explicit fresh output directory')
    run(args)


if __name__ == '__main__':
    main()
