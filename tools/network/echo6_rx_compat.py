"""Run all retained guest gates on new evidence under one source freeze."""
from __future__ import annotations

import copy
from contextlib import contextmanager
import importlib
from pathlib import Path
import sys

sys.dont_write_bytecode = True
ROOT = next(p for p in Path(__file__).resolve().parents
            if (p / 'src/user_runtime/sdk/net/net.h').is_file())
sys.path.append(str(ROOT / 'tools/network'))
import nss_edns_mainline as common
import echo6_rx_guest as profile

SCHEMA = 'elara.echo6-retained-guest-chain.v1'
GROUPS = (('echo4', 10), ('udp6', 2), ('tcp6', 2))
require, read, save, ref = (common.require, common.read,
                           common.save, common.ref)


def integrated():
    """Prevent an uninstalled target copy from compiling or booting."""
    require(Path(__file__).resolve() ==
            ROOT / 'tools/network/echo6_rx_compat.py',
            'echo6-target-compat-cannot-execute')


def specs():
    """Expose the exact retained boot roster without running tools."""
    return [dict(group=name, boots=count) for name, count in GROUPS]


def source_guard(observed, frozen):
    """Bind every historical closure byte to the full current closure."""
    entries = observed['entries']
    require(observed['files'] == len(entries) and bool(entries)
            and all(frozen['entries'].get(name) == digest
                    for name, digest in entries.items()),
            'echo6-complete-retained-source-subclosure')


_scope_active = False


def hub_requested_guard(command, qemu, kernel, directory, cpu):
    """Require the unchanged old hub request before its three-field transform."""
    expected = [qemu, '-machine', 'pc', '-accel', 'tcg', '-cpu', cpu,
        '-smp', '2', '-m', '20M',
        '-object', 'memory-backend-ram,id=mem0,size=10M',
        '-object', 'memory-backend-ram,id=mem1,size=10M',
        '-numa', 'node,nodeid=0,cpus=0,memdev=mem0',
        '-numa', 'node,nodeid=1,cpus=1,memdev=mem1',
        '-numa', 'dist,src=0,dst=1,val=21',
        '-drive', f'file={directory / "unified-irq.raw"},format=raw,if=none,id=asyncblock,cache=writeback',
        '-device', 'virtio-blk-pci,disable-legacy=on,drive=asyncblock,addr=4',
        '-display', 'none', '-serial', 'stdio', '-monitor', 'none',
        '-no-reboot', '-nic', 'none',
        '-device', 'isa-debug-exit,iobase=0xf4,iosize=0x04', '-kernel', kernel]
    for i in range(2):
        expected += ['-netdev', f'hubport,id=n{i},hubid=0', '-device',
            f'virtio-net-pci,disable-legacy=on,netdev=n{i},mac=02:00:00:00:00:0{i+1},addr={i+5}']
    require(list(map(str, command)) == list(map(str, expected)),
            'echo6-retained-exact-original-hub-request')


@contextmanager
def resource_scope():
    """Adapt only RAM; restore every shared function even after failure.

    Capture receives and saves the actual 21 MiB command. The original full
    hub oracle receives a detached command with exactly the inverse three
    values, after requiring the declared 21 MiB profile. No saved raw evidence
    is normalized or overwritten. All wire, pressure and lifecycle gates run.
    """
    global _scope_active
    require(not _scope_active, 'echo6-resource-scope-cannot-nest')
    echo = importlib.import_module('echo_rx_guest')
    ping = importlib.import_module('shell_nss_ring3_acceptance')
    hub = importlib.import_module('unified_irq_acceptance')
    evidence = importlib.import_module('rx_mainline_evidence')
    originals = (echo.vm_command, ping.qemu_args, hub.guests, evidence.vm_guard)

    def echo_command(*args, **kwargs):
        original = list(map(str, originals[0](*args, **kwargs)))
        result = profile.resource_command(original)
        profile.resource_command_guard(result, original)
        return result

    def ping_command(*args, **kwargs):
        original = list(map(str, originals[1](*args, **kwargs)))
        result = profile.resource_command(original)
        profile.resource_command_guard(result, original)
        return result

    def hub_guests(app, kernel, output, mode, *, cpu='max', failure=None):
        capture = app.capture_vm

        def scoped_capture(command, *args, **kwargs):
            hub_requested_guard(command, app.QEMU, kernel, output, cpu)
            original = list(map(str, command))
            result = profile.resource_command(original)
            profile.resource_command_guard(result, original)
            return capture(result, *args, **kwargs)

        app.capture_vm = scoped_capture
        try:
            return originals[2](app, kernel, output, mode, cpu=cpu, failure=failure)
        finally:
            app.capture_vm = capture

    def hub_guard(run, directory):
        normalized = copy.deepcopy(run)
        original = profile.resource_command(run['command'], restore_original=True)
        profile.resource_command_guard(run['command'], original)
        normalized['command'] = original
        return originals[3](normalized, directory)

    _scope_active = True
    try:
        echo.vm_command, ping.qemu_args = echo_command, ping_command
        hub.guests, evidence.vm_guard = hub_guests, hub_guard
        yield
    finally:
        echo.vm_command, ping.qemu_args, hub.guests, evidence.vm_guard = originals
        _scope_active = False


def _original_audit(group, directory, frozen_source):
    """Replay each original full kernel, disk, ELF and wire oracle."""
    import echo6_rx_mainline as mainline
    value = read(directory / 'guest.json')
    mainline.stage_owned(value, directory, group + '-original')
    if group == 'echo4':
        original = importlib.import_module('echo_rx_mainline')
        source_guard(value['source'], frozen_source)
        require(value['source'] == original.snapshot(),
                'echo6-retained-Echo4-current-source')
        original.guest_validate(value)
        require(value['echo']['guest_boots'] == 4
                and value['echo_controls']['guest_boots'] == 2
                and value['ping']['guest_boots'] == 4,
                'echo6-retained-Echo4-all-ten-boots')
        return dict(boots=10, successes=8, designated_failures=2,
                    result=ref(directory / 'guest.json'))
    require(group in ('udp6', 'tcp6'), 'echo6-retained-known-group')
    original = importlib.import_module('tcp6_rx_mainline')
    oracle = importlib.import_module('tcp6_rx_wire')
    source_guard(value['source'], frozen_source)
    require(value['kind'] == ('udp6' if group == 'udp6' else 'tcp6-intx')
            and value['source'] == original.snapshot(),
            'echo6-retained-IPv6-current-source-and-kind')
    if group == 'tcp6':
        require(value.get('wire_semantics') == 'phase_exact_v2',
                'echo6-retained-TCP6-explicit-current-phase-semantics')
    oracle.audit_guest(value, directory, value['source'])
    require(len(value['raw']) == len(value['result']['runs']) == 2
            and value['status'] == 'development_guest_passed',
            'echo6-retained-IPv6-original-cold-warm-pair')
    return dict(boots=2, successes=2, designated_failures=0,
                result=ref(directory / 'guest.json'))


def original_audit(group, directory, frozen_source):
    with resource_scope():
        return _original_audit(group, directory, frozen_source)


def audit(value, directory, frozen_source):
    """Read saved evidence again; never reuse a historical receipt."""
    directory = Path(directory)
    profile.resource_profile_guard(value)
    group = value['group']
    require(value['schema'] == SCHEMA
            and value['status'] == 'retained_guest_chain_passed'
            and value['source'] == frozen_source
            and value['host_network_configuration_changes'] is False
            and value['public_network_connections'] == 0,
            'echo6-retained-composite-source-and-scope')
    expected = original_audit(group, directory / 'original', frozen_source)
    require(value['original'] == expected
            and value['guest_boots'] == dict(GROUPS)[group],
            'echo6-retained-complete-original-gates')
    return expected


def run(output, group, frozen_source):
    """Run original Echo4 ten or original IPv6 cold/warm pair."""
    integrated()
    import echo6_rx_mainline as mainline
    output = mainline.owned_output(output)
    require(group in dict(GROUPS) and not output.exists(),
            'echo6-retained-fresh-output-and-known-group')
    require(mainline.snapshot() == frozen_source,
            'echo6-retained-full-source-before-execution')
    output.mkdir(parents=True)
    original_output = output / 'original'
    with resource_scope():
        if group == 'echo4':
            original = importlib.import_module('echo_rx_mainline')
            original.guest_run(original_output)
        else:
            original = importlib.import_module('tcp6_rx_mainline')
            original_output.mkdir()
            if group == 'tcp6':
                original.guest(original_output, 'tcp6-intx',
                               wire_semantics='phase_exact_v2')
            else:
                original.guest(original_output, 'udp6')
    require(mainline.snapshot() == frozen_source,
            'echo6-retained-full-source-after-execution')
    value = dict(schema=SCHEMA, status='retained_guest_chain_passed',
        source=frozen_source, group=group,resource_profile=profile.resource_profile(),
        guest_boots=dict(GROUPS)[group],
        original=original_audit(group, original_output, frozen_source),
        host_network_configuration_changes=False,
        public_network_connections=0)
    audit(value, output, frozen_source)
    save(output / 'compat.json', value)
    print('ECHO6_RETAINED_OK group=' + group
          + ' boots=' + str(value['guest_boots']), flush=True)
    return value
