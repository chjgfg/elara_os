"""Development-only necessity controls for actual netcfg manual parser/renderer."""
from __future__ import annotations
import argparse
import hashlib
import json
from pathlib import Path
import sys
sys.dont_write_bytecode = True
import dhcp_control_acceptance as dhcp
from manual_config_service_acceptance import execute

ROOT = dhcp.ROOT


def run(out):
    out = out.resolve()
    if not out.is_relative_to(ROOT / 'target') or out.exists():
        raise ValueError('new evidence directory under target required')
    zig = ROOT / 'target/platform-tools/zig-x86_64-windows-0.14.1/zig.exe'
    if not zig.is_file():
        raise FileNotFoundError(zig)
    source = dhcp.native_source()
    before = dhcp.hashes()
    out.mkdir(parents=True)
    (out / 'source.c').write_bytes(source.encode('utf-8'))
    flags = [zig, 'cc', '-x', 'c', '-std=c11', '-O1', '-Wall', '-Wextra', '-Werror']
    binary = out / 'native.exe'
    build = execute([*flags, '-', '-o', binary], source.encode('utf-8'))
    if build['exit_code']:
        raise AssertionError('strict actual positive compile')
    positive = execute([binary])
    if positive['exit_code'] or 'MANUAL_CONFIG_CLI_NATIVE_OK' not in positive['stdout']:
        raise AssertionError('actual positive must pass before controls')
    rows = []
    for name, old, new, assertion in [
        ('pending-exit', 'return el_manual_word(status.bytes,32)>=2?75:0;',
         'return el_manual_word(status.bytes,32)>=2?0:0;',
         'pending manual control is explicit exit75 without automatic retries'),
        ('pending-label', 'state==1?"    active ":"    requested "',
         'state==1?"    active ":"    active "',
         'pending payload is never rendered as active configuration'),
        ('trailing-address', '!manual_cidr(&p,address,&bits)||*p||!el_manual_config_init',
         '!manual_cidr(&p,address,&bits)||!el_manual_config_init',
         'invalid manual address never reaches configuration syscall'),
        ('duplicate-dns', 'if(dns_seen&(1U<<slot))return 0;',
         'if((dns_seen&(1U<<slot))&&slot>1)return 0;',
         'duplicate options never silently overwrite requested configuration'),
    ]:
        if source.count(old) != 1:
            raise AssertionError('unique actual gate ' + name)
        changed = source.replace(old, new, 1).encode('utf-8')
        (out / (name + '.c')).write_bytes(changed)
        binary = out / (name + '.exe')
        compiled = execute([*flags, '-', '-o', binary], changed)
        if compiled['exit_code']:
            raise AssertionError('necessity must strictly compile ' + name)
        failed = execute([binary])
        if failed['exit_code'] != 1 or 'NET_DHCP_NATIVE_FAIL ' + assertion not in failed['stderr']:
            raise AssertionError('designated business failure ' + name)
        rows.append(dict(name=name, compile=compiled, failure=failed,
                         source_sha256=hashlib.sha256(changed).hexdigest(),
                         binary_sha256=hashlib.sha256(binary.read_bytes()).hexdigest()))
    if dhcp.hashes() != before:
        raise AssertionError('source drift during controls')
    value = dict(schema='elara.manual-config-cli-controls.v1', formal_acceptance=False,
                 sources=before, positive_compile=build, positive=positive, controls=rows,
                 ring3=False, windows_configuration_changes=0)
    receipt = out / 'controls.json'
    receipt.write_text(json.dumps(value, ensure_ascii=False, indent=2), encoding='utf-8')
    if json.loads(receipt.read_text(encoding='utf-8')) != value:
        raise AssertionError('controls JSON roundtrip')
    print('MANUAL_CONFIG_CLI_CONTROLS_OK compiled=4 designated_failures=4 formal=false', flush=True)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--out-dir', type=Path, required=True)
    run(parser.parse_args().out_dir)
