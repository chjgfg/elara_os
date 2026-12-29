"""Development netd manual-ownership arbitration using actual loop and SDK."""
from __future__ import annotations
import argparse
import hashlib
import json
from pathlib import Path
import re
import sys
sys.dont_write_bytecode = True
import net_service_acceptance as service
import compiler_memory
import user_dns_pipeline_ring3_acceptance as loader
from manual_config_service_acceptance import execute

ROOT = service.ROOT
APP = ROOT / 'src/user_runtime/apps/net_service'
SDK = ROOT / 'src/user_runtime/sdk'


def source():
    actual = service.source()
    old = (APP / 'native_tests.c').read_text(encoding='utf-8')
    if actual.count(old) != 1:
        raise AssertionError('unique actual legacy native fixture')
    actual = actual.replace(old, (APP / 'manual_config/native_tests.c').read_text(encoding='utf-8'), 1)
    parts = []
    for path, include in [
        (SDK / 'net/manual_config/manual_config.h', '#include "../../elara.h"'),
        (SDK / 'net/manual_config/mod.c', '#include "manual_config.h"'),
        (APP / 'manual_config/mod.h', '#include "../../../sdk/net/manual_config/manual_config.h"'),
    ]:
        data = path.read_text(encoding='utf-8')
        if data.count(include) != 1:
            raise AssertionError('actual single include ' + str(path))
        parts.append(data.replace(include, '', 1))
    include = '#include "manual_config/mod.h"'
    if actual.count(include) != 1:
        raise AssertionError('production loop owns manual integration')
    return '#define EL_NETD_MANUAL_CONFIG 1\n' + actual.replace(include, '\n'.join(parts), 1)


def run(out):
    out = out.resolve()
    if not out.is_relative_to(ROOT / 'target') or out.exists():
        raise ValueError('new target evidence required')
    zig = ROOT / 'target/platform-tools/zig-x86_64-windows-0.14.1/zig.exe'
    if not zig.is_file():
        raise FileNotFoundError(zig)
    before = service.hashes()
    actual = source();encoded = actual.encode('utf-8')
    out.mkdir(parents=True)
    (out / 'source.c').write_bytes(encoded)
    flags = [zig, 'cc', '-x', 'c', '-std=c11', '-O1', '-Wall', '-Wextra', '-Werror']
    binary = out / 'native.exe'
    build = execute([*flags, '-', '-o', binary], encoded)
    if build['exit_code']:
        raise AssertionError('strict actual netd/manual compilation')
    tested = execute([binary])
    match = re.search(r'NETD_MANUAL_NATIVE_OK checks=(\d+)', tested['stdout'])
    if tested['exit_code'] or not match:
        raise AssertionError('all actual supervised loop assertions')
    controls = []
    for name, old, new, assertion in [
        ('manual-hold', 'if(ownership==NETD_MANUAL_HOLD){', 'if(ownership==NETD_MANUAL_HOLD&&0){',
         'manual applied or retiring ownership suppresses all DHCP calls'),
        ('budget-wait', 'if(ownership==NETD_MANUAL_WAIT)goto wait_next;', 'if(ownership==NETD_MANUAL_WAIT&&0)goto wait_next;',
         'manual applied or retiring ownership suppresses all DHCP calls'),
        ('service-clock', 'state->have_service&&now<state->service_ms',
         'state->have_service&&now<state->service_ms&&0',
         'manual service time reversal stops before reusing configuration'),
        ('manual-post-clock', 'decision=netd_clock(&state,el_ticks(),limited,deadline);\n            if(decision!=NETD_CONTINUE)break;',
         'decision=NETD_CONTINUE;\n            if(decision!=NETD_CONTINUE)break;',
         'manual delayed reply rechecks original absolute tick deadline before Ready'),
    ]:
        expected = 2 if name == 'service-clock' else 1
        if actual.count(old) != expected:
            raise AssertionError('exact actual gate count ' + name)
        # The shared policy has the same reversal expression; remove only the
        # manual observer occurrence, which follows the original policy.
        changed = actual.rsplit(old, 1) if name == 'service-clock' else actual.split(old, 1)
        mutation = (changed[0] + new + changed[1]).encode('utf-8')
        (out / (name + '.c')).write_bytes(mutation)
        binary = out / (name + '.exe')
        compiled = execute([*flags, '-', '-o', binary], mutation)
        if compiled['exit_code']:
            raise AssertionError('necessity strictly compiles ' + name)
        failed = execute([binary])
        if failed['exit_code'] != 1 or 'NETD_MANUAL_NATIVE_FAIL ' + assertion not in failed['stderr']:
            raise AssertionError('specified business assertion ' + name)
        controls.append(dict(name=name, compile=compiled, failure=failed,
                             source_sha256=hashlib.sha256(mutation).hexdigest(),
                             binary_sha256=hashlib.sha256(binary.read_bytes()).hexdigest()))
    image = out / 'netd.elf'
    freestanding = execute([*compiler_memory.flags(zig), '-DEL_NETD_MANUAL_CONFIG=1',
        '-Wl,--version-script=' + str(ROOT/'src/script/contract/shell-exports.ld'),
        SDK / 'start.S', SDK / 'runtime.c', SDK / 'threads.c', SDK / 'thread.S',
        SDK / 'net/dhcp/mod.c', SDK / 'net/manual_config/mod.c',
        APP / 'policy.c', APP / 'mod.c', '-o', image])
    if freestanding['exit_code']:
        raise AssertionError('actual release-mode netd links')
    audit = loader.elf_audit(image.read_bytes())
    if service.hashes() != before:
        raise AssertionError('single netd/SDK source identity')
    value = dict(schema='elara.manual-config-netd-development.v1', formal_acceptance=False,
                 sources=before, native_compile=build, native=tested, checks=int(match[1]),
                 controls=controls, freestanding=freestanding, elf=audit,
                 source_sha256=hashlib.sha256(encoded).hexdigest(), ring3=False,
                 windows_configuration_changes=0)
    receipt = out / 'netd.json'
    receipt.write_text(json.dumps(value, ensure_ascii=False, indent=2), encoding='utf-8')
    if json.loads(receipt.read_text(encoding='utf-8')) != value:
        raise AssertionError('netd JSON roundtrip')
    print('NETD_MANUAL_DEVELOPMENT_OK checks=' + str(value['checks']) + ' controls=4 elf_bytes='
          + str(audit['bytes']) + ' ring3=false formal=false', flush=True)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--out-dir', type=Path, required=True)
    run(parser.parse_args().out_dir)
