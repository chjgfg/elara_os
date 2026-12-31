"""Exercise the actual supervised netd loop and op17 decoder, not a second client."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import sys

sys.dont_write_bytecode = True
import compiler_memory
import net_service_acceptance as original
from netd_supervision_acceptance import CACHE, ROOT, ZIG

FLAG = '-DEL_NETD_MANAGED_IPV6=1'
CONTROLS = [
    ('reserved', 'if (words[i]) return -EL_INVALID;', 'if (words[i] && 0) return -EL_INVALID;', 'invalid op17 reply unchanged'),
    ('short', 'result != 256 || words[0]', 'result < 255 || words[0]', 'short op17 reply unchanged'),
    ('denied', 'if(started)return started', 'if(started && started!=-13)return started', 'ready requires IPv6 start intent'),
    ('stop', 'if(ipv6_started){', 'if(ipv6_started && 0){', 'retry IPv6 budget then one start and graceful stop'),
    ('start', 'action == EL_V6_START && !words[4]', 'action == EL_V6_START && 0', 'start cannot accept stopped reply'),
]


def sources():
    sdk, app = original.SDK, original.MODULE
    return [sdk / name for name in ('start.S', 'runtime.c', 'threads.c', 'thread.S', 'net/dhcp/mod.c')] + [app / 'policy.c', app / 'mod.c']


def fixture():
    actual = original.source()
    include = '#include "../../sdk/net/managed_ipv6/control.h"'
    header = (original.SDK / 'net/managed_ipv6/control.h').read_text(encoding='utf-8')
    dependency = '#include "../../elara.h"'
    assert actual.count(include) == header.count(dependency) == 1
    return actual.replace(include, header.replace(dependency, '', 1), 1)


def run(out):
    out = out.resolve()
    assert out.is_relative_to(ROOT / 'target') and ZIG.is_file() and not out.exists()
    out.mkdir(parents=True)
    for name in ('local', 'global'):
        path = CACHE / ('zig-' + name)
        assert path.is_dir()
        os.environ['ZIG_' + name.upper() + '_CACHE_DIR'] = str(path)
    before = original.hashes()
    actual = fixture()
    flags = [ZIG, 'cc', '-x', 'c', '-std=c11', '-O1', '-Wall', '-Wextra', '-Werror']
    evidence = dict(sources=before, controls=[], modeled_only=True)
    for name, options in [('compat', []), ('managed', [FLAG])]:
        exe = out / (name + '.exe')
        build = original.run([*flags, *options, '-', '-o', exe], out, text=actual)
        test = original.run([exe], out)
        count = re.fullmatch(r'NET_SERVICE_NATIVE_OK checks=(\d+) host_network_operations=0 boundary=modeled_only\s*', test['output'])
        assert count
        evidence[name] = dict(build=build, test=test, checks=int(count[1]))
    elf = out / 'netd.elf'
    evidence['elf_build'] = original.run([*compiler_memory.flags(ZIG), FLAG, *sources(), '-o', elf], out)
    binary = elf.read_bytes()
    evidence.update(elf_sha256=hashlib.sha256(binary).hexdigest(), elf_bytes=len(binary))
    assert binary[:6] == b'\x7fELF\x02\x01' and len(binary) <= 16384, len(binary)
    for name, old, new, reason in CONTROLS:
        assert actual.count(old) == 1, name
        mutated = actual.replace(old, new, 1)
        exe = out / (name + '.exe')
        build = original.run([*flags, FLAG, '-', '-o', exe], out, text=mutated)
        test = original.run([exe], out, expected=1)
        assert test['output'].strip() == 'NET_SERVICE_NATIVE_FAIL ' + reason
        evidence['controls'].append(dict(name=name, build=build, test=test,
            source_sha256=hashlib.sha256(mutated.encode()).hexdigest()))
    assert original.hashes() == before
    receipt = out / 'managed-native.json'
    receipt.write_text(json.dumps(evidence, indent=2) + '\n', encoding='utf-8')
    assert json.loads(receipt.read_bytes()) == evidence
    print('MANAGED6_NATIVE_OK compat={} managed={} controls={} elf_bytes={}'.format(
        evidence['compat']['checks'], evidence['managed']['checks'], len(CONTROLS), len(binary)), flush=True)
    return evidence


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--out-dir', type=Path, required=True)
    run(parser.parse_args().out_dir)
