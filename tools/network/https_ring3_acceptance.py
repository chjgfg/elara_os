"""Formal same-source Ring3 TLS fixture matrix; never claims public HTTPS."""
from __future__ import annotations
import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import time
sys.dont_write_bytecode = True
import tls_provider as provider

ROOT = provider.ROOT
CASES = [
    ('allow-tls13', 'allow', '1.3'),
    ('allow-tls12', 'allow', '1.2'),
    ('wrong-host', 'wrong-host', '1.3'),
    ('expired-cert', 'expired-cert', '1.3'),
    ('untrusted-root', 'untrusted-root', '1.3'),
    ('tcp-denied', 'tcp-denied', '1.3'),
    ('time-denied', 'time-denied', '1.3'),
    ('entropy-denied', 'entropy-denied', '1.3'),
    ('bad-handshake', 'bad-handshake', '1.3'),
]


def run(out: Path) -> None:
    provider.require(out.is_relative_to(ROOT/'target') and not out.exists(), 'fresh target evidence')
    out.mkdir(parents=True)
    source = provider.source_identity()
    provider.save(out/'source.json', source)
    rows = []
    for name, control, version in CASES:
        case = out/name
        command = [sys.executable, '-X', 'utf8', '-B', '-u',
                   str(ROOT/'tools/network/https_shell.py'), '--output', str(case),
                   '--control', control, '--tls-version', version]
        started = time.monotonic()
        result = subprocess.run(command, cwd=ROOT, capture_output=True, text=True,
                                encoding='utf-8', errors='replace', timeout=1200)
        provider.save(out/(name+'-command.json'), dict(command=command, exit_code=result.returncode,
            seconds=round(time.monotonic()-started, 3), stdout_sha256=hashlib.sha256(result.stdout.encode()).hexdigest(),
            stderr_sha256=hashlib.sha256(result.stderr.encode()).hexdigest(),
            stdout_tail=result.stdout[-12000:], stderr_tail=result.stderr[-12000:]))
        provider.require(result.returncode == 0, name+' fixture command failed; raw case output retained')
        development = json.loads((case/'development.json').read_text(encoding='utf-8'))
        provider.require(development['source'] == source, name+' frozen source identity')
        rows.append(dict(name=name, control=control, tls_version=version,
                         development_sha256=provider.digest(case/'development.json'),
                         kernel_sha256=provider.digest(case/'kernel.bin'),
                         elf_sha256=provider.digest(case/'net_https.elf')))
        provider.require(provider.source_identity() == source, name+' source unchanged')
        print('HTTPS_RING3_CASE_RESULTS_OK case='+name+' exit='+str(result.returncode), flush=True)
    files = {p.relative_to(out).as_posix():dict(bytes=p.stat().st_size,sha256=provider.digest(p))
             for p in sorted(out.rglob('*')) if p.is_file()}
    record = dict(schema='elara.https-ring3.v1',
        status='formal_results_complete_pending_independent_verification',
        source=source, source_sha256=hashlib.sha256(json.dumps(source,sort_keys=True).encode()).hexdigest(),
        cases=rows, case_count=len(rows), files=files,
        tools={name:provider.digest(ROOT/name) for name in [
            'target/platform-tools/qemu-20260811/qemu-system-x86_64.exe',
            'target/platform-tools/zig-x86_64-windows-0.14.1/zig.exe']},
        fixture_only=True, public_https=False, production_time=False, production_roots=False,
        host_network_configuration_changes=0, public_connections=0)
    provider.save(out/'full.json', record)
    provider.require(json.loads((out/'full.json').read_text(encoding='utf-8')) == record, 'formal results receipt roundtrip')
    print('HTTPS_RING3_FORMAL_RESULTS_OK cases='+str(len(rows))+' public_https=false', flush=True)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--out-dir', type=Path, required=True)
    args = parser.parse_args()
    run((ROOT/args.out_dir).resolve())
