"""Build the bounded live-handle observer, not a formal or Ring3 acceptance."""
from pathlib import Path
import argparse
import hashlib
import os
import sys
sys.dont_write_bytecode = True
import compiler_memory
from manual_config_service_acceptance import ROOT, execute
from manual_config_io_acceptance import save
import user_dns_pipeline_ring3_acceptance as loader

SDK = ROOT/'src/user_runtime/sdk'
APP = ROOT/'src/user_runtime/apps/net_manual_live/mod.c'


def run(out, *, app=APP, name='net-manual-live'):
    out = out.resolve()
    assert out.is_relative_to(ROOT/'target/network-manual-apply') and not out.exists()
    out.mkdir(parents=True)
    temporary = out/'compiler-temp'; temporary.mkdir()
    os.environ.update(TMP=str(temporary),TEMP=str(temporary),TMPDIR=str(temporary),
        ZIG_LOCAL_CACHE_DIR=str(ROOT/'target/network-guest-build-cache/zig-local'),
        ZIG_GLOBAL_CACHE_DIR=str(ROOT/'target/network-guest-build-cache/zig-global'))
    zig = ROOT/'target/platform-tools/zig-x86_64-windows-0.14.1/zig.exe'
    sources = [SDK/'start.S',SDK/'runtime.c',SDK/'threads.c',SDK/'thread.S',
        SDK/'net/manual_config/mod.c',SDK/'net/manual_config/request/mod.c',
        SDK/'net/manual_config/request/io/mod.c',SDK/'net/dns_config/mod.c',
        SDK/'net/dns_config/binding.c',app]
    assert zig.is_file() and all(p.is_file() for p in sources)
    elf = out/name
    result = execute([*compiler_memory.flags(zig),*sources,'-o',elf])
    save(out/'build-command.json',result)
    assert result['exit_code'] == 0
    data = elf.read_bytes(); audit = loader.elf_audit(data)
    assert len(data) <= 16384 and not audit['wx'] and not audit['needed'] and not audit['undefined']
    save(out/'build.json',dict(status='build_passed',ring3=False,formal_acceptance=False,
        source_sha256=hashlib.sha256(app.read_bytes()).hexdigest(),elf=audit,
        actual_sources={p.relative_to(ROOT).as_posix():hashlib.sha256(p.read_bytes()).hexdigest()
            for p in sorted(set(sources)|set(SDK.rglob('*.h'))|{APP.parent/'support.h'})},
        elf_sha256=hashlib.sha256(data).hexdigest(),source_files=[p.relative_to(ROOT).as_posix() for p in sources]))
    print('MANUAL_LIVE_BUILD_OK elf_bytes='+str(len(data))+' ring3=false formal=false',flush=True)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--out-dir',type=Path,required=True)
    run(parser.parse_args().out_dir)
