"""Build the real eager-library netd profile under original ELF limits."""
from __future__ import annotations
import argparse
import hashlib
import os
from pathlib import Path
import sys
sys.dont_write_bytecode = True
import compiler_memory
from manual_config_service_acceptance import ROOT, execute
from manual_config_io_acceptance import save
import user_dns_pipeline_ring3_acceptance as loader
SDK = ROOT / 'src/user_runtime/sdk'
APP = ROOT / 'src/user_runtime/apps/net_service'


def build(out, zig, capture=execute):
    assert out.is_dir() and zig.is_file()
    library = out / 'net-manual.so'
    flags = [str(value).replace(',-e,_start', '') for value in compiler_memory.flags(zig)]
    linked = capture([*flags, '-DEL_NETD_MANUAL_APPLY=1', '-Wl,-soname,net-manual.so', '-Wl,--version-script=' + str(APP / 'manual_apply/exports.ld'),
        SDK / 'runtime.c', SDK / 'net/manual_config/mod.c', SDK / 'net/manual_config/request/mod.c',
        SDK / 'net/manual_config/request/io/mod.c', SDK / 'net/manual_config/request/reconcile/mod.c',
        APP / 'policy.c', APP / 'manual_apply/mod.c', '-o', library])
    save(out / 'library-build.json', linked)
    assert linked.get('exit_code', linked.get('exit')) == 0, 'library link'
    # A library deliberately has no executable entry. Audit its complete ELF
    # and original total-image bound separately from executable-only checks.
    data = library.read_bytes(); assert len(data) <= 16384
    header, _, programs, sections = compiler_memory._comment_elf(data)
    assert header[4] == 0 and programs and '.dynsym' in sections
    binary = out / 'netd'
    linked_main = capture([*compiler_memory.flags(zig), '-DEL_NETD_MANUAL_APPLY=1',
        '-Wl,--version-script=' + str(ROOT / 'src/script/contract/shell-exports.ld'),
        SDK / 'start.S', SDK / 'runtime.c', SDK / 'threads.c', SDK / 'thread.S',
        SDK / 'net/dhcp/mod.c', APP / 'policy.c', APP / 'mod.c',
        library, '-o', binary])
    save(out / 'netd-build.json', linked_main)
    assert linked_main.get('exit_code', linked_main.get('exit')) == 0, 'netd link'
    # Existing single-ELF loader audit rejects DT_NEEDED by design. The owning
    # Rust eager-linker and Ring3 tests must validate this library pair; do not
    # silently remove dependencies just to pass that single-image predicate.
    main = binary.read_bytes(); assert len(main) <= 16384
    _, _, _, main_sections = compiler_memory._comment_elf(main)
    assert b'net-manual.so\0' in main_sections['.dynstr']['payload']
    value = dict(schema='elara.netd-manual-apply-build.v1', ring3=False, formal_acceptance=False,
        library=dict(bytes=len(data), sha256=hashlib.sha256(data).hexdigest(), entry=header[4]),
        main=dict(bytes=len(main), sha256=hashlib.sha256(main).hexdigest()),
        dependency='net-manual.so', library_build=linked, main_build=linked_main)
    save(out / 'build.json', value)
    print('NETD_MANUAL_APPLY_BUILD_OK main_bytes=' + str(len(main)) + ' library_bytes=' + str(len(data))
          + ' libraries=1 ring3=false formal=false', flush=True)
    return value


def run(out):
    out = out.resolve(); assert out.is_relative_to(ROOT / 'target') and not out.exists()
    out.mkdir(parents=True); temporary=out / 'compiler-temp'; temporary.mkdir()
    os.environ.update(TMP=str(temporary),TEMP=str(temporary),TMPDIR=str(temporary),
        ZIG_LOCAL_CACHE_DIR=str(ROOT / 'target/network-guest-build-cache/zig-local'),
        ZIG_GLOBAL_CACHE_DIR=str(ROOT / 'target/network-guest-build-cache/zig-global'))
    build(out, ROOT / 'target/platform-tools/zig-x86_64-windows-0.14.1/zig.exe')


if __name__ == '__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--out-dir',type=Path,required=True)
    run(parser.parse_args().out_dir)
