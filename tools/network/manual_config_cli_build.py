"""Build netcfg with real image flags and audit the nonloaded-metadata reduction."""
from __future__ import annotations
import argparse
import hashlib
import json
from pathlib import Path
import sys
sys.dont_write_bytecode = True
import compiler_memory as compiler
import dhcp_control_acceptance as dhcp
import user_dns_pipeline_ring3_acceptance as loader
from manual_config_service_acceptance import execute

ROOT = dhcp.ROOT


def run(out, evidence):
    out = out.resolve()
    if not out.is_relative_to(ROOT / 'target') or out.exists():
        raise ValueError('new build evidence directory under target required')
    zig = ROOT / 'target/platform-tools/zig-x86_64-windows-0.14.1/zig.exe'
    script = ROOT / compiler.DISCARD_COMMENTS_SCRIPT
    if not zig.is_file() or script.read_text(encoding='ascii') != compiler.DISCARD_COMMENTS_SOURCE:
        raise AssertionError('existing compiler and unchanged original comment discard script')
    before = dhcp.hashes()
    out.mkdir(parents=True)
    sdk = ROOT / 'src/user_runtime/sdk'
    image = out / 'netcfg.elf'
    command = [*compiler.flags(zig), '-Wl,-T,' + str(script), sdk / 'start.S',
               sdk / 'runtime.c', sdk / 'threads.c', sdk / 'thread.S',
               sdk / 'net/dhcp/mod.c', sdk / 'net/manual_config/mod.c',
               ROOT / 'src/user_runtime/apps/net_dhcp/mod.c', '-o', image]
    compiled = execute(command)
    if compiled['exit_code']:
        raise AssertionError('actual image compiler flags must link')
    audit = loader.elf_audit(image.read_bytes())
    loader.elf_controls(image.read_bytes())
    # An independent run of the metadata comparison with single-byte corruption
    # in every allocated file-backed section must reject; no changed threshold.
    evidence = evidence.resolve()
    if not evidence.is_relative_to(ROOT / 'target'):
        raise ValueError('explicit original metadata evidence under target required')
    previous = json.loads((evidence / 'dhcp-control-acceptance.json').read_text(encoding='utf-8'))
    for relative, digest in previous['sources'].items():
        if Path(relative).suffix in {'.c', '.h', '.S', '.ld'}:
            if hashlib.sha256((ROOT / relative).read_bytes()).hexdigest() != digest:
                raise AssertionError('metadata evidence source no longer matches: ' + relative)
    original = (evidence / 'netcfg-with-comments.elf').read_bytes()
    compact = (evidence / 'netcfg.elf').read_bytes()
    if hashlib.sha256(compact).hexdigest() != previous['elf']['sha256']:
        raise AssertionError('original tested compact ELF identity')
    metadata = dhcp.netcfg_comment_metadata_compare(original, compact)
    _, _, _, sections = compiler._comment_elf(compact)
    rejections = []
    for name, item in sections.items():
        row = item['row']
        if not row[2] & 2 or row[1] == 8 or not row[5]:
            continue
        changed = bytearray(compact)
        changed[row[4]] ^= 1
        try:
            dhcp.netcfg_comment_metadata_compare(original, bytes(changed))
        except AssertionError:
            rejections.append(name)
        else:
            raise AssertionError('changed allocated bytes accepted: ' + name)
    if not rejections or dhcp.hashes() != before:
        raise AssertionError('actual corruption refusals and stable source identity')
    value = dict(schema='elara.manual-config-cli-build.v1', formal_acceptance=False,
                 compile=compiled, elf=audit, metadata=metadata,
                 metadata_inputs={name: hashlib.sha256(data).hexdigest() for name, data in
                                  [('original', original), ('compact', compact)]},
                 metadata_evidence=evidence.relative_to(ROOT).as_posix(),
                 allocated_corruption_rejected=rejections, sources=before,
                 ring3=False, windows_configuration_changes=0)
    receipt = out / 'build.json'
    receipt.write_text(json.dumps(value, ensure_ascii=False, indent=2), encoding='utf-8')
    if json.loads(receipt.read_text(encoding='utf-8')) != value:
        raise AssertionError('build JSON roundtrip')
    print('MANUAL_CONFIG_CLI_BUILD_OK bytes=' + str(audit['bytes']) + ' metadata_controls='
          + str(len(rejections)) + ' ring3=false formal=false', flush=True)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--out-dir', type=Path, required=True)
    parser.add_argument('--metadata-evidence', type=Path, required=True)
    args = parser.parse_args()
    run(args.out_dir, args.metadata_evidence)
