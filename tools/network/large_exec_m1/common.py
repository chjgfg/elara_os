"""Bounded candidate infrastructure; importing this module performs no writes."""
from __future__ import annotations
import hashlib
import importlib.util
import json
import os
from pathlib import Path, PurePosixPath
import re
import stat
import subprocess
import sys

sys.dont_write_bytecode = True
ROOT = Path('D:/develop/workspace/rust_workspace/elara_os').resolve()
TOOLS = Path(__file__).resolve().parent
HERE = TOOLS  # Compatibility for module lookup only; never an evidence root.
PREP = ROOT / 'target/next-large-elf-preparation-2026-12-06-r1'
SOURCE_TOOLS = PREP / 'formal-revision15'
INSTALL_TOOLS = ROOT / 'tools/network/large_exec_m1'
EXECUTION_ROOT = ROOT / 'target/m1'
DOC2 = ('docs/network.md', 'docs/network-resume.md')
DOC4 = (*DOC2, 'docs/network-completion-plan.md', 'README.md')
TEST2 = ('tests/fd_cli.rs', 'tests/execution_cli.rs')
TOOL_NAMES = tuple(sorted(('aggregate.py checks.py cold_checks.py common.py contracts.py '
    'driver.py evidence.py execution.py guest.py native.py observer.py README.md regression.py '
    'regression_checks.py regression_README.md toolchain.py verify.py verify_guest.py '
    'verify_native.py prepare_documented.py evidence_bundle.py delivery.py').split()))
CACHE = ROOT / 'target/network-guest-build-cache'
FIXED_C = '45d372c608cc1ab199526581f3df7e4191e846ef'
PREFLIGHT_SHA = '924abe8f8b25e3cfb863bcb45251dfa08836c8f1c6deea3d50b4f687d20bf5a9'
FORMATTED_PREPARATION_SHA = '5c264304e7d4a5015692d6b517bd68cfb02736a6637969b25ba9a46c15315ba4'


def need(ok, gate):
    if not ok:
        raise AssertionError(gate)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def owned(path, *, exists=True):
    path = Path(path)
    if not path.is_absolute():
        path = ROOT / path
    need(path == path.absolute() and path.is_relative_to(ROOT), 'bounded-canonical-project-path')
    need('..' not in path.parts, 'no-parent-path-component')
    for part in (path, *path.parents):
        if part == ROOT.parent:
            break
        need(not part.is_symlink() and not part.is_junction(), 'no-reparse-path')
        if os.path.lexists(part):
            flags = getattr(part.lstat(), 'st_file_attributes', 0)
            need(not flags & getattr(stat, 'FILE_ATTRIBUTE_REPARSE_POINT', 0x400),
                 'no-reparse-path')
    need(path.resolve(strict=exists) == path, 'canonical-project-path')
    if exists:
        need(path.exists(), 'existing-project-path')
    return path


def source_path(name):
    need(isinstance(name, str) and chr(92) not in name, 'posix-source-path')
    p = PurePosixPath(name)
    need(not p.is_absolute() and p.as_posix() == name and '..' not in p.parts, 'relative-source-path')
    return owned(ROOT / name, exists=False)


def ref(path):
    p = owned(path)
    need(p.is_file(), 'reference-regular-file')
    raw = p.read_bytes()
    return dict(path=p.relative_to(ROOT).as_posix(), bytes=len(raw), sha256=sha(raw))


def exact(row):
    need(isinstance(row, dict) and set(row) == {'path', 'bytes', 'sha256'}, 'exact-reference-shape')
    need(ref(row['path']) == row, 'exact-reference-bytes:' + str(row.get('path')))
    return owned(row['path'])


def read(path):
    return json.loads(owned(path).read_bytes())


def write(path, raw):
    p = owned(path, exists=False)
    with p.open('xb') as f:
        need(f.write(raw) == len(raw), 'exclusive-complete-write')
        f.flush()
        os.fsync(f.fileno())
    need(p.read_bytes() == raw, 'write-readback')


def save(path, value):
    write(path, (json.dumps(value, ensure_ascii=False, indent=2) + '\n').encode('utf-8'))
    need(read(path) == value, 'JSON-roundtrip')


def module(name, path):
    p = owned(path)
    spec = importlib.util.spec_from_file_location(name, p)
    result = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(result)
    return result


def original_inputs():
    path = PREP / 'acceptance-route-preflight.json'
    need(ref(path)['sha256'] == PREFLIGHT_SHA, 'original-route-audit-identity')
    value = read(path)
    for row in value['inputs']:
        exact(row)
    return value


def migration_source():
    path = SOURCE_TOOLS / 'migration-source.json'; value = read(path)
    rows = value['original_files']
    need(value['schema'] == 'elara.large-exec.revision5-migration.v1'
         and value['status'] == 'exact_original19_copied_before_revision5_changes'
         and len(rows) == 19 and sum(r['bytes'] for r in rows) == 180984
         and value['source_bundle_sha256'] == sha(json.dumps(rows,sort_keys=True).encode())
         == 'f82a9527aa12c1f52412147aac8d8b1c0b413d28788fffde79b3506637907912',
         'exact-immutable-original19-migration-source')
    for row in rows:
        need(exact(row).parent == PREP / 'formal-candidate', 'original19-candidate-origin-only')
    return ref(path)


def preparation():
    original_inputs()
    migration_source()
    path = PREP / 'prepare_formatted.py'
    need(ref(path)['sha256'] == FORMATTED_PREPARATION_SHA, 'reviewed-explicit-revision4-formatter-helper')
    return module('m1_formal_preparation_revision7', TOOLS / 'prepare_documented.py')


def git(*args, data=None):
    prep = preparation()
    argv = ['git', *map(str, args)]
    result = subprocess.run(argv, input=data, cwd=ROOT, env=prep.git_environment(os.environ),
                            capture_output=True, timeout=120)
    need(result.returncode == 0, 'readonly-Git-failed:' + repr(argv) + ':' + result.stderr.decode('utf-8', 'replace'))
    return result.stdout


def historical_blob_representation(raw, stored):
    """Identify only exact bytes or Git's CRLF-to-LF text representation."""
    need(isinstance(raw, bytes) and isinstance(stored, bytes),
         'historical-blob-byte-inputs')
    if raw == stored:
        return 'exact_raw'
    need(b'\r\n' in raw and raw.replace(b'\r\n', b'\n') == stored,
         'historical-blob-no-content-filter-or-other-transformation')
    return 'crlf_to_lf'


def bind_historical_blob(baseline, name, raw, *, reader):
    """Bind reviewed bytes to a real tree blob without rerunning clean."""
    source_path(name)
    tree = reader('ls-tree', '-z', baseline, '--', name)
    record = re.fullmatch(
        rb'(100644|100755) blob ([0-9a-f]{40})\t'
        + re.escape(name.encode('utf-8')) + b'\0', tree)
    need(record is not None, 'historical-exact-single-regular-tree-blob:' + name)
    mode, oid = (part.decode('ascii') for part in record.groups())
    stored = reader('cat-file', 'blob', oid)
    representation = historical_blob_representation(raw, stored)
    header = b'blob ' + str(len(stored)).encode('ascii') + b'\0'
    need(hashlib.sha1(header + stored).hexdigest() == oid,
         'historical-object-id-matches-stored-bytes:' + name)
    return dict(path=name, raw_sha256=sha(raw), raw_bytes=len(raw),
                stored_sha256=sha(stored), stored_bytes=len(stored),
                representation=representation, committed_blob=oid, mode=mode)


def actual_P(value):
    need(isinstance(value, str) and re.fullmatch('[0-9a-f]{40}', value) and value != FIXED_C,
         'actual-future-delivered-ping6-P-required')


def bundle():
    need(TOOLS in (SOURCE_TOOLS, INSTALL_TOOLS), 'reviewed-candidate-or-installed-tool-location')
    actual = {p.name for p in TOOLS.iterdir() if p.is_file() and p.suffix in ('.py', '.md')}
    need(actual == set(TOOL_NAMES), 'exact-revision5-tool-roster')
    return [ref(TOOLS / name) for name in TOOL_NAMES]


def tooling_sources():
    """Keep candidate provenance distinct from the future installed source path."""
    return [dict(path=(INSTALL_TOOLS / name).relative_to(ROOT).as_posix(),
                 bytes=(origin := ref(SOURCE_TOOLS / name))['bytes'],
                 sha256=origin['sha256'], source=origin) for name in TOOL_NAMES]


def tooling_contract(rows, *, installed):
    need(rows == tooling_sources(), 'exact-reviewed-production-tool-mapping')
    for row in rows:
        target = source_path(row['path'])
        need(target == INSTALL_TOOLS / Path(row['path']).name, 'exact-production-tool-path')
        need(exact(row['source']).read_bytes() == (SOURCE_TOOLS / target.name).read_bytes(),
             'exact-candidate-tool-origin')
        if installed:
            need(ref(target) == {k: row[k] for k in ('path', 'bytes', 'sha256')},
                 'installed-tooling-byte-identity:' + row['path'])
    return {row['path']: exact(row['source']).read_bytes() for row in rows}


def evidence_path_budget(output, relative_names):
    """Pure worst-case original mutation/generated paths; leave Windows headroom."""
    generated = (
        'tests.exe', 'kernel.bin', 'kernel-build.json', 'baremetal.json',
        'shell-contract/x86_64-unknown-none/release/libelara_shell_contract_ffi.a',
        'app/x86_64-unknown-none/release/elara-user-fixture',
        'kernel/x86_64-unknown-none/release/elara-user-kernel',
        'users/interpreted-runtime.o', 'users/libsample.so', 'swap.raw')
    names = tuple(relative_names) + generated
    need(names and all(isinstance(n,str) and n and not PurePosixPath(n).is_absolute()
         and '..' not in PurePosixPath(n).parts and chr(92) not in n for n in names),
         'bounded-relative-evidence-budget-roster')
    # dso-partial-unload and signal-fpu-restore share the maximum length, 18.
    base = Path(output)/'artifacts/regression'/('completion-negative-'+'9'*20)/'dso-partial-unload'
    maximum = max(len(str(base/PurePosixPath(n)).encode('utf-16-le'))//2 for n in names)
    need(maximum <= 239,'original-mutation-and-generated-evidence-path-budget239')
    return maximum


def validate_evidence_paths(output):
    # Import lazily: common has no new import-time reads or dependency cycle.
    import contracts
    return evidence_path_budget(output,
        tuple(p.relative_to(ROOT).as_posix() for p in contracts.test_source_files(ROOT)))


def artifacts_root(output, stage):
    need(stage in ('native', 'guest', 'regression'), 'three-exact-evidence-artifact-domains')
    output = owned(output, exists=False)
    need(output.parent == EXECUTION_ROOT and re.fullmatch('execution-[a-zA-Z0-9_-]+', output.name),
         'explicit-owned-execution-root')
    return owned(output / 'artifacts' / stage, exists=False)


def fresh_output(path):
    p = owned(path, exists=False)
    need(p.parent == EXECUTION_ROOT and re.fullmatch('execution-[a-zA-Z0-9_-]+', p.name), 'fresh-owned-execution-name')
    need(not p.exists() and not os.path.lexists(p), 'preserve-prior-execution')
    validate_evidence_paths(p)
    return p
