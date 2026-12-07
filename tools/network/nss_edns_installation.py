"""Target-only USTAR installer, preserving the actual original loader gates."""
from pathlib import Path
from types import SimpleNamespace
import ast
import hashlib
import io
import re
import struct
import tarfile

ROOT = Path(__file__).resolve().parents[2]
MIB = 1024 * 1024
MEMBER = 'bin/nss-edns-seeded'
ARCHIVE_SOURCE = 'src/user_runtime/archive.rs'
CAPACITY_TAG = 'original BootArchive regular-file capacity'


def require(value, gate):
    if not value:
        raise AssertionError(gate)


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def sha(path):
    return digest(Path(path).read_bytes())


def original_gates():
    """Execute only exact AST functions from the existing original runners."""
    namespace = dict(ROOT=ROOT, ARCHIVE_SOURCE=ARCHIVE_SOURCE,
        CAPACITY_TAG=CAPACITY_TAG, require=require, sha=sha, re=re, io=io,
        tarfile=tarfile, struct=struct, hashlib=hashlib,
        n=SimpleNamespace(require=require))
    sources = [('tools/network/dhcp_shell_nss_acceptance.py', ['archive_preflight']),
               ('tools/network/user_dns_pipeline_ring3_acceptance.py', ['elf_audit', 'elf_controls'])]
    for relative, names in sources:
        path = ROOT / relative
        tree = ast.parse(path.read_text(encoding='utf-8'))
        nodes = [node for node in tree.body if isinstance(node, ast.FunctionDef) and node.name in names]
        require({node.name for node in nodes} == set(names), 'exact-original-gate-functions')
        exec(compile(ast.Module(body=nodes, type_ignores=[]), str(path), 'exec'), namespace)
    return namespace


def members(data):
    result = []
    with tarfile.open(fileobj=io.BytesIO(data), mode='r:') as handle:
        for item in handle.getmembers():
            result.append(dict(name=item.name, type=item.type.hex(), mode=item.mode,
                size=item.size, uid=item.uid, gid=item.gid, uname=item.uname, gname=item.gname,
                mtime=item.mtime, linkname=item.linkname, devmajor=item.devmajor, devminor=item.devminor,
                payload_sha256=digest(handle.extractfile(item).read()) if item.isfile() else None))
    return result


def install_archive(base, helper):
    """Append one executable without deleting, renaming, or weakening any original."""
    gates = original_gates()
    before = members(base)
    require(len(before) == 29 and all(row['type'] in ('30', '00') for row in before),
            'exact-original-29-regular-member-shape')
    require(MEMBER not in {row['name'] for row in before}, 'no-helper-shadow')
    gates['archive_preflight'](base)
    require(len(helper) <= 16384, 'unchanged-original-helper-16KiB-limit')
    elf = gates['elf_audit'](helper)
    destination = io.BytesIO()
    with tarfile.open(fileobj=destination, mode='w', format=tarfile.USTAR_FORMAT) as archive:
        with tarfile.open(fileobj=io.BytesIO(base), mode='r:') as original:
            for item in original.getmembers():
                payload = original.extractfile(item).read()
                if payload.startswith(b'\x7fELF'):
                    require(len(payload) <= 16384, 'unchanged-original-each-ELF-16KiB-limit')
                archive.addfile(item, io.BytesIO(payload))
        item = tarfile.TarInfo(MEMBER)
        item.mode, item.size, item.mtime = 0o111, len(helper), 0
        archive.addfile(item, io.BytesIO(helper))
    result = destination.getvalue()
    require(len(result) <= MIB, 'unchanged-original-one-MiB-archive-limit')
    result += bytes(MIB - len(result))
    after = members(result)
    require(after[:-1] == before and len(after) == 30, 'all-original-metadata-and-payload-preserved')
    capacity = gates['archive_preflight'](result)
    require(capacity['regular_files'] == 30 and capacity['regular_file_limit'] == 32,
            'real-original-30-of-32-capacity')
    return result, dict(before_members=before, after_members=after, capacity=capacity,
                        helper_bytes=len(helper), helper_elf=elf, archive_sha256=digest(result))


def install_disk(path, helper):
    """Modify only the original one-MiB archive region of a new build disk."""
    path = Path(path).resolve()
    require(path.is_relative_to(ROOT / 'target'), 'new-owned-build-disk-only')
    raw = path.read_bytes()
    require(len(raw) == 16 * MIB, 'original-sixteen-MiB-disk')
    require(raw[-512:-508] == b'ELAR' and raw[-260] == 73, 'original-async-tail-fixture')
    archive, receipt = install_archive(raw[MIB:2*MIB], helper)
    result = raw[:MIB] + archive + raw[2*MIB:]
    require(result[:MIB] == raw[:MIB] and result[2*MIB:] == raw[2*MIB:], 'only-archive-region-modified')
    path.write_bytes(result)
    require(path.read_bytes() == result, 'whole-disk-install-readback')
    receipt.update(before_disk_sha256=digest(raw), disk_sha256=digest(result),
                   tail_sha256=digest(result[-512:]), bytes=len(result), actual_disk_installed=True)
    return receipt
