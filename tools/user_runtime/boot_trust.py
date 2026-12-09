"""Fixed production TLS roots in the ordinary read-only Elara boot archive.

No host trust store, /data, environment override or test CA is a source.
The reviewed image owns this pin; updating it requires a source commit.
"""
from __future__ import annotations
import hashlib
import io
from pathlib import Path
import tarfile

NAME = "etc/tls/server-auth-roots.bin"
SOURCE = "src/user_runtime/sdk/tls/roots/server-auth-roots.bin"
SHA256 = "76096577343d7bdc6ea6d7476e207a70e04a5a14bddcf54079a30014804e9f8d"
SIZE = 124718


def payload(root: Path) -> bytes:
    data = (root / SOURCE).read_bytes()
    if len(data) != SIZE or hashlib.sha256(data).hexdigest() != SHA256:
        raise ValueError("production boot TLS root bundle differs from reviewed pin")
    return data


def add(archive: tarfile.TarFile, root: Path) -> None:
    data = payload(root)
    names = [member.name.rstrip("/") for member in archive.getmembers()]
    if len(names) != len(set(names)) or NAME in names:
        raise ValueError("duplicate production boot trust path")
    for directory in ["etc", "etc/tls"]:
        if directory in names:
            parent = next(member for member in archive.getmembers()
                          if member.name.rstrip("/") == directory)
            if not parent.isdir() or parent.mode != 0o555:
                raise ValueError("production boot trust parent must be a read-only directory")
            continue
        entry = tarfile.TarInfo(directory)
        entry.type, entry.mode, entry.mtime = tarfile.DIRTYPE, 0o555, 0
        archive.addfile(entry)
    entry = tarfile.TarInfo(NAME)
    entry.mode, entry.mtime, entry.size = 0o444, 0, len(data)
    archive.addfile(entry, io.BytesIO(data))


def audit(volume: bytes) -> dict:
    with tarfile.open(fileobj=io.BytesIO(volume)) as archive:
        names = [member.name.rstrip("/") for member in archive.getmembers()]
        if len(names) != len(set(names)) or names.count(NAME) != 1:
            raise ValueError("exactly one production boot root bundle required")
        member = archive.getmember(NAME)
        if not member.isfile() or member.mode != 0o444 or member.size != SIZE:
            raise ValueError("production boot root member must be fixed read-only data")
        for directory in ["etc", "etc/tls"]:
            parent = archive.getmember(directory)
            if not parent.isdir() or parent.mode != 0o555:
                raise ValueError("production boot trust directory must be read-only")
        data = archive.extractfile(member).read()
        if hashlib.sha256(data).hexdigest() != SHA256:
            raise ValueError("production boot root bytes differ from reviewed pin")
        if any(name.startswith("etc/tls/test-chain") for name in names):
            raise ValueError("test CA fixtures must not enter the default boot image")
    return dict(path=NAME, bytes=SIZE, sha256=SHA256, mode=0o444, test_ca=False)
