"""Finite M1 evidence export, exact-byte reimport, and cold verification.

No work occurs at import. A bundle is created only from real verified output.
It contains execution artifacts and explicitly selected file references,
never cache directories. Exact historical dependencies are identified as such.
Platform tools remain separately pinned external
dependencies. Milestone, roundtrip, and delivery seals are deliberately outside
their own archive and must be retained alongside it. This module never cleans.
"""
from __future__ import annotations

from enum import Enum
import hashlib
import io
import json
import os
from pathlib import Path, PurePosixPath
import re
import stat
import sys
from unittest.mock import patch
import warnings
import zipfile

import common as c

SCHEMA = "elara.large-exec.evidence-bundle.v1"
ARCHIVE = "evidence-bundle.zip"
SIDECAR = "evidence-bundle-roundtrip.json"
MANIFEST = "bundle-manifest.json"
EXECUTION_ROOT = c.EXECUTION_ROOT
ROOT_FILES = frozenset((
    "freeze.json", "source.zip", "acceptance.json", "verification.json",
))
ROOT_DIRS = frozenset(("native", "guest", "regression", "artifacts"))
OUTSIDE_SEALS = (
    "milestone.json", SIDECAR, "delivery.json", "delivery-journal",
    "delivery-verification.json",
)
CHUNK = 1024 * 1024


def need(ok: bool, gate: str) -> None:
    """Reject a failed finite bundle contract."""
    if not ok:
        raise AssertionError(gate)


def safe_name(name: str) -> str:
    """Accept one canonical portable relative member, without traversal."""
    need(isinstance(name, str) and name, "bundle-member-name-string")
    p = PurePosixPath(name)
    need(
        not p.is_absolute() and p.as_posix() == name
        and all(part not in ("", ".", "..") for part in p.parts)
        and not re.search(r'[\\<>:"|?*\x00-\x1f]', name)
        and all(not part.endswith((".", " ")) for part in p.parts)
        and all(not re.fullmatch(
            r"(?i)(CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9])(?:\..*)?", part
        ) for part in p.parts), "bundle-canonical-relative-member",
    )
    return name


def unique_names(names: list[str]) -> None:
    """Reject duplicate and Windows case-alias member names."""
    checked = list(map(safe_name, names))
    need(
        len(checked) == len(set(map(str.casefold, checked))),
        "bundle-no-duplicate-or-case-alias-members",
    )
    folded = set(map(str.casefold, checked))
    need(all(parent.as_posix() not in folded
             for name in folded for parent in PurePosixPath(name).parents
             if parent.as_posix() != "."),
         "bundle-no-file-member-used-as-parent-directory")


def canonical(path: Path, *, exists: bool = True) -> Path:
    """Reject symlink/junction traversal before any filesystem operation."""
    p = Path(path)
    need(p.is_absolute() and ".." not in p.parts, "bundle-absolute-path")
    need(p.absolute() == p, "bundle-unambiguous-path")
    for part in (p, *p.parents):
        need(
            not part.is_symlink() and not part.is_junction(),
            "bundle-no-reparse-path",
        )
        if os.path.lexists(part):
            flags = getattr(part.lstat(), "st_file_attributes", 0)
            need(not flags & getattr(
                stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400
            ), "bundle-no-Windows-reparse-attribute")
    need(p.resolve(strict=exists) == p, "bundle-canonical-path")
    if exists:
        need(p.exists(), "bundle-existing-path")
    return p


def file_digest(path: Path) -> tuple[int, str]:
    """Hash a regular file in bounded memory, without following links."""
    p = canonical(path)
    before = p.stat()
    need(stat.S_ISREG(before.st_mode), "bundle-regular-file-only")
    digest = hashlib.sha256()
    size = 0
    with p.open("rb") as stream:
        for block in iter(lambda: stream.read(CHUNK), b""):
            size += len(block)
            digest.update(block)
    after = p.stat()
    need(
        (before.st_size, before.st_mtime_ns, before.st_ino)
        == (after.st_size, after.st_mtime_ns, after.st_ino)
        and size == after.st_size, "bundle-source-stable-during-read",
    )
    return size, digest.hexdigest()


def reference(path: Path, *, external: bool = False) -> dict:
    """Identify exact bytes, with an explicit external-file distinction."""
    p = canonical(path)
    size, digest = file_digest(p)
    if external:
        name = str(p)
    else:
        need(p.is_relative_to(c.ROOT), "bundle-owned-project-file")
        need(p.stat().st_nlink == 1, "bundle-no-hardlinked-member")
        name = safe_name(p.relative_to(c.ROOT).as_posix())
    return dict(path=name, bytes=size, sha256=digest)


def execution_path(output: Path) -> Path:
    """Restrict formal output to its one existing preparation parent."""
    p = canonical(Path(output))
    need(
        p.parent == EXECUTION_ROOT
        and re.fullmatch(r"execution-[A-Za-z0-9_-]+", p.name)
        and p.is_dir(), "bundle-real-formal-execution-directory",
    )
    return p


def external_dependencies(frozen: dict) -> list[dict]:
    """Pin known platform inputs without packing tool or build-cache trees."""
    tools = frozen["toolchain"]["files"]
    paths = {canonical(Path(row["path"])) for row in tools.values()}
    qemu = canonical(Path(tools["qemu-system-x86_64"]["path"])).parent
    paths.add(c.ROOT / (
        "target/platform-tools/ubuntu-24.04-minimal-cloudimg-amd64.img"
    ))
    paths.add(qemu / "qemu-img.exe")
    paths.add(canonical(Path(sys.executable)))
    for name in ("edk2-x86_64-code.fd", "edk2-i386-vars.fd"):
        found = list(qemu.rglob(name))
        need(len(found) == 1, "bundle-one-fixed-firmware:" + name)
        paths.add(found[0])
    result = [reference(p, external=True) for p in sorted(paths)]
    for row in tools.values():
        need(
            reference(Path(row["path"]), external=True) == row,
            "bundle-frozen-external-tool-bytes",
        )
    return result


def _json_references(value):
    """Yield exact reference-shaped objects without guessing path strings."""
    if isinstance(value, dict):
        if set(value) == {"path", "bytes", "sha256"}:
            yield value
        for child in value.values():
            yield from _json_references(child)
    elif isinstance(value, list):
        for child in value:
            yield from _json_references(child)


def _referenced_path(row: dict, origin: Path, external: dict) -> Path | None:
    """Resolve exact root, local archive or owned absolute references."""
    need(
        type(row["bytes"]) is int and row["bytes"] >= 0
        and isinstance(row["sha256"], str)
        and re.fullmatch(r"[0-9a-f]{64}", row["sha256"]),
        "bundle-exact-reference-shape",
    )
    name = row["path"]
    p = Path(name)
    if p.is_absolute():
        p = canonical(p)
        if str(p) in external:
            need(external[str(p)] == row,
                 "bundle-fixed-external-reference-byte-identity")
            return None
        need(p.is_relative_to(c.ROOT)
             and file_digest(p) == (row["bytes"], row["sha256"]),
             "bundle-only-exact-owned-absolute-reference")
        return p
    safe_name(name)
    choices = {c.ROOT / name, origin.parent / name}
    matching = [
        candidate for candidate in choices
        if candidate.is_file() and file_digest(candidate)
        == (row["bytes"], row["sha256"])
    ]
    need(len(matching) == 1, "bundle-one-exact-referenced-file:" + name)
    chosen = canonical(matching[0])
    if str(chosen) in external:
        need(
            file_digest(chosen) == (row["bytes"], row["sha256"]),
            "bundle-external-reference-byte-identity",
        )
        return None
    return chosen


def _output_files(output: Path) -> list[Path]:
    """Inventory only the fixed formal evidence/artifact roots, not caches."""
    need(
        all((output / name).is_file() for name in ROOT_FILES),
        "bundle-all-four-real-formal-roots",
    )
    permitted = ROOT_FILES | ROOT_DIRS | {ARCHIVE, *OUTSIDE_SEALS}
    need(
        all(p.name in permitted for p in output.iterdir()),
        "bundle-no-unclassified-output-entry",
    )
    files = [output / name for name in sorted(ROOT_FILES)]
    for name in sorted(ROOT_DIRS):
        directory = canonical(output / name)
        need(directory.is_dir(), "bundle-existing-formal-subdirectory")
        for p in sorted(directory.rglob("*")):
            canonical(p)
            if p.is_file():
                need(
                    p.name != "failed.json" or name == "artifacts"
                    or p.is_relative_to(output / "guest/source"),
                    "bundle-no-failed-formal-stage",
                )
                files.append(p)
    return files


class Role(str, Enum):
    """Separate opaque source bytes from finite evidence dependencies."""

    SOURCE_BLOB = "source_blob"
    CURRENT_EVIDENCE = "current_evidence"
    PREPARATION = "preparation_provenance"
    HISTORICAL = "exact_historical_dependency"


class Closure:
    """Accumulate explicit files; adding JSON never implicitly follows it."""

    def __init__(self, external):
        self.external, self.rows, self.roles = external, {}, {}

    def add(self, path, role):
        need(isinstance(role, Role), "bundle-explicit-file-role-required")
        path = canonical(path)
        if str(path) in self.external:
            return path
        row = reference(path)
        name = row["path"]
        need(not path.is_relative_to(c.CACHE) or role is Role.HISTORICAL,
             "bundle-only-exact-historical-cache-dependency")
        if name in self.rows:
            need(self.rows[name] == row, "bundle-stable-repeated-file")
        self.rows[name] = row
        self.roles.setdefault(name, set()).add(role.value)
        return path

    def exact(self, row, origin, role):
        path = _referenced_path(row, origin, self.external)
        return None if path is None else self.add(path, role)



def _historical_cache_profile_rows(value, sealed_reference):
    """Canonicalize only two exact legacy ROOT-relative Windows references."""
    need(sealed_reference == dict(
        path="target/network-native-cache-profile-2026-12-06-r1/run-r3/delivery.json",
        bytes=2475,
        sha256="9f73632a8df56a580fa8554402a1e13d6d5c97049528581920e23881b911e275",
    ), "bundle-fixed-cache-profile-delivery-bytes")
    need(value["schema"] == "elara.native-cache-profile.delivery.v1"
         and value["status"] == "merged_main_both_remotes_verified",
         "bundle-fixed-cache-profile-delivery-schema-status")
    expected = {
        "receipt": dict(
            path="docs/network-native-cache-profile-acceptance-2026-12-06.json",
            bytes=11748,
            sha256="b9c4cf495371157b3360aa4a681027c8c42bfdd1f2fd1290a706cef2d0b82e5a",
        ),
        "verification": dict(
            path="target/network-native-cache-profile-2026-12-06-r1/run-r3/verification.json",
            bytes=736,
            sha256="836e42e1dda50b41ba1d22e8a86da42739b51865f277df0f89ddd53b4b084d2d",
        ),
    }
    for key, row in expected.items():
        need(value[key] == dict(row, path=row["path"].replace("/", chr(92))),
             "bundle-fixed-cache-profile-raw-reference:" + key)
        safe_name(row["path"])
    return expected


def _history_files(delivery, closure):
    """Mirror the reviewed P helper's actual sealed reads, not old runs.

    P result records require stdout/stderr; Echo6 predecessor command JSONs
    are exact sealed blobs only. Neither receipt's old guest/native trees nor
    frozen source JSON blobs imply another historical execution dependency.
    """
    role = Role.HISTORICAL
    origin = c.ROOT / delivery["path"]
    path = closure.exact(delivery, origin, role)
    value = c.read(path)
    need(value["schema"] == "elara.ping6-command.delivery.v1",
         "bundle-exact-historical-P-delivery-schema")
    sealed = value["sealed_inputs"]
    for row in sealed.values():
        closure.exact(row, path, role)
    for row in value["commands"]:
        command = closure.exact(row, path, role)
        record = c.read(command)
        for key in ("stdout", "stderr"):
            closure.exact(record[key], command, role)
    frozen_path = c.ROOT / sealed["frozen"]["path"]
    frozen = c.read(frozen_path)
    closure.exact(frozen["archive"], frozen_path, role)
    # P source entries are already captured as current support or the17
    # proposal preimages. The complete historical archive preserves P bytes.
    echo_path = c.ROOT / sealed["prior_delivery"]["path"]
    echo = c.read(echo_path)
    need(echo["schema"] == "elara.echo6-rx.delivery.v1",
         "bundle-exact-historical-Echo6-delivery-schema")
    for row in [*echo["sealed_inputs"].values(), *echo["commands"]]:
        closure.exact(row, echo_path, role)
    route_path = c.ROOT / sealed["route"]["path"]
    route = c.read(route_path)
    for row in (route["candidate"], route["candidate_review"],
                *route["existing_entrypoints"]):
        closure.exact(row, route_path, role)
    candidate_path = c.ROOT / route["candidate"]["path"]
    candidates = c.read(candidate_path)["entries"]
    selected = [row for row in candidates
                if row["repository_path"] == "tools/network/ping6_mainline.py"]
    need(len(selected) == 1, "bundle-one-historical-pure-driver-source")
    closure.exact(selected[0]["source"], candidate_path, role)
    execution_path = c.ROOT / sealed["execution_delivery"]["path"]
    execution = c.read(execution_path)
    execution_rows = _historical_cache_profile_rows(
        execution, reference(execution_path)
    )
    for key in ("receipt", "verification"):
        closure.exact(execution_rows[key], execution_path, role)
    receipt_path = c.ROOT / execution_rows["receipt"]["path"]
    receipt = c.read(receipt_path)
    for row in (*receipt["sources"], receipt["script"]):
        closure.exact(row, receipt_path, role)
    return {name: row for name, row in closure.rows.items()
            if role.value in closure.roles[name]}


def _preparation_files(manifest_path, proposal, closure):
    """Expand only reviewed source proposal domains and fixed old inputs."""
    role = Role.PREPARATION
    previous, _, _ = c.preparation().prior_proposal(
        proposal["baseline"], installed=False
    )
    previous_path = c.exact(proposal["provenance"]["previous_manifest"])
    # Both proposal snapshots are exact source lineage. The failed r5 native
    # execution remains outside current evidence and supplies no success.
    for snapshot_path, snapshot in ((manifest_path, proposal),
                                    (previous_path, previous)):
        closure.add(snapshot_path, role)
        closure.exact(snapshot["archive"], snapshot_path, role)
        # Only the current r7 proposal has TEST2; r6 remains its exact historical
        # shape. Never synthesize an overlay into an older sealed snapshot.
        domains = (("files", "documentation_overlay", "integration_test_overlay", "tooling_sources")
                   if snapshot_path == manifest_path else
                   ("files", "documentation_overlay", "tooling_sources"))
        for row in [item for key in domains for item in snapshot[key]]:
            closure.add(snapshot_path.parent / "candidate" / row["path"],
                        Role.SOURCE_BLOB)
            if row.get("preimage_sha256") is not None:
                closure.add(snapshot_path.parent / "preimage" / row["path"],
                            Role.SOURCE_BLOB)
        for row in snapshot["tooling_sources"]:
            closure.exact(row["source"], snapshot_path, Role.SOURCE_BLOB)
        historical_developer=(snapshot['provenance']['linker_predecessor']['historical_artifacts']
                              if snapshot_path==manifest_path else [])
        for row in _json_references(snapshot["provenance"]):
            chosen_role=Role.HISTORICAL if row in historical_developer else role
            closure.exact(row,snapshot_path,chosen_role)
        if snapshot_path == manifest_path:
            # Recomputed TEST2 sources consume the original candidate/preimage,
            # development checks and actual independent review, not only their
            # wrapper JSON. Export every consumed exact reference for cold import.
            for row in _json_references(snapshot['integration_test_overlay'] + snapshot['documentation_overlay']):
                closure.exact(row,snapshot_path,role)
    preflight_path = c.PREP / "acceptance-route-preflight.json"
    closure.add(preflight_path, role)
    need(reference(preflight_path)["sha256"] == c.PREFLIGHT_SHA,
         "bundle-fixed-preflight-identity")
    for row in c.read(preflight_path)["inputs"]:
        closure.exact(row, preflight_path, role)
    loader_path = c.ROOT / (
        "target/next-large-elf-loader-candidate-r2/source-manifest.json"
    )
    loader = c.read(loader_path)
    need(len(loader["files"]) == 15
         and sum(row["preimage_sha256"] is not None
                 for row in loader["files"]) == 13,
         "bundle-reviewed-old-loader15-preimage13")
    for row in loader["files"]:
        closure.add(loader_path.parent / "candidate" / row["path"],
                    Role.SOURCE_BLOB)
        if row["preimage_sha256"] is not None:
            closure.add(loader_path.parent / "preimage" / row["path"],
                        Role.SOURCE_BLOB)
    native_path = c.ROOT / (
        "target/next-large-elf-m1-acceptance-r1/source-bindings.json"
    )
    for row in c.read(native_path)["package_files"]:
        closure.exact(row, native_path, Role.SOURCE_BLOB)
    migration_path = c.SOURCE_TOOLS / "migration-source.json"
    closure.add(migration_path, role)
    for row in c.read(migration_path)["original_files"]:
        closure.exact(row, migration_path, Role.SOURCE_BLOB)


def closure_plan(output: Path) -> dict:
    """Build an exact, explicit member roster from verified real evidence."""
    output = execution_path(output)
    frozen = c.read(output / "freeze.json")
    verified = c.read(output / "verification.json")
    need(
        verified["schema"]
        == "elara.large-exec.independent-verification.v1"
        and verified["status"] == "all_formal_evidence_independently_verified"
        and verified["freeze"] == c.ref(output / "freeze.json")
        and verified["source"] == frozen["source"],
        "bundle-real-independent-verification-required",
    )
    external_rows = external_dependencies(frozen)
    external = {row["path"]: row for row in external_rows}
    closure = Closure(external)
    for path in _output_files(output):
        closure.add(path, Role.CURRENT_EVIDENCE)
    for row in frozen["source"]:
        closure.exact(row, output / "freeze.json", Role.SOURCE_BLOB)
    closure.exact(frozen["review"], output / "freeze.json",
                  Role.PREPARATION)
    manifest_path = c.exact(frozen["source_manifest"])
    proposal = c.read(manifest_path)
    need(
        proposal["schema"]
        == "elara.large-exec-documented-source-proposal.v1"
        and proposal["revision"] == 15,
        "bundle-real-revision15-proposal",
    )
    _preparation_files(manifest_path, proposal, closure)
    historical = _history_files(frozen["delivery"], closure)
    rows = closure.rows
    members = [rows[name] for name in sorted(rows)]
    cache_rows = [row for row in members
                  if (c.ROOT / row["path"]).is_relative_to(c.CACHE)]
    unique_names([row["path"] for row in members])
    return dict(
        schema=SCHEMA, output=output.relative_to(c.ROOT).as_posix(),
        baseline=frozen["baseline"], files=members,
        file_roles={name: sorted(closure.roles[name])
                    for name in sorted(rows)},
        external_dependencies=external_rows,
        excluded_seals=list(OUTSIDE_SEALS), archive_self_excluded=True,
        historical_dependencies=[historical[name]
                                 for name in sorted(historical)],
        historical_cache_dependencies=cache_rows,
        shared_cache_files=len(cache_rows), new_shared_cache_files=0,
        formal_acceptance=False,
        retention_contract=(
            "Keep this ZIP, evidence-bundle-roundtrip.json, milestone.json "
            "and delivery.json plus delivery-journal together. External "
            "pinned tools/base/firmware must remain available. No automatic "
            "cleanup is authorized by this bundle."
        ),
    )


def _manifest_bytes(plan: dict) -> bytes:
    """Serialize one immutable deterministic closure manifest."""
    return (json.dumps(plan, sort_keys=True, indent=2) + "\n").encode()


def _entry(name: str) -> zipfile.ZipInfo:
    """Create a plain regular ZIP member with deterministic metadata."""
    info = zipfile.ZipInfo(safe_name(name), (1980, 1, 1, 0, 0, 0))
    info.create_system = 3
    info.external_attr = (stat.S_IFREG | 0o644) << 16
    info.compress_type = zipfile.ZIP_DEFLATED
    return info


def archive_members(archive: zipfile.ZipFile, plan: dict) -> dict:
    """Reject extra, duplicate, encrypted, linked or aliased ZIP entries."""
    infos = archive.infolist()
    names = [info.filename for info in infos]
    unique_names(names)
    wanted = [MANIFEST, *["files/" + row["path"] for row in plan["files"]]]
    need(names == wanted, "bundle-fixed-exact-member-roster-and-order")
    for info in infos:
        need(
            info.create_system == 3 and not info.is_dir()
            and stat.S_ISREG(info.external_attr >> 16)
            and not info.flag_bits & 1,
            "bundle-plain-unencrypted-regular-members",
        )
    need(
        archive.read(MANIFEST) == _manifest_bytes(plan),
        "bundle-exact-closure-manifest-bytes",
    )
    return {info.filename: info for info in infos}


def _check_member(archive, row: dict) -> None:
    """Hash and byte-compare a member with its existing real source."""
    p = canonical(c.ROOT / safe_name(row["path"]))
    need(reference(p) == row, "bundle-real-file-byte-identity")
    digest = hashlib.sha256()
    size = 0
    with archive.open("files/" + row["path"]) as member, p.open("rb") as real:
        for block in iter(lambda: member.read(CHUNK), b""):
            need(real.read(len(block)) == block, "bundle-import-byte-match")
            digest.update(block)
            size += len(block)
        need(not real.read(1), "bundle-import-no-truncated-source")
    need(
        (size, digest.hexdigest()) == (row["bytes"], row["sha256"]),
        "bundle-import-exact-member-content",
    )


def validate_plan(plan: dict) -> None:
    """Reject an unbounded manifest before extraction or comparison."""
    need(isinstance(plan, dict) and plan.get("schema") == SCHEMA,
         "bundle-exact-plan-schema")
    c.actual_P(plan.get("baseline"))
    name = safe_name(plan["output"])
    output = c.ROOT / name
    need(output.parent == EXECUTION_ROOT
         and re.fullmatch(r"execution-[A-Za-z0-9_-]+", output.name),
         "bundle-plan-exact-execution-parent")
    rows = plan["files"]
    historical = {row["path"]: row
                  for row in plan["historical_dependencies"]}
    cache_rows = plan["historical_cache_dependencies"]
    need(all(historical.get(row["path"]) == row for row in cache_rows),
         "bundle-cache-members-have-explicit-historical-origin")
    cache_names = {row["path"] for row in cache_rows}
    need(isinstance(rows, list) and rows, "bundle-nonempty-file-roster")
    names = []
    for row in rows:
        need(isinstance(row, dict)
             and set(row) == {"path", "bytes", "sha256"}
             and type(row["bytes"]) is int and row["bytes"] >= 0
             and isinstance(row["sha256"], str)
             and re.fullmatch(r"[0-9a-f]{64}", row["sha256"]),
             "bundle-exact-plan-file-row")
        relative = safe_name(row["path"])
        path = canonical(c.ROOT / relative, exists=False)
        need((not path.is_relative_to(c.CACHE)
              or row in cache_rows)
             and path != output / ARCHIVE
             and not any(path == output / seal
                         or (output / seal) in path.parents
                         for seal in OUTSIDE_SEALS),
             "bundle-no-unclassified-cache-self-or-seal-member")
        names.append(relative)
    unique_names(names)
    need(names == sorted(names), "bundle-sorted-file-roster")
    roles = plan["file_roles"]
    need(set(roles) == set(names)
         and all(isinstance(values, list) and values
                 and values == sorted(set(values))
                 and set(values) <= {role.value for role in Role}
                 for values in roles.values())
         and all(Role.HISTORICAL.value in roles[name]
                 for name in cache_names),
         "bundle-explicit-complete-file-role-contract")
    need(plan["shared_cache_files"] == len(cache_rows) == len(cache_names)
         and cache_names <= set(names)
         and all((c.ROOT / name).is_relative_to(c.CACHE)
                 for name in cache_names)
         and plan["new_shared_cache_files"] == 0
         and plan["archive_self_excluded"] is True
         and plan["excluded_seals"] == list(OUTSIDE_SEALS),
         "bundle-explicit-cache-and-seal-contract")


def _verify_archived_bytes(archive, row: dict) -> None:
    """Verify full decompressed bytes before any recovery mutation."""
    digest = hashlib.sha256()
    size = 0
    with archive.open("files/" + row["path"]) as member:
        for block in iter(lambda: member.read(CHUNK), b""):
            size += len(block)
            need(size <= row["bytes"], "bundle-no-inflated-member")
            digest.update(block)
    need((size, digest.hexdigest()) == (row["bytes"], row["sha256"]),
         "bundle-whole-member-before-recovery-write")


def import_bundle(archive_path: Path, plan: dict) -> dict:
    """Reimport all actual archived bytes; existing different bytes fail.

    This comparison mode writes no production/source/cache files. Recovery is
    a separate explicit operation; all bytes pass preflight before it writes.
    """
    path = canonical(Path(archive_path))
    validate_plan(plan)
    for row in plan["external_dependencies"]:
        need(
            reference(Path(row["path"]), external=True) == row,
            "bundle-external-dependency-still-exact",
        )
    with zipfile.ZipFile(path) as archive:
        archive_members(archive, plan)
        for row in plan["files"]:
            _check_member(archive, row)
    return dict(
        status="all_exported_bytes_reimported_and_matched",
        members=len(plan["files"]), existing_same_bytes_accepted=True,
        different_bytes_overwritten=False, production_source_writes=0,
    )


def recover_bundle(archive_path: Path, expected_archive: dict,
                   expected_manifest_sha256: str, *,
                   allow_production_source_restore: bool = False) -> dict:
    """Restore only absent exact members after validating the whole ZIP.

    The caller must supply independently retained ZIP and manifest digests.
    Existing equal bytes are accepted. Any different existing bytes stop the
    complete preflight before a directory or file is created. A later I/O
    failure can leave already restored exact files; rerunning is idempotent.
    No deletion, overwrite, build, Git command or network operation occurs.
    """
    path = canonical(Path(archive_path))
    need(reference(path) == expected_archive,
         "bundle-recovery-independent-archive-seal")
    need(isinstance(expected_manifest_sha256, str)
         and re.fullmatch(r"[0-9a-f]{64}", expected_manifest_sha256),
         "bundle-recovery-independent-manifest-seal")
    with zipfile.ZipFile(path) as archive:
        raw = archive.read(MANIFEST)
        need(hashlib.sha256(raw).hexdigest() == expected_manifest_sha256,
             "bundle-recovery-manifest-byte-seal")
        plan = json.loads(raw)
        validate_plan(plan)
        archive_members(archive, plan)
        for row in plan["external_dependencies"]:
            need(reference(Path(row["path"]), external=True) == row,
                 "bundle-recovery-fixed-external-dependency")
        missing = []
        for row in plan["files"]:
            destination = canonical(c.ROOT / row["path"], exists=False)
            _verify_archived_bytes(archive, row)
            if destination.exists():
                need(reference(destination) == row,
                     "bundle-recovery-never-overwrite-different-bytes")
            else:
                need(destination.is_relative_to(c.ROOT / "target")
                     or allow_production_source_restore,
                     "bundle-recovery-explicit-source-restore-required")
                missing.append(row)
        for row in missing:
            destination = canonical(c.ROOT / row["path"], exists=False)
            destination.parent.mkdir(parents=True, exist_ok=True)
            canonical(destination.parent)
            with archive.open("files/" + row["path"]) as source:
                with destination.open("xb") as target:
                    for block in iter(lambda: source.read(CHUNK), b""):
                        need(target.write(block) == len(block),
                             "bundle-recovery-complete-exclusive-write")
                    target.flush()
                    os.fsync(target.fileno())
            need(reference(destination) == row,
                 "bundle-recovery-exact-written-byte-readback")
    result = import_bundle(path, plan)
    return dict(status="restored_exact_bytes_not_formally_reaccepted",
                restored=len(missing), verification=result,
                overwrites=0, deletions=0, formal_acceptance=False)


def export_bundle(output: Path, plan: dict) -> Path:
    """Write one ZIP exclusively, or reread an identical existing ZIP."""
    output = execution_path(output)
    need(plan == closure_plan(output), "bundle-current-exact-closure-plan")
    destination = output / ARCHIVE
    canonical(destination, exists=False)
    if destination.exists():
        import_bundle(destination, plan)
        return destination
    with destination.open("xb") as stream:
        with zipfile.ZipFile(
            stream, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=6
        ) as archive:
            archive.writestr(_entry(MANIFEST), _manifest_bytes(plan))
            for row in plan["files"]:
                p = canonical(c.ROOT / row["path"])
                need(reference(p) == row, "bundle-source-before-export")
                with p.open("rb") as source, archive.open(
                    _entry("files/" + row["path"]), "w", force_zip64=True
                ) as target:
                    for block in iter(lambda: source.read(CHUNK), b""):
                        need(target.write(block) == len(block),
                             "bundle-complete-member-write")
                need(reference(p) == row, "bundle-source-after-export")
        stream.flush()
        os.fsync(stream.fileno())
    return destination


def roundtrip(output: Path, *, deep_verify) -> dict:
    """Export real evidence, reimport every byte, then invoke cold results.

    The callback must be the caller's full independent results reader, not a
    summary gate. No milestone exists until this function has succeeded.
    """
    output = execution_path(output)
    need(callable(deep_verify), "bundle-full-cold-reader-required")
    plan = closure_plan(output)
    archive_path = export_bundle(output, plan)
    imported = import_bundle(archive_path, plan)
    result = deep_verify(output)
    need(
        isinstance(result, dict)
        and result.get("status")
        == "all_formal_evidence_independently_verified"
        and result.get("baseline") == plan["baseline"]
        and result == c.read(output / "verification.json"),
        "bundle-full-cold-verification-after-real-reimport",
    )
    need(plan == closure_plan(output), "bundle-closure-stable-after-cold-read")
    value = dict(
        schema=SCHEMA + ".roundtrip", status="export_import_cold_verified",
        archive=reference(archive_path), manifest_sha256=hashlib.sha256(
            _manifest_bytes(plan)
        ).hexdigest(), files=len(plan["files"]), imported=imported,
        cold_verification=result, external_dependencies=plan[
            "external_dependencies"
        ], excluded_seals=list(OUTSIDE_SEALS), formal_acceptance=False,
        production_source_writes=0, compilers=0, VM_boots=0,
        Windows_network_configuration_changes=0,
    )
    sidecar = output / SIDECAR
    if sidecar.exists():
        need(c.read(sidecar) == value, "bundle-identical-sidecar-only")
    else:
        c.save(sidecar, value)
    need(c.read(sidecar) == value, "bundle-sidecar-JSON-roundtrip")
    return dict(roundtrip=reference(sidecar), archive=reference(archive_path))


def check() -> dict:
    """Exercise pure names, ZIP parser and role models, without real P."""
    rejected = 0
    invalid = (
        "", "../x", "a/../x", "/x", "C:/x", "a\\b",
        "a//b", "a/./b", "x.", "x ", "a/CON", "LPT1.txt",
        "a:NUL", "a?b", "a\0b",
    )
    for name in invalid:
        try:
            safe_name(name)
        except AssertionError:
            rejected += 1
        else:
            raise AssertionError("bundle-unsafe-name-model-accepted")
    for names in (["x", "x"], ["a/X", "a/x"],
                  ["a", "a/b"], ["A", "a/b"],
                  ["a", "a-b", "a/b"]):
        try:
            unique_names(names)
        except AssertionError:
            rejected += 1
        else:
            raise AssertionError("bundle-duplicate-name-model-accepted")
    raw = b"pure ZIP parser model; not formal evidence"
    row = dict(path="model.bin", bytes=len(raw), sha256=c.sha(raw))
    plan = dict(files=[row])
    def model_zip(kind):
        stream = io.BytesIO()
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", UserWarning)
            with zipfile.ZipFile(stream, "w") as archive:
                archive.writestr(_entry(MANIFEST), _manifest_bytes(plan))
                info = _entry("files/model.bin")
                if kind == "symlink":
                    info.external_attr = (stat.S_IFLNK | 0o777) << 16
                archive.writestr(info, raw)
                if kind == "duplicate":
                    archive.writestr(_entry("files/model.bin"), raw)
                if kind == "extra":
                    archive.writestr(_entry("files/extra"), raw)
        stream.seek(0)
        return stream
    with zipfile.ZipFile(model_zip("valid")) as archive:
        archive_members(archive, plan)
        _verify_archived_bytes(archive, row)
        try:
            _verify_archived_bytes(archive, dict(row, sha256="0" * 64))
        except AssertionError:
            rejected += 1
        else:
            raise AssertionError("bundle-wrong-content-model-accepted")
    for kind in ("symlink", "duplicate", "extra"):
        with zipfile.ZipFile(model_zip(kind)) as archive:
            try:
                archive_members(archive, plan)
            except AssertionError:
                rejected += 1
            else:
                raise AssertionError("bundle-invalid-ZIP-model-accepted")
    model = c.ROOT / "docs/model-source.json"
    model_row = dict(path="docs/model-source.json", bytes=1, sha256="0" * 64)
    # Opaque source JSON cannot trigger a read or recursive reference walk.
    with patch(__name__ + ".canonical", side_effect=lambda p: p), patch(
        __name__ + ".reference", return_value=model_row
    ), patch.object(c, "read", side_effect=AssertionError("unexpected-read")):
        closure = Closure({})
        closure.add(model, Role.SOURCE_BLOB)
        need(closure.rows == {model_row["path"]: model_row},
             "bundle-source-JSON-opaque-model")
        try:
            closure.add(c.CACHE / "unrelated-cache.bin", Role.CURRENT_EVIDENCE)
        except AssertionError:
            rejected += 1
        else:
            raise AssertionError("bundle-new-cache-reference-model-accepted")
    sealed = dict(
        path="target/network-native-cache-profile-2026-12-06-r1/run-r3/delivery.json",
        bytes=2475,
        sha256="9f73632a8df56a580fa8554402a1e13d6d5c97049528581920e23881b911e275",
    )
    legacy = dict(
        schema="elara.native-cache-profile.delivery.v1",
        status="merged_main_both_remotes_verified",
        receipt=dict(
            path="docs/network-native-cache-profile-acceptance-2026-12-06.json".replace("/", chr(92)),
            bytes=11748,
            sha256="b9c4cf495371157b3360aa4a681027c8c42bfdd1f2fd1290a706cef2d0b82e5a",
        ),
        verification=dict(
            path="target/network-native-cache-profile-2026-12-06-r1/run-r3/verification.json".replace("/", chr(92)),
            bytes=736,
            sha256="836e42e1dda50b41ba1d22e8a86da42739b51865f277df0f89ddd53b4b084d2d",
        ),
    )
    expected = {key: dict(legacy[key], path=legacy[key]["path"].replace(chr(92), "/"))
                for key in ("receipt", "verification")}
    need(_historical_cache_profile_rows(legacy, sealed) == expected,
         "bundle-fixed-Windows-reference-positive-model")
    mutations = []
    for key, wrong in (("path", "target/other-delivery.json"),
                       ("bytes", 2476), ("sha256", "0" * 64)):
        mutations.append((legacy, dict(sealed, **{key: wrong})))
    for key in ("schema", "status"):
        mutations.append((dict(legacy, **{key: "other"}), sealed))
    for key in ("receipt", "verification"):
        for field, wrong in (("path", expected[key]["path"]),
                             ("bytes", legacy[key]["bytes"] + 1),
                             ("sha256", "0" * 64),
                             ("extra", True)):
            row = dict(legacy[key], **{field: wrong})
            mutations.append((dict(legacy, **{key: row}), sealed))
    row = dict(legacy["receipt"], path="docs/../docs/model.json".replace("/", chr(92)))
    mutations.append((dict(legacy, receipt=row), sealed))
    for altered, identity in mutations:
        try:
            _historical_cache_profile_rows(altered, identity)
        except AssertionError:
            rejected += 1
        else:
            raise AssertionError("bundle-unsealed-Windows-reference-model-accepted")
    return dict(status="development_models_only_not_accepted",
                negative_models=rejected, pure_positives=4,
                production_writes=0, Git_commands=0, compilers=0, VM_boots=0,
                formal_acceptance=False)
