"""Read-only M1 historical delivery reconciliation; --record writes one new receipt.

Preserves the original stage seals. Checks historical archive bytes and the
already published 46-file commit; never invokes the obsolete 47-file delivery
transaction, builds a VM, changes refs, or modifies host networking.
"""
from __future__ import annotations

import argparse
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path, PurePosixPath
import re
import subprocess
import zipfile

ROOT = Path(__file__).resolve().parents[2]
OUTPUT = ROOT / "target/m1/execution-r15"
COMMIT = "5fe0ff407e427e32961f0d0b4ddd1c33a344e0b7"
BASELINE = "02e4f8ed36fae2c25926dd76c067bb3f38571a2d"
RECEIPT = ROOT / "docs/network-large-exec-m1-delivery-reconciliation-2026-12-08.json"
REMOTES = {
    "gitee": "https://gitee.com/chjgfg/elara_os.git",
    "github": "https://github.com/chjgfg/elara_os.git",
}


def need(ok, message):
    if not ok:
        raise AssertionError(message)


def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def reference(path):
    return dict(path=path.relative_to(ROOT).as_posix(),
                bytes=path.stat().st_size, sha256=digest(path))


def path_for(name):
    need(isinstance(name, str) and name.isascii(), "ASCII path ord check")
    p = PurePosixPath(name)
    need(not p.is_absolute() and p.as_posix() == name
         and ".." not in p.parts and chr(92) not in name
         and ":" not in name, "bounded relative path")
    return ROOT / name


def exact(row):
    path = path_for(row["path"])
    need(reference(path) == row, "sealed bytes: " + row["path"])
    return path


def read(path):
    return json.loads(path.read_bytes())


def git(*args):
    return subprocess.run(["git", *args], cwd=ROOT, check=True,
                          capture_output=True, timeout=120).stdout


def object_id(raw):
    need(re.fullmatch(rb"[0-9a-f]{40}\r?\n", raw) is not None,
         "hex object ID bytes")
    return raw.decode("ascii").strip()


def historical():
    milestone = read(OUTPUT / "milestone.json")
    need(milestone["status"] == "milestone_passed"
         and milestone["baseline"] == BASELINE
         and milestone["formal_acceptance"] is True
         and all(milestone[k] is False for k in
                 ("committed", "merged_main", "both_remotes_verified",
                  "network_module_complete", "HTTPS_available")),
         "original pre-delivery milestone, unchanged")
    seals = {k: milestone[k] for k in
             ("freeze", "acceptance", "verification", "evidence_bundle_roundtrip")}
    values = {k: read(exact(v)) for k, v in seals.items()}
    frozen = values["freeze"]
    accepted = values["acceptance"]
    verified = values["verification"]
    sidecar = values["evidence_bundle_roundtrip"]
    need(accepted["status"] == "formal_results_complete_pending_independent_verification"
         and verified["status"] == "all_formal_evidence_independently_verified"
         and sidecar["status"] == "export_import_cold_verified"
         and all(v["formal_acceptance"] is False for v in values.values()),
         "immutable stage-specific status semantics")
    need(accepted["freeze"] == verified["freeze"] == seals["freeze"]
         and verified["acceptance"] == seals["acceptance"]
         and milestone["source"] == frozen["source"]
         == accepted["source"] == verified["source"], "single frozen evidence chain")
    manifest = read(exact(frozen["source_manifest"]))
    domains = ("files", "documentation_overlay", "integration_test_overlay", "tooling_sources")
    rows = [r for name in domains for r in manifest[name]]
    need([len(manifest[n]) for n in domains] == [18, 4, 2, 22], "46 source domains")
    need(git("rev-list", "--parents", "-n", "1", COMMIT).decode().split()
         == [COMMIT, BASELINE], "actual single M1 parent")
    changed = git("diff-tree", "--no-commit-id", "--name-only", "-r", "-z", COMMIT)
    need(sorted(changed.decode("ascii").rstrip(chr(0)).split(chr(0)))
         == sorted(r["path"] for r in rows), "exact 46 committed paths")
    frozen_rows = {r["path"]: r for r in frozen["source"]}
    blobs = []
    with zipfile.ZipFile(exact(frozen["source_zip"])) as archive:
        need(len(archive.namelist()) == len(frozen_rows)
             and set(archive.namelist()) == set(frozen_rows), "complete source ZIP")
        for name, row in frozen_rows.items():
            raw = archive.read(name)
            need(len(raw) == row["bytes"] and hashlib.sha256(raw).hexdigest()
                 == row["sha256"], "frozen source ZIP bytes: " + name)
        for row in rows:
            name = row["path"]
            path_for(name)
            frozen_raw = archive.read(name)
            need(hashlib.sha256(frozen_raw).hexdigest()
                 == row.get("sha256", row.get("candidate_sha256")), "candidate identity")
            blob = git("show", COMMIT + ":" + name)
            exact_bytes = blob == frozen_raw
            need(exact_bytes or (name.endswith(".md") and
                 blob == frozen_raw.replace(b"\r\n", b"\n")), "commit content: " + name)
            blobs.append(dict(path=name, frozen=frozen_rows[name],
                              committed_bytes=len(blob), committed_sha256=hashlib.sha256(blob).hexdigest(),
                              conversion="exact" if exact_bytes else "Markdown_CRLF_to_LF"))
    # Reimport all archived members in memory. No restoration into the current main tree.
    bundle_path = exact(sidecar["archive"])
    with zipfile.ZipFile(bundle_path) as archive:
        raw = archive.read("bundle-manifest.json")
        need(hashlib.sha256(raw).hexdigest() == sidecar["manifest_sha256"], "bundle manifest seal")
        plan = json.loads(raw)
        members = ["bundle-manifest.json", *["files/" + r["path"] for r in plan["files"]]]
        need(archive.namelist() == members and len(set(members)) == len(members)
             and len(plan["files"]) == sidecar["files"], "complete unique archive roster")
        for row in plan["files"]:
            path_for(row["path"])
            with archive.open("files/" + row["path"]) as stream:
                need(hashlib.file_digest(stream, "sha256").hexdigest() == row["sha256"],
                     "imported archive bytes: " + row["path"])
            need(archive.getinfo("files/" + row["path"]).file_size == row["bytes"], "archive size")
    return dict(commit=COMMIT, baseline=BASELINE, files=blobs,
                immutable_seals={"milestone": reference(OUTPUT / "milestone.json"), **seals,
                                 "source_manifest": frozen["source_manifest"],
                                 "source_zip": frozen["source_zip"], "bundle": sidecar["archive"]},
                bundle_members_verified=sidecar["files"],
                formal_acceptance_source="immutable milestone.json after independent seal",
                historical_exact47_delivery_executed=False,
                historical_acceptance_receipt_committed=False,
                network_module_complete=False, HTTPS_available=False,
                Windows_network_configuration_changes=0)


def observed_refs():
    local = object_id(git("rev-parse", "main"))
    git("merge-base", "--is-ancestor", COMMIT, local)
    observations = {}
    for name, url in REMOTES.items():
        need(git("remote", "get-url", name).decode().strip() == url, "known remote URL")
        raw = git("ls-remote", name, "refs/heads/main")
        need(raw == (local + "\trefs/heads/main\n").encode("ascii"), "remote main equals local: " + name)
        observations[name] = dict(main=local, raw_stdout=raw.decode("ascii"))
    return dict(local_main=local, remote_main=observations, M1_ancestor=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    modes = parser.add_mutually_exclusive_group(required=True)
    modes.add_argument("--record", action="store_true")
    modes.add_argument("--verify-receipt", action="store_true")
    args = parser.parse_args()
    actual = historical()
    print("M1_FROZEN_COMMIT_46_OK", sum(r["conversion"] == "exact" for r in actual["files"]),
          "exact", sum(r["conversion"] != "exact" for r in actual["files"]), "Markdown CRLF", flush=True)
    print("M1_ARCHIVE_REIMPORT_OK", actual["bundle_members_verified"], flush=True)
    refs = observed_refs()
    if args.record:
        value = dict(schema="elara.large-exec.historical-delivery-reconciliation.v1",
                     status="historical_evidence_and_published_commit_reconciled",
                     checked_at=datetime.now(timezone.utc).isoformat(), evidence=actual,
                     ref_observation=refs, verifier=reference(Path(__file__).resolve()),
                     limits="Historical integrity and publication verification; no new compilation or VM acceptance.")
        raw = (json.dumps(value, ensure_ascii=False, indent=2) + "\n").encode("utf-8")
        with RECEIPT.open("xb") as stream:
            need(stream.write(raw) == len(raw), "complete new receipt write")
        need(read(RECEIPT) == value and
             (json.dumps(read(RECEIPT), ensure_ascii=False, indent=2) + "\n").encode("utf-8") == raw,
             "full JSON export/import byte roundtrip")
    else:
        value = read(RECEIPT)
        need(value["schema"] == "elara.large-exec.historical-delivery-reconciliation.v1"
             and value["status"] == "historical_evidence_and_published_commit_reconciled"
             and value["evidence"] == actual
             and value["verifier"] == reference(Path(__file__).resolve()), "receipt exact evidence roundtrip")
        prior = value["ref_observation"]
        git("merge-base", "--is-ancestor", prior["local_main"], refs["local_main"])
        need(prior["M1_ancestor"] is True and all(
            prior["remote_main"][n] == dict(main=prior["local_main"],
                raw_stdout=prior["local_main"] + "\trefs/heads/main\n") for n in REMOTES),
            "prior ref observation exact bytes")
    print("M1_RECONCILIATION_OK main=" + refs["local_main"], flush=True)


if __name__ == "__main__":
    main()
