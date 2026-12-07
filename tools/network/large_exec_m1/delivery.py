"""Finite M1 delivery: real P, exact47, one M, CAS main, two remotes.

Import and --check perform no Git, build, VM, production write or network
operation. --deliver requires real formal evidence and an independent final
file review. It never creates/checks out a branch, retries, rolls back, cleans
or changes Windows networking. All transaction Git I/O is durably journaled.

The review schema is elara.large-exec.final-file-review.v1, with status
approved_for_delivery, baseline, branch, message, files and sealed_inputs.
Each of exactly47 files has path/bytes/sha256/reviewed=true. sealed_inputs
binds freeze, source_manifest, milestone, acceptance, verification, bundle,
bundle_roundtrip, predecessor and helper. Review itself is externally sealed
by the required --review-sha256. No formal success is fabricated for --check.
"""
from __future__ import annotations

import argparse
import ast
import copy
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import re
import shutil
import subprocess

import common as c
import contracts
import driver
import evidence_bundle as transport
import verify

SCHEMA = "elara.large-exec.delivery.v1"
RECEIPT = (
    "docs/network-large-exec-m1-mainline-acceptance-2026-12-06.json"
)
REMOTES = {
    "gitee": "https://gitee.com/chjgfg/elara_os.git",
    "github": "https://github.com/chjgfg/elara_os.git",
}
GIT_CONFIG = [
    "-c", "core.safecrlf=false",
    "-c", "core.whitespace=cr-at-eol",
    "-c", "push.followTags=false",
]


def need(ok, gate):
    """Fail closed, without rollback or an automatic retry."""
    if not ok:
        raise AssertionError(gate)


def names(raw):
    """Read exact NUL-delimited paths without stripping path whitespace."""
    need(not raw or raw.endswith(b"\0"), "delivery-NUL-path-list")
    values = raw[:-1].decode("utf-8").split("\0") if raw else []
    need(len(values) == len(set(values)), "delivery-no-duplicate-path")
    for value in values:
        transport.safe_name(value)
    return set(values)


def branch_name(value):
    """Accept only the existing explicitly reviewed codex branch name."""
    need(isinstance(value, str) and re.fullmatch(
        r"refs/heads/codex/[A-Za-z0-9][A-Za-z0-9_./-]*", value
    ) and ".." not in value and "@{" not in value
         and not value.endswith(("/", ".", ".lock"))
         and all(part and not part.startswith(".")
                 and not part.endswith(".lock")
                 for part in value.split("/")),
         "delivery-explicit-existing-codex-branch")
    return value


def manifest_files(manifest):
    """Return disjoint runtime18 + DOC4 + TEST2 + tools22 + receipt."""
    domains = ("files", "documentation_overlay", "integration_test_overlay", "tooling_sources")
    groups = [[r["path"] for r in manifest[key]] for key in domains]
    need(list(map(len, groups)) == [18, 4, 2, 22]
         and set(groups[1]) == set(c.DOC4)
         and set(groups[2]) == set(c.TEST2)
         and set(groups[3]) == {
             (c.INSTALL_TOOLS / name).relative_to(c.ROOT).as_posix()
             for name in c.TOOL_NAMES
         }, "delivery-exact18-DOC4-TEST2-tools22-domains")
    values = [name for group in groups for name in group] + [RECEIPT]
    need(len(values) == len(set(values)) == 47,
         "delivery-forty-seven-distinct-files")
    for value in values:
        transport.safe_name(value)
    return sorted(values)


def reviewed_rows(rows, expected):
    """Bind each independently reviewed final file to its current bytes."""
    need(isinstance(rows, list) and len(rows) == len(expected) == 47,
         "delivery-forty-seven-reviewed-rows")
    actual = {}
    for row in rows:
        need(isinstance(row, dict) and set(row)
             == {"path", "bytes", "sha256", "reviewed"}
             and row["reviewed"] is True,
             "delivery-explicit-individual-review-shape")
        reference = {key: row[key] for key in ("path", "bytes", "sha256")}
        c.exact(reference)
        need(row["path"] not in actual, "delivery-no-review-duplicates")
        actual[row["path"]] = reference
    need(sorted(actual) == expected, "delivery-no-unreviewed-or-extra-file")
    return actual


def seals(output):
    """Resolve the ten fixed non-circular formal input references."""
    frozen = c.read(output / "freeze.json")
    return dict(
        freeze=c.ref(output / "freeze.json"),
        source_manifest=frozen["source_manifest"],
        milestone=c.ref(output / "milestone.json"),
        acceptance=c.ref(output / "acceptance.json"),
        verification=c.ref(output / "verification.json"),
        bundle=transport.reference(output / transport.ARCHIVE),
        bundle_roundtrip=c.ref(output / transport.SIDECAR),
        predecessor=frozen["delivery"], helper=c.ref(Path(__file__)),
    )


def prepared(output, review_path, review_sha256):
    """Read immutable inputs without invoking Git or the formal reader."""
    output = transport.execution_path(output)
    review_path = c.owned(review_path)
    need(review_path.is_relative_to(c.PREP)
         and not review_path.is_relative_to(output),
         "delivery-independent-review-outside-execution")
    review_ref = c.ref(review_path)
    need(re.fullmatch(r"[0-9a-f]{64}", str(review_sha256))
         and review_ref["sha256"] == review_sha256,
         "delivery-explicit-independent-review-SHA256")
    frozen = c.read(output / "freeze.json")
    baseline = frozen["baseline"]
    c.actual_P(baseline)
    manifest = c.read(c.exact(frozen["source_manifest"]))
    files = manifest_files(manifest)
    bound = seals(output)
    for key, row in bound.items():
        if key == "bundle":
            need(transport.reference(c.ROOT / row["path"]) == row,
                 "delivery-exact-streamed-bundle-reference")
        else:
            c.exact(row)
    review = c.read(review_path)
    need(review["schema"] == "elara.large-exec.final-file-review.v1"
         and review["status"] == "approved_for_delivery"
         and review["baseline"] == baseline
         and review["sealed_inputs"] == bound,
         "delivery-independent-final-review-binds-all-seals")
    branch = branch_name(review["branch"])
    predecessor = c.read(c.exact(bound["predecessor"]))
    need(predecessor["commit"] == baseline
         and predecessor["branch"] == branch,
         "delivery-preserves-real-predecessor-branch")
    message = review["message"]
    need(isinstance(message, str) and message == message.strip()
         and 1 <= len(message) <= 4096
         and re.search(r"[\u4e00-\u9fff]", message)
         and "\0" not in message, "delivery-reviewed-Chinese-message")
    rows = reviewed_rows(review["files"], files)
    milestone = c.read(output / "milestone.json")
    need(milestone["schema"] == "elara.large-exec.formal-milestone.v1"
         and milestone["status"] == "milestone_passed"
         and milestone["baseline"] == baseline
         and milestone["source"] == frozen["source"]
         and milestone["freeze"] == bound["freeze"]
         and milestone["acceptance"] == bound["acceptance"]
         and milestone["verification"] == bound["verification"]
         and milestone["evidence_bundle_roundtrip"]
         == bound["bundle_roundtrip"]
         and milestone["formal_acceptance"] is True
         and milestone["committed"] is False
         and milestone["merged_main"] is False
         and milestone["both_remotes_verified"] is False
         and milestone["Windows_network_configuration_changes"] == 0
         and milestone["public_acceptance_connections"] == 0
         and milestone["TLS_handshakes"] == 0
         and milestone["provider_executions"] == 0
         and milestone["network_module_complete"] is False
         and milestone["HTTPS_available"] is False,
         "delivery-real-formal-M1-limited-scope")
    need(c.source_path(RECEIPT).read_bytes()
         == (output / "milestone.json").read_bytes(),
         "delivery-authoritative-receipt-byte-roundtrip")
    protected = frozen["provenance"]["protected_shell"]
    need(protected == predecessor["protected_shell"]
         and len(protected) == 11 and not set(protected) & set(files),
         "delivery-protected-eleven-Shell-files")
    for name, digest in protected.items():
        need(c.ref(c.source_path(name))["sha256"] == digest,
             "delivery-Shell-bytes-preserved:" + name)
    sidecar = c.read(output / transport.SIDECAR)
    plan = transport.closure_plan(output)
    need(sidecar["schema"] == transport.SCHEMA + ".roundtrip"
         and sidecar["status"] == "export_import_cold_verified"
         and sidecar["archive"] == bound["bundle"]
         and sidecar["manifest_sha256"]
         == c.sha(transport._manifest_bytes(plan)),
         "delivery-real-roundtrip-archive-and-manifest-seals")
    transport.import_bundle(c.ROOT / bound["bundle"]["path"], plan)
    return dict(output=output, review=review_ref, frozen=frozen,
                manifest=manifest, files=files, rows=rows, baseline=baseline,
                branch=branch, protected=protected, message=message,
                sealed_inputs=bound)


def environment():
    """Forbid inherited Git injection; keep ordinary host environment."""
    forbidden = {key for key in os.environ if key.startswith("GIT_")}
    allowed = {"GIT_TERMINAL_PROMPT", "GIT_ASKPASS"}
    need(not (forbidden - allowed), "delivery-no-inherited-Git-overrides")
    result = dict(os.environ)
    result["GIT_TERMINAL_PROMPT"] = "0"
    result["GCM_INTERACTIVE"] = "Never"
    return result


def command_prefix(root):
    """Disable hooks at one existing empty, journal-owned directory."""
    identity = c.read(root / "start.json")["git_tool"]
    path = transport.canonical(Path(identity["path"]))
    need(transport.reference(path, external=True) == identity,
         "delivery-pinned-real-Git-executable")
    return [str(path), *GIT_CONFIG,
            "-c", "core.hooksPath=" + str(root / "no-hooks")]


class Journal:
    """Exclusive durable request/stdin/stdout/stderr/result journal."""

    def __init__(self, initial):
        self.root = initial["output"] / "delivery-journal"
        c.owned(self.root, exists=False)
        need(not self.root.exists()
             and not (initial["output"] / "delivery.json").exists(),
             "delivery-already-attempted-inspect-before-any-retry")
        self.root.mkdir()
        (self.root / "no-hooks").mkdir()
        self.phase, self.commit, self.commands = "created", None, []
        c.save(self.root / "start.json", start_record(initial))

    def git(self, *args, index=None, data=None, timeout=120):
        """Execute exactly once and persist failures before raising."""
        sequence = str(len(self.commands) + 1).zfill(4)
        argv = command_prefix(self.root) + list(map(str, args))
        env = environment()
        if index is not None:
            need(index == self.root / "expected.index",
                 "delivery-only-one-private-index")
            env["GIT_INDEX_FILE"] = str(index)
        stdin = None
        if data is not None:
            need(isinstance(data, bytes), "delivery-Git-stdin-bytes")
            path = self.root / (sequence + ".stdin.bin")
            c.write(path, data)
            stdin = c.ref(path)
        request = dict(
            schema=SCHEMA + ".command", argv=argv, cwd=str(c.ROOT),
            phase=self.phase, index_override=str(index) if index else None,
            stdin=stdin, timeout_seconds=timeout,
            environment_sha256=c.sha(json.dumps(env, sort_keys=True).encode()),
            environment=env, started_at=datetime.now(timezone.utc).isoformat(),
        )
        path = self.root / (sequence + "-started.json")
        c.save(path, request)
        code, stdout, stderr, failure = None, b"", b"", None
        try:
            result = subprocess.run(argv, input=data, cwd=c.ROOT, env=env,
                                    capture_output=True, timeout=timeout)
            code, stdout, stderr = (
                result.returncode, result.stdout, result.stderr
            )
        except subprocess.TimeoutExpired as error:
            stdout, stderr = error.stdout or b"", error.stderr or b""
            failure = dict(type="TimeoutExpired", seconds=timeout)
        except OSError as error:
            failure = dict(type=type(error).__name__, message=str(error))
        out = self.root / (sequence + ".stdout.bin")
        err = self.root / (sequence + ".stderr.bin")
        c.write(out, stdout)
        c.write(err, stderr)
        record = dict(schema=SCHEMA + ".result", request=c.ref(path),
                      exit_code=code, failure=failure, stdout=c.ref(out),
                      stderr=c.ref(err),
                      finished_at=datetime.now(timezone.utc).isoformat())
        saved = self.root / (sequence + "-result.json")
        c.save(saved, record)
        self.commands.append(c.ref(saved))
        print("M1_DELIVERY_COMMAND", sequence, self.phase, code, flush=True)
        if "push" in args or "ls-remote" in args:
            print(stdout.decode("utf-8", "replace"), end="", flush=True)
            print(stderr.decode("utf-8", "replace"), end="", flush=True)
        need(code == 0 and failure is None,
             "delivery-command-failed-stop-no-retry:" + sequence)
        return stdout


def start_record(initial):
    """Bind transaction to reviewed immutable formal inputs."""
    git = shutil.which("git")
    need(git is not None, "delivery-existing-Git-executable")
    return dict(schema=SCHEMA + ".start", baseline=initial["baseline"],
                branch=initial["branch"], review=initial["review"],
                sealed_inputs=initial["sealed_inputs"],
                files=initial["files"], rows=initial["rows"],
                message=initial["message"],
                git_tool=transport.reference(
                    Path(git).absolute(), external=True
                ))


def request_contract(request, argv, phase, index, stdin, timeout):
    """Pure journal request and environment validation for cold replay."""
    env = request["environment"]
    for key in env:
        if key.startswith("GIT_"):
            need(key in {"GIT_TERMINAL_PROMPT", "GIT_ASKPASS",
                         "GIT_INDEX_FILE"},
                 "delivery-journal-no-injected-Git-setting")
    need(env.get("GIT_TERMINAL_PROMPT") == "0"
         and env.get("GCM_INTERACTIVE") == "Never"
         and env.get("GIT_INDEX_FILE") == index
         and request["environment_sha256"]
         == c.sha(json.dumps(env, sort_keys=True).encode()),
         "delivery-journal-environment-roundtrip")
    need(request["schema"] == SCHEMA + ".command"
         and request["argv"] == argv
         and request["cwd"] == str(c.ROOT)
         and request["phase"] == phase
         and request["index_override"] == index
         and request["stdin"] == stdin
         and request["timeout_seconds"] == timeout,
         "delivery-journal-exact-command-request")


class ReplayJournal:
    """Read the identical finite transaction without issuing Git writes."""

    def __init__(self, initial, records):
        self.root = initial["output"] / "delivery-journal"
        self.commands, self.position = records, 0
        self.phase, self.commit = "created", None
        need(c.read(self.root / "start.json") == start_record(initial),
             "delivery-journal-start-exact-seals")
        need((self.root / "no-hooks").is_dir()
             and not list((self.root / "no-hooks").iterdir()),
             "delivery-hooks-still-disabled-at-empty-directory")

    def git(self, *args, index=None, data=None, timeout=120):
        """Consume one exact command including durable raw stdin."""
        need(self.position < len(self.commands),
             "delivery-journal-command-missing")
        sequence = str(self.position + 1).zfill(4)
        path = c.exact(self.commands[self.position])
        need(path == self.root / (sequence + "-result.json"),
             "delivery-journal-exact-result-order")
        result = c.read(path)
        request_path = c.exact(result["request"])
        need(request_path == self.root / (sequence + "-started.json"),
             "delivery-journal-exact-request-order")
        request = c.read(request_path)
        expected_stdin = None
        if data is not None:
            input_path = self.root / (sequence + ".stdin.bin")
            need(input_path.read_bytes() == data,
                 "delivery-journal-raw-stdin-bytes")
            expected_stdin = c.ref(input_path)
        request_contract(
            request, command_prefix(self.root) + list(map(str, args)),
            self.phase, str(index) if index else None, expected_stdin, timeout
        )
        need(result["schema"] == SCHEMA + ".result"
             and result["exit_code"] == 0
             and result["failure"] is None,
             "delivery-journal-real-completed-command")
        out = c.exact(result["stdout"])
        err = c.exact(result["stderr"])
        need(out == self.root / (sequence + ".stdout.bin")
             and err == self.root / (sequence + ".stderr.bin"),
             "delivery-journal-exact-raw-output-files")
        self.position += 1
        return out.read_bytes()


def refs(journal, initial, head, main):
    """Require current branch, HEAD and main to have exact identities."""
    branch = initial["branch"]
    need(journal.git("symbolic-ref", "HEAD").decode().strip() == branch,
         "delivery-current-branch-unchanged")
    for name, value in (("HEAD", head), (branch, head),
                        ("refs/heads/main", main)):
        need(journal.git("rev-parse", "--verify", name).decode().strip()
             == value, "delivery-ref-identity:" + name)


def local(journal, initial, *, staged=False, committed=False):
    """Admit only47 delivery files plus the11 protected Shell edits."""
    cached = names(journal.git("diff", "--cached", "--name-only",
                               "--no-renames", "-z"))
    dirty = names(journal.git("diff", "--name-only",
                              "--no-renames", "-z")) | names(
        journal.git("ls-files", "--others", "--exclude-standard", "-z")
    )
    files = set(initial["files"])
    need(cached == (files if staged else set()),
         "delivery-exact-real-index-files")
    expected = set(initial["protected"])
    if not staged and not committed:
        expected |= files
    need(dirty == expected, "delivery-no-unrelated-or-lost-working-edits")
    journal.git("status", "--porcelain=v1", "-z",
                "--untracked-files=all")


def remote(journal, name, commit):
    """Require actual durable ls-remote bytes, never push exit alone."""
    raw = journal.git("ls-remote", "--exit-code", "--refs",
                      name, "refs/heads/main")
    need(raw == (commit + "\trefs/heads/main\n").encode("ascii"),
         "delivery-actual-remote-main:" + name)


def transaction(journal, initial, *, formal_reader, checkpoint):
    """Use one transaction for actual execution and durable cold replay."""
    baseline, branch = initial["baseline"], initial["branch"]
    files = initial["files"]
    need(Path(journal.git("rev-parse", "--show-toplevel")
              .decode().strip()).resolve() == c.ROOT,
         "delivery-exact-project-root")
    refs(journal, initial, baseline, baseline)
    local(journal, initial)
    journal.phase = "formal-cold-validation-once-before-any-index-write"
    formal_reader()
    checkpoint()
    journal.phase = "actual-remote-baselines-before-any-index-write"
    for name, url in REMOTES.items():
        for switches in (("--all",), ("--push", "--all")):
            need(journal.git("remote", "get-url", *switches, name)
                 .decode().splitlines() == [url],
                 "delivery-fixed-single-remote-URL:" + name)
        remote(journal, name, baseline)
    refs(journal, initial, baseline, baseline)
    local(journal, initial)
    journal.phase = "independent-explicit47-file-index"
    index = journal.root / "expected.index"
    journal.git("read-tree", baseline, index=index)
    journal.git("add", "--", *files, index=index)
    journal.git("diff", "--cached", "--check", baseline, index=index)
    tree = journal.git("write-tree", index=index).decode().strip()
    need(re.fullmatch(r"[0-9a-f]{40}", tree),
         "delivery-real-independent-index-tree")
    checkpoint()
    journal.phase = "explicit47-file-real-index"
    journal.git("add", "--", *files)
    local(journal, initial, staged=True)
    need(journal.git("write-tree").decode().strip() == tree,
         "delivery-real-index-exact-independent-tree")
    journal.git("diff", "--cached", "--check", baseline)
    refs(journal, initial, baseline, baseline)
    checkpoint()
    journal.phase = "one-Chinese-milestone-commit"
    journal.git("commit", "-m", initial["message"], timeout=600)
    commit = journal.git("rev-parse", "--verify", "HEAD").decode().strip()
    c.actual_P(commit)
    need(commit != baseline, "delivery-M-distinct-from-P")
    journal.commit = commit
    need(journal.git("rev-list", "--parents", "-n", "1", commit)
         .decode().split() == [commit, baseline],
         "delivery-M-has-exactly-one-parent-P")
    need(journal.git("rev-parse", commit + "^{tree}").decode().strip()
         == tree, "delivery-committed-exact-reviewed-tree")
    need(names(journal.git("diff-tree", "--no-commit-id",
                           "--name-only", "--no-renames", "-r", "-z",
                           commit)) == set(files),
         "delivery-exact47-committed-paths")
    for name in files:
        raw = c.exact(initial["rows"][name]).read_bytes()
        oid = journal.git("hash-object", "--stdin", "--path=" + name,
                          data=raw).decode().strip()
        need(journal.git("rev-parse", commit + ":" + name)
             .decode().strip() == oid, "delivery-exact-Git-blob:" + name)
    need(journal.git("show", "-s", "--format=%B", commit)
         .decode("utf-8").strip() == initial["message"],
         "delivery-exact-reviewed-Chinese-commit-message")
    refs(journal, initial, commit, baseline)
    local(journal, initial, committed=True)
    checkpoint()
    journal.phase = "CAS-main-without-checkout"
    journal.git("merge-base", "--is-ancestor", "refs/heads/main", commit)
    journal.git("update-ref", "refs/heads/main", commit, baseline)
    refs(journal, initial, commit, commit)
    for name in REMOTES:
        journal.phase = "push-and-actual-readback-" + name
        journal.git("push", "--porcelain", name,
                    "refs/heads/main:refs/heads/main", timeout=600)
        remote(journal, name, commit)
    journal.phase = "final-both-remotes-refs-and-protected-worktree"
    for name in REMOTES:
        remote(journal, name, commit)
    refs(journal, initial, commit, commit)
    local(journal, initial, committed=True)
    checkpoint()
    return dict(commit=commit, tree=tree)


def formal_pre_delivery(initial):
    """Use the real pre-P gate and full cold results exactly once."""
    output = initial["output"]
    frozen, manifest, canonical = driver.gate(output, fresh_remote=True)
    result = verify.results(output, frozen, manifest, canonical)
    need(c.read(output / "verification.json") == result,
         "delivery-full-independent-formal-reader-exact-result")


def stable(initial, review_path, review_sha256):
    """Recheck file, Shell and input seals without the formal validator."""
    need(c.ref(review_path) == initial["review"]
         and initial["review"]["sha256"] == review_sha256
         and seals(initial["output"]) == initial["sealed_inputs"],
         "delivery-all-formal-and-review-seals-still-exact")
    for row in initial["rows"].values():
        c.exact(row)
    for name, digest in initial["protected"].items():
        need(c.ref(c.source_path(name))["sha256"] == digest,
             "delivery-protected-Shell-still-exact:" + name)
    need(driver.snapshot(initial["manifest"])
         == initial["frozen"]["source"],
         "delivery-frozen-source-snapshot-still-exact")


def post_checks(journal, initial, value):
    """Read real M identities, exact47 blobs and original P history."""
    journal.phase = "independent-post-delivery-M-readback"
    commit, baseline = value["commit"], initial["baseline"]
    refs(journal, initial, commit, commit)
    need(journal.git("rev-list", "--parents", "-n", "1", commit)
         .decode().split() == [commit, baseline],
         "delivery-post-M-exact-single-parent")
    need(journal.git("rev-parse", commit + "^{tree}").decode().strip()
         == value["tree"], "delivery-post-M-exact-tree")
    need(names(journal.git("diff-tree", "--no-commit-id", "--name-only",
                           "--no-renames", "-r", "-z", commit))
         == set(initial["files"]), "delivery-post-M-exact47-paths")
    for name in initial["files"]:
        raw = c.exact(initial["rows"][name]).read_bytes()
        oid = journal.git("hash-object", "--stdin", "--path=" + name,
                          data=raw).decode().strip()
        need(journal.git("rev-parse", commit + ":" + name)
             .decode().strip() == oid,
             "delivery-post-M-exact-current-reviewed-blob:" + name)
    manifest, before, _ = contracts.canonical(
        c.exact(initial["frozen"]["source_manifest"]),
        initial["baseline"], installed=True
    )
    original_git = contracts.git
    contracts.git = journal.git
    try:
        history = contracts.historical_delivery(
            initial["baseline"],
            c.exact(initial["frozen"]["delivery"]), before, manifest,
            delivered_commit=value["commit"],
        )
    finally:
        contracts.git = original_git
    need(history["delivery_mode"] == "post-delivery-M"
         and history["current_commit"] == value["commit"],
         "delivery-explicit-post-M-history-not-pre-P-gate")
    need(driver.snapshot(manifest) == initial["frozen"]["source"],
         "delivery-final-source-snapshot")
    return dict(schema=SCHEMA + ".verification",
                status="single_M_and_both_remotes_cold_verified",
                baseline=initial["baseline"], commit=value["commit"],
                delivery_mode=history["delivery_mode"],
                historical_delivery=history,
                exact_files=47, full_formal_validator_calls=1,
                Windows_network_configuration_changes=0,
                public_acceptance_connections=0, formal_acceptance=False)


def post_delivery(journal, initial, value):
    """Perform fresh post-M reads, then cold replay all durable commands."""
    actual = post_checks(journal, initial, value)
    replay = ReplayJournal(initial, value["commands"])
    called = []
    def already_validated():
        called.append(True)
    observed = transaction(replay, initial, formal_reader=already_validated,
                           checkpoint=lambda: None)
    need(called == [True]
         and observed == dict(commit=value["commit"], tree=value["tree"]),
         "delivery-cold-exact-finite-journal-replay")
    need(post_checks(replay, initial, value) == actual
         and replay.position == len(replay.commands),
         "delivery-cold-exact-fresh-post-M-readbacks")
    results = {p.name for p in replay.root.glob("*-result.json")}
    need(results == {str(i).zfill(4) + "-result.json"
                     for i in range(1, len(replay.commands) + 1)},
         "delivery-no-unreviewed-or-missing-Git-results")
    actual["command_count"] = replay.position
    return actual


def deliver(output, review_path, review_sha256):
    """Perform the explicitly requested finite transaction once."""
    environment()
    initial = prepared(output, review_path, review_sha256)
    journal = Journal(initial)
    try:
        stable(initial, review_path, review_sha256)
        result = transaction(
            journal, initial,
            formal_reader=lambda: formal_pre_delivery(initial),
            checkpoint=lambda: stable(initial, review_path, review_sha256),
        )
        stable(initial, review_path, review_sha256)
        value = dict(
            schema=SCHEMA, status="merged_main_both_remotes_verified",
            baseline=initial["baseline"], branch=initial["branch"],
            **result, file_count=47, files=initial["files"],
            file_references=initial["rows"], review=initial["review"],
            sealed_inputs=initial["sealed_inputs"],
            protected_shell=initial["protected"], commands=journal.commands,
            remote_main_heads={name: result["commit"] for name in REMOTES},
            full_formal_validator_calls=1, force_pushes=0,
            automatic_retries=0, rollbacks=0, worktree_checkouts=0,
            Windows_network_configuration_changes=0,
            public_acceptance_connections=0, fresh_tests=0, fresh_boots=0,
            network_module_complete=False, HTTPS_available=False,
        )
        verified = post_delivery(journal, initial, value)
        c.save(output / "delivery-verification.json", verified)
        value["post_delivery_verification"] = c.ref(
            output / "delivery-verification.json"
        )
        c.save(output / "delivery.json", value)
        print("M1_DELIVERY_OK", result["commit"], "files=47", flush=True)
    except BaseException as error:
        c.save(journal.root / "failure.json", dict(
            status="failed_stop_no_retry_or_rollback", phase=journal.phase,
            commit=journal.commit, commands=journal.commands,
            error=dict(type=type(error).__name__, message=str(error)),
        ))
        raise


def check():
    """Only parse actual sources and run small pure rejection models."""
    for name in ("delivery.py", "evidence_bundle.py"):
        ast.parse((c.TOOLS / name).read_bytes(), filename=name)
    rejected = 0
    cases = [lambda value=value: c.actual_P(value)
             for value in (None, "", c.FIXED_C, "P")]
    cases += [lambda value=value: branch_name(value) for value in (
        None, "main", "refs/heads/main", "refs/heads/codex/../main",
        "refs/heads/codex/.hidden", "refs/heads/codex/a.lock",
    )]
    cases += [lambda value=value: names(value) for value in (
        b"a", b"a\0a\0", b"../x\0", b"C:/x\0",
    )]
    for action in cases:
        try:
            action()
        except (AssertionError, TypeError, KeyError):
            rejected += 1
        else:
            raise AssertionError("delivery-invalid-pure-model-accepted")
    need(names(b"") == set() and names(b"a\0b\0") == {"a", "b"},
         "delivery-NUL-list-positive-pure-model")
    branch_name("refs/heads/codex/network-existing")
    model_manifest = dict(files=[dict(path='model/runtime-'+str(i)+'.rs') for i in range(18)],
        documentation_overlay=[dict(path=n) for n in c.DOC4],
        integration_test_overlay=[dict(path=n) for n in c.TEST2],
        tooling_sources=[dict(path=(c.INSTALL_TOOLS/n).relative_to(c.ROOT).as_posix()) for n in c.TOOL_NAMES])
    need(len(manifest_files(model_manifest)) == 47, 'delivery-runtime18-TEST2-model47')
    for change in (lambda m:m['integration_test_overlay'].pop(),
            lambda m:m['integration_test_overlay'].append(m['integration_test_overlay'][0]),
            lambda m:m['integration_test_overlay'][0].update(path='tests/unreviewed.rs'),
            lambda m:m['files'].append(m['integration_test_overlay'].pop()),
            lambda m:m['tooling_sources'].pop()):
        changed=copy.deepcopy(model_manifest);change(changed)
        try:
            manifest_files(changed)
        except (AssertionError,KeyError):
            rejected+=1
        else:
            raise AssertionError('delivery-invalid-TEST2-domain-model-accepted')
    env = dict(GIT_TERMINAL_PROMPT="0", GCM_INTERACTIVE="Never")
    request = dict(
        schema=SCHEMA + ".command", argv=["pure-reader-model"],
        cwd=str(c.ROOT), phase="pure-model", index_override=None, stdin=None,
        timeout_seconds=120, environment=env,
        environment_sha256=c.sha(json.dumps(env, sort_keys=True).encode()),
    )
    expected = (["pure-reader-model"], "pure-model", None, None, 120)
    request_contract(request, *expected)
    mutations = [dict(request, **{key: value}) for key, value in (
        ("schema", "other"), ("argv", ["other-model"]),
        ("cwd", str(c.ROOT.parent)), ("phase", "commit"),
        ("index_override", "other.index"), ("stdin", {}),
        ("timeout_seconds", 1), ("environment_sha256", "0" * 64),
    )]
    for key, value in (("GIT_CONFIG_COUNT", "1"),
                       ("GIT_INDEX_FILE", "other.index"),
                       ("GIT_TERMINAL_PROMPT", "1")):
        changed = copy.deepcopy(request)
        changed["environment"][key] = value
        changed["environment_sha256"] = c.sha(
            json.dumps(changed["environment"], sort_keys=True).encode()
        )
        mutations.append(changed)
    for mutation in mutations:
        try:
            request_contract(mutation, *expected)
        except AssertionError:
            rejected += 1
        else:
            raise AssertionError("delivery-wrong-journal-model-accepted")
    bundle_models = transport.check()
    return dict(status="development_models_only_not_accepted",
                negative_models=rejected, pure_positives=4,
                bundle_models=bundle_models,
                Git_commands=0, Git_writes=0, compilers=0, VM_boots=0,
                production_writes=0, formal_acceptance=False)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--check", action="store_true")
    mode.add_argument("--deliver", action="store_true")
    parser.add_argument("--output", type=Path)
    parser.add_argument("--review", type=Path)
    parser.add_argument("--review-sha256")
    args = parser.parse_args()
    if args.check:
        need(args.output is None and args.review is None
             and args.review_sha256 is None,
             "delivery-pure-check-no-future-formal-inputs")
        print(json.dumps(check(), sort_keys=True), flush=True)
        return
    need(args.output is not None and args.review is not None
         and args.review_sha256 is not None,
         "delivery-three-explicit-real-formal-inputs")
    deliver(c.owned(args.output), c.owned(args.review), args.review_sha256)


if __name__ == "__main__":
    main()
