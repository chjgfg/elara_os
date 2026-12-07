"""DHCP acquire absolute-deadline regression and historical necessity controls.

Only the actual C SDK/command with modeled syscalls runs. No host networking,
QEMU, Rust test rerun or old receipt modification occurs.
"""
from __future__ import annotations
import argparse
import hashlib
import importlib.util
import json
from pathlib import Path
import subprocess
import sys

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location("dhcp_acceptance", ROOT / "tools/network/dhcp_control_acceptance.py")
dhcp = importlib.util.module_from_spec(spec)
spec.loader.exec_module(dhcp)
base = dhcp.base
require, run = base.require, base.run

CONTROL = "el_i64 result=el_dhcp_control(action,&snapshot);"
CLOCK = 'if(now<previous){emit(error_output,"netcfg: clock reversed\\n");return 1;}'
POST = CONTROL + "\n" + "\n".join([
    "        /* A control reply may arrive after a scheduling delay. Bound is not",
    "         * success until the original absolute tick deadline is checked again. */",
    "        now=el_ticks();" + CLOCK + "previous=now;",
    '        if(now>=deadline){emit(error_output,"netcfg: DHCP acquire timed out\\n");return 1;}',
])


def hashes():
    result = dhcp.hashes()
    result[Path(__file__).relative_to(ROOT).as_posix()] = hashlib.sha256(Path(__file__).read_bytes()).hexdigest()
    return dict(sorted(result.items()))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--zig", type=Path, default=Path("D:/develop/workspace/rust_workspace/elara_os/target/platform-tools/zig-x86_64-windows-0.14.1/zig.exe"))
    parser.add_argument("--before-commit", required=True)
    parser.add_argument("--out-dir", type=Path, required=True)
    args = parser.parse_args()
    out = (ROOT / args.out_dir).resolve()
    require(out.is_relative_to(ROOT / "target"), "products only in target")
    out.mkdir(parents=True, exist_ok=True)
    base.OUT = out
    receipt = out / "dhcp-deadline-acceptance.json"
    require(not receipt.exists(), "never overwrite a receipt")
    require(args.zig.is_file(), "explicit existing compiler")
    commit = subprocess.check_output(["git", "rev-parse", "--verify", args.before_commit + "^{commit}"], cwd=ROOT, text=True).strip()
    require(len(commit) == 40 and all(c in "0123456789abcdef" for c in commit), "exact historical commit")
    before = hashes()
    source = dhcp.native_source()
    require(source.count(POST) == 1, "unique post-control clock and strict deadline gate")
    flags = [args.zig, "cc", "-x", "c", "-std=c11", "-O1", "-Wall", "-Wextra", "-Werror"]
    native = out / "native.exe"
    evidence = {"scope": "actual SDK/command with modeled control/tick/write syscalls; no Ring3 or wire execution", "historical_commit": commit}
    evidence["native_build"] = run([*flags, "-", "-o", native], source=source)
    evidence["native"] = run([native])
    require("NET_DHCP_NATIVE_OK" in evidence["native"]["output"], "all actual SDK and command assertions")
    relative = "src/user_runtime/apps/net_dhcp/mod.c"
    include = '#include "../../sdk/net/dhcp/dhcp.h"'
    current = (ROOT / relative).read_text(encoding="utf-8").replace(include, "", 1)
    historical = subprocess.check_output(["git", "show", commit + ":" + relative], cwd=ROOT, text=True, encoding="utf-8").replace(include, "", 1)
    require(source.count(current) == 1 and historical.count(CONTROL) == 1, "exact actual current and historical command")
    require(POST not in historical, "historical command predates the post-control deadline gate")
    evidence["historical_source_sha256"] = hashlib.sha256(historical.encode()).hexdigest()
    timeout = "bound control completion at or beyond deadline is timeout"
    controls = [("historical-command", source.replace(current, historical, 1), timeout)]
    for name, changed, assertion in [
        ("fresh-ticks", POST.replace("now=el_ticks();", "", 1), timeout),
        ("strict-deadline", POST.replace("now>=deadline", "now>deadline", 1), timeout),
        ("clock-reversal", POST.replace(CLOCK, "", 1), "bound control clock reversal is rejected before success"),
    ]:
        require(changed != POST, "specific post-control mutation " + name)
        controls.append((name, source.replace(POST, changed, 1), assertion))
    evidence["controls"] = []
    for name, changed, assertion in controls:
        binary = out / (name + ".exe")
        build = run([*flags, "-", "-o", binary], source=changed)
        failed = run([binary], expected=1)
        require("NET_DHCP_NATIVE_FAIL " + assertion in failed["output"], "designated deadline assertion " + name)
        evidence["controls"].append({"name": name, "build": build, "failed": failed})
    require(hashes() == before, "all original source identities unchanged through acceptance")
    evidence["sources"] = before
    receipt.write_text(json.dumps(evidence, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print("NET_DHCP_DEADLINE_ACCEPTANCE_OK controls=4 host_network_operations=0 receipt=" + str(receipt), flush=True)


if __name__ == "__main__":
    main()
