"""Actual user netd policy/SDK model, necessity controls and freestanding ELF.

No QEMU, external networking, kernel changes or Windows configuration changes.
Only the raw syscall boundary is modeled; lease transitions are not wire proof.
"""
from __future__ import annotations
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import struct
import subprocess
import sys

sys.dont_write_bytecode = True
import compiler_memory
ROOT = Path(__file__).resolve().parents[2]
MODULE = ROOT / "src/user_runtime/apps/net_service"
SDK = ROOT / "src/user_runtime/sdk"


def require(ok, why):
    if not ok:
        raise AssertionError(why)


def hashes():
    paths = [Path(__file__), Path(compiler_memory.__file__), ROOT / "src/service_manager/abi.h"]
    for directory in (MODULE, SDK):
        paths.extend(p for p in directory.rglob("*") if p.is_file() and p.suffix in {".c", ".h", ".S", ".md"})
    return {p.relative_to(ROOT).as_posix(): hashlib.sha256(p.read_bytes()).hexdigest() for p in sorted(paths)}


def source():
    header = (SDK / "elara.h").read_text(encoding="utf-8")
    for old, new in [("typedef unsigned long el_u64;", "typedef unsigned long long el_u64;"),
                     ("typedef long el_i64;", "typedef long long el_i64;")]:
        require(header.count(old) == 1, "actual LP64 scalar definition")
        header = header.replace(old, new, 1)
    begin = header.index("static inline el_i64 el_call(")
    end = header.index("\n}", begin) + 2
    header = (header[:begin] + "static el_i64 mock_call(el_u64,el_u64,el_u64,el_u64);\n"
              + "static inline el_i64 el_call(el_u64 n,el_u64 a,el_u64 b,el_u64 c){return mock_call(n,a,b,c); }"
              + header[end:])
    header = header.replace("static inline ", "static inline __attribute__((unused)) ")
    parts = [header]
    for path, include in [
        (ROOT / "src/service_manager/abi.h", '#include "../user_runtime/sdk/elara.h"'),
        (SDK / "net/dhcp/dhcp.h", '#include "../../elara.h"'),
        (SDK / "net/dhcp/mod.c", '#include "dhcp.h"'),
        (MODULE / "service.h", '#include "../../sdk/net/dhcp/dhcp.h"'),
        (MODULE / "policy.c", '#include "service.h"'),
        (MODULE / "persist.h", '#include "service.h"'),
        (MODULE / "config.h", '#include "persist.h"'),
        (MODULE / "mod.c", '#include "service.h"'),
    ]:
        text = path.read_text(encoding="utf-8")
        require(text.count(include) == 1, "exact actual source include " + str(path))
        text = text.replace(include, "", 1)
        if path == MODULE / "mod.c":
            text = text.replace('#include "../../../service_manager/abi.h"', '', 1)
            text = text.replace('#include "config.h"', '', 1)
        if path == ROOT / "src/service_manager/abi.h":
            text = text.replace('static inline ', 'static inline __attribute__((unused)) ')
        parts.append(text)
    parts.append((MODULE / "native_tests.c").read_text(encoding="utf-8"))
    return "\n".join(parts)


def run(args, out, *, text=None, expected=0):
    args = [str(arg) for arg in args]
    print("COMMAND", subprocess.list2cmdline(args), flush=True)
    temporary = out / "compiler-temp"
    temporary.mkdir(parents=True, exist_ok=True)
    env = dict(os.environ, TMP=str(temporary), TEMP=str(temporary), TMPDIR=str(temporary))
    child = subprocess.Popen(args, cwd=ROOT, env=env, stdin=subprocess.PIPE if text is not None else None,
                             stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, encoding="utf-8", errors="strict")
    if text is not None:
        child.stdin.write(text)
        child.stdin.close()
    lines = []
    for line in child.stdout:
        print(line, end="", flush=True)
        lines.append(line)
    code = child.wait()
    print("COMMAND_EXIT", code, flush=True)
    require(code == expected, f"expected exit {expected}, got {code}")
    return {"command": args, "exit": code, "output": "".join(lines)}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--zig", type=Path, default=Path("D:/develop/workspace/rust_workspace/elara_os/target/platform-tools/zig-x86_64-windows-0.14.1/zig.exe"))
    parser.add_argument("--out-dir", type=Path, required=True)
    args = parser.parse_args()
    out = (ROOT / args.out_dir).resolve()
    require(out.is_relative_to(ROOT / "target"), "products only in this worktree target")
    require(args.zig.is_file(), "explicit existing compiler")
    out.mkdir(parents=True, exist_ok=True)
    receipt = out / "net-service-acceptance.json"
    require(not receipt.exists(), "never overwrite an acceptance receipt")
    before = hashes()
    actual = source()
    flags = [args.zig, "cc", "-x", "c", "-std=c11", "-O1", "-Wall", "-Wextra", "-Werror"]
    binary = out / "native.exe"
    evidence = {"scope": "actual SDK/policy/event loop; modeled raw control/tick/sleep/write only; no Ring3, supervision, wire or NSS claim",
                "host_network_operations": 0, "source_freeze_scope": "this module, all SDK source files and this runner; not the full kernel tree"}
    evidence["native_build"] = run([*flags, "-", "-o", binary], out, text=actual)
    evidence["native"] = run([binary], out)
    matched = re.search(r"NET_SERVICE_NATIVE_OK checks=(\d+) host_network_operations=0 boundary=modeled_only", evidence["native"]["output"])
    require(matched is not None, "all real SDK and driver native assertions")
    evidence["checks"] = int(matched.group(1))
    post = "/* Check fresh time before consuming even a successful control reply. */\n        decision=netd_clock(&state,el_ticks(),limited,deadline);"
    controls = [
        ("continuous-poll", "state->mode=(netd_mode)el_dhcp_word(snapshot->bytes,40);\n    /* Bound is an ongoing lease: only Poll can drive its future T1/T2. */\n    state->action=EL_DHCP_POLL;", "state->mode=(netd_mode)el_dhcp_word(snapshot->bytes,40);\n    /* Bound is an ongoing lease: only Poll can drive its future T1/T2. */\n    state->action=EL_DHCP_STATUS;", "continuous Poll drives modeled T1 and T2 after Bound"),
        ("link-down-retry", "if(el_dhcp_word(snapshot->bytes,88)==8){", "if(0&&el_dhcp_word(snapshot->bytes,88)==8){", "physical link loss keeps supervised DHCP driver alive for bounded retry"),
        ("sdk-link-down-loss", "el_dhcp_word(b,72)>5", "el_dhcp_word(b,72)>4", "SDK accepts physical link-down status encoding"),
        ("sdk-link-down-progress", "el_dhcp_word(b,88)>8", "el_dhcp_word(b,88)>7", "SDK accepts physical link-down status encoding"),
        ("restart-status", ".action=EL_DHCP_STATUS,.mode=NETD_DISABLED", ".action=EL_DHCP_START,.mode=NETD_DISABLED", "bound restart never starts existing shared lease"),
        ("absolute-stop", "limited&&now>=deadline", "limited&&now>deadline", "control never runs at or beyond stop deadline"),
        ("relative-anchor", "deadline+=start;", "deadline+=0;", "relative duration anchors one absolute deadline at invocation"),
        ("relative-overflow", "if(deadline>~(el_u64)0-start)return 2;", "if(0&&deadline>~(el_u64)0-start)return 2;", "relative deadline overflow rejects before control or output"),
        ("relative-initial-clock", "state.have_tick=1;state.tick=start;", "state.have_tick=0;state.tick=start;", "relative entry clock cannot reverse before first control"),
        ("reported-anchor", "!number(&line,start)", "!number(&line,start-start)", "driver publishes original invocation anchor without resetting it"),
        ("tick-reversal", "state->have_tick&&now<state->tick", "state->have_tick&&now<state->tick&&0", "post-control tick reversal rejects successful reply"),
        ("service-reversal", "state->have_service&&now<state->service_ms", "state->have_service&&now<state->service_ms&&0", "service millisecond reversal is independent of ticks"),
        ("fresh-control-clock", post, "/* necessity control: stale pre-control ticks */\n        decision=NETD_CONTINUE;", "post-control tick reversal rejects successful reply"),
        ("exhaustion", "return abort_with(state,mode,75);", "state->mode=mode;return NETD_CONTINUE;", "exhaustion is terminal without reset"),
        ("no-stop", "/* Leaving the driver never stops or restarts the shared interface lease. */", "el_dhcp_control(EL_DHCP_STOP,&snapshot);", "driver never stops the shared lease"),
        ("sleep-progress", "if(now<wake)return abort_with(state,NETD_SLEEP_STALLED,1);", "if(now<wake&&0)return abort_with(state,NETD_SLEEP_STALLED,1);", "successful early sleep cannot spin the driver"),
        ("actual-op8", "el_call(49,8,(el_u64)request,sizeof(request))", "el_call(49,7,(el_u64)request,sizeof(request))", "only actual DHCP op8 is permitted"),
        ("sdk-validation", "result==EL_DHCP_BYTES&&el_dhcp_valid(out)", "result==EL_DHCP_BYTES", "actual SDK rejects malformed state before rendering"),
        ("absolute-wake", "*wake=state->tick+1;", "*wake=1;", "sleep deadline stays future and absolute"),
        ("blocked-is-not-bound", "state->mode=(netd_mode)el_dhcp_word(snapshot->bytes,40);", "state->mode=el_dhcp_word(snapshot->bytes,40)==9?NETD_BOUND:(netd_mode)el_dhcp_word(snapshot->bytes,40);", "ApplyBlocked remains degraded and continues bounded Poll"),
    ]
    controls.extend([
        ('saved-checksum', 'el_dhcp_word(b,152)!=netd_saved_hash(b)', '0', 'every corrupt byte rejects persisted hint'),
        ('saved-interface', 'el_dhcp_word(b,24)!=interface', '0', 'different interface cannot borrow saved lease'),
        ('saved-policy', 'el_dhcp_word(b,32)!=1', '0', 'unknown saved policy fails despite valid checksum'),
        ('saved-deadlines', '!el_dhcp_valid(&snapshot)', '(el_dhcp_valid(&snapshot)&&0)', 'unordered old deadlines reject saved record'),
        ('saved-write-once', 'if(same)return 0;', 'if(same&&0)return 0;', 'unchanged lease never adds disk wear'),
        ('saved-tombstone', 'if(present)for(unsigned i=0;i<80;i++)bytes[48+i]=snapshot->bytes[96+i];', 'for(unsigned i=0;i<80;i++)bytes[48+i]=present?snapshot->bytes[96+i]:state->bytes[48+i];', 'restart after loss never resurrects old lease'),
        ('saved-flush', 'el_i64 result=el_sync(state->fd);', 'el_i64 result=0;', 'failed flush never reports durable success'),
        ('saved-quarantine', 'if(state->phase==NETD_SAVE_FAILED)return -5;', 'if(state->phase==NETD_SAVE_FAILED&&0)return -5;', 'failed persistence is quarantined without repeated writes'),
        ('saved-sync-resume', 'if(state->phase==NETD_SAVE_SYNC){', 'if(state->phase==NETD_SAVE_SYNC&&0){', 'pending flush never repeats journal writes'),
        ('saved-sdk-hint', 'el_dhcp_start_preferred(saved.preferred,&snapshot)', 'el_dhcp_control(EL_DHCP_START,&snapshot)', 'supervised restart uses persisted preference in actual SDK call'),
        ('saved-load-first', 'if(persistent&&!saved.loaded)state.action=EL_DHCP_STATUS;', 'if(persistent&&!saved.loaded&&0)state.action=EL_DHCP_STATUS;', 'persistent read budget denial cannot bypass load before DHCP start'),
    ])
    controls.extend([
        ('policy-checksum','netd_saved_hash(b)!=el_dhcp_word(b,152)','0','every corrupt policy byte falls back to defaults'),
        ('policy-semantic','if(!el_dhcp_policy_valid(&p))return POLICY_CORRUPT;', 'if(0)return POLICY_CORRUPT;', 'semantic policy validation survives recomputed checksum'),
        ('policy-sync','el_write(fd,bytes,160)==160&&!el_sync(fd)','el_write(fd,bytes,160)==160','uncertain policy writes never acknowledge success'),
        ('policy-reply','!zero(out.bytes+80,176)','0','policy failure blocks ready and acquisition'),
        ('policy-mismatch','actual.route_metric!=policy->route_metric','0','policy failure blocks ready and acquisition'),
        ('policy-wait','if(source==POLICY_WAIT)goto wait_next;', 'if(0)goto wait_next;', 'policy budget wait cannot bypass load'),
    ])
    evidence["controls"] = []
    for name, old, new, assertion in controls:
        count = 2 if name in ('actual-op8','sdk-validation') else 1
        require(actual.count(old) == count, "exact actual gates " + name)
        mutation = actual.replace(old, new, count)
        mutated = out / (name + ".exe")
        build = run([*flags, "-", "-o", mutated], out, text=mutation)
        failed = run([mutated], out, expected=1)
        require("NET_SERVICE_NATIVE_FAIL " + assertion in failed["output"], "designated production gate assertion " + name)
        evidence["controls"].append({"name": name, "build": build, "failed": failed})
    evidence["supervision_controls"] = []
    # These controls belong to the DHCP-only validated-status Ready branch.
    # The raw translation unit also contains inactive manual-Apply branches;
    # never count or mutate those as if they were this profile's authority.
    ready_anchor = 'if(generation&&result==0){'
    require(actual.count(ready_anchor) == 1, 'unique authorized DHCP Ready branch')
    ready_start = actual.index(ready_anchor)
    ready_end = actual.index('generation=0;', ready_start) + len('generation=0;')
    ready_scope = actual[ready_start:ready_end]
    for name, old, new, assertion in [
        ('service-identity', 'if(current<=0)return 77;', 'if(current==0)return 77;', 'nonservice invocation cannot enter supervised loop'),
        ('authorized-ready', 'generation&&result==0', 'generation', 'ready follows a validated authorized status'),
        ('notify-required', 'if(sm_call(7,generation,0)!=3)return 77;', 'if(0)return 77;', 'supervised silent driver readies exactly once before acquisition'),
        ('notify-generation', 'sm_call(7,generation,0)', 'sm_call(7,generation+1,0)', 'ready uses actual service generation'),
        ('notify-result', 'sm_call(7,generation,0)!=3', 'sm_call(7,generation,0)!=3&&0', 'rejected ready exits before starting DHCP'),
    ]:
        scope = ready_scope if name.startswith('notify-') else actual
        require(scope.count(old) == 1, 'unique active supervision gate '+name)
        replacement = scope.replace(old, new, 1)
        mutation = actual[:ready_start] + replacement + actual[ready_end:] if name.startswith('notify-') else replacement
        (out / (name+'.c')).write_bytes(mutation.encode('utf-8'))
        mutated = out / (name+'.exe')
        build = run([*flags, '-', '-o', mutated], out, text=mutation)
        failed = run([mutated], out, expected=1)
        require('NET_SERVICE_NATIVE_FAIL '+assertion in failed['output'], 'designated supervision assertion '+name)
        evidence['supervision_controls'].append(dict(name=name, build=build, failed=failed,
            mutation_scope='dhcp-authorized-ready' if name.startswith('notify-') else 'driver',
            raw_matches=actual.count(old), scoped_matches=scope.count(old),
            source_sha256=hashlib.sha256(mutation.encode('utf-8')).hexdigest()))
    elf = out / "netd.elf"
    # Use exactly the production netd flags, including the kernel's no-vectorization policy.
    freestanding = compiler_memory.flags(args.zig)
    evidence["freestanding_build"] = run([*freestanding, SDK / "start.S", SDK / "runtime.c", SDK / "threads.c",
                                            SDK / "thread.S", SDK / "net/dhcp/mod.c", MODULE / "policy.c", MODULE / "mod.c", "-o", elf], out)
    data = elf.read_bytes()
    require(data[:6] == b"\x7fELF\x02\x01" and len(data) <= 16 * 1024, "real little-endian ELF64 within 16KiB boot loader limit")
    header = struct.unpack_from("<16sHHIQQQIHHHHHH", data)
    require(header[1:4] == (3, 62, 1) and header[9] == 56 and header[5] + header[9] * header[10] <= len(data), "actual bounded x86-64 ET_DYN program headers")
    segments = [struct.unpack_from("<IIQQQQQQ", data, header[5] + i * header[9]) for i in range(header[10])]
    require(not any(p[0] == 3 for p in segments), "no host ELF interpreter")
    require(any(p[0] == 1 and p[1] & 1 and p[3] <= header[4] < p[3] + p[5] for p in segments), "real entry is inside a file-backed executable load segment")
    dynamic = [p for p in segments if p[0] == 2]
    require(len(dynamic) == 1, "one actual ELF dynamic table")
    entries = [struct.unpack_from("<qQ", data, dynamic[0][2] + i) for i in range(0, dynamic[0][5], 16)]
    require(not any(tag == 1 for tag, _ in entries), "no DT_NEEDED host library")
    evidence["elf"] = {"path": str(elf), "bytes": len(data), "sha256": hashlib.sha256(data).hexdigest(),
                         "entry": header[4], "segments": len(segments), "host_interpreter": False, "needed_libraries": [], "executed": False}
    require(hashes() == before, "no module or SDK source drift during acceptance")
    evidence["sources"] = before
    encoded = json.dumps(evidence, ensure_ascii=False, indent=2) + "\n"
    receipt.write_text(encoded, encoding="utf-8")
    require(json.loads(receipt.read_text(encoding="utf-8")) == evidence, "receipt JSON roundtrip")
    print(f"NET_SERVICE_ACCEPTANCE_OK checks={evidence['checks']} controls={len(controls)} elf_bytes={len(data)} host_network_operations=0 receipt={receipt}", flush=True)


if __name__ == "__main__":
    main()
