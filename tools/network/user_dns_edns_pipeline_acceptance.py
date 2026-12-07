"""Native EDNS TCP pipeline and strict ELF; no host or guest networking."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import sys

sys.dont_write_bytecode = True
import user_dns_acceptance as old
import user_dns_edns_acceptance as parser
import user_dns_edns_resolver_acceptance as resolver
import user_dns_pipeline_ring3_acceptance as fixture

n, u, ROOT = old.n, old.u, old.ROOT
NET = ROOT / "src/user_runtime/sdk/net"
SDK = NET.parent
OUT = ROOT / "target/network-user-dns-edns-pipeline"
SCHEMA = "elara.network-user-dns-edns-pipeline.v1"
MARK = ("USER_DNS_EDNS_PIPE_NATIVE_OK cases=94 checks=11246 "
        "transport=modeled_only dnssec_validated=0")
MODULE = "src/user_runtime/sdk/net/pipeline/mod.c"
TESTS = "src/user_runtime/sdk/net/pipeline/edns_tests.c"


def digest(data):
    """Hash exact bytes used for production or evidence."""
    return hashlib.sha256(data).hexdigest()


def native_source(overrides=None):
    """Combine actual translation units with the original syscall model."""
    overrides = dict(overrides or {})
    source = overrides.get(MODULE, (ROOT / MODULE).read_text(encoding="utf-8"))
    source = source.replace('#include "../net.h"', "")
    for symbol in ["error", "release", "finish", "failed",
                   "system_failure", "wait_tick", "transfer"]:
        source = re.sub(r"\b" + symbol + r"\b", "pipeline_" + symbol, source)
    tests = overrides.get(TESTS, (ROOT / TESTS).read_text(encoding="utf-8"))
    tests = tests.replace('#include "../net.h"', "")
    overrides["src/user_runtime/sdk/net/tests.c"] = source + "\n" + tests
    return old.old.native_source(overrides)


def execute(zig, name, source, expected=0):
    """Compile first, then execute and retain the exact executable identity."""
    exe = OUT / (name + ".exe")
    build = n.run(
        [zig, "cc", "-std=c11", "-Wall", "-Wextra", "-Werror", "-O1",
         "-x", "c", "-", "-o", exe], source=source, env=n.environment(),
    )
    tests = n.run([exe], expected=expected, env=n.environment())
    return dict(build=build, tests=tests, artifact={
        "path": exe.relative_to(ROOT).as_posix(),
        "bytes": exe.stat().st_size, "sha256": digest(exe.read_bytes()),
    })


def native(zig):
    """Run the real pipeline against modeled original syscall boundaries."""
    value = execute(zig, "native-tests", native_source())
    n.require(MARK in value["tests"]["output"], "exact EDNS pipeline census")
    value.update(cases=94, checks=11246, fresh_boots=0)
    return value


def control_cases():
    """Define the unique production mutation and assertion for each gate."""
    return [
        ("config-before-open",
         "edns->udp_payload<=EL_NET_DNS_EDNS_MAX_UDP",
         "edns->udp_payload<=65535",
         "reset(NORMAL);config.udp_payload=1233;"
         "CHECK(open_pipe()==EL_NET_INVALID&&!opens);",
         "open_pipe()==EL_NET_INVALID&&!opens"),
        ("copied-open-config", "p->edns=config;",
         "config.udp_payload=512;config.dnssec_ok=0;p->edns=config;",
         "reset(NORMAL);CHECK(open_pipe()==EL_NET_OK);"
         "config=(el_net_dns_edns){512,0};"
         "CHECK(pipe.edns.udp_payload==1232&&pipe.edns.dnssec_ok==1);",
         "pipe.edns.udp_payload==1232&&pipe.edns.dnssec_ok==1"),
        ("edns-query-on-wire",
         "if(edns)result=el_net_dns_query_edns(s->host,s->id,edns,"
         "bytes+2,cap-2,&used);",
         "if(edns)result=el_net_dns_query(s->host,s->id,"
         "bytes+2,cap-2,&used);",
         "CHECK(scenario(NORMAL)==EL_NET_OK);",
         "size>=28&&size<=282&&p[2]==1&&!p[3]&&be16(p+4)==1"
         "&&!be16(p+6)&&!be16(p+8)&&be16(p+10)==1"),
        ("reply-opt-validation",
         "if(edns)result=el_net_dns_answer_tcp_edns(s->host,s->id,edns,"
         "bytes,size,&ip,&replies[slot]);",
         "if(edns){(void)replies;result=el_net_dns_answer_tcp(s->host,s->id,"
         "bytes,size,&ip);}",
         "CHECK(scenario(BADVERS)==EL_NET_UNSUPPORTED);",
         "scenario(BADVERS)==EL_NET_UNSUPPORTED"),
        ("reply-slot-ownership", "&ip,&replies[slot]);",
         "&ip,&replies[0]);",
         "reset(NORMAL);CHECK(open_pipe()==EL_NET_OK);query(1);query(2);"
         "expected=2;CHECK(run_pipe()==EL_NET_OK);"
         "el_net_dns_edns_pipe_answer got=answer(2);"
         "CHECK(got.edns.udp_payload==2050);",
         "got.edns.udp_payload==2050"),
        ("take-slot-ownership", "answer->edns=p->replies[slot];",
         "answer->edns=p->replies[0];",
         "reset(NORMAL);CHECK(open_pipe()==EL_NET_OK);query(1);query(2);"
         "expected=2;CHECK(run_pipe()==EL_NET_OK);"
         "el_net_dns_edns_pipe_answer got=answer(2);"
         "CHECK(got.edns.udp_payload==2050);",
         "got.edns.udp_payload==2050"),
        ("take-clears-metadata",
         "answer->edns=p->replies[slot];"
         "p->replies[slot]=(el_net_dns_edns_reply){0};",
         "answer->edns=p->replies[slot];",
         "reset(NORMAL);CHECK(open_pipe()==EL_NET_OK);query(1);"
         "CHECK(run_pipe()==EL_NET_OK);(void)answer(1);"
         "CHECK(!pipe.replies[0].opt_present&&!pipe.replies[0].flags);",
         "!pipe.replies[0].opt_present&&!pipe.replies[0].flags"),
        ("edns-final-deadline",
         "return el_ticks()<deadline?EL_NET_OK:EL_NET_TIMEOUT;",
         "return EL_NET_OK;",
         "CHECK(scenario(FINAL_LATE)==EL_NET_TIMEOUT);",
         "scenario(FINAL_LATE)==EL_NET_TIMEOUT"),
        ("frame-capacity",
         "if(size>cap)return failed(p,EL_NET_TOO_BIG);",
         "if(size>65535)return failed(p,EL_NET_TOO_BIG);",
         "CHECK(scenario(LARGE_LENGTH)==EL_NET_TOO_BIG);",
         "scenario(LARGE_LENGTH)==EL_NET_TOO_BIG"),
        ("original-transfer-bound",
         "if(chunk>EL_NET_TRANSFER_BYTES)chunk=EL_NET_TRANSFER_BYTES;",
         "", "reset(LARGE_BODY);grain=4096;"
         "CHECK(open_pipe()==EL_NET_OK);query(1);"
         "CHECK(run_pipe()==EL_NET_OK);", "n>0&&n<=EL_NET_TRANSFER_BYTES"),
        ("active-response-routing", "p->slots[slot].id!=id",
         "(p->slots[slot].id!=id&&id>65535)",
         "reset(NORMAL);CHECK(open_pipe()==EL_NET_OK);query(1);query(2);"
         "expected=2;CHECK(run_pipe()==EL_NET_OK);",
         "run_pipe()==EL_NET_OK"),
        ("service-denial-result", "return value==-13?",
         "return value==-14?",
         "reset(DENY_OPEN);CHECK(open_pipe()==EL_NET_PERMISSION);",
         "open_pipe()==EL_NET_PERMISSION"),
    ]


def controls(zig):
    """Remove one existing production gate and require its own assertion."""
    source = (ROOT / MODULE).read_text(encoding="utf-8")
    result = []
    for name, before, after, targeted, assertion in control_cases():
        n.require(source.count(before) == 1, "one mutation anchor: " + name)
        tests = (ROOT / TESTS).read_text(encoding="utf-8")
        n.require(tests.count("int main(void){") == 1, "sole model entry")
        tests = tests.replace(
            "int main(void){",
            "int main(void){\n" + targeted + "return 0;\n", 1,
        )
        combined = native_source({
            MODULE: source.replace(before, after, 1), TESTS: tests,
        })
        value = execute(zig, "control-" + name, combined, 1)
        guard = "DNS_EDNS_PIPE_ASSERT " + assertion
        n.require(guard in value["tests"]["output"],
                  "designated production assertion: " + name)
        value.update(name=name, guard=guard, synthetic_only=True,
                     fresh_boots=0, source_sha256=digest(combined.encode()))
        result.append(value)
    return result


def regressions(zig):
    """Rerun actual parser, legacy pipeline and one-shot implementations."""
    previous = parser.OUT
    parser.OUT = OUT / "parser"
    parser.OUT.mkdir(parents=True)
    try:
        value = dict(parser=parser.native(zig),
                     parser_controls=parser.controls(zig),
                     legacy=parser.legacy(zig))
    finally:
        parser.OUT = previous
    previous = resolver.OUT
    resolver.OUT = OUT / "resolver"
    resolver.OUT.mkdir(parents=True)
    try:
        value["edns_resolver"] = resolver.native(zig)
    finally:
        resolver.OUT = previous
    return value


def freestanding(zig, runtime):
    """Link all six new entries against the original freestanding runtime."""
    probe = '''#include "net.h"
static unsigned char bytes[4096];
static el_net_dns_edns_pipeline pipe;
int el_main(el_u64 argc,char **argv,char **env){
    (void)argc;(void)argv;(void)env;el_net_dns_edns config={1232,1};
    el_net_dns_edns_pipe_answer answer;
    int result=(int)el_net_dns_edns_pipeline_open(
        &pipe,0x0a000002,54000,1000,&config);
    result+=(int)el_net_dns_edns_pipeline_submit(&pipe,"www.baidu.com",1);
    result+=(int)el_net_dns_edns_pipeline_run(&pipe,bytes,sizeof(bytes),1000);
    result+=(int)el_net_dns_edns_pipeline_take(&pipe,1,&answer);
    result+=(int)el_net_dns_edns_pipeline_cancel(&pipe);
    return result+(int)el_net_dns_edns_pipeline_close(&pipe);
}
'''
    path = OUT / "edns-pipeline-link-probe"
    flags = [
        zig, "cc", "-target", "x86_64-linux-musl", "-std=c11",
        "-nostdlib", "-ffreestanding", "-fno-stack-protector",
        "-fno-unwind-tables", "-fno-asynchronous-unwind-tables",
        "-mno-red-zone", "-Oz", "-fno-vectorize", "-fno-slp-vectorize",
        "-g0", "-Wall", "-Wextra", "-Werror", "-fPIC",
        "-ffunction-sections", "-fdata-sections", "-fvisibility=hidden",
        "-shared", "-Wl,-e,_start,--gc-sections,--no-undefined,-s,"
        "--hash-style=sysv,-z,now,-z,relro,--build-id=none,"
        "-z,max-page-size=4096",
    ]
    build = n.run(
        [*flags, "-I", NET, SDK / "start.S", runtime,
         SDK / "threads.c", SDK / "thread.S", NET / "dns/mod.c",
         NET / "pipeline/mod.c", "-x", "c", "-", "-o", path],
        source=probe, env=n.environment(),
    )
    raw = path.read_bytes()
    return dict(build=build, artifact=path.relative_to(ROOT).as_posix(),
                elf=fixture.elf_audit(raw),
                elf_controls=fixture.elf_controls(raw),
                probe_source_sha256=digest(probe.encode()),
                runtime=fixture.runtime_identity(runtime),
                executed=False, fresh_boots=0)


def require_run(value, marker):
    """Check actual compilation and execution, not a claimed case count."""
    n.require(value["build"]["exit"] == value["tests"]["exit"] == 0
              and marker in value["tests"]["output"], marker)


def verify(path):
    """Replay exact original evidence without claiming fresh executions."""
    value = json.loads(path.read_text(encoding="utf-8"))
    e = value["evidence"]
    r = e["regressions"]
    legacy = r["legacy"]
    n.require(value["schema"] == SCHEMA
              and value["status"] == "native_development_passed"
              and value["source"] == u.snapshot(), "exact source freeze")
    require_run(e["native"], MARK)
    n.require(e["native"]["cases"] == 94
              and e["native"]["checks"] == 11246
              and e["native"]["fresh_boots"] == 0, "exact native census")
    for item, marker in [
        (r["parser"], parser.MARK),
        (r["edns_resolver"], resolver.MARK),
        (legacy["native"],
         "USER_DNS_PIPE_NATIVE_OK cases=78 transport=modeled_only"),
        (legacy["oneshot"],
         "USER_DNS_NATIVE_OK cases=20 transport=modeled_only"),
        (legacy["oneshot"]["legacy"], "NET_NATIVE_TESTS_OK groups=5 "
         "hostile_cases=8192 transport=modeled_only"),
    ]:
        require_run(item, marker)
    expected = control_cases()
    n.require(len(expected) == 12
              and [item["name"] for item in e["controls"]]
              == [item[0] for item in expected]
              and [item["guard"] for item in e["controls"]]
              == ["DNS_EDNS_PIPE_ASSERT " + item[4] for item in expected],
              "exact twelve distinct production gates and assertions")
    n.require([item["name"] for item in r["parser_controls"]] == [
        "local-udp-cap", "unique-opt", "additional-only-opt",
        "wire-root-opt", "extended-rcode", "tc-keeps-edns-gates",
        "option-length", "option-count", "complete-consumption",
        "tc-complete-question",
    ] and [item["name"] for item in legacy["controls"]] == [
        "retired-id-reuse", "response-id-routing", "response-question",
        "frame-capacity", "absolute-deadline", "cancel-terminal",
        "close-failure-retains-capability", "original-transfer-bound",
    ], "exact eighteen original regression controls")
    for control in [*e["controls"], *r["parser_controls"],
                    *legacy["controls"]]:
        n.require(control["build"]["exit"] == 0
                  and control["tests"]["exit"] == 1
                  and control["guard"] in control["tests"]["output"],
                  "compiled designated necessary assertion")
    for entry in [e["native"], *e["controls"]]:
        artifact = entry["artifact"]
        target = (ROOT / artifact["path"]).resolve()
        n.require(target.is_relative_to((ROOT / "target").resolve())
                  and target.stat().st_size == artifact["bytes"]
                  and digest(target.read_bytes()) == artifact["sha256"],
                  "exact executed native artifact")
    free = e["freestanding"]
    target = (ROOT / free["artifact"]).resolve()
    n.require(target.is_relative_to((ROOT / "target").resolve())
              and free["build"]["exit"] == 0
              and fixture.elf_audit(target.read_bytes()) == free["elf"]
              and fixture.elf_controls(target.read_bytes())
              == free["elf_controls"], "strict original ELF identity")
    n.require(free["runtime"] == fixture.runtime_identity(
        Path(free["runtime"]["source"])), "original shared runtime inputs")
    n.require(free["executed"] is False and free["fresh_boots"] == 0
              and value["fresh_boots"] == value["new_public_connections"] == 0
              and value["host_network_modified"] is False
              and value["dnssec_validated"] is False
              and value["nss_edns_integrated"] is False,
              "precise native-only development scope")
    print("USER_DNS_EDNS_PIPE_RECEIPT_OK cases=94 controls=30 fresh_boots=0 "
          + "sha256=" + digest(path.read_bytes()), flush=True)


def main():
    """Build new native evidence or read-only replay its original receipt."""
    global OUT
    options = argparse.ArgumentParser(description=__doc__)
    platform = Path("D:/develop/workspace/rust_workspace/elara_os/target")
    options.add_argument(
        "--zig", type=Path, default=platform
        / "platform-tools/zig-x86_64-windows-0.14.1/zig.exe",
    )
    options.add_argument(
        "--runtime-source", type=Path, default=SDK / "runtime.c",
    )
    options.add_argument("--output-dir", type=Path, default=OUT)
    options.add_argument("--verify-receipt", type=Path)
    args = options.parse_args()
    OUT = args.output_dir.resolve()
    if args.verify_receipt:
        verify(args.verify_receipt)
        return
    runtime = args.runtime_source.resolve()
    identity = fixture.runtime_identity(runtime)
    n.require(args.zig.is_file() and not OUT.exists()
              and OUT.is_relative_to((ROOT / "target").resolve()),
              "existing Zig and new output under target")
    OUT.mkdir(parents=True)
    before = u.snapshot()
    evidence = dict(native=native(args.zig), controls=controls(args.zig),
                    regressions=regressions(args.zig),
                    freestanding=freestanding(args.zig, runtime))
    n.require(before == u.snapshot()
              and identity == fixture.runtime_identity(runtime),
              "unchanged complete source and original runtime inputs")
    value = dict(
        schema=SCHEMA, status="native_development_passed", source=before,
        evidence=evidence, fresh_boots=0, new_public_connections=0,
        host_network_modified=False, dnssec_validated=False,
        nss_edns_integrated=False,
        scope="explicit EDNS TCP pipeline; original syscall-boundary models "
        "and strict ELF only; no Ring3, wire or public-DNS acceptance",
    )
    path = OUT / "native.json"
    with path.open("x", encoding="utf-8", newline="\n") as output:
        json.dump(value, output, ensure_ascii=False, indent=2)
        output.write("\n")
        output.flush()
        os.fsync(output.fileno())
    n.require(json.loads(path.read_text(encoding="utf-8")) == value,
              "complete durable JSON roundtrip")
    verify(path)
    print("USER_DNS_EDNS_PIPE_ACCEPTANCE_OK cases=94 controls=12 "
          "regression_controls=18 boots=0", flush=True)


if __name__ == "__main__":
    main()
