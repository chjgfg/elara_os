"""Explicit NSS EDNS over original fixed VFS and socket permission gates."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import sys

sys.dont_write_bytecode = True
import user_nss_acceptance as legacy
import user_dns_edns_resolver_acceptance as resolver
import user_dns_pipeline_ring3_acceptance as fixture

n, u, ROOT = legacy.n, legacy.u, legacy.ROOT
NET = ROOT / "src/user_runtime/sdk/net"
SDK = NET.parent
OUT = ROOT / "target/network-user-nss-edns"
SCHEMA = "elara.network-user-nss-edns.v1"
MARK = ("USER_NSS_EDNS_NATIVE_OK cases=60 checks=1269 "
        "transport=modeled_only dnssec_validated=0")
MODULE = "src/user_runtime/sdk/net/nss/mod.c"
TESTS = "src/user_runtime/sdk/net/nss/edns_tests.c"
OLD_CONTROLS = [
    "validate-before-root-dot", "unusable-partial-config",
    "permission-must-stop-nss", "hosts-bound-must-not-silently-truncate",
    "original-vfs-read-bound", "tc-question-identity", "tcp-body-capacity",
    "typed-tcp-permission",
]
RESOLVER_CONTROLS = [
    "scratch-before-open", "edns-query-opt", "advertised-udp-receive",
    "edns-udp-parser", "tcp-retains-opt", "edns-tcp-parser",
    "udp-final-deadline", "legacy-udp-final-deadline", "tcp-final-deadline",
    "one-absolute-deadline", "udp-close-before-tcp", "original-transfer-bound",
    "bounded-udp-attempts", "tcp-frame-capacity", "service-permission-result",
]


def digest(data):
    """Hash the exact production or evidence bytes."""
    return hashlib.sha256(data).hexdigest()


def native_source(overrides=None):
    """Keep the real path-normalizing SDK open and resolver implementations."""
    overrides = dict(overrides or {})
    tests = overrides.pop(TESTS, (ROOT / TESTS).read_text(encoding="utf-8"))
    overrides["src/user_runtime/sdk/net/nss/tests.c"] = tests
    return legacy.native_source(overrides)


def execute(zig, name, source, expected=0):
    """Require compilation before executing each designated business case."""
    exe = OUT / (name + ".exe")
    build = n.run(
        [zig, "cc", "-std=c11", "-Wall", "-Wextra", "-Werror", "-O1",
         "-x", "c", "-", "-o", exe], source=source, env=legacy.environment(),
    )
    tests = n.run([exe], expected=expected, env=legacy.environment())
    return dict(build=build, tests=tests, artifact={
        "path": exe.relative_to(ROOT).as_posix(),
        "bytes": exe.stat().st_size, "sha256": digest(exe.read_bytes()),
    })


def native(zig):
    """Run fixed-file loading and explicit EDNS as one production chain."""
    value = execute(zig, "native-tests", native_source())
    n.require(MARK in value["tests"]["output"], "exact new NSS EDNS census")
    value.update(cases=60, checks=1269, fresh_boots=0)
    return value


def control_cases():
    """Declare exact production mutations and their required assertions."""
    return [
        ("payload-before-vfs",
         "edns->udp_payload<=EL_NET_DNS_EDNS_MAX_UDP",
         "edns->udp_payload<=65535",
         "reset(NORMAL);input.edns.udp_payload=1233;"
         "CHECK(load()==EL_NET_INVALID&&!open_calls);",
         "load()==EL_NET_INVALID&&!open_calls"),
        ("do-bit-before-vfs", "&&edns->dnssec_ok<=1;",
         "&&edns->dnssec_ok<=2;",
         "reset(NORMAL);input.edns.dnssec_ok=2;"
         "CHECK(load()==EL_NET_INVALID&&!open_calls);",
         "load()==EL_NET_INVALID&&!open_calls"),
        ("copied-edns-config", "c->edns=selected;",
         "c->edns=(el_net_dns_edns){selected.udp_payload,0};",
         "reset(NORMAL);CHECK(load()==EL_NET_OK);"
         "CHECK(config.edns.dnssec_ok==1);",
         "config.edns.dnssec_ok==1"),
        ("fixed-config-peer-authority", "!transport->server",
         "(1||transport->server)",
         "reset(NORMAL);input.transport.server=0x08080808;"
         "CHECK(load()==EL_NET_INVALID&&!open_calls);",
         "load()==EL_NET_INVALID&&!open_calls"),
        ("explicit-edns-dispatch", "return resolve_for(host,&c->sources,p,cap,ip,&r->transport,nss_edns_resolve_for,&context);",
         "return resolve_for(host,&c->sources,p,cap,ip,&r->transport,((void)nss_edns_resolve_for,nss_legacy_resolve_for),&context);",
         "reset(NORMAL);CHECK(load()==EL_NET_OK);"
         "CHECK(lookup(\"www.baidu.com\")==EL_NET_OK);",
         "size==used+(plain_query?0:11)&&be16(p+10)==(plain_query?0:1)"),
        ("report-opt-ownership", "*context->reply=report.edns;",
         "*context->reply=(el_net_dns_edns_reply){0};",
         "reset(NORMAL);CHECK(load()==EL_NET_OK);"
         "CHECK(lookup(\"www.baidu.com\")==EL_NET_OK);"
         "CHECK(report.edns.opt_present&&report.edns.udp_payload==1232);",
         "report.edns.opt_present&&report.edns.udp_payload==1232"),
        ("report-transport-ownership", "r->dns=report.transport;",
         "r->dns=(el_net_dns_report){0};",
         "reset(TC);CHECK(load()==EL_NET_OK);"
         "CHECK(lookup(\"www.baidu.com\")==EL_NET_OK);"
         "CHECK(report.transport.dns.transport==EL_NET_DNS_TCP"
         "&&report.transport.dns.fallback_attempted);",
         "report.transport.dns.transport==EL_NET_DNS_TCP"
         "&&report.transport.dns.fallback_attempted"),
        ("lookup-validates-edns-config",
         'el_net_result el_net_nss_edns_resolve(const char *host,const el_net_nss_edns_config *c,\n    unsigned char *p,el_u64 cap,el_u64 *ip,el_net_nss_edns_report *r){\n    if(!r)return EL_NET_INVALID;*r=(el_net_nss_edns_report){0};\n    if(!c||!nss_edns_valid(&c->edns))return EL_NET_INVALID;',
         'el_net_result el_net_nss_edns_resolve(const char *host,const el_net_nss_edns_config *c,\n    unsigned char *p,el_u64 cap,el_u64 *ip,el_net_nss_edns_report *r){\n    if(!r)return EL_NET_INVALID;*r=(el_net_nss_edns_report){0};\n    if(!c)return EL_NET_INVALID;',
         "reset(NORMAL);CHECK(load()==EL_NET_OK);"
         "config.edns.udp_payload=1233;"
         "CHECK(lookup(\"local.elara\")==EL_NET_INVALID&&!udp_opens);",
         "lookup(\"local.elara\")==EL_NET_INVALID&&!udp_opens"),
        ("partial-config-never-resolves", "!c->ready||", "",
         "reset(NORMAL);CHECK(load()==EL_NET_OK);config.sources.ready=0;"
         "CHECK(lookup(\"local.elara\")==EL_NET_INVALID&&!udp_opens);",
         "lookup(\"local.elara\")==EL_NET_INVALID&&!udp_opens"),
        ("only-no-address-continues",
         "if(result!=EL_NET_NO_ADDRESS)return result;",
         "if(result==EL_NET_OK)return result;",
         "reset(UDP_DENY);texts[0]=\"hosts: dns files\\n\";"
         "expected_host=\"local.elara\";CHECK(load()==EL_NET_OK);"
         "CHECK(lookup(\"local.elara\")==EL_NET_PERMISSION);",
         "lookup(\"local.elara\")==EL_NET_PERMISSION"),
    ]


def controls(zig):
    """Remove one real gate and require its particular failing assertion."""
    source = (ROOT / MODULE).read_text(encoding="utf-8")
    result = []
    for name, before, after, targeted, assertion in control_cases():
        n.require(source.count(before) == 1, "unique original gate: " + name)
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
        guard = "NSS_EDNS_ASSERT " + assertion
        n.require(guard in value["tests"]["output"],
                  "compiled designated business assertion: " + name)
        value.update(name=name, guard=guard, synthetic_only=True,
                     fresh_boots=0, source_sha256=digest(combined.encode()))
        result.append(value)
    return result


def regressions(zig):
    """Execute original NSS and actual EDNS resolver with their code gates."""
    previous = legacy.OUT
    legacy.OUT = OUT / "legacy-nss"
    legacy.OUT.mkdir(parents=True)
    try:
        value = dict(legacy=legacy.native(zig),
                     legacy_controls=original_nss_controls(zig))
    finally:
        legacy.OUT = previous
    previous = resolver.OUT
    resolver.OUT = OUT / "edns-resolver"
    resolver.OUT.mkdir(parents=True)
    try:
        value.update(resolver=resolver.native(zig),
                     resolver_controls=resolver.controls(zig))
    finally:
        resolver.OUT = previous
    return value


def original_nss_cases():
    """Keep original eight assertions; point TC at its current exact gate."""
    return [
        ("validate-before-root-dot", "nss",
         "el_net_result result=el_net_dns_query(out,0,query,"
         "sizeof(query),&used);",
         "if(out[s.n-1]=='.')out[s.n-1]=0;"
         "el_net_result result=el_net_dns_query(out,0,query,"
         "sizeof(query),&used);",
         'NSS_ASSERT lookup("LOCAL.ELARA..",&ip)==EL_NET_INVALID&&!dns_calls'),
        ("unusable-partial-config", "nss", "!c->ready||", "",
         'NSS_ASSERT lookup("local.elara",&ip)==EL_NET_INVALID&&!dns_calls'),
        ("permission-must-stop-nss", "nss",
         "if(result!=EL_NET_NO_ADDRESS)return result;",
         "if(result==EL_NET_OK)return result;",
         'NSS_ASSERT lookup("local.elara",&ip)==EL_NET_PERMISSION'),
        ("hosts-bound-must-not-silently-truncate", "nss",
         "if(c->names==EL_NET_NSS_NAMES)return EL_NET_TOO_BIG;",
         "if(c->names==EL_NET_NSS_NAMES)return EL_NET_OK;",
         "NSS_ASSERT load(1000)==EL_NET_TOO_BIG"),
        ("original-vfs-read-bound", "nss",
         "if(count>256)count=256;", "", "NSS_ASSERT c<=256"),
        ("tc-question-identity", "resolver",
         "el_net_result identity=truncated_for(host,c->nonce,wire,"
         "p,(el_u64)count);",
         "el_net_result identity=((void)truncated_for,EL_NET_OK);",
         "DNS_RESOLVER_ASSERT resolve(WRONG_QUESTION"),
        ("tcp-body-capacity", "resolver",
         "if(size>cap)return closed(fd,EL_NET_TOO_BIG,r);",
         "if(size>65535)return closed(fd,EL_NET_TOO_BIG,r);",
         "DNS_RESOLVER_ASSERT resolve(LARGE_LENGTH"),
        ("typed-tcp-permission", "resolver",
         "return error==-13?EL_NET_PERMISSION:EL_NET_IO;",
         "return EL_NET_IO;", "DNS_RESOLVER_ASSERT resolve(DENY_TCP"),
    ]


def original_nss_controls(zig):
    """Execute old test bodies against currently present production gates."""
    results = []
    for name, kind, before, after, guard in original_nss_cases():
        path = "src/user_runtime/sdk/net/" + kind + "/mod.c"
        source = (ROOT / path).read_text(encoding="utf-8")
        n.require(source.count(before) == 1, "exact original gate: " + name)
        overrides = {path: source.replace(before, after, 1)}
        combined = (legacy.native_source(overrides) if kind == "nss"
                    else legacy.prior.native_source(overrides))
        value = execute(zig, "regression-" + name, combined, 1)
        n.require(guard in value["tests"]["output"],
                  "original compiled business assertion: " + name)
        value.update(name=name, guard=guard, synthetic_only=True,
                     fresh_boots=0, source_sha256=digest(combined.encode()))
        results.append(value)
    return results


def freestanding(zig, runtime):
    """Really link both new NSS APIs through the original runtime."""
    probe = '''#include "net.h"
static unsigned char bytes[4096];
static el_net_nss_edns_config config;
int el_main(el_u64 argc,char **argv,char **env){
    (void)argc;(void)argv;(void)env;el_u64 ip=0;
    const el_net_dns_edns_config input={
        {0,53000,54000,1000,7,EL_NET_DNS_TCP_ON_TC},{1232,1}};
    el_net_nss_edns_report report;
    int result=(int)el_net_nss_edns_load(
        &input,&config,bytes,sizeof(bytes),&report);
    return result+(int)el_net_nss_edns_resolve(
        "www.baidu.com",&config,bytes,sizeof(bytes),&ip,&report);
}
'''
    path = OUT / "nss-edns-link-probe"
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
        [*flags, "-I", NET, SDK / "start.S", runtime, SDK / "threads.c",
         SDK / "thread.S", NET / "dns/mod.c", NET / "resolver/mod.c",
         NET / "nss/mod.c", "-x", "c", "-", "-o", path],
        source=probe, env=legacy.environment(),
    )
    raw = path.read_bytes()
    return dict(build=build, artifact=path.relative_to(ROOT).as_posix(),
                elf=fixture.elf_audit(raw),
                elf_controls=fixture.elf_controls(raw),
                probe_source_sha256=digest(probe.encode()),
                runtime=fixture.runtime_identity(runtime),
                executed=False, fresh_boots=0)


def require_run(value, marker):
    """Validate successful execution and exact observed census."""
    n.require(value["build"]["exit"] == value["tests"]["exit"] == 0
              and marker in value["tests"]["output"], marker)


def verify(path):
    """Replay exact evidence without converting it into new boot evidence."""
    value = json.loads(path.read_text(encoding="utf-8"))
    e = value["evidence"]
    r = e["regressions"]
    n.require(value["schema"] == SCHEMA
              and value["status"] == "native_development_passed"
              and value["source"] == u.snapshot(), "exact source freeze")
    require_run(e["native"], MARK)
    n.require(e["native"]["cases"] == 60
              and e["native"]["checks"] == 1269
              and e["native"]["fresh_boots"] == 0, "exact native census")
    require_run(r["legacy"], "USER_NSS_NATIVE_OK cases=42 "
                "transport=modeled_only")
    require_run(r["resolver"], resolver.MARK)
    expected = control_cases()
    n.require(len(expected) == 10
              and [item["name"] for item in e["controls"]]
              == [item[0] for item in expected]
              and [item["guard"] for item in e["controls"]]
              == ["NSS_EDNS_ASSERT " + item[4] for item in expected],
              "exact ten production gates and designated assertions")
    n.require([c["name"] for c in r["legacy_controls"]] == OLD_CONTROLS
              and [c["guard"] for c in r["legacy_controls"]]
              == [c[4] for c in original_nss_cases()]
              and [c["name"] for c in r["resolver_controls"]]
              == RESOLVER_CONTROLS, "exact original regression controls")
    for control in [*e["controls"], *r["legacy_controls"],
                    *r["resolver_controls"]]:
        n.require(control["build"]["exit"] == 0
                  and control["tests"]["exit"] == 1
                  and control["guard"] in control["tests"]["output"],
                  "compiled designated necessary assertion")
    for entry in [e["native"], *e["controls"], *r["legacy_controls"]]:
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
              and value["nss_edns_integrated"] is True
              and value["nss_pipeline_integrated"] is False,
              "precise explicit NSS EDNS native development scope")
    print("USER_NSS_EDNS_RECEIPT_OK cases=60 controls=33 fresh_boots=0 "
          + "sha256=" + digest(path.read_bytes()), flush=True)


def main():
    """Build fresh native evidence or read-only replay an existing receipt."""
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
        nss_edns_integrated=True, nss_pipeline_integrated=False,
        scope="explicit NSS EDNS one-shot over fixed Elara VFS configuration; "
        "original syscall models and strict ELF, no Ring3/wire/public DNS",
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
    print("USER_NSS_EDNS_ACCEPTANCE_OK cases=60 controls=10 "
          "regression_controls=23 boots=0", flush=True)


if __name__ == "__main__":
    main()
