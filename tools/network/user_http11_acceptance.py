"""Bounded HTTP/1.1 decoder, production exec helper and native regressions.

Every transport here is explicitly modeled; Ring3 runs have a separate runner.
No host adapter, DNS, routing, firewall, proxy, service or driver changes.
"""
from __future__ import annotations
import argparse
import hashlib
import json
import os
from pathlib import Path
import sys

sys.dont_write_bytecode = True
import user_net_cli_nss_acceptance as cli

ROOT, n, external = cli.ROOT, cli.n, cli.external
OUT = ROOT / "target/network-http11-native"
SCHEMA = "elara.network-http11-native.v1"
HTTP = "src/user_runtime/sdk/net/http/mod.c"
CLIENT = "src/user_runtime/sdk/net/client/mod.c"
HTTP_TESTS = "src/user_runtime/sdk/net/http/tests.c"
WORKER_TESTS = "src/user_runtime/apps/net_http/tests.c"
MARKERS = {
    "sdk": "HTTP11_NATIVE_OK cases=245 checks=55809 slices=2005 hostile=8192 transport=modeled_only",
    "worker": "HTTP_WORKER_NATIVE_OK cases=62 transport=modeled_only",
    "chain": "HTTP11_CLI_NSS_OK cases=119 checks=5381 transport=modeled_only",
    "legacy-sdk": "NET_NATIVE_TESTS_OK groups=5 hostile_cases=8192 transport=modeled_only",
}


def digest(data):
    return hashlib.sha256(data).hexdigest()


def sources():
    return dict(code=cli.source_identity(), readmes={
        path: digest((ROOT / path).read_bytes()) for path in [
            "docs/network.md",
            "src/user_runtime/apps/net_cli/README.md",
            "src/user_runtime/sdk/net/http/README.md",
            "src/user_runtime/apps/net_http/README.md",
            "src/user_runtime/sdk/net/ports/README.md",
        ]})


def native_source(kind, overrides=None):
    changes = dict(overrides or {})
    if kind == "legacy-sdk":
        return external.native_source(changes)
    if kind == "sdk":
        tests = changes.get(HTTP_TESTS, (ROOT / HTTP_TESTS).read_text(encoding="utf-8"))
        changes["src/user_runtime/sdk/net/tests.c"] = tests
        return external.native_source(changes)
    if kind == "worker":
        tests = changes.get(WORKER_TESTS, (ROOT / WORKER_TESTS).read_text(encoding="utf-8"))
        changes["src/user_runtime/apps/net_cli/native_tests.c"] = tests
        return cli.native_source(changes, boundary=True)
    if kind == "chain":
        tests = changes.get(cli.TESTS, (ROOT / cli.TESTS).read_text(encoding="utf-8"))
        changes[cli.TESTS] = "#define EL_NET_CLI_HTTP11_TESTS\n" + tests
        return cli.native_source(changes)
    raise ValueError(kind)


def control_cases():
    """Remove actual gates; successful compilation must reach business red."""
    return [
        ("te-after-cl", "sdk", HTTP, "if(transfer||info->has_length)return EL_NET_INVALID;",
         "if(transfer)return EL_NET_INVALID;", "HTTP11_ASSERT parse(bytes,size,split,8192,&limits,&d)==expected"),
        ("cl-after-te", "sdk", HTTP, "if(info->has_length||transfer||value==last)",
         "if(info->has_length||value==last)", "HTTP11_ASSERT parse(bytes,size,split,8192,&limits,&d)==expected"),
        ("duplicate-te", "sdk", HTTP, "if(transfer||info->has_length)return EL_NET_INVALID;",
         "if(info->has_length)return EL_NET_INVALID;", "HTTP11_ASSERT parse(bytes,size,split,8192,&limits,&d)==expected"),
        ("chunk-size-crlf", "sdk", HTTP, "if(d->state==H11_SIZE_LF){\n            if(c!='\\n')",
         "if(d->state==H11_SIZE_LF){\n            if(c==0)", "HTTP11_ASSERT parse(bytes,size,split,8192,&limits,&d)==expected"),
        ("hex-overflow", "sdk", HTTP, "||d->value>(~(el_u64)0-digit)/16", "",
         "HTTP11_ASSERT parse(bytes,size,split,8192,&limits,&d)==expected"),
        ("chunk-bytes", "sdk", HTTP, "d->value>d->limits.chunk_bytes||", "",
         "HTTP11_ASSERT parse(chunked,n,0,8192,&small,&d)==EL_NET_TOO_BIG"),
        ("chunk-count", "sdk", HTTP, "d->info.chunks==d->limits.chunks", "0",
         "HTTP11_ASSERT parse(chunked,n,0,8192,&small,&d)==EL_NET_TOO_BIG"),
        ("metadata-bytes", "sdk", HTTP, "if(d->info.metadata_bytes==d->limits.metadata_bytes)", "if(0)",
         "HTTP11_ASSERT parse(chunked,n,0,8192,&small,&d)==EL_NET_TOO_BIG"),
        ("absolute-deadline-before-open", "sdk", CLIENT,
         "if(el_ticks()>=deadline){report->transfer_result=EL_NET_TIMEOUT;return EL_NET_TIMEOUT;}",
         "", "HTTP11_ASSERT client(10,&used,&report)==EL_NET_TIMEOUT&&!opened&&!used&&report.handle==-1"),
        ("absolute-deadline-after-read", "sdk", CLIENT,
         "if(el_ticks()>=deadline)return h11_close(fd,EL_NET_TIMEOUT,deadline,&decoder,used,report);",
         "", "HTTP11_ASSERT client(1000,&used,&report)==EL_NET_TIMEOUT&&closed==1&&!used&&report.transfer_result==EL_NET_TIMEOUT"),
        ("absolute-deadline-after-close", "sdk", CLIENT,
         "if(result==EL_NET_OK&&el_ticks()>=deadline)return EL_NET_TIMEOUT;", "(void)deadline;",
         "HTTP11_ASSERT client(1000,&used,&report)==EL_NET_TIMEOUT&&!used&&closed==1&&report.handle==-1&&report.transfer_result==EL_NET_OK"),
        ("close-failure", "sdk", CLIENT, "if(report->close_error)return EL_NET_IO;", "",
         "HTTP11_ASSERT client(1000,&used,&report)==EL_NET_IO&&!used&&report.transfer_result==EL_NET_OK"),
        ("request-version", "sdk", HTTP, "p[4+el_strlen(path)+8]='1'", "p[4+el_strlen(path)+8]='0'",
         "HTTP11_ASSERT strstr((char *)request_bytes,"),
        ("helper-protocol-selection", "worker", cli.WORKER, "if(equal(argv[6],\"1\")){",
         "if(equal(argv[6],\"0\")){", "HTTP_WORKER_ASSERT run(7,args,env)==0&&calls==1&&protocol==0"),
        ("helper-deadline-extension", "worker", cli.WORKER,
         "if(deadline>now&&deadline-now>8000)return 2;", "(void)now;",
         "HTTP_WORKER_ASSERT"),
        ("helper-unknown-environment", "worker", cli.WORKER, "        return 2;\n    }\n    if(out_count",
         "        continue;\n    }\n    if(out_count", "HTTP_WORKER_ASSERT run(7,args,bad)==2&&!calls"),
        ("helper-duplicate-output", "worker", cli.WORKER, "if(out_count++||!decimal",
         "if((out_count=1,0)||!decimal", "HTTP_WORKER_ASSERT"),
        ("helper-exec-retry", "chain", cli.MODULE, "if(status!=-EL_AGAIN)return",
         "if(1)return", "CLI_NSS_ASSERT run_http11(3,http,env)==0&&execs==3"),
        ("helper-exec-original-deadline", "chain", cli.MODULE,
         "if(el_ticks()>=deadline)return failed(\"http\",EL_NET_TIMEOUT);",
         "", "CLI_NSS_ASSERT run_http11(3,http,env)==28&&execs==1&&!tcp_opens"),
        ("successful-tcp-close-required", "sdk", CLIENT,
         "if(r==EL_NET_OK)return h11_complete(fd,deadline,&decoder,used,report);",
         "if(r==EL_NET_OK){(void)h11_complete;return h11_close(fd,r,deadline,&decoder,used,report);}",
         "HTTP11_ASSERT client(1000,&used,&report)==EL_NET_OK&&shutdowns==1&&eofs==1&&quiescences==1&&report.handle==-1"),
        ("shutdown-write-required", "sdk", CLIENT,
         "count=el_tcp_shutdown_write((el_u64)fd);", "count=0;",
         "HTTP11_ASSERT shutdowns&&eofs"),
        ("peer-eof-required", "sdk", CLIENT,
         "}else if(!eof){", "}else if(0){",
         "HTTP11_ASSERT shutdowns&&eofs"),
        ("fin-acknowledgement-required", "sdk", CLIENT,
         "if(count==EL_TCP_FIN_ACKNOWLEDGED)return h11_close", "if(1)return h11_close",
         "HTTP11_ASSERT client(1000,&used,&report)==EL_NET_TIMEOUT&&!used&&closed==1&&report.transfer_result==EL_NET_TIMEOUT"),
        ("late-response-bytes-rejected", "sdk", CLIENT,
         "return h11_close(fd,EL_NET_INVALID,deadline,d,used,report);",
         "return h11_close(fd,EL_NET_OK,deadline,d,used,report);",
         "HTTP11_ASSERT client(1000,&used,&report)==EL_NET_INVALID&&!used&&closed==1&&!quiescences"),

    ]


def control_source(case):
    name, kind, path, before, after, _ = case
    raw = (ROOT / path).read_text(encoding="utf-8")
    n.require(raw.count(before) == 1, "one actual HTTP gate: " + name)
    return native_source(kind, {path: raw.replace(before, after, 1)})


def lexical_checks():
    source = 'response; x.response; x . /*c*/ response; p->response; p -> response; "response"; /* response */'
    expected = 'q_response; x.response; x . /*c*/ response; p->response; p -> response; "response"; /* response */'
    n.require(cli.rename_privates(source, {"response"}, "q_") == expected,
              "C concatenator preserves public fields, strings and comments")
    return 1


def verify_value(value):
    n.require(value["schema"] == SCHEMA and value["status"] == "native_development_passed"
              and value["source"] == sources() and value["lexical_checks"] == lexical_checks(),
              "exact HTTP native source closure and grade")
    cli.verify_value(value["legacy"])
    n.require(set(value["positive"]) == set(MARKERS), "complete HTTP positive census")
    for name, marker in MARKERS.items():
        item = value["positive"][name]
        n.require(item["build"]["exit"] == item["tests"]["exit"] == 0
                  and marker in item["tests"]["output"]
                  and item["source_sha256"] == digest(native_source(name).encode()),
                  "observed HTTP business output and exact native compilation: " + name)
        cli.verify_artifact(item)
    expected = [(case[0], case[5], digest(control_source(case).encode())) for case in control_cases()]
    n.require([(item["name"], item["guard"], item["source_sha256"]) for item in value["controls"]] == expected,
              "all exact HTTP gate removals")
    for item in value["controls"]:
        n.require(item["build"]["exit"] == 0 and item["tests"]["exit"] == 1
                  and item["guard"] in item["tests"]["output"], "compiled designated HTTP counterexample")
        cli.verify_artifact(item)
    n.require(value["fresh_boots"] == value["public_connections"] == 0
              and value["host_network_modified"] is False and value["tls_verified"] is False
              and value["dhcp_dns_integrated"] is False and value["http10_default"] is True,
              "native-only, fixed DNS and explicit HTTP1.1 scope")


def tamper(value):
    changes = [("grade", ["status"], "milestone_passed"),
               ("source", ["source", "code", "code", "sha256"], "0"*64),
               ("count", ["positive", "sdk", "tests", "output"], "HTTP11_NATIVE_OK cases=230"),
               ("result", ["positive", "chain", "tests", "exit"], 1),
               ("gate", ["controls", 0, "tests", "exit"], 0),
               ("gate-source", ["controls", 0, "source_sha256"], "0"*64),
               ("helper-elf", ["legacy", "evidence", "freestanding", "http_worker", "elf", "sha256"], "0"*64),
               ("boot", ["fresh_boots"], 1), ("public", ["public_connections"], 1),
               ("host-network", ["host_network_modified"], True), ("tls", ["tls_verified"], True)]
    rejected = []
    verify_value(value)
    for name, keys, replacement in changes:
        changed = json.loads(json.dumps(value)); parent = changed
        for key in keys[:-1]: parent = parent[key]
        parent[keys[-1]] = replacement
        try: verify_value(changed)
        except (AssertionError, KeyError, ValueError): rejected.append(name)
        else: raise AssertionError("accepted forged HTTP receipt: " + name)
    return rejected


def legacy(zig):
    boundary = cli.execute(zig, "boundary", cli.native_source(boundary=True));boundary.update(cases=163, fresh_boots=0)
    chain = cli.execute(zig, "legacy-chain", cli.native_source());chain.update(cases=137, checks=5785, fresh_boots=0)
    udp = cli.execute(zig, "udp-only", cli.native_source(restrictions=True));udp.update(cases=16, fresh_boots=0)
    evidence = dict(boundary=boundary, chain=chain, udp_restrictions=udp,
                    udp_controls=cli.udp_controls(zig), controls=cli.controls(zig),
                    freestanding=cli.freestanding(zig, cli.SDK / "runtime.c"),
                    capacity_regressions=cli.capacity_regressions(zig, cli.SDK / "runtime.c"))
    return dict(schema=cli.SCHEMA, status="native_development_passed", source=cli.source_identity(),
                provenance=cli.provenance(), evidence=evidence, fresh_boots=0, new_public_connections=0,
                host_network_modified=False, nss_commands_integrated=True, edns_default=False,
                dnssec_validated=False, tls_available=False)


def main():
    global OUT
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--zig", type=Path, default=Path("D:/develop/workspace/rust_workspace/elara_os/target/platform-tools/zig-x86_64-windows-0.14.1/zig.exe"))
    parser.add_argument("--output-dir", type=Path, default=OUT)
    parser.add_argument("--compiler-cache", type=Path, default=cli.COMPILER_CACHE)
    parser.add_argument("--verify-receipt", type=Path)
    args = parser.parse_args()
    if args.verify_receipt:
        verify_value(json.loads(args.verify_receipt.read_text(encoding="utf-8")))
        print("HTTP11_NATIVE_RECEIPT_OK fresh_boots=0 sha256=" + digest(args.verify_receipt.read_bytes()), flush=True);return
    OUT = args.output_dir.resolve();n.require(not OUT.exists() and OUT.is_relative_to((ROOT / "target").resolve()), "fresh owned target output")
    OUT.mkdir(parents=True);cli.OUT=OUT;cli.CACHE=cli.checked_compiler_cache(args.compiler_cache or cli.COMPILER_CACHE)
    cli.checked_compiler_cache(cli.CACHE)
    before = sources();positive = {}
    for kind in MARKERS:
        source = native_source(kind);item=cli.execute(args.zig, kind, source)
        item["source_sha256"]=digest(source.encode());positive[kind]=item
        n.require(MARKERS[kind] in item["tests"]["output"], "exact positive output: "+kind)
    controls = []
    for case in control_cases():
        source=control_source(case);item=cli.execute(args.zig, "http-control-"+case[0], source, 1)
        n.require(case[5] in item["tests"]["output"], "designated HTTP guard: "+case[0])
        item.update(name=case[0],guard=case[5],source_sha256=digest(source.encode()));controls.append(item)
    value=dict(schema=SCHEMA,status="native_development_passed",source=before,positive=positive,controls=controls,
               legacy=legacy(args.zig),lexical_checks=lexical_checks(),fresh_boots=0,public_connections=0,
               host_network_modified=False,tls_verified=False,dhcp_dns_integrated=False,http10_default=True)
    n.require(sources()==before, "frozen inputs during complete native batch")
    rejected=tamper(value);print("HTTP11_TAMPER_OK rejected="+str(len(rejected)),flush=True)
    path=OUT/"native.json"
    with path.open("x",encoding="utf-8",newline="\n") as output:
        json.dump(value,output,ensure_ascii=False,indent=2);output.write("\n");output.flush();os.fsync(output.fileno())
    n.require(json.loads(path.read_text(encoding="utf-8"))==value, "durable native JSON roundtrip")
    verify_value(value);print("HTTP11_NATIVE_ACCEPTANCE_OK sdk_cases=245 worker_cases=62 chain_cases=119 chain_checks=5094 legacy_sdk_groups=5 controls=35 fresh_boots=0 sha256="+digest(path.read_bytes()),flush=True)


if __name__ == "__main__":
    main()
