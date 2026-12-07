"""Native bounded TCP selection and exact production HTTP/CLI regressions.

Syscalls in the C suites are models, never guest-wire evidence. All files and
compiler temporaries stay under target; Zig reuses one existing D-drive cache.
"""
from __future__ import annotations
import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys

sys.dont_write_bytecode = True
import user_http11_acceptance as http
import tcp_port_profile

ROOT, cli, external = http.ROOT, http.cli, http.external
PORTS = "src/user_runtime/sdk/net/ports/ports.h"
HTTP_TESTS = "src/user_runtime/sdk/net/ports/http_tests.c"
SCHEMA = "elara.network-tcp-ports-native.v1"


def digest(data):
    return hashlib.sha256(data).hexdigest()


def sources():
    """The same complete src/tests/tools closure used by HTTP and kernel builds."""
    return external.u.snapshot()


def documented_sources():
    """Exact scope text belongs to this receipt, not to a historic branch."""
    return {name: digest((ROOT / name).read_bytes()) for name in [
        "docs/network.md",
        "src/user_runtime/apps/net_cli/README.md",
        "src/user_runtime/apps/net_http/README.md",
        "src/user_runtime/sdk/net/http/README.md",
        "src/user_runtime/sdk/net/ports/README.md",
    ]}


def sdk_source():
    source = (ROOT / "src/user_runtime/sdk/net/ports/tests.c").read_text(encoding="utf-8")
    return source.replace('#include "ports.h"',
                          (ROOT / PORTS).read_text(encoding="utf-8").replace('#include "../../elara.h"', ""))


def suite_sources():
    return {"ports-sdk": sdk_source(),
            "ports-http": external.native_source({"src/user_runtime/sdk/net/tests.c": (ROOT / HTTP_TESTS).read_text(encoding="utf-8")}),
            "legacy-sdk": http.native_source("legacy-sdk"),
            "http11-sdk": http.native_source("sdk"),
            "worker": http.native_source("worker"),
            "cli-boundary": cli.native_source(boundary=True),
            "cli-chain": http.native_source("chain"),
            "cli-continuity": continuity_source()}


def control_sources():
    source = sdk_source()
    gates = [
        ("exhausted-type", "result==-99?EL_TCP_PORT_EXHAUSTED:EL_TCP_PORT_FAILED", "EL_TCP_PORT_FAILED", "TCP_PORT_SDK_ASSERT r.state==EL_TCP_PORT_EXHAUSTED"),
        ("nonzero-port", "!first||", "", "TCP_PORT_SDK_ASSERT calls==before"),
        ("bounded-width", "last-first>=32||", "", "TCP_PORT_SDK_ASSERT calls==before"),
        ("ipv4-width", "ipv4>0xffffffffUL||", "", "TCP_PORT_SDK_ASSERT calls==before"),
        ("nonzero-rights", "!rights||", "", "TCP_PORT_SDK_ASSERT calls==before"),
        ("exact-cloexec", "(cloexec!=0&&cloexec!=1)", "0", "TCP_PORT_SDK_ASSERT calls==before"),
    ]
    result = {}
    for name, before, after, guard in gates:
        assert source.count(before) == 1, name
        result[name] = (source.replace(before, after, 1), guard)
    return result


def validate_row(name, row, source, expected, guard):
    build, test = row["build"], row["test"]
    path, exe = Path(build["command"][-3]).resolve(), Path(test["command"][0]).resolve()
    assert path.is_relative_to((ROOT / "target").resolve()) and exe.parent == path.parent, name
    assert path.suffix == ".c" and exe.suffix == ".exe", name
    assert build["command"][1:-3] == ["cc", "-std=c11", "-Wall", "-Wextra", "-Werror", "-O1"], name
    assert build["command"][-2:] == ["-o", str(exe)] and test["command"] == [str(exe)], name
    assert row["source_sha256"] == digest(source.encode("utf-8")) == digest(path.read_bytes()), name
    assert row["executable_sha256"] == digest(exe.read_bytes()), name
    assert build["exit"] == 0 and test["exit"] == expected, name
    assert guard in test["stdout"] + test["stderr"], name


def validate(value):
    assert value["schema"] == SCHEMA and value["status"] == "native_development_passed"
    assert value["fresh_boots"] == value["public_connections"] == 0
    assert value["host_network_modified"] is False
    assert value["source"] == sources() and value["documents"] == documented_sources()
    assert value["tcp_port_profile"] == tcp_port_profile.profile()
    sources_by_name = suite_sources()
    markers = {"ports-sdk": "TCP_PORT_SDK_OK connected=3 exhausted=1 failures=4 invalid=10 syscalls=8 fallback=0",
               "ports-http": "TCP_PORT_HTTP_OK cases=15 ",
               "legacy-sdk": http.MARKERS["legacy-sdk"],
               "http11-sdk": http.MARKERS["sdk"],
               "worker": http.MARKERS["worker"],
               "cli-boundary": cli.BOUNDARY,
               "cli-chain": http.MARKERS["chain"],
               "cli-continuity": "TCP_PORT_CLI_OK rounds=3 same_service=1 port_reuse=0 transport=modeled_only"}
    assert set(value["suites"]) == set(sources_by_name)
    for name, source in sources_by_name.items():
        validate_row(name, value["suites"][name], source, 0, markers[name])
    controls = control_sources()
    assert set(value["controls"]) == set(controls)
    for name, (source, guard) in controls.items():
        validate_row(name, value["controls"][name], source, 1, guard)


def run(command, env, timeout=240):
    command = [str(item) for item in command]
    value = subprocess.run(command, cwd=ROOT, env=env, capture_output=True,
                           text=True, encoding="utf-8", timeout=timeout)
    return dict(command=command, exit=value.returncode,
                stdout=value.stdout, stderr=value.stderr)


def continuity_source():
    tests = (ROOT / cli.TESTS).read_text(encoding="utf-8")
    before = "opened++;return 20+file;"
    assert tests.count(before) == 1
    tests = tests.replace(before, "opened++;positions[file]=0;return 20+file;")
    before = 'MUST(!strcmp(args[4],"8100"));'
    assert tests.count(before) == 1
    tests = tests.replace(before, 'MUST(strtoull(args[4],0,10)==continuity_deadline);')
    tests = "static unsigned long long continuity_deadline;\n" + tests
    before = "if(mode==HTTP_LATE)tick=8100;return mode==HTTP_DENY?-13:8;}"
    assert tests.count(before) == 2
    # Only op12 is extended. Original explicit open and DNS53 are not fallback.
    tests = tests.replace(before, """
        static unsigned service_ports;
        if(mode==HTTP_DENY)return -13;
        unsigned port=0;for(;port<16;port++)if(!(service_ports&(1u<<port)))break;
        if(port==16)return -99;
        service_ports|=1u<<port;http_closed=0;http_at=request_size=0;
        printf("TCP_PORT_CLI_MODEL selected=%u history=%u\\n",54000+port,service_ports);
        return 8;}""", 1)
    tests = tests[:tests.index("int main(void){")] + r'''
int main(void){
    reset(NORMAL);texts[0]="hosts: files\n";
    texts[1]="10.0.2.100 www.baidu.com\n";
    expected_host="www.baidu.com";expected_ip=0x0a000264;
    for(unsigned ordinal=1;ordinal<=3;ordinal++){
        captured_size=0;captured[0]=0;
        int get=run(0,0,"www.baidu.com");CHECK(get==0);
        captured_size=0;captured[0]=0;
        tcp_opens=0;continuity_deadline=tick+8000;
        int status=run(1,0,"www.baidu.com");
        CHECK(status==0&&!strcmp(captured,"body"));
        cases++;
        printf("TCP_PORT_CLI ordinal=%u getent=%d curl=%d attempts=%u\n",ordinal,get,status,tcp_opens);
    }
    printf("TCP_PORT_CLI_OK rounds=3 same_service=1 port_reuse=0 transport=modeled_only\n");return 0;
}
'''
    profile = tcp_port_profile.profile()
    worker = ("#define EL_NET_HTTP_TCP_PORT_FIRST " + str(profile["first"]) + "\n"
              + "#define EL_NET_HTTP_TCP_PORT_LAST " + str(profile["last"]) + "\n"
              + (ROOT / cli.WORKER).read_text(encoding="utf-8"))
    return cli.native_source({cli.TESTS: tests, cli.WORKER: worker})


def compile_suite(zig, out, env, name, source):
    path, exe = out / (name + ".c"), out / (name + ".exe")
    path.write_text(source, encoding="utf-8", newline="\n")
    build = run([zig, "cc", "-std=c11", "-Wall", "-Wextra", "-Werror", "-O1",
                 path, "-o", exe], env)
    row = dict(source_sha256=digest(path.read_bytes()), build=build)
    if build["exit"]:
        print(build["stdout"] + build["stderr"], flush=True)
        return row
    row["test"] = run([exe], env, 60)
    row["executable_sha256"] = digest(exe.read_bytes())
    print(row["test"]["stdout"] + row["test"]["stderr"], flush=True)
    return row


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--zig", type=Path)
    parser.add_argument("--output-dir", type=Path)
    parser.add_argument("--resume-results", type=Path)
    parser.add_argument("--verify-receipt", type=Path)
    args = parser.parse_args()
    if args.verify_receipt:
        validate(json.loads(args.verify_receipt.read_text(encoding="utf-8")))
        print("TCP_PORT_NATIVE_VERIFY_OK suites=8 controls=6 fresh_boots=0", flush=True)
        return
    assert args.zig is not None and args.output_dir is not None
    before = sources()
    documents_before = documented_sources()
    out = args.output_dir.resolve()
    assert args.zig.is_file() and out.is_relative_to((ROOT / "target").resolve())
    out.mkdir(parents=True, exist_ok=False)
    temp = out / "tmp"
    temp.mkdir()
    env = dict(cli.environment(), TEMP=str(temp), TMP=str(temp), TMPDIR=str(temp))
    suites = suite_sources()
    rows = {}
    for name, source in suites.items():
        print("TCP_PORT_NATIVE_BEGIN " + name, flush=True)
        previous = args.resume_results / (name + ".json") if args.resume_results else None
        row = json.loads(previous.read_text(encoding="utf-8")) if previous and previous.is_file() else None
        if (row and row["source_sha256"] == digest(source.encode("utf-8"))
                and row["build"]["exit"] == 0 and row.get("test", {}).get("exit") == 0
                and digest(Path(row["test"]["command"][0]).read_bytes()) == row["executable_sha256"]):
            rows[name] = row
            print("TCP_PORT_NATIVE_REUSED " + name + " exact_source_and_executable=true", flush=True)
        else:
            rows[name] = compile_suite(args.zig, out, env, name, source)
        (out / (name + ".json")).write_text(json.dumps(rows[name], indent=2) + "\n", encoding="utf-8")
        assert rows[name]["build"]["exit"] == 0 and rows[name]["test"]["exit"] == 0, name
    controls = {}
    for name, (source, guard) in control_sources().items():
        row = compile_suite(args.zig, out, env, "control-" + name, source)
        assert row["build"]["exit"] == 0 and row["test"]["exit"] == 1, name
        assert guard in row["test"]["stdout"] + row["test"]["stderr"], name
        controls[name] = row
    assert before == sources() and documents_before == documented_sources(), "native production sources and scope stay frozen"
    value = dict(schema=SCHEMA, status="native_development_passed", suites=rows,
                 source=before, documents=documents_before, tcp_port_profile=tcp_port_profile.profile(),
                 controls=controls, fresh_boots=0,
                 host_network_modified=False, public_connections=0)
    path = out / "native.json"
    path.write_text(json.dumps(value, indent=2) + "\n", encoding="utf-8")
    assert json.loads(path.read_text(encoding="utf-8")) == value
    validate(value)
    print("TCP_PORT_NATIVE_OK suites=8 controls=6 fresh_boots=0 sha256=" + digest(path.read_bytes()), flush=True)


if __name__ == "__main__":
    main()
