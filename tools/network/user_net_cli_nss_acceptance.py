"""Native getent/curl NSS integration; no guest or public connection."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys

sys.dont_write_bytecode = True
import external_acceptance as external
import user_dns_pipeline_ring3_acceptance as fixture

n, ROOT = external.n, external.ROOT
SDK = ROOT / "src/user_runtime/sdk"
NET = SDK / "net"
APP = ROOT / "src/user_runtime/apps/net_cli"
MODULE = "src/user_runtime/apps/net_cli/mod.c"
WORKER = "src/user_runtime/apps/net_http/mod.c"
TESTS = "src/user_runtime/apps/net_cli/nss_tests.c"
OUT = ROOT / "target/network-user-cli-nss"
COMPILER_CACHE = Path("D:/develop/workspace/rust_workspace/elara_os/target/network-guest-build-cache/native")
CACHE = COMPILER_CACHE
SCHEMA = "elara.network-user-cli-nss.v1"
BOUNDARY = "NET_CLI_NATIVE_OK cases=163 transport=modeled_only nss_config=1"
CHAIN = ("NET_CLI_NSS_CHAIN_OK cases=137 checks=5785 "
         "transport=modeled_only edns_default=0")
BASE = "77e2ff8d37109f65b4a0b652bad9458c02bd6404"
IMPORTED = "8ea66fb62bc92d4e6a00103fcf7fdd0cdb503605"


def digest(data):
    """Hash exact source or evidence bytes."""
    return hashlib.sha256(data).hexdigest()


def rename_privates(source, names, prefix):
    """Rename C private identifiers, preserving members, strings and comments."""
    pattern = (r'//[^\n]*|/\*[\s\S]*?\*/|"(?:\\.|[^"\\])*"'
               r"|'(?:\\.|[^'\\])*'|\s+|->|[A-Za-z_]\w*|.")
    previous = ""
    parts = []
    for match in re.finditer(pattern, source):
        token = match.group()
        if token.isspace() or token.startswith(("//", "/*")):
            parts.append(token)
            continue
        parts.append(prefix + token if token in names and previous not in (".", "->") else token)
        previous = token
    return "".join(parts)


def native_source(overrides=None, boundary=False, restrictions=False):
    """Link real SDK modules and isolate their translation-unit helpers."""
    overrides = dict(overrides or {})

    def read(path):
        """Read an exact production source, optionally with one mutation."""
        return overrides.get(path.relative_to(ROOT).as_posix(),
                             path.read_text(encoding="utf-8"))

    cli = rename_privates(read(APP / "mod.c"), {
        "prefix", "decimal_value", "emit", "number", "address",
        "failed", "names", "response", "output", "error_output",
    }, "cli_")
    arguments = re.sub(r"\bhostname\b", "cli_hostname",
                       read(APP / "arguments.c"))
    worker = rename_privates(read(SDK.parent / "apps/net_http/mod.c"),
                             {"response", "equal", "decimal", "target", "emit", "el_main"},
                             "http_worker_")
    parts = [read(APP / "arguments.h"), arguments, cli, worker]
    parts = [part.replace('#include "arguments.h"', "")
             .replace('#include "../../sdk/net/net.h"', "")
             for part in parts]
    if boundary:
        header = read(SDK / "elara.h")
        header = header.replace("typedef unsigned long el_u64;",
                                "typedef unsigned long long el_u64;")
        header = header.replace("typedef long el_i64;",
                                "typedef long long el_i64;")
        begin = header.index("static inline el_i64 el_call(")
        end = header.index("\n}", begin) + 2
        stub = ("static el_i64 mock_call(el_u64,el_u64,el_u64,el_u64);\n"
                + header[begin:end].split("{", 1)[0]
                + "{return mock_call(n,a,b,c); }")
        header = (header[:begin] + stub + header[end:]).replace(
            "static inline ", "static inline __attribute__((unused)) ")
        interface = read(NET / "net.h").replace(
            '#include "../elara.h"', "", 1)
        return "\n".join([header, interface, *parts,
                            read(APP / "native_tests.c")])
    runtime = read(SDK / "runtime.c")
    wrappers = [next(line for line in runtime.splitlines()
                     if line.startswith("el_i64 " + name + "("))
                for name in ["el_open", "el_launch_call"]]
    wrappers += [re.search(pattern + r"[\s\S]*?\n}", runtime).group()
                 for pattern in [r"void \*el_memset\(",
                                 r"el_i64 el_write_all\("]]
    modules = [read(NET / name).replace('#include "../net.h"', "")
               for name in ["resolver/mod.c", "nss/mod.c"]]
    tests = read(ROOT / TESTS)
    if restrictions:
        tests = "#define EL_NET_CLI_UDP_ONLY_TESTS\n" + tests
    overrides["src/user_runtime/sdk/net/tests.c"] = "\n".join(
        [*wrappers, *modules, *parts, tests])
    return external.native_source(overrides)


def execute(zig, name, source, expected=0):
    """Require strict compilation and the specified actual process exit."""
    exe = OUT / (name + ".exe")
    build = n.run(
        [zig, "cc", "-std=c11", "-Wall", "-Wextra", "-Werror", "-O1",
         "-x", "c", "-", "-o", exe], source=source, env=environment(),
    )
    tests = n.run([exe], expected=expected, env=environment())
    return dict(build=build, tests=tests, artifact={
        "path": exe.relative_to(ROOT).as_posix(),
        "bytes": exe.stat().st_size, "sha256": digest(exe.read_bytes()),
    })


def checked_compiler_cache(path):
    """Use one existing D-drive Zig cache; never grow per-run CRT copies."""
    selected = Path(path).resolve()
    n.require(selected == COMPILER_CACHE.resolve() and selected.is_dir(),
              "existing shared network compiler cache")
    return selected


def environment():
    """Keep this batch's compiler temporary and cache files under target."""
    cache = checked_compiler_cache(CACHE or COMPILER_CACHE)
    return dict(n.environment(),
                ZIG_GLOBAL_CACHE_DIR=str(cache / "zig-global-cache"),
                ZIG_LOCAL_CACHE_DIR=str(cache / "zig-local-cache"))


def freestanding(zig, runtime, *, tcp_port_profile=None):
    """Link the actual multicall application through the original runtime."""
    result = link_app(zig, runtime, "net-cli",
                    ["dns", "http", "client", "resolver", "nss"],
                    [APP / "arguments.c", APP / "mod.c"])
    profile = None
    if tcp_port_profile is not False:
        import tcp_port_profile as tcp_profile
        profile = tcp_profile.profile()
    result["http_worker"] = link_app(
        zig, runtime, "net-http", ["http", "client"],
        [SDK.parent / "apps/net_http/mod.c"],
        extra=profile["compiler_flags"] if profile else (),
    )
    if profile:
        result["http_worker"]["tcp_port_profile"] = profile
    return result


def link_app(zig, runtime, name, modules, application, extra=()):
    """Keep the original strict flags and capacity for every real app."""
    path = OUT / name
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
        [*flags, *extra, SDK / "start.S", runtime, SDK / "threads.c",
         SDK / "thread.S", *[NET / module / "mod.c" for module in modules],
         *application, "-o", path],
        env=environment(),
    )
    raw = path.read_bytes()
    return dict(build=build, artifact=path.relative_to(ROOT).as_posix(),
                elf=fixture.elf_audit(raw),
                elf_controls=fixture.elf_controls(raw),
                runtime=fixture.runtime_identity(runtime),
                executed=False, fresh_boots=0)


def capacity_regressions(zig, runtime):
    """Really link original NSS/pipeline apps and explicit EDNS APIs."""
    import user_nss_edns_acceptance as nss_edns
    import user_dns_edns_pipeline_acceptance as pipeline_edns
    result = {
        "legacy-nss-app": link_app(
            zig, runtime, "legacy-nss-app", ["dns", "resolver", "nss"],
            [SDK.parent / "apps/net_dns/mod.c"], ["-DEL_NET_NSS_PROBE"]),
        "legacy-pipeline-app": link_app(
            zig, runtime, "legacy-pipeline-app", ["dns", "pipeline"],
            [SDK.parent / "apps/net_dns_pipeline/mod.c"]),
    }
    for name, module in [("edns-nss-apis", nss_edns),
                         ("edns-pipeline-apis", pipeline_edns)]:
        previous = module.OUT
        module.OUT = OUT
        try:
            result[name] = module.freestanding(zig, runtime)
        finally:
            module.OUT = previous
    return result


def control_cases():
    """Name exact command wiring gates and their designated failures."""
    transport = ("const el_net_dns_config transport={0,53000,0,deadline,\n"
                 "        (unsigned)((el_ticks()^el_getpid())&65535),"
                 "EL_NET_DNS_UDP_ONLY};")
    return [
        ("config-failure-stops-resolution", True,
         'if(result!=EL_NET_OK)return failed("dns",result);\n'
         '    if(el_ticks()', 'if(el_ticks()',
         'char *a[]={"curl","http://www.baidu.com/robots.txt"};'
         'config_error=EL_NET_TIMEOUT;CASE(run(2,a)==28,"typed config");',
         "NET_CLI_NATIVE_FAIL NSS follows successful fixed configuration "
         "load"),
        ("nss-failure-stops-http", True,
         'if(result!=EL_NET_OK)return failed("dns",result);\n'
         '    if(args.command', 'if(args.command',
         'char *a[]={"curl","http://www.baidu.com/robots.txt"};'
         'dns_error=EL_NET_TIMEOUT;CASE(run(2,a)==28&&!http_calls,'
         '"typed NSS stops HTTP");',
         "NET_CLI_NATIVE_FAIL typed NSS stops HTTP"),
        ("configuration-final-deadline", False,
         'if(el_ticks()>=deadline)return failed("dns",EL_NET_TIMEOUT);',
         "", 'reset(CONFIG_LATE);CASE(run(0,0,"local.elara")==28'
         '&&!udp_opens&&!tcp_opens);',
         'CLI_NSS_ASSERT run(0,0,"local.elara")==28'
         '&&!udp_opens&&!tcp_opens'),
        ("one-http-absolute-deadline", True,
         'launch_number(end,"",deadline)',
         'launch_number(end,"",deadline+1)',
         'char *a[]={"curl","http://www.baidu.com/robots.txt"};'
         'CASE(run(2,a)==0,"shared deadline");',
         "NET_CLI_NATIVE_FAIL shared deadline"),
        ("fixed-config-peer-authority", True,
         "transport={0,53000,0,deadline",
         "transport={0x0a000203,53000,0,deadline",
         'char *a[]={"getent","hosts","www.baidu.com"};'
         'CASE(run(3,a)==0,"fixed peer authority");',
         "NET_CLI_NATIVE_FAIL fixed VFS owns peer and original UDP-only "
         "deadline"),
        ("original-udp-only-default", False, transport,
         transport.replace("53000,0,", "53000,54001,").replace(
             "EL_NET_DNS_UDP_ONLY", "EL_NET_DNS_TCP_ON_TC"),
         'reset(TRUNCATED);CASE(run(1,0,"www.baidu.com")==1'
         '&&udp_opens==1&&!tcp_dns_opens&&!tcp_opens);',
         'CLI_NSS_ASSERT run(1,0,"www.baidu.com")==1'
         '&&udp_opens==1&&!tcp_dns_opens&&!tcp_opens'),
        ("configuration-scratch-limit", True,
         "&names,response,4096,&report",
         "&names,response,8192,&report",
         'char *a[]={"getent","hosts","www.baidu.com"};'
         'CASE(run(3,a)==0,"configuration scratch");',
         "NET_CLI_NATIVE_FAIL fixed VFS owns peer and original UDP-only "
         "deadline"),
        ("original-output-short-write", True,
         "return begin<=used&&emit(output,response+begin,used-begin)?0:23;",
         "return begin<=used&&emit(output,response+begin,used-begin)?0:0;",
         'char *a[]={"curl","http://www.baidu.com/robots.txt"};'
         'short_write=1;CASE(run(2,a)==23,"output short-write status");',
         "NET_CLI_NATIVE_FAIL output short-write status"),
    ]


def controls(zig):
    """Compile each removed gate and require its exact business failure."""
    def check(case):
        """Execute one independently compiled command mutation."""
        name, _, _, _, _, guard = case
        combined = control_source(case)
        value = execute(zig, "control-" + name, combined, 1)
        n.require(guard in value["tests"]["output"],
                  "compiled designated business failure: " + name)
        value.update(name=name, guard=guard, synthetic_only=True,
                     source_sha256=digest(combined.encode()), fresh_boots=0)
        return value

    result = [check(case) for case in control_cases()]
    original = git_bytes(BASE, MODULE).decode()
    combined = native_source({MODULE: original})
    history = execute(zig, "control-original-cli-without-nss", combined, 1)
    guard = ("CLI_NSS_ASSERT r[1]==53000&&r[2]==expected_server"
             "&&r[3]==53&&opened==3")
    n.require(guard in history["tests"]["output"],
              "actual pre-NSS CLI violates fixed VFS/peer authority")
    history.update(name="historical-cli-without-nss", guard=guard,
                   historical_commit=BASE, source_sha256=digest(
                       combined.encode()), synthetic_only=True, fresh_boots=0)
    return [*result, history]


def udp_control_sources():
    """Remove each explicit UDP policy and target its business assertion."""
    cases = [
        ("nss-udp-policy-before-local-sources", "nss/mod.c",
         "if(!c||c->dns.fallback!=EL_NET_DNS_UDP_ONLY)return EL_NET_INVALID;",
         "if(!c)return EL_NET_INVALID;",
         'CLI_NSS_ASSERT el_net_nss_resolve_udp_only("local.elara"'),
        ("resolver-promoted-to-generic", "resolver/mod.c",
         "if(!c||c->fallback!=EL_NET_DNS_UDP_ONLY)return EL_NET_INVALID;",
         "if(!c)return EL_NET_INVALID;\n"
         "    if(c->fallback!=EL_NET_DNS_UDP_ONLY)"
         "return el_net_resolve_config(host,c,p,cap,ip,r);",
         'CLI_NSS_ASSERT el_net_resolve_udp_only_config("www.baidu.com"'),
    ]
    result = []
    for name, module, before, after, guard in cases:
        path = NET / module
        source = path.read_text(encoding="utf-8")
        n.require(source.count(before) == 1, "unique explicit UDP policy: " + name)
        changed = {path.relative_to(ROOT).as_posix():
                   source.replace(before, after, 1)}
        result.append((name, guard, native_source(changed, restrictions=True)))
    return result


def udp_controls(zig):
    """Require successful compilation and designated policy failure."""
    result = []
    for name, guard, source in udp_control_sources():
        value = execute(zig, "control-" + name, source, 1)
        n.require(guard in value["tests"]["output"],
                  "compiled explicit UDP policy failure: " + name)
        value.update(name=name, guard=guard, source_sha256=digest(source.encode()),
                     synthetic_only=True, fresh_boots=0)
        result.append(value)
    return result


def control_source(case):
    """Reconstruct one exact mutated compilation for receipt replay."""
    name, boundary, before, after, target, _ = case
    candidates = [(path, (ROOT / path).read_text(encoding="utf-8"))
                  for path in [MODULE, WORKER]]
    gates = [(path, source) for path, source in candidates if source.count(before) == 1]
    n.require(len(gates) == 1, "unique frontend/worker gate: " + name)
    module, source = gates[0]
    path = APP / ("native_tests.c" if boundary else "nss_tests.c")
    tests = path.read_text(encoding="utf-8")
    n.require(tests.count("int main(void){") == 1, "one model entry")
    tests = tests.replace("int main(void){",
                          "int main(void){" + target + "return 0;", 1)
    return native_source({
        module: source.replace(before, after, 1),
        path.relative_to(ROOT).as_posix(): tests,
    }, boundary=boundary)


def git_bytes(commit, path):
    """Read an existing Git blob without a shell filter or working write."""
    value = subprocess.run(["git", "show", commit + ":" + path],
                           cwd=ROOT, capture_output=True, check=True)
    return value.stdout


def provenance():
    """Prove the exact five-file import and this branch's real ancestry."""
    files = ["mod.c", "native_tests.c", "arguments.c",
             "arguments.h", "README.md"]
    paths = ["src/user_runtime/apps/net_cli/" + name for name in files]
    original = {path: digest(git_bytes(BASE, path)) for path in paths}
    ancestry = {commit: subprocess.run(
        ["git", "merge-base", "--is-ancestor", commit, "HEAD"],
        cwd=ROOT, capture_output=True, check=False,
    ).returncode == 0 for commit in [BASE, IMPORTED]}
    n.require(any(ancestry.values()), "real source/import branch ancestry")
    if ancestry[BASE]:
        return dict(source_commit=BASE, files=original,
                    source_is_ancestor=True, import_commit=None,
                    method="original-source-ancestor")
    imported = {path: digest(git_bytes(IMPORTED, path)) for path in paths}
    n.require(original == imported, "exact original five-file Git import")
    return dict(source_commit=BASE, import_commit=IMPORTED, files=original,
                imported_is_ancestor=ancestry[IMPORTED],
                source_is_ancestor=ancestry[BASE])


def source_identity():
    """Freeze all imported source dependencies and the command README."""
    return dict(code=external.u.snapshot(),
                readme=digest((APP / "README.md").read_bytes()))


def verify_artifact(entry):
    """Bind a recorded process result to its exact existing executable."""
    artifact = entry["artifact"]
    path = (ROOT / artifact["path"]).resolve()
    n.require(path.is_relative_to((ROOT / "target").resolve())
              and path.stat().st_size == artifact["bytes"]
              and digest(path.read_bytes()) == artifact["sha256"],
              "exact native executable identity")


def verify_value(value):
    """Verify an exact native receipt without implying a new boot."""
    n.require(value["schema"] == SCHEMA
              and value["status"] == "native_development_passed"
              and value["source"] == source_identity()
              and value["provenance"] == provenance(),
              "exact source, baseline import and native grade")
    e = value["evidence"]
    for key, marker, cases in [("boundary", BOUNDARY, 163),
                               ("chain", CHAIN, 137)]:
        item = e[key]
        n.require(item["build"]["exit"] == item["tests"]["exit"] == 0
                  and marker in item["tests"]["output"]
                  and item["cases"] == cases and item["fresh_boots"] == 0,
                  "exact observed native command census: " + key)
        verify_artifact(item)
    n.require(e["chain"]["checks"] == 5785, "complete chain assertions")
    restricted = e["udp_restrictions"]
    n.require(restricted["build"]["exit"] == restricted["tests"]["exit"] == 0
              and "UDP_ONLY_RESTRICTION_OK cases=16 transport=modeled_only"
              in restricted["tests"]["output"]
              and restricted["cases"] == 16 and restricted["fresh_boots"] == 0,
              "explicit UDP policy before literal, hosts and network")
    verify_artifact(restricted)
    udp_expected = [(name, guard, digest(source.encode()))
                    for name, guard, source in udp_control_sources()]
    n.require([(c["name"], c["guard"], c["source_sha256"])
               for c in e["udp_controls"]] == udp_expected,
              "exact two explicit UDP policy counterexamples")
    for item in e["udp_controls"]:
        n.require(item["build"]["exit"] == 0 and item["tests"]["exit"] == 1
                  and item["guard"] in item["tests"]["output"]
                  and item["synthetic_only"] is True and item["fresh_boots"] == 0,
                  "compiled designated UDP policy assertion")
        verify_artifact(item)
    expected = [(case[0], case[5], digest(control_source(case).encode()))
                for case in control_cases()]
    historical = native_source({MODULE: git_bytes(BASE, MODULE).decode()})
    expected += [("historical-cli-without-nss",
                  "CLI_NSS_ASSERT r[1]==53000&&r[2]==expected_server"
                  "&&r[3]==53&&opened==3", digest(historical.encode()))]
    n.require(len(e["controls"]) == 9
              and [(c["name"], c["guard"], c["source_sha256"])
                   for c in e["controls"]] == expected,
              "exact eight gates and actual historical CLI counterexample")
    for item in e["controls"]:
        n.require(item["build"]["exit"] == 0
                  and item["tests"]["exit"] == 1
                  and item["guard"] in item["tests"]["output"]
                  and item["synthetic_only"] is True
                  and item["fresh_boots"] == 0,
                  "compiled designated necessary business assertion")
        verify_artifact(item)
    n.require(e["controls"][-1]["historical_commit"] == BASE,
              "exact pre-NSS historical production source")
    n.require(list(e["capacity_regressions"]) == [
        "legacy-nss-app", "legacy-pipeline-app",
        "edns-nss-apis", "edns-pipeline-apis"],
        "original NSS/pipeline application and explicit EDNS capacity census")
    for free in [e["freestanding"], e["freestanding"]["http_worker"],
                 *e["capacity_regressions"].values()]:
        path = (ROOT / free["artifact"]).resolve()
        n.require(path.is_relative_to((ROOT / "target").resolve())
                  and free["build"]["exit"] == 0
                  and fixture.elf_audit(path.read_bytes()) == free["elf"]
                  and fixture.elf_controls(path.read_bytes()) == free["elf_controls"]
                  and free["runtime"] == fixture.runtime_identity(
                      Path(free["runtime"]["source"])),
                  "strict original ELF capacity and actual runtime identity")
        n.require(free["executed"] is False and free["fresh_boots"] == 0,
                  "capacity links are not guest execution evidence")
    free = e["freestanding"]
    n.require(free["executed"] is False and free["fresh_boots"] == 0
              and value["fresh_boots"] == value["new_public_connections"] == 0
              and value["host_network_modified"] is False
              and value["nss_commands_integrated"] is True
              and value["edns_default"] is False
              and value["dnssec_validated"] is False
              and value["tls_available"] is False,
              "precise native-only NSS command integration scope")


def tamper_controls(value):
    """Reject independently forged scope, results and artifact identities."""
    changes = [
        ("grade", ["status"], "ring3_passed"),
        ("source", ["source", "code", "sha256"], "0" * 64),
        ("import", ["provenance", "source_commit"], "0" * 40),
        ("census", ["evidence", "chain", "checks"], 2321),
        ("positive-exit", ["evidence", "boundary", "tests", "exit"], 1),
        ("artifact", ["evidence", "chain", "artifact", "sha256"],
         "0" * 64),
        ("gate-name", ["evidence", "controls", 0, "name"], "unrelated"),
        ("gate-result", ["evidence", "controls", 0, "tests", "exit"], 0),
        ("gate-source", ["evidence", "controls", 0, "source_sha256"],
         "0" * 64),
        ("udp-census", ["evidence", "udp_restrictions", "cases"], 15),
        ("udp-gate-result", ["evidence", "udp_controls", 0, "tests", "exit"], 0),
        ("regression-elf", ["evidence", "capacity_regressions",
                            "legacy-nss-app", "elf", "bytes"], 0),
        ("elf-identity", ["evidence", "freestanding", "elf", "sha256"],
         "0" * 64),
        ("worker-elf", ["evidence", "freestanding", "http_worker", "elf", "sha256"],
         "0" * 64),
        ("worker-runtime", ["evidence", "freestanding", "http_worker", "runtime", "sha256"],
         "0" * 64),
        ("boot", ["fresh_boots"], 1),
        ("public-connection", ["new_public_connections"], 1),
        ("host-network", ["host_network_modified"], True),
        ("edns-default", ["edns_default"], True),
        ("tls", ["tls_available"], True),
    ]

    def reject(change):
        """Mutate one in-memory field and require independent rejection."""
        name, keys, replacement = change
        candidate = json.loads(json.dumps(value))
        parent = candidate
        for key in keys[:-1]:
            parent = parent[key]
        parent[keys[-1]] = replacement
        try:
            verify_value(candidate)
        except (AssertionError, KeyError, ValueError):
            return name
        raise AssertionError("receipt accepted forged " + name)

    verify_value(value)
    rejected = [reject(change) for change in changes]
    verify_value(value)
    return rejected


def verify(path):
    """Read-only replay an existing durable receipt."""
    value = json.loads(path.read_text(encoding="utf-8"))
    verify_value(value)
    print("USER_NET_CLI_NSS_RECEIPT_OK cases=300 udp_only=16 controls=11 fresh_boots=0 "
          + "sha256=" + digest(path.read_bytes()), flush=True)


def main():
    """Build the command boundary and complete NSS/HTTP syscall models."""
    global OUT, CACHE
    parser = argparse.ArgumentParser(description=__doc__)
    platform = Path("D:/develop/workspace/rust_workspace/elara_os/target")
    parser.add_argument(
        "--zig", type=Path, default=platform
        / "platform-tools/zig-x86_64-windows-0.14.1/zig.exe",
    )
    parser.add_argument("--output-dir", type=Path, default=OUT)
    parser.add_argument("--compiler-cache", type=Path, default=COMPILER_CACHE)
    parser.add_argument("--runtime-source", type=Path,
                        default=SDK / "runtime.c")
    parser.add_argument("--verify-receipt", type=Path)
    args = parser.parse_args()
    OUT = args.output_dir.resolve()
    if args.verify_receipt:
        verify(args.verify_receipt)
        return
    runtime = args.runtime_source.resolve()
    runtime_before = fixture.runtime_identity(runtime)
    CACHE = checked_compiler_cache(args.compiler_cache or COMPILER_CACHE)
    checked_compiler_cache(CACHE)
    n.require(args.zig.is_file() and not OUT.exists()
              and OUT.is_relative_to((ROOT / "target").resolve()),
              "existing Zig and fresh owned target directory")
    OUT.mkdir(parents=True)
    n.OUT = OUT
    before = source_identity()
    origin = provenance()
    boundary = execute(args.zig, "boundary", native_source(boundary=True))
    boundary.update(cases=163, fresh_boots=0)
    chain = execute(args.zig, "chain", native_source())
    chain.update(cases=137, checks=5785, fresh_boots=0)
    restricted = execute(args.zig, "udp-only", native_source(restrictions=True))
    restricted.update(cases=16, fresh_boots=0)
    evidence = dict(boundary=boundary, chain=chain,
                    udp_restrictions=restricted, udp_controls=udp_controls(args.zig),
                    controls=controls(args.zig),
                    freestanding=freestanding(args.zig, runtime),
                    capacity_regressions=capacity_regressions(args.zig, runtime))
    n.require(before == source_identity()
              and origin == provenance()
              and runtime_before == fixture.runtime_identity(runtime),
              "unchanged original source, import and runtime inputs")
    value = dict(
        schema=SCHEMA, status="native_development_passed", source=before,
        provenance=origin, evidence=evidence, fresh_boots=0,
        new_public_connections=0, host_network_modified=False,
        nss_commands_integrated=True, edns_default=False,
        dnssec_validated=False, tls_available=False,
    )
    rejected = tamper_controls(value)
    print("USER_NET_CLI_NSS_TAMPER_OK rejected=" + str(len(rejected)),
          flush=True)
    path = OUT / "native.json"
    with path.open("x", encoding="utf-8", newline="\n") as output:
        json.dump(value, output, ensure_ascii=False, indent=2)
        output.write("\n")
        output.flush()
        os.fsync(output.fileno())
    n.require(json.loads(path.read_text(encoding="utf-8")) == value,
              "complete durable evidence JSON roundtrip")
    verify(path)
    print("USER_NET_CLI_NSS_ACCEPTANCE_OK cases=300 checks=5785 "
          "udp_only=16 controls=11 boots=0", flush=True)


if __name__ == "__main__":
    main()
