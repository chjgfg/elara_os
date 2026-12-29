"""Development checks for manual DNS SDK and original Service lifecycle gates.

Not a Ring3, NIC, public-network or formal milestone acceptance.
"""
from __future__ import annotations
import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import sys

sys.dont_write_bytecode = True
import dns_query_acceptance as query

ROOT = query.ROOT


def execute(command, source=None):
    command = list(map(str, command))
    print("COMMAND", subprocess.list2cmdline(command), flush=True)
    result = subprocess.run(command, input=source, cwd=ROOT, capture_output=True, timeout=300)
    output = result.stdout.decode("utf-8", errors="replace")
    error = result.stderr.decode("utf-8", errors="replace")
    print(output, end="", flush=True)
    print(error, end="", flush=True)
    return dict(command=command, exit_code=result.returncode, stdout=output, stderr=error)


def run(out):
    out = out.resolve()
    if not out.is_relative_to(ROOT / "target") or out.exists():
        raise ValueError("new development evidence directory under target required")
    zig = ROOT / "target/platform-tools/zig-x86_64-windows-0.14.1/zig.exe"
    if not Path(zig).is_file():
        raise FileNotFoundError(zig)
    source = query.native_source()
    if source.count("int main(void)") != 1:
        raise AssertionError("unique original SDK fixture entry")
    source = source.replace("int main(void)", "static int dhcp_fixture_main(void)", 1)
    source += (ROOT / "src/user_runtime/sdk/net/dns_config/manual_native_tests.c").read_text(encoding="utf-8")
    encoded = source.encode("utf-8")
    out.mkdir(parents=True)
    (out / "sdk-source.c").write_bytes(encoded)
    binary = out / "sdk.exe"
    compile_command = [zig, "cc", "-std=c11", "-Wall", "-Wextra", "-Werror",
                       "-O1", "-x", "c", "-", "-o", binary]
    build = execute(compile_command, encoded)
    if build["exit_code"]:
        raise AssertionError("original plus manual SDK must strictly compile")
    tested = execute([binary])
    if tested["exit_code"] or "MANUAL_DNS_SDK_OK checks=293" not in tested["stdout"]:
        raise AssertionError("manual SDK checks required")
    value = dict(schema="elara.manual-config-service-sdk.v1", formal_acceptance=False,
                 compile=build, test=tested, source_sha256=hashlib.sha256(encoded).hexdigest(),
                 binary_sha256=hashlib.sha256(binary.read_bytes()).hexdigest(),
                 windows_configuration_changes=0)
    path = out / "sdk.json"
    path.write_text(json.dumps(value, ensure_ascii=False, indent=2), encoding="utf-8")
    if json.loads(path.read_text(encoding="utf-8")) != value:
        raise AssertionError("SDK evidence JSON roundtrip")
    print("MANUAL_CONFIG_SERVICE_SDK_OK manual_checks=293 formal=false", flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out-dir", type=Path, required=True)
    run(parser.parse_args().out_dir)
