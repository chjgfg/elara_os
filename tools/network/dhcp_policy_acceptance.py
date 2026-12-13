"""Frozen DHCP policy release, six same-disk boots and six baseline boots."""
from __future__ import annotations
import argparse
from pathlib import Path
import sys
sys.dont_write_bytecode = True
import default_boot_acceptance as baseline
import dhcp_control_acceptance as sdk
import dhcp_policy_controls as controls
import dhcp_policy_guest as guest

boot = guest.boot
ROOT, require, save = boot.ROOT, boot.require, boot.provider.save
RUST = baseline.RUST + ['src/network/dhcp/tests.rs', 'src/service_manager/kernel.rs',
    'src/user_runtime/archive.rs', 'src/user_runtime/journal_tests.rs',
    'src/user_runtime/baremetal/external/netd.rs'] + [
    f'src/{layer}/sockets/{path}.rs' for layer in ('network_runtime', 'user_runtime')
    for path in ('mod', 'dhcp_control/mod', 'dhcp_control/tests', 'dhcp_control/policy')]


def run(out):
    require(out.is_relative_to(ROOT/'target') and not out.exists(), 'new policy batch under target')
    out.mkdir(parents=True)
    source = boot.authenticated.lifecycle.source()
    sdk_source = sdk.hashes()
    save(out/'source.json', source)
    save(out/'sdk-source.json', sdk_source)
    for name, digest in (source | sdk_source).items():
        target = out/'frozen'/name
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes((ROOT/name).read_bytes())
        require(boot.provider.digest(target) == digest == source.get(name, digest), 'freeze '+name)

    def unchanged():
        require(boot.authenticated.lifecycle.source() == source and sdk.hashes() == sdk_source,
                'single unchanged production and test freeze')

    image = out/'image'
    image.mkdir()
    kernel, disk = boot.build(image)
    unchanged()
    for case in guest.CASES:
        guest.exercise(out/case, kernel, disk, case)
        unchanged()
    baseline.shared.native(out/'native', expected_tests=1404, extra_rust=list(dict.fromkeys(RUST)))
    controls.run(out/'controls', out/'native/native.json')
    for folder, script, flags in [('netd', 'net_service_acceptance.py', []),
                                  ('dhcp-sdk', 'dhcp_control_acceptance.py', ['--native-only'])]:
        baseline.shared.command([sys.executable, '-X', 'utf8', '-B', '-u', ROOT/'tools/network'/script,
                                 '--out-dir', out/folder, *flags])
        unchanged()
    baseline.netd.regressions(out/'regressions')
    unchanged()
    files = {p.relative_to(out).as_posix(): dict(bytes=p.stat().st_size, sha256=boot.provider.digest(p))
             for p in sorted(out.rglob('*')) if p.is_file()}
    save(out/'formal.json', dict(schema='elara.dhcp-policy.v1', source=source,
         status='formal_results_complete_pending_independent_verification', files=files,
         guest_boots=6, regression_boots=6, native_tests=1404, public_https=0,
         long_running=False, complete_network_plan=False, windows_configuration_changes=0))
    print('DHCP_POLICY_FORMAL_OK boots=12 native=1404 pending_independent=true', flush=True)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--out-dir', type=Path, required=True)
    run(parser.parse_args().out_dir.resolve())
