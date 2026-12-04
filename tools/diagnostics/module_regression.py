"""Collect source-bound network, diagnostic-log reboot and real device IRQ/DMA evidence."""
from __future__ import annotations
import argparse
import copy
import importlib.util
import json
import os
from pathlib import Path
import shutil
import sys
import time

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[2]
OUT = ROOT / 'target/diagnostics'
sys.path.insert(0, str(Path(__file__).resolve().parent))
import report

NETWORK = 'representative-network-path'
LOG_RESTART = 'normal-log-persistence-restart'
DEVICE = 'device-async-irq-dma-regression'
ADMIN = 'target-trace-history-clear-restart'
HEALTH = 'real-idle-device-stall-health'
PROOF_SCHEMA = 'elara.diagnostics.normal-log-restart-proof.v1'

def require(ok, reason):
    if not ok:
        raise ValueError(reason)

def network_check(directory):
    command = ['cargo', 'test', '--offline', '--locked', '--lib', 'network_runtime::',
               '--target-dir', str(directory / 'cargo'), '--', '--test-threads=1']
    result = report.run(command, dict(os.environ))
    output = result['stdout']
    import re
    tests = re.findall(r'^test (network_runtime::\S+) \.\.\. ok$', output, re.M)
    passed = (result['exit_code'] == 0 and bool(tests) and len(tests) == len(set(tests))
              and 'test result: ok.' in output)
    return {'status': 'passed' if passed else 'incomplete', 'commands': [result],
            'test_identities': tests, 'scope': 'host library network_runtime tests; no guest or external network claim'}, passed

def log_restart_proof(path, directory, current):
    if path is None:
        return None, None, 'normal-log-persistence-restart proof was not supplied'
    proof_path = path.resolve()
    require(proof_path.is_relative_to(OUT.resolve()) and proof_path.is_file(),
            'normal-log proof must be an existing file under target/diagnostics')
    proof = json.loads(proof_path.read_text(encoding='utf-8'))
    require(proof.get('schema') == PROOF_SCHEMA, 'unsupported normal-log restart proof schema')
    require(proof.get('source') == current and proof.get('observed_source') == current,
            'normal-log proof must bind to the exact current source before and after its runs')
    copied = directory / 'normal-log-restart-proof.json'
    shutil.copyfile(proof_path, copied)
    require(copied.read_bytes() == proof_path.read_bytes(), 'normal-log proof copy changed bytes')
    row = report.row(copied)
    proof_artifacts = [row]
    medium = proof.get('proof', {}).get('medium') if isinstance(proof.get('proof'), dict) else None
    medium_path = report.verified_artifact(medium)
    require(medium_path is not None, 'normal-log proof medium is missing, stale, or outside the workspace')
    proof_artifacts.append(report.row(medium_path))
    return proof, proof_artifacts, None

def device_regression_proof(path, directory, current):
    if path is None:
        return None, [], 'real device IRQ/DMA regression proof was not supplied'
    path = path.resolve()
    require(path.is_relative_to(OUT.resolve()) and path.is_file(),
            'device proof must be an existing file under target/diagnostics')
    proof = json.loads(path.read_text(encoding='utf-8'))
    copied = directory / 'device-regression-proof.json'
    shutil.copyfile(path, copied)
    require(copied.read_bytes() == path.read_bytes(), 'device proof copy changed bytes')
    check = {'status': 'passed', 'proof': proof, 'evidence': [report.row(copied)['path']]}
    report.require_device_regression(check, current)
    return check, [report.row(copied), *report.artifact_rows(proof)], None


def admin_regression_proof(path, directory, current):
    if path is None:
        return None, [], 'target trace/history clear/restart proof was not supplied'
    path = path.resolve()
    require(path.is_relative_to(OUT.resolve()) and path.is_file(), 'admin proof must be under target/diagnostics')
    proof = json.loads(path.read_text(encoding='utf-8'))
    copied = directory/'admin-acceptance-proof.json'
    shutil.copyfile(path, copied)
    require(copied.read_bytes() == path.read_bytes(), 'admin proof copy changed bytes')
    check = dict(status='passed', proof=proof, evidence=[report.row(copied)['path']])
    report.require_admin_regression(check, current)
    return check, [report.row(copied), *report.artifact_rows(proof)], None


def health_regression_proof(path, directory, current):
    if path is None:
        return None, [], 'real idle device stall health proof was not supplied'
    path = path.resolve()
    require(path.is_relative_to(OUT.resolve()) and path.is_file(), 'health proof must be under target/diagnostics')
    proof = json.loads(path.read_text(encoding='utf-8'))
    copied = directory / 'health-acceptance-proof.json'
    shutil.copyfile(path, copied)
    require(copied.read_bytes() == path.read_bytes(), 'health proof copy changed bytes')
    check = dict(status='passed', proof=proof, evidence=[report.row(copied)['path']])
    report.require_health_regression(check, current)
    return check, [report.row(copied), *report.artifact_rows(proof)], None


def run(proof_path, output, device_proof_path=None, admin_proof_path=None, health_proof_path=None):
    destination = output.resolve()
    require(destination.is_relative_to(OUT.resolve()), 'output must stay under target/diagnostics')
    require(not destination.exists(), 'refuse to overwrite an existing module regression receipt directory')
    destination.mkdir(parents=True)
    before = report.source()
    network, network_passed = network_check(destination)
    proof, log_artifacts, missing = log_restart_proof(proof_path, destination, before)
    device, device_artifacts, device_missing = device_regression_proof(device_proof_path, destination, before)
    admin, admin_artifacts, admin_missing = admin_regression_proof(admin_proof_path, destination, before)
    health, health_artifacts, health_missing = health_regression_proof(health_proof_path, destination, before)
    after = report.source()
    network_file = destination / 'network.json'
    network['evidence'] = [network_file.relative_to(ROOT).as_posix()]
    report.save(network_file, network)
    artifacts = [report.row(network_file)]
    checks = {NETWORK: network}
    if proof is not None:
        artifacts.extend(log_artifacts)
        log_detail = proof['proof']
        checks[LOG_RESTART] = {'status': 'passed', 'source': proof['source'],
                               'observed_source': proof['observed_source'],
                               'proof': copy.deepcopy(log_detail),
                               'evidence': [item['path'] for item in log_artifacts]}
    else:
        checks[LOG_RESTART] = {'status': 'incomplete', 'reason': missing, 'evidence': []}
    artifacts.extend(device_artifacts)
    checks[DEVICE] = device or {'status': 'incomplete', 'reason': device_missing, 'evidence': []}
    artifacts.extend(admin_artifacts)
    checks[ADMIN] = admin or {'status': 'incomplete', 'reason': admin_missing, 'evidence': []}
    artifacts.extend(health_artifacts)
    checks[HEALTH] = health or {'status': 'incomplete', 'reason': health_missing, 'evidence': []}
    network_status = 'verified' if network_passed else 'unverified'
    log_status = 'verified' if proof is not None else 'unverified'
    receipt = {'schema': 'elara.diagnostics.module-regression.v1', 'source': before,
        'observed_source': after, 'status': 'passed' if network_passed and proof is not None and device is not None and admin is not None and health is not None and before == after else 'incomplete',
        'checks': checks, 'artifacts': artifacts,
        'capability_matrix': [
            {'capability': NETWORK, 'status': network_status,
             'evidence': [artifacts[0]['path']] if network_passed else []},
            {'capability': LOG_RESTART, 'status': log_status,
             'evidence': checks[LOG_RESTART]['evidence'] if proof is not None else []},
            {'capability': DEVICE, 'status': 'verified' if device is not None else 'unverified',
             'evidence': checks[DEVICE]['evidence']},
            {'capability': ADMIN, 'status': 'verified' if admin is not None else 'unverified',
             'evidence': checks[ADMIN]['evidence']},
            {'capability': HEALTH, 'status': 'verified' if health is not None else 'unverified',
             'evidence': checks[HEALTH]['evidence']}],
        'unverified': ([] if network_passed else ['representative network library path did not pass']) +
                      ([] if proof is not None else [missing]) +
                      ([] if device is not None else [device_missing]) +
                      ([] if admin is not None else [admin_missing]) +
                      ([] if health is not None else [health_missing]),
        'stages': [{'name': NETWORK,
                    'commands': [command for command in network['commands'] if command['exit_code'] == 0],
                    'rejected_commands': [report.normalize_raw(command) for command in network['commands']
                                          if command['exit_code'] != 0]}],
        'environment': {'platform': sys.platform, 'python': sys.version}}
    if before != after:
        receipt['unverified'].append('source changed during module regression commands')
    if receipt['status'] == 'passed':
        problems = report.check_receipt('module-regression', receipt, after, {})
        if problems:
            receipt['status'] = 'incomplete'
            receipt['unverified'] = problems
    receipt_path = destination / 'receipt.json'
    report.save(receipt_path, receipt)
    verifier_spec = importlib.util.spec_from_file_location('diagnostics_verifier', ROOT / 'tools/diagnostics/verify.py')
    module = importlib.util.module_from_spec(verifier_spec)
    verifier_spec.loader.exec_module(module)
    verdict = module.verify(receipt, ROOT) if before == after and network_passed else {
        'status': receipt['status'], 'validation': 'source changed or network regression did not pass'}
    print('DIAGNOSTICS_MODULE_REGRESSION_RECEIPT', receipt_path, flush=True)
    print('DIAGNOSTICS_MODULE_REGRESSION_VERIFIED', json.dumps(verdict, ensure_ascii=False), flush=True)
    print('DIAGNOSTICS_MODULE_REGRESSION_STATUS', receipt['status'], flush=True)
    return 0 if receipt['status'] == 'passed' else 1

def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--log-restart-proof', type=Path,
                        help='source-bound JSON proof from a real diagnostic log write/reboot/readback run')
    parser.add_argument('--device-regression-proof', type=Path,
                        help='source-bound device_regression.py receipt with real max and qemu64 IRQ/DMA boots')
    parser.add_argument('--output', type=Path, default=OUT / 'module-regression' / ('run-' + str(time.time_ns())))
    parser.add_argument('--admin-proof', type=Path, help='real Ring3 target trace and logical clear/restart proof')
    parser.add_argument('--health-proof', type=Path, help='real idle hardware-request age alert and IRQ recovery proof')
    args = parser.parse_args(argv)
    try:
        return run(args.log_restart_proof, args.output, args.device_regression_proof, args.admin_proof, args.health_proof)
    except Exception as error:
        print('DIAGNOSTICS_MODULE_REGRESSION_ERROR', type(error).__name__, str(error), file=sys.stderr, flush=True)
        return 2

if __name__ == '__main__':
    raise SystemExit(main())
