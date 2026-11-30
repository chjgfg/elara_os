"""Deadline controls for recursive acceptance; touches owned child processes only."""
from pathlib import Path
import hashlib
import json
import sys
import threading
import time

sys.dont_write_bytecode = True
import nic_acceptance as n

ROOT = Path(__file__).resolve().parents[2]
OUT = ROOT / 'target/network-stream/runner-controls'


def main():
    OUT.mkdir(parents=True, exist_ok=True)
    command = [sys.executable, '-X', 'utf8', '-B', '-u', '-c',
               'import time\nfor i in range(16):\n print("RUNNER_HEARTBEAT",i,flush=True)\n time.sleep(0.05)']
    active = n.run_chain(command, silence_timeout=0.35, env=n.environment())
    assert active['exit'] == 0 and active['seconds'] > 0.35
    assert 'RUNNER_HEARTBEAT 15' in active['output']
    results = [{'name': 'active_recursive_stage', 'result': active}]

    def timed(name, args, deadline, **kwargs):
        try:
            n.run(args, expected=1, env=n.environment(), **kwargs)
            raise AssertionError('a watchdog exit cannot count as an expected failure')
        except n.CommandTimeout as failure:
            assert failure.deadline is deadline
            result = {'name': name, 'deadline': failure.deadline.value, 'result': failure.result}
            results.append(result)
            return result

    timed('chatty_leaf_hard_wall', command, n.Deadline.WALL, timeout=0.25)
    timed('source_compile_hard_wall', [sys.executable, '-X', 'utf8', '-B', '-c',
                                    'import time; time.sleep(2)'],
          n.Deadline.WALL, timeout=0.2, source='bounded compiler input')

    def orphan(name, legacy):
        marker = OUT / (name + '-' + str(time.time_ns()) + '.json')
        assert not marker.exists()
        descendant = ('from pathlib import Path; import time; time.sleep(1); '
                      'Path(' + repr(str(marker)) + ').write_text("orphan-ran",encoding="utf-8")')
        parent = ('import subprocess,sys,time; '
                  'subprocess.Popen([sys.executable,"-X","utf8","-B","-c",' + repr(descendant) + ']); '
                  'print("RUNNER_DESCENDANT_STARTED",flush=True); time.sleep(5)')
        stop = n.stop_tree
        if legacy:
            n.stop_tree = lambda child: child.kill()
        try:
            result = timed(name, [sys.executable, '-X', 'utf8', '-B', '-u', '-c', parent],
                           n.Deadline.SILENCE, timeout=None, silence_timeout=0.2)
        finally:
            n.stop_tree = stop
        time.sleep(1.2)
        assert marker.exists() is legacy, 'only the legacy single-process kill leaves a runnable descendant'
        result.update(legacy=legacy, descendant_ran=marker.exists())

    orphan('legacy_single_process_kill', True)
    orphan('owned_tree_kill', False)
    # Explicit expected nonzero controls still work; timeout termination above
    # cannot be confused with these real application exits.
    expected = n.run([sys.executable, '-X', 'utf8', '-B', '-c', 'raise SystemExit(9)'],
                     expected=9, env=n.environment())
    assert expected['exit'] == 9
    results.append({'name': 'explicit_nonzero_exit', 'result': expected})
    assert threading.active_count() == 1, 'watchdog threads must not accumulate across commands'
    source = Path(n.__file__).read_bytes()
    value = {'schema': 'elara.network-runner-controls.v1', 'status': 'passed',
             'runner_sha256': hashlib.sha256(source).hexdigest(), 'results': results,
             'host_network_configuration_changes': 0}
    path = OUT / 'evidence.json'
    path.write_text(json.dumps(value, indent=2) + '\n', encoding='utf-8')
    assert json.loads(path.read_text(encoding='utf-8')) == value
    print('NETWORK_RUNNER_CONTROLS_OK active_chain=true leaf_wall=true source_wall=true '
          'silent_tree_stopped=true legacy_orphan_reproduced=true timeout_is_typed=true watchdog_threads=0', flush=True)


if __name__ == '__main__':
    main()
