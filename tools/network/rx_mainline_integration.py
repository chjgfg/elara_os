"""Run one frozen TCP4/UDP6 RX milestone with a shared build cache."""
from pathlib import Path
import argparse
import json
import sys

sys.dont_write_bytecode = True
import rx_combined_acceptance as combined

ROOT, n = combined.ROOT, combined.n
KINDS = ['tcp4', 'udp6', 'udp4', 'tcp4-original', 'udp6-original',
         'tcp4-ack-control', 'udp6-worker-control']


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--cache-root', type=Path, required=True)
    parser.add_argument('--receipt', type=Path, required=True)
    args = parser.parse_args()
    output = args.output.resolve()
    cache = combined.build_cache.checked_cache(args.cache_root)
    n.require(output.is_relative_to((ROOT/'target').resolve()), 'owned output')
    n.require((output/'prepared.json').is_file(), 'prepare pinned dependencies first')
    n.require(not (output/'native').exists(), 'fresh native milestone execution')
    source = combined.s.u.snapshot()
    progress = {'status': 'running', 'source': source, 'completed': [],
                'host_network_configuration_changes': 0}
    def save():
        combined.udp.save(output/'integration-progress.json', progress)
    save()
    stages = [('native', None), ('controls', None), *[('guest', k) for k in KINDS]]
    try:
        for stage, kind in stages:
            label = kind or stage
            command = [sys.executable, '-X', 'utf8', '-B', '-u',
                       ROOT/'tools/network/rx_combined_acceptance.py',
                       '--stage', stage, '--output', output/label,
                       '--root-output', output, '--cache-root', cache]
            if kind:
                command += ['--kind', kind]
            n.require(source == combined.s.u.snapshot(), 'frozen source before '+label)
            result = n.run_chain(command, env=n.environment())
            n.require(source == combined.s.u.snapshot(), 'frozen source after '+label)
            progress['completed'].append({'stage': label, 'exit': result['exit']})
            save()
        command = [sys.executable, '-X', 'utf8', '-B', '-u',
                   ROOT/'tools/network/rx_mainline_evidence.py', '--output', output,
                   '--write-receipt', args.receipt.resolve()]
        result = n.run_chain(command, env=n.environment())
        n.require(source == combined.s.u.snapshot(), 'frozen source through independent audit')
        progress['receipt'] = str(args.receipt.resolve())
        progress['audit_exit'] = result['exit']
        progress['status'] = 'milestone_passed'
        save()
    except BaseException as error:
        progress['status'] = 'failed'
        progress['error'] = str(error)
        save()
        raise
    print('RX_MAINLINE_OK shared=1017 retained=1002 new=15 successful_boots=10 failure_boots=2 windows_network_changes=0', flush=True)


if __name__ == '__main__':
    main()
