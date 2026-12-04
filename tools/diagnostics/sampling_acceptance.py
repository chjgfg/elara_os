"""Re-decode real timer exports and bind each resolved RIP to its exact ELF.

Only bounded ELF function symbols are claimed. IRQ stack capture remains
unavailable, and this filtered window does not measure unfiltered retention.
"""
from __future__ import annotations
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import sys
import time

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[2]
SPEC = importlib.util.spec_from_file_location('sampling_decode', Path(__file__).with_name('decode.py'))
d = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(d)
TRANSPORT_SPEC = importlib.util.spec_from_file_location(
    'sampling_transport', Path(__file__).with_name('transport.py'))
transport = importlib.util.module_from_spec(TRANSPORT_SPEC)
TRANSPORT_SPEC.loader.exec_module(transport)
SCHEMA = 'elara.diagnostics.timer-sampling.v1'
SCOPE = 'sample-only trace filter window; no unfiltered retention claim'
WORKLOAD = 'diag-sample-workload'
WINDOW = [
    '/bin/diag trace start --kind 4096', '/bin/diag profile start',
    '/bin/diag profile stop', '/bin/' + WORKLOAD,
    '/bin/diag events --kind 4096 --limit 6 --hex',
    '/bin/diag thaw --cpu 0', '/bin/diag thaw --cpu 1',
    '/bin/diag trace stop',
]
WORK_BEGIN = (r'DIAG_SAMPLE_WORK_BEGIN pid=(\d+) tid=(\d+) worker_tid=(\d+) '
              r'target_ticks=(\d+) max_blocks=(\d+) '
              r'block_iterations=(\d+) cancel_interval=(\d+)')
WORK_END = (r'DIAG_SAMPLE_WORK_END pid=(\d+) tid=(\d+) worker_tid=(\d+) '
            r'session=(\d+) start=(\d+) end=(\d+) worker_end=(\d+) '
            r'blocks=(\d+) worker_blocks=(\d+) cpus=(\d+) worker_cpus=(\d+) '
            r'checksum=(\d+) status=(\w+) stop=(\d+) freeze0=(\d+) '
            r'freeze1=(\d+) join=(\d+) reclaimed=(\d+)')
EVENT_EXPORT = (r'event_hex=[0-9a-f]{512} kind=13 id=[0-9]+ cpu=[0-9]+ '
                r'seq=[0-9]+ generation=[0-9]+ pid=[0-9]+ tid=[0-9]+ '
                r'namespace=[0-9]+ slot=[0-9]+ task_generation=[0-9]+ '
                r'tick=[0-9]+ domain=[0-9]+ flags=[0-9]+ value0=[0-9]+ text=')


def require(ok, message):
    if not ok:
        raise ValueError(message)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def normalized_stdout(stdout):
    """Decode only complete original rows; keep the raw transcript authoritative."""
    require(isinstance(stdout, str) and len(stdout) <= d.MAX_INPUT, 'sampling stdout capacity')
    normalized, trace = transport.demultiplex_foreground(stdout, [
        ('sample-workload-begin', WORK_BEGIN),
        ('sample-workload-end', WORK_END),
        ('sample-event-export', EVENT_EXPORT),
    ])
    for item in trace:
        if item['label'] in ('sample-workload-begin', 'sample-workload-end'):
            pattern = WORK_BEGIN if item['label'].endswith('begin') else WORK_END
            pid = int(re.fullmatch(pattern, item['reconstructed_row']).group(1))
            require(0 < pid < 2**64 and item['pid'] == pid,
                    'sampling foreground does not identify its workload PID')
            item['binding'] = 'same-workload-pid'
    return normalized, trace


def extract(stdout):
    stdout, _ = normalized_stdout(stdout)
    tokens = re.findall(r'^event_hex=(\S+)(?: |$)', stdout, re.M)
    require(len(tokens) == stdout.count('event_hex='), 'malformed event_hex prefix')
    require(tokens, 'no actual timer sample export')
    require(len(tokens) <= d.MAX_INPUT // 256, 'sampling event capacity')
    require(all(re.fullmatch(r'[0-9a-f]{512}', token) for token in tokens), 'truncated or malformed event_hex')
    return b''.join(bytes.fromhex(token) for token in tokens)


def analyze(stdout, images):
    _, foreground = normalized_stdout(stdout)
    raw = extract(stdout)
    exported = d.decode(raw, 'events')
    require(d.import_json(json.loads(json.dumps(exported))) == raw, 'sample JSON/binary roundtrip')
    bindings = {}
    for image in images:
        manifest, name, elf = image['manifest'], image['name'], image['elf']
        require(manifest.get('schema') == 'elara.diagnostics.symbols.v1', 'symbol manifest version')
        build = manifest.get('build')
        require(isinstance(build, str) and re.fullmatch(r'[0-9a-f]{64}', build) and build != '0' * 64,
                'invalid sample symbol build')
        selected = [item for item in manifest.get('images', []) if item.get('name') == name]
        require(len(selected) == 1 and selected[0].get('sha256') == sha(elf), 'sample ELF identity mismatch')
        require(build not in bindings, 'ambiguous sample build identity')
        d.elf_symbols(elf)
        bindings[build] = image
    samples = []
    for index, event in enumerate(exported['decoded']['events']):
        require(event['kind'] == 13, 'filtered export contains non-sample event')
        flags = event['flags']
        required = 4 | 8 | 16 | 32 | 64 | 0x80 | (1 << 16)
        require(event['source'] == 0 and event['event_id'] == 1, 'not a kernel timer sample')
        require(flags & required == required and not flags & 0x100, 'sample provenance or raw address unavailable')
        require(event['sequence'] > 0 and event['generation'] > 0 and event['session'] > 0,
                'sample generation or profiling session absent')
        clock = event['clock']
        require(clock['flags'] == 1 and clock['domain'] == 0x100 + event['cpu'] and clock['ticks'] > 0,
                'sample has no real per-CPU TSC clock')
        rip, rsp, rbp, rflags = event['values']
        require(rip > 0 and rsp > 0, 'sample RIP/RSP unavailable')
        require(rflags & 2 and rflags & (8 | 32) == 0, 'sample RFLAGS is not a saved processor flags value')
        sample = event['sample']
        require(sample['stack_status'] == 'unavailable' and sample['stack_frames'] == []
                and sample['stack_reason_code'] == 1, 'sample stack availability misrepresented')
        image = bindings.get(event['build'])
        if image is None:
            symbol = dict(status='unavailable', reason='unknown build identity', build=event['build'])
        else:
            single = d.decode(raw[index * 256:(index + 1) * 256], 'events')
            result = d.symbolize(single, image['manifest'], image['elf'], image['name'])
            symbol = dict(result, **result['addresses'][0])
        samples.append(dict(index=index, cpu=event['cpu'], boot=event['boot'], build=event['build'],
                            session=event['session'], sequence=event['sequence'], generation=event['generation'],
                            clock=clock, identity=event['identity'], sample=sample, symbolization=symbol))
    resolved = sum(item['symbolization']['status'] == 'resolved' for item in samples)
    require(resolved > 0, 'no sample RIP resolves against its exact build and ELF')
    return dict(schema=SCHEMA, status='passed', scope=SCOPE, sample_count=len(samples),
                resolved_count=resolved, unavailable_count=len(samples) - resolved,
                ordering='input order; filtered sequence gaps do not establish event loss or cross-CPU causality',
                symbol_scope='ELF64 x86-64 bounded function symbols; no DWARF lines or stack unwinding',
                samples=samples, export=exported,
                transport=dict(raw_stdout_sha256=sha(stdout.encode()),
                               foreground=foreground))


def row(path, root):
    payload = path.read_bytes()
    return dict(path=path.resolve().relative_to(root.resolve()).as_posix(), bytes=len(payload), sha256=sha(payload))


def checked(item, root):
    require(isinstance(item, dict) and set(item) == {'path', 'bytes', 'sha256'}, 'sample artifact row')
    name = item['path']
    require(isinstance(name, str) and name and ':' not in name and chr(92) not in name,
            'sample artifact path')
    relative = Path(name)
    require(not relative.is_absolute() and '..' not in relative.parts, 'sample artifact escape')
    path = (root / relative).resolve()
    require(path.is_relative_to((root / 'target/diagnostics').resolve()) and path.is_file(),
            'sample artifact missing or outside diagnostics target')
    require(row(path, root) == item, 'sample artifact identity changed')
    return path


def write_json(path, value):
    require(not path.exists(), 'refuse to overwrite sampling evidence')
    path.write_text(json.dumps(value, ensure_ascii=True, indent=2) + '\n', encoding='utf-8')
    require(json.loads(path.read_text(encoding='utf-8')) == value, 'sampling JSON reread')


def validate_window(commands):
    require(isinstance(commands, list), 'sampling UART commands absent')
    position = -1
    for command in WINDOW:
        require(command in commands[position + 1:], 'sampling filter/profile command window incomplete')
        position = commands.index(command, position + 1)


def summary(result):
    keys = ('schema', 'status', 'scope', 'sample_count', 'resolved_count',
            'unavailable_count', 'workload', 'transport')
    return {key: result[key] for key in keys if key in result}


def validate_workload(stdout, result, build):
    """Bind exact CPU-loop samples to one bounded, stopped Ring3 run."""
    stdout, foreground = normalized_stdout(stdout)
    begin = list(re.finditer('^' + WORK_BEGIN + '$', stdout, re.M))
    end = list(re.finditer('^' + WORK_END + '$', stdout, re.M))
    require(len(begin) == len(end) == 1
            and stdout.count('DIAG_SAMPLE_WORK_BEGIN') == 1
            and stdout.count('DIAG_SAMPLE_WORK_END') == 1,
            'sampling workload begin/end missing or ambiguous')
    first, last = begin[0], end[0]
    require(first.end() < last.start() < stdout.index('event_hex='),
            'sampling export must follow the stopped workload')
    pid, tid, worker_tid, target, max_blocks, iterations, cancel_interval = map(
        int, first.groups())
    require(all(item['pid'] == pid for item in foreground
                if item['label'] in ('sample-workload-begin', 'sample-workload-end')),
            'sampling foreground does not identify its workload PID')
    values = last.groups()
    (end_pid, end_tid, end_worker, session, start, finish, worker_end,
     blocks, worker_blocks, cpus, worker_cpus, checksum) = map(
        int, values[:12])
    require((target, max_blocks, iterations, cancel_interval)
            == (64, 256, 1048576, 4096),
            'sampling workload bounded CPU contract changed')
    require(pid == end_pid and tid == end_tid and worker_tid == end_worker
            and pid > 0 and tid > 0 and worker_tid > 0 and worker_tid != tid
            and session > 0 and all(0 <= n < 2 ** 64 for n in
                (pid, tid, worker_tid, session, start, finish, worker_end,
                 blocks, worker_blocks, cpus, worker_cpus, checksum)),
            'sampling workload identity or scalar invalid')
    require(values[12:] == ('ok', '0', '0', '0', '0', '1')
            and start <= 2 ** 64 - 1 - target
            and start + target <= finish < 2 ** 64 - 1
            and start + target <= worker_end < 2 ** 64 - 1
            and 0 < blocks <= max_blocks and 0 < worker_blocks <= max_blocks
            and 0 < cpus <= 3 and 0 < worker_cpus <= 3
            and (cpus | worker_cpus) == 3,
            'sampling workload incomplete, cancelled, or clock exhausted')
    selected = [sample for sample in result['samples']
                if sample['build'] == build]
    require(selected and all(
        sample['session'] == session
        and sample['identity']['pid'] == pid
        and sample['identity']['tid'] in {tid, worker_tid}
        for sample in selected),
        'sampling workload build/session/process binding mismatch')
    resolved = [sample for sample in selected
                if sample['symbolization']['status'] == 'resolved'
                and sample['symbolization'].get('image') == WORKLOAD
                and sample['symbolization'].get('symbol')
                == 'diagnostics_sampling_work']
    require(resolved, 'no exact bounded CPU-loop symbol sample')
    return dict(image=WORKLOAD, build=build, pid=pid, tid=tid,
                worker_tid=worker_tid, session=session, start=start,
                end=finish, worker_end=worker_end,
                target_ticks=target, blocks=blocks,
                worker_blocks=worker_blocks, cpus=cpus, worker_cpus=worker_cpus,
                max_blocks=max_blocks, block_iterations=iterations,
                max_iterations_per_thread=max_blocks * iterations,
                cancel_interval=cancel_interval,
                checksum=checksum, resolved_cpu_loop_samples=len(resolved),
                resolved_tids=sorted({sample['identity']['tid']
                                      for sample in resolved}),
                status='ok', stopped=True, frozen_cpus=[0, 1],
                joined=True, reclaimed=True)


def artifact_list(receipt):
    artifacts = [receipt[key] for key in ('raw', 'export', 'analysis')]
    for image in receipt['images']:
        artifacts += [image[key] for key in ('manifest', 'elf', 'runtime') if key in image]
    return artifacts


def capture_sampling(output, evidence, identity, root=ROOT):
    """Save immutable run-specific sample bytes, manifests, ELFs and runtime build."""
    root, output = Path(root).resolve(), Path(output).resolve()
    require(output.is_relative_to((root / 'target/diagnostics').resolve()), 'sample output location')
    validate_window(evidence.get('uart_commands'))
    directory = output / ('sampling-' + str(time.time_ns()))
    directory.mkdir()
    images, artifacts = [], []
    for name, manifest_name, elf_name, runtime_name in [
            ('kernel', 'symbols.json', 'kernel/x86_64-unknown-none/release/elara-user-kernel', None),
            ('diag', 'symbols-diag.json', 'users/diag.elf', 'users/diag'),
            (WORKLOAD, 'symbols-' + WORKLOAD + '.json',
             'users/' + WORKLOAD + '.elf', 'users/' + WORKLOAD)]:
        manifest_bytes = d.read_bounded(output / manifest_name, 65536)
        manifest = json.loads(manifest_bytes)
        elf = d.read_bounded(output / elf_name)
        require(manifest['build'] == (identity['build'] if name == 'kernel'
                else sha(d.read_bounded(output / runtime_name))), 'sample build/runtime identity mismatch')
        copied = {}
        for label, payload in [('manifest', manifest_bytes), ('elf', elf)]:
            destination = directory / (name + ('.json' if label == 'manifest' else '.elf'))
            destination.write_bytes(payload)
            copied[label] = row(destination, root)
        if runtime_name:
            destination = directory / (name + '.runtime')
            destination.write_bytes(d.read_bounded(output / runtime_name))
            copied['runtime'] = row(destination, root)
        artifacts.append(dict(name=name, **copied))
        images.append(dict(name=name, manifest=manifest, elf=elf))
    result = analyze(evidence['stdout'], images)
    workload_build = next(image['manifest']['build'] for image in images
                          if image['name'] == WORKLOAD)
    result['workload'] = validate_workload(
        evidence['stdout'], result, workload_build)
    raw_path, export_path, analysis_path = directory / 'events.bin', directory / 'events.json', directory / 'analysis.json'
    raw_path.write_bytes(extract(evidence['stdout']))
    write_json(export_path, result['export'])
    write_json(analysis_path, result)
    receipt = dict(schema=SCHEMA, scope=SCOPE, build=identity['build'], stdout_sha256=sha(evidence['stdout'].encode()),
                   raw=row(raw_path, root), export=row(export_path, root), analysis=row(analysis_path, root),
                   images=artifacts, result=summary(result))
    receipt_path = directory / 'receipt.json'
    write_json(receipt_path, receipt)
    artifact = row(receipt_path, root)
    sampling = dict(summary(result), artifact=artifact, artifacts=[artifact, *artifact_list(receipt)])
    verify_sampling(dict(evidence, sampling=sampling), root)
    return sampling


def verify_sampling(evidence, root=ROOT):
    """Independently read artifacts and replay decode, exact symbols and roundtrip."""
    root = Path(root).resolve()
    sampling = evidence.get('sampling')
    require(isinstance(sampling, dict), 'sampling evidence missing')
    validate_window(evidence.get('uart_commands'))
    receipt = json.loads(d.read_bounded(checked(sampling.get('artifact'), root), 1024 * 1024))
    require(receipt.get('schema') == SCHEMA and receipt.get('scope') == SCOPE, 'sample receipt scope/version')
    require(receipt.get('build') == evidence.get('build'), 'sample boot build mismatch')
    stdout = evidence.get('stdout')
    raw = extract(stdout)
    require(receipt.get('stdout_sha256') == sha(stdout.encode()), 'sample stdout identity mismatch')
    require(d.read_bounded(checked(receipt['raw'], root)) == raw, 'sample bytes differ from actual stdout')
    exported = json.loads(d.read_bounded(checked(receipt['export'], root), d.MAX_INPUT * 3))
    require(d.import_json(exported) == raw, 'saved sample JSON/binary roundtrip')
    images = []
    require(isinstance(receipt.get('images'), list)
            and {i.get('name') for i in receipt['images']}
            == {'kernel', 'diag', WORKLOAD}
            and len(receipt['images']) == 3,
            'sample image identities incomplete')
    for image in receipt['images']:
        name = image['name']
        manifest = json.loads(d.read_bounded(checked(image['manifest'], root), 65536))
        elf = d.read_bounded(checked(image['elf'], root))
        build = evidence.get('build') if name == 'kernel' else sha(d.read_bounded(checked(image['runtime'], root)))
        require(manifest.get('build') == build, 'sample manifest not bound to actual runtime/build')
        images.append(dict(name=name, manifest=manifest, elf=elf))
    result = analyze(stdout, images)
    workload_build = next(image['manifest']['build'] for image in images
                          if image['name'] == WORKLOAD)
    result['workload'] = validate_workload(stdout, result, workload_build)
    saved = json.loads(d.read_bounded(checked(receipt['analysis'], root), d.MAX_INPUT * 3))
    require(saved == result and exported == result['export'], 'saved sample semantics differ from readback')
    require(receipt.get('result') == summary(result) and sampling == dict(summary(result), artifact=sampling['artifact'],
            artifacts=[sampling['artifact'], *artifact_list(receipt)]),
            'sample summary differs from independent readback')
    return summary(result)

