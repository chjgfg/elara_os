"""Strict, data-only Elara diagnostic import/export and offline symbolization.

All disk lengths are bounded before slicing. JSON exports retain original bytes
and re-import verifies their complete decoded semantics. Symbols are accepted
only with an explicit ELF and a manifest binding that ELF SHA256 to the build.
"""
from __future__ import annotations
import argparse
import hashlib
import json
from pathlib import Path
import struct
import sys
import zlib

MAX_INPUT = 16 * 1024 * 1024
CRASH_BYTES = 4096
EVENT_BYTES = 256
SCHEMA = 'elara.diagnostics.export.v1'
SAMPLE_STACK_UNAVAILABLE = 0x80
SAMPLE_STACK_REASON_SHIFT = 16
SAMPLE_STACK_REASON_MASK = 0x00ff0000
SAMPLE_STACK_REASON_IRQ_MAPPING_UNVALIDATED = 1 << SAMPLE_STACK_REASON_SHIFT
SAMPLE_STACK_REASON_TEXT = {
    1: 'IRQ path lacks validated mapping access',
}
STACK_UNAVAILABLE = 2
STACK_REASON_SHIFT = 16
STACK_REASON_MASK = 0xff << STACK_REASON_SHIFT
STACK_REASON_TEXT = {
    1: 'capture not attempted',
}

class DecodeError(ValueError):
    pass

def require(ok, message):
    if not ok:
        raise DecodeError(message)

def read_bounded(path, limit=MAX_INPUT):
    path = Path(path)
    require(path.stat().st_size <= limit, 'input exceeds bounded capacity')
    data = path.read_bytes()
    require(len(data) <= limit, 'input grew beyond bounded capacity')
    return data

def word(data, at, kind='Q'):
    size = struct.calcsize('<' + kind)
    require(0 <= at <= len(data) - size, 'truncated integer')
    return struct.unpack_from('<' + kind, data, at)[0]

def crc32c(data):
    c = 0xffffffff
    for byte in data:
        c ^= byte
        for _ in range(8):
            c = (c >> 1) ^ (0x82f63b78 if c & 1 else 0)
    return c ^ 0xffffffff

def event(data):
    require(len(data) == EVENT_BYTES, 'event length')
    require(data[:4] == b'ELDE', 'event magic')
    require(word(data, 4, 'H') == 1, 'unsupported event version')
    require(word(data, 6, 'H') == EVENT_BYTES, 'event declared length')
    require(crc32c(data[:252]) == word(data, 252, 'I'), 'event checksum')
    require(not any(data[108:112] + data[240:252]), 'nonzero event reserved bytes')
    kind, severity, source, flags = word(data, 8, 'H'), data[10], data[11], word(data, 20, 'I')
    require(1 <= kind <= 16 and severity <= 5 and source <= 3, 'event enum')
    allowed_flags = 127 | SAMPLE_STACK_UNAVAILABLE | SAMPLE_STACK_REASON_MASK | 0x100
    require(flags & ~allowed_flags == 0, 'event flags')
    sample_stack_reason = flags & SAMPLE_STACK_REASON_MASK
    if flags & SAMPLE_STACK_UNAVAILABLE:
        require(kind == 13 and flags & 8 and
                sample_stack_reason == SAMPLE_STACK_REASON_IRQ_MAPPING_UNVALIDATED,
                'sample stack unavailable status or reason')
    else:
        require(sample_stack_reason == 0, 'sample stack reason without unavailable status')
    text_len, clock_flags = word(data, 106, 'H'), word(data, 104, 'H')
    require(text_len <= 64 and not any(data[144 + text_len:208]), 'event text bounds or padding')
    require(clock_flags & ~3 == 0 and not (clock_flags & 2 and not clock_flags & 1), 'clock flags')
    require(not clock_flags & 1 or word(data, 56) != 0, 'valid clock has no domain')
    require(not flags & 1 or all((word(data, 72), word(data, 84, 'I'), word(data, 88))), 'valid identity absent')
    require(not flags & 32 or word(data, 24) != 0, 'valid boot absent')
    require(not flags & 64 or any(data[208:240]), 'valid build absent')
    result = dict(kind=kind, severity=severity, source=source, event_id=word(data, 12, 'I'),
        module=word(data, 16, 'H'), cpu=word(data, 18, 'H'), flags=flags, boot=word(data, 24),
        session=word(data, 32), sequence=word(data, 40), generation=word(data, 48),
        clock=dict(domain=word(data, 56), ticks=word(data, 64), flags=clock_flags),
        identity=dict(namespace=word(data, 72), slot=word(data, 80, 'I'), generation=word(data, 84, 'I'),
            pid=word(data, 88), tid=word(data, 96)), values=[word(data, 112 + i * 8) for i in range(4)],
        text_hex=data[144:144 + text_len].hex(),
        text=''.join(chr(b) if 32 <= b < 127 else chr(92) + 'x%02x' % b for b in data[144:144 + text_len]),
        build=data[208:240].hex())
    if kind == 13:
        result['sample'] = dict(
            instruction_pointer=result['values'][0],
            stack_pointer=result['values'][1],
            frame_pointer=result['values'][2],
            rflags=result['values'][3],
            stack_status='unavailable' if flags & SAMPLE_STACK_UNAVAILABLE else 'not_reported',
            stack_frames=[],
            stack_reason_code=(sample_stack_reason >> SAMPLE_STACK_REASON_SHIFT) or None,
            stack_reason=SAMPLE_STACK_REASON_TEXT.get(
                sample_stack_reason >> SAMPLE_STACK_REASON_SHIFT),
        )
    return result

def context(data):
    require(len(data) == 512 and data[:8] == b'ELCTX001', 'context version or length')
    require(1 <= word(data, 8) <= 5, 'context fault kind')
    stack_len, stack_status = word(data, 312), word(data, 304)
    flags = word(data, 24)
    stack_reason_code = (flags & STACK_REASON_MASK) >> STACK_REASON_SHIFT
    stack_unavailable = bool(flags & STACK_UNAVAILABLE)
    require(stack_len <= 8 and stack_status <= 2 and word(data, 120) >> 22 == 0,
            'context bounds')
    require(not stack_unavailable or stack_status == 0, 'unavailable stack has captured status')
    require(not stack_unavailable or stack_reason_code in (0, 1), 'unsupported stack reason')
    require(stack_unavailable or stack_reason_code == 0, 'stack reason without unavailable status')
    require(stack_unavailable == (stack_status == 0), 'stack status and availability disagree')
    require(not (stack_status == 0 and stack_len != 0) and
            not (stack_status != 0 and stack_len == 0), 'stack frame count and status disagree')
    require(not any(data[416:]), 'context reserved bytes')
    fields = ['kind', 'cpu', 'flags', 'namespace', 'slot', 'generation', 'pid', 'tid', 'clock_domain',
        'timestamp', 'vector', 'error_code', 'fault_address', 'cr3', 'register_mask']
    result = {name: word(data, 8 + i * 8) for i, name in enumerate(fields)}
    result.update(registers=[word(data, 128 + i * 8) for i in range(22)],
        stack_status=word(data, 304), stack_len=word(data, 312),
        stack=[word(data, 320 + i * 8) for i in range(8)], build=data[384:416].hex())
    result['availability'] = {name: not bool(result['flags'] & bit) for name, bit in
        [('registers', 1), ('stack', 2), ('fault_address', 16), ('identity', 32),
         ('clock', 64), ('build', 128), ('vector', 256), ('error_code', 512), ('cr3', 1024)]}
    result['stack_capture'] = dict(
        status='unavailable' if stack_unavailable else ('captured' if stack_status else 'unknown'),
        frames=result['stack'][:stack_len],
        reason_code=stack_reason_code or None,
        reason=STACK_REASON_TEXT.get(stack_reason_code),
        legacy_reason_unspecified=stack_unavailable and stack_reason_code == 0,
    )
    result['identity_source'] = ('unavailable' if result['flags'] & 32 else
        'cached-last-observed' if result['flags'] & 2048 else 'captured')
    return result

def crash(data):
    require(len(data) == CRASH_BYTES, 'crash length')
    require(data[:8] == b'ELCRSH01' and word(data, 8) == 1, 'unsupported crash version')
    require(word(data, 16) == CRASH_BYTES, 'crash declared length')
    require(zlib.crc32(data[:4092]) == word(data, 4092, 'I'), 'crash checksum')
    require(word(data, 56) <= 8 and word(data, 48) < 2, 'crash capacity')
    require(not any(data[112:512] + data[3712:4092]), 'crash reserved bytes')
    cpus = []
    for i in range(2):
        status, raw = word(data, 96 + i * 8), data[512 + i * 512:1024 + i * 512]
        require(status <= 2, 'cpu capture status')
        if status == 2:
            cpus.append(dict(status='complete', context=context(raw)))
        else:
            require(not any(raw), 'unavailable cpu contains data')
            cpus.append(dict(status=['missing', 'busy'][status]))
    count = word(data, 56)
    require(not any(data[1536 + count * 256:3584]), 'unused crash events contain data')
    return dict(sequence=word(data, 24), boot=word(data, 32), flags=word(data, 40), owner=word(data, 48),
        build=data[64:96].hex(), cpus=cpus, events=[event(data[1536 + i * 256:1792 + i * 256]) for i in range(count)],
        resources_source=('unavailable' if word(data, 40) & 8192 else
            'cached-last-observed' if word(data, 40) & 4096 else 'captured'),
        resources=[word(data, 3584 + i * 8) for i in range(16)])

def serial(data):
    require(len(data) <= 2 * 1024 * 1024, 'serial capacity')
    groups = {}
    for line in data.splitlines():
        if not line.startswith(b'ELDCR01 '):
            continue
        fields = line.split()
        require(len(fields) == 7 and all(len(f) == 16 for f in fields[1:6]), 'serial frame fields')
        try:
            record, index, total, length, checksum = (int(f, 16) for f in fields[1:6])
            payload = bytes.fromhex(fields[6].decode('ascii'))
        except (ValueError, UnicodeError) as exc:
            raise DecodeError('serial hex') from exc
        require(0 < total <= CRASH_BYTES and 0 < length <= 64 and len(payload) == length, 'serial capacity or length')
        require(index < (total + 63) // 64 and length == min(64, total - index * 64), 'serial offset')
        require(zlib.crc32(payload) == checksum, 'serial checksum')
        group = groups.setdefault(record, dict(total=total, chunks={}))
        require(group['total'] == total and index not in group['chunks'], 'interleaved duplicate or inconsistent serial frame')
        group['chunks'][index] = payload
    require(len(groups) == 1, 'serial contains zero or multiple records; select one record before import')
    group = next(iter(groups.values()))
    require(len(group['chunks']) == (group['total'] + 63) // 64, 'serial missing frames')
    return b''.join(group['chunks'][i] for i in range(len(group['chunks'])))

def stream_control(data):
    """Decode only cursor controls emitted by events/trace export.

    ELDS is shared with snapshots and statistics; its magic alone never makes
    an arbitrary diagnostic result a stream frame. Controls carry no boot ID.
    """
    require(len(data) == EVENT_BYTES and data[:8] == b'ELDS0001', 'stream control version or length')
    require(crc32c(data[:252]) == word(data, 252, 'I'), 'stream control checksum')
    kind, cpu, generation, sequence = (word(data, at) for at in (8, 16, 24, 32))
    require(kind in (2, 3, 4), 'unsupported stream control type')
    require(cpu < 2 and generation > 0 and sequence > 0, 'stream control cursor')
    require(not any(data[48 if kind == 2 else 40:252]), 'stream control reserved bytes')
    result = dict(type=kind, status={2: 'gap', 3: 'end', 4: 'scan'}[kind],
        cpu=cpu, generation=generation, next_sequence=sequence)
    if kind == 2:
        missed = word(data, 40)
        require(0 < missed < sequence, 'stream gap range')
        result['missed'] = missed
    return result

def event_stream(data):
    require(len(data) % EVENT_BYTES == 0, 'truncated event stream')
    events, last, gaps, frames, controls = [], {}, [], [], []
    for at in range(0, len(data), EVENT_BYTES):
        raw = data[at:at + EVENT_BYTES]
        if raw[:8] == b'ELDS0001':
            frames.append(dict(kind='control', control_index=len(controls)))
            controls.append(stream_control(raw))
            continue
        item = event(raw)
        key = (item['boot'], item['cpu'], item['generation'])
        if key in last:
            require(item['sequence'] > last[key], 'nonincreasing event sequence')
            if item['sequence'] != last[key] + 1:
                gaps.append(dict(cpu=item['cpu'], generation=item['generation'], after=last[key], before=item['sequence']))
        last[key] = item['sequence']
        frames.append(dict(kind='event', event_index=len(events)))
        events.append(item)
    result = dict(events=events, gaps=gaps, ordering='input order; no inferred global causality')
    if controls:
        # A producer cursor may advance over filtered records. It cannot move
        # backwards or silently cross a clear generation. Since controls lack
        # boot IDs, do not pretend that concatenated boots form one cursor.
        cursors, boots = {}, {}
        for frame in frames:
            is_event = frame['kind'] == 'event'
            item = events[frame['event_index']] if is_event else controls[frame['control_index']]
            cpu, generation = item['cpu'], item['generation']
            require(cpu < 2 and generation > 0, 'mixed stream CPU or generation')
            if is_event:
                sequence = item['sequence']
                require(0 < sequence < 2**64 - 1, 'mixed stream event sequence')
                require(cpu not in boots or boots[cpu] == item['boot'], 'mixed stream boot changed')
                boots[cpu] = item['boot']
                start, next_sequence = sequence, sequence + 1
            else:
                next_sequence = item['next_sequence']
                start = next_sequence - item.get('missed', 0)
            if cpu in cursors:
                previous_generation, previous_sequence = cursors[cpu]
                require(generation == previous_generation, 'mixed stream generation changed')
                require(start >= previous_sequence, 'mixed stream cursor moved backwards')
            cursors[cpu] = (generation, next_sequence)
        result.update(frames=frames, controls=controls,
            control_scope='per-CPU cursor; controls contain no boot identity')
    return result

def normal_log(data):
    require(0 < len(data) <= 128 * 512 and len(data) % 512 == 0, 'normal log ring capacity')
    entries, damaged, empty = [], [], 0
    for slot, start in enumerate(range(0, len(data), 512)):
        sector = data[start:start + 512]
        if not any(sector):
            empty += 1
            continue
        try:
            require(sector[:8] == b'ELDLOG01' and word(sector, 8) == 1, 'unsupported log sector version')
            require(word(sector, 16) > 0 and word(sector, 24) > 0, 'log device identity or sequence absent')
            require(zlib.crc32(sector[:508]) == word(sector, 508, 'I'), 'log sector checksum')
            require(not any(sector[40:64] + sector[320:508]), 'log sector reserved bytes')
            entries.append(dict(slot=slot, identity=word(sector, 16), sequence=word(sector, 24),
                boot=word(sector, 32), event=event(sector[64:320])))
        except DecodeError as exc:
            damaged.append(dict(slot=slot, reason=str(exc)))
    entries.sort(key=lambda item: (item['identity'], item['sequence']))
    gaps = []
    for before, after in zip(entries, entries[1:]):
        if before['identity'] != after['identity']:
            continue
        require(before['sequence'] < after['sequence'], 'duplicate log sequence')
        if after['sequence'] != before['sequence'] + 1:
            gaps.append(dict(identity=after['identity'], after=before['sequence'], before=after['sequence']))
    return dict(entries=entries, damaged=damaged, empty=empty, capacity=len(data) // 512, gaps=gaps,
        ordering='persistent disk sequence per device; not a global event causality order')

def log_disk(data, first=64, capacity=128):
    """Decode the fixed normal-log region with its fail-closed clear ledger.

    Retain the whole bounded disk so JSON re-import preserves both metadata
    copies and hidden physical bytes. A clear is logical, not secure erasure.
    Raw ring-only exports remain available as kind=logs without clear claims.
    """
    require(len(data) <= MAX_INPUT and len(data) % 512 == 0, 'normal log disk capacity or alignment')
    require(type(first) is int and type(capacity) is int and first == 64 and capacity == 128,
        'unsupported normal log disk region')
    start, end = first * 512, (first + capacity) * 512
    require(end <= len(data), 'truncated normal log disk region')
    headers, banks, observed = [], [], None
    maximum = 2**63 - 1
    for bank in range(2):
        raw = data[(2 + bank) * 512:(3 + bank) * 512]
        if not any(raw):
            banks.append(dict(bank=bank, state='empty'))
            continue
        require(raw[:8] == b'ELDCLR01', 'clear ledger magic')
        require(word(raw, 8) == 1, 'unsupported clear ledger version')
        require(zlib.crc32(raw[:508]) == word(raw, 508, 'I'), 'clear ledger checksum')
        identity = (word(raw, 16), word(raw, 24))
        require(all(identity), 'clear ledger identity absent')
        require(observed is None or identity == observed, 'clear ledger identity mismatch')
        observed = identity
        generation, floor, high_water = (word(raw, at) for at in (32, 40, 48))
        require(1 <= generation <= maximum and (generation - 1) % 2 == bank, 'clear ledger bank or generation')
        require(1 <= floor <= high_water + 1 and high_water <= maximum, 'clear ledger sequence bounds')
        require(word(raw, 56) == 0xc1ea17ed5afecafe and not any(raw[64:508]),
            'clear ledger commit or reserved bytes')
        header = dict(bank=bank, state='committed', identity=list(identity),
            generation=generation, floor=floor, high_water=high_water)
        banks.append(header)
        headers.append(header)
    headers.sort(key=lambda header: header['generation'])
    if not headers:
        generation, floor, high_water = 0, 1, 0
    elif len(headers) == 1:
        require(headers[0]['bank'] == 0 and headers[0]['generation'] == 1, 'clear ledger missing older copy')
        generation, floor, high_water = (headers[0][name] for name in ('generation', 'floor', 'high_water'))
    else:
        older, newer = headers
        require(newer['generation'] == older['generation'] + 1 and newer['floor'] >= older['floor']
            and newer['high_water'] >= older['high_water'], 'clear ledger nonmonotonic copies')
        generation, floor, high_water = (newer[name] for name in ('generation', 'floor', 'high_water'))
    parsed = normal_log(data[start:end])
    require(not parsed['damaged'], 'normal log backend quarantined by damaged sector')
    identities = {entry['identity'] for entry in parsed['entries']}
    require(len(identities) <= 1 and (observed is None or not identities or identities == {observed[0]}),
        'normal log disk identity mismatch')
    for entry in parsed['entries']:
        require(entry['sequence'] <= maximum and (entry['sequence'] - 1) % capacity == entry['slot'],
            'normal log disk sequence or slot')
        require(entry['boot'] == entry['event']['boot'], 'normal log disk boot mismatch')
        high_water = max(high_water, entry['sequence'])
    earliest = max(floor, max(1, high_water - capacity + 1))
    parsed['entries'] = [entry for entry in parsed['entries'] if entry['sequence'] >= earliest]
    parsed['gaps'] = [dict(identity=after['identity'], after=before['sequence'], before=after['sequence'])
        for before, after in zip(parsed['entries'], parsed['entries'][1:])
        if after['sequence'] != before['sequence'] + 1]
    parsed.update(floor=floor, high_water=high_water, earliest=earliest, latest=high_water,
        clear_generation=generation, availability='ready', clear_is_secure_erasure=False,
        ledger=dict(status='committed' if headers else 'legacy-empty', banks=banks,
            identity=list(observed) if observed is not None else None))
    return dict(schema=SCHEMA, kind='log-disk', region=dict(first=first, capacity=capacity),
        bytes=len(data), sha256=hashlib.sha256(data).hexdigest(), raw_hex=data.hex(), decoded=parsed)

def recover_disk(data, first=16, identity=None):
    """Read a saved exclusive VM diagnostic disk without modifying it.

    The returned selection distinguishes damaged/unsupported/incomplete banks.
    This is an offline observer; only the guest's confirmed flush path proves
    Persisted. A host image extraction does not prove physical power-loss safety.
    """
    require(isinstance(first, int) and 0 <= first <= len(data) // 512 - 18, 'disk region bounds')
    banks, candidates = [], []
    for bank in range(2):
        start = (first + bank * 9) * 512
        header = data[start:start + 512]
        if not any(header):
            banks.append(dict(bank=bank, state='empty'))
            continue
        try:
            require(header[:8] == b'ELCDSK01' and word(header, 8) == 1, 'unsupported disk version')
            observed = (word(header, 40), word(header, 48))
            require(all(observed), 'device identity absent')
            require(identity is None or observed == tuple(identity), 'device identity mismatch')
            require(word(header, 16) == CRASH_BYTES and word(header, 24) > 0, 'disk length or sequence')
            require(word(header, 64) == 0xc01117ed5afecafe, 'disk uncommitted marker')
            require(zlib.crc32(header[:508]) == word(header, 508, 'I'), 'disk header checksum')
            require(not any(header[72:508]), 'disk header reserved bytes')
            raw = data[start + 512:start + 512 + CRASH_BYTES]
            require(zlib.crc32(raw) == word(header, 56), 'disk payload checksum')
            record = crash(raw)
            require(record['sequence'] == word(header, 24) and record['boot'] == word(header, 32), 'disk record generation')
            banks.append(dict(bank=bank, state='committed', sequence=record['sequence'], boot=record['boot'], identity=list(observed)))
            candidates.append((record['sequence'], bank, raw))
        except DecodeError as exc:
            banks.append(dict(bank=bank, state='damaged', reason=str(exc)))
    if not candidates:
        return dict(status='empty' if all(b['state'] == 'empty' for b in banks) else 'damaged', banks=banks, selected=None)
    require(len(candidates) != 2 or candidates[0][0] != candidates[1][0], 'ambiguous duplicate committed generation')
    _, selected, raw = max(candidates)
    return dict(status='recovered', banks=banks, selected=selected,
        degraded=any(b['state'] == 'damaged' for b in banks), capsule=decode(raw, 'crash'))

def decode(data, kind='auto'):
    require(len(data) <= MAX_INPUT, 'input capacity')
    if kind == 'log-disk':
        return log_disk(data)
    if kind == 'auto':
        kind = 'crash' if data[:8] == b'ELCRSH01' else 'events' if data[:4] == b'ELDE' or data[:8] == b'ELDS0001' else 'logs' if data[:8] == b'ELDLOG01' else 'serial' if b'ELDCR01 ' in data else 'unknown'
    if kind == 'serial':
        return decode(serial(data), 'crash')
    parsed = crash(data) if kind == 'crash' else event_stream(data) if kind == 'events' else normal_log(data) if kind == 'logs' else None
    require(parsed is not None, 'unrecognized diagnostic input')
    return dict(schema=SCHEMA, kind=kind, bytes=len(data), sha256=hashlib.sha256(data).hexdigest(), raw_hex=data.hex(), decoded=parsed)

def import_json(value):
    require(isinstance(value, dict) and value.get('schema') == SCHEMA, 'unsupported export schema')
    raw = value.get('raw_hex')
    require(isinstance(raw, str) and len(raw) <= MAX_INPUT * 2, 'export raw capacity')
    try:
        data = bytes.fromhex(raw)
    except ValueError as exc:
        raise DecodeError('export raw hex') from exc
    if value.get('kind') == 'log-disk':
        region = value.get('region')
        require(isinstance(region, dict) and set(region) == {'first', 'capacity'}, 'export log region')
        expected = log_disk(data, region['first'], region['capacity'])
    else:
        expected = decode(data, value.get('kind'))
    require(expected == value, 'export semantics or checksum changed')
    return data

def elf_symbols(data):
    require(len(data) >= 64 and data[:6] == b'\x7fELF\x02\x01', 'only ELF64 little endian symbols supported')
    require(word(data, 18, 'H') == 62, 'ELF machine mismatch')
    at, size, count = word(data, 40), word(data, 58, 'H'), word(data, 60, 'H')
    require(size == 64 and 0 < count <= 65535 and at <= len(data) and count * size <= len(data) - at, 'ELF section table bounds')
    sections = [struct.unpack_from('<IIQQQQIIQQ', data, at + i * size) for i in range(count)]
    result = []
    for section in sections:
        _, kind, _, _, offset, length, link, _, _, entry = section
        if kind != 2:
            continue
        require(entry == 24 and length % 24 == 0 and offset <= len(data) and length <= len(data) - offset and link < count, 'ELF symbol table bounds')
        strings = sections[link]
        require(strings[1] == 3 and strings[4] <= len(data) and strings[5] <= len(data) - strings[4], 'ELF strings bounds')
        table = data[strings[4]:strings[4] + strings[5]]
        for cursor in range(offset, offset + length, 24):
            name, info, _, index, address, extent = struct.unpack_from('<IBBHQQ', data, cursor)
            if info & 15 != 2 or index == 0 or extent == 0:
                continue
            require(name < len(table), 'ELF symbol string offset')
            end = table.find(b'\0', name)
            require(end != -1, 'ELF unterminated symbol')
            result.append((address, extent, table[name:end].decode('utf-8', errors='backslashreplace')))
    require(result, 'ELF has no usable bounded function symbols')
    return sorted(result)

def symbolize(report, manifest, elf, image_name):
    require(manifest.get('schema') == 'elara.diagnostics.symbols.v1', 'symbol manifest version')
    images = manifest.get('images')
    require(isinstance(images, list) and len(images) <= 64, 'symbol manifest capacity')
    selected = [image for image in images if image.get('name') == image_name]
    require(len(selected) == 1, 'symbol image missing or ambiguous')
    image = selected[0]
    require(hashlib.sha256(elf).hexdigest() == image.get('sha256'), 'ELF identity mismatch')
    build = manifest.get('build')
    require(isinstance(build, str) and len(build) == 64 and build != '0' * 64, 'invalid symbol build identity')
    records = report['decoded']['events'] if report['kind'] == 'events' else [entry['event'] for entry in report['decoded']['entries']] if report['kind'] in ('logs', 'log-disk') else [report['decoded']]
    require(all(record['build'] == build for record in records), 'record build identity mismatch')
    bias = image.get('load_bias', 0)
    require(isinstance(bias, int) and 0 <= bias < 2**64, 'symbol load bias')
    symbols = elf_symbols(elf)
    addresses = []
    if report['kind'] == 'crash':
        for cpu in report['decoded']['cpus']:
            if cpu['status'] == 'complete':
                ctx = cpu['context']
                has_rip = bool(ctx['register_mask'] & (1 << 17))
                has_stack = bool(ctx['stack_len'] and ctx['stack_status'] in (1, 2)
                    and not ctx['flags'] & 2)
                if has_rip or has_stack:
                    require(ctx['build'] == build and not ctx['flags'] & 128,
                        'CPU context build identity mismatch or unavailable')
                if has_rip:
                    addresses.append(dict(cpu=ctx['cpu'], address=ctx['registers'][17], origin='saved RIP'))
                for address in ctx['stack'][:ctx['stack_len']] if has_stack else []:
                    addresses.append(dict(cpu=ctx['cpu'], address=address, origin='validated stack'))
    else:
        for item in records:
            if item['kind'] == 13:
                addresses.append(dict(cpu=item['cpu'], address=item['values'][0], origin='timer sample'))
    for item in addresses:
        address = item['address'] - bias
        matched = [(start, extent, name) for start, extent, name in symbols if start <= address < start + extent]
        item.update(status='resolved' if matched else 'outside known function bounds')
        if matched:
            start, _, name = matched[-1]
            item.update(symbol=name, offset=address - start)
    return dict(image=image_name, elf_sha256=image['sha256'], build=build, load_bias=bias, addresses=addresses)

def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('input', type=Path)
    parser.add_argument('--kind', choices=['auto', 'events', 'crash', 'serial', 'logs', 'log-disk'], default='auto')
    parser.add_argument('--output', type=Path)
    parser.add_argument('--import-json', action='store_true')
    parser.add_argument('--symbols', type=Path)
    parser.add_argument('--elf', type=Path)
    parser.add_argument('--image', default='kernel')
    parser.add_argument('--disk-sector', type=int, help='read two crash banks at this sector of an exclusive VM disk')
    parser.add_argument('--log-sector', type=int, help='read the circular normal log region at this VM disk sector')
    parser.add_argument('--log-capacity', type=int, default=128)
    args = parser.parse_args(argv)
    try:
        data = read_bounded(args.input, MAX_INPUT * 3 if args.import_json else MAX_INPUT)
        if args.import_json:
            raw = import_json(json.loads(data))
            require(args.output is not None, '--import-json requires an explicit output')
            args.output.write_bytes(raw)
            require(read_bounded(args.output) == raw, 'binary reimport roundtrip')
            print('DIAGNOSTICS_IMPORT_OK bytes=' + str(len(raw)))
            return 0
        disk = recover_disk(data, args.disk_sector) if args.disk_sector is not None else None
        if disk is not None:
            require(disk['status'] == 'recovered', 'disk recovery ' + disk['status'] + ': ' + json.dumps(disk['banks']))
            report = disk['capsule']
            print('DIAGNOSTICS_DISK_RECOVERY ' + json.dumps({k: v for k, v in disk.items() if k != 'capsule'}), file=sys.stderr)
        else:
            report = log_disk(data, args.log_sector, args.log_capacity) if args.log_sector is not None else decode(data, args.kind)
        require(import_json(json.loads(json.dumps(report))) == bytes.fromhex(report['raw_hex']), 'JSON roundtrip')
        if args.symbols or args.elf:
            require(args.symbols is not None and args.elf is not None, 'both explicit manifest and ELF required')
            symbols = symbolize(report, json.loads(read_bounded(args.symbols, 65536)), read_bounded(args.elf), args.image)
        else:
            symbols = None
        output = json.dumps(report, ensure_ascii=True, indent=2) + '\n'
        if args.output:
            args.output.write_text(output, encoding='utf-8')
            require(import_json(json.loads(read_bounded(args.output, MAX_INPUT * 3))) == bytes.fromhex(report['raw_hex']), 'export reread roundtrip')
            print('DIAGNOSTICS_EXPORT_OK kind=' + report['kind'] + ' bytes=' + str(report['bytes']))
        else:
            print(output, end='')
        if symbols is not None:
            print(json.dumps(dict(symbolization=symbols), ensure_ascii=True))
        return 0
    except (DecodeError, OSError, ValueError, struct.error) as exc:
        print('DIAGNOSTICS_DECODE_ERROR ' + str(exc), file=sys.stderr)
        return 2

if __name__ == '__main__':
    raise SystemExit(main())
