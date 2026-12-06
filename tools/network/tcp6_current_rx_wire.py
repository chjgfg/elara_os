"""Current TCP6 RX oracle; historical established-v1 remains unchanged.

The original 256/15-byte application and data/ACK Waits remain the base profile.
Current FIN and half-close admissions use original Pool state and full Runtime
owner witnesses. Saved UART is never projected or rewritten by wire().
"""
from __future__ import annotations

import re
import struct

import tcp6_finwait_wire as core

WIRE_SEMANTICS = 'phase_exact_v2'
MARKER = 'TCP6_RX_SEMANTICS ' + WIRE_SEMANTICS
require = core.n.require
TX, RX, RECORD = core.TX, core.RX, core.RECORD
CHARGE, POLL = core.CHARGE, core.POLL


def wire(out):
    """Validate full original UART with an explicit current-base contract."""
    require([line for line in out.splitlines()
             if line.startswith('TCP6_RX_SEMANTICS')] == [MARKER],
            'TCP6 current RX exact unique semantics marker')
    require(core.profile_of(out) == 'established'
            and not any(line.startswith(('RING3_TCP6_FIN_DIRECTION',
                                         'RING3_TCP6_HALF_DIRECTION'))
                        for line in out.splitlines()),
            'TCP6 current RX original established application profile')
    return core.wire(out)


def _fields(match, changes):
    line = match[0]
    for group, replacement in sorted(changes.items(), reverse=True):
        start, end = match.start(group)-match.start(), match.end(group)-match.start()
        line = line[:start]+str(replacement)+line[end:]
    return line


def _spans(out, changes):
    """Apply independent control mutations without offset drift."""
    previous = len(out)+1
    for match, replacements in sorted(changes, key=lambda item: item[0].start(),
                                      reverse=True):
        require(match.end() <= previous, 'TCP6 current control spans cannot overlap')
        out = out[:match.start()]+_fields(match, replacements)+out[match.end():]
        previous = match.start()
    return out


def _wrong_flags(raw):
    """Set an NS/reserved bit and recompute the real IPv6 TCP checksum."""
    require(len(raw) >= 74 and raw[20] == 6 and raw[66] & 15 == 0,
            'TCP6 current flag control exact original plain TCP header')
    changed = bytearray(raw)
    changed[66] |= 1
    changed[70:72] = bytes(2)
    pseudo = (changed[22:54]+struct.pack('!I', len(changed)-54)
              +bytes([0, 0, 0, 6])+changed[54:])
    changed[70:72] = struct.pack('!H', core.n.checksum(pseudo))
    return bytes(changed)


def _base_cases(out):
    """Retain every original base control and its designated rejection."""
    cases = []
    match = next(m for m in re.finditer(RX, out, re.M)
                 if bytes.fromhex(m[2])[20] == 6 and len(bytes.fromhex(m[2])) > 74)
    raw = bytes.fromhex(match[2])
    broken = bytearray(raw)
    broken[-1] ^= 1
    cases.append(('checksum', out.replace(raw.hex(), broken.hex()),
                  'TCP6 independent pseudo-header checksum'))
    record = next(re.finditer(RECORD, out, re.M))
    changed = _spans(out, [(record, {3: int(record[3])+1})])
    cases.append(('charge', changed, 'exact entire actual TCP6 frame charge'))
    wait = re.search(r'^TCP6_RX_WAIT kind=ack .+\n', out, re.M)
    require(wait, 'actual ACK budget Wait exists for oracle control')
    cases.append(('ack-wait', out[:wait.start()]+out[wait.end():],
                  'TCP6 one real same-frame Wait/Retry ack'))
    inherited = next(m for m in re.finditer(RECORD, out, re.M)
                     if m[5] == 'inherited')
    changed = _spans(out, [(inherited, {6: inherited[7]})])
    cases.append(('inherited-reader', changed,
                  'TCP6 exact eligible reader and data/ACK class'))
    records = list(re.finditer(RECORD, out, re.M))
    used = {int(match[group]) for match in records for group in [6, 7, 8]}
    forged = str(next(task for task in range(16) if task not in used))
    changed = _spans(out, [(inherited, {6: forged, 8: forged})])
    cases.append(('paired-reader-forgery', changed,
                  'TCP6 RX creator and reader equal prior independently witnessed TX identities'))
    control = next(match for match in records if match[5] == 'control')
    changed = _spans(out, [(control, {6: forged})])
    cases.append(('wrong-original-worker', changed,
                  'TCP6 handshake close and ND use the exact opposite original worker'))
    ack = next(match for match in records
               if match[4] == 'ack' and match[5] != 'control')
    _, creators = core.tx_identities(out)
    changed = _spans(out, [(ack, {4: 'control', 5: 'control',
                                   6: creators[1-int(ack[1])][2]})])
    result = re.search(r'^TCP6_RX_RESULT (.+)$', changed, re.M)
    require(result, 'actual TCP6 counters exist for ACK reclassification control')
    counters = {key: int(value) for key, value in
                re.findall(r'(\w+)=(\d+)', result[1])}
    for prefix in ['ack', ack[5]]:
        counters[prefix+'_frames'] -= 1
        counters[prefix+'_bytes'] -= int(ack[2])
    counters['control_bytes'] += int(ack[2])
    changed = (changed[:result.start(1)]
               +' '.join(key+'='+str(value) for key, value in counters.items())
               +changed[result.end(1):])
    cases.append(('established-ack-reclassified', changed,
                  'TCP6 every raw polled Established data and pure ACK uses its actual reader'))
    charge = next(re.finditer(CHARGE, out, re.M))
    changed = _spans(out, [(charge, {4: int(charge[4])+1})])
    cases.append(('tx-charge', changed,
                  'TCP6 exact ordered TX charge, interface and bytes'))
    changed = _spans(out, [(charge, {3: forged})])
    cases.append(('tx-full-owner', changed,
                  'TCP6 TX printed task equals full original IoOwner'))
    poll = next(re.finditer(POLL, out, re.M))
    changed = _spans(out, [(poll, {3: int(poll[3])+1})])
    cases.append(('poll-raw-stage', changed,
                  'TCP6 actual poll phase equals independently consumed raw queue'))
    return cases


def _phase_cases(out):
    """Mutate real first-FIN/FW1-ACK evidence only when that phase exists."""
    admissions = core.actual_admissions(out)
    packets = list(re.finditer(RX, out, re.M))
    _, creators = core.tx_identities(out)
    cases = []
    targets = {}
    for packet in packets:
        witness = admissions[packet.start()]
        decoded = core.tcp_frame(bytes.fromhex(packet[2]))
        if decoded is None:
            continue
        if (witness['state'] == 'Established' and decoded['flags'] == 0x11
                and decoded['payload'] == 0):
            targets.setdefault('first-fin', (packet, witness))
        if (witness['state'] == 'FinWait1' and decoded['flags'] == 0x10
                and decoded['payload'] == 0):
            targets.setdefault('finwait1-ack', (packet, witness))
    for name, (packet, witness) in targets.items():
        primary = witness['match']
        half, pre = witness['half_match'], witness['phase_match']
        require(half is not None and pre is not None,
                'TCP6 current selected phase retains actual Complete and Pool state')
        previous = max((p.end() for p in packets if p.end() < half.start()),
                       default=-1)
        phases = [m for m in re.finditer(core.HALF_PHASE, out, re.M)
                  if previous < m.start() < half.start()]
        waits = [m for m in re.finditer(core.HALF_WAIT, out, re.M)
                 if previous < m.start() < half.start()]
        changed = _spans(out, [(half, {3: 'CloseWait'}),
                              *[(m, {3: 'CloseWait'}) for m in [*phases, *waits]]])
        cases.append((name+'-phase', changed,
                      'TCP6 pre-ingest actual Pool state equals independent raw FIFO phase'))
        pid, namespace, slot, generation = creators[1-int(packet[1])]
        changed = _spans(out, [
            (primary, {5: slot, 6: pid, 7: namespace, 8: slot, 9: generation}),
            (half, {7: slot, 8: pid, 9: namespace, 10: slot, 11: generation})])
        cases.append((name+'-actual-owner-worker', changed,
                      'TCP6 FIN actual Complete owner equals independently witnessed full owner'))
        changed = _spans(out, [(primary, {9: int(primary[9])+1}),
                              (half, {11: int(half[11])+1})])
        cases.append((name+'-actual-owner-generation', changed,
                      'TCP6 FIN actual Complete owner equals independently witnessed full owner'))
        changed = _spans(out, [(m, {6: re.sub(
            r'generation: (\d+)', lambda found: 'generation: '+str(int(found[1])+1),
            m[6])}) for m in phases])
        cases.append((name+'-phase-reader-generation', changed,
                      'TCP6 pre-ingest readable owner equals prior original TX identity'))
        cases.append((name+'-missing-complete',
                      out[:primary.start()]+out[primary.end():],
                      'TCP6 FIN exactly one real Complete witness for each successful RX'))
        cases.append((name+'-duplicate-complete',
                      out[:primary.start()]+primary[0]+'\n'+out[primary.start():],
                      'TCP6 FIN exactly one real Complete witness for each successful RX'))
        raw = bytes.fromhex(packet[2])
        changed_raw = _wrong_flags(raw)
        require(changed_raw != raw, 'TCP6 current phase flags mutation changes wire')
        changed = out.replace(raw.hex(), changed_raw.hex())
        reason = ('TCP6 FIN exact empty FIN ACK control bits' if name == 'first-fin'
                  else 'TCP6 exact eligible reader and data/ACK class')
        cases.append((name+'-checksum-valid-wrong-flags', changed, reason))
    return cases


def controls(out):
    """Reject base and observed-phase mutations at their exact own gates."""
    wire(out)
    cases = _base_cases(out)+_phase_cases(out)
    cases += [
        ('missing-semantics', out.replace(MARKER, '', 1),
         'TCP6 current RX exact unique semantics marker'),
        ('duplicate-semantics', out+'\n'+MARKER+'\n',
         'TCP6 current RX exact unique semantics marker'),
        ('wrong-semantics', out.replace(MARKER, 'TCP6_RX_SEMANTICS established_v1', 1),
         'TCP6 current RX exact unique semantics marker'),
    ]
    results = []
    for name, changed, reason in cases:
        require(changed != out, 'wire control actually changes '+name)
        try:
            wire(changed)
        except AssertionError as error:
            require(str(error) == reason,
                    'designated oracle rejection '+name+': '+str(error))
            results.append(dict(name=name, rejected=reason))
        else:
            raise AssertionError('wire oracle accepted '+name)
    return results + core.publication_controls(out)
