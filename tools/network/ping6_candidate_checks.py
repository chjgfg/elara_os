"""Pure candidate-unit controls. Modeled observers never constitute guest evidence."""
import struct
import copy
import ping6_fixture as f
import ping6_wire as w


def request(identifier=127):
    body = bytearray(bytes((128, 0, 0, 0)) + struct.pack('!HH', identifier, 1) + f.PAYLOAD)
    body[2:4] = f.checksum(f.pseudo(f.LOCAL, f.TARGET, body)).to_bytes(2, 'big')
    return f.frame(f.LOCAL, f.TARGET, bytes(body), source_mac=f.MAC, target_mac=f.PEER)


def ns(*, dad):
    subject, source = (f.LOCAL, bytes(16)) if dad else (f.TARGET, f.LOCAL)
    target = bytes.fromhex('ff0200000000000000000001ff') + subject[-3:]
    body = bytearray(bytes((135, 0, 0, 0)) + bytes(4) + subject + (b'' if dad else bytes((1, 1)) + f.MAC))
    body[2:4] = f.checksum(f.pseudo(source, target, body)).to_bytes(2, 'big')
    return f.frame(source, target, body, source_mac=f.MAC,
        target_mac=bytes.fromhex('3333ff') + subject[-3:], hop=255)


def dns_frame(body):
    """Modeled UDP wire builder; not a VM observation or production encoder."""
    raw = bytearray(f.transport.original.udp(f.ADDRESS4, f.DNS4, 53000, 53, body, f.PEER))
    raw[6:12] = f.MAC
    raw[20:22] = bytes.fromhex('4000')
    raw[24:26] = bytes(2)
    raw[24:26] = f.checksum(raw[14:34]).to_bytes(2, 'big')
    return bytes(raw)


def dns_queries(identifier=0x1234):
    """Exact default query and checksum-valid one-field protocol controls."""
    query = identifier.to_bytes(2, 'big') + bytes.fromhex('01000001000000000001') + f.QUESTION + bytes.fromhex('00002904d0000000000000')
    controls = [('plain-downgrade', identifier.to_bytes(2, 'big') + bytes.fromhex('01000001000000000000') + f.QUESTION)]
    for name, offset, value in (('OPT-type', 33, 40), ('UDP-payload', 35, 209),
                                ('version', 37, 1), ('DO-bit', 38, 128), ('RDLENGTH', 41, 1)):
        changed = bytearray(query)
        changed[offset] = value
        assert changed != query
        controls.append((name, bytes(changed)))
    changed = bytearray(query)
    changed[10:12] = bytes(2)
    controls.append(('ARCOUNT', bytes(changed)))
    changed = bytearray(query)
    changed[34:36] = bytes.fromhex('0200')
    controls.append(('UDP-payload-512', bytes(changed)))
    changed = bytearray(query)
    changed[13] ^= 1
    controls.append(('question', bytes(changed)))
    changed = bytearray(query)
    changed[10:12] = bytes.fromhex('0002')
    controls.append(('duplicate-OPT', bytes(changed) + query[31:]))
    controls.append(('trailing-byte', query + bytes(1)))
    return query, controls


def fixture_controls():
    original = request()
    assert len(original) == 80 and f.parse_request(original) == (127, 1)
    assert f.neighbor(ns(dad=True)) == ('dad', None)
    kind, advertisement = f.neighbor(ns(dad=False))
    assert kind == 'ns' and len(advertisement) == 86
    good = f.reply(original, 'allowed')
    wrong = f.reply(original, 'valid-checksum-wrong-payload')
    assert good[58:62] == wrong[58:62] == original[58:62]
    assert sum(a != b for a, b in zip(good[62:], wrong[62:])) == 1
    assert f.checksum(f.pseudo(f.TARGET, f.LOCAL, good[54:])) == 0
    assert f.checksum(f.pseudo(f.TARGET, f.LOCAL, wrong[54:])) == 0
    assert f.reply(original, 'ND-ok-drop-Echo-Reply') is None
    cases = [('short', original[:-1], 'ping6-fixture-ethernet'),
        ('checksum', original[:56] + bytes((original[56] ^ 1,)) + original[57:], 'ping6-fixture-icmp-checksum')]
    for name, offset in (('identifier', 58), ('sequence', 60), ('payload', 79)):
        changed = bytearray(original)
        if name == 'identifier':
            changed[offset:offset + 2] = bytes(2)
        else:
            changed[offset] ^= 1
        changed[56:58] = bytes(2)
        changed[56:58] = f.checksum(f.pseudo(f.LOCAL, f.TARGET, changed[54:])).to_bytes(2, 'big')
        cases.append((name, bytes(changed), 'ping6-fixture-exact-command-payload'))
    result = []
    for name, changed, gate in cases:
        try:
            f.parse_request(changed)
        except AssertionError as error:
            assert str(error) == gate, (name, error)
            result.append(dict(name=name, gate=gate))
        else:
            raise AssertionError('fixture accepted ' + name)
    try:
        f.reply(original, 'no-echo6-grant')
    except AssertionError as error:
        assert str(error) == 'ping6-fixture-denied-no-request'
        result.append(dict(name='denied-Echo', gate=str(error)))
    else:
        raise AssertionError('denied profile accepted Echo')
    query, invalid = dns_queries()
    valid = dns_frame(query)
    kind, response = f.baseline(valid)
    assert kind == 'dns' and len(valid) == 84 and len(response) == 89
    assert response[42:44] == query[:2] and response[44:54] == bytes.fromhex('81800001000100000000')
    for name, body in invalid:
        try:
            f.baseline(dns_frame(body))
        except AssertionError as error:
            assert str(error) == 'ping6-fixture-baseline-exact-EDNS-A-query', (name, error)
            result.append(dict(name='EDNS-' + name, gate=str(error)))
        else:
            raise AssertionError('fixture accepted EDNS control ' + name)
    return result


def owner(pid, slot):
    return 'IoOwner { pid: Pid(' + str(pid) + '), task: TaskKey { namespace: 1, slot: ' + str(slot) + ', generation: 1 } }'


def modeled_observers(mode, *, prompted=True):
    """Construct test vectors for validator tests; not a VM observation producer."""
    lines, events = [], []

    def packet(direction, frame):
        lines.append('EXTERNAL_NIC_' + direction + ' hex=' + frame.hex())
        events.append(dict(ordinal=len(events), elapsed_ns=len(events), direction=direction, hex=frame.hex()))

    grant = 'PING6_GRANT echo6=denied inherited=true' if mode == 'no-echo6-grant' else (
        'PING6_GRANT peer=2001:db8::2 prefix=128 read=true write=true initial=true inherited=true')
    lines.extend([grant, 'PING6_DAD state=ProbeQueued now_ms=0'])
    packet('TX', ns(dad=True))
    lines.extend(['PING6_DAD state=Waiting { until: 1100 } now_ms=100', 'PING6_DAD state=Preferred now_ms=1100'])
    if mode != 'no-echo6-grant':
        solicitation = ns(dad=False)
        packet('TX', solicitation)
        packet('RX', f.neighbor(solicitation)[1])
    for name in ('COUNT', 'ADDRESS'):
        lines.extend(['PING6_REJECT_' + name + '_BEGIN', 'ping6: usage: /bin/ping6 -c 1 IPv6_LITERAL',
            '2', 'PING6_REJECT_' + name + '_END'])
    count = 4 if mode == 'allowed' else 1
    if mode == 'no-echo6-grant':
        lines.extend(['PING6_DAD_WAIT_BEGIN', 'JOB_WAIT_READY', '0', 'PING6_DAD_WAIT_END'])
    worker = owner(10, 0)
    for index in range(count):
        lines.append('PING6_COMMAND_' + str(index) + '_BEGIN')
        reader, obj, ident = owner(20 + index, 2 + index), 100 + index, 127 + index
        if mode != 'no-echo6-grant':
            sent = request(ident)
            packet('TX', sent)
            lines.append('PING6_TX bytes=80 object=' + str(obj) + ' owner=' + reader + ' worker=' + worker)
            response = f.reply(sent, mode)
            if response is not None:
                packet('RX', response)
                lines.append('PING6_RX bytes=80 owner=' + reader + ' worker=' + worker
                    + ' attr=Echo6 { object: ' + str(obj) + ', binding: Example, peer: Example, identifier: '
                    + str(ident) + ', sequence: 1, owner: ' + reader + ', inherited: false } result=Processed { charged: 80, result: Ok(()) }')
        if mode == 'allowed':
            lines.extend(['PING6 ' + w.LITERALS[index] + ' (' + w.CANONICAL + ')',
                '18 bytes from ' + w.CANONICAL + ': icmp_seq=1 elapsed_ticks=1',
                '1 packets transmitted, 1 received', '0'])
        elif mode == 'no-echo6-grant':
            lines.extend(['ping6: ICMPv6 capability denied or unavailable', '1'])
        elif mode == 'ND-ok-drop-Echo-Reply':
            lines.extend(['ping6: timeout', '28'])
        else:
            lines.extend(['ping6: Echo payload mismatch', '1'])
        lines.append('PING6_COMMAND_' + str(index) + '_END')
    arp = bytes((255,)) * 6 + f.MAC + bytes.fromhex('08060001080006040001') + f.MAC + f.ADDRESS4 + bytes(6) + f.DNS4 + bytes(18)
    for index in range(4):
        lines.append('PING6_BASELINE_DNS_' + str(index) + '_BEGIN')
        if index == 0:
            packet('TX', arp)
            packet('RX', f.baseline(arp)[1])
        query, _ = dns_queries(0x1234 + index)
        dns = dns_frame(query)
        packet('TX', bytes(dns))
        packet('RX', f.baseline(bytes(dns))[1])
        lines.extend(['10.0.2.80 www.baidu.com', '0', 'PING6_BASELINE_DNS_' + str(index) + '_END'])
    requests = 0 if mode == 'no-echo6-grant' else count
    replies = 0 if mode in ('no-echo6-grant', 'ND-ok-drop-Echo-Reply') else count
    lines.append('PING6_PROBE_DONE requests=' + str(requests) + ' replies=' + str(replies) + ' original_runtime=true')
    if prompted:
        lines = [part for line in lines for part in (["shell>", line, "shell>"] if line.isdecimal() else [line])]
    return '\n'.join(lines) + '\n', events


def native_stage_controls():
    """Pure small models for historical identity versus fresh native products."""
    from unittest.mock import patch
    import ping6_mainline as formal

    directory = formal.ROOT / 'target/network-guest-build-cache/native'
    history = dict(path=formal.EXECUTION_DELIVERY, bytes=1, sha256='a' * 64)
    baseline = dict(commit=formal.EXECUTION_COMMIT, echo6_commit=formal.ECHO6_COMMIT,
        execution_delivery=history, receipt='docs/model-identity-only.json',
        sha256='b' * 64, identities=['modeled-only-not-native-evidence'])
    current = dict(schema=formal.SCHEMA + '.freeze', baseline=copy.deepcopy(baseline),
        execution_delivery=copy.deepcopy(history))
    value = dict(schema='elara.ping6-command-native.v1', baseline=copy.deepcopy(baseline),
        retained=dict(SDK={}), ping6={})
    saved = copy.deepcopy(value)
    captured = []
    def observe(projected, target, label):
        captured.append((copy.deepcopy(projected), target, label))
    with patch.object(formal.prior, 'stage_owned', observe):
        formal.native_stage_owned(value, current, directory)
    expected = copy.deepcopy(value)
    expected['baseline'].pop('execution_delivery')
    assert captured == [(expected, directory, 'ping6-native')]
    assert value == saved and current['baseline'] == baseline
    formal.native_stage_owned(value, current, directory)
    gate = 'ping6-native-exact-identity-metadata-before-fresh-closure'
    closure = 'echo6-fresh-stage-evidence-closure:ping6-native'
    rejected = []
    def reject(name, action, expected_gate):
        try:
            action()
        except AssertionError as error:
            assert str(error) == expected_gate, (name, str(error), expected_gate)
            rejected.append(dict(name=name, gate=expected_gate))
        else:
            raise AssertionError('native scope accepted ' + name)
    reject('unprojected-history-ref-rejected-by-original-closure',
        lambda: formal.prior.stage_owned(value, directory, 'ping6-native'), closure)
    for name, keys in (('history-in-retained', ('retained',)),
                       ('history-in-SDK', ('retained', 'SDK')),
                       ('history-in-ping6', ('ping6',))):
        changed = copy.deepcopy(value); target = changed
        for key in keys:
            target = target[key]
        target['history_probe'] = copy.deepcopy(history)
        reject(name, lambda changed=changed: formal.native_stage_owned(changed, current, directory), closure)
    for name, change in (
        ('wrong-baseline', lambda v, c: v['baseline'].update(commit='0' * 40)),
        ('extra-baseline-history', lambda v, c: v['baseline'].update(history_probe=copy.deepcopy(history))),
        ('missing-baseline', lambda v, c: v.pop('baseline')),
        ('missing-history', lambda v, c: v['baseline'].pop('execution_delivery')),
        ('history-path-changed', lambda v, c: v['baseline']['execution_delivery'].update(path='target/other/delivery.json')),
        ('history-hash-changed', lambda v, c: v['baseline']['execution_delivery'].update(sha256='0' * 64)),
        ('history-size-changed', lambda v, c: v['baseline']['execution_delivery'].update(bytes=2)),
        ('frozen-history-reference-changed', lambda v, c: c['execution_delivery'].update(sha256='0' * 64)),
        ('legacy-native-schema', lambda v, c: v.update(schema='elara.echo6-reader-rx-native.v1')),
        ('legacy-freeze-schema', lambda v, c: c.update(schema='elara.echo6-reader-rx-mainline.v1.freeze'))):
        changed, freeze = copy.deepcopy(value), copy.deepcopy(current)
        change(changed, freeze)
        reject(name, lambda changed=changed, freeze=freeze: formal.native_stage_owned(changed, freeze, directory), gate)
    changed, freeze = copy.deepcopy(value), copy.deepcopy(current)
    for ref in (changed['baseline']['execution_delivery'], freeze['baseline']['execution_delivery'], freeze['execution_delivery']):
        ref['path'] = 'target/other/delivery.json'
    reject('self-consistent-alternative-history-path',
        lambda: formal.native_stage_owned(changed, freeze, directory), gate)
    assert value == saved and current['baseline'] == baseline
    return dict(evidence_grade='modeled_identity_and_real_original_scope_gate_not_formal_acceptance',
        only_outer_execution_delivery_projected=True, exact_projection_and_no_mutation=True,
        original_stage_gate_positive=True, necessary_rejections=rejected,
        Windows_network_configuration_changes=0, fresh_builds=0, fresh_VM_boots=0)


def self_test():
    result = dict(evidence_grade='pure_candidate_unit_tests_not_guest_acceptance',
        fixture_controls=fixture_controls(), modes=[])
    for mode in f.MODES:
        raw, events = modeled_observers(mode)
        compact, compact_events = modeled_observers(mode, prompted=False)
        assert compact_events == events and w.verify(compact, compact_events, mode) == w.verify(raw, events, mode)
        assert w.controls(compact, compact_events, mode) == w.controls(raw, events, mode)
        result['modes'].append(dict(mode=mode, modeled_positive=w.verify(raw, events, mode),
            rejected_controls=w.controls(raw, events, mode)))
    rejected = []

    def reject(name, raw, events, mode, gate):
        try:
            w.verify(raw, events, mode)
        except AssertionError as error:
            assert str(error) == gate, (name, str(error), gate)
            rejected.append(dict(name=name, gate=gate))
        else:
            raise AssertionError('validator accepted ' + name)

    for mode, status in (('no-echo6-grant', 1), ('ND-ok-drop-Echo-Reply', 28), ('valid-checksum-wrong-payload', 1)):
        raw, events = modeled_observers(mode)
        reject('error-status-cannot-promote:' + mode, w.status_control(raw, 'COMMAND_0', status, 0), events, mode,
            'ping6-wire-exact-command-status')
        reject('error-success-text:' + mode, raw.replace('PING6_COMMAND_0_END',
            '1 packets transmitted, 1 received\nPING6_COMMAND_0_END', 1), events, mode,
            'ping6-wire-error-cannot-look-successful')
    raw, events = modeled_observers('no-echo6-grant')
    reject('denied-DAD-wait-status', w.status_control(raw, 'DAD_WAIT', 0, 1), events, 'no-echo6-grant',
        'ping6-wire-denied-original-sleep-completed')
    reject('denied-diagnostic', raw.replace('ping6: ICMPv6 capability denied or unavailable\n',
        'ping6: unrelated failure\n', 1), events, 'no-echo6-grant',
        'ping6-wire-actual-capability-denial')
    raw, events = modeled_observers('allowed')
    damaged = copy.deepcopy(events)
    at = next(i for i, e in enumerate(damaged) if e['direction'] == 'RX' and len(bytes.fromhex(e['hex'])) == 80)
    for name, offset, gate in (('reply-id', 59, 'ping6-wire-one-exact-id-sequence-reply'),
                               ('reply-sequence', 61, 'ping6-wire-kernel-id-and-sequence')):
        changed = copy.deepcopy(events)
        body = bytearray(bytes.fromhex(changed[at]['hex']))
        body[offset] ^= 0x40
        body[56:58] = bytes(2)
        body[56:58] = f.checksum(f.pseudo(f.TARGET, f.LOCAL, body[54:])).to_bytes(2, 'big')
        changed[at]['hex'] = body.hex()
        reject(name, raw.replace(events[at]['hex'], body.hex(), 1), changed, 'allowed', gate)
    raw, events = modeled_observers('valid-checksum-wrong-payload')
    changed = copy.deepcopy(events)
    at = next(i for i, e in enumerate(changed) if e['direction'] == 'RX' and len(bytes.fromhex(e['hex'])) == 80)
    good = f.reply(request(), 'allowed').hex()
    changed[at]['hex'] = good
    reject('wrong-payload-profile-needs-real-wrong-payload', raw.replace(events[at]['hex'], good, 1),
        changed, 'valid-checksum-wrong-payload', 'ping6-wire-reply-exact-mode-payload')
    raw, events = modeled_observers('allowed')
    na = next(e for e in events if e['direction'] == 'RX' and len(bytes.fromhex(e['hex'])) == 86)
    echo = next(e for e in events if e['direction'] == 'TX' and len(bytes.fromhex(e['hex'])) == 80)
    line = 'EXTERNAL_NIC_RX hex=' + na['hex'] + '\n'
    revised = raw.replace(line, '', 1)
    echo_line = 'EXTERNAL_NIC_TX hex=' + echo['hex'] + '\n'
    revised = revised.replace(echo_line, echo_line + line, 1)
    changed = [copy.deepcopy(e) for e in events if e is not na]
    at = next(i for i,e in enumerate(changed) if e['hex'] == echo['hex'])
    changed.insert(at + 1, copy.deepcopy(na))
    for ordinal, event in enumerate(changed):
        event['ordinal'] = event['elapsed_ns'] = ordinal
    reject('NA-must-precede-Echo-in-both-observers', revised, changed, 'allowed', 'ping6-wire-NA-before-Echo')
    without_dns = [copy.deepcopy(e) for e in events if bytes.fromhex(e['hex'])[12:14] == bytes.fromhex('86dd')]
    revised = raw
    for event in events:
        if bytes.fromhex(event['hex'])[12:14] != bytes.fromhex('86dd'):
            revised = revised.replace('EXTERNAL_NIC_' + event['direction'] + ' hex=' + event['hex'] + '\n', '', 1)
    for ordinal, event in enumerate(without_dns):
        event['ordinal'] = event['elapsed_ns'] = ordinal
    reject('DNS-baseline-must-be-actual-wire', revised, without_dns, 'allowed', 'ping6-wire-baseline-four-real-DNS-exchanges')
    # The two observers agree even on corrupted traffic: only the protocol gate can reject it.
    raw, events = modeled_observers('allowed')
    at = next(i for i, e in enumerate(events) if e['direction'] == 'TX'
              and bytes.fromhex(e['hex'])[12:14] == bytes.fromhex('0800'))
    _, invalid = dns_queries()
    for name, body in invalid:
        changed = copy.deepcopy(events)
        frame = dns_frame(body)
        changed[at]['hex'] = frame.hex()
        revised = raw.replace(events[at]['hex'], frame.hex(), 1)
        gate = 'ping6-wire-baseline-IPv4' if len(body) != 42 else 'ping6-wire-baseline-exact-A-payload'
        reject('EDNS-wire-' + name, revised, changed, 'allowed', gate)
    raw, events = modeled_observers('allowed')
    status_boundaries = []
    for name, damaged, expected_gate in (
        ('missing', w.status_control(raw, 'COMMAND_0', 0, 28).replace('\n28\n', '\n', 1), 'ping6-wire-one-original-status:COMMAND_0'),
        ('duplicate', raw.replace('\n0\n', '\n0\n0\n', 1), 'ping6-wire-one-original-status:COMMAND_0'),
        ('missing-marker', raw.replace('PING6_COMMAND_0_BEGIN\n', '', 1), 'ping6-wire-one-command-interval:COMMAND_0')):
        try:
            w.status_control(damaged, 'COMMAND_0', 0, 28)
        except AssertionError as error:
            assert str(error) == expected_gate, (name, error)
            status_boundaries.append(dict(name=name, gate=str(error)))
        else:
            raise AssertionError('status mutation accepted ' + name)
    result['native_stage_scope'] = native_stage_controls()
    result['status_line_styles'] = ['prompted', 'compact']
    result['status_control_boundaries'] = status_boundaries
    result['additional_necessity_controls'] = rejected
    return result


if __name__ == '__main__':
    import json
    print(json.dumps(self_test(), ensure_ascii=False, indent=2))
