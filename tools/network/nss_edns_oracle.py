"""Joint helper-report/wire development checks; never grants formal acceptance."""
from pathlib import Path
import argparse
import hashlib
import importlib.util
import ipaddress
import json
import re
import sys

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location('nss_helper_r4_decoder', HERE / 'nss_edns_wire.py')
wire = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = wire
spec.loader.exec_module(wire)
need = wire.need
import nss_edns_marker as marker
STAGES = {'BEGIN': 2, 'CONFIG': 4, 'RESULT': 9, 'OPT': 5, 'END': 4}
CASES = (('edns-udp-large-do', 'udp-large.elara.test', False),
         ('tc-tcp53-large', 'tcp-large.elara.test', True))
READ_KEYS = set('sequence instance generation object packet_bytes seed_bytes result published unchanged attempts words total_attempts total_words nonce'.split())
SUMMARY_KEYS = set('instance generation object reads published failed atomic_failures suppressed attempts words'.split())


def integer(text, signed=False):
    need(isinstance(text, str) and re.fullmatch(r'-?(?:0|[1-9][0-9]*)' if signed else r'(?:0|[1-9][0-9]*)', text) is not None, 'helper-integer-syntax')
    value = int(text)
    need((-(1 << 63) <= value < (1 << 63)) if signed else (0 <= value < (1 << 64)), 'helper-integer-width')
    return value


def helper_records(uart):
    output = []
    for line_number, line in enumerate(uart.splitlines()):
        if line in ('NSS_EDNS_CLIENT_BEGIN', 'NSS_EDNS_CLIENT_END'):
            continue
        if not line.startswith('NSS_EDNS'):
            continue
        need(len(line.encode('utf-8')) + 1 <= 256, 'helper-record-atomic-width')
        match = re.fullmatch(r'NSS_EDNS (BEGIN|CONFIG|RESULT|OPT|END) case=([a-z0-9-]+) index=([01]) values=([^ ]+)', line)
        need(match is not None, 'helper-record-schema')
        stage, case_id, index, encoded = match.groups()
        fields = encoded.split(',')
        need(len(fields) == STAGES[stage], 'helper-stage-field-count')
        values = [integer(value, signed=stage == 'RESULT' and i == 3) for i, value in enumerate(fields)]
        output.append(dict(line=line_number, text=line, stage=stage, case_id=case_id, index=int(index), values=values))
    return output


def original_provider(uart, first_line, last_line, nonce, before_query, after_config):
    lines = uart.splitlines()
    sources = [(i, wire.fields(line, 'ENTROPY_SOURCE')) for i, line in enumerate(lines) if line.startswith('ENTROPY_SOURCE ')]
    need(len(sources) == 1 and sources[0][0] < first_line, 'provider-original-source-before-helper')
    identity = sources[0][1]
    need(identity.get('source') == 'rdseed' and identity.get('quality') == 'hardware-seed' and identity.get('supported') == 'true', 'provider-original-supported')
    summaries = [(i, wire.fields(line, 'NETWORK_CLI_ENTROPY_SUMMARY')) for i, line in enumerate(lines) if line.startswith('NETWORK_CLI_ENTROPY_SUMMARY ')]
    need(len(summaries) == 1 and summaries[0][0] > last_line, 'provider-original-final-summary')
    summary = summaries[0][1]
    need(set(summary) == SUMMARY_KEYS, 'provider-summary-exact-schema')
    totals = {key: integer(value) for key, value in summary.items()}
    for key in ('instance', 'generation', 'object'):
        need(integer(identity[key]) > 0 and totals[key] == integer(identity[key]), 'provider-summary-identity')
    need(totals['reads'] == totals['published'] + totals['failed'], 'provider-summary-accounting')
    need(totals['suppressed'] == max(0, totals['failed'] - 2) and totals['atomic_failures'] <= totals['failed'], 'provider-summary-suppression')
    need(totals['words'] <= totals['attempts'], 'provider-summary-work')
    reads = []
    for line_number, line in enumerate(lines):
        if not line.startswith('NETWORK_CLI_ENTROPY_READ '):
            continue
        fields = wire.fields(line, 'NETWORK_CLI_ENTROPY_READ')
        need(set(fields) == READ_KEYS, 'provider-read-exact-schema')
        need(fields['published'] in ('true', 'false') and fields['unchanged'] in ('true', 'false'), 'provider-read-booleans')
        numeric = {key: integer(value, signed=key == 'result') for key, value in fields.items() if key not in ('published', 'unchanged', 'nonce')}
        for key in ('instance', 'generation', 'object'):
            need(numeric[key] == totals[key], 'provider-read-identity')
        need(sources[0][0] < line_number < summaries[0][0], 'provider-read-lifetime')
        need(numeric['sequence'] > (reads[-1]['sequence'] if reads else 0) and numeric['sequence'] <= totals['reads'], 'provider-visible-sequence')
        need(numeric['words'] <= numeric['attempts'] and numeric['total_words'] <= numeric['total_attempts'], 'provider-read-work')
        need(numeric['total_attempts'] <= totals['attempts'] and numeric['total_words'] <= totals['words'], 'provider-read-summary-work')
        if reads:
            need(numeric['total_attempts'] >= reads[-1]['total_attempts'] + numeric['attempts'] and numeric['total_words'] >= reads[-1]['total_words'] + numeric['words'], 'provider-cumulative-work')
        published = fields['published'] == 'true'
        if published:
            numeric['nonce'] = integer(fields['nonce'])
            need(numeric['result'] == numeric['packet_bytes'] == 64 and numeric['seed_bytes'] == 16 and numeric['nonce'] <= 65535, 'provider-success-shape')
        else:
            need(fields['nonce'] == 'none' and numeric['result'] < 0 and fields['unchanged'] == 'true', 'provider-failure-shape')
        numeric.update(line=line_number, published=published)
        reads.append(numeric)
    # These are final original provider counters relative to the explicit new
    # Platform instance's zero initialization, not inferred from UART row count.
    need(sum(row['published'] for row in reads) == totals['published'], 'provider-visible-publications')
    need(sum(not row['published'] for row in reads) == min(totals['failed'], 2), 'provider-visible-failure-samples')
    need(totals['reads'] - len(reads) == totals['suppressed'], 'provider-summary-hidden-read-delta')
    if not totals['suppressed']:
        need([row['sequence'] for row in reads] == list(range(1, totals['reads'] + 1)), 'provider-complete-read-sequence')
    selected = [row for row in reads if first_line < row['line'] < last_line]
    successes = [row for row in selected if row['published']]
    need(len(successes) == 1 and successes[0]['nonce'] == nonce, 'provider-helper-one-success')
    need(after_config < successes[0]['line'] < before_query, 'provider-helper-causal-order')
    return dict(status='not_accepted', total_read_calls=totals['reads'], total_published=totals['published'], total_failed=totals['failed'],
                visible_read_rows=len(reads), suppressed_read_rows=totals['suppressed'],
                boot_counter_delta=dict(reads=totals['reads'], published=totals['published'], failed=totals['failed'], atomic_failures=totals['atomic_failures'], suppressed=totals['suppressed']),
                counter_baseline='original ENTROPY_SOURCE new Platform instance with zero initialized counters',
                per_window_exact_read_calls=None if totals['suppressed'] else len(selected),
                per_window_exact_counter_delta_proven=not bool(totals['suppressed']),
                hidden_failure_window_assignment_proven=False if totals['suppressed'] else True,
                nonce=nonce, raw_ers1_independently_observed=False, physical_entropy_quality_proven=False)


def wire_facts(events, config):
    first, last = config.get('first_ordinal', 0), config.get('last_ordinal', len(events) - 1)
    packets = [wire.decode_frame(event) for event in events[first:last + 1]]
    packets = [packet for packet in packets if packet is not None]
    if config.get('expect_tcp', False):
        streams = {'TX': wire.TcpStream(), 'RX': wire.TcpStream()}
        for packet in packets:
            if packet.protocol == 6:
                streams[packet.direction].add(packet)
        sent, received = streams['TX'].complete(), streams['RX'].complete()
        answer = wire.stream_dns(received)[0]
        write_bytes, read_bytes = len(sent), len(received)
    else:
        candidates = [wire.parse_dns(packet.payload) for packet in packets if packet.direction == 'RX' and packet.protocol == 17]
        answer = [item for item in candidates if item['id'] == config['nonce'] and not item['truncated'] and item['question'][0] == config['host'].lower().encode('ascii')][-1]
        write_bytes = read_bytes = 0
    return answer, write_bytes, read_bytes, packets


def audit_helper_case(events, config, uart, begin_marker, end_marker):
    need(config.get('expect_dns', True) and config.get('rcode', 0) == 0, 'helper-supported-success-profile')
    records = helper_records(uart)
    selected = [record for record in records if record['case_id'] == config['case_id']]
    need([row['stage'] for row in selected] == list(STAGES), 'helper-five-stage-order')
    need(all(row['index'] == config['index'] for row in selected), 'helper-stage-case-index')
    begin, loaded, result, opt, end = selected
    need(begin['text'] == begin_marker and end['text'] == end_marker, 'helper-exact-window-markers')
    need(not any(begin['line'] < row['line'] < end['line'] and row not in selected for row in records), 'helper-interleaved-case')
    start, deadline = begin['values']
    actual_result, end_start, finish, end_deadline = end['values']
    need(deadline == loaded['values'][3] == end_deadline, 'helper-one-absolute-deadline')
    need(start == end_start and 0 <= start <= finish < deadline and deadline - start <= 8000, 'helper-success-deadline-bound')
    if 'deadline' in config:
        need(deadline == config['deadline'], 'helper-inherited-deadline')
    need(loaded['values'][:3] == [int(ipaddress.IPv4Address(config['server'])), 1, config.get('files_opened', 3)], 'helper-config-original-values')
    transport = 2 if config.get('expect_tcp', False) else 1
    need(result['values'][:2] == [0, 3] and result['values'][3] == 0 and actual_result == result['values'][0], 'helper-result-original-success')
    need(result['values'][4:6] == [transport, int(config.get('expect_tcp', False))], 'helper-result-transport-fallback')
    ordinals = config.get('event_ordinals', list(range(config.get('first_ordinal', 0), config.get('last_ordinal', len(events)-1)+1)))
    chosen = [events[ordinal] for ordinal in ordinals]
    local = [dict(event, ordinal=index) for index, event in enumerate(chosen)]
    local_config = dict(config, first_ordinal=0, last_ordinal=len(local)-1)
    analysis = wire.audit_exchange(local, local_config)
    for key in ('ignored_identity_ordinals', 'authenticated_tc_ordinals'):
        analysis[key] = [ordinals[index] for index in analysis[key]]
    analysis['backend_ordinals'] = ordinals
    answer, written, received, packets = wire_facts(chosen, local_config)
    answer_wire_bytes = len(answer['wire'])
    if config['case_id'] in ('edns-udp-large-do', 'tc-tcp53-large'):
        need(answer_wire_bytes > 512, 'helper-large-answer-wire-over-512')
    need(result['values'][6] == analysis['udp_queries'] and 1 <= result['values'][6] <= 3, 'helper-result-udp-attempts')
    need(result['values'][7:] == [written, received], 'helper-result-tcp-stream-byte-counts')
    expected_addresses = [int(ipaddress.IPv4Address(address)) for address in analysis['addresses']]
    need(len(expected_addresses) == 1 and result['values'][2] == expected_addresses[0], 'helper-result-answer-ip')
    metadata = answer['opt']
    expected_opt = [1, max(512, metadata['udp_payload']), metadata['flags'], answer['rcode'], metadata['version']] if metadata is not None else [0, 0, 0, answer['rcode'], 0]
    need(opt['values'] == expected_opt, 'helper-opt-original-report-wire')
    lines = uart.splitlines()
    captured, capture_lines = [], []
    for line_number in range(begin['line'] + 1, result['line']):
        line = lines[line_number]
        if not line.startswith('EXTERNAL_NIC_'):
            continue
        match = re.fullmatch(r'EXTERNAL_NIC_(TX|RX) hex=([0-9a-fA-F]+)', line)
        need(match is not None and len(match[2]) % 2 == 0, 'helper-malformed-uart-nic')
        captured.append((match[1], bytes.fromhex(match[2])))
        capture_lines.append(line_number)
    locations = {}
    for direction in ('TX', 'RX'):
        visible = [(value, line) for value, line in zip(captured, capture_lines) if value[0] == direction]
        actual = [event for event in chosen if event['direction'] == direction]
        need([value for value, _ in visible] == [(event['direction'], bytes.fromhex(event['hex'])) for event in actual], 'helper-uart-backend-frame-binding')
        locations.update((event['ordinal'], line) for event, (_, line) in zip(actual, visible))
    need(len(locations) == len(chosen) == len(captured), 'helper-window-frame-bijection')
    need(all(loaded['line'] < locations[packet.ordinal] < result['line'] for packet in packets if packet.payload), 'helper-wire-payload-stage-order')
    queries = [packet for packet in packets if packet.direction == 'TX' and packet.protocol == 17]
    provider = original_provider(uart, begin['line'], end['line'], config['nonce'], locations[queries[0].ordinal], loaded['line'])
    need(not config.get('require_exact_window_read_calls', False) or provider['per_window_exact_counter_delta_proven'], 'provider-window-counter-snapshots-unavailable')
    return dict(schema='elara.nss-edns-wire.helper-joint-development.v1', status='not_accepted',
                case_id=config['case_id'], index=config['index'], wire=analysis, answer_wire_bytes=answer_wire_bytes,
                helper=dict(begin_tick=start, end_tick=finish, deadline=deadline, config=loaded['values'], result=result['values'], opt=opt['values']),
                provider=provider, bound_frames=len(captured),
                absolute_deadline_observed_scope='original helper BEGIN/CONFIG/END guest ticks only; no invented per-syscall ticks or host-clock conversion',
                raw_ers1_independently_observed=False, real_boot_proven=False, formal_acceptance=False,
                uart_sha256=hashlib.sha256(uart.encode('utf-8')).hexdigest())


def audit_helper_observation(observation, configs=None):
    capture = observation['raw_capture']
    need(capture['exit_code'] == 33, 'helper-raw-capture-exit')
    uart = capture['stdout']
    events, windows = observation['backend_events'], observation['windows']
    need(marker.bind_windows(uart, events) == windows, 'helper-full-capture-independent-binding')
    need(len(windows) == 2 and [window['index'] for window in windows] == [0, 1], 'helper-two-case-windows')
    cases = []
    for index, window in enumerate(windows):
        name, host, tcp = CASES[index]
        config = dict(configs[index]) if configs is not None else dict(server='10.0.2.3', addresses=['203.0.113.7'], expect_tcp=tcp)
        need(window['case_id'] == name and window['host'] == config.get('host', host), 'helper-window-identity')
        config.update(case_id=name, index=index, host=window['host'], first_ordinal=window['first_ordinal'], last_ordinal=window['last_ordinal'], event_ordinals=window['event_ordinals'])
        helper = helper_records(uart)
        beginnings = [row for row in helper if row['text'] == window['begin_marker']]
        endings = [row for row in helper if row['text'] == window['end_marker']]
        need(len(beginnings) == len(endings) == 1, 'helper-observation-window-markers')
        visible = [wire.fields(line, 'NETWORK_CLI_ENTROPY_READ') for line in uart.splitlines()[beginnings[0]['line'] + 1:endings[0]['line']] if line.startswith('NETWORK_CLI_ENTROPY_READ ') and ' published=true ' in line]
        need(len(visible) == 1, 'helper-window-original-success-nonce')
        actual_nonce = integer(visible[0]['nonce'])
        need('nonce' not in config or config['nonce'] == actual_nonce, 'helper-config-original-nonce')
        config['nonce'] = actual_nonce
        cases.append(audit_helper_case(events, config, uart, window['begin_marker'], window['end_marker']))
    all_records = helper_records(uart)
    need(len(all_records) == 10 and [row['index'] for row in all_records] == [0] * 5 + [1] * 5, 'helper-observation-stage-closure')
    need(cases[0]['helper']['deadline'] == cases[1]['helper']['deadline'] and cases[0]['helper']['end_tick'] <= cases[1]['helper']['begin_tick'], 'helper-two-case-inherited-deadline')
    need(not set(windows[0]['event_ordinals']).intersection(windows[1]['event_ordinals']), 'helper-disjoint-backend-windows')
    return dict(schema='elara.nss-edns-wire.helper-observation-development.v1', status='not_accepted', cases=cases,
                formal_acceptance=False, real_boot_proven=False, raw_ers1_independently_observed=False,
                acceptance_boundary='joint helper/wire/provider checks only; original guest boot/backend/DMA/resource/reclaim gates remain separately mandatory')


def audit_capture_controls(observation):
    """Reusable in-memory controls, required on actual run and independent replay.

    Packet mutations update IPv4/TCP checksums and BOTH observation streams;
    semantic failures therefore reach the named cleanup gate after byte binding.
    This interface writes no files and starts no sockets or guest processes.
    """
    import copy
    import types
    uart = observation['raw_capture']['stdout']
    events = observation['backend_events']
    windows = marker.bind_windows(uart, events)
    need(windows == observation['windows'], 'controls-original-capture-binding')
    bindings = marker.capture_bindings(uart, events)
    excluded = set(windows[-1]['cleanup']['ordinals'])
    lines = uart.splitlines()
    excluded_lines = {row['line'] for row in bindings if row['ordinal'] in excluded}
    base_lines = [line for number, line in enumerate(lines) if number not in excluded_lines]
    base_events = [copy.deepcopy(event) for event in events if event['ordinal'] not in excluded]
    for ordinal, event in enumerate(base_events):
        event['ordinal'] = ordinal
    primary = [event for event in events if event['ordinal'] in windows[-1]['event_ordinals']]
    packets = [wire.decode_frame(event) for event in primary]
    packets = [packet for packet in packets if packet is not None and packet.protocol == 6]
    streams = {'TX': wire.TcpStream(), 'RX': wire.TcpStream()}
    for packet in packets:
        streams[packet.direction].add(packet)
    q = (streams['TX'].base + len(streams['TX'].complete())) & 0xffffffff
    r = (streams['RX'].base + len(streams['RX'].complete())) & 0xffffffff
    # A source may finish FIN/ACK before RESULT. Remove only those optional
    # close controls from BOTH streams in this synthetic counterexample base,
    # so an ACK of an unobserved FIN cannot borrow the original FIN evidence.
    excluded.update(packet.ordinal for packet in packets if packet.flags & 1 or
                    (packet.direction == 'TX' and not packet.payload and packet.flags == 16
                     and packet.acknowledgement == ((r+1)&0xffffffff)))
    excluded_lines = {row['line'] for row in bindings if row['ordinal'] in excluded}
    base_lines = [line for number, line in enumerate(lines) if number not in excluded_lines]
    base_events = [copy.deepcopy(event) for event in events if event['ordinal'] not in excluded]
    for ordinal, event in enumerate(base_events):
        event['ordinal'] = ordinal
    data = next(event for event in reversed(primary) if
                (lambda p: p is not None and p.protocol == 6 and p.direction == 'RX' and bool(p.payload))(wire.decode_frame(event)))
    # Normalize only redundant copies in this synthetic counterexample base;
    # the unmodified actual observation was already audited above.
    copies = [event for event in primary if event['direction'] == 'RX' and event['hex'] == data['hex']]
    excluded.update(event['ordinal'] for event in copies[1:])
    excluded_lines = {row['line'] for row in bindings if row['ordinal'] in excluded}
    base_lines = [line for number, line in enumerate(lines) if number not in excluded_lines]
    base_events = [copy.deepcopy(event) for event in events if event['ordinal'] not in excluded]
    for ordinal, event in enumerate(base_events):
        event['ordinal'] = ordinal
    client_ack = next(event for event in reversed(primary) if
                (lambda p: p is not None and p.protocol == 6 and p.direction == 'TX' and not p.payload and p.flags == 16)(wire.decode_frame(event)))
    udp = next(event for event in primary if wire.decode_frame(event).protocol == 17)
    arp = next(event for event in events if wire.decode_frame(event) is None)

    def edited(event, *, seq=None, ack=None, flags=None, port=None, data_flip=False, empty=False):
        raw = bytearray.fromhex(event['hex'])
        ihl = (raw[14] & 15)*4
        at = 14+ihl
        width = (raw[at+12] >> 4)*4
        total = wire.u16(raw, 16)
        if empty:
            raw = raw[:at+width]
            total = ihl+width
            raw[16:18] = total.to_bytes(2, 'big')
        if port is not None:
            raw[at:at+2] = port.to_bytes(2, 'big')
        if seq is not None:
            raw[at+4:at+8] = seq.to_bytes(4, 'big')
        if ack is not None:
            raw[at+8:at+12] = ack.to_bytes(4, 'big')
        if flags is not None:
            raw[at+13] = flags
        if data_flip:
            need(total > ihl+width, 'control-real-payload-required')
            raw[at+width] ^= 1
        raw[24:26] = b'\x00\x00'
        raw[24:26] = wire.checksum(bytes(raw[14:14+ihl])).to_bytes(2, 'big')
        raw[at+16:at+18] = b'\x00\x00'
        body = bytes(raw[at:14+total])
        pseudo = bytes(raw[26:34])+bytes((0, 6))+len(body).to_bytes(2, 'big')
        raw[at+16:at+18] = wire.checksum(pseudo+body).to_bytes(2, 'big')
        if len(raw) < 60:
            raw.extend(bytes(60-len(raw)))
        value = dict(event, hex=raw.hex())
        wire.decode_frame(value)
        return value

    last_data = dict(data)
    ack = edited(client_ack, seq=q, ack=r, flags=16, empty=True)
    fin = edited(data, seq=r, ack=q, flags=17, empty=True)
    fin_ack = edited(client_ack, seq=q, ack=(r+1)&0xffffffff, flags=16, empty=True)
    rst = edited(client_ack, seq=q, ack=0, flags=4, empty=True)

    def candidate(tail, uart_tail=None):
        value = copy.deepcopy(observation)
        value['backend_events'] = copy.deepcopy(base_events)
        end_time = value['backend_events'][-1]['elapsed_ns'] if base_events else 0
        for index, event in enumerate(tail):
            value['backend_events'].append(dict(event, ordinal=len(base_events)+index, elapsed_ns=end_time+index+1))
        visible = tail if uart_tail is None else uart_tail
        value['raw_capture']['stdout'] = '\n'.join(base_lines+[
            'EXTERNAL_NIC_'+event['direction']+' hex='+event['hex'] for event in visible])+'\n'
        return value

    def evaluate(value):
        value['windows'] = marker.bind_windows(value['raw_capture']['stdout'], value['backend_events'])
        audit_helper_observation(value)

    def split_retries(value, count):
        # Move an initial prefix of exact RX retries before RESULT in UART;
        # retain backend ordinals and each direction's complete byte order.
        text = value['raw_capture']['stdout']
        rows = marker.capture_bindings(text, value['backend_events'])
        result_line = next(i for i,line in enumerate(text.splitlines()) if
                           line.startswith('NSS_EDNS RESULT case=tc-tcp53-large index=1 values='))
        selected = [row['line'] for row in rows if row['line'] > result_line and
                    value['backend_events'][row['ordinal']]['direction'] == 'RX' and
                    value['backend_events'][row['ordinal']]['hex'] == data['hex']][:count]
        need(len(selected) == count, 'control-real-split-retries')
        source = text.splitlines()
        moved = [source[line] for line in selected]
        kept = [line for i,line in enumerate(source) if i not in set(selected)]
        result_line = next(i for i,line in enumerate(kept) if
                           line.startswith('NSS_EDNS RESULT case=tc-tcp53-large index=1 values='))
        value['raw_capture']['stdout'] = '\n'.join(kept[:result_line]+moved+kept[result_line:])+'\n'
        return value

    positives = []
    for name, tail, visible in [
        ('zero-post-result-frames', [], None),
        ('exact-delayed-complete-ack', [ack], None),
        ('exact-fin-and-final-ack', [fin,fin_ack], None),
        ('coalesced-ack-consumes-two-retries', [last_data,last_data,ack], None),
        ('new-retry-after-ack-authorizes-rst', [last_data,ack,last_data,rst], None),
        ('thirteen-total-data-copies', [last_data]*12, None),
        ('thirteen-total-fin-copies', [fin]*13, None),
        ('exact-retry-and-causal-rst', [last_data,rst], None),
        ('independent-direction-observation-order', [last_data,last_data,rst,rst], [last_data,rst,last_data,rst]),
    ]:
        evaluate(candidate(tail, visible))
        positives.append(name)
    evaluate(split_retries(candidate([last_data]*12), 3))
    positives.append('thirteen-data-copies-shared-primary-tail')
    negatives = [
        ('changed-response-byte', [edited(data,data_flip=True)], 'cleanup-identical-seen-response-segment'),
        ('new-response-sequence', [edited(data,seq=(wire.decode_frame(data).sequence+1)&0xffffffff)], 'cleanup-identical-seen-response-segment'),
        ('unknown-tcp-tuple', [edited(rst,port=54001)], 'cleanup-original-tcp-tuple'),
        ('new-dns-after-result', [udp], 'cleanup-tcp-only'),
        ('new-arp-after-result', [arp], 'cleanup-tcp-only'),
        ('new-syn-after-result', [edited(rst,flags=2)], 'cleanup-causal-empty-rst'),
        ('guest-fin-after-result', [edited(rst,flags=17)], 'cleanup-causal-empty-rst'),
        ('peer-reset-after-result', [edited(fin,flags=4)], 'cleanup-exact-response-fin'),
        ('wrong-fin-sequence', [edited(fin,seq=(r+1)&0xffffffff)], 'cleanup-exact-response-fin'),
        ('wrong-fin-ack', [edited(fin,ack=(q+1)&0xffffffff)], 'cleanup-exact-query-end-ack'),
        ('wrong-response-ack', [edited(data,ack=(q+1)&0xffffffff)], 'cleanup-exact-query-end-ack'),
        ('wrong-final-ack', [edited(ack,ack=(r+2)&0xffffffff)], 'cleanup-exact-complete-response-ack'),
        ('fin-ack-before-observed-fin', [fin_ack], 'cleanup-exact-complete-response-ack'),
        ('wrong-rst-sequence', [last_data,edited(rst,seq=(q+1)&0xffffffff)], 'cleanup-empty-original-client-boundary'),
        ('wrong-rst-ack', [last_data,edited(rst,ack=1)], 'cleanup-causal-empty-rst'),
        ('rst-without-prior-retry', [rst], 'cleanup-causal-empty-rst'),
        ('extra-rst-without-second-retry', [last_data,rst,rst], 'cleanup-causal-empty-rst'),
        ('ack-consumed-retry-cannot-authorize-rst', [last_data,ack,rst], 'cleanup-causal-empty-rst'),
        ('data-retry-bound', [last_data]*13, 'cleanup-original-retransmit-bound'),
        ('fin-retry-bound', [fin]*14, 'cleanup-original-fin-retransmit-bound'),
    ]
    rejected = []
    for name, tail, gate in negatives:
        try:
            evaluate(candidate(tail))
        except AssertionError as error:
            need(str(error) == gate, 'control-designated-semantic-rejection:'+name+':'+str(error))
            rejected.append(dict(name=name, gate=gate, checksums_recomputed=True, both_streams_mutated=True))
        else:
            raise AssertionError('accepted-forged-cleanup:'+name)
    for name, value in [('uart-frame-omitted', candidate([last_data], [])),
                        ('socket-frame-omitted', candidate([], [last_data])),
                        ('one-stream-byte-changed', candidate([last_data], [edited(data,data_flip=True)]))]:
        try:
            evaluate(value)
        except AssertionError as error:
            need(str(error) == 'whole-directional-uart-socket-binding', 'control-exact-missing-frame-gate')
            rejected.append(dict(name=name, gate=str(error)))
        else:
            raise AssertionError('accepted-one-sided-frame-omission:'+name)
    try:
        evaluate(split_retries(candidate([last_data]*13), 3))
    except AssertionError as error:
        need(str(error) == 'cleanup-original-retransmit-bound', 'control-shared-primary-tail-retry-bound')
        rejected.append(dict(name='fourteen-data-copies-shared-primary-tail', gate=str(error)))
    else:
        raise AssertionError('accepted-fourteen-shared-primary-tail-copies')
    late_first_seen = candidate([])
    bound = marker.capture_bindings(late_first_seen['raw_capture']['stdout'], late_first_seen['backend_events'])
    last_rx = next(event for event in reversed(late_first_seen['backend_events']) if
                   (lambda p: p is not None and p.protocol == 6 and p.direction == 'RX' and bool(p.payload))(wire.decode_frame(event)))
    line_number = next(row['line'] for row in bound if row['ordinal'] == last_rx['ordinal'])
    moved_lines = late_first_seen['raw_capture']['stdout'].splitlines()
    moved = moved_lines.pop(line_number)
    late_first_seen['raw_capture']['stdout'] = '\n'.join(moved_lines+[moved])+'\n'
    try:
        evaluate(late_first_seen)
    except AssertionError as error:
        need(str(error) == 'cleanup-identical-seen-response-segment', 'control-first-seen-payload-after-result-gate')
        rejected.append(dict(name='first-seen-payload-after-result', gate=str(error)))
    else:
        raise AssertionError('accepted-first-seen-payload-after-result')
    impossible = candidate([fin_ack,fin], [fin,fin_ack])
    causal_controls = [('tail-fin-backend-ack-before-fin', copy.deepcopy(impossible))]
    for count, name in [(1, 'primary-fin-backend-ack-before-fin'),
                        (2, 'primary-fin-and-ack-backend-ack-before-fin')]:
        value = copy.deepcopy(impossible)
        text = value['raw_capture']['stdout'].splitlines()
        moved = text[-2:][:count]
        text = text[:-2] + text[-2:][count:]
        at = next(i for i,line in enumerate(text) if
                  line.startswith('NSS_EDNS RESULT case=tc-tcp53-large index=1 values='))
        value['raw_capture']['stdout'] = '\n'.join(text[:at]+moved+text[at:])+'\n'
        causal_controls.append((name, value))
    for name, value in causal_controls:
        try:
            evaluate(value)
        except AssertionError as error:
            need(str(error) == 'cleanup-fin-ack-both-observers-causal',
                 'control-exact-dual-observer-fin-causality:'+name+':'+str(error))
            rejected.append(dict(name=name, gate=str(error), both_streams_mutated=True))
        else:
            raise AssertionError('accepted-impossible-fin-ack:'+name)
    bypass_causal_globals = dict(marker.cleanup_frames.__globals__)
    def skip_causal_gate(ok, gate):
        if gate != 'cleanup-fin-ack-both-observers-causal':
            marker.require(ok, gate)
    bypass_causal_globals['require'] = skip_causal_gate
    causal_bind_globals = dict(marker.bind_windows.__globals__)
    causal_bind_globals['cleanup_frames'] = types.FunctionType(
        marker.cleanup_frames.__code__, bypass_causal_globals)
    causal_bypass = types.FunctionType(marker.bind_windows.__code__, causal_bind_globals)
    for _, value in causal_controls:
        causal_bypass(value['raw_capture']['stdout'], value['backend_events'])
    forged = candidate([edited(data,data_flip=True)])
    bypass_globals = dict(marker.bind_windows.__globals__)
    bypass_globals['cleanup_frames'] = lambda *args: dict(ordinals=args[-1], frames=[])
    bypass = types.FunctionType(marker.bind_windows.__code__, bypass_globals)
    bypass(forged['raw_capture']['stdout'], forged['backend_events'])
    need(len(rejected) == 28 and len(positives) == 10, 'capture-control-census')
    return dict(schema='elara.nss-edns-capture-controls.v1', status='not_accepted',
        in_memory_only=True, qemu=0, fresh_boots=0, native_executions=0, checksums_recomputed=True,
        positive_profiles=positives, rejected=rejected,
        removed_cleanup_gate_accepts_forbidden_new_payload=True,
        removed_fin_causality_gate_accepts_impossible_fin_ack=True)

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--input', required=True, type=Path)
    parser.add_argument('--output', required=True, type=Path)
    args = parser.parse_args()
    raw = args.input.read_bytes()
    request = json.loads(raw)
    result = audit_helper_observation(request['observation'], request.get('configs'))
    result['input_sha256'] = hashlib.sha256(raw).hexdigest()
    result['evidence_kind'] = request.get('evidence_kind', 'unclassified; not formal acceptance')
    encoded = (json.dumps(result, ensure_ascii=False, indent=2) + chr(10)).encode('utf-8')
    if args.output.exists():
        need(args.output.read_bytes() == encoded, 'helper-immutable-output-drift')
    else:
        with args.output.open('xb') as output:
            output.write(encoded)
    need(json.loads(args.output.read_bytes()) == result, 'helper-report-roundtrip')
    print('NSS_EDNS_HELPER_JOINT_DEVELOPMENT_OK status=not_accepted cases=2')


if __name__ == '__main__':
    main()
