"""Independent public-process, syscall50 provenance and complete wire verifier.

Zero and repeated IDs are valid; a transmitted query must match its actual
successful seed packet. This is not a statistical entropy-strength test.
"""
from __future__ import annotations
import copy
import re
import cli_vfs_denied_wire as echo_wire
import dhcp_shell_nss_wire as transport
import netd_renewal_wire as raw

require = raw.require
ROSTER = ('LITERAL', 'LOCAL', 'DNS', 'HTTP')
STATES = ('approved', 'denied', 'unapproved', 'unsupported', 'partial')
READ_KEYS = set('sequence instance generation object packet_bytes seed_bytes result published unchanged attempts words total_attempts total_words nonce'.split())
SUMMARY_KEYS = set('instance generation object reads published failed atomic_failures suppressed attempts words'.split())
IDENTITY = ('instance', 'generation', 'object')


def records(out, prefix):
    matches = list(re.finditer(r'^' + prefix + r' (.*)$', out, re.M))
    require(out.count(prefix + ' ') == len(matches), 'complete provenance records: ' + prefix)
    result = []
    for match in matches:
        fields = match[1].split(' ')
        require(all(v.count('=') == 1 for v in fields), 'complete provenance key/value')
        value = dict(v.split('=', 1) for v in fields)
        require(len(value) == len(fields), 'unique provenance fields')
        value['_offset'] = match.start(); result.append(value)
    return result


def integer(value, key):
    require(re.fullmatch(r'[0-9]+', value[key]) is not None, 'unsigned provenance: ' + key)
    return int(value[key])


def windows(out, selector, state):
    require(selector in ('fixed', 'dhcp') and state in STATES + ('vfs',), 'explicit CLI profile')
    begin = list(re.finditer(r'^CLI_ENTROPY_BEGIN name=([A-Z]+) tick=([0-9]+)$', out, re.M))
    end = list(re.finditer(r'^CLI_ENTROPY_END name=([A-Z]+) status=(-?[0-9]+) child=(-?[0-9]+) tick=([0-9]+)$', out, re.M))
    require(tuple(m[1] for m in begin) == tuple(m[1] for m in end) == ROSTER, 'four unconditional real public process windows')
    result, children, previous = {}, [], -1
    for a, b in zip(begin, end):
        require(previous < a.start() < a.end() < b.start(), 'ordered nonoverlapping public processes')
        previous = b.end(); name = a[1]; child = int(b[3]); children.append(child)
        expected = 0 if state == 'approved' or name in ('LITERAL', 'LOCAL') else 28 if state == 'partial' else 1
        if state == 'vfs': expected = 1
        require(int(b[2]) == expected and child > 0 and int(b[4]) >= int(a[2]), 'actual public child/status/ticks: ' + name)
        if state == 'partial' and name in ('DNS', 'HTTP'):
            require(int(b[4]) - int(a[2]) >= 8000, 'original 8000-tick absolute CLI deadline retained')
        result[name] = dict(begin=a.end() + 1, end=b.start(), start_tick=int(a[2]), end_tick=int(b[4]))
        part = out[a.end() + 1:b.start()]
        if name in ('LITERAL', 'LOCAL') and state != 'vfs':
            answer = '10.0.2.80 10.0.2.80' if name == 'LITERAL' else '203.0.113.9 local.elara'
            require(re.findall(r'^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+ .*$', part, re.M) == [answer], 'literal/files exact answer')
        if name == 'DNS' and state == 'approved':
            require(re.findall(r'^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+ .*$', part, re.M) == ['10.0.2.80 www.baidu.com'] and 'net: dns error=' not in part, 'real approved getent prints exact DNS result')
        if state != 'approved' and (name in ('DNS', 'HTTP') or state == 'vfs'):
            code = 7 if state == 'partial' else 5 if state == 'unsupported' else 10
            require(re.findall(r'^net: dns error=([0-9]+)$', part, re.M) == [str(code)] and 'net: http error=' not in part and 'HTTP/1.1 200' not in part, 'precise resolver refusal: ' + name)
            require(not re.search(r'^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+ ', part, re.M) and 'ELARA_CHUNKED_BODY' not in part, 'failed command fabricates no address/body')
    require(len(children) == len(set(children)), 'four distinct public children')
    require(re.search(r'^CLI_ENTROPY_OK selector=' + selector + ' state=' + state + r'\n(?:shell>\n|foreground=[0-9]+\n)*0\n', out, re.M), 'actual coordinator Shell foreground status zero')
    starts = re.findall(r'^CLI_ENTROPY_START selector=(\w+) state=(\w+) anchor=([0-9]+) deadline=([0-9]+)$', out, re.M)
    require(len(starts) == 1 and starts[0][:2] == (selector, state) and int(starts[0][3]) - int(starts[0][2]) == 21000, 'one original bounded coordinator anchor')
    return result, children


def entropy(out, spans, state):
    sources = records(out, 'ENTROPY_SOURCE'); grants = records(out, 'NETWORK_CLI_ENTROPY_GRANT')
    summaries = records(out, 'NETWORK_CLI_ENTROPY_SUMMARY'); reads = records(out, 'NETWORK_CLI_ENTROPY_READ')
    require(len(sources) == len(grants) == len(summaries) == 1, 'one provider provenance, grant and final summary')
    source, grant, summary = sources[0], grants[0], summaries[0]
    require(source['source'] == 'rdseed' and source['quality'] == 'hardware-seed' and source['supported'] == ('false' if state == 'unsupported' else 'true'), 'actual source descriptor and explicit unsupported injection')
    require(grant['readable'] == 'true' and grant['inherited'] == ('false' if state == 'denied' else 'true') and integer(grant, 'token') > 0, 'actual capability inheritance independent of environment text')
    require(set(summary) - {'_offset'} == SUMMARY_KEYS, 'complete atomicity summary')
    for value in [source, grant, summary, *reads]:
        require(all(integer(value, k) == integer(source, k) > 0 for k in IDENTITY), 'same instance/generation/provider object')
    require(summary['_offset'] > spans['HTTP']['end'], 'provider summary follows every public command')
    n = {key: integer(summary, key) for key in SUMMARY_KEYS if key not in IDENTITY}
    require(n['reads'] == n['published'] + n['failed'] and n['atomic_failures'] == n['failed'] and n['suppressed'] == max(n['failed'] - 2, 0), 'every failure atomic; bounded suppression explicit')
    require(len(reads) == n['published'] + min(n['failed'], 2), 'all successful reads and exact bounded failure samples')
    nonces, previous, previous_attempts, previous_words, owners = {}, 0, 0, 0, []
    for value in reads:
        require(set(value) - {'_offset'} == READ_KEYS, 'complete per-packet provenance')
        sequence = integer(value, 'sequence'); require(previous < sequence <= n['reads'], 'monotonic actual read sequence'); previous = sequence
        require(integer(value, 'packet_bytes') == 64 and integer(value, 'seed_bytes') == 16, 'full 48-byte ERS1 header plus 16-byte seed request')
        owned = [name for name, span in spans.items() if span['begin'] <= value['_offset'] < span['end']]
        require(len(owned) == 1 and owned[0] in ('DNS', 'HTTP') and state not in ('denied', 'vfs'), 'only actual NSS DNS branch requests seed')
        name = owned[0]
        owners.append(name)
        total_attempts, total_words = integer(value, 'total_attempts'), integer(value, 'total_words')
        require(previous_attempts <= total_attempts <= n['attempts'] and previous_words <= total_words <= n['words'], 'per-packet totals bounded by real final provider counters')
        if sequence == previous and (sequence <= 2 or state == 'approved'):
            require(total_attempts - previous_attempts == integer(value, 'attempts') and total_words - previous_words == integer(value, 'words'), 'each complete traced packet contributes exact provider deltas')
        previous_attempts, previous_words = total_attempts, total_words
        if state == 'approved':
            require(value['result'] == '64' and value['published'] == 'true' and integer(value, 'words') == 2 and 2 <= integer(value, 'attempts') <= 32 and name not in nonces, 'one full successful packet per actual DNS command')
            nonce = integer(value, 'nonce'); require(0 <= nonce <= 65535, 'zero and repeated LE16 IDs valid'); nonces[name] = dict(nonce=nonce, offset=value['_offset'])
        else:
            expected = {'unapproved': '-13', 'unsupported': '-38', 'partial': '-11'}[state]
            require(value['result'] == expected and value['published'] == 'false' and value['unchanged'] == 'true' and value['nonce'] == 'none', 'precise atomic failure publishes no nonce')
            if state in ('unapproved', 'unsupported'):
                require(integer(value, 'attempts') == integer(value, 'words') == 0, 'policy/descriptor refusal calls no provider')
            elif state == 'partial': require(16 <= integer(value, 'attempts') <= 32, 'each sampled partial packet has bounded real provider attempts')
    if state == 'approved': require(n['reads'] == n['published'] == 2 and n['failed'] == 0 and n['words'] == 4 and set(nonces) == {'DNS', 'HTTP'}, 'two DNS commands each consume one full packet')
    elif state in ('denied', 'vfs'): require(not reads and all(v == 0 for v in n.values()), 'capability/VFS denial touches no provider')
    elif state in ('unapproved', 'unsupported'): require(n['reads'] == n['failed'] == 2 and n['published'] == n['attempts'] == n['words'] == 0 and owners == ['DNS', 'HTTP'], 'both actual commands fail before any provider attempt')
    else:
        require(n['reads'] == n['failed'] > 2 and n['published'] == 0 and n['words'] == 1 and n['attempts'] >= 32 and integer(reads[0], 'words') == 1 and all(integer(v, 'words') == 0 for v in reads[1:]), 'one real word then retry; partial seed never published')
    return nonces, n


def verify(out, backend, rows, selector, state):
    spans, children = windows(out, selector, state)
    nonces, accounting = entropy(out, spans, state)
    frames = list(raw.FRAME.finditer(out))
    require(len(frames) == out.count('EXTERNAL_NIC_TX hex=') + out.count('EXTERNAL_NIC_RX hex='), 'all original NIC records complete')
    require([v['ordinal'] for v in backend] == list(range(len(backend))) and all(type(v['elapsed_ns']) is int and v['elapsed_ns'] >= 0 for v in backend) and all(a['elapsed_ns'] <= b['elapsed_ns'] for a, b in zip(backend, backend[1:])), 'complete independent backend chronology')
    for direction in ('TX', 'RX'):
        require([m[2] for m in frames if m[1] == direction] == [v['hex'] for v in backend if v['direction'] == direction], 'exact backend/NIC bytes: ' + direction)
    ordinals = {d: iter([v['ordinal'] for v in backend if v['direction'] == d]) for d in ('TX', 'RX')}
    echo_begin = list(re.finditer(r'^CLI_ENTROPY_ECHO_BEGIN$', out, re.M)); echo_end = list(re.finditer(r'^CLI_ENTROPY_ECHO_END close=0$', out, re.M))
    require(len(echo_begin) == len(echo_end) == 1 and spans['HTTP']['end'] < echo_begin[0].start() < echo_end[0].start(), 'independent UDP after every public process and actual successful close')
    dns, packets, echoes, leases, arps = [], [], [], [], []
    totals = dict(TX=0, RX=0)
    for match in frames:
        direction = match[1]; frame = bytes.fromhex(match[2]); ordinal = next(ordinals[direction]); totals[direction] += len(frame)
        require((frame[6:12] == raw.MAC and frame[:6] in (echo_wire.PEER, bytes((255,)) * 6)) if direction == 'TX' else (frame[6:12] == echo_wire.PEER and frame[:6] in (raw.MAC, bytes((255,)) * 6)), 'complete private Ethernet identities')
        owned = [name for name, span in spans.items() if span['begin'] <= match.start() < span['end']]
        if frame[12:14] == bytes.fromhex('0806'):
            if selector == 'dhcp' and not owned and direction == 'TX' and frame[28:32] == bytes(4) and frame[38:42] == raw.ADDRESS:
                require(len(frame) == 60 and not any(frame[42:]) and frame[:6] == bytes((255,))*6 and frame[14:22] == bytes.fromhex('0001080006040001') and frame[22:28] == raw.MAC and frame[32:38] == bytes(6), 'exact DHCP conflict probe precedes applied address')
                continue
            require(not owned or (state == 'approved' and owned[0] in ('DNS', 'HTTP')), 'literal/files/failed commands emit no ARP')
            require(owned or echo_begin[0].end() < match.start() < echo_end[0].start(), 'non-probe ARP belongs to an actual authorized command or echo')
            name = owned[0] if owned else 'ECHO'
            target = echo_wire._arp(frame, direction, name); arps.append(dict(name=name, target=target, direction=direction, ordinal=ordinal)); continue
        value = transport.tcp.packet(frame)
        if value is not None:
            require(state == 'approved' and owned == ['HTTP'], 'all TCP belongs to approved actual curl')
            value.update(direction=direction, ordinal=ordinal, offset=match.start()); packets.append(value); continue
        value = raw.packet(frame); require(value is not None, 'remaining frames complete UDP')
        value.update(direction=direction, ordinal=ordinal, offset=match.start())
        if (value['first'], value['second']) in ((68, 67), (67, 68)):
            require(selector == 'dhcp' and not owned, 'DORA outside public command windows')
            require(match.start() < spans['LITERAL']['begin'] and (value['source'], value['target'], value['first'], value['second']) == ((bytes(4), raw.BROADCAST, 68, 67) if direction == 'TX' else (raw.SERVER1, raw.BROADCAST, 67, 68)), 'real initial DHCP broadcast/server tuple before public processes')
            value.update(raw.dhcp(value['payload'], direction)); leases.append(value); continue
        require((value['source'], value['target'], value['first'], value['second']) == ((raw.ADDRESS, raw.DNS1, 53000, 53) if direction == 'TX' else (raw.DNS1, raw.ADDRESS, 53, 53000)), 'unchanged DNS/echo peer and source port53000')
        if echo_begin[0].end() < match.start() < echo_end[0].start():
            require(len(frame) == 202 and value['payload'] == echo_wire.PAYLOAD, 'exact independent P160 datagram'); echoes.append(value); continue
        require(state == 'approved' and len(owned) == 1 and owned[0] in ('DNS', 'HTTP'), 'failed/literal/files commands emit zero DNS/HTTP')
        value.update(raw.dns(value['payload'])); value['name'] = owned[0]; dns.append(value)
    for name in ('DNS', 'HTTP'):
        pair = [v for v in dns if v['name'] == name]
        if state != 'approved': require(not pair, 'failed DNS emits zero datagrams'); continue
        require(len(pair) == 2 and [v['direction'] for v in pair] == ['TX', 'RX'], 'one actual query/reply per DNS command')
        query, reply = pair; host = 'www.baidu.com' if name == 'DNS' else 'www.youtube.com'
        transport.dns_question_guard(query, host)
        require(nonces[name]['nonce'] == query['nonce'] == reply['nonce'] and nonces[name]['offset'] < query['offset'] < reply['offset'] and query['ordinal'] < reply['ordinal'] and reply['host'] == host and reply['payload'][12:len(query['payload'])] == query['payload'][12:], 'actual LE16 seed binds big-endian wire query and causal reply')
        if name == 'HTTP': require(packets and all(p['offset'] > reply['offset'] and p['ordinal'] > reply['ordinal'] for p in packets), 'all TCP begins after actual DNS reply')
    require(len(echoes) == 4 and [v['direction'] for v in echoes] == ['TX', 'RX', 'TX', 'RX'] and all(a['ordinal'] < b['ordinal'] for a, b in zip(echoes, echoes[1:])), 'two complete independent causal UDP rounds')
    rounds = list(re.finditer(r'^CLI_ENTROPY_ECHO_ROUND round=([12]) sent=160 received=160$', out, re.M))
    require([m[1] for m in rounds] == ['1', '2'] and all(echoes[2*i]['offset'] < echoes[2*i+1]['offset'] < rounds[i].start() for i in (0, 1)), 'actual echo replies precede completed-round records')
    require(rounds[0].end() < echoes[2]['offset'] and rounds[1].end() < echo_end[0].start(), 'second real echo round begins after first completion and closes after second')
    pending = {}
    for item in sorted(arps, key=lambda v: v['ordinal']):
        key = (item['name'], item['target'])
        if item['direction'] == 'TX': require(key not in pending, 'one outstanding ARP'); pending[key] = item['ordinal']
        else: require(key in pending and pending.pop(key) < item['ordinal'], 'causal private ARP response')
    require(not pending, 'all ARP requests answered')
    exchange = transport.http_verify(out, spans['HTTP'], rows, packets) if state == 'approved' else None
    if state != 'approved': require(not packets and not rows, 'whole failed boot has zero TCP/HTTP')
    if selector == 'dhcp':
        require(len(leases) == 4 and [(v['direction'], v['kind']) for v in leases] == [('TX', 1), ('RX', 2), ('TX', 3), ('RX', 5)] and len({v['xid'] for v in leases}) == 1, 'one complete true DORA acquisition')
        require(all(v['ciaddr'] == bytes(4) for v in leases) and leases[2]['options'][50] == raw.ADDRESS and leases[2]['options'][54] == raw.SERVER1 and all(a['ordinal'] < b['ordinal'] for a,b in zip(leases, leases[1:])), 'actual DORA chosen server/address and independent causal order')
        for value in leases[1::2]:
            require(value['yiaddr'] == raw.ADDRESS and value['options'][6] == raw.DNS1 and {k: int.from_bytes(value['options'][k], 'big') for k in (51, 58, 59)} == {51: 1200, 58: 600, 59: 900}, 'independently parsed ordinary-second long lease and DNS options')
        ready = re.findall(r'^CLI_ENTROPY_DHCP_READY child=([0-9]+) obtained=([0-9]+) renew=([0-9]+) rebind=([0-9]+) expires=([0-9]+)$', out, re.M)
        require(len(ready) == 1 and tuple(int(v)-int(ready[0][1]) for v in ready[0][2:]) == (600000, 900000, 1200000), 'applied long lease uses unchanged milliseconds service')
        status = re.findall(r'^CLI_ENTROPY_DHCP_WINDOW name=([A-Z]+) state_before=1 state_after=1 service_before=([0-9]+) service_after=([0-9]+)$', out, re.M)
        require(tuple(v[0] for v in status) == ROSTER and all(int(v[1]) <= int(v[2]) < int(ready[0][2]) for v in status) and 'CLI_ENTROPY_DHCP_STOP enabled=0 state=2 detail=1\n' in out and re.search(r'^CLI_ENTROPY_DHCP_REAP kill=0 status=[0-9]+$', out, re.M), 'applied identity stays Ready through all commands then daemon reap and user Stop')
    else: require(not leases, 'fixed selector acquires zero DHCP leases')
    lifecycle = re.findall(r'^EXTERNAL_NETWORK_LIFECYCLE actors=0 sockets=0 references=0 tx=([0-9]+) rx=([0-9]+) dropped=([0-9]+) irq=([0-9]+)$', out, re.M)
    require(len(lifecycle) == out.count('EXTERNAL_NETWORK_LIFECYCLE ') == 1 and list(map(int, lifecycle[0][:2])) == [totals['TX'], totals['RX']] and min(totals.values()) > 240 and int(lifecycle[0][3]) > 0, 'original zero-reference IRQ lifecycle and exact full byte accounting')
    return dict(selector=selector, state=state, commands=4, children=children, frames=len(frames), dns_queries=len(dns)//2, http_requests=len(rows), provider=accounting, nonces={k:v['nonce'] for k,v in nonces.items()}, tx_bytes=totals['TX'], rx_bytes=totals['RX'], echo_rounds=2, http=exchange, dhcp_dora=bool(leases))


def controls(out, backend, rows, selector, state):
    verify(out, backend, rows, selector, state); rejected = []
    cases = [('missing-echo-round', out.replace('CLI_ENTROPY_ECHO_ROUND round=2 sent=160 received=160\n', '', 1), backend), ('bad-echo-close', out.replace('CLI_ENTROPY_ECHO_END close=0', 'CLI_ENTROPY_ECHO_END close=1', 1), backend), ('wrong-public-status', re.sub(r'(CLI_ENTROPY_END name=LITERAL status=)-?[0-9]+', r'\g<1>99', out, count=1), backend), ('bad-capability-provenance', out.replace('readable=true inherited=', 'readable=false inherited=', 1), backend), ('missing-summary', re.sub(r'^NETWORK_CLI_ENTROPY_SUMMARY .*\n', '', out, flags=re.M), backend)]
    if state == 'approved':
        read = records(out, 'NETWORK_CLI_ENTROPY_READ')[0]; old = 'nonce=' + read['nonce']; changed = out[:read['_offset']] + out[read['_offset']:].replace(old, 'nonce=' + str((int(read['nonce']) + 1) % 65536), 1)
        cases += [('seed-to-wire-id-binding', changed, backend), ('full-seed16-required', out.replace('seed_bytes=16', 'seed_bytes=2', 1), backend), ('no-incomplete-publication', out.replace('result=64 published=true', 'result=-11 published=true', 1), backend)]
    if backend:
        altered = copy.deepcopy(backend); altered.pop(); cases.append(('complete-independent-backend', out, altered))
    for name, changed, events in cases:
        require(changed != out or events != backend, 'real evidence mutation: ' + name)
        try: verify(changed, events, rows, selector, state)
        except (AssertionError, KeyError, ValueError, StopIteration): rejected.append(name)
        else: raise AssertionError('accepted altered CLI entropy evidence: ' + name)
    return rejected
