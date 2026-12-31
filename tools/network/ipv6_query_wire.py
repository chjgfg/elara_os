"""Replay the three real ip processes against the two-epoch SLAAC peer."""
import re
import ipv6_slaac_wire as slaac

require = slaac.require
WINDOWS = [('ACTIVE', 'SLAAC_WAIT_END', 'NET_SHELL_MEMORY_BEGIN', 1),
           ('CONFIRMED', 'SLAAC_NUD_END', 'PING6_COMMAND_1_BEGIN', 1),
           ('DENIED', 'PING6_COMMAND_3_END', 'PING6_BASELINE_DNS_0_BEGIN', 2)]


def commands(run):
    sent = run['uart_commands']
    require(sum(c.startswith('/bin/ip') for c in sent) == 3, 'query6-command-count')
    for label, before, after, index in WINDOWS:
        start = sent.index('echo '+before)
        require(sent[start:start+6] == ['echo '+before, 'echo QUERY6_'+label+'_BEGIN',
                '/bin/ip -6 status net'+str(index), 'status', 'echo QUERY6_'+label+'_END', 'echo '+after],
                'query6-command')


def verify(raw, events, mode):
    require(mode == 'prefix', 'query6-profile')
    result = slaac.verify(raw, events, mode)
    # Prior replay checks both PIOs (A without L), DAD, Echo, NS and solicited NA.
    origin = int(re.findall(r'^RS_RA now_ms=(\d+) ', raw, re.M)[1])
    active = int(re.findall(r'^SLAAC_STATE now_ms=(\d+) data=Retained state=CandidatePreferred', raw, re.M)[-1])
    echo = [int(x) for x in re.findall(r'^SLAAC_ECHO now_ms=(\d+) ', raw, re.M)]
    confirmed, deadline = map(int, re.search(
        r'^NUD_NEIGHBOR now_ms=(\d+) .*state: Reachable \{ until: (\d+) \}, router: true', raw, re.M).groups())
    require(raw.count('QUERY6_') == 6, 'query6-roster')
    now, pids = [], []
    for label, before, after, _ in WINDOWS:
        head = before+'\nshell>\nQUERY6_'+label+'_BEGIN\nshell>\nforeground='
        tail = '\nshell>\nQUERY6_'+label+'_END\nshell>\n'+after+'\n'
        require(raw.count(head) == raw.count(tail) == 1 and raw.index(head) < raw.index(tail), 'query6-order')
        pid, _, body = raw.split(head)[1].split(tail)[0].partition('\n')
        require(re.fullmatch('[1-9][0-9]*', pid) and raw.count('\nforeground='+pid+'\n') == 1, 'query6-process')
        pids.append(int(pid))
        if label == 'DENIED':
            require(body == 'ip: IPv6 query error=13\nshell>\n1', 'query6-permission')
            continue
        stamp = re.match(r'net1 up now_ms=(\d+) ', body)
        require(stamp, 'query6-interface')
        now.append(int(stamp[1]))
        neighbor = 'stale router=1' if label == 'ACTIVE' else 'reachable router=1 deadline_ms='+str(deadline)
        require(body == '\n'.join([
            f'net1 up now_ms={now[-1]} ra=on nud=on slaac=preferred rs=router-received accepted=1',
            'static fe80:0:0:0:0:0:0:1/64 dad=passed',
            'autonomous 2001:db8:1:0:0:0:0:11/128 dad=passed generation=2 activated=1 '
            f'preferred_until_ms={origin+180000} valid_until_ms={origin+300000}',
            f'ra default via fe80:0:0:0:0:0:0:63 valid_until_ms={origin+300000}',
            'neighbor fe80:0:0:0:0:0:0:63 state='+neighbor, 'shell>', '0']), 'query6-'+label)
    foreground = [int(n) for n in re.findall(r'^foreground=(\d+)$', raw.split('PING6_BASELINE_DNS_0_BEGIN')[0], re.M)]
    require(all(a < b for a,b in zip(foreground, foreground[1:])), 'query6-process')
    require(active <= now[0] <= echo[0] < confirmed <= now[1] <= echo[1] and now[1] < deadline, 'query6-clock')
    return dict(result, query_ms=now, query_pids=pids, denied_errno=13, reachable_until=deadline,
                preferred_until=origin+180000, valid_until=origin+300000)


def controls(raw, events, mode):
    result = verify(raw, events, mode)
    rejected = slaac.controls(raw, events, mode)
    a, b, _ = result['query_pids']
    cases = [
        ('QUERY6_ACTIVE_BEGIN', '', 'roster'),
        ('QUERY6_ACTIVE_END', 'QUERY6_ACTIVE_END\nQUERY6_ACTIVE_END', 'roster'),
        ('QUERY6_CONFIRMED_BEGIN', 'QUERY6_OTHER_BEGIN', 'order'),
        (f'foreground={b}\nnet1', f'foreground={a}\nnet1', 'process'),
        ('net1 up now_ms=', 'net2 up now_ms=', 'interface'),
        (f"net1 up now_ms={result['query_ms'][0]} ", 'net1 up now_ms=0 ', 'clock'),
        ('generation=2 activated=', 'generation=1 activated=', 'ACTIVE'),
        ('/128 dad=passed', '/64 dad=passed', 'ACTIVE'),
        ('/64 dad=passed', '/64 dad=queued', 'ACTIVE'),
        ('preferred_until_ms=', 'preferred_until_ms=9', 'ACTIVE'),
        (' valid_until_ms=', ' valid_until_ms=9', 'ACTIVE'),
        ('via fe80:0:0:0:0:0:0:63 valid_until_ms=', 'via fe80:0:0:0:0:0:0:63 valid_until_ms=0', 'ACTIVE'),
        ('state=stale router=1', 'state=reachable router=1', 'ACTIVE'),
        ('state=reachable router=1', 'state=reachable router=0', 'CONFIRMED'),
        ('router=1 deadline_ms=', 'router=1 deadline_ms=9', 'CONFIRMED'),
        ('ip: IPv6 query error=13', 'net2 up\nip: IPv6 query error=13', 'permission'),
        ('error=13\nshell>\n1\nshell>\nQUERY6', 'error=13\nshell>\n0\nshell>\nQUERY6', 'permission'),
    ]
    for old, new, gate in cases:
        require(old in raw and new != old, 'query6-effective-mutation')
        try:
            verify(raw.replace(old, new, 1), events, mode)
        except AssertionError as error:
            require(str(error) == 'query6-'+gate, 'query6-wrong-gate:'+gate+':'+str(error))
            rejected.append(str(error))
        else:
            raise AssertionError('query6-control-accepted:'+gate)
    return rejected
