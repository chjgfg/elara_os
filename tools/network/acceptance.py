"""In-process network-core acceptance. Does not configure or open host networking.

Compilers and test binaries are the only child processes. Mutation sources stay
in memory and reach rustc through stdin; executable build products stay in target/.
Run with Python -X utf8 -u. No third-party Python dependencies are needed.
"""
from __future__ import annotations
import argparse
from datetime import datetime, timezone
import hashlib
import json
import os
import posixpath
from pathlib import Path
import re
import struct
import subprocess
import sys
import time
import census

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[2]
OUTPUT = ROOT / "target/network"
SOURCE = ROOT / "src/network"


def require(condition, message):
    if not condition:
        raise AssertionError(message)


def run(args, *, source=None, expected=0):
    args = [str(arg) for arg in args]
    print("COMMAND", subprocess.list2cmdline(args), flush=True)
    start = time.monotonic()
    compiler_temp = OUTPUT / "compiler-temp"
    compiler_temp.mkdir(parents=True, exist_ok=True)
    environment = dict(os.environ, TMP=str(compiler_temp), TEMP=str(compiler_temp), TMPDIR=str(compiler_temp),
                       CARGO_INCREMENTAL="0")
    if source is not None:
        result = subprocess.run(args, input=source, text=True, encoding="utf-8", cwd=ROOT, env=environment)
        code, output = result.returncode, ""
    else:
        child = subprocess.Popen(args, cwd=ROOT, env=environment, stdout=subprocess.PIPE,
                                 stderr=subprocess.STDOUT, text=True, encoding="utf-8", errors="strict")
        lines = []
        for line in child.stdout:
            print(line, end="", flush=True)
            lines.append(line)
        code, output = child.wait(), "".join(lines)
    seconds = round(time.monotonic() - start, 3)
    print("COMMAND_EXIT", code, "seconds", seconds, flush=True)
    require(code == expected, f"expected exit {expected}, got {code}: {args[0]}")
    return {"command": args, "exit": code, "seconds": seconds, "output": output}


def snapshot():
    paths = sorted([*SOURCE.rglob("*.rs"), *ROOT.glob("tests/**/*.rs"),
                    *ROOT.glob("src/**/*.rs"), ROOT / "Cargo.toml", ROOT / "Cargo.lock",
                    Path(__file__), ROOT / "README.md", ROOT / "docs/network.md"],
                   key=lambda p: p.relative_to(ROOT).as_posix())
    rows = {}
    for path in paths:
        rows[path.relative_to(ROOT).as_posix()] = hashlib.sha256(path.read_bytes()).hexdigest()
    digest = hashlib.sha256(json.dumps(rows, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
    return {"files": len(rows), "sha256": digest, "entries": rows}


def checksum(data):
    if len(data) % 2:
        data += b"\0"
    total = sum(struct.unpack("!" + "H" * (len(data) // 2), data))
    while total >> 16:
        total = (total & 65535) + (total >> 16)
    return total ^ 65535


def udp_frame(source, destination, source_port, destination_port, payload):
    udp = struct.pack("!HHHH", source_port, destination_port, len(payload) + 8, 0) + payload
    pseudo = source + destination + struct.pack("!BBH", 0, 17, len(udp))
    check = checksum(pseudo + udp) or 65535
    udp = udp[:6] + struct.pack("!H", check) + udp[8:]
    ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(udp), 0, 0x4000, 64, 17, 0, source, destination)
    ip = ip[:10] + struct.pack("!H", checksum(ip)) + ip[12:] + udp
    ethernet = bytes([2, 0, 0, 0, 0, destination[-1], 2, 0, 0, 0, 0, source[-1]]) + b"\x08\x00" + ip
    return ethernet.ljust(60, b"\0")


def independent_wire(harness):
    payload = b"independent\0vector\xff"
    a, b = bytes([10, 0, 0, 1]), bytes([10, 0, 0, 2])
    am, bm = bytes([2, 0, 0, 0, 0, 1]), bytes([2, 0, 0, 0, 0, 2])
    frame = udp_frame(a, b, 1234, 4321, payload)
    arp = bm + am + b"\x08\x06" + struct.pack("!HHBBH", 1, 0x0800, 6, 4, 2) + am + a + bm + b
    result = run([harness, "--wire", frame.hex(), arp.ljust(60, b"\0").hex()])
    values = dict(line.split("=", 1) for line in result["output"].splitlines() if "_HEX=" in line)
    require(bytes.fromhex(values["RECEIVED_HEX"]) == payload, "independent inbound payload")
    emitted = bytes.fromhex(values["UDP_HEX"])
    require(emitted == udp_frame(b, a, 4321, 1234, payload), "independent outbound Ethernet/IP/UDP byte identity")
    require(checksum(emitted[14:34]) == 0, "independent IPv4 checksum")
    length = struct.unpack_from("!H", emitted, 38)[0]
    require(checksum(b + a + struct.pack("!BBH", 0, 17, length) + emitted[34:34+length]) == 0, "independent UDP checksum")
    request = bytes.fromhex(values["ARP_HEX"])
    expected = b"\xff" * 6 + bm + b"\x08\x06" + struct.pack("!HHBBH", 1, 0x0800, 6, 4, 1) + bm + b + b"\0" * 6 + a
    require(request == expected.ljust(60, b"\0"), "independent ARP request byte identity")
    result["vector"] = {"input_sha256": hashlib.sha256(frame).hexdigest(), "payload_hex": payload.hex(),
                        "outbound_sha256": hashlib.sha256(emitted).hexdigest()}
    return result


def ipv4_fragments(source, destination, protocol, payload, identification, mtu=68):
    frames = []
    step = (mtu - 20) // 8 * 8
    for start in range(0, len(payload), step):
        data = payload[start:start+step]
        flags = start // 8 | (0x2000 if start + len(data) < len(payload) else 0)
        header = struct.pack('!BBHHHBBH4s4s', 0x45, 0, len(data)+20, identification, flags, 64, protocol, 0, source, destination)
        header = header[:10] + struct.pack('!H', checksum(header)) + header[12:]
        ethernet = bytes([2,0,0,0,0,destination[-1],2,0,0,0,0,source[-1]]) + b'\x08\x00'
        frames.append((ethernet + header + data).ljust(60, b'\0'))
    return frames


def independent_fragments(harness):
    a, b = bytes([10,0,0,1]), bytes([10,0,0,2])
    data = bytes(n % 256 for n in range(1472))
    request = udp_frame(a,b,1100,2200,data)[34:]
    incoming = ipv4_fragments(a,b,17,request,0x1234)
    am, bm = bytes([2,0,0,0,0,1]), bytes([2,0,0,0,0,2])
    arp = (bm+am+b'\x08\x06'+struct.pack('!HHBBH',1,0x800,6,4,2)+am+a+bm+b).ljust(60,b'\0')
    result = run([harness,'--fragments',arp.hex(),*(f.hex() for f in reversed(incoming))])
    require('NETWORK_FRAGMENT_WIRE_OK received_bytes=1472 inbound_frames=31 outbound_frames=31' in result['output'], 'independent fragment roundtrip')
    received = [bytes.fromhex(line.split('=',1)[1]) for line in result['output'].splitlines() if line.startswith('FRAGMENT_RECEIVED_HEX=')]
    require(received == [data], 'reversed independent fragments must yield exact binary UDP')
    emitted = [bytes.fromhex(line.split('=',1)[1]) for line in result['output'].splitlines() if line.startswith('FRAGMENT_OUT_HEX=')]
    require(len(emitted)==31,'independent fragment output count')
    identification = struct.unpack_from('!H',emitted[0],18)[0]
    response = udp_frame(b,a,2200,1100,data)[34:]
    require(emitted == ipv4_fragments(b,a,17,response,identification), 'independent exact Ethernet padding/IPv4 flags, ID, offset/checksum and UDP payload/checksum')
    result['vector'] = {'input_frames':31,'output_frames':31,'input_order':'reversed',
                        'payload_sha256':hashlib.sha256(data).hexdigest(),
                        'input_sha256':hashlib.sha256(b''.join(incoming)).hexdigest(),
                        'output_sha256':hashlib.sha256(b''.join(emitted)).hexdigest()}
    return result


def icmp_frame(source, destination, kind, code, quote, rest=b'\0'*4):
    message=bytes([kind,code,0,0])+rest+quote
    message=message[:2]+struct.pack('!H',checksum(message))+message[4:]
    header=struct.pack('!BBHHHBBH4s4s',0x45,0,20+len(message),0,0x4000,64,1,0,source,destination)
    header=header[:10]+struct.pack('!H',checksum(header))+header[12:]
    ethernet=bytes([2,0,0,0,0,destination[-1],2,0,0,0,0,source[-1]])+b'\x08\x00'
    return (ethernet+header+message).ljust(60,b'\0')


def independent_icmp(harness):
    a,b=bytes([10,0,0,1]),bytes([10,0,0,2])
    am,bm=bytes([2,0,0,0,0,1]),bytes([2,0,0,0,0,2])
    arp=(b'\xff'*6+am+b'\x08\x06'+struct.pack('!HHBBH',1,0x800,6,4,1)+am+a+b'\0'*6+b).ljust(60,b'\0')
    closed=udp_frame(a,b,1100,9999,b'quote\0external\xff')
    quoted=udp_frame(b,a,1200,1300,b'original outbound')[14:42]
    notification=icmp_frame(a,b,3,4,quoted,b'\0\0\x05\x00')
    data=bytes(k%256 for k in range(1472))
    first=ipv4_fragments(a,b,17,udp_frame(a,b,1100,9999,data)[34:],0x4567)[0]
    result=run([harness,'--icmp-errors',arp.hex(),closed.hex(),notification.hex(),first.hex()])
    fields=dict(line.split('=',1) for line in result['output'].splitlines() if line.startswith('ICMP_'))
    require(bytes.fromhex(fields['ICMP_PORT_HEX'])==icmp_frame(b,a,3,3,closed[14:42]),'exact independent closed-port ICMP quote/checksums/padding')
    require(bytes.fromhex(fields['ICMP_TIMEOUT_HEX'])==icmp_frame(b,a,11,1,first[14:42]),'exact original first-fragment header in timeout error')
    require(bytes.fromhex(fields['ICMP_UNVERIFIED_QUOTE_HEX'])==quoted,'exact unverified input quote; no PMTU change')
    require('NETWORK_ICMP_WIRE_OK notifications=1 generated=2 mtu_unchanged=68 backend=in_process' in result['output'],'complete ICMP vector program')
    result['vector']={'port_sha256':hashlib.sha256(bytes.fromhex(fields['ICMP_PORT_HEX'])).hexdigest(),
                      'timeout_sha256':hashlib.sha256(bytes.fromhex(fields['ICMP_TIMEOUT_HEX'])).hexdigest(),
                      'quote_sha256':hashlib.sha256(quoted).hexdigest(),'outputs':2,'notifications':1}
    return result


def independent_history(harness):
    a,b=bytes([10,0,0,1]),bytes([10,0,0,2])
    am,bm=bytes([2,0,0,0,0,1]),bytes([2,0,0,0,0,2])
    arp=(b'\xff'*6+am+b'\x08\x06'+struct.pack('!HHBBH',1,0x800,6,4,1)+am+a+b'\0'*6+b).ljust(60,b'\0')
    frame=udp_frame(b,a,1200,1300,b'sent\0independent\xff')
    quote=frame[14:42]
    routed=bytearray(quote)
    routed[1],routed[8]=0xab,7
    routed[10:12]=b'\0\0'
    routed[10:12]=struct.pack('!H',checksum(bytes(routed[:20])))
    wrong=bytearray(quote)
    wrong[27]^=1
    original=icmp_frame(a,b,3,3,quote)
    result=run([harness,'--sent-history',arp.hex(),original.hex(),
                icmp_frame(a,b,3,3,bytes(routed)).hex(),icmp_frame(a,b,3,3,bytes(wrong)).hex()])
    fields=dict(line.split('=',1) for line in result['output'].splitlines() if line.startswith('SENT_'))
    require(bytes.fromhex(fields['SENT_FRAME_HEX'])==frame,'independent recorded Ethernet/IPv4/UDP bytes')
    require(bytes.fromhex(fields['SENT_QUOTE_HEX'])==quote,'record original unmodified IPv4 and transport prefix')
    require('NETWORK_SENT_WIRE_OK recorded=2 notifications=5 expired=2 mtu_unchanged=1500 backend=in_process'
            in result['output'],'all independent sent association outcomes')
    result['vector']={'frame_sha256':hashlib.sha256(frame).hexdigest(),'quote_hex':quote.hex(),
                      'notifications':5,'recorded':2,'expired':2,'routed_quote_hex':bytes(routed).hex(),
                      'mismatched_quote_hex':bytes(wrong).hex()}
    return result


def independent_dns(harness):
    name = b"\x07example\x04test\0"
    alias = b"\x05alias\x04test\0"
    question = name + struct.pack("!HH", 1, 1)
    query = struct.pack("!HHHHHH", 0x1234, 0x100, 1, 0, 0, 0) + question
    cname = b"\xc0\x0c" + struct.pack("!HHIH", 5, 1, 60, len(alias)) + alias
    alias_at = len(query) + 12
    record = struct.pack("!HHHIH", 0xc000 | alias_at, 1, 1, 30, 4) + bytes([10, 9, 8, 7])
    response = struct.pack("!HHHHHH", 0x1234, 0x8180, 1, 2, 0, 0) + question + cname + record
    result = run([harness, "--dns", response.hex()])
    values = dict(line.split("=", 1) for line in result["output"].splitlines() if "_HEX=" in line)
    require(bytes.fromhex(values["DNS_QUERY_HEX"]) == query, "independent DNS query byte identity")
    require(bytes.fromhex(values["DNS_CANONICAL_HEX"]) == alias, "independent compressed CNAME answer")
    require("DNS_RESOLVER_OK address=10.9.8.7 ttl_ms=30000 cache_hit=true" in result["output"], "DNS end-to-end result and TTL")
    result["vector"] = {"query_sha256": hashlib.sha256(query).hexdigest(),
                        "response_sha256": hashlib.sha256(response).hexdigest(), "canonical_hex": alias.hex()}
    return result


def independent_tcp(output):
    """Decode captured Ethernet bytes independently of Rust/smoltcp."""
    packets = []
    for line in output.splitlines():
        if not line.startswith("TCP_FRAME_HEX="):
            continue
        frame = bytes.fromhex(line.split("=", 1)[1])
        require(len(frame) >= 60 and frame[12:14] == b"\x08\x00", "TCP Ethernet header")
        ip = frame[14:]
        require(ip[0] == 0x45 and ip[9] == 6, "TCP IPv4 fixed header and protocol")
        length, fragment = struct.unpack_from("!HH", ip, 2)[0], struct.unpack_from("!H", ip, 6)[0]
        require(40 <= length <= len(ip) and fragment & 0xbfff == 0, "TCP IPv4 length/fragment")
        require(checksum(ip[:20]) == 0, "independent TCP IPv4 checksum")
        segment = ip[20:length]
        require(checksum(ip[12:20] + struct.pack("!BBH", 0, 6, len(segment)) + segment) == 0,
                "independent TCP pseudoheader checksum")
        source, destination, seq, ack = struct.unpack_from("!HHII", segment)
        header, flags = (segment[12] >> 4) * 4, segment[13]
        require(20 <= header <= len(segment) and not flags & 4, "TCP header and absence of reset")
        direction = 0 if ip[12:20] == bytes([10, 0, 0, 1, 10, 0, 0, 2]) else 1
        require(ip[12:20] in (bytes([10, 0, 0, 1, 10, 0, 0, 2]), bytes([10, 0, 0, 2, 10, 0, 0, 1])), "TCP addresses")
        require((source, destination) == ((53000, 80) if direction == 0 else (80, 53000)), "TCP ports")
        require(frame[:12] == bytes([2, 0, 0, 0, 0, 2-direction, 2, 0, 0, 0, 0, 1+direction]), "TCP Ethernet endpoint binding")
        packets.append((direction, seq, ack, flags, segment[header:]))
    require(len(packets) >= 7, "TCP handshake, streams and close capture")
    first, second, third = packets[:3]
    require(first[0] == 0 and first[3] & 0x12 == 2 and not first[4], "client SYN")
    bases = (first[1], second[1])
    require(second[0] == 1 and second[3] & 0x12 == 0x12 and second[2] == (bases[0]+1) % 2**32 and not second[4], "server SYN ACK")
    require(third[0] == 0 and third[3] & 0x12 == 0x10 and third[1] == (bases[0]+1) % 2**32 and third[2] == (bases[1]+1) % 2**32, "third handshake ACK")
    expected = (b"reliable TCP\0request", b"reply after EOF")
    assembled, sent, acknowledged, fin = ({}, {}), [0, 0], [0, 0], [False, False]
    for direction, seq, ack, flags, payload in packets:
        offset = (seq - bases[direction]) % 2**32
        if flags & 0x10:
            seen = (ack - bases[1-direction]) % 2**32
            require(seen <= sent[1-direction], "ACK cannot acknowledge unsent sequence space")
            acknowledged[1-direction] = max(acknowledged[1-direction], seen)
        if flags & 2:
            require(offset == 0 and not payload, "SYN consumes one sequence byte")
        if payload:
            require(1 <= offset and offset + len(payload) <= 1 + len(expected[direction]), "TCP stream sequence bounds")
            for at, value in enumerate(payload, offset - 1):
                require(assembled[direction].get(at, value) == value, "TCP retransmission byte identity")
                assembled[direction][at] = value
        if flags & 1:
            require(offset + len(payload) == len(expected[direction])+1, "FIN after exact stream")
            fin[direction] = True
        sent[direction] = max(sent[direction], offset + len(payload) + bool(flags & 2) + bool(flags & 1))
    for direction in (0, 1):
        require(assembled[direction] == dict(enumerate(expected[direction])), "TCP exact stream without holes")
        require(fin[direction] and acknowledged[direction] == len(expected[direction])+2, "bidirectional FIN acknowledged")
    return {"packets": len(packets), "client_bytes": len(expected[0]), "server_bytes": len(expected[1]),
            "client_sha256": hashlib.sha256(expected[0]).hexdigest(), "server_sha256": hashlib.sha256(expected[1]).hexdigest(),
            "checks": "independent Ethernet/IPv4/TCP, pseudoheader checksums, handshake sequence/ACK, exact binary streams and acknowledged FIN"}


def independent_dns_tcp(harness):
    name, alias = b"\x07example\x04test\0", b"\x05alias\x04test\0"
    question = name + struct.pack("!HH", 1, 1)
    cname = b"\xc0\x0c" + struct.pack("!HHIH", 5, 1, 300, len(alias)) + alias
    address = alias + struct.pack("!HHIH", 1, 1, 300, 4) + bytes([10, 9, 8, 7])
    padding = b"\xc0\x0c" + struct.pack("!HHIH", 16, 1, 300, 600) + b"x" * 600
    response = struct.pack("!HHHHHH", 0x1234, 0x8180, 1, 2, 0, 1) + question + cname + address + padding
    require(512 < len(response) <= 1024, "independent response must exercise TCP-only size")
    result = run([harness, "--dns-tcp", response.hex()])
    require("DNS_TCP_FALLBACK_OK exchanges=2 reused_buffers=true" in result["output"], "fallback executable result")
    canonical = [bytes.fromhex(line.split("=", 1)[1]) for line in result["output"].splitlines()
                 if line.startswith("DNS_TCP_CANONICAL_HEX=")]
    require(canonical == [alias, alias], "independent TCP compressed CNAME result")
    frames = [bytes.fromhex(line.split("=", 1)[1]) for line in result["output"].splitlines()
              if line.startswith("DNS_TCP_PACKET_HEX=")]
    connections, udp = {}, []
    for frame in frames:
        require(frame[0] == 0x45 and len(frame) >= 28, "DNS fallback IPv4 header")
        length, fragment = struct.unpack_from("!HH", frame, 2)[0], struct.unpack_from("!H", frame, 6)[0]
        require(length == len(frame) and fragment & 0xbfff == 0, "DNS fallback IP length/fragment")
        require(checksum(frame[:20]) == 0 and frame[12:20] == bytes([127, 0, 0, 1]) * 2,
                "DNS fallback IP checksum/loopback binding")
        protocol, segment = frame[9], frame[20:]
        require(protocol in (6, 17), "DNS fallback transport protocol")
        require(checksum(frame[12:20] + struct.pack("!BBH", 0, protocol, len(segment)) + segment) == 0,
                "DNS fallback independent transport pseudoheader checksum")
        source, destination = struct.unpack_from("!HH", segment)
        if protocol == 17:
            require(struct.unpack_from("!H", segment, 4)[0] == len(segment), "DNS UDP length")
            udp.append((source, destination, segment[8:]))
            continue
        direction = 0 if destination == 53 else 1
        port = source if direction == 0 else destination
        require((source, destination) == ((port, 53) if direction == 0 else (53, port))
                and port in (54000, 54001), "fresh TCP DNS source port")
        seq, ack = struct.unpack_from("!II", segment, 4)
        header, flags = (segment[12] >> 4) * 4, segment[13]
        require(20 <= header <= len(segment) and not flags & 5, "local abort does not claim FIN or emit residual RST")
        connections.setdefault(port, []).append((direction, seq, ack, flags, segment[header:]))
    require(len(udp) == 4 and len(connections) == 2, "one UDP query/TC per transaction and two fresh TCP connections")
    exchanges = []
    for round in range(2):
        query = struct.pack("!HHHHHH", 0x1234 + round, 0x100, 1, 0, 0, 0) + question
        tc = query[:2] + struct.pack("!H", 0x8380) + query[4:]
        require(udp[round*2:round*2+2] == [(53000, 53, query), (53, 53000, tc)], "exact UDP query and truncation without retries")
        packets = connections[54000 + round]
        require(len(packets) >= 5, "fallback TCP handshake and payload")
        first, second, third = packets[:3]
        require(first[0] == 0 and first[3] == 2 and not first[4], "fallback client SYN")
        bases = first[1], second[1]
        require(second[0] == 1 and second[3] == 0x12 and second[2] == (bases[0]+1) % 2**32, "fallback SYN ACK")
        require(third[0] == 0 and third[3] == 0x10 and third[2] == (bases[1]+1) % 2**32, "fallback third ACK")
        answer = struct.pack("!H", 0x1234 + round) + response[2:]
        expected = struct.pack("!H", len(query)) + query, struct.pack("!H", len(answer)) + answer
        assembled, sent, segments = ({}, {}), [0, 0], [0, 0]
        for direction, seq, ack, flags, payload in packets:
            offset = (seq - bases[direction]) % 2**32
            if flags & 0x10:
                require((ack - bases[1-direction]) % 2**32 <= sent[1-direction], "fallback ACK cannot cover unsent sequence space")
            if payload:
                require(1 <= offset and offset + len(payload) <= len(expected[direction])+1, "DNS TCP framing sequence bounds")
                segments[direction] += 1
                for at, byte in enumerate(payload, offset-1):
                    require(assembled[direction].get(at, byte) == byte, "fallback retransmission identity")
                    assembled[direction][at] = byte
            sent[direction] = max(sent[direction], offset + len(payload) + bool(flags & 2))
        for direction in (0, 1):
            require(assembled[direction] == dict(enumerate(expected[direction])), "exact DNS TCP length prefix and body without gaps")
            require(segments[direction] >= 2, "query and response must span multiple TCP payloads")
        exchanges.append({"source_port": 54000 + round, "packets": len(packets), "payload_segments": segments,
                          "query_sha256": hashlib.sha256(expected[0]).hexdigest(),
                          "response_sha256": hashlib.sha256(expected[1]).hexdigest()})
    result["vector"] = {"response_bytes": len(response), "exchanges": exchanges,
                        "checks": "independent IPv4/UDP/TCP checksums, handshake/ACK/sequence, TC, exact segmented two-byte DNS framing, compressed CNAME and buffer reuse"}
    return result


def inline_source(sources):
    # Resolve the actual source tree, including explicit path attributes. A new
    # child module must never disappear from an stdin-compiled negative control.
    declaration = re.compile(
        r'(?m)^(?P<indent>[ \t]*)(?:#\[path\s*=\s*"(?P<path>[^"]+)"\][ \t]*\n[ \t]*)?'
        r'(?P<visibility>pub(?:\([^)]*\))?[ \t]+)?mod[ \t]+(?P<name>[A-Za-z_][A-Za-z_0-9]*)[ \t]*;[ \t]*$')
    def expand(file, stack):
        require(file not in stack, 'cyclic inline module: '+file)
        parent = posixpath.dirname(file)
        base = parent if posixpath.basename(file) == 'mod.rs' else posixpath.splitext(file)[0]
        def replace(match):
            explicit, name = match['path'], match['name']
            choices = [posixpath.normpath(posixpath.join(parent, explicit))] if explicit else [
                posixpath.join(base, name+'.rs'), posixpath.join(base, name, 'mod.rs')]
            found = [path for path in choices if path in sources]
            require(len(found) == 1, 'exact inline module required: '+file+'::'+name)
            return match['indent']+(match['visibility'] or '')+'mod '+name+' {\n'+expand(found[0], (*stack, file))+'\n}'
        return declaration.sub(replace, sources[file])
    module = expand('mod.rs', ())
    return "#![no_std]\n#![forbid(unsafe_code)]\n#[cfg(test)]\nextern crate std;\npub mod network {\n" + module + "\n}\n"


def controls(rust_flags, prefix=None):
    originals = {path.relative_to(SOURCE).as_posix(): path.read_text(encoding="utf-8") for path in SOURCE.rglob("*.rs")}
    cases = [
        ("ipv4-checksum", "wire.rs", "if checksum(&bytes[..header]) != 0", "if false", "packets::ipv4_checksum_is_required"),
        ("udp-checksum", "wire.rs", "if word(bytes, 6) != 0 && udp_checksum(ip.source, ip.destination, bytes) != 0", "if false", "packets::udp_payload_corruption_is_rejected"),
        ("icmp-checksum", "engine.rs", "if wire::checksum(ip.data) != 0", "if false", "packets::icmp_checksum_is_required"),
        ("ipv4-reserved-flag", "wire.rs", "if flags & 0x8000 != 0", "if false", "packets::malformed_fragments_are_rejected_even_with_valid_checksums"),
        ("interface-instance", "engine.rs", "if id.instance != self.instance\n            || self.interface_generations", "if false\n            || self.interface_generations", "lifecycle::foreign_interface_and_socket_ids_are_rejected"),
        ("socket-generation", "engine.rs", "|| self.socket_generations.get(id.slot) != Some(&id.generation)", "|| false", "lifecycle::reused_interface_and_socket_slots_do_not_revive_old_ids"),
        ("byte-credit", "types.rs", "*left -= bytes;", "let _uncharged_bytes = (left, bytes);", "lifecycle::receive_credit_is_shared_and_malformed_input_still_costs"),
        ("packet-credit", "types.rs", "self.remaining.packets -= 1;", "", "lifecycle::one_packet_credit_cannot_be_spent_twice_across_interfaces"),
        ("arp-sender-binding", "engine.rs", "arp.sender_mac != source", "(arp.sender_mac != source && false)", "packets::ethernet_source_and_arp_shape_are_checked"),
        ("longest-prefix", "engine.rs", "route.prefix > prefix ||", "false ||", "protocols::route_longest_prefix_and_metric_select_gateway_without_changing_ip_destination"),
        ("expired-slot-owner", "engine.rs", "address == hop && now < expires", "address != hop || now < expires", "protocols::neighbor_capacity_and_expiration_are_explicit"),
        ("queue-backpressure", "queue.rs", "self.len == N", "false", "lifecycle::transmit_queue_backpressure_preserves_fifo"),
        ("direct-onlink-route", "engine.rs", "route.gateway.is_none()", "(route.gateway.is_none() && false)", "protocols::direct_onlink_route_outside_connected_prefix_exchanges_arp_and_udp"),
        ("driver-backpressure-commit", "engine.rs", "if matches!(status, TransmitStatus::Accepted) {", "if true {", "lifecycle::driver_backpressure_preserves_head_credit_and_stats"),
        ("driver-budget-preflight", "engine.rs", "budget.check(false, frame.len)?;", "let _ = budget;", "lifecycle::driver_is_not_called_without_byte_or_packet_admission"),
        ("driver-accepted-commit", "engine.rs", "self.take_transmit(interface, budget)?;", "let _not_committed = ();", "lifecycle::driver_acceptance_dequeues_and_charges_exactly_once"),
        ("filter-ingress", "engine.rs", "if decision.action == Action::Drop {\n            return Ok(Receive::Ignored(Ignore::Filtered));", "if false {\n            return Ok(Receive::Ignored(Ignore::Filtered));", "filters::ingress_denial_charges_received_bytes_without_delivery_or_reply"),
        ("filter-egress-auto-reply", "engine.rs", "if decision.action == Action::Drop {\n            self.interface_mut(at)", "if false {\n            self.interface_mut(at)", "filters::automatic_icmp_reply_cannot_bypass_egress_policy"),
        ("filter-before-arp", "engine.rs", "if decision.action == Action::Drop {\n            let stats", "if { let _ = decision; false } {\n            let stats", "filters::rejected_ip_send_cannot_publish_arp_or_neighbor_state"),
        ("filter-queue-revocation", "engine.rs", "if decision.action == Action::Allow {", "if true {", "filters::policy_replacement_purges_forbidden_queue_and_preserves_survivor_order"),
        ("filter-source-prefix", "filter.rs", "prefix.contains(s)", "{ let _ = (prefix, s); true }", "filters::source_prefix_destination_prefix_and_udp_port_ranges_are_enforced"),
        ("filter-port-range", "filter.rs", "range.contains(d)", "{ let _ = (range, d); true }", "filters::ordered_first_match_and_explicit_defaults_are_effective"),
        ("dns-source", "dns/mod.rs", "info.source != self.config.server", "false", "dns::tests::mismatched_source_id_question_and_class_cannot_complete"),
        ("dns-id", "dns/wire.rs", "word(bytes, 0)? != id", "{ let _ = id; false }", "dns::tests::parser_requires_expected_transaction_question_type_and_class"),
        ("dns-question", "dns/wire.rs", "name(bytes, &mut cursor)? != wanted", "{ let _ = name(bytes, &mut cursor)?; false }", "dns::tests::parser_requires_expected_transaction_question_type_and_class"),
        ("dns-expiration", "dns/mod.rs", "now < e.answer.valid_until_ms", "true", "dns::tests::actual_udp_query_answer_and_cache_expiration"),
        ("dns-pointer", "dns/wire.rs", "next < 12 || next >= at", "next < 12", "dns::tests::forward_compression_pointer_is_rejected_even_if_name_would_decode"),
        ("dns-negative-ttl", "dns/wire.rs", "record.ttl.min(ttl(bytes, record.end - 4)?).min(minimum)", "record.ttl.min(minimum)", "dns::tests::soa_negative_ttl_is_minimum_and_unrelated_zone_cannot_cache"),
        ("dns-cancel-purge", "dns/mod.rs", "self.purge(network, self.pending[slot].expect(\"validated query\").nonce)?;", "let _ = network;", "dns::tests::per_query_purge_preserves_other_query_and_unrelated_fifo"),
        ("udp-close-purge", "engine.rs", "self.purge_udp_transmit(socket, |_| true)?;", "", "dns::tests::cancel_and_close_purge_owned_packets_preserve_other_fifo"),
        ("tcp-checksum", "wire.rs", "if !packet.verify_checksum(", "if false && !packet.verify_checksum(", "tcp::tests::tcp_ingress_checksum_and_budget_are_required_before_delivery"),
        ("tcp-epoch", "engine.rs", "|| i.tcp_epoch != lease.epoch", "", "tcp::tests::invalid_configuration_clock_and_open_failure_leave_registration_reusable"),
        ("tcp-staging-commit", "tcp/mod.rs", "self.outgoing.pop();\n                    *queued += 1;", "*queued += 1;", "tcp::tests::accepted_tcp_staging_is_committed_exactly_once"),
        ("tcp-abort-purge", "tcp/mod.rs", "        self.purge_staged(entry);\n        Ok(())\n    }\n    fn purge_staged", "        Ok(())\n    }\n    fn purge_staged", "tcp::tests::abort_purges_staged_and_core_owned_copies_and_rejects_old_id"),
        ("tcp-timeout-purge", "tcp/mod.rs", "        self.purge_staged(entry);\n        Ok(())\n    }\n    fn purge_staged", "        Ok(())\n    }\n    fn purge_staged", "tcp::tests::timeout_retires_tcp_copies_even_while_core_output_is_backpressured"),
        ("tcp-port-policy", "filter.rs", "6 => Some(wire::tcp(&packet)?),", "6 => None,", "tcp::tests::tcp_egress_port_policy_blocks_before_any_arp"),
        ("tcp-timer-fairness", "tcp/mod.rs", "self.maintain(time, network.tcp_config(self.lease)?.mtu());", "{ let mtu = network.tcp_config(self.lease)?.mtu(); let mut maintenance = device::Device::empty(&mut self.outgoing, mtu); self.interface.poll_egress(time, &mut maintenance, &mut self.sockets); if false { self.maintain(time, mtu); } }", "tcp::tests::busy_first_socket_cannot_starve_another_sockets_expiry"),
        ("dns-auto-tcp", "dns/stream.rs", "p.transport == Transport::Udp && p.result == Some(Err(Failure::TcpRequired))", "false", "dns::tests::automatic_tcp_fallback_preserves_binary_framing_ttl_and_reuses_buffers"),
        ("dns-tcp-prefix", "dns/stream.rs", "&(length as u16).to_be_bytes()", "&((length + 1) as u16).to_be_bytes()", "dns::tests::automatic_tcp_fallback_preserves_binary_framing_ttl_and_reuses_buffers"),
        ("dns-tcp-stop-udp", "dns/mod.rs", "p.transport != Transport::Udp\n                || p.result.is_some()", "p.result.is_some()", "dns::tests::automatic_tcp_fallback_preserves_binary_framing_ttl_and_reuses_buffers"),
        ("dns-tcp-ttl-cap", "dns/stream.rs", "ttl.min(resolver.config.max_ttl_seconds)", "ttl", "dns::tests::automatic_tcp_fallback_preserves_binary_framing_ttl_and_reuses_buffers"),
        ("dns-tcp-cancel-purge", "dns/stream.rs", ".retire(network, self.socket, tcp::Remove::AbortUnconfirmed)", ".state(network, self.socket)", "dns::tests::fallback_port_wait_cannot_extend_deadline_and_cancel_purges_tcp_before_id_release"),
        ("tcp-retain-buffers", "tcp/mod.rs", "self.retired[at] = Some(self.sockets.remove(handle));", "self.sockets.remove(handle);", "tcp::tests::reserved_buffers_survive_many_timeouts_without_reviving_old_ids_or_ports"),
        ("tcp-reuse-generation", "tcp/mod.rs", "let generation = self.generations[id.slot]\n            .checked_add(1)\n            .ok_or(Failure::Capacity)?;", "let generation = self.generations[id.slot];", "tcp::tests::reserved_buffers_survive_many_timeouts_without_reviving_old_ids_or_ports"),
        ("tcp-reuse-port", "tcp/mod.rs", "self.unused_port(port)?;\n        network.tcp_route", "network.tcp_route", "tcp::tests::reserved_buffers_survive_many_timeouts_without_reviving_old_ids_or_ports"),
        ("tcp-reconnect-reno", "tcp/mod.rs", "self.sockets\n            .get_mut::<protocol::Socket>(handle)\n            .set_congestion_control(protocol::CongestionControl::Reno);\n        let result", "let result", "tcp::tests::reused_active_and_passive_connections_start_with_fresh_congestion_windows"),
        ("tcp-relisten-reno", "tcp/mod.rs", "self.sockets\n            .get_mut::<protocol::Socket>(handle)\n            .set_congestion_control(protocol::CongestionControl::Reno);\n        if self", "if self", "tcp::tests::reused_active_and_passive_connections_start_with_fresh_congestion_windows"),
        ("tcp-channel-instance", "tcp/mod.rs", "|| self.lease.interface.instance != network.instance_id()", "", "dns::tests::attached_channel_teardown_survives_revocation_without_consuming_foreign_ownership"),
        ("dns-channel-revocation", "tcp/mod.rs", "Err(Error::StaleInterface | Error::StaleTransport) => {}", "Err(Error::StaleInterface | Error::StaleTransport) => { self.remove(network, id, Remove::AbortUnconfirmed)?; }", "dns::tests::attached_channel_teardown_survives_revocation_without_consuming_foreign_ownership"),
    ]
    cases += [
        ("fragment-header-deny", "filter.rs", "if self.ingress == Action::Drop {", "if false {", "fragments::definite_header_deny_never_reserves_reassembly_but_prior_port_allow_defers"),
        ("fragment-global-ids", "fragment.rs", "identifier(&IDENTIFIERS)?", "{ let _ = &IDENTIFIERS; 0u16 }", "fragments::non_atomic_ids_are_unique_across_networks_and_exhaustion_never_wraps"),
        ("fragment-overlap", "fragment.rs", "|| (start..end).any(|n| entry.present[n / 8] & (1 << (n % 8)) != 0)", "|| ((start..end).any(|n| entry.present[n / 8] & (1 << (n % 8)) != 0) && false)", "fragments::overlap_duplicate_and_terminal_conflict_poison_the_tuple_until_absolute_deadline"),
        ("fragment-poison", "fragment.rs", "entry.poisoned = true;", "entry.poisoned = false;", "fragments::overlap_duplicate_and_terminal_conflict_poison_the_tuple_until_absolute_deadline"),
        ("fragment-expiry", "engine.rs", "self.expire_reassemblies(now);", "", "fragments::capacity_never_evicts_live_tuples_and_time_is_not_refreshed_by_traffic"),
        ("fragment-key-id", "fragment.rs", "identification: ip.identification,", "identification: ip.identification.wrapping_mul(0),", "fragments::identification_and_protocol_are_part_of_the_reassembly_key"),
        ("fragment-key-protocol", "fragment.rs", "protocol: ip.protocol,", "protocol: 0,", "fragments::identification_and_protocol_are_part_of_the_reassembly_key"),
        ("fragment-source-mac", "fragment.rs", "|| entry.source_mac != source_mac", "|| (entry.source_mac != source_mac && false)", "fragments::full_tuple_and_ethernet_source_bind_each_record"),
        ("fragment-tx-cursor", "engine.rs", "if next == 0 {", "if true {", "fragments::fragment_backpressure_rejection_and_credit_do_not_advance_or_dequeue_fifo"),
        ("fragment-alignment", "fragment.rs", "let amount = ((mtu - 20) / 8 * 8).min(length - self.offset);", "let amount = (mtu - 20).min(length - self.offset);", "fragments::odd_mtu_rounds_nonfinal_payload_down_to_eight_bytes_and_keeps_last_padding_zero"),
        ("fragment-offset", "fragment.rs", "(self.offset / 8) as u16", "(self.offset / 8).wrapping_mul(0) as u16", "fragments::odd_mtu_rounds_nonfinal_payload_down_to_eight_bytes_and_keeps_last_padding_zero"),
        ("fragment-padding", "fragment.rs", "let mut frame = Frame::empty();", "let mut frame = self.frame.clone();", "fragments::odd_mtu_rounds_nonfinal_payload_down_to_eight_bytes_and_keeps_last_padding_zero"),
        ("fragment-wire-cost", "fragment.rs", "bytes += (header + 20 + amount).max(if header == 14 { 60 } else { 0 });", "bytes += 20 + amount;", "fragments::egress_policy_and_close_retire_every_remaining_fragment_at_original_ports"),
        ("fragment-id-exhaustion", "fragment.rs", "n <= u16::MAX as u64", "n < u64::MAX", "fragments::non_atomic_ids_are_unique_across_networks_and_exhaustion_never_wraps"),
        ("fragment-socket-retirement", "engine.rs", "self.reassembly.clear(interface, Some(17));", "let _ = interface;", "fragments::ingress_retirement_on_policy_link_socket_and_interface_changes_is_explicit"),
        ("fragment-port-policy", "engine.rs", "if decision.action == Action::Drop {\n                            Ok(Receive::Ignored(Ignore::Filtered))", "if false {\n                            Ok(Receive::Ignored(Ignore::Filtered))", "fragments::transport_checksum_and_complete_port_policy_are_mandatory_after_reassembly"),
    ]
    cases += [
        ("icmp-error-checksum", "engine.rs", "if wire::checksum(ip.data) != 0", "if false", "icmp_errors::error_checksum_code_and_minimum_quote_are_required"),
        ("icmp-quote-checksum", "icmp/mod.rs", "|| wire::checksum(&quoted[..20]) != 0", "|| false", "icmp_errors::malformed_or_nonlocal_quotes_cannot_publish_notifications"),
        ("icmp-quote-local", "icmp/mod.rs", "if quote.source() != local", "if (quote.source() != local && false)", "icmp_errors::malformed_or_nonlocal_quotes_cannot_publish_notifications"),
        ("icmp-quote-offset", "icmp/mod.rs", "|| wire::word(quoted, 6) & 0x9fff != 0", "|| false", "icmp_errors::malformed_or_nonlocal_quotes_cannot_publish_notifications"),
        ("icmp-no-recursive-error", "icmp/mod.rs", "if bytes[9] == 1 && is_error(bytes[20])", "if false", "icmp_errors::no_first_poisoned_and_icmp_error_assemblies_expire_without_recursive_reply"),
        ("icmp-rate-consume", "icmp/mod.rs", "self.tokens -= 1;", "", "icmp_errors::error_rate_limit_is_global_survives_interface_recreation_and_refills_exactly"),
        ("icmp-rate-refill", "icmp/mod.rs", "let refills = elapsed / ERROR_REFILL_MS;", "let refills = elapsed.wrapping_mul(0);", "icmp_errors::error_rate_limit_is_global_survives_interface_recreation_and_refills_exactly"),
        ("icmp-expiry-first", "fragment.rs", "} else if !entry.first {", "} else if !entry.first && false {", "icmp_errors::no_first_poisoned_and_icmp_error_assemblies_expire_without_recursive_reply"),
        ("icmp-expiry-poison", "fragment.rs", "if entry.poisoned {", "if entry.poisoned && false {", "icmp_errors::no_first_poisoned_and_icmp_error_assemblies_expire_without_recursive_reply"),
        ("icmp-notification-capacity", "engine.rs", "if self.interface_mut(at).errors.push(notification).is_err() {", "if { let _ = notification; false } {", "icmp_errors::notification_fifo_capacity_revocation_and_identity_are_enforced"),
        ("icmp-notification-revoke", "engine.rs", "self.interface_mut(at).errors.clear();", "", "icmp_errors::notification_fifo_capacity_revocation_and_identity_are_enforced"),
        ("icmp-original-quote", "fragment.rs", "packet,\n                quote,", "quote: { let _ = quote; packet.bytes[..28].try_into().expect(\"canonical quote\") },\n                packet,", "icmp_errors::reassembled_closed_udp_quotes_original_first_header_not_canonical_header"),
        ("deferred-quote", "engine/deferred.rs", "quote: QuotedPacket::from_bytes(quote)", "quote: { let _ = quote; QuotedPacket::from_bytes(&[0; 28]) }", "deferred_errors::arp_learning_wakes_owned_quote_before_retry_and_transfers_exactly_once"),
        ("deferred-capacity", "engine/deferred.rs", ".position(Option::is_none)\n                .ok_or(Error::DeferredErrorFull)?", ".position(Option::is_none).unwrap_or(0)", "deferred_errors::capacity_preserves_all_tickets_and_completed_metadata_until_taken"),
        ("deferred-expiry", "engine/deferred.rs", "if now >= expires_at)", "if now > expires_at)", "deferred_errors::zero_work_scans_all_absolute_deadlines_and_never_sends_expired_payloads"),
        ("deferred-absolute-deadline", "engine/deferred.rs", "                                expires_at,", "                                expires_at: { let _ = expires_at; now.saturating_add(ERROR_DEADLINE_MS) },", "deferred_errors::repeated_backpressure_and_rate_wait_never_extend_original_deadline"),
        ("deferred-work-limit", "engine/deferred.rs", "if report.attempted >= work_limit.min(DEFERRED_ERRORS)", "if report.attempted >= work_limit.min(DEFERRED_ERRORS) && false", "deferred_errors::one_work_round_robin_cannot_starve_other_tickets_or_bypass_shared_limiter"),
        ("deferred-round-robin", "engine/deferred.rs", "self.pending_error_cursor = (slot + 1) % DEFERRED_ERRORS;", "self.pending_error_cursor = start;", "deferred_errors::one_work_rotates_past_repeatedly_backpressured_head"),
        ("deferred-instance", "engine/deferred.rs", "if id.instance != self.instance", "if (id.instance != self.instance && false)", "deferred_errors::foreign_ids_and_stale_slots_cannot_query_cancel_or_take_ownership"),
        ("deferred-revoke", "engine/deferred.rs", "entry.interface == id && matches!", "(entry.interface == id && false) && matches!", "deferred_errors::policy_down_and_remove_revoke_only_original_interface_and_never_revive"),
        ("deferred-retry-limiter", "engine/deferred.rs", "let attempt = self.try_error_reply(at, kind, quote.as_bytes());", "self.error_limiter = icmp::Limiter::new(); let attempt = self.try_error_reply(at, kind, quote.as_bytes());", "deferred_errors::one_work_round_robin_cannot_starve_other_tickets_or_bypass_shared_limiter"),
        ("deferred-generation", "engine/deferred.rs", ".checked_add(1)", ".checked_add(0)", "engine::deferred::tests::ticket_generation_exhaustion_never_wraps_or_reserves_another_slot"),
        ("deferred-terminal-ownership", "engine/deferred.rs", "            .state = PendingState::Complete(result);", "            .state = PendingState::Complete(result); self.pending_errors[slot] = None;", "deferred_errors::arp_learning_wakes_owned_quote_before_retry_and_transfers_exactly_once"),
    ]
    cases += [
        ("sent-commit", "engine/history.rs", "self.sent_history.commit(prepared)", "{ let _ = prepared; self.sent_history.commit(Prepared::Exempt(TrackingExemption::UnsupportedOrigin)) }", "sent_history::accepted_backend_handoff_is_required_and_exactly_once"),
        ("sent-backpressure", "engine/history.rs", "TransmitStatus::Backpressured => Ok(RecordedTransmit::Backpressured)", "TransmitStatus::Backpressured => { self.sent_history.commit(prepared); Ok(RecordedTransmit::Backpressured) }", "sent_history::accepted_backend_handoff_is_required_and_exactly_once"),
        ("sent-capacity", "history/mod.rs", ".ok_or(Error::SentHistoryFull)?", ".unwrap_or(0)", "sent_history::capacity_rejects_before_backend_and_retains_fifo_budget_and_live_ids"),
        ("sent-expiry", "history/mod.rs", "now >= p.expires_at", "now > p.expires_at", "sent_history::absolute_expiry_and_clock_reversal_cannot_revive_history"),
        ("sent-deadline", "history/mod.rs", "now.checked_add(SENT_PACKET_MS).ok_or(Error::TimeOverflow)?", "now.checked_add(0).ok_or(Error::TimeOverflow)?", "sent_history::overflow_never_calls_backend_consumes_queue_or_creates_record"),
        ("sent-instance", "history/mod.rs", "id.instance != instance ||", "(id.instance != instance && false) ||", "sent_history::foreign_packet_ids_cannot_inspect_forget_or_advance_another_history"),
        ("sent-generation", "history/mod.rs", ".checked_add(1)", ".checked_add(0)", "history::tests::generation_exhaustion_and_forged_slots_never_wrap_or_reserve"),
        ("sent-interface", "history/mod.rs", "entry.interface == interface", "(entry.interface == interface || true)", "history::tests::generation_exhaustion_and_forged_slots_never_wrap_or_reserve"),
        ("sent-transport-prefix", "history/mod.rs", "a[12..28] == b[12..28]", "a[12..20] == b[12..20]", "sent_history::immutable_quote_fields_and_all_transport_prefix_bytes_are_required"),
        ("sent-ip-key", "history/mod.rs", "a[2..8] == b[2..8]", "(a[2..8] == b[2..8] || true)", "sent_history::immutable_quote_fields_and_all_transport_prefix_bytes_are_required"),
        ("sent-ambiguity", "history/mod.rs", "if count > 1 {", "if count > 1 && false {", "sent_history::duplicate_keys_are_ambiguous_and_never_apply_path_or_tcp_changes"),
        ("sent-ingest-freeze", "engine/history.rs", "self.interface_mut(at).errors.pop().ok_or(Error::WouldBlock)", "{ let mut notice = self.interface_mut(at).errors.pop().ok_or(Error::WouldBlock)?; notice.association = self.sent_history.associate(id, notice.error.quote, self.now); Ok(notice) }", "sent_history::receive_association_is_frozen_before_later_transmit"),
        ("sent-untracked", "engine.rs", "self.invalidate_sent(interface);", "if false { self.invalidate_sent(interface); }", "sent_history::raw_handoff_invalidates_potentially_confused_retained_candidates"),
        ("sent-udp-revoke", "engine.rs", "if owner == socket)", "if owner == socket && false)", "sent_history::close_policy_down_and_remove_revoke_original_ownership"),
        ("sent-tcp-revoke", "engine.rs", "if transport_epoch == lease.epoch && port.is_none_or(|p| p == local_port))", "if transport_epoch == lease.epoch && false && port.is_none_or(|p| p == local_port))", "tcp::tests::recorded_tcp_origin_is_original_lease_and_abort_revokes_without_applying_error"),
        ("sent-noninitial-fragment", "engine/history.rs", "if ip.offset != 0 {", "if ip.offset != 0 && false {", "sent_history::only_first_fragment_uses_history_even_when_all_slots_are_live"),
        ("sent-forget-notice", "engine/history.rs", "if p.id == id)", "if p.id == id && false)", "sent_history::malformed_short_budget_and_notification_full_cannot_replace_live_candidates"),
    ]
    results = []
    for name, file, old, new, test in cases:
        if prefix is not None and not name.startswith(prefix):
            continue
        require(originals[file].count(old) == 1, "mutation anchor drift: " + name)
        changed = dict(originals)
        changed[file] = changed[file].replace(old, new, 1)
        executable = OUTPUT / ("control-" + name + ".exe")
        compile_result = run(["rustc", "--edition=2021", "--test", "--crate-name", "network_control",
                              "-D", "warnings", *rust_flags, "-", "-o", executable], source=inline_source(changed))
        test_name = "network::" + test if test.startswith(("dns::", "tcp::", "engine::", "history::")) else "network::tests::" + test
        result = run([executable, test_name, "--exact", "--nocapture"], expected=101)
        require("assertion" in result["output"] and "0 passed; 1 failed" in result["output"], "control failed outside expected assertion: " + name)
        results.append({"name": name, "file": "src/network/" + file, "guard": test_name,
                        "compile_exit": compile_result["exit"], "test_exit": result["exit"], "output": result["output"]})
    return results


def protocol_dependency():
    result = run(["cargo", "build", "--locked", "--offline", "--lib", "--message-format=json", "--target-dir", "target/network-cargo"])
    artifacts = [json.loads(line) for line in result["output"].splitlines() if line.startswith("{")]
    artifacts = [a for a in artifacts if a.get("reason") == "compiler-artifact" and a.get("target", {}).get("name") == "smoltcp"]
    require(len(artifacts) == 1, "one exact smoltcp dependency artifact required")
    artifact = artifacts[0]
    require(artifact["package_id"].endswith("#smoltcp@0.14.0"), "pinned protocol dependency")
    forbidden = {"alloc", "std", "default", "phy-raw_socket", "phy-tuntap_interface"}
    require(not forbidden.intersection(artifact["features"]), "host networking/allocation features forbidden")
    libraries = [Path(p) for p in artifact["filenames"] if p.endswith(".rlib")]
    require(len(libraries) == 1 and libraries[0].is_file(), "compiled protocol library missing")
    library = libraries[0]
    result["protocol"] = {"name": "smoltcp", "version": "0.14.0", "features": artifact["features"],
                           "library_sha256": hashlib.sha256(library.read_bytes()).hexdigest()}
    return result, ["--extern", "smoltcp=" + str(library), "-L", "dependency=" + str(library.parent)]


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--receipt", type=Path, default=Path("target/network/acceptance.json"))
    parser.add_argument("--core-only", action="store_true", help="still builds the pinned protocol dependency; skips subsequent Cargo integration regression")
    args = parser.parse_args()
    OUTPUT.mkdir(parents=True, exist_ok=True)
    before = snapshot()
    commands = []
    dependency, rust_flags = protocol_dependency()
    commands.append(dependency)
    commands.append(run(["rustfmt", "--check", "--edition", "2021", SOURCE / "mod.rs", SOURCE / "standalone.rs", SOURCE / "harness.rs"]))
    library = OUTPUT / "libelara_network.rlib"
    commands.append(run(["rustc", "--edition=2021", "--crate-type", "lib", "--crate-name", "elara_network",
                         SOURCE / "standalone.rs", "-D", "warnings", *rust_flags, "-o", library]))
    tests = OUTPUT / "network-tests.exe"
    commands.append(run(["rustc", "--edition=2021", "--test", "--crate-name", "elara_network",
                         SOURCE / "standalone.rs", "-D", "warnings", *rust_flags, "-o", tests]))
    result = run([tests, "--test-threads=1", "--nocapture"])
    require(re.search(r"test result: ok\. (\d+) passed; 0 failed; 0 ignored", result["output"]), "unit test summary missing")
    unit_count = int(re.search(r"test result: ok\. (\d+) passed", result["output"])[1])
    identities = re.findall(r'^test (network::\S+) \.\.\. ok$', result['output'], re.M)
    require(unit_count == census.validate_network(identities), 'exact current network identities')
    commands.append(result)
    harness = OUTPUT / "network-demo.exe"
    commands.append(run(["rustc", "--edition=2021", "--crate-name", "network_demo", SOURCE / "harness.rs",
                         "--extern", "elara_network=" + str(library), "-D", "warnings", *rust_flags, "-o", harness]))
    result = run([harness])
    require(all(marker in result["output"] for marker in ["LOOPBACK_ICMP_UDP_OK", "ETHERNET_ARP_UDP_ICMP_OK", "NETWORK_FILTER_OK", "DNS_RESOLVER_OK", "TCP_STREAM_OK", "DNS_TCP_FALLBACK_OK", "backend=in_process"]), "demo markers missing")
    tcp = independent_tcp(result["output"])
    commands.append(result)
    commands.append(independent_wire(harness))
    commands.append(independent_dns(harness))
    dns_tcp = independent_dns_tcp(harness)
    fragments = independent_fragments(harness)
    icmp = independent_icmp(harness)
    history = independent_history(harness)
    negative = controls(rust_flags)
    if not args.core_only:
        commands.append(run(["cargo", "test", "--offline", "--lib", "network::", "--target-dir", "target/network-cargo", "--", "--test-threads=1"]))
        commands.append(run(["cargo", "clippy", "--offline", "--all-targets", "--target-dir", "target/network-cargo", "--", "-D", "warnings"]))
        commands.append(run(["cargo", "build", "--offline", "--target-dir", "target/network-cargo"]))
    after = snapshot()
    require(before == after, "source changed during acceptance")
    receipt = {"schema": "elara.network-core.v9", "date": "2026-11-30", "utc": datetime.now(timezone.utc).isoformat(),
               "scope": "in-process bounded IPv4 fragmentation/reassembly, ICMP errors/expiry/advisory sent-packet candidates/rate limits, ARP/UDP/TCP, recorded TX handoff, filtering and DNS with automatic UDP-to-TCP fallback and reusable buffers; no hardware or Ring3 integration",
               "status": "core_only" if args.core_only else "milestone_passed", "unit_tests": unit_count,
               "test_identities": identities,
               "negative_controls": negative, "independent_tcp": tcp, "independent_dns_tcp": dns_tcp, "independent_fragments": fragments, "independent_icmp": icmp, "independent_sent_history": history, "source": after, "commands": commands,
               "host_network_configuration_changes": 0, "host_network_socket_operations": 0,
               "host_network_evidence": "reviewed command set and in-process source boundary, not OS-wide activity monitoring",
               "not_verified": ["physical or virtual NIC driver", "Ring3 network ABI", "Shell commands", "Linux execution", "POSIX TCP accept backlog and OS entropy", "IPv6 connectivity", "IPv4 options, datagrams above 1500 and timed ID recycling", "persistent/pipelined DNS TCP, EDNS/DNSSEC/OS entropy and permissions", "DHCP/TLS"]}
    census.validate_core(receipt)
    path = ROOT / args.receipt
    require(path.resolve().is_relative_to(ROOT.resolve()), "receipt must stay in this worktree")
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(receipt, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    require(json.loads(path.read_text(encoding="utf-8")) == receipt, "receipt JSON roundtrip")
    print("NETWORK_ACCEPTANCE_OK", "tests=" + str(unit_count), "controls=" + str(len(negative)),
          "source=" + after["sha256"], "receipt=" + str(path), flush=True)


if __name__ == "__main__":
    main()
