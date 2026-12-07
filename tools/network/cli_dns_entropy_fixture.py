"""Strict private DNS/HTTP/echo fixture with a declared long DHCP lease.

The listener and all transport semantics are inherited unchanged. Only DHCP
OFFER/ACK wire timers are replaced, with IPv4/UDP checksums reconstructed.
"""
from __future__ import annotations
import struct
import cli_vfs_denied_fixture as prior
import netd_renewal_fixture as ethernet
import netd_renewal_wire as wire

LEASE_SECONDS = {51: 1200, 58: 600, 59: 900}


def lease_reply(frame):
    if len(frame) < 34 or frame[12:14] != bytes.fromhex('0800') or frame[23] != 17:
        return frame
    value = wire.packet(frame)
    if value is None or (value['first'], value['second']) != (67, 68):
        return frame
    payload = bytearray(value['payload'])
    if len(payload) < 240 or payload[236:240] != bytes((99, 130, 83, 99)):
        raise AssertionError('complete DHCP cookie before long-lease substitution')
    at, seen = 240, set()
    while at < len(payload):
        code = payload[at]; at += 1
        if code == 255: break
        if code == 0: continue
        size = payload[at]; at += 1
        if at + size > len(payload): raise AssertionError('complete original DHCP TLV')
        if code in LEASE_SECONDS:
            if size != 4 or code in seen: raise AssertionError('unique original four-byte DHCP timer')
            payload[at:at + 4] = LEASE_SECONDS[code].to_bytes(4, 'big'); seen.add(code)
        at += size
    if seen != set(LEASE_SECONDS): raise AssertionError('all original DHCP timers are replaced')
    return ethernet.udp(value['source'], value['target'], 67, 68, bytes(payload), frame[:6])


class Server(prior.Server):
    def __init__(self):
        super().__init__()
        self.thread.name = 'private-qemu-cli-dns-entropy'

    def _send(self, frame):
        super()._send(lease_reply(frame))


def controls():
    rejected = prior.controls()
    payload = bytearray(240)
    payload[236:240] = bytes((99, 130, 83, 99))
    for code in (51, 58, 59): payload.extend(bytes((code, 4)) + (10).to_bytes(4, 'big'))
    payload.append(255)
    frame = ethernet.udp(ethernet.FIRST, ethernet.BROADCAST, 67, 68, bytes(payload), bytes((255,)) * 6)
    changed = lease_reply(frame)
    parsed = wire.packet(changed)
    if changed == frame or parsed is None: raise AssertionError('real long-lease wire substitution')
    for code, seconds in LEASE_SECONDS.items():
        if bytes((code, 4)) + seconds.to_bytes(4, 'big') not in parsed['payload']:
            raise AssertionError('all explicit long-lease timers survive independent UDP parse')
    return rejected + ['ordinary-second-long-lease-checksums']
