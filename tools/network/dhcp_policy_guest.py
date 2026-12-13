"""Same release disk, isolated loopback DHCP, real UART and VirtIO journal."""
from __future__ import annotations
import sys
sys.dont_write_bytecode = True
import default_boot as boot
import lease_persistence as lease
import netd_renewal_fixture as ethernet

require = boot.require
save = boot.provider.save
CASES = ('stage', 'retained', 'checksum', 'version', 'bounds', 'reset')


class Server(ethernet.Fixture):
    def _dhcp(self, message, xid, **kwargs):
        # 40 s lease. No clock scaling. T1 (25 s) is beyond these short boots.
        super()._dhcp(message, xid, extended=True)

    def _frame(self, frame):
        if (frame[6:12] == ethernet.MAC and frame[12:14] == b'\x08\x00' and
                frame[23] == 17 and frame[26:30] == ethernet.ADDRESS and
                frame[30:34] == ethernet.DNS1 and frame[34:38] == b'\xcf\x09\x00\x35' and
                frame[54:] == b'\x04time\x06txryan\x03com\x00\x00\x01\x00\x01'):
            # Observe only the default boot time lookup. Never resolve or forward it.
            self._event('TX', frame)
            return
        super()._frame(frame)


def corrupt(disk, case):
    # Change only the latest policy record, retaining an intact older bank.
    current = lease.journal(disk)[-1]
    start = (4096 + current['bank']*73)*512
    fnv = lease.disk_wire.fnv
    with disk.open('r+b') as file:
        file.seek(start)
        header, payload = bytearray(file.read(512)), bytearray(file.read(36864))
        pos, = [at+512 for at in range(0, len(payload), 4608)
                if payload[at+16:at+33] == b'/data/netd.policy']
        record = payload[pos:pos+160]
        require(record[:8] == b'ENDP0001', 'damage only a staged policy')
        if case == 'checksum':
            record[152] ^= 1
        else:
            if case == 'version':
                record[7] = ord('2')
            elif case == 'bounds':
                record[24:32] = (999).to_bytes(8,'little')
            else:
                raise ValueError(case)
            record[152:] = fnv(record[:152]).to_bytes(8,'little')
        payload[pos:pos+160] = record
        header[16:24] = fnv(payload).to_bytes(8,'little')
        header[24:32] = fnv(header[:24]).to_bytes(8,'little')
        file.seek(start)
        file.write(header + payload)
    require(lease.journal(disk)[-1]['sequence'] == current['sequence'], 'outer journal still valid')


def exercise(folder, kernel, disk, case):
    folder.mkdir()
    if case in ('checksum', 'version', 'bounds'):
        corrupt(disk, case)
    (folder/'journal-before.bin').write_bytes(lease.journal_bytes(disk))
    app, args = boot.public.command('fixture.elara', kernel, disk)
    cli = 'run /bin/netd --policy-'
    commands = ['echo DEFAULT_CONSOLE_READY', 'cat /home/input', 'sleep 500', cli+'show', 'status']
    if case in ('stage', 'checksum', 'version', 'bounds'):
        action = 'reset' if case == 'bounds' else 'set 750 7000 3 2000 20000 321'
        commands += [cli+action, 'status', cli+'show', 'status']
    app.UART_COMMANDS = commands + ['exit 7', 'echo DEFAULT_CONSOLE_RESTARTED', 'exit 0']
    backend = Server('t1')
    try:
        with backend, (folder/'boot-serial.log').open('x', encoding='utf-8', newline='') as serial:
            args[args.index('-netdev')+1] = 'socket,id=external,connect=127.0.0.1:'+str(backend.port)
            def observe(line):
                serial.write(line)
                serial.flush()
            result = app.capture_vm(args, 33, on_line=observe, timeout=150,
                                        shell_responses=['DEFAULT_CONSOLE_READY','DEFAULT_CONSOLE_RESTARTED','disk-input!'])
    finally:
        save(folder/'ethernet.json', dict(events=backend.events, errors=backend.errors, port=backend.port))
    save(folder/'boot.json', result)
    (folder/'journal-after.bin').write_bytes(lease.journal_bytes(disk))
    require(not backend.errors, 'private DHCP fixture '+repr(backend.errors))
    require('NETD_ROUTE ' in result['stdout'], 'real applied default route '+case)
    print('POLICY_GUEST_OK', case, flush=True)
