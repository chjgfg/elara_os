"""QMP-driven physical USB input and framebuffer observation."""
from __future__ import annotations
import json
from pathlib import Path
import socket
import struct
import subprocess
import threading
import time
import zlib

def run(a, modes=None):
    source = a.device.snapshot()
    manifest = json.loads((a.OUT/'platform-build.json').read_text(encoding='utf-8'))
    binary = a.OUT/'platform.bin'
    a.require(source == manifest['source'] and a.device.digest(binary) == manifest['sha256'], 'stale peripheral kernel')
    results = []
    for mode in modes or ['u', 'g', 'j', 'v', 'y']:
        # Lowercase v is the original VirtIO regression ABI; resize owns R.
        kernel_mode = 'R' if mode == 'v' else mode
        reserve = socket.socket()
        reserve.bind(('127.0.0.1', 0))
        port = reserve.getsockname()[1]
        reserve.close()
        args = [str(x) for x in [a.device.base.QEMU, '-machine', 'pc', '-accel', 'tcg', '-cpu', 'max', '-m', '64M', '-display', 'none', '-serial', 'stdio', '-monitor', 'none', '-no-reboot', '-net', 'none', '-device', 'isa-debug-exit,iobase=0xf4,iosize=0x04', '-kernel', binary, '-append', 'device='+kernel_mode, '-qmp', f'tcp:127.0.0.1:{port},server=on,wait=off']]
        if mode == 'u':
            args[args.index('-machine')+1] = 'q35'
            args += ['-device','intel-iommu,intremap=off,caching-mode=on','-device', 'qemu-xhci,id=xhci', '-device', 'usb-kbd,bus=xhci.0']
        if mode == 'j':
            args[args.index('-machine')+1] = 'q35'
            args += ['-device','intel-iommu,intremap=off,caching-mode=on', '-device','pcie-root-port,id=hotbus,chassis=1,slot=1,addr=4', '-device','pcie-root-port,id=otherbus,chassis=2,slot=2,addr=5', '-device','edu,id=edu0,bus=hotbus,addr=0', '-device','edu,id=edu1,bus=otherbus,addr=0']
        if mode == 'v':
            disk = a.OUT/'resize.raw'
            with disk.open('wb') as f: f.truncate(16*1024*1024)
            args += ['-drive',f'file={disk},format=raw,if=none,id=resize', '-device','virtio-blk-pci,drive=resize,disable-legacy=on']
        if mode == 'y':
            disk = a.OUT/'s3.raw'
            with disk.open('wb') as f: f.truncate(16*1024*1024)
            args += ['-drive',f'file={disk},format=raw,if=none,id=storage', '-device','nvme,drive=storage,serial=ELARAS3']
        print('COMMAND', subprocess.list2cmdline(args), flush=True)
        child = subprocess.Popen(args, cwd=a.ROOT, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, encoding='utf-8', errors='replace', bufsize=1)
        expired = threading.Event()
        def stop():
            expired.set()
            child.kill()
        watchdog = threading.Timer(60, stop)
        watchdog.start()
        connection = None
        transcript, commands = [], []
        start = time.monotonic()
        try:
            for _ in range(200):
                try:
                    connection = socket.create_connection(('127.0.0.1', port), timeout=1)
                    break
                except OSError:
                    if child.poll() is not None: break
                    time.sleep(0.025)
            a.require(connection is not None, 'QMP connection failed')
            stream = connection.makefile('rwb')
            greeting = json.loads(stream.readline())
            a.require('QMP' in greeting, 'bad QMP greeting')
            def qmp(name, arguments=None):
                request = dict(execute=name, id=len(commands)+1)
                if arguments is not None: request['arguments'] = arguments
                commands.append(request)
                stream.write((json.dumps(request)+'\n').encode())
                stream.flush()
                while True:
                    response = json.loads(stream.readline())
                    if response.get('id') == request['id']:
                        a.require('return' in response, 'QMP failed: '+str(response))
                        return response['return']
            qmp('qmp_capabilities')
            for line in child.stdout:
                print(line, end='', flush=True)
                transcript.append(line)
                if line.strip() == 'USB_READY':
                    qmp('send-key', {'keys':[{'type':'qcode', 'data':'a'}], 'hold-time':100})
                if line.strip() in ['HOT_REMOVE_READY', 'HOT_READD_READY']:
                    realized = line.strip() == 'HOT_READD_READY'
                    arguments = {'path':'/machine/peripheral/edu0','property':'realized'}
                    if realized:
                        qmp('device_add', {'driver':'edu', 'id':'edu-readded', 'bus':'hotbus', 'addr':'0'})
                        arguments['path'] = '/machine/peripheral/edu-readded'
                    else:
                        qmp('qom-set', dict(arguments, value=False))
                    a.require(qmp('qom-get', arguments) == realized, 'physical device state did not change')
                    child.stdin.write('X'); child.stdin.flush()
                if line.strip() == 'RESIZE_READY':
                    qmp('block_resize', {'device':'resize', 'size':32*1024*1024})
                    child.stdin.write('X'); child.stdin.flush()
                if line.strip() == 'S3_READY':
                    while True:
                        event = json.loads(stream.readline())
                        if event.get('event') == 'SUSPEND': break
                    a.require(qmp('query-status')['status'] == 'suspended', 'guest did not enter real S3')
                    qmp('system_wakeup')
                if line.strip() == 'DISPLAY_READY':
                    ppm = a.OUT/'framebuffer.ppm'
                    qmp('screendump', {'filename':str(ppm)})
                    raw = ppm.read_bytes()
                    header = b'P6\n640 480\n255\n'
                    a.require(raw.startswith(header), 'unexpected screenshot dimensions/format')
                    pixels = raw[len(header):]
                    a.require(len(pixels) == 640*480*3, 'truncated screenshot')
                    for y in range(480):
                        for x in range(640):
                            color = (b'\xcc\x33\x33' if x<320 else b'\x33\x99\x66') if y<240 else (b'\x33\x66\xcc' if x<320 else b'\xdd\xdd\xdd')
                            offset = (y*640+x)*3
                            a.require(pixels[offset:offset+3] == color, 'visible framebuffer pixel mismatch')
                    def chunk(kind, data):
                        return struct.pack('>I',len(data))+kind+data+struct.pack('>I',zlib.crc32(kind+data))
                    rows = b''.join(b'\0'+pixels[y*1920:(y+1)*1920] for y in range(480))
                    compressed = zlib.compress(rows)
                    a.require(zlib.decompress(compressed) == rows, 'PNG round trip failed')
                    png = b'\x89PNG\r\n\x1a\n'+chunk(b'IHDR', struct.pack('>IIBBBBB',640,480,8,2,0,0,0))+chunk(b'IDAT',compressed)+chunk(b'IEND',b'')
                    (a.OUT/'framebuffer.png').write_bytes(png)
                    child.stdin.write('X')
                    child.stdin.flush()
            code = child.wait()
            a.require(code == 33 and not expired.is_set(), 'peripheral VM failed')
            out = ''.join(transcript)
            markers = {'u':['usb_hid_real_qmp_key_report','usb_hid_vtd_shared_budget_before_ring_publish','peripheral_stop_before_dma_reclaim'], 'g':['bochs_vga_lfb_mode_bounds_and_screenshot','peripheral_stop_before_dma_reclaim'], 'j':['surprise_unplug_isolate_before_dma_release_readd_new_domain','multiple_domains_all_original_pool_pages_reclaimed'], 'v':['msix_config_generation_rejects_old_capacity_and_pending_copyout','resize_reprobe_new_capacity_and_all_dma_reclaimed']}
            markers['y'] = ['acpi_s3_firmware_waking_vector_restores_bsp_context','s3_preserves_original_pool_owned_ram','nvme_real_d3hot_d0_reinitialize_read_shared_budget','device_power_rebalance_dma_pool_fully_reclaimed']
            for marker in markers[mode]: a.require('PASS '+marker in out, 'peripheral evidence missing: '+marker)
            results.append(dict(mode=mode, command=args, qmp=commands, exit_code=code, seconds=round(time.monotonic()-start,3), stdout=out))
        finally:
            watchdog.cancel()
            if child.poll() is None: child.kill(); child.wait()
            if connection is not None: connection.close()
            a.save(a.OUT/('peripheral-'+mode+'-last.json'), dict(command=args, stdout=''.join(transcript), qmp=commands, exit_code=child.returncode))
    a.require(source == a.device.snapshot(), 'peripheral source changed')
    a.save(a.OUT/('peripherals'+('-'+''.join(modes) if modes else '')+'.json'), dict(source=source, results=results))
    print('DEVICE_PERIPHERALS_OK', len(results), flush=True)
