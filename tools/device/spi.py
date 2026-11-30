"""Concrete PL022 MMIO acceptance on QEMU MPS3 AN536, not an ARM OS port."""
import os

def run(a):
    source = a.device.snapshot()
    root, out = a.ROOT, a.OUT
    env = os.environ.copy()
    env['CARGO_INCREMENTAL'] = '0'
    env['RUSTFLAGS'] = '-C relocation-model=static -C target-cpu=cortex-r52 -C link-arg=-T'+(root/'src/device/baremetal/spi_probe/link.ld').as_posix()
    common = ['--offline', '--locked', '--manifest-path', root/'src/device/baremetal/spi_probe/Cargo.toml', '--target', 'armv7a-none-eabi', '--release', '--target-dir', out/'spi']
    build = a.capture(['cargo', 'build', *common], env=env)
    lint = a.capture(['cargo', 'clippy', *common, '--', '-D', 'warnings'], env=env)
    binary = out/'spi/armv7a-none-eabi/release/elara-spi-probe'
    qemu = a.Path(a.device.base.QEMU).with_name('qemu-system-arm.exe')
    args = [qemu, '-M', 'mps3-an536', '-display', 'none', '-serial', 'none', '-monitor', 'none', '-net', 'none', '-semihosting-config', 'enable=on,target=native', '-kernel', binary]
    result = a.capture([*args,'-device','m25p80,bus=ssi'], expected=0, timeout=45)
    transcript = result['stdout']
    for marker in ['ELARA_SPI_PROBE_BOOT', 'PASS pl022_real_fifo_spi_four_modes_1024_bytes_shared_budget', 'PASS pl022_stop_denies_transfer','PASS pl022_external_m25p80_jedec_shared_budget_1028']:
        a.require(marker in transcript, 'missing SPI evidence: '+marker)
    a.require('FAIL ' not in transcript, 'SPI hardware failure')
    missing = a.capture(args, expected=1, timeout=45)
    a.require('SPI external JEDEC identity' in missing['stdout'], 'missing SPI slave did not fail the hardware identity assertion')
    a.require(source == a.device.snapshot(), 'SPI source changed')
    a.save(out/'spi.json', dict(source=source, build=build, lint=lint, result=result, missing_slave=missing, sha256=a.device.digest(binary), scope='MPS3 AN536 PL022 loopback four modes and external m25p80 JEDEC; not an ARM OS port or waveform timing validation'))
    print('DEVICE_SPI_HARDWARE_OK 1028/1028 missing-slave-negative=1', flush=True)
