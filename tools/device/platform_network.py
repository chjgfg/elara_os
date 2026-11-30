"""Revalidate the merged VirtIO network IRQ, fragmentation and ICMP paths."""
import sys


def run(a):
    source = a.device.snapshot()
    sys.path.insert(0, str(a.ROOT/'tools/network'))
    a.module('acceptance', a.ROOT/'tools/network/acceptance.py')
    n = a.module('nic_acceptance', a.ROOT/'tools/network/nic_acceptance.py')
    n.OUT = a.OUT/'network'
    irq = a.module('irq_acceptance', a.ROOT/'tools/network/irq_acceptance.py')
    fragment = a.module('fragment_acceptance', a.ROOT/'tools/network/fragment_acceptance.py')
    icmp = a.module('icmp_acceptance', a.ROOT/'tools/network/icmp_acceptance.py')
    deferred = a.module('deferred_acceptance', a.ROOT/'tools/network/deferred_acceptance.py')
    binary, build = n.kernel(a.device.base.ZIG, a.ROOT, n.OUT)
    runs = irq.guests(a.device.base.QEMU, binary)
    runs += fragment.guests(a.device.base.QEMU, binary)
    runs += icmp.guests(a.device.base.QEMU, binary)
    runs += deferred.guests(a.device.base.QEMU, binary)
    a.require(source == a.device.snapshot(), 'network regression source changed')
    a.save(a.OUT/'network.json', dict(source=source, build=build, runs=runs,
           scope='Merged per-source IRQ retirement and bounded fragmentation/ICMP over QEMU hubport only'))
    print('DEVICE_NETWORK_COMPATIBILITY_OK',len(runs),flush=True)
