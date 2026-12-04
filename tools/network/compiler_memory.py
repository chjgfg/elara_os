"""Freestanding compiler-memory ABI build and original-runtime counterexample."""
from __future__ import annotations
import hashlib
import struct
import nic_acceptance as n


def flags(zig):
    return [zig, 'cc', '-target', 'x86_64-linux-musl', '-nostdlib', '-ffreestanding',
            '-fno-stack-protector', '-fno-unwind-tables', '-fno-asynchronous-unwind-tables',
            '-mno-red-zone', '-Oz', '-fno-vectorize', '-fno-slp-vectorize', '-g0', '-Werror', '-Wall', '-Wextra', '-fPIC',
            '-ffunction-sections', '-fdata-sections', '-fvisibility=hidden', '-shared',
            '-Wl,-e,_start,--gc-sections,--no-undefined,-s,--hash-style=sysv,-z,now,-z,relro,--build-id=none,-z,max-page-size=4096']


def symbols(path):
    data = path.read_bytes()
    n.require(data[:7] == b'\x7fELF\x02\x01\x01', 'actual ELF64 little-endian image')
    offset = struct.unpack_from('<Q', data, 40)[0]
    width, count = struct.unpack_from('<HH', data, 58)
    n.require(width == 64 and 0 < count < 256, 'bounded ELF section headers')
    sections = [struct.unpack_from('<IIQQQQIIQQ', data, offset+i*width) for i in range(count)]
    names = []
    for section in sections:
        if section[1] != 11:
            continue
        n.require(section[9] == 24, 'actual ELF64 dynamic symbols')
        strings = sections[section[6]]
        table = data[strings[4]:strings[4]+strings[5]]
        for at in range(section[4], section[4]+section[5], 24):
            name, _, _, _, _, _ = struct.unpack_from('<IBBHQQ', data, at)
            end = table.index(b'\x00', name)
            value = table[name:end].decode('ascii')
            if value:
                names.append(value)
    return names


def cli_sources(root, runtime=None):
    sdk = root/'src/user_runtime/sdk'
    return [sdk/'start.S', runtime or sdk/'runtime.c', sdk/'threads.c', sdk/'thread.S',
            sdk/'net/dns/mod.c', sdk/'net/http/mod.c', sdk/'net/client/mod.c',
            sdk/'net/resolver/mod.c', sdk/'net/nss/mod.c',
            root/'src/user_runtime/apps/net_cli/arguments.c',
            root/'src/user_runtime/apps/net_cli/mod.c']


def dhcp_cli_sources(root):
    sdk = root/'src/user_runtime/sdk'
    return [sdk/'start.S', sdk/'runtime.c', sdk/'threads.c', sdk/'thread.S',
            sdk/'net/dns/mod.c', sdk/'net/http/mod.c', sdk/'net/client/mod.c',
            sdk/'net/resolver/mod.c', sdk/'net/nss/mod.c',
            sdk/'net/dns_config/mod.c', sdk/'net/dns_config/binding.c',
            sdk/'net/dns_config/resolver/mod.c', sdk/'net/nss/selected/mod.c',
            root/'src/user_runtime/apps/net_cli/dhcp.c']


def http_command(root, output, zig, dhcp=False):
    """Use the same strict command for production build and receipt binding."""
    import tcp_port_profile
    sdk = root/'src/user_runtime/sdk'
    profile = tcp_port_profile.dhcp_profile() if dhcp else tcp_port_profile.profile()
    executable = ['-DEL_NET_HTTP_EXECUTABLE="/lib/net-http-dhcp"'] if dhcp else []
    name = 'net_http_dhcp' if dhcp else 'net_http'
    return [*flags(zig), *profile['compiler_flags'], *executable,
            sdk/'start.S', sdk/'runtime.c', sdk/'threads.c', sdk/'thread.S',
            sdk/'net/http/mod.c', sdk/'net/client/mod.c',
            root/'src/user_runtime/apps/net_http/mod.c', '-o', output/'users'/name]


def build(capture, root, output, zig):
    sdk = root/'src/user_runtime/sdk'
    common = flags(zig)
    import tcp_port_profile
    tcp_profile = tcp_port_profile.profile()
    dhcp_tcp_profile = tcp_port_profile.dhcp_profile()
    capture([*common, sdk/'start.S', sdk/'runtime.c', sdk/'threads.c', sdk/'thread.S',
             root/'src/user_runtime/apps/net_cli/arguments.c',
             root/'src/user_runtime/apps/net_cli/dispatch.c', '-o', output/'users/net_cli'])
    capture([*common, *cli_sources(root), '-o', output/'users/net_cli_fixed'])
    # Keep large bound-state workers out of line while inlining their ABI
    # wrappers. This no-unwind freestanding image does not retain frame chains;
    # every input/error gate remains present under the original 16-KiB loader.
    dhcp_objects=[]
    for index, source in enumerate(dhcp_cli_sources(root)):
        obj=output/'users'/('net-cli-dhcp-'+str(index)+'.o')
        compile_flags=[value for value in common if value not in ['-shared'] and not str(value).startswith('-Wl,')]
        compile_flags.append('-fomit-frame-pointer')
        if 'net/dns_config/' in source.as_posix():
            compile_flags.extend(['-fno-inline-functions', '-finline-hint-functions'])
        capture([*compile_flags, '-c', source, '-o', obj])
        dhcp_objects.append(obj)
    capture([*common, '-Wl,--version-script='+str(root/'src/script/contract/shell-exports.ld'),
             *dhcp_objects, '-o', output/'users/net_cli_dhcp'])
    capture([*common, sdk/'start.S', sdk/'runtime.c', sdk/'threads.c', sdk/'thread.S',
             sdk/'net/dns/mod.c', root/'src/user_runtime/apps/net_cli/result.c', '-o', output/'users/net_cli_result'])
    capture(http_command(root, output, zig))
    capture(http_command(root, output, zig, dhcp=True))
    capture([*common, sdk/'start.S', sdk/'runtime.c', sdk/'threads.c', sdk/'thread.S',
             root/'src/user_runtime/apps/compiler_memory/mod.c', '-o', output/'users/compiler_memory'])
    capture([*common, sdk/'start.S', sdk/'runtime.c', sdk/'threads.c', sdk/'thread.S',
             root/'src/user_runtime/apps/compiler_memory/mod.c', root/'src/script/contract/abi.c',
             '-o', output/'users/compiler_memory_override'])
    images = {}
    for name in ['net_cli', 'net_cli_fixed', 'net_cli_dhcp', 'net_cli_result', 'net_http', 'net_http_dhcp', 'compiler_memory', 'compiler_memory_override']:
        path = output/'users'/name
        dynamic = symbols(path)
        n.require(path.stat().st_size <= 16*1024, 'original 16-KiB user ELF limit: '+name)
        n.require(not any(item.startswith('__') and item not in ['__tls_get_addr'] for item in dynamic),
                  'no unrelated compiler runtime dynamic exports: '+name)
        images[name] = {'bytes': path.stat().st_size, 'sha256': hashlib.sha256(path.read_bytes()).hexdigest(),
                        'dynamic_symbols': dynamic}
        if name == 'net_http': images[name]['tcp_port_profile'] = tcp_profile
        if name == 'net_http_dhcp': images[name]['tcp_port_profile'] = dhcp_tcp_profile
    return images


def control(capture, root, output, zig):
    sdk = root/'src/user_runtime/sdk'
    source = (sdk/'runtime.c').read_text(encoding='utf-8')
    anchor = '#include "compiler_memory/mod.h"'
    n.require(source.count(anchor) == 1, 'single compiler ABI authority')
    output.mkdir(parents=True, exist_ok=True)
    runtime = output/'runtime-no-standard.c'
    runtime.write_text(source.replace(anchor, '', 1), encoding='utf-8')
    binary = output/'net-cli-no-standard'
    result = capture([*flags(zig), '-I', sdk, *cli_sources(root, runtime), '-o', binary])
    dynamic = symbols(binary)
    n.require(binary.stat().st_size > 16*1024 and '__clzsi2' in dynamic,
              'removing SDK ABI reproduces original image-limit violation and compiler runtime exports')
    return {'build': result, 'bytes': binary.stat().st_size, 'dynamic_symbols': dynamic,
            'sha256': hashlib.sha256(binary.read_bytes()).hexdigest(),
            'mutated_runtime_sha256': hashlib.sha256(runtime.read_bytes()).hexdigest(),
            'rejected_by': 'unchanged 16-KiB production user image limit'}
