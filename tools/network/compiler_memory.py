"""Freestanding compiler-memory ABI build and original-runtime counterexample."""
from __future__ import annotations
import hashlib
import struct
import nic_acceptance as n

DISCARD_COMMENTS_SCRIPT = 'src/user_runtime/apps/net_cli/discard_comments.ld'
DISCARD_COMMENTS_SOURCE = 'SECTIONS { /DISCARD/ : { *(.comment) } } INSERT AFTER .bss;\n'
COMMENT_METADATA_SCHEMA = 'elara.net-cli-dhcp-comment-metadata.v1'


def _comment_elf(data):
    n.require(len(data) >= 64 and data[:7] == b'\x7fELF\x02\x01\x01',
              'comment comparison requires ELF64 little endian')
    header = struct.unpack_from('<16sHHIQQQIHHHHHH', data)
    n.require(header[1:3] == (3, 62) and header[8] == 64
              and header[9] == 56 and header[11] == 64
              and 0 < header[10] < 64 and 0 < header[12] < 256
              and header[13] < header[12], 'bounded original ELF metadata layout')
    phend = header[5] + header[9] * header[10]
    shend = header[6] + header[11] * header[12]
    n.require(64 <= header[5] < phend <= len(data)
              and 64 <= header[6] < shend == len(data), 'complete ELF tables and no hidden trailer')
    rows = [struct.unpack_from('<IIQQQQIIQQ', data, header[6] + i * 64)
            for i in range(header[12])]
    names = rows[header[13]]
    n.require(names[1] == 3 and names[4] + names[5] <= len(data), 'complete section name table')
    strings = data[names[4]:names[4] + names[5]]
    sections = {}
    for index, row in enumerate(rows):
        n.require(row[0] < len(strings) and b'\0' in strings[row[0]:], 'terminated section name')
        name = strings[row[0]:].split(b'\0', 1)[0].decode('ascii')
        n.require(name not in sections and (row[1] == 8 or row[4] + row[5] <= len(data)),
                  'unique bounded comparison section')
        at = header[6] + index * 64
        sections[name] = dict(row=row, header=data[at:at + 64],
            payload=b'' if row[1] == 8 else data[row[4]:row[4] + row[5]])
    programs = [struct.unpack_from('<IIQQQQQQ', data, header[5] + i * 56)
                for i in range(header[10])]
    n.require(all(p[2] + p[5] <= len(data) and p[5] <= p[6] for p in programs),
              'bounded complete program segments')
    return header, data[header[5]:phend], programs, sections


def comment_metadata_compare(original, compact):
    """Pure-byte proof that only nonloaded compiler/linker comments disappeared."""
    n.require(len(original) > 16 * 1024 and len(compact) <= 16 * 1024,
              'metadata omission reproduces the unchanged 16-KiB limit')
    before, old_ph, programs, old = _comment_elf(original)
    after, new_ph, _, new = _comment_elf(compact)
    allowed = {6, 12, 13}
    n.require(all(a == b for i, (a, b) in enumerate(zip(before, after)) if i not in allowed)
              and after[12] == before[12] - 1, 'only section-table ELF header metadata changes')
    n.require(old_ph == new_ph and before[4] == after[4], 'identical complete program headers and entry')
    n.require(set(old) - set(new) == {'.comment'} and not set(new) - set(old),
              'only compiler comment section removed')
    allocated = {name: item for name, item in old.items() if item['row'][2] & 2}
    n.require(len(allocated) == 9 and {name for name, item in new.items() if item['row'][2] & 2}
              == set(allocated), 'all nine original allocated sections retained')
    for name in old.keys() & new.keys():
        if name != '.shstrtab':
            n.require(old[name] == new[name], 'identical full section header and contents: ' + name)
    n.require({name for name, item in old.items() if not item['row'][2] & 2}
              == {'', '.comment', '.shstrtab'} and old['.comment']['row'][1:4] == (1, 48, 0)
              and all(item['row'][1:4] == (3, 0, 0) for item in (old['.shstrtab'], new['.shstrtab'])),
              'only nonallocated comment and section-name metadata changes')
    loads = []
    for segment in programs:
        if segment[0] != 1:
            continue
        at, size = segment[2], segment[5]
        a, b = bytearray(original[at:at + size]), bytearray(compact[at:at + size])
        for start, end in ((40, 48), (60, 64)):
            for offset in range(max(at, start), min(at + size, end)):
                a[offset - at] = b[offset - at] = 0
        n.require(a == b, 'identical complete loaded bytes including padding')
        loads.append(dict(offset=at, bytes=size, sha256=hashlib.sha256(a).hexdigest()))
    n.require(loads and len(compact) < len(original), 'real metadata reduction preserves loaded image')
    return dict(schema=COMMENT_METADATA_SCHEMA + '.comparison', original_bytes=len(original),
        compact_bytes=len(compact), saved_bytes=len(original) - len(compact), entry=before[4],
        program_headers_sha256=hashlib.sha256(old_ph).hexdigest(), load_segments=loads,
        allocated_sections={name: dict(header_sha256=hashlib.sha256(item['header']).hexdigest(),
            sha256=hashlib.sha256(item['payload']).hexdigest(), bytes=item['row'][5])
            for name, item in allocated.items()}, removed_section='.comment',
        removed_comment_bytes=old['.comment']['row'][5],
        header_changes={name: [before[index], after[index]] for name, index in
            (('e_shoff', 6), ('e_shnum', 12), ('e_shstrndx', 13))})


def dhcp_link_command(root, output, zig, *, comments):
    objects = [output/'users'/('net-cli-dhcp-' + str(i) + '.o')
               for i in range(len(dhcp_cli_sources(root)))]
    extra = [] if comments else ['-Wl,-T,' + str(root/DISCARD_COMMENTS_SCRIPT)]
    name = 'net_cli_dhcp_with_comments' if comments else 'net_cli_dhcp'
    return [*flags(zig), '-Wl,--version-script=' + str(root/'src/script/contract/shell-exports.ld'),
            *objects, *extra, '-o', output/'users'/name]


def _comment_ref(root, path):
    return dict(path=path.relative_to(root).as_posix(), bytes=path.stat().st_size,
                sha256=hashlib.sha256(path.read_bytes()).hexdigest())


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
    script = root/DISCARD_COMMENTS_SCRIPT
    n.require(script.read_text(encoding='ascii') == DISCARD_COMMENTS_SOURCE,
              'exact nonallocated compiler-comment discard script')
    original_link = capture(dhcp_link_command(root, output, zig, comments=True))
    final_link = capture(dhcp_link_command(root, output, zig, comments=False))
    original, compact = output/'users/net_cli_dhcp_with_comments', output/'users/net_cli_dhcp'
    comment_metadata = dict(schema=COMMENT_METADATA_SCHEMA, script=_comment_ref(root, script),
        original_artifact=_comment_ref(root, original), artifact=_comment_ref(root, compact),
        original_link=original_link, final_link=final_link,
        comparison=comment_metadata_compare(original.read_bytes(), compact.read_bytes()))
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
        if name == 'net_cli_dhcp': images[name]['comment_metadata'] = comment_metadata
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
