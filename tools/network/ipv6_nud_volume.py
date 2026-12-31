"""Current BootArchive directory semantics, fixed 32 regular slots; no widening."""
from pathlib import PurePosixPath
import hashlib
import io
import os
import tarfile
import zlib
BLOCK=1024*1024
def sha(data):return hashlib.sha256(data).hexdigest()
def inspect(volume):
    assert len(volume)==BLOCK
    rows=[]; boundary=0; regular=0; names=set()
    with tarfile.open(fileobj=io.BytesIO(volume),mode='r:') as archive:
        for member in archive.getmembers():
            name=PurePosixPath(member.name)
            assert not name.is_absolute() and '..' not in name.parts and ':' not in member.name
            assert member.name not in names and not member.pax_headers
            names.add(member.name)
            assert member.isfile() or member.isdir()
            assert not member.mode & 0o6000
            assert volume[member.offset+257:member.offset+265]==b'ustar\x0000'
            assert member.offset==boundary
            header=volume[boundary:boundary+512]
            assert int(header[148:156].strip(b'\x00 '),8)==sum(header[:148])+8*32+sum(header[156:])
            if member.isdir():
                assert member.size==0 and member.mode==0o555
                data=b''
            else:
                regular+=1
                assert regular<=32
                data=archive.extractfile(member).read()
                assert len(data)==member.size
            boundary=member.offset_data+((member.size+511)//512)*512
            assert boundary+1024<=len(volume)
            rows.append(dict(name=member.name,type='directory' if member.isdir() else 'file',mode=member.mode,bytes=member.size,sha256=sha(data),record_sha256=sha(volume[member.offset:boundary])))
    assert volume[boundary:]==bytes(len(volume)-boundary)
    return rows,boundary,regular

def prepare(h,app,output,*,ip=None):
    disk,fixture=h.shell.disk(app,output)
    original=disk.read_bytes(); window=original[BLOCK:2*BLOCK]
    h.shell.u.boot_trust.audit(window)
    before,boundary,regular=inspect(window)
    added=['bin/ping6'] if ip is None else ['bin/ping6','bin/ip']
    assert regular+len(added)<=32 and all(r['name'] not in added for r in before)
    data=(output/'users/net_ping6').read_bytes()
    h.config.elf.elf_audit(data); assert 0<len(data)<=16384
    stream=io.BytesIO()
    with tarfile.open(fileobj=stream,mode='w',format=tarfile.USTAR_FORMAT) as archive:
        m=tarfile.TarInfo('bin/ping6'); m.mode=0o111; m.size=len(data); m.mtime=0
        archive.addfile(m,io.BytesIO(data))
        if ip is not None:
            payload=ip.read_bytes()
            h.config.elf.elf_audit(payload); assert 0<len(payload)<=16384
            m=tarfile.TarInfo('bin/ip'); m.mode=0o111; m.size=len(payload); m.mtime=0
            archive.addfile(m,io.BytesIO(payload))
    extended=window[:boundary]+stream.getvalue()
    assert len(extended)<=BLOCK
    extended+=bytes(BLOCK-len(extended))
    after,_,count=inspect(extended)
    assert after[:len(before)]==before and count==regular+len(added)
    assert [r['name'] for r in after[len(before):]]==added
    assert extended[:boundary]==window[:boundary]
    h.shell.u.boot_trust.audit(extended)
    payload=original[:BLOCK]+extended+original[2*BLOCK:]
    with disk.open('r+b') as handle:
        handle.seek(BLOCK); assert handle.write(extended)==BLOCK; handle.flush(); os.fsync(handle.fileno())
    assert disk.read_bytes()==payload and payload[-512:]==bytes(fixture)
    initial=output/'initial.raw.zlib'; initial.write_bytes(zlib.compress(payload,9))
    assert zlib.decompress(initial.read_bytes())==payload
    return dict(disk=disk.relative_to(h.ROOT).as_posix(),initial=h.ref(initial),regular_count=count,member_count=len(after),original_members=before,members=after,original_prefix_bytes=boundary,original_prefix_sha256=sha(window[:boundary]))
