"""Development Ring3 HTTPS fixture on restricted QEMU guestfwd and loopback.

Test root and RTC operator assertion are fixture inputs, never public trust.
"""
from __future__ import annotations
import argparse
import hashlib
import io
import json
from pathlib import Path
import re
import socket
import ssl
import sys
import tarfile
import threading
sys.dont_write_bytecode = True
import tls_provider as p
import https_helper as helper
import compiler_memory
import shell_acceptance as shell
import shell_nss_ring3_acceptance as nss
import build_cache

ROOT = p.ROOT
QEMU = ROOT / 'target/platform-tools/qemu-20260811/qemu-system-x86_64.exe'
BODY = b'ELARA_REAL_RING3_TLS_FIXTURE_OK\n'
SERVER_TIMEOUT_SECONDS = 600


def certificates(output, trusted_root=True, expired_leaf=False):
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID, ExtendedKeyUsageOID
    from datetime import datetime, timezone
    key = ec.generate_private_key(ec.SECP256R1())
    root_key = ec.generate_private_key(ec.SECP256R1())
    root_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, 'Elara Isolated HTTPS Fixture Root')])
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, 'fixture.elara')])
    def cert(subject, issuer, public, signer, ca, serial, expired=False):
        not_before = datetime(2018,1,1,tzinfo=timezone.utc) if expired else datetime(2020,1,1,tzinfo=timezone.utc)
        not_after = datetime(2020,1,1,tzinfo=timezone.utc) if expired else datetime(2035,1,1,tzinfo=timezone.utc)
        b = (x509.CertificateBuilder().subject_name(subject).issuer_name(issuer)
             .public_key(public).serial_number(serial)
             .not_valid_before(not_before)
             .not_valid_after(not_after)
             .add_extension(x509.BasicConstraints(ca=ca,path_length=None),critical=True)
             .add_extension(x509.KeyUsage(True,False,False,False,False,ca,ca,None,None),critical=True))
        if not ca:
            b = (b.add_extension(x509.SubjectAlternativeName([x509.DNSName('fixture.elara')]),False)
                 .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]),False))
        return b.sign(signer,hashes.SHA256())
    root = cert(root_name,root_name,root_key.public_key(),root_key,True,1)
    leaf = cert(name,root_name,key.public_key(),root_key,False,2,expired_leaf)
    pem = output / 'fixture.pem'; private = output / 'fixture-key.pem'
    pem.write_bytes(leaf.public_bytes(serialization.Encoding.PEM))
    private.write_bytes(key.private_bytes(serialization.Encoding.PEM,serialization.PrivateFormat.PKCS8,serialization.NoEncryption()))
    if trusted_root:
        trust_root = root
    else:
        other_key = ec.generate_private_key(ec.SECP256R1())
        other_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, 'Unrelated HTTPS Fixture Root')])
        trust_root = cert(other_name,other_name,other_key.public_key(),other_key,True,3)
    der = trust_root.public_bytes(serialization.Encoding.DER)
    bundle = b'ETB1'+(1).to_bytes(2,'big')+hashlib.sha256(der).digest()+bytes(8)+len(der).to_bytes(2,'big')+der
    roots = output / 'fixture-roots'; roots.mkdir()
    for name in ['store.c', 'store.h', 'verify.c', 'verify.h']:
        (roots/name).write_bytes((p.SDK/'tls/roots'/name).read_bytes())
    header = ('#ifndef ELARA_TLS_ROOT_STORE_H\n#define ELARA_TLS_ROOT_STORE_H\n'
              '#define EL_TLS_ROOT_COUNT 1U\n#define EL_TLS_ROOT_STORE_BYTES '+str(len(bundle))+'U\n'
              'static const unsigned char el_tls_root_store_sha256[32]={'+','.join(str(v) for v in hashlib.sha256(bundle).digest())+'};\n')
    header += '#endif\n'
    (roots/'root_store.h').write_text(header,encoding='ascii')
    (output/'fixture-roots.bin').write_bytes(bundle)
    return pem, private, roots, bundle


class Server:
    def __init__(self,pem,key,tls_version,malformed_handshake=False):
        self.context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.context.minimum_version = ssl.TLSVersion.TLSv1_2
        self.context.maximum_version = (ssl.TLSVersion.TLSv1_2 if tls_version == '1.2'
                                        else ssl.TLSVersion.TLSv1_3)
        self.context.load_cert_chain(pem,key)
        self.rows=[]; self.errors=[]; self.events=[]; self.stop=threading.Event()
        self.malformed_handshake=malformed_handshake
    def __enter__(self):
        self.listener=socket.socket(); self.listener.bind(('127.0.0.1',0)); self.listener.listen(4)
        self.listener.settimeout(.2); self.port=self.listener.getsockname()[1]
        self.thread=threading.Thread(target=self.serve,daemon=True);self.thread.start();return self
    def serve(self):
        while not self.stop.is_set():
            try: conn,peer=self.listener.accept()
            except socket.timeout: continue
            except OSError: return
            phase='peer_check'
            try:
                p.require(peer[0]=='127.0.0.1','loopback TLS peer')
                self.events.append('accepted peer='+peer[0])
                conn.settimeout(SERVER_TIMEOUT_SECONDS)
                if self.malformed_handshake:
                    self.events.append('malformed_handshake_sent')
                    conn.sendall(b'\x00\x03\x03\x00\x00')
                    conn.close()
                    continue
                phase='tls_handshake'
                self.events.append('tls_handshake_start')
                with self.context.wrap_socket(conn,server_side=True) as tls:
                    self.events.append('tls_handshake_ok version='+str(tls.version()))
                    phase='http_request'
                    request=b''
                    while b'\r\n\r\n' not in request:
                        part=tls.recv(512)
                        if not part: break
                        request+=part;p.require(len(request)<=1536,'bounded request')
                    response=b'HTTP/1.1 200 OK\r\nContent-Length: '+str(len(BODY)).encode()+b'\r\nConnection: close\r\n\r\n'+BODY
                    self.rows.append(dict(request_hex=request.hex(),response_hex=response.hex(),tls=tls.version(),cipher=tls.cipher()))
                    phase='tls_response'
                    tls.sendall(response)
                    phase='tls_close'
                    raw=tls.unwrap();raw.close()
            except Exception as error:
                self.errors.append(phase+': '+type(error).__name__+': '+str(error));conn.close()
    def __exit__(self,*_):
        self.stop.set();self.listener.close();self.thread.join(3)
        p.require(not self.thread.is_alive(),'TLS fixture thread stopped')


def cli_images(output):
    sdk=p.SDK
    groups={'net_cli_https':[sdk/'start.S',sdk/'runtime.c',sdk/'threads.c',sdk/'thread.S',
                            ROOT/'src/user_runtime/apps/net_cli/arguments.c',
                            ROOT/'src/user_runtime/apps/net_cli/dispatch.c'],
            'net_cli_fixed_https':compiler_memory.cli_sources(ROOT),
            'net_cli_dhcp_https':compiler_memory.dhcp_cli_sources(ROOT),
            'net_cli_result_https':[sdk/'start.S',sdk/'runtime.c',sdk/'threads.c',sdk/'thread.S',sdk/'net/dns/mod.c',ROOT/'src/user_runtime/apps/net_cli/result.c']}
    result={}
    for name,sources in groups.items():
        binary=output/'users'/name
        command=[*p.flags(),'-DEL_NET_CLI_HTTPS=1','-static',
                 '-Wl,-e,_start,--gc-sections,-s,--build-id=none,-z,max-page-size=4096,--no-undefined',
                 '-Wl,-T,'+str(ROOT/'src/user_runtime/apps/link.ld'),*sources,'-o',binary]
        build=p.run(command);p.require(binary.stat().st_size<=1048576,'bounded HTTPS resolver image')
        result[name]=dict(build=build,bytes=binary.stat().st_size,sha256=p.digest(binary))
    return result


def disk(app,output,bundle):
    path,_=shell.disk(app,output)
    original=path.read_bytes()[1048576:2097152]
    obsolete={'lib/net-cli-fixed','lib/net-cli-dhcp','lib/net-cli-result',
              'lib/net-http','lib/net-http-dhcp'}
    additions={'etc/hosts':(b'10.0.2.100 fixture.elara wrong.elara\n',0o444),
               'etc/tls/server-auth-roots.bin':(bundle,0o444),
               'lib/net-https':((output/'net_https.elf').read_bytes(),0o111)}
    for name in ['getent','curl']:
        additions['bin/'+name]=((output/'users/net_cli_https').read_bytes(),0o111)
    for name in ['fixed','dhcp','result']:
        additions['lib/net-cli-'+name+'-https']=((output/'users'/('net_cli_'+name+'_https')).read_bytes(),0o111)
    stream=io.BytesIO()
    with tarfile.open(fileobj=stream,mode='w',format=tarfile.USTAR_FORMAT) as new:
        with tarfile.open(fileobj=io.BytesIO(original)) as old:
            for member in old.getmembers():
                if member.name not in additions and member.name not in obsolete:
                    new.addfile(member,old.extractfile(member) if member.isfile() else None)
        for name,(payload,mode) in additions.items():
            member=tarfile.TarInfo(name);member.size=len(payload);member.mode=mode;new.addfile(member,io.BytesIO(payload))
    volume=stream.getvalue();p.require(len(volume)<=1048576,'unchanged boot archive capacity')
    with path.open('r+b') as handle:handle.seek(1048576);handle.write(volume+bytes(1048576-len(volume)))
    p.save(output/'fixture-archive.json',dict(bytes=len(volume),sha256=hashlib.sha256(volume).hexdigest(),fixture_root=True))
    return path


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output',type=Path,required=True)
    parser.add_argument('--control',choices=['allow','tcp-denied','time-denied','entropy-denied','wrong-host','expired-cert','untrusted-root','bad-handshake'],default='allow')
    parser.add_argument('--tls-version',choices=['1.2','1.3'],default='1.3')
    args=parser.parse_args();output=args.output.resolve()
    p.require(output.is_relative_to(ROOT/'target') and not output.exists(),'fresh owned target output')
    output.mkdir(parents=True);source=p.source_identity()
    pem,key,roots,bundle=certificates(output,args.control!='untrusted-root',args.control=='expired-cert')
    app=shell.users(QEMU,p.ZIG);app.snapshot=p.source_identity
    build_cache.wrap_guest_capture(app,p.CACHE)
    features=['network-https-shell-probe']
    if args.control=='tcp-denied':features+=['network-https-shell-denied-control']
    if args.control=='time-denied':features+=['network-https-shell-time-denied-control']
    if args.control=='entropy-denied':features+=['network-https-shell-entropy-denied-control']
    kernel=app.build_kernel(output=output,features=features)
    images=cli_images(output)
    # Immutable fixture header is selected only in these derived source copies.
    original_flags=p.flags
    p.flags=lambda:[*original_flags(),'-I',p.SDK/'tls/roots']
    try: elf=helper.build(output,roots,diagnostics=True)
    finally:p.flags=original_flags
    volume=disk(app,output,bundle)
    with Server(pem,key,args.tls_version,args.control=='bad-handshake') as server:
        command=nss.qemu_args(app,kernel,volume)
        command[command.index('-netdev')+1]='user,id=external,net=10.0.2.0/24,host=10.0.2.2,dns=10.0.2.3,dhcpstart=10.0.2.15,ipv6=off,restrict=on,guestfwd=tcp:10.0.2.100:443-tcp:127.0.0.1:'+str(server.port)
        host='wrong.elara' if args.control=='wrong-host' else 'fixture.elara'
        app.UART_COMMANDS=['echo HTTPS_FIXTURE_BEGIN','/bin/curl -i https://'+host+'/robots.txt','status','echo HTTPS_FIXTURE_END',*app.UART_COMMANDS]
        observed=[]
        try: run=app.capture_vm(command,33,on_line=observed.append,timeout=600)
        except BaseException as error:
            p.save(output/'failed-boot.json',dict(command=list(map(str,command)),stdout=''.join(observed),error=str(error),server_rows=server.rows,server_errors=server.errors,server_events=server.events));raise
    p.save(output/'boot.json',run)
    p.save(output/'development.json',dict(source=source,images=images,elf=elf,run=run,server_rows=server.rows,server_errors=server.errors,server_events=server.events,control=args.control,tls_version=args.tls_version,host_network_modified=False,public_https=False,fixture_time=True,fixture_root=True))
    p.require(source==p.source_identity(),'source unchanged during guest')
    p.require('USER_ACCEPTANCE_OK' in run['stdout'],'original guest lifecycle')
    window=run['stdout'].split('HTTPS_FIXTURE_BEGIN\n',1)[1].split('HTTPS_FIXTURE_END\n',1)[0]
    if args.control=='allow':
        p.require(BODY.decode().strip() in window and re.search(r'(?m)^0$',window),'real Ring3 HTTPS response and zero status')
        p.require(len(server.rows)==1 and not server.errors,'one complete TLS exchange')
        request=bytes.fromhex(server.rows[0]['request_hex'])
        p.require(b'User-Agent: ElaraOS\r\n' in request,'actual HTTPS request identifies ElaraOS')
    else:
        p.require(BODY.decode().strip() not in window and re.search(r'(?m)^1$',window),'failed HTTPS publishes no body')
        if args.control=='tcp-denied':
            p.require('result=12 transfer=12 tls=0 system=-13' in window and
                      'tcp_sent=0 tcp_received=0' in window,
                      'TCP 443 permission failure is classified before TLS with no payload transfer')
            p.require(not re.search(r'EXTERNAL_NIC_(TX|RX) hex=',window),'TCP 443 denial emits no guest NIC frames')
            p.require(not server.rows and not any(event.startswith('tls_handshake_ok')
                      for event in server.events),'TCP 443 denial produces no TLS or HTTP exchange')
        if args.control=='time-denied':
            p.require(not re.search(r'EXTERNAL_NIC_(TX|RX) hex=',window),'unavailable time emits no guest NIC frames')
        if args.control=='entropy-denied':
            p.require('result=3 transfer=3' in window and 'entropy=-9' in window and
                      'tcp_sent=0 tcp_received=0' in window,
                      'ungranted entropy handle fails before TLS transport sends bytes')
            p.require(not server.rows and not any(event.startswith('tls_handshake_ok') for event in server.events),
                      'entropy denial aborts before TLS handshake completion')
        if args.control=='untrusted-root':
            p.require('result=6' in window and re.search(r'verify_flags=8\b',window),
                      'untrusted trust anchor fails certificate verification')
            p.require(not server.rows and not any(event.startswith('tls_handshake_ok') for event in server.events),
                      'untrusted certificate produces no HTTP request')
        if args.control=='wrong-host':
            p.require('result=6' in window and re.search(r'verify_flags=4\b',window),
                      'wrong hostname fails certificate verification')
            p.require(not server.rows and not any(event.startswith('tls_handshake_ok') for event in server.events),
                      'wrong hostname produces no HTTP request')
        if args.control=='expired-cert':
            p.require('result=6' in window and re.search(r'verify_flags=1\b',window),
                      'expired leaf fails certificate validity verification')
            p.require(not server.rows and not any(event.startswith('tls_handshake_ok') for event in server.events),
                      'expired certificate produces no HTTP request')
        if args.control=='bad-handshake':
            p.require('malformed_handshake_sent' in server.events and not server.rows and
                      not any(event.startswith('tls_handshake_ok') for event in server.events),
                      'malformed TLS record is rejected before HTTP')
            detail=re.search(r'(?m)^net: https detail result=([0-9]+).*? tls=(-?[0-9]+)',window)
            p.require(detail is not None and int(detail.group(1)) != 0 and int(detail.group(2)) != 0,
                      'malformed TLS record has an explicit transport failure')
    print('HTTPS_SHELL_RING3_OK control='+args.control+' public_https=false time=fixture root=fixture',flush=True)


if __name__=='__main__':main()
