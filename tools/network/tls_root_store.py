"""Build and run the fixed TLS root-store reader in the actual Ring3 VFS."""
from __future__ import annotations
import argparse
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import sys
sys.dont_write_bytecode = True
import tls_provider as provider

ROOT = provider.ROOT
BASE = provider.BASE
PUBLIC_CHAIN_FIXTURES = {
    'baidu-leaf.der': 'ca5688c552685190e98b94c40e94f842ee7fda39b08846fbd4d7e2ed7211b4f2',
    'baidu-issuer.der': 'b676ffa3179e8812093a1b5eafee876ae7a6aaf231078dad1bfb21cd2893764a',
    'youtube-leaf.der': '2b1e9fec6eadf7a870af643f924fbb952f8cc675a93f33926c5e9b392ec574f2',
    'youtube-issuer.der': '9c3f2fd11c57d7c649ad5a0932c0f0d29756f6a0a1c74c43e1e89a62d64cd320',
}


def build(mutation: str | None = None) -> Path:
    provider.build()
    binary = BASE / ('tls_root_store_probe'+('-'+mutation if mutation else '')+'.elf')
    sdk = provider.SDK
    platform = provider.PLATFORM
    store, verify = platform/'roots/store.c', platform/'roots/verify.c'
    mutations = {
        'bundle-digest': (store, 'el_memcmp(digest, el_tls_root_store_sha256, sizeof(digest))',
                          '(el_tls_root_store_sha256[0] == 0)'),
        'candidate-reset': (verify, '    *candidate_cas = NULL;\n    context->candidate_count = 0;',
                            '    *candidate_cas = NULL;'),
        'issuer-fallback': (verify, 'if (context->candidate_count == 0) {',
                            'if (0) {'),
    }
    changed = None
    if mutation:
        provider.require(mutation in mutations, 'known root-store gate removal')
        original, old, new = mutations[mutation]
        raw = original.read_text(encoding='utf-8')
        provider.require(raw.count(old) == 1, 'root gate anchor '+mutation)
        changed = BASE/('root-control-'+mutation+'.c')
        changed.write_text(raw.replace(old, new, 1), encoding='utf-8', newline='\n')
        if original == store: store = changed
        else: verify = changed
    result = provider.run([
        *provider.flags(), '-DELARA_TLS_TIME_PROBE', '-DELARA_TLS_ROOT_STORE_PROBE',
        '-DELARA_TLS_CERT_CHAIN_PROBE', '-I', platform/'roots', '-static',
        '-Wl,-e,_start,--gc-sections,-s,--build-id=none,-z,max-page-size=4096,--no-undefined',
        '-Wl,-T,' + str(ROOT / 'src/user_runtime/apps/link.ld'),
        sdk/'start.S', sdk/'runtime.c', sdk/'threads.c', sdk/'thread.S',
        platform/'platform.c', platform/'transport.c', store, verify,
        ROOT/'src/user_runtime/apps/tls_provider_probe/mod.c',
        BASE/'libelara-mbedtls.a', '-o', binary,
    ])
    provider.require(binary.stat().st_size <= 1024 * 1024, 'root-store probe ELF bound')
    provider.save(BASE/('tls-root-store-build'+('-'+mutation if mutation else '')+'.json'), dict(
        link=result, source=provider.source_identity(), elf_sha256=provider.digest(binary),
        elf_bytes=binary.stat().st_size, root_store_sha256=provider.digest(platform/'roots/server-auth-roots.bin'),
        mutation=mutation, mutation_sha256=provider.digest(changed) if changed else None,
        fixture_operator_time=True, authenticated_tls=False,
    ))
    print('TLS_ROOT_STORE_BUILD_OK bytes='+str(binary.stat().st_size), flush=True)
    return binary

def write_test_chain(output: Path) -> None:
    try:
        from cryptography import x509
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import rsa
        from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID
    except ImportError as exc:
        raise RuntimeError('cryptography is required to generate isolated TLS test certificates') from exc
    folder = output/'test-chain'
    folder.mkdir(parents=True)
    root_key, intermediate_key, leaf_key, rogue_key = [
        rsa.generate_private_key(public_exponent=65537, key_size=2048) for _ in range(4)]
    root_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, 'Elara Test Root')])
    root_store = (provider.PLATFORM/'roots/server-auth-roots.bin').read_bytes()
    provider.require(root_store[:4] == b'ETB1' and len(root_store) >= 48,
                     'pinned production root-store fixture input')
    root_length = int.from_bytes(root_store[46:48], 'big')
    provider.require(0 < root_length <= 4096 and len(root_store) >= 48 + root_length,
                     'first pinned production root DER bounds')
    production_root = x509.load_der_x509_certificate(root_store[48:48 + root_length])
    intermediate_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, 'Elara Test Intermediate')])
    leaf_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, 'www.baidu.com')])
    def certificate(subject, issuer, public_key, signing_key, serial, start, end, ca, eku=None, san=None):
        builder=(x509.CertificateBuilder().subject_name(subject).issuer_name(issuer)
            .public_key(public_key).serial_number(serial)
            .not_valid_before(datetime(start[0],start[1],start[2],tzinfo=timezone.utc))
            .not_valid_after(datetime(end[0],end[1],end[2],tzinfo=timezone.utc))
            .add_extension(x509.BasicConstraints(ca=ca,path_length=1 if ca and serial==2 else None),critical=True)
            .add_extension(x509.KeyUsage(digital_signature=True,content_commitment=False,key_encipherment=not ca,
                data_encipherment=False,key_agreement=False,key_cert_sign=ca,crl_sign=ca,encipher_only=None,decipher_only=None),critical=True))
        if eku is not None: builder=builder.add_extension(x509.ExtendedKeyUsage(eku),critical=False)
        if san is not None: builder=builder.add_extension(x509.SubjectAlternativeName([x509.DNSName(san)]),critical=False)
        return builder.sign(signing_key,hashes.SHA256())
    root=certificate(root_name,root_name,root_key.public_key(),root_key,1,(2020,1,1),(2040,1,1),True)
    other_name=x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, 'Elara Untrusted Test Root')])
    other_root=certificate(other_name,other_name,rogue_key.public_key(),rogue_key,8,(2020,1,1),(2040,1,1),True)
    intermediate=certificate(intermediate_name,root_name,intermediate_key.public_key(),root_key,2,(2020,1,1),(2040,1,1),True)
    specs={
        'root.der':root,
        'root-untrusted.der':other_root,
        'intermediate.der':intermediate,
        'leaf-valid.der':certificate(leaf_name,intermediate_name,leaf_key.public_key(),intermediate_key,3,
            (2020,1,1),(2035,1,1),False,[ExtendedKeyUsageOID.SERVER_AUTH],'www.baidu.com'),
        'leaf-expired.der':certificate(leaf_name,intermediate_name,leaf_key.public_key(),intermediate_key,4,
            (2010,1,1),(2015,1,1),False,[ExtendedKeyUsageOID.SERVER_AUTH],'www.baidu.com'),
        'leaf-future.der':certificate(leaf_name,intermediate_name,leaf_key.public_key(),intermediate_key,5,
            (2035,1,1),(2040,1,1),False,[ExtendedKeyUsageOID.SERVER_AUTH],'www.baidu.com'),
        'leaf-client-auth.der':certificate(leaf_name,intermediate_name,leaf_key.public_key(),intermediate_key,6,
            (2020,1,1),(2035,1,1),False,[ExtendedKeyUsageOID.CLIENT_AUTH],'www.baidu.com'),
        'leaf-bad-signature.der':certificate(leaf_name,intermediate_name,leaf_key.public_key(),rogue_key,7,
            (2020,1,1),(2035,1,1),False,[ExtendedKeyUsageOID.SERVER_AUTH],'www.baidu.com'),
        'leaf-production-issuer-wrong-signature.der':certificate(leaf_name,production_root.subject,
            leaf_key.public_key(),rogue_key,9,(2020,1,1),(2035,1,1),False,
            [ExtendedKeyUsageOID.SERVER_AUTH],'www.baidu.com'),
    }
    manifest={'fixture_only':True,'production_root_store_modified':False,'certificates':{}}
    for name, cert in specs.items():
        der=cert.public_bytes(serialization.Encoding.DER)
        (folder/name).write_bytes(der)
        manifest['certificates'][name]={'bytes':len(der),'sha256':hashlib.sha256(der).hexdigest()}
    manifest['root_subject']=root.subject.rfc4514_string()
    manifest['production_candidate_probe']={'issuer':production_root.subject.rfc4514_string(),
        'production_root_store_sha256':hashlib.sha256(root_store).hexdigest(),
        'expected':'real NSS candidate returned to Mbed TLS; deliberately wrong signature rejected'}
    public_folder = provider.PLATFORM/'roots/fixtures/public-2026-12-09'
    public_manifest = {}
    for name, expected_hash in PUBLIC_CHAIN_FIXTURES.items():
        payload = (public_folder/name).read_bytes()
        provider.require(hashlib.sha256(payload).hexdigest() == expected_hash,
                         'pinned live public certificate fixture '+name)
        (folder/name).write_bytes(payload)
        public_manifest[name] = {'bytes':len(payload),'sha256':expected_hash}
    manifest['public_server_chain_fixtures'] = public_manifest
    manifest['cryptography_version']=__import__('cryptography').__version__
    (folder/'manifest.json').write_text(json.dumps(manifest,indent=2,sort_keys=True)+'\n',encoding='utf-8')


def positive(output: Path, repeats: int, probe: Path, cpu: str) -> None:
    write_test_chain(output)
    provider.ring3(output, 'approved', cpu, repeats,
                   extra_features=['network-tls-root-store-probe','network-tls-cert-chain-probe'], probe=probe)
    import json
    names = ['boot.json'] + (['boot-2.json'] if repeats == 2 else [])
    for name in names:
        result = json.loads((output/name).read_text(encoding='utf-8'))
        provider.require('TLS_ROOT_CALENDAR_OK december=1 leap=1 invalid=1'
                         in result['stdout'], 'December, leap day and invalid calendar rejection')
        provider.require('TLS_ROOT_STORE_RING3_OK roots=113 authenticated_bundle=1 parsed=113'
                         in result['stdout'], 'all pinned roots read, hash checked and parsed in Ring3')
        provider.require('TLS_ROOT_PREPARED_OK roots=113 authenticated_bundle=1 parsed=113'
                         in result['stdout'], 'production verifier preloads the authenticated root chain in Ring3')
        provider.require('TLS_ROOT_CHAIN_FIXTURES_OK valid=1 host=1 expired=1 future=1 eku=1 signature=1 untrusted=1 distrust=1'
                         in result['stdout'], 'Ring3 signed-chain acceptance and rejection matrix')
        provider.require('TLS_ROOT_PRODUCTION_CANDIDATE_REJECT_OK direct=1 wrong_signature=1'
                         in result['stdout'], 'production NSS CA candidate directly rejects wrong signature in Mbed TLS verifier')
        provider.require('TLS_ROOT_PUBLIC_BAIDU result=0 flags=0 candidates=1'
                         in result['stdout'], 'captured baidu.com leaf and issuer validate against production NSS root')
        provider.require('TLS_ROOT_PUBLIC_YOUTUBE result=0 flags=0 candidates=1'
                         in result['stdout'], 'captured youtube.com leaf and issuer validate against production NSS root')
        provider.require('TLS_ROOT_YOUTUBE_FALLBACK scans=1 roots=113'
                         in result['stdout'], 'non-indexed issuer uses authenticated full-scan fallback')
    print('TLS_ROOT_STORE_RING3_ACCEPTED boots='+str(repeats)+
          ' roots=113 time=fixture_operator_assertion', flush=True)


def controls(output: Path, probe: Path, cpu: str, selected: str) -> None:
    cases = [
        ('missing', 'network-tls-root-store-missing-control',
         ['TLS_ROOT_STORE_MISSING_REJECT_OK published=0',
          'TLS_ROOT_STORE_FAIL_CLOSED_OK published=0 candidates=0']),
        ('corrupt', 'network-tls-root-store-corrupt-control',
         ['TLS_ROOT_STORE_TAMPER_REJECT_OK roots=113',
          'TLS_ROOT_STORE_FAIL_CLOSED_OK published=0 candidates=0']),
    ]
    for name, feature, markers in cases:
        if selected not in ('controls', 'all', name):
            continue
        folder = output/('control-'+name)
        provider.ring3(folder, 'approved', cpu, 1,
                       extra_features=['network-tls-root-store-probe', feature], probe=probe)
        result = json.loads((folder/'boot.json').read_text(encoding='utf-8'))
        for marker in markers:
            provider.require(marker in result['stdout'], name+' fail-closed Ring3 assertion: '+marker)
        provider.require('live_bytes=0' in result['stdout'] and
                         'TLS_PROVIDER_RING3_RECLAIM_OK' in result['stdout'],
                         name+' control resource reclaim')
        provider.require('clienthello_bytes=0' in result['stdout'] and
                         'TLS_ROOT_STORE_RING3_OK' not in result['stdout'],
                         name+' must publish no successful root store or TLS ClientHello')
    print('TLS_ROOT_STORE_CONTROLS_OK selection='+selected+' candidate_publication=0', flush=True)


def run(output: Path, repeats: int, case: str = 'all', cpu: str = 'max') -> None:
    if case in ('necessity','issuer-fallback'):
        controls = [
                ('bundle-digest', 10, ['network-tls-root-store-probe',
                                       'network-tls-root-store-corrupt-control']),
                ('candidate-reset', 14, ['network-tls-root-store-probe']),
                ('issuer-fallback', 16, ['network-tls-root-store-probe',
                                         'network-tls-cert-chain-probe'])]
        if case == 'issuer-fallback':
            controls = [controls[-1]]
        for mutation, expected, features in controls:
            probe = build(mutation)
            folder = output / mutation
            if mutation == 'issuer-fallback':
                write_test_chain(folder)
            provider.ring3(output/mutation, 'approved', cpu, 1,
                           extra_features=features,
                           probe=probe, expected_probe_error=expected)
        print('TLS_ROOT_NECESSITY_OK compiled_business_failures=2', flush=True)
        return
    before = provider.source_identity()
    probe = build()
    if case in ('all', 'positive'):
        positive(output, repeats, probe, cpu)
    if case != 'positive':
        controls(output, probe, cpu, case)
    provider.require(provider.source_identity() == before, 'same source across complete selected root matrix')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--repeats', type=int, choices=[1, 2], default=1)
    parser.add_argument('--case', choices=['all','positive','controls','missing','corrupt','necessity','issuer-fallback'], default='all')
    parser.add_argument('--cpu', choices=['max','max,-avx,-avx2,-xsave'], default='max')
    args = parser.parse_args()
    output = (ROOT/args.output).resolve()
    provider.require(output.is_relative_to((ROOT/'target').resolve()), 'target evidence only')
    provider.require(not output.exists(), 'fresh output directory only')
    run(output, args.repeats, args.case, args.cpu)
