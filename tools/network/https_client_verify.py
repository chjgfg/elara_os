"""Independent verifier for the scoped HTTPS SDK orchestration receipt."""
from __future__ import annotations
import argparse
import hashlib
import json
from pathlib import Path
import sys
sys.dont_write_bytecode = True
import tls_provider as provider

ROOT = provider.ROOT


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def verify(receipt):
    value = json.loads(receipt.read_text(encoding='utf-8'))
    require(value['schema'] == 'elara.https-sdk.orchestration-formal.v1', 'schema')
    require(value['scope'] == 'https-sdk-orchestration-boundary', 'scope')
    require(value['status'] == 'formal_scope_passed', 'status')
    require(value['actual_tls_handshake'] is False and value['ring3'] is False
            and value['public_https'] is False, 'explicit evidence limits')
    require('HTTPS_NATIVE_OK cases=46 tls=scripted http=production transport=production'
            in value['run']['output'], 'native roster')
    for key in ('binary_sha256', 'object_sha256'):
        path = ROOT / Path(value['run']['command'][0]).relative_to(ROOT)
        if key == 'object_sha256':
            path = ROOT / Path(value['freestanding']['command'][-1]).relative_to(ROOT)
        require(digest(path) == value[key], key)
    require(value['source_sha256'] == provider.source_identity(), 'source closure')
    print('HTTPS_CLIENT_RECEIPT_OK scope=sdk-orchestration cases=46 actual_tls_handshake=false', flush=True)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--receipt', type=Path, required=True)
    args = parser.parse_args()
    verify(args.receipt)
