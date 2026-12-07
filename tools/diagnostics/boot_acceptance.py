"""Independent byte-level early-fatal Boot evidence; imports only the decoder."""
from __future__ import annotations
import hashlib
import importlib.util
from pathlib import Path
import re

_SPEC = importlib.util.spec_from_file_location('diagnostics_boot_decoder', Path(__file__).with_name('decode.py'))
d = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(d)


def check(ok, message):
    if not ok:
        raise RuntimeError(message)


def verify_boot_event(capsule, expected_build):
    """Require the original, CRC-checked initialization event in raw ELCRSH01.

    Initialization has neither a task nor a timestamp. Those fields must remain
    unavailable rather than acquiring invented identities or clock domains.
    This strict gate applies to the early fatal probes, not arbitrary late
    crashes whose original Boot may have been overwritten in the bounded ring.
    """
    record = d.crash(capsule)
    check(isinstance(expected_build, str) and re.fullmatch(r'[0-9a-f]{64}', expected_build)
        and expected_build != '0' * 64, 'Boot expected build identity is invalid')
    check(record['build'] == expected_build, 'Boot capsule build identity differs')
    found = [(index, event) for index, event in enumerate(record['events']) if event['kind'] == 1]
    check(len(found) == 1, 'Boot event missing or duplicated in fatal capsule')
    index, event = found[0]
    check(event['event_id'] == 1 and event['cpu'] == 0 and event['module'] == 0
        and event['source'] == 0 and event['severity'] == 2, 'Boot producer identity differs')
    check(event['sequence'] > 0 and event['generation'] > 0, 'Boot publication identity is unavailable')
    check(event['build'] == expected_build, 'Boot event build identity differs')
    expected_flags = 64 | (32 if record['boot'] != 0 else 0)
    check(event['flags'] == expected_flags and event['boot'] == record['boot'],
        'Boot availability flags or generation differ')
    check(event['identity'] == dict(namespace=0, slot=0, generation=0, pid=0, tid=0),
        'Boot fabricated a task identity')
    check(event['clock'] == dict(domain=0, ticks=0, flags=0), 'Boot fabricated an available timestamp')
    check(event['values'][0] > 0 and event['values'][1:] == [128, 4096, record['boot']],
        'Boot initialization resource contract differs')
    check(event['text_hex'] == '', 'Boot initialization text differs')
    raw = capsule[1536 + index * 256:1792 + index * 256]
    return dict(schema='elara.diagnostics.boot-event.v1', status='verified',
        capsule_sha256=hashlib.sha256(capsule).hexdigest(), event_index=index,
        event_sha256=hashlib.sha256(raw).hexdigest(), event_crc32c=d.word(raw, 252, 'I'),
        event=event, availability=dict(task='unavailable-at-initialization',
                                     clock='unavailable-at-initialization'))
