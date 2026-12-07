"""Derive the real CLI coordinator without changing any original deadline.

This is an acceptance-only parent. Each command still executes the public
dispatcher in a distinct child; the child owns its original 8000-tick anchor.
"""
from __future__ import annotations

from pathlib import Path
import sys

sys.dont_write_bytecode = True
ROOT = next(p for p in Path(__file__).resolve().parents
            if (p / 'src/user_runtime/sdk/net/net.h').is_file())
sys.path.insert(0, str(ROOT / 'tools/network'))
import cli_dns_entropy_driver as original

BEFORE_COMMAND = ' int progress=echo(),stopped=cleanup(dhcp);'
AFTER_COMMAND = (' el_i64 tc=approved?command("TC","www.baidu.com",'
                 '0,!denied,dhcp):1;\n' + BEFORE_COMMAND)
BEFORE_RESULT = '||c!=expected||d!=expected||progress||!stopped)'
AFTER_RESULT = '||c!=expected||d!=expected||tc!=1||progress||!stopped)'


def source():
    """Add one unconditional approved TC child; retain all prior C bytes."""
    value = original.SOURCE
    for before, after in ((BEFORE_COMMAND, AFTER_COMMAND),
                          (BEFORE_RESULT, AFTER_RESULT)):
        if value.count(before) != 1:
            raise AssertionError('single original coordinator anchor')
        value = value.replace(before, after, 1)
    if value.count('now+21000') != 1 or '8000' in value:
        raise AssertionError('parent deadline never models child deadline')
    return value


SOURCE = source()
