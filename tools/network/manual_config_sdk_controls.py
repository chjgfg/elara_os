"""Compiled necessity controls for op15 C SDK binding and response handling."""
from __future__ import annotations
import argparse
import hashlib
import json
from pathlib import Path
import sys
sys.dont_write_bytecode = True
from manual_config_sdk_acceptance import ROOT, native_source, execute


def run(out):
    out=out.resolve()
    if not out.is_relative_to(ROOT/"target") or out.exists(): raise ValueError("new SDK control directory under target")
    zig=ROOT/"target/platform-tools/zig-x86_64-windows-0.14.1/zig.exe"
    if not zig.is_file(): raise FileNotFoundError(zig)
    original=native_source()
    cases=[
        ("exact-operation",[("el_call(49,15,","el_call(49,7,")],"actual op15 apply request"),
        ("private-input-snapshot",[
            ("el_manual_config saved={{0}};if(input)saved=*input;","const el_manual_config *saved=input;"),
            ("action==1?(el_u64)&saved:0","action==1?(el_u64)saved:0"),
            ("output->bytes+96,saved.bytes,160","output->bytes+96,saved->bytes,160")],
         "input output alias uses private snapshot"),
        ("exact-returned-configuration",[("&&manual_equal(output->bytes+96,saved.bytes,160)","")],
         "different returned configuration is not adopted"),
        ("validated-status",[("!el_manual_status_valid(output)","0")],"every status reserved byte rejected"),
    ]
    out.mkdir(parents=True)
    records=[]
    for name,replacements,assertion in cases:
        source=original
        for old,new in replacements:
            if source.count(old)!=1: raise AssertionError("unique actual SDK gate: "+name)
            source=source.replace(old,new,1)
        encoded=source.encode("utf-8")
        (out/(name+".c")).write_bytes(encoded)
        binary=out/(name+".exe")
        compiled=execute([zig,"cc","-std=c11","-Wall","-Wextra","-Werror","-O1","-x","c","-","-o",binary],encoded)
        record=dict(name=name,replacements=[list(pair) for pair in replacements],compile=compiled,
            source_sha256=hashlib.sha256(encoded).hexdigest(),assertion=assertion)
        records.append(record)
        receipt=out/(name+".json")
        receipt.write_text(json.dumps(record,indent=2),encoding="utf-8")
        if compiled["exit_code"]: raise AssertionError("strictly compiled SDK control: "+name)
        tested=execute([binary])
        proven=tested["exit_code"]==1 and ("MANUAL_CONFIG_SDK_NATIVE_FAIL "+assertion) in tested["stdout"]
        record.update(test=tested,mechanism_removal_proven=proven,binary_sha256=hashlib.sha256(binary.read_bytes()).hexdigest())
        receipt.write_text(json.dumps(record,indent=2),encoding="utf-8")
        if not proven: raise AssertionError("designated SDK business assertion: "+name)
    value=dict(schema="elara.manual-config-sdk-controls.v1",formal_acceptance=False,controls=records,windows_configuration_changes=0)
    receipt=out/"controls.json"
    receipt.write_text(json.dumps(value,indent=2),encoding="utf-8")
    if json.loads(receipt.read_text(encoding="utf-8"))!=value: raise AssertionError("SDK controls JSON roundtrip")
    print("MANUAL_CONFIG_SDK_CONTROLS_OK compiled=4 designated_failures=4 formal=false",flush=True)


if __name__=="__main__":
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out-dir",type=Path,required=True)
    run(parser.parse_args().out_dir)
