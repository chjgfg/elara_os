"""Three real passive-accept boots; development observation, not formal delivery."""
from pathlib import Path
import argparse
import sys
sys.dont_write_bytecode=True
import manual_config_live_ring3 as live
import manual_config_live_accept_fixture as peer


def run(source,binary,out):
    live.run(source,binary,out,app='src/user_runtime/apps/net_manual_accept/mod.c',program='net-manual-accept',
        fixture=peer.Fixture,success='MANUAL_ACCEPTED_ACCEPTANCE_OK',accepted=True)


if __name__ == '__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    for n in ['source','binary','out-dir']:parser.add_argument('--'+n,type=Path,required=True)
    args=parser.parse_args();run(args.source,args.binary,args.out_dir)
