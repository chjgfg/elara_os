"""Build the real passive accepted-stream observer under the original ELF cap."""
from pathlib import Path
import argparse
import sys
sys.dont_write_bytecode=True
import manual_config_live_build as live
APP=live.ROOT/'src/user_runtime/apps/net_manual_accept/mod.c'


def run(out):return live.run(out,app=APP,name='net-manual-accept')


if __name__ == '__main__':
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('--out-dir',type=Path,required=True)
    run(parser.parse_args().out_dir)
