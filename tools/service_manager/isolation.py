"""Private Cargo registry/cache: read shared immutable packages, never their locks."""
import os
from pathlib import Path
import shutil
import tomllib
import hashlib


def source_workspace(root, out, source, require):
    workspace = out / 'workspace' / source['sha256']
    marker = workspace / '.source-sha256'
    if not workspace.exists():
        workspace.parent.mkdir(parents=True, exist_ok=True)
        shutil.copytree(root, workspace, ignore=shutil.ignore_patterns('.git', 'target', '__pycache__', '*.pyc'))
        marker.write_text(source['sha256'] + '\n', encoding='utf-8')
    require(marker.is_file() and marker.read_text(encoding='utf-8').strip() == source['sha256'], 'source workspace marker mismatch')
    for entry in source['files']:
        path = workspace / entry['path']
        require(path.is_file() and path.stat().st_size == entry['bytes'] and hashlib.sha256(path.read_bytes()).hexdigest() == entry['sha256'], 'source workspace changed: ' + entry['path'])
    return workspace


def cargo_home(root, out):
    original=Path(os.environ.get('CARGO_HOME',Path.home()/'.cargo'))
    private=out/'cargo-home'
    if original.resolve()!=private.resolve():
        locks=[root/'Cargo.lock',*sorted((root/'src').rglob('Cargo.lock'))]
        packages={(p['name'],p['version'])for lock in locks for p in tomllib.loads(lock.read_text(encoding='utf-8'))['package'] if p.get('source','').startswith('registry+')}
        for index in (original/'registry/index').glob('*'):
            if not index.is_dir():continue
            dest=private/'registry/index'/index.name
            dest.mkdir(parents=True,exist_ok=True)
            for name,version in sorted(packages):
                key=name.lower()
                part='1/'+key if len(key)==1 else ('2/'+key if len(key)==2 else ('3/'+key[0]+'/'+key if len(key)==3 else key[:2]+'/'+key[2:4]+'/'+key))
                source=index/'.cache'/part
                target=dest/'.cache'/part
                if source.is_file() and not target.exists():
                    target.parent.mkdir(parents=True,exist_ok=True);shutil.copyfile(source,target)
                for source in (original/'registry/cache').glob('*/'+name+'-'+version+'.crate'):
                    target=private/'registry/cache'/source.parent.name/source.name
                    if not target.exists():
                        target.parent.mkdir(parents=True,exist_ok=True);shutil.copyfile(source,target)
            if (index/'config.json').is_file() and not (dest/'config.json').exists():shutil.copyfile(index/'config.json',dest/'config.json')
    os.environ['CARGO_HOME']=str(private)
