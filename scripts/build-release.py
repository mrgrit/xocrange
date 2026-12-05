#!/usr/bin/env python3
"""Build a release file (.tar.gz + .sha256) of one Git commit for `xoc update --source`.

The archive is read from `git archive` as a stream and is never extracted here. It keeps
exactly the files the installer snapshots (FILES/DIRECTORIES of that commit's
scripts/install-support.py), so `contents/` is included and working-tree files such as
.venv, __pycache__, .browser-* or local secrets cannot enter it. Entries are sorted and
carry fixed owners, modes and times: the same commit gives the same bytes.

    python3 scripts/build-release.py                       # HEAD -> dist/
    python3 scripts/build-release.py --commit v0.1.0 --out /tmp/rel
"""
from __future__ import annotations

import argparse
import ast
from datetime import datetime, timezone
import gzip
import hashlib
import io
import json
from pathlib import Path, PurePosixPath
import re
import subprocess
import sys
import tarfile

ROOT = Path(__file__).resolve().parent.parent
SCHEMA = 'xoc.release-file/0.1.0'
# Never shipped even if a future install-support.py would select them.
EXCLUDED_PARTS = ('__pycache__', '.local', '.git', '.venv', 'node_modules')
EXCLUDED_PREFIXES = ('.browser-', '.env')
EXCLUDED_SUFFIXES = ('.pyc', '.pyo', '.egg-info')
PRIVATE_KEY = re.compile(rb'-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----')


def git(*args, binary=False):
    result = subprocess.run(['git', '-C', str(ROOT), *args], capture_output=True, check=True)
    return result.stdout if binary else result.stdout.decode().strip()


def selection(source):
    """FILES and DIRECTORIES literals of that commit's install-support.py (not executed)."""
    values = {}
    for node in ast.parse(source).body:
        if isinstance(node, ast.Assign) and len(node.targets) == 1 and getattr(node.targets[0], 'id', None) in ('FILES', 'DIRECTORIES'):
            values[node.targets[0].id] = tuple(ast.literal_eval(node.value))
    if set(values) != {'FILES', 'DIRECTORIES'}:
        raise SystemExit('install-support.py of this commit has no FILES/DIRECTORIES')
    return values['FILES'], values['DIRECTORIES']


def selected(path, files, directories):
    parts = PurePosixPath(path).parts
    if any(part in EXCLUDED_PARTS or part.startswith(EXCLUDED_PREFIXES) or part.endswith(EXCLUDED_SUFFIXES) for part in parts):
        return False
    return path in files or any(path.startswith(directory + '/') for directory in directories)


def build(commit, out):
    commit = git('rev-parse', '--verify', commit + '^{commit}')
    short = commit[:7]
    stamp = int(git('show', '-s', '--format=%ct', commit))
    day = datetime.fromtimestamp(stamp, timezone.utc).strftime('%Y%m%d')
    files, directories = selection(git('show', f'{commit}:scripts/install-support.py'))
    version = re.search(r'(?m)^version\s*=\s*"([^"]+)"', git('show', f'{commit}:pyproject.toml'))[1]
    name = f'xocrange-core-{day}-{short}'

    members = {}
    with tarfile.open(fileobj=io.BytesIO(git('archive', '--format=tar', commit, binary=True)), mode='r:') as archive:
        for info in archive:
            if info.isdir() or not selected(info.name, files, directories):
                continue
            if not info.isfile():
                raise SystemExit(f'Only regular files are allowed in a release: {info.name}')
            data = archive.extractfile(info).read()
            if PRIVATE_KEY.search(data):
                raise SystemExit(f'Refusing a private key in the release: {info.name}')
            members[info.name] = (data, 0o755 if info.mode & 0o111 else 0o644)
    missing = [f for f in files if f not in members]
    if missing:
        raise SystemExit(f'Commit lacks installer files: {missing}')
    if not any(path.startswith('contents/') for path in members) or 'contents/module.json' not in members:
        raise SystemExit('Commit lacks contents/ (the Community academy bundle)')

    # Same digest as install-support.py snapshot: the installed release directory name
    # (/opt/xocrange/releases/<digest>) when no extra module package is carried over.
    manifest = {path: hashlib.sha256(data).hexdigest() for path, (data, _) in members.items()}
    digest = hashlib.sha256(json.dumps(manifest, sort_keys=True).encode()).hexdigest()
    info_json = json.dumps({'schema_version': SCHEMA, 'name': name, 'version': version, 'commit': commit,
                            'commit_time': stamp, 'files': len(members), 'source_digest': digest},
                           indent=2, sort_keys=True).encode() + b'\n'

    def entry(path, mode, size=0, kind=tarfile.REGTYPE):
        info = tarfile.TarInfo(f'{name}/{path}' if path else name)
        info.type, info.mode, info.size, info.mtime = kind, mode, size, stamp
        info.uid = info.gid = 0
        info.uname = info.gname = ''
        return info

    folders = sorted({str(parent) for path in members for parent in PurePosixPath(path).parents if str(parent) != '.'})
    out.mkdir(parents=True, exist_ok=True)
    target = out / f'{name}.tar.gz'
    raw = io.BytesIO()
    with gzip.GzipFile(filename='', mode='wb', fileobj=raw, compresslevel=9, mtime=0) as compressed:
        with tarfile.open(fileobj=compressed, mode='w', format=tarfile.PAX_FORMAT) as archive:
            archive.addfile(entry('', 0o755, kind=tarfile.DIRTYPE))
            for folder in folders:
                archive.addfile(entry(folder, 0o755, kind=tarfile.DIRTYPE))
            archive.addfile(entry('RELEASE.json', 0o644, len(info_json)), io.BytesIO(info_json))
            for path in sorted(members):
                data, mode = members[path]
                archive.addfile(entry(path, mode, len(data)), io.BytesIO(data))
    target.write_bytes(raw.getvalue())
    checksum = out / f'{name}.tar.gz.sha256'
    checksum.write_text(f'{hashlib.sha256(raw.getvalue()).hexdigest()}  {target.name}\n', newline='\n')
    outputs = [target, checksum]
    return {'name': name, 'commit': commit, 'version': version, 'files': len(members),
            'source_digest': digest, 'sha256': checksum.read_text().split()[0],
            'outputs': [str(path) for path in outputs]}


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument('--commit', default='HEAD', help='commit, tag or branch (default HEAD)')
    parser.add_argument('--out', type=Path, default=ROOT / 'dist', help='output directory (default dist/)')
    args = parser.parse_args()
    print(json.dumps(build(args.commit, args.out), indent=2))


if __name__ == '__main__':
    sys.exit(main())
