#!/usr/bin/env python3
"""Bring the network simulator into the Core (ADR 0018).

    python3 scripts/vendor-netsim.py ../xocrange_network          # copy from a clean checkout at its HEAD
    python3 scripts/vendor-netsim.py --check                      # verify that what is in the Core is what was recorded

Copies the simulator core and its screen from the `xocrange_network` repository into
`components/platform/netsim/`, and leaves out what does not belong in the Core:
  - `src/grader/`   grading            → the Assessor module (M15)
  - `src/agent/`, `web/ui/assistant.js`  an assistant that calls a model → an AI module
  - `tools/`, `test/`, the repository's own pages (the Core has its own page in `netsim/index.html`)
Bundled labs lose their `checks` (the grading items are the answer key; the Core shows no answers).
Writes `netsim/manifest.json` (every served file with its SHA-256, and the source commit), the provenance record,
and the platform component's list of build inputs.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
TARGET = ROOT / 'components/platform/netsim'
COMPONENT = ROOT / 'components/platform/component.yaml'
PROVENANCE = ROOT / 'docs/provenance/netsim-source.json'
OWN = ('index.html', 'core/boot.js', 'core/page.css')          # written in the Core, not copied
EXCLUDED = ('src/grader/', 'src/agent/', 'web/ui/assistant.js')
SOURCE_URL = 'https://github.com/mrgrit/xocrange_network'


def digest(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def wanted(source: Path) -> list[str]:
    names = [p.relative_to(source).as_posix() for base in ('src', 'web/ui') for p in sorted((source / base).rglob('*.js'))]
    names.append('web/netsim.css')
    return [n for n in names if not n.startswith(EXCLUDED)]


def lab(document: dict) -> dict:
    """A lab as the Core ships it: no grading items."""
    return {key: value for key, value in document.items() if key != 'checks'}


def served() -> dict[str, str]:
    return {p.relative_to(TARGET).as_posix(): digest(p) for p in sorted(TARGET.rglob('*')) if p.is_file() and p.name != 'manifest.json'}


def build_inputs(names: list[str]) -> None:
    text = COMPONENT.read_text()
    lines = [line for line in text.splitlines() if not line.startswith('- netsim/')]
    start = lines.index('build_inputs:')
    end = next(i for i in range(start + 1, len(lines) + 1) if i == len(lines) or not lines[i].startswith('- '))
    lines[end:end] = [f'- netsim/{name}' for name in names]
    COMPONENT.write_text('\n'.join(lines) + '\n')


def vendor(source: Path) -> None:
    if subprocess.run(['git', '-C', str(source), 'status', '--porcelain'], capture_output=True, text=True, check=True).stdout.strip():
        raise SystemExit('the source checkout has uncommitted changes; commit them first so the record names a real commit')
    commit = subprocess.run(['git', '-C', str(source), 'rev-parse', 'HEAD'], capture_output=True, text=True, check=True).stdout.strip()
    for old in ('src', 'web', 'labs'):
        shutil.rmtree(TARGET / old, ignore_errors=True)
    for name in wanted(source):
        (TARGET / name).parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(source / name, TARGET / name)
    index = []
    (TARGET / 'labs').mkdir()
    for path in sorted((source / 'labs').glob('*.json')):
        document = lab(json.loads(path.read_text()))
        if not re.fullmatch(r'[a-z0-9][a-z0-9-]{0,40}', path.stem):
            raise SystemExit(f'lab file name not usable as an id: {path.name}')
        (TARGET / 'labs' / path.name).write_text(json.dumps(document, ensure_ascii=False, indent=1) + '\n')
        index.append({'id': path.stem, 'title': str(document.get('meta', {}).get('name') or path.stem)[:80], 'devices': len(document.get('devices', []))})
    (TARGET / 'labs/index.json').write_text(json.dumps({'labs': index}, ensure_ascii=False, indent=1) + '\n')
    missing = [name for name in OWN if not (TARGET / name).is_file()]
    if missing:
        raise SystemExit(f'the Core\'s own files are missing: {missing}')
    files = served()
    manifest = {'schema_version': 'xoc.netsim-manifest/0.1.0', 'source': SOURCE_URL, 'commit': commit, 'excluded': list(EXCLUDED), 'files': files}
    (TARGET / 'manifest.json').write_text(json.dumps(manifest, ensure_ascii=False, indent=1) + '\n')
    build_inputs(sorted([*files, 'manifest.json']))
    PROVENANCE.write_text(json.dumps({
        'what': 'Network simulator (routers, switches, PCs with an IOS-style command line) shown in the Core page',
        'source': SOURCE_URL, 'commit': commit, 'author': 'mrgrit (the owner\'s own work, written from public standards; see the source README)',
        'copied': sorted(n for n in files if n.startswith(('src/', 'web/'))),
        'changed_on_the_way': 'labs/*.json: the `checks` list is removed',
        'left_out': {'src/grader/': 'grading belongs to the Assessor module (M15)', 'src/agent/ and web/ui/assistant.js': 'calls a model; belongs to an AI module',
                     'tools/, test/, web/index.html, web/embed.html': 'not needed; the Core page is components/platform/netsim/index.html'},
        'how': 'python3 scripts/vendor-netsim.py <checkout>', 'verify': 'python3 scripts/vendor-netsim.py --check',
    }, ensure_ascii=False, indent=1) + '\n')
    print(json.dumps({'commit': commit, 'files': len(files), 'labs': [entry['id'] for entry in index]}))


def check() -> None:
    manifest = json.loads((TARGET / 'manifest.json').read_text())
    problems = []
    if served() != manifest['files']:
        now, then = served(), manifest['files']
        problems += [f'changed or unrecorded: {name}' for name in sorted(set(now) | set(then)) if now.get(name) != then.get(name)]
    problems += [f'must not be in the Core: {name}' for name in manifest['files'] if name.startswith(EXCLUDED)]
    for path in sorted((TARGET / 'labs').glob('*.json')):
        if 'checks' in json.loads(path.read_text()):
            problems.append(f'a bundled lab carries grading items: {path.name}')
    declared = {line[len('- netsim/'):] for line in COMPONENT.read_text().splitlines() if line.startswith('- netsim/')}
    if declared != set(manifest['files']) | {'manifest.json'}:
        problems.append('components/platform/component.yaml does not list the same netsim files')
    if problems:
        raise SystemExit('\n'.join(problems))
    print(json.dumps({'status': 'ok', 'commit': manifest['commit'], 'files': len(manifest['files'])}))


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument('source', nargs='?', type=Path)
    parser.add_argument('--check', action='store_true')
    args = parser.parse_args()
    if args.check == bool(args.source):
        parser.error('give a source checkout, or --check')
    check() if args.check else vendor(args.source.resolve())
