import importlib.util
import hashlib
import json
from pathlib import Path
import subprocess
import tarfile

import pytest

ROOT = Path(__file__).resolve().parent.parent
spec = importlib.util.spec_from_file_location('build_release', ROOT/'scripts/build-release.py')
build_release = importlib.util.module_from_spec(spec)
spec.loader.exec_module(build_release)


def test_selection_follows_installer_lists_and_drops_local_files():
    files, directories = ('install.sh', 'LICENSE'), ('src/xocrange', 'contents')
    assert build_release.selected('install.sh', files, directories)
    assert build_release.selected('contents/module.json', files, directories)
    for path in ('docs/USER-GUIDE.md', 'src/xocrange/__pycache__/cli.cpython-314.pyc', 'contents/.venv/x',
                 'src/xocrange/.browser-profile/a', 'src/xocrange/.env', 'contents/x.pyc', 'install.shx'):
        assert not build_release.selected(path, files, directories), path


def test_selection_reads_literals_without_running_the_module():
    source = "FILES = ('a',)\nDIRECTORIES = ('b', 'c')\nraise SystemExit('not executed')\n"
    assert build_release.selection(source) == (('a',), ('b', 'c'))


@pytest.mark.skipif(subprocess.run(['git', '-C', str(ROOT), 'rev-parse', 'HEAD'], capture_output=True).returncode,
                    reason='needs the Git repository')
def test_release_file_is_reproducible_and_matches_installer_digest(tmp_path):
    first, second = build_release.build('HEAD', tmp_path/'a'), build_release.build('HEAD', tmp_path/'b')
    archive = Path(first['outputs'][0])
    assert archive.read_bytes() == Path(second['outputs'][0]).read_bytes()
    assert Path(first['outputs'][1]).read_text() == f"{hashlib.sha256(archive.read_bytes()).hexdigest()}  {archive.name}\n"
    with tarfile.open(archive) as release:
        names = release.getnames()
        assert all(name == first['name'] or name.startswith(first['name'] + '/') for name in names)
        info = json.load(release.extractfile(f"{first['name']}/RELEASE.json"))
        manifest = {}
        for member in release.getmembers():
            relative = member.name.removeprefix(first['name'] + '/')
            if member.isfile() and relative != 'RELEASE.json':
                manifest[relative] = hashlib.sha256(release.extractfile(member).read()).hexdigest()
    assert info['source_digest'] == hashlib.sha256(json.dumps(manifest, sort_keys=True).encode()).hexdigest()
    assert 'contents/module.json' in manifest and 'install.sh' in manifest
