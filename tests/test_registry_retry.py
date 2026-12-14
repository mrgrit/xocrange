import os
from pathlib import Path
import subprocess

ROOT = Path(__file__).resolve().parents[1]


def exercise(tmp_path, mode):
    """Run the installer's own registry_retry with a fake docker that fails the way 2026-12-14 did."""
    script = (ROOT/'install.sh').read_text()
    function = script[script.index('registry_retry() {'):script.index('\n}\n', script.index('registry_retry() {'))+3]
    docker = tmp_path/'docker'
    docker.write_text("""#!/usr/bin/env python3
import os,pathlib,sys
p=pathlib.Path(os.environ['ATTEMPTS']);n=int(p.read_text())+1 if p.exists() else 1;p.write_text(str(n))
mode=os.environ['CASE']
if mode=='once' and n>1:
    print('built'); sys.exit(0)
if mode=='other':
    print('failed to solve: dockerfile parse error on line 2: unknown instruction: CPP'); sys.exit(17)
print('target siem: failed to solve: failed to compute cache key: failed to copy: httpReadSeeker: failed open: failed to do request: '
      'Get "https://production.cloudfront.docker.com/x": dial tcp [2600:9000::1]:443: connect: network is unreachable')
sys.exit(17)
""")
    docker.chmod(0o755)
    sleep = tmp_path/'sleep'
    sleep.write_text('#!/bin/sh\necho "slept $1" >> "$SLEPT"\n')
    sleep.chmod(0o755)
    env = {**os.environ, 'PATH': f'{tmp_path}:{os.environ["PATH"]}', 'ATTEMPTS': str(tmp_path/'attempts'), 'CASE': mode, 'SLEPT': str(tmp_path/'slept')}
    result = subprocess.run(['bash', '-c', 'set -Eeuo pipefail\n' + function + '\nregistry_retry docker compose build'], env=env, capture_output=True, text=True)
    slept = (tmp_path/'slept').read_text().split('\n')[:-1] if (tmp_path/'slept').exists() else []
    return result, int((tmp_path/'attempts').read_text()), slept


def test_a_network_failure_is_retried_and_then_succeeds(tmp_path):
    result, count, slept = exercise(tmp_path, 'once')
    assert result.returncode == 0 and count == 2 and slept == ['slept 30']
    assert 'retrying in 30 s' in result.stdout and 'built' in result.stdout


def test_other_build_errors_are_not_retried_and_keep_their_code(tmp_path):
    result, count, slept = exercise(tmp_path, 'other')
    assert result.returncode == 17 and count == 1 and slept == []
    assert 'unknown instruction' in result.stdout                 # the output still reaches the install log


def test_retries_are_bounded(tmp_path):
    result, count, slept = exercise(tmp_path, 'always')
    assert result.returncode == 17 and count == 4 and slept == ['slept 30', 'slept 60', 'slept 90']
