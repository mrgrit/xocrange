"""ADR 0018: the network simulator in the Core. The platform hands out the recorded files and nothing else; the
grader and the model-calling assistant of the source project are not in the Core; bundled labs carry no answer key."""
import json
from pathlib import Path
import re
import subprocess
import sys

import pytest

from test_platform_security import application, app, login, send

ROOT = Path(__file__).resolve().parents[1]
NETSIM = ROOT/'components/platform/netsim'
MANIFEST = json.loads((NETSIM/'manifest.json').read_text())


def test_what_is_in_the_core_is_what_was_recorded_and_nothing_that_grades_or_calls_a_model():
    done = subprocess.run([sys.executable, '-B', str(ROOT/'scripts/vendor-netsim.py'), '--check'], capture_output=True, text=True)
    assert done.returncode == 0, done.stdout + done.stderr
    names = set(MANIFEST['files'])
    assert {'index.html', 'core/boot.js', 'core/page.css', 'src/index.js', 'web/ui/app.js', 'web/netsim.css', 'web/netsim-sim.css', 'labs/index.json'} <= names
    assert not [n for n in names if 'grader' in n or 'agent' in n or 'assistant' in n]
    assert re.fullmatch('[0-9a-f]{40}', MANIFEST['commit'])
    for name in names:
        text = (NETSIM/name).read_text()
        if name.startswith('src/'):
            # The simulator core talks to nobody: no request leaves the browser from it.
            assert not re.search(r'\bfetch\(|XMLHttpRequest|WebSocket|EventSource|navigator\.sendBeacon|\bimport\(', text), name
        if name.endswith('.js'):
            # Nothing reaches for the parts that were left out, except the assistant's lazy import in the screen,
            # which the Core page never triggers (assistant: false).
            assert not re.search(r'''from\s+['"][^'"]*(grader|agent)''', text), name
            assert not re.search(r'\beval\(|new Function\(', text), name
            # The page policy drops a style attribute written in markup (device icons once lost their colours that way).
            assert not re.search(r'''style\s*=\s*["'\\]|<style[\s>]''', text), name
    assert "import('./assistant.js')" in (NETSIM/'web/ui/app.js').read_text() and 'assistant: false' in (NETSIM/'core/boot.js').read_text()
    # The grading button reaches for the grader only when pressed; the Core page keeps it off (grading: false).
    assert "import('../../src/grader/index.js')" in (NETSIM/'web/ui/app.js').read_text() and 'grading: false' in (NETSIM/'core/boot.js').read_text()
    # A bundled lab is the task without its answer key, and the list the screen reads says nothing of grading.
    listed = json.loads((NETSIM/'labs/index.json').read_text())
    assert listed and all(re.fullmatch('[a-z0-9][a-z0-9-]{0,40}', lab['id']) and lab['file'] == lab['id'] + '.json' for lab in listed)
    assert not [lab for lab in listed if {'checks', 'points'} & set(lab)]
    assert {path.name for path in (NETSIM/'labs').glob('*.json')} == {lab['file'] for lab in listed} | {'index.json'}
    assert not [lab for lab in listed if lab['id'].startswith('ni-')]                         # tasks done with the assistant go with it
    for lab in listed:
        document = json.loads((NETSIM/'labs'/lab['file']).read_text())
        assert 'checks' not in document and document['devices'] and document['meta']['notes']


def test_the_page_runs_under_a_policy_without_inline_code_and_may_be_shown_inside_the_core_page_only(app):
    response = app.get('/core/netsim/')
    assert response.status_code == 200 and response['Content-Type'].startswith('text/html')
    policy = response['Content-Security-Policy']
    assert "script-src 'self'" in policy and "style-src 'self'" in policy and "frame-ancestors 'self'" in policy and 'unsafe' not in policy
    assert response['X-Content-Type-Options'] == 'nosniff' and response['Cache-Control'] == 'no-store'
    page = response.content.decode()
    assert not re.search(r'<script(?![^>]*\bsrc=)[^>]*>', page) and '<style' not in page and ' style=' not in page and not re.search(r'\son[a-z]+=', page)
    assert 'src="core/boot.js"' in page and 'http' not in page.replace('http-equiv', '')      # nothing from another site
    # Core screens may be framed by the same Core only (ADR 0022: panes of the work space); other sites may not.
    for path in ('/core/', '/core/api/session'):
        headers = app.get(path).headers
        assert "frame-ancestors 'self'" in headers['Content-Security-Policy'] and "'none'" not in headers['Content-Security-Policy'].split('frame-ancestors')[1].split(';')[0]
        assert headers['X-Frame-Options'] == 'SAMEORIGIN'


def test_only_recorded_files_are_served_each_with_its_type(app):
    types = {'.js': 'text/javascript', '.css': 'text/css', '.json': 'application/json', '.html': 'text/html'}
    for name in MANIFEST['files']:
        response = app.get('/core/netsim/' + name)
        assert response.status_code == 200, name
        assert response['Content-Type'].startswith(types[Path(name).suffix]) and response.content == (NETSIM/name).read_bytes(), name
        assert "frame-ancestors 'self'" in response['Content-Security-Policy'] and response['X-Content-Type-Options'] == 'nosniff'
    for name in ('manifest.json', 'src/grader/index.js', 'src/agent/index.js', 'web/ui/assistant.js', 'labs/nothing.json', 'labs/ni-01a-first-session.json', 'core/', 'x',
                 '../control/views.py', 'src/../../control/views.py', 'src/%2e%2e/%2e%2e/settings.py', '/etc/passwd', 'index.html/', 'src/index.js.map'):
        response = app.get('/core/netsim/' + name)
        assert response.status_code == 404 and b'SECRET' not in response.content and b'import ' not in response.content, name
    assert app.post('/core/netsim/', data='{}', content_type='application/json').status_code in (403, 405)
    token = app.get('/core/api/session').json()['csrf_token']                                # with a valid token too: reading only
    assert app.post('/core/netsim/', data='{}', content_type='application/json', HTTP_ORIGIN='https://xoc.test', HTTP_X_CSRFTOKEN=token).status_code == 405


def test_the_menu_entry_is_offered_to_every_signed_in_account_after_the_first_password_change(app):
    assert 'netsim' not in app.get('/core/api/session').json()                                # nothing before signing in
    for name in ('viewer', 'operator', 'admin'):
        login(app, name)
        assert app.get('/core/api/session').json()['netsim'] is True
        send(app, 'logout', {})
    from control.models import Profile
    Profile.objects.filter(user__username='operator').update(must_change_password=True)
    login(app, 'operator')
    assert app.get('/core/api/session').json()['netsim'] is False
    script = (ROOT/'components/platform/control/app.js').read_text()
    assert "netsim:'네트워크 시뮬레이터'" in script and 'id="netsim-frame" class="netsim-frame" src="${src}"' in script and "src='/core/netsim/'+" in script
    assert 'data-nav="netsim" id="netsim-nav" hidden' in (ROOT/'components/platform/control/page.html').read_text()
