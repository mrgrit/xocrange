"""ADR 0027: agent definitions and skills an administrator edits on the 8F screen. Core carries text between the
administrator and the module that holds `agent-office`; it runs no agent and decides nothing about the content."""
from datetime import datetime, timedelta, timezone
import hashlib
import json
from pathlib import Path
import pytest
from jsonschema import Draft7Validator

from test_platform_security import application, app, login, send
from test_entitlements import issuer, IDENTITY
from test_registry import registry_files
from conftest import checkout

ROOT = Path(__file__).resolve().parents[1]
CONTRACT = {name: Draft7Validator(json.loads((ROOT/f'src/xocrange/contracts/{name}.json').read_text())) for name in ('agent-office-request', 'agent-office-state')}
MODULE = {'id': 'm7-operator', 'title': 'Joint Force operator agent', 'version': '0.1.5', 'commercial': True, 'minimum_tier': 'joint-force',
          'provides': ['agent-operator'], 'requires': {'components': [], 'capabilities': ['agent-office']}}
TEXT = '---\nname: xoc-operator\ndescription: 운영 에이전트\n---\n\n판단하는 에이전트는 하나다.\n'


def stamp(delta=0):
    return (datetime.now(timezone.utc) + timedelta(seconds=delta)).strftime('%Y-%m-%dT%H:%M:%SZ')


def entry(kind, name, text, **changes):
    raw = text.encode()
    return {'kind': kind, 'name': name, 'version': 1, 'sha256': hashlib.sha256(raw).hexdigest(), 'size': len(raw), 'updated_at': stamp(),
            'updated_by': 'm7-operator', 'origin': 'default', 'protected': kind == 'agent' and name == 'xoc-operator', 'description': '운영 에이전트'} | changes


@pytest.fixture
def office(app, registry_files, issuer, tmp_path, monkeypatch):
    from django.conf import settings
    data, files, _ = registry_files; sign, keys = issuer
    directory = tmp_path/'license'; (directory/'trust').mkdir(parents=True)
    (directory/'identity.json').write_text(json.dumps(IDENTITY))
    (directory/'trust/ephemeral-test.pem').write_text(keys['ephemeral-test'])
    token = directory/'license.json'
    monkeypatch.setattr(settings, 'ENTITLEMENT_DIR', str(directory), raising=False)
    requests, state = tmp_path/'requests', tmp_path/'state'
    requests.mkdir(); (state/'documents/agent').mkdir(parents=True)
    monkeypatch.setattr(settings, 'AGENT_OFFICE_REQUEST_DIR', str(requests), raising=False)
    monkeypatch.setattr(settings, 'AGENT_OFFICE_STATE_DIR', str(state), raising=False)

    def write_state(documents=None, handled=(), at=None):
        documents = [entry('agent', 'xoc-operator', TEXT)] if documents is None else documents
        value = {'schema_version': 'xoc.agent-office-state/0.1.0', 'updated_at': at or stamp(), 'documents': documents, 'handled': list(handled)}
        assert not list(CONTRACT['agent-office-state'].iter_errors(value))
        (state/'state.json').write_text(json.dumps(value))

    def install(licensed=True, running=True, tier='joint-force', **changes):
        data['components'] = [c for c in data['components'] if c['id'] != MODULE['id']] + [MODULE]
        files['REGISTRY_FILE'].write_text(json.dumps(data))
        if licensed:
            token.write_text(json.dumps(sign(tier=tier, modules={'m7-operator': '>=0.1.0 <0.2.0'}, **changes)))
        if running:
            (state/'documents/agent/xoc-operator.md').write_text(TEXT)
            write_state()
    return install, requests, state, write_state


def test_without_the_module_or_its_license_there_is_no_office(app, office):
    install, requests, state, _ = office
    login(app)
    assert app.get('/core/api/session').json()['agent_office'] is False
    assert app.get('/core/api/agent-office').json() == {'error': 'agent_office_not_installed'}
    assert '8F' not in app.get('/core/api/datacenter').json()['allowed_floors']
    install(licensed=False)
    assert app.get('/core/api/session').json()['agent_office'] is False
    assert app.get('/core/api/agent-office').status_code == 403
    assert send(app, 'agent-office/agent/xoc-operator/save', {'content': TEXT}).status_code == 403
    install(expires_at='2021-01-01T00:00:00Z')
    assert app.get('/core/api/session').json()['agent_office'] is False
    install(tier='live-fire')                       # the module is licensed but the floor belongs to Joint Force
    assert '8F' not in app.get('/core/api/datacenter').json()['allowed_floors']
    assert not list(requests.glob('*.json'))


def test_admin_reads_documents_and_requests_changes_as_files(app, office):
    from control.models import Audit
    install, requests, state, write_state = office; install()
    login(app, 'operator')
    assert app.get('/core/api/agent-office').status_code == 403
    assert send(app, 'agent-office/agent/xoc-operator/save', {'content': TEXT}).status_code == 403
    login(app)
    session = app.get('/core/api/session').json()
    assert session['agent_office'] is True
    assert '8F' in app.get('/core/api/datacenter').json()['allowed_floors']
    assert app.get('/core/api/datacenter/floors/8F').json() == {'floor': '8F', 'agent_office': True, 'assets': [], 'commercial_execution': False}
    overview = app.get('/core/api/agent-office').json()
    assert overview['alive'] is True and [d['name'] for d in overview['documents']] == ['xoc-operator'] and overview['waiting'] == 0
    assert app.get('/core/api/agent-office/agent/xoc-operator').json()['content'] == TEXT
    assert app.get('/core/api/agent-office/skill/xoc-operator').status_code == 404
    answer = send(app, 'agent-office/skill/web-attack-response/save', {'content': '---\nname: web-attack-response\ndescription: x\n---\n본문\n'})
    assert answer.status_code == 202
    rid = answer.json()['request_id']
    written = json.loads((requests/(rid + '.json')).read_text())
    assert not list(CONTRACT['agent-office-request'].iter_errors(written))
    assert written['action'] == 'put' and written['kind'] == 'skill' and written['name'] == 'web-attack-response' and written['requested_by'] == 'admin'
    deleted = send(app, 'agent-office/skill/old-skill/delete', {})
    assert deleted.status_code == 202
    assert 'content' not in json.loads((requests/(deleted.json()['request_id'] + '.json')).read_text())
    actions = list(Audit.objects.filter(action__startswith='agent_office_').values_list('action', 'outcome', 'target'))
    assert ('agent_office_put', 'requested', 'skill:web-attack-response') in actions and ('agent_office_delete', 'requested', 'skill:old-skill') in actions
    write_state(handled=[{'request_id': rid, 'status': 'rejected', 'reason': 'skill 본문에 명령 실행 줄이 있습니다', 'at': stamp()}])
    overview = app.get('/core/api/agent-office').json()
    assert overview['handled'][0]['status'] == 'rejected' and not (requests/(rid + '.json')).exists()      # answered: pruned


@pytest.mark.parametrize('body', [{}, {'content': ''}, {'content': '   '}, {'content': 'a\x00b'}, {'content': 'x' * 65537}, {'content': 1}, {'content': TEXT, 'extra': 1}])
def test_bad_content_is_refused(app, office, body):
    install, requests, state, _ = office; install(); login(app)
    assert send(app, 'agent-office/agent/xoc-hand/save', body).status_code == 400
    assert not list(requests.glob('*.json'))


@pytest.mark.parametrize('path', ['agent-office/tool/x/save', 'agent-office/agent/X/save', 'agent-office/agent/-a/save'])
def test_bad_kind_or_name_is_refused(app, office, path):
    install, requests, state, _ = office; install(); login(app)
    assert send(app, path, {'content': TEXT}).status_code in (400, 404)
    assert not list(requests.glob('*.json'))


def test_a_state_outside_the_contract_or_a_changed_file_is_not_shown(app, office):
    install, requests, state, write_state = office; install(); login(app)
    (state/'documents/agent/xoc-operator.md').write_text(TEXT + 'changed')
    assert app.get('/core/api/agent-office/agent/xoc-operator').json() == {'error': 'agent_office_changed'}
    bad = json.loads((state/'state.json').read_text()); bad['documents'][0]['origin'] = 'elsewhere'
    (state/'state.json').write_text(json.dumps(bad))
    assert app.get('/core/api/agent-office').json() == {'error': 'agent_office_unavailable'}
    write_state(at=stamp(-300))
    assert app.get('/core/api/agent-office').json()['alive'] is False


def test_only_the_module_and_the_platform_share_the_office_volumes(checkout, issuer, tmp_path):
    import shutil
    from xocrange.errors import XocError
    from xocrange.planner import plan
    from test_entitlements import module, _grant_dir
    sign, keys = issuer
    shutil.copytree(ROOT/'components', checkout/'components', dirs_exist_ok=True)
    shutil.copytree(ROOT/'contents', checkout/'contents', dirs_exist_ok=True)
    module(checkout, 'M7', commercial=True, minimum_tier='live-fire', version='1.2.0', requires={'components': [], 'capabilities': ['agent-office']})
    compose = plan(checkout, preset='security-path', include=['M7', 'management'], entitlement_dir=_grant_dir(tmp_path, sign, keys), allow_experimental=True)['compose']
    assert {'agent-office-state:/run/xoc-agent-office', 'agent-office-requests:/run/xoc-agent-office-requests:ro'} <= set(compose['services']['m7']['volumes'])
    assert {'agent-office-state:/run/xoc-agent-office:ro', 'agent-office-requests:/run/xoc-agent-office-requests'} <= set(compose['services']['platform']['volumes'])
    others = [n for n, s in compose['services'].items() if n not in ('m7', 'platform') and any('agent-office' in str(v) for v in s.get('volumes', []))]
    assert others == []
    shutil.rmtree(checkout/'modules.d/M7')
    module(checkout, 'free-ext', requires={'components': [], 'capabilities': ['agent-office']})
    with pytest.raises(XocError) as exc:
        plan(checkout, preset='security-path', include=['free-ext', 'management'], allow_experimental=True)
    assert exc.value.code == 'capability_not_permitted'
