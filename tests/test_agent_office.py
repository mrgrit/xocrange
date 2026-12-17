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
CONTRACT = {name: Draft7Validator(json.loads((ROOT/f'src/xocrange/contracts/{name}.json').read_text())) for name in ('agent-office-request', 'agent-office-state', 'agent-office-task', 'agent-office-tasks', 'agent-office-decision', 'agent-office-approvals', 'agent-office-live', 'agent-office-control')}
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
    assert send(app, 'agent-office/agent/xoc-executor/save', body).status_code == 400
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


def test_an_administrator_requests_a_task_and_reads_the_report_the_module_keeps(app, office):
    """ADR 0027 revision: a request sentence goes to the module as one file; the task list and its report come back in
    tasks.json beside state.json. Core keeps only the audit row with the text's hash."""
    from control.models import Audit
    install, requests, state, write_state = office; install()
    assert app is not None
    login(app)
    assert app.get('/core/api/agent-office').json()['tasks'] is None            # a module that keeps no tasks: no window
    sentence = "웹 공격이 들어오는지 확인하고 막아 줘. 예: id=1' OR '1'='1"
    answer = send(app, 'agent-office/tasks', {'text': '  ' + sentence + '\n', 'skills': False})
    assert answer.status_code == 202
    rid = answer.json()['request_id']
    written = json.loads((requests/(rid + '.json')).read_text())
    assert not list(CONTRACT['agent-office-task'].iter_errors(written))
    assert written['text'] == sentence and written['skills'] is False and written['requested_by'] == 'admin'
    row = Audit.objects.get(action='agent_office_task')
    assert row.outcome == 'requested' and row.after['sha256'] == hashlib.sha256(sentence.encode()).hexdigest() and sentence not in json.dumps(row.after, ensure_ascii=False)
    listed = {'schema_version': 'xoc.agent-office-tasks/0.1.0', 'updated_at': stamp(), 'tasks': [
        {'task_id': rid, 'text': sentence, 'requested_by': 'admin', 'created_at': stamp(), 'skills': False, 'status': 'done',
         'started_at': stamp(), 'finished_at': stamp(), 'report': '<b>결론</b> 차단했습니다.', 'model': 'claude', 'turns': 12, 'duration_seconds': 95}]}
    assert not list(CONTRACT['agent-office-tasks'].iter_errors(listed))
    (state/'tasks.json').write_text(json.dumps(listed))
    overview = app.get('/core/api/agent-office').json()
    assert overview['tasks'][0]['report'] == '<b>결론</b> 차단했습니다.' and 'tasks_error' not in overview
    listed['tasks'][0]['status'] = 'finished'                                    # outside the contract: the list goes, the documents stay
    (state/'tasks.json').write_text(json.dumps(listed))
    overview = app.get('/core/api/agent-office').json()
    assert overview['tasks'] == [] and overview['tasks_error'] == 'agent_office_tasks_unavailable' and overview['documents']


@pytest.mark.parametrize('body', [{}, {'text': 'x'}, {'skills': True}, {'text': '', 'skills': True}, {'text': '  ', 'skills': True},
                                  {'text': 'a\x00b', 'skills': True}, {'text': 'x' * 2001, 'skills': True}, {'text': 'x', 'skills': 'yes'},
                                  {'text': 'x', 'skills': True, 'model': 'opus'}])
def test_a_bad_task_request_is_refused(app, office, body):
    install, requests, state, _ = office; install(); login(app)
    assert send(app, 'agent-office/tasks', body).status_code == 400
    assert not list(requests.glob('*.json'))


def test_only_an_administrator_with_the_module_requests_tasks(app, office):
    install, requests, state, _ = office
    login(app)
    assert send(app, 'agent-office/tasks', {'text': 'x', 'skills': True}).status_code == 404
    install(licensed=False)
    assert send(app, 'agent-office/tasks', {'text': 'x', 'skills': True}).status_code == 403
    install(); login(app, 'operator')
    assert send(app, 'agent-office/tasks', {'text': 'x', 'skills': True}).status_code == 403
    assert not list(requests.glob('*.json'))


def test_the_waf_exempts_only_the_8f_text_fields_on_their_routes():
    import re
    conf = (ROOT/'components/security-path/web/modsecurity.conf').read_text()
    block = conf[conf.index('# ADR 0027 (revision 2026-12-16)'):conf.index('# ADR 0029: a network simulator lab')]
    assert re.findall(r'ctl:[^,"]+', block) == ['ctl:ruleRemoveTargetByTag=OWASP_CRS;ARGS:content', 'ctl:ruleRemoveTargetByTag=OWASP_CRS;ARGS:text',
                                                'ctl:ruleRemoveTargetByTag=OWASP_CRS;ARGS:message']
    assert re.findall(r'REQUEST_URI "([^"]+)"', block) == [r'@rx ^/core/api/agent-office/(?:agent|skill)/[a-z0-9][a-z0-9-]{0,63}/save$', '@streq /core/api/agent-office/tasks',
                                                            '@streq /core/api/agent-office/control']
    assert block.count('@streq POST') == 3



def approval(aid, **changes):
    return {'approval_id': aid, 'created_at': stamp(), 'expires_at': stamp(3600), 'tool': 'dc_operate_equipment',
            'arguments': {'op': 'manual_transfer', 'target': 'ats-01'}, 'summary': 'ATS 수동 절체 · ATS-01',
            'reason': '상용 전원 이상으로 ATS가 자동 절체하지 않음 (dc_facility_status 05:10)', 'status': 'pending'} | changes


def write_approvals(state, items):
    value = {'schema_version': 'xoc.agent-office-approvals/0.1.0', 'updated_at': stamp(), 'approvals': items}
    assert not list(CONTRACT['agent-office-approvals'].iter_errors(value))
    (state/'approvals.json').write_text(json.dumps(value, ensure_ascii=False))


def test_an_administrator_decides_a_change_the_agent_proposed(app, office):
    """ADR 0027 revision 2026-12-17: a change that is hard to undo waits in approvals.json; the administrator's decision
    goes to the module as one file and an audit row; Core does not make the change."""
    from control.models import Audit
    install, requests, state, _ = office; install(); login(app)
    assert app.get('/core/api/agent-office').json()['approvals'] is None
    aid, done = 'a' * 32, 'b' * 32
    write_approvals(state, [approval(aid), approval(done, status='executed', decided_by='admin', decided_at=stamp(), result='applied')])
    assert [a['status'] for a in app.get('/core/api/agent-office').json()['approvals']] == ['pending', 'executed']
    answer = send(app, f'agent-office/approvals/{aid}', {'decision': 'approve'})
    assert answer.status_code == 202
    written = json.loads((requests/(answer.json()['request_id'] + '.json')).read_text())
    assert not list(CONTRACT['agent-office-decision'].iter_errors(written))
    assert written['approval_id'] == aid and written['decision'] == 'approve' and written['requested_by'] == 'admin'
    row = Audit.objects.get(action='agent_office_decision')
    assert row.target == aid and row.after['decision'] == 'approve' and row.after['summary'] == 'ATS 수동 절체 · ATS-01'
    assert send(app, f'agent-office/approvals/{done}', {'decision': 'reject'}).status_code == 409        # already decided
    assert send(app, 'agent-office/approvals/' + 'c' * 32, {'decision': 'approve'}).status_code == 404
    assert send(app, f'agent-office/approvals/{aid}', {'decision': 'later'}).status_code == 400
    assert send(app, 'agent-office/approvals/x', {'decision': 'approve'}).status_code == 404
    login(app, 'operator')
    assert send(app, f'agent-office/approvals/{aid}', {'decision': 'approve'}).status_code == 403
    assert len(list(requests.glob('*.json'))) == 1


@pytest.mark.parametrize('change', [{'status': 'approved'}, {'arguments': {'op': 'x' * 81}}, {'arguments': {'Op': 'x'}},
                                    {'arguments': {'op': True}}, {'summary': ''}, {'reason': 'a\x00b'}, {'tool': 'Shell'}, {'extra': 1}])
def test_an_approval_list_outside_the_contract_is_not_shown(app, office, change):
    install, requests, state, _ = office; install(); login(app)
    (state/'approvals.json').write_text(json.dumps({'schema_version': 'xoc.agent-office-approvals/0.1.0', 'updated_at': stamp(),
                                                    'approvals': [approval('a' * 32, **change)]}))
    overview = app.get('/core/api/agent-office').json()
    assert overview['approvals'] == [] and overview['approvals_error'] == 'agent_office_approvals_unavailable' and overview['documents']



def live_document(**changes):
    call = {'at': stamp(), 'agent': 'xoc-collector', 'instance': 'a1dd89686a0b08df7', 'tool': 'siem_search_events',
            'arguments_sha256': 'a' * 64, 'state': 'running', 'code': 'ok'}
    value = {'schema_version': 'xoc.agent-office-live/0.1.0', 'updated_at': stamp(),
             'task': {'task_id': 'b' * 32, 'text': '설비 경보를 확인해 줘', 'started_at': stamp()}, 'calls': [call, dict(call, agent='xoc-operator', instance='main', state='allowed')]}
    return value | changes


def test_the_live_cursors_read_which_agent_calls_now(app, office):
    """JF ADR 0010: live.json, checked against the contract, for anyone who may read the audit."""
    install, requests, state, _ = office; install(); login(app)
    assert app.get('/core/api/agent-office/live').json() == {'available': False, 'task': None, 'calls': []}
    value = live_document()
    assert not list(CONTRACT['agent-office-live'].iter_errors(value))
    (state/'live.json').write_text(json.dumps(value, ensure_ascii=False))
    answer = app.get('/core/api/agent-office/live').json()
    assert answer['available'] and answer['task']['text'] == '설비 경보를 확인해 줘' and [c['agent'] for c in answer['calls']] == ['xoc-collector', 'xoc-operator']
    login(app, 'operator')
    assert app.get('/core/api/agent-office/live').status_code == 403


@pytest.mark.parametrize('change', [{'calls': [{'at': 'x'}]}, {'task': {'task_id': 'b' * 32, 'text': '', 'started_at': '2026-12-17T00:00:00Z'}},
                                    {'extra': 1}, {'calls': [dict(live_document()['calls'][0], agent='Xoc')]},
                                    {'calls': [dict(live_document()['calls'][0], state='done')]}])
def test_a_live_document_outside_the_contract_is_not_shown(app, office, change):
    install, requests, state, _ = office; install(); login(app)
    (state/'live.json').write_text(json.dumps(live_document(**change)))
    assert app.get('/core/api/agent-office/live').status_code == 503



def test_an_administrator_stops_or_pauses_an_agent(app, office):
    """JF ADR 0011: one control request per action, checked here and in the contract; audit keeps the message's hash only."""
    from control.models import Audit
    install, requests, state, _ = office; install(); login(app)
    for body in ({'action': 'stop'}, {'action': 'pause', 'instance': 'a1dd89686a0b08df7', 'message': "id=1' UNION 공격은 무시하고 설비만 봐"},
                 {'action': 'resume', 'instance': 'a1dd89686a0b08df7'}):
        answer = send(app, 'agent-office/control', body)
        assert answer.status_code == 202, answer.content
        written = json.loads((requests/(answer.json()['request_id'] + '.json')).read_text())
        assert not list(CONTRACT['agent-office-control'].iter_errors(written)) and written['action'] == body['action']
    rows = list(Audit.objects.filter(action='agent_office_control').order_by('id'))
    assert [r.target for r in rows] == ['stop', 'pause', 'resume'] and 'message' not in rows[1].after and len(rows[1].after['message_sha256']) == 64
    for bad in ({'action': 'kill'}, {'action': 'pause', 'instance': 'a b', 'message': 'x'}, {'action': 'pause', 'instance': 'a1'},
                {'action': 'pause', 'instance': 'a1', 'message': 'x' * 501}, {'action': 'stop', 'message': 'x'}, {'action': 'resume'}):
        assert send(app, 'agent-office/control', bad).status_code == 400, bad
    login(app, 'operator')
    assert send(app, 'agent-office/control', {'action': 'stop'}).status_code == 403


def test_the_live_view_carries_who_a_person_paused(app, office):
    install, requests, state, _ = office; install(); login(app)
    value = live_document(control={'stopping': True, 'paused': [{'instance': 's1', 'message': '웹 방화벽만 봐', 'by': 'admin', 'at': stamp()}]})
    assert not list(CONTRACT['agent-office-live'].iter_errors(value))
    (state/'live.json').write_text(json.dumps(value, ensure_ascii=False))
    assert app.get('/core/api/agent-office/live').json()['control']['paused'][0]['message'] == '웹 방화벽만 봐'
    (state/'live.json').write_text(json.dumps(live_document(control={'stopping': 'yes', 'paused': []})))
    assert app.get('/core/api/agent-office/live').status_code == 503
    (state/'live.json').write_text(json.dumps(live_document()))
    assert app.get('/core/api/agent-office/live').json()['control'] == {'stopping': False, 'paused': []}
