"""ADR 0029: network simulator labs kept on the Core for their owner; administrators watch agent accounts' labs."""
import json

import pytest

from test_platform_security import application, app, login, send

DOC = {'format': 'xoc-netsim', 'version': 1, 'meta': {'name': 'R1-R2', 'notes': ''},
       'devices': [{'id': 'R1', 'type': 'router', 'x': 100, 'y': 100, 'config': 'hostname R1\n'}], 'links': []}


def agent_account():
    from django.contrib.auth.models import User
    from django.test import Client
    from control.agents import sync_module_accounts
    sync_module_accounts([{'module': 'm7-operator', 'username': 'agent-m7-operator', 'role': 'viewer', 'password': 'agent-secret-for-tests-0123456789'}])
    client = Client()
    assert send(client, 'login', {'username': 'agent-m7-operator', 'password': 'agent-secret-for-tests-0123456789'}).status_code == 200
    return client


def test_an_owner_keeps_saves_and_deletes_labs_with_revisions(app):
    from control.models import Audit
    login(app, 'viewer')
    made = send(app, 'netsim/labs', {'title': 'R1-R2', 'document': json.dumps(DOC), 'source': 'nb-01b-static-routing'})
    assert made.status_code == 201
    lab = made.json()
    assert lab['revision'] == 1 and lab['owner'] == 'viewer' and lab['read_only'] is False and lab['source'] == 'nb-01b-static-routing'
    changed = {**DOC, 'devices': DOC['devices'] + [{'id': 'R2', 'type': 'router', 'x': 300, 'y': 100, 'config': 'hostname R2\n'}]}
    saved = send(app, f"netsim/labs/{lab['id']}/save", {'document': json.dumps(changed), 'revision': 1, 'title': '두 라우터'})
    assert saved.status_code == 200 and saved.json()['revision'] == 2
    stale = send(app, f"netsim/labs/{lab['id']}/save", {'document': json.dumps(DOC), 'revision': 1})
    assert stale.status_code == 409 and stale.json() == {'error': 'stale_revision', 'revision': 2}
    got = app.get(f"/core/api/netsim/labs/{lab['id']}").json()
    assert got['title'] == '두 라우터' and [d['id'] for d in got['document']['devices']] == ['R1', 'R2']
    assert [x['id'] for x in app.get('/core/api/netsim/labs').json()['labs']] == [lab['id']]
    assert send(app, f"netsim/labs/{lab['id']}/delete", {}).status_code == 200
    assert app.get(f"/core/api/netsim/labs/{lab['id']}").status_code == 404
    assert list(Audit.objects.filter(action__startswith='netsim_lab_').values_list('action', flat=True).order_by('id')) == ['netsim_lab_create', 'netsim_lab_delete']


@pytest.mark.parametrize('body', [
    {'title': 'x', 'document': json.dumps({**DOC, 'format': 'other'})},
    {'title': 'x', 'document': DOC},
    {'title': 'x', 'document': '{not json'},
    {'title': 'x', 'document': json.dumps({**DOC, 'devices': 'R1'})},
    {'title': 'x', 'document': json.dumps({**DOC, 'version': '1'})},
    {'title': 'x', 'document': json.dumps({**DOC, 'devices': [{'id': 'R'}] * 201})},
    {'title': '', 'document': json.dumps(DOC)},
    {'title': 'a\nb', 'document': json.dumps(DOC)},
    {'title': 'x', 'document': json.dumps(DOC), 'source': '../etc'},
    {'title': 'x', 'document': json.dumps(DOC), 'owner': 'admin'},
])
def test_what_is_not_a_lab_is_refused(app, body):
    login(app, 'viewer')
    assert send(app, 'netsim/labs', body).status_code == 400


def test_a_large_lab_fits_and_a_too_large_one_does_not(app):
    login(app, 'viewer')
    big = {**DOC, 'devices': [{'id': f'R{i}', 'type': 'router', 'x': i, 'y': i, 'config': 'x' * 2000} for i in range(150)]}   # ~320 KB
    assert send(app, 'netsim/labs', {'title': 'big', 'document': json.dumps(big)}).status_code == 201
    huge = {**DOC, 'devices': [{'id': f'R{i}', 'type': 'router', 'x': i, 'y': i, 'config': 'x' * 4000} for i in range(150)]}  # ~620 KB
    assert send(app, 'netsim/labs', {'title': 'huge', 'document': json.dumps(huge)}).status_code in (400, 413)


def test_others_cannot_see_a_persons_lab_and_administrators_watch_agent_labs_read_only(app):
    from django.test import Client
    login(app, 'viewer')
    mine = send(app, 'netsim/labs', {'title': 'mine', 'document': json.dumps(DOC)}).json()
    agent = agent_account()
    theirs = send(agent, 'netsim/labs', {'title': 'agent lab', 'document': json.dumps(DOC)}).json()
    assert theirs['agent_module'] == 'm7-operator'
    admin = Client(); login(admin, 'admin')
    listed = admin.get('/core/api/netsim/labs').json()
    assert listed['labs'] == [] and [x['id'] for x in listed['watch']] == [theirs['id']] and listed['watch'][0]['read_only'] is True
    assert admin.get(f"/core/api/netsim/labs/{mine['id']}").status_code == 404           # a person's lab stays theirs
    watched = admin.get(f"/core/api/netsim/labs/{theirs['id']}").json()
    assert watched['read_only'] is True and watched['owner'] == 'agent-m7-operator'
    assert send(admin, f"netsim/labs/{theirs['id']}/save", {'document': json.dumps(DOC), 'revision': 1}).status_code == 404
    assert send(admin, f"netsim/labs/{theirs['id']}/delete", {}).status_code == 404
    operator = Client(); login(operator, 'operator')
    assert operator.get('/core/api/netsim/labs').json() == {'labs': [], 'watch': []}
    assert operator.get(f"/core/api/netsim/labs/{theirs['id']}").status_code == 404
    assert agent.get(f"/core/api/netsim/labs/{mine['id']}").status_code == 404
    assert send(agent, f"netsim/labs/{theirs['id']}/save", {'document': json.dumps(DOC), 'revision': 1}).json()['revision'] == 2


def test_an_account_keeps_at_most_fifty_labs(app):
    login(app, 'viewer')
    for i in range(50):
        assert send(app, 'netsim/labs', {'title': f'lab {i}', 'document': json.dumps(DOC)}).status_code == 201
    response = send(app, 'netsim/labs', {'title': 'one more', 'document': json.dumps(DOC)})
    assert response.status_code == 409 and response.json()['error'] == 'too_many_labs'


def test_without_signing_in_nothing_is_kept(app):
    assert app.get('/core/api/netsim/labs').status_code == 401
    assert send(app, 'netsim/labs', {'title': 'x', 'document': json.dumps(DOC)}).status_code == 401



def test_the_waf_exempts_only_the_lab_document_field_on_the_lab_routes():
    """ADR 0029: the document is one JSON string field; only that field leaves CRS, only on the two lab save routes."""
    import re
    from pathlib import Path
    conf = (Path(__file__).resolve().parents[1] / 'components/security-path/web/modsecurity.conf').read_text()
    block = conf[conf.index('# ADR 0029:'):conf.index('# Opaque image bytes are decoded')]
    assert re.findall(r'ctl:[^,"]+', block) == ['ctl:ruleRemoveTargetByTag=OWASP_CRS;ARGS:document']
    assert re.findall(r'REQUEST_URI "([^"]+)"', block) == [r'@rx ^/core/api/netsim/labs(?:/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}/save)?$']
    ids = re.findall(r'id:(\d+)', conf)
    assert len(ids) == len(set(ids))


def test_the_screens_name_a_lab_in_the_hash_because_the_ingress_refuses_a_query_on_core_paths():
    from pathlib import Path
    root = Path(__file__).resolve().parents[1]
    boot = (root / 'components/platform/netsim/core/boot.js').read_text()
    app = (root / 'components/platform/control/app.js').read_text()
    assert 'location.search' not in boot and "new URLSearchParams(location.hash.slice(1))" in boot
    assert "`#${kind}=${id}`" in app and "`?${kind}=${id}`" not in app
    assert "deny deny_status 400 if {{ path_beg /core/ }} {{ query -m found }}" in (root / 'src/xocrange/ui_setup.py').read_text()
