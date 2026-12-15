"""ADR 0028: a commercial module's own agent account on the Core."""
from pathlib import Path

import pytest

from test_platform_security import application, app, login, send
from test_entitlements import issuer, IDENTITY
from test_registry import registry_files
from conftest import checkout

ROOT = Path(__file__).resolve().parents[1]
ACCOUNT = {'module': 'm7-operator', 'username': 'agent-m7-operator', 'role': 'viewer', 'password': 'module-secret-for-tests-0123456789'}


def test_the_platform_creates_the_agent_account_and_keeps_it_as_installed(app):
    from django.contrib.auth.models import User
    from django.test import Client
    from control.agents import sync_module_accounts
    from control.models import Profile
    assert sync_module_accounts([ACCOUNT]) == []
    profile = Profile.objects.get(user__username='agent-m7-operator')
    assert (profile.role, profile.agent_module, profile.must_change_password) == ('viewer', 'm7-operator', False)
    agent = Client()
    response = send(agent, 'login', {'username': ACCOUNT['username'], 'password': ACCOUNT['password']})
    assert response.status_code == 200
    session = agent.get('/core/api/session').json()
    assert (session['role'], session['agent_module'], session['must_change_password']) == ('viewer', 'm7-operator', False)
    # someone changed it by other means: the next start puts it back
    profile.role = 'admin'; profile.save()
    user = profile.user; user.set_password('other-password-0123456789'); user.save()
    sync_module_accounts([ACCOUNT])
    profile.refresh_from_db()
    assert profile.role == 'viewer' and User.objects.get(username='agent-m7-operator').check_password(ACCOUNT['password'])
    # the module was removed: its account no longer signs in
    sync_module_accounts([])
    assert not User.objects.get(username='agent-m7-operator').is_active


def test_a_person_with_that_name_is_never_taken_over(app):
    from django.contrib.auth.models import User
    from control.agents import sync_module_accounts
    from control.models import Profile
    person = User.objects.create_user('agent-m7-operator', password='Initial-Test-Password-987!')
    Profile.objects.create(user=person, role='admin', must_change_password=False)
    assert sync_module_accounts([ACCOUNT]) == ['agent-m7-operator']
    profile = Profile.objects.get(user=person)
    assert (profile.role, profile.agent_module) == ('admin', '') and person.check_password('Initial-Test-Password-987!')
    sync_module_accounts([])
    assert User.objects.get(username='agent-m7-operator').is_active


def test_an_administrator_may_only_switch_an_agent_account_off_and_on(app):
    from django.contrib.auth.models import User
    from control.agents import sync_module_accounts
    sync_module_accounts([ACCOUNT])
    login(app)
    listed = {u['user__username']: u for u in app.get('/core/api/users').json()['users']}
    assert listed['agent-m7-operator']['agent_module'] == 'm7-operator' and listed['admin']['agent_module'] == ''
    for body in ({'role': 'admin', 'active': True}, {'role': 'viewer', 'active': True, 'password': 'Strong-Test-Password-987!'}):
        response = send(app, 'users', {'username': 'agent-m7-operator', **body})
        assert response.status_code == 409 and response.json()['error'] == 'agent_account'
    assert send(app, 'users', {'username': 'agent-m7-operator', 'role': 'viewer', 'active': False}).status_code == 200
    assert not User.objects.get(username='agent-m7-operator').is_active
    sync_module_accounts([ACCOUNT])                       # a restart keeps the administrator's choice
    assert not User.objects.get(username='agent-m7-operator').is_active


def test_only_the_module_mounts_its_account(checkout, issuer, tmp_path):
    import shutil
    from xocrange.errors import XocError
    from xocrange.planner import plan
    from xocrange.platform_setup import module_accounts
    from test_entitlements import module, _grant_dir
    sign, keys = issuer
    shutil.copytree(ROOT/'components', checkout/'components', dirs_exist_ok=True)
    shutil.copytree(ROOT/'contents', checkout/'contents', dirs_exist_ok=True)
    module(checkout, 'M7', commercial=True, minimum_tier='live-fire', version='1.2.0', requires={'components': [], 'capabilities': ['core-account-viewer']})
    grants = _grant_dir(tmp_path, sign, keys)
    with pytest.raises(XocError) as exc:
        plan(checkout, preset='security-path', include=['M7'], entitlement_dir=grants, allow_experimental=True)
    assert exc.value.code == 'missing_capability'
    compose = plan(checkout, preset='security-path', include=['M7', 'management'], entitlement_dir=grants, allow_experimental=True)['compose']
    mount = 'core-account-M7-viewer:/run/xoc-core-account:ro'
    assert mount in compose['services']['m7']['volumes']
    assert [n for n, s in compose['services'].items() if any('core-account' in str(v) for v in s.get('volumes', []))] == ['m7']
    shutil.rmtree(checkout/'modules.d/M7')
    module(checkout, 'free-ext', requires={'components': [], 'capabilities': ['core-account-operator']})
    with pytest.raises(XocError) as exc:
        plan(checkout, preset='security-path', include=['free-ext', 'management'], allow_experimental=True)
    assert exc.value.code == 'capability_not_permitted'
    planned = {'compose': {'services': {
        'm7-operator': {'user': '65531:65531', 'volumes': ['core-account-m7-operator-viewer:/run/xoc-core-account:ro']},
        'm7-toolserver': {'user': '65531:65531', 'volumes': ['core-account-m7-operator-viewer:/run/xoc-core-account:ro']},
        'web': {'volumes': ['core-account-m7-operator-viewer:/run/xoc-core-account']}}}}       # not read-only: not an account mount
    assert module_accounts(planned) == [{'module': 'm7-operator', 'role': 'viewer', 'username': 'agent-m7-operator',
                                         'volume': 'core-account-m7-operator-viewer', 'uid': 65531, 'gid': 65531}]
