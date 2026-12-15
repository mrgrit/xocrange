"""ADR 0030: the resources of this Core's own practice cloud on the 6F page, and an agent module's own cloud account."""
import json
import shutil
import subprocess
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from xocrange import cloud_local, cloud_pull
from xocrange.errors import XocError

from test_platform_security import application, app, login, send
from test_cloud_local import ACCOUNT, Cloud, cloud
from conftest import checkout
from test_entitlements import issuer

ROOT = Path(__file__).resolve().parents[1]
AGENT = '480125907713'
INVENTORY = {'schema': 'xoc.cloud-inventory/0.1.0', 'account_id': ACCOUNT, 'regions': {'ap-northeast-2': {
    'vpcs': [{'id': 'vpc-0a1', 'name': 'web-vpc', 'cidr': '10.40.0.0/16', 'default': False, 'state': 'available'}],
    'subnets': [{'id': 'subnet-0b2', 'name': None, 'vpc': 'vpc-0a1', 'cidr': '10.40.1.0/24', 'zone': 'ap-northeast-2a', 'public_ip_on_launch': False}],
    'instances': [], 'load_balancers': [], 'databases': [],
    'security_groups': [{'id': 'sg-0c3', 'name': 'web', 'vpc': 'vpc-0a1',
                         'inbound': [{'protocol': 'tcp', 'from_port': 22, 'to_port': 22, 'source': '0.0.0.0/0', 'extra': 'dropped'}]}]}},
    'buckets': [{'name': 'logs-a', 'region': 'ap-northeast-2', 'created': '2026-12-15T01:00:00Z', 'public_access_blocked': True,
                 'public_policy': False, 'versioning': None, 'Policy': '{"never": "shown"}'}]}


def document(now, **more):
    learner = {'role': 'learner', 'module': None, 'account_id': ACCOUNT, 'user_name': 'admin', 'state': 'ready',
               'regions': INVENTORY['regions'], 'buckets': INVENTORY['buckets']}
    agent = {'role': 'agent', 'module': 'm7-operator', 'account_id': AGENT, 'user_name': 'admin', 'state': 'ready',
             'regions': {'us-east-1': {'vpcs': [{'id': 'vpc-0ag', 'cidr': '10.9.0.0/16', 'secret_access_key': 'never-shown'}]}}, 'buckets': []}
    return {'schema_version': 'xoc.cloud-resources/0.1.0', 'observed_at': now.isoformat(), 'accounts': [learner, agent], **more}


def test_the_observer_reads_the_learner_and_agent_accounts(cloud):
    asked = []

    def fetch(account):
        asked.append(account)
        if account == AGENT:
            raise XocError('cloud_unreachable', 'down')
        return INVENTORY
    agents = [{'module': 'm7-operator', 'account_id': AGENT, 'user_name': 'admin'}]
    value = cloud_pull.resources(local=cloud_local.settings(), fetch=fetch, agents=agents)
    assert asked == [ACCOUNT, AGENT] and value['schema_version'] == 'xoc.cloud-resources/0.1.0'
    learner, agent = value['accounts']
    assert (learner['role'], learner['state'], learner['regions']) == ('learner', 'ready', INVENTORY['regions'])
    assert (agent['role'], agent['module'], agent['state']) == ('agent', 'm7-operator', 'unreachable')
    # A reply for another account is refused, not shown under this one.
    value = cloud_pull.resources(local=cloud_local.settings(), fetch=lambda a: dict(INVENTORY, account_id=AGENT), agents=[])
    assert value['accounts'][0]['state'] == 'refused' and 'regions' not in value['accounts'][0]
    # No cloud on this machine: nothing is published.
    target, published = cloud.folder.parent / 'resources.json', []
    assert cloud_pull.refresh_resources(target, published.append, fetch=lambda a: INVENTORY, agents=[]) == 'ready' and len(published) == 1
    target.write_text('{}')
    shutil.rmtree(cloud.folder)
    assert cloud_pull.refresh_resources(target, published.append) == 'absent' and not target.exists() and len(published) == 1


def test_inventory_is_asked_on_the_loopback_with_the_token(cloud):
    with pytest.raises(XocError):
        cloud_local.fetch_inventory(cloud_local.settings(), '../accounts')
    with pytest.raises(XocError) as exc:
        cloud_local.fetch_inventory(cloud_local.settings(), ACCOUNT)
    assert exc.value.code == 'cloud_feed_refused' and cloud.asked[-1] == f'/_xoc/accounts/{ACCOUNT}/inventory'


def test_an_agent_module_gets_one_cloud_account_kept_across_updates(cloud, tmp_path):
    state, calls = tmp_path / 'state', []
    (state / 'issued').mkdir(parents=True)

    def as_cloud(*argv):
        calls.append(argv)
        Path(argv[-1]).write_text(json.dumps({'account_id': AGENT, 'user_name': 'admin', 'access_key_id': 'AKIAEXAMPLE',
                                              'secret_access_key': 'secret-for-tests', 'console_password': 'pw'}))
        return subprocess.CompletedProcess(argv, 0, '', '')
    keys, local = cloud_local.agent_account('m7-operator', as_cloud=as_cloud, state=state)
    assert calls == [('account', 'create', 'agent-m7-operator', '--out', str(state / 'issued/agent-m7-operator.json'))]
    assert keys['secret_access_key'] == 'secret-for-tests' and local['account_id'] == ACCOUNT
    assert cloud_local.agent_accounts() == [{'module': 'm7-operator', 'account_id': AGENT, 'user_name': 'admin'}]
    shown = (cloud.folder / 'agents.json').read_text()
    assert 'secret' not in shown and 'AKIA' not in shown and oct((cloud.folder / 'agents.json').stat().st_mode & 0o777) == '0o644'
    cloud_local.agent_account('m7-operator', as_cloud=as_cloud, state=state)
    assert len(calls) == 1                                         # made once
    with pytest.raises(XocError):
        cloud_local.agent_account('../x', as_cloud=as_cloud, state=state)
    (cloud.folder / 'local.json').unlink()
    assert cloud_local.agent_account('m7-operator', as_cloud=as_cloud, state=state) is None       # no cloud here


def test_only_a_commercial_module_mounts_its_cloud_account(checkout, tmp_path):
    from test_entitlements import module
    from xocrange.planner import plan
    from xocrange.platform_setup import module_cloud_accounts
    shutil.copytree(ROOT/'components', checkout/'components', dirs_exist_ok=True)
    shutil.copytree(ROOT/'contents', checkout/'contents', dirs_exist_ok=True)
    module(checkout, 'free-ext', requires={'components': [], 'capabilities': ['practice-cloud-account']})
    with pytest.raises(XocError) as exc:
        plan(checkout, preset='security-path', include=['free-ext'], allow_experimental=True)
    assert exc.value.code == 'capability_not_permitted'
    planned = {'compose': {'services': {
        'm7-operator': {'user': '65531:65531', 'volumes': ['cloud-account-m7-operator:/run/xoc-cloud-account:ro']},
        'web': {'volumes': ['cloud-account-m7-operator:/run/xoc-cloud-account']}}}}             # not read-only: not an account mount
    assert module_cloud_accounts(planned) == [{'module': 'm7-operator', 'volume': 'cloud-account-m7-operator', 'uid': 65531, 'gid': 65531}]


def test_commercial_module_plan_mounts_the_cloud_account(checkout, issuer, tmp_path):
    from test_entitlements import module, _grant_dir
    from xocrange.planner import plan
    sign, keys = issuer
    shutil.copytree(ROOT/'components', checkout/'components', dirs_exist_ok=True)
    shutil.copytree(ROOT/'contents', checkout/'contents', dirs_exist_ok=True)
    module(checkout, 'M7', commercial=True, minimum_tier='live-fire', version='1.2.0', requires={'components': [], 'capabilities': ['practice-cloud-account']})
    compose = plan(checkout, preset='security-path', include=['M7'], entitlement_dir=_grant_dir(tmp_path, sign, keys), allow_experimental=True)['compose']
    assert 'cloud-account-M7:/run/xoc-cloud-account:ro' in compose['services']['m7']['volumes']
    assert [n for n, s in compose['services'].items() if any('cloud-account' in str(v) for v in s.get('volumes', []))] == ['m7']


def test_the_page_shows_the_learner_account_and_admins_watch_agent_accounts(app, tmp_path, monkeypatch):
    from django.conf import settings
    from control.agents import sync_module_accounts
    path = tmp_path / 'cloud-resources.json'
    monkeypatch.setattr(settings, 'CLOUD_RESOURCES_FILE', str(path), raising=False)
    now = datetime.now(timezone.utc)
    assert app.get('/core/api/cloud/resources').status_code == 401
    login(app, 'viewer')
    assert app.get('/core/api/cloud/resources').status_code == 404                                # no cloud on this machine
    path.write_text(json.dumps(document(now)))
    shown = app.get('/core/api/cloud/resources').json()
    assert shown['fresh'] is True and [a['role'] for a in shown['accounts']] == ['learner']        # a person: the learner account only
    learner = shown['accounts'][0]
    group = learner['regions']['ap-northeast-2']['security_groups'][0]
    assert group['inbound'] == [{'protocol': 'tcp', 'from_port': 22, 'to_port': 22, 'source': '0.0.0.0/0'}]
    assert learner['buckets'][0]['name'] == 'logs-a' and 'never' not in json.dumps(shown) and learner['read_only'] is False
    app.post('/core/api/logout', content_type='application/json')
    from django.test import Client
    admin = Client(); login(admin)
    shown = admin.get('/core/api/cloud/resources').json()
    assert [(a['role'], a['read_only']) for a in shown['accounts']] == [('learner', False), ('agent', True)]
    assert shown['accounts'][1]['regions']['us-east-1']['vpcs'] == [{'id': 'vpc-0ag', 'name': None, 'cidr': '10.9.0.0/16', 'default': None, 'state': None}]
    assert 'never-shown' not in json.dumps(shown)
    # The agent's own Core account sees its module's cloud account, not the learner's.
    agent = {'module': 'm7-operator', 'username': 'agent-m7-operator', 'role': 'viewer', 'password': 'module-secret-for-tests-0123456789'}
    sync_module_accounts([agent])
    client = Client()
    assert send(client, 'login', {'username': agent['username'], 'password': agent['password']}).status_code == 200
    assert [(a['role'], a['account_id'], a['read_only']) for a in client.get('/core/api/cloud/resources').json()['accounts']] == [('agent', AGENT, False)]
    # An old document is marked; a broken one is absent.
    path.write_text(json.dumps(document(now - timedelta(minutes=5))))
    assert admin.get('/core/api/cloud/resources').json()['fresh'] is False
    for broken in ('{', json.dumps(document(now, schema_version='other')), json.dumps(document(now, accounts='x'))):
        path.write_text(broken)
        assert admin.get('/core/api/cloud/resources').status_code == 404


def test_the_page_draws_resources_with_an_account_picker():
    script = (ROOT / 'components/platform/control/app.js').read_text()
    assert "api('cloud/resources')" in script and 'select class="xc-cloud-account"' in script and 'id="cloud-resources"' in script
    assert 'innerHTML=head' in script and "esc(String(x))" in script        # values go through esc()
    observer = (ROOT / 'scripts/observe-registry.py').read_text()
    assert "refresh_resources(output/'cloud-resources.json'" in observer
