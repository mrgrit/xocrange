"""ADR 0025: a licensed module's screen layer and the agent tool calls the page may show."""
import hashlib
import json
import sqlite3
import pytest

from xocrange.agent_activity import recent
from xocrange.errors import XocError
from test_platform_security import application, app, login
from test_entitlements import issuer, IDENTITY
from test_registry import registry_files, planned, ROOT


def licensed(app, registry_files, issuer, tmp_path, monkeypatch, body=b'window.layer=1;\n'):
    from django.conf import settings
    data, files, _ = registry_files
    sign, keys = issuer
    directory = tmp_path/'license'; (directory/'trust').mkdir(parents=True)
    (directory/'identity.json').write_text(json.dumps(IDENTITY))
    (directory/'trust/ephemeral-test.pem').write_text(keys['ephemeral-test'])
    token = directory/'license.json'; token.write_text(json.dumps(sign()))
    monkeypatch.setattr(settings, 'ENTITLEMENT_DIR', str(directory), raising=False)
    layers = tmp_path/'layers'; layers.mkdir()
    (layers/'M7.js').write_bytes(body)
    monkeypatch.setattr(settings, 'LAYER_DIR', str(layers), raising=False)
    data['components'].append({'id': 'M7', 'title': 'Paid fixture', 'version': '1.2.0', 'commercial': True, 'minimum_tier': 'live-fire'})
    data['layers'] = [{'component_id': 'M7', 'sha256': hashlib.sha256(body).hexdigest()}]
    files['REGISTRY_FILE'].write_text(json.dumps(data))
    return data, files, token, sign, layers


def test_layer_served_only_to_admins_while_licensed_and_unchanged(app, registry_files, issuer, tmp_path, monkeypatch):
    data, files, token, sign, layers = licensed(app, registry_files, issuer, tmp_path, monkeypatch)
    assert app.get('/core/layer/M7.js').status_code == 401
    login(app, 'viewer')
    assert app.get('/core/api/session').json()['layers'] == []
    assert app.get('/core/layer/M7.js').status_code == 403
    login(app)
    assert app.get('/core/api/session').json()['layers'] == ['M7']
    response = app.get('/core/layer/M7.js')
    assert response.status_code == 200 and response['Content-Type'] == 'text/javascript' and response.content == b'window.layer=1;\n'
    assert 'no-store' in response['Cache-Control']
    assert app.get('/core/layer/other.js').status_code == 404
    (layers/'M7.js').write_bytes(b'window.layer=2;\n')                # changed after install: not served
    assert app.get('/core/layer/M7.js').status_code == 503
    (layers/'M7.js').write_bytes(b'window.layer=1;\n')
    token.write_text(json.dumps(sign(expires_at='2021-01-01T00:00:00Z')))   # expired license: no layer
    assert app.get('/core/api/session').json()['layers'] == []
    assert app.get('/core/layer/M7.js').status_code == 404


def test_unlicensed_module_gets_no_layer(app, registry_files, tmp_path, monkeypatch):
    from django.conf import settings
    data, files, _ = registry_files
    data['components'].append({'id': 'M7', 'title': 'Paid fixture', 'version': '1.2.0', 'commercial': True, 'minimum_tier': 'live-fire'})
    data['layers'] = [{'component_id': 'M7', 'sha256': '0'*64}]
    files['REGISTRY_FILE'].write_text(json.dumps(data))
    login(app)
    assert app.get('/core/api/session').json()['layers'] == []
    assert app.get('/core/layer/M7.js').status_code == 404


def test_agent_activity_is_admin_only_and_carries_receipt_fields(app, registry_files, tmp_path, monkeypatch):
    from django.conf import settings
    path = tmp_path/'agent-activity.json'
    monkeypatch.setattr(settings, 'AGENT_ACTIVITY_FILE', str(path), raising=False)
    login(app, 'operator')
    assert app.get('/core/api/agent-activity').status_code == 403
    login(app)
    assert app.get('/core/api/agent-activity').json() == {'records': [], 'available': False}
    path.write_text(json.dumps({'schema_version': 'xoc.agent-activity-view/0.1.0', 'observed_at': 'x',
                                'records': [{'at': '2026-12-15T08:00:00Z', 'role': 'operator', 'tool': 'siem_search', 'decision': 'allow'}]}))
    value = app.get('/core/api/agent-activity').json()
    assert value['available'] is True and value['records'][0]['tool'] == 'siem_search'


def test_recent_reads_only_agent_receipts_and_the_argument_hash(tmp_path):
    db = sqlite3.connect(tmp_path/'events.sqlite3')
    db.execute('CREATE TABLE events (id TEXT PRIMARY KEY, ref TEXT, producer TEXT, observed TEXT, event TEXT, sent TEXT, confirmed TEXT, rule_id TEXT)')
    agent = {'role': 'operator', 'tool': 'siem_search', 'decision': 'deny', 'code': 'not_allowed', 'receipt': 'rcpt-' + 'a'*16,
             'arguments_sha256': 'b'*64, 'module': 'm7-operator'}
    db.execute("INSERT INTO events VALUES ('1','r','xoc-agent','2026-12-15T08:00:01Z',?,NULL,NULL,NULL)",
               (json.dumps({'timestamp': '2026-12-15T08:00:00Z', 'agent': agent}),))
    db.execute("INSERT INTO events VALUES ('2','r','suricata','2026-12-15T08:00:02Z','{}',NULL,NULL,NULL)")
    db.commit(); db.close()
    value = recent(tmp_path)
    assert value['schema_version'] == 'xoc.agent-activity-view/0.1.0'
    assert value['records'] == [{'at': '2026-12-15T08:00:00Z', 'role': 'operator', 'tool': 'siem_search', 'decision': 'deny',
                                 'code': 'not_allowed', 'module': 'm7-operator', 'receipt': 'rcpt-' + 'a'*16, 'arguments_sha256': 'b'*64}]
    assert recent(tmp_path/'missing')['records'] == []
    # Only a well-formed argument hash travels; the result hash never does.
    db = sqlite3.connect(tmp_path/'events.sqlite3')
    db.execute("INSERT INTO events VALUES ('3','r','xoc-agent','2026-12-15T08:00:03Z',?,NULL,NULL,NULL)",
               (json.dumps({'timestamp': '2026-12-15T08:00:03Z', 'agent': dict(agent, arguments_sha256='not a hash', result_sha256='c'*64)}),))
    db.commit(); db.close()
    last = recent(tmp_path)['records'][-1]
    assert 'arguments_sha256' not in last and 'result_sha256' not in last


def test_planner_accepts_only_a_modules_own_layer_file(tmp_path):
    import shutil
    import yaml
    from xocrange.planner import plan
    from xocrange.registry import build_registry
    root = tmp_path/'core'
    for name in ('components', 'presets', 'contents'):
        shutil.copytree(ROOT/name, root/name, ignore=shutil.ignore_patterns('__pycache__'))
    package = root/'modules.d/fixture-lifecycle'
    shutil.copytree(ROOT/'tests/fixtures/packages/lifecycle', package)
    (package/'layer.js').write_text('window.fixtureLayer=1;\n')
    manifest = yaml.safe_load((package/'module.yaml').read_text())

    def build(**change):
        (package/'module.yaml').write_text(yaml.safe_dump(dict(manifest, **change)))
        return plan(root, preset='security-path', include=('portal', 'fixture-lifecycle'), allow_experimental=True)
    with pytest.raises(XocError, match='own build input'):
        build(screen_layer={'file': 'layer.js'})                    # not a hashed build input
    planned_value = build(screen_layer={'file': 'layer.js'}, build_inputs=manifest['build_inputs'] + ['layer.js'])
    layer = planned_value['registry']['layers'][0]
    assert layer['component_id'] == 'fixture-lifecycle' and layer['source'] == 'modules.d/fixture-lifecycle/layer.js'
    assert layer['sha256'] == hashlib.sha256(b'window.fixtureLayer=1;\n').hexdigest()
    registry = build_registry(planned_value, '976d736b-0ab6-48ef-bc9f-2b1b4c04231a')
    assert registry['layers'] == [{'component_id': 'fixture-lifecycle', 'sha256': layer['sha256']}]
    with pytest.raises(XocError):
        build(screen_layer={'file': '../layer.js'}, build_inputs=manifest['build_inputs'] + ['../layer.js'])
    (package/'layer.js').unlink()
    assert build()['registry']['layers'] == []
