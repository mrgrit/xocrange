"""ADR 0026: SIEM search inside Core — closed questions through the platform's own evidence socket."""
import json
import socket
import threading

import pytest

from xocrange.evidence import evaluate
from test_evidence import sources, query, ATTACKER
from test_platform_security import application, app, login, send
from test_registry import registry_files


def test_newest_first_returns_latest_events_as_fields(sources):
    check = {'type': 'c1_event', 'target': 'siem', 'params': {'producer': 'suricata', 'newest_first': True}}
    result = evaluate(sources, query(check))['results'][0]
    assert result['count'] == 2
    first = json.loads(result['evidence'][0]['excerpt'])
    assert result['evidence'][0]['observed_at'] > result['evidence'][1]['observed_at']   # newest first
    assert first['network.source.ip'] == '10.20.30.50' and first['rule.id'] == '9100002'
    assert set(first) <= {'timestamp', 'event.action', 'event.outcome', 'event.severity', 'network.protocol', 'network.source.ip',
                          'network.destination.ip', 'network.destination.port', 'rule.id', 'http.request.method', 'url.path',
                          'http.response.status_code', 'process.name', 'user.name', 'host.name'}
    old = evaluate(sources, query(dict(check, params={'producer': 'suricata'})))['results'][0]
    assert json.loads(old['evidence'][0]['excerpt'])['network']['source']['ip'] == ATTACKER   # the old shape is unchanged


@pytest.fixture
def evidence_socket(tmp_path, monkeypatch):
    from django.conf import settings
    path = tmp_path/'evidence.sock'
    seen, answer = [], {}
    server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM); server.bind(str(path)); server.listen(4)

    def serve():
        while True:
            try:
                conn, _ = server.accept()
            except OSError:
                return
            with conn:
                data = b''
                while not data.endswith(b'\n'):
                    data += conn.recv(65536)
                request = json.loads(data); seen.append(request)
                conn.sendall(json.dumps(answer.get('value') or {'evaluated_at': '2026-12-15T09:00:00Z', 'results': [
                    {'check_id': 'search', 'result': 'passed', 'count': 40, 'evidence': [
                        {'kind': 'c1_event', 'ref': 'c1:x', 'sha256': 'a'*64, 'observed_at': '2026-12-15T08:59:00Z',
                         'excerpt': json.dumps({'event.outcome': 'blocked', 'network.source.ip': '192.168.16.99'})}]}]}).encode() + b'\n')
    threading.Thread(target=serve, daemon=True).start()
    monkeypatch.setattr(settings, 'EVIDENCE_SOCKET', str(path), raising=False)
    yield seen, answer
    server.close()


def test_search_is_admin_only_and_sends_a_closed_question(app, registry_files, evidence_socket):
    seen, _ = evidence_socket
    assert send(app, 'siem/search', {}).status_code in (401, 403)
    login(app, 'operator')
    assert send(app, 'siem/search', {}).status_code == 403
    login(app)
    value = send(app, 'siem/search', {'producer': 'modsecurity', 'field': 'network.source.ip', 'value': '192.168.16.99', 'minutes': '15'}).json()
    assert seen, value
    check = seen[-1]['checks'][0]
    assert check['type'] == 'c1_event' and check['params'] == {'producer': 'modsecurity', 'since_sec': 900, 'newest_first': True,
                                                               'contains': {'field': 'network.source.ip', 'value': '192.168.16.99'}}
    assert value['count'] == 40 and value['events'][0]['fields']['event.outcome'] == 'blocked'
    send(app, 'siem/search', {'producer': 'modsecurity', 'field': 'network.destination.port', 'value': '8443', 'match': 'equals'})
    assert seen[-1]['checks'][0]['params']['where'] == {'network.destination.port': 8443}


@pytest.mark.parametrize('q', [{'producer': 'wazuh'}, {'field': 'raw', 'value': 'x'}, {'value': 'x'}, {'minutes': '0'}, {'minutes': '1441'},
                               {'field': 'url.path', 'value': 'a'*201}, {'field': 'url.path', 'value': 'a\nb'},
                               {'match': 'regex', 'field': 'url.path', 'value': 'a'}, {'producer': ['modsecurity']}])
def test_search_rejects_open_questions(app, registry_files, evidence_socket, q):
    login(app)
    assert send(app, 'siem/search', q).status_code == 400


def test_search_reports_an_unavailable_siem(app, registry_files, tmp_path, monkeypatch):
    from django.conf import settings
    monkeypatch.setattr(settings, 'EVIDENCE_SOCKET', str(tmp_path/'missing.sock'), raising=False)
    login(app)
    assert send(app, 'siem/search', {}).json()['error'] == 'siem_unavailable'


def test_platform_gets_its_own_evidence_socket_only_with_siem():
    from test_registry import planned
    from xocrange.evidence import evidence_modules
    with_siem = planned(('portal', 'siem'))
    assert 'evidence-platform:/run/xoc-evidence:ro' in with_siem['compose']['services']['platform']['volumes']
    assert evidence_modules(with_siem)['platform'][1] == 65532
    without = planned(('portal',), without=('siem',))
    assert 'evidence-platform:/run/xoc-evidence:ro' not in without['compose']['services']['platform']['volumes']
