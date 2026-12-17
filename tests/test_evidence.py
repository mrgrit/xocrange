"""ADR-0008 evidence queries: closed checks over recorded evidence, references not scores."""
import json
import os
from pathlib import Path
import socket

import pytest

from xocrange.errors import XocError
from xocrange.event_store import Store
from xocrange.evidence import QUERY, Sources, evaluate, read_bounded

WINDOW = {'since': '2026-11-14T00:00:00.000000Z', 'until': '2026-11-14T01:00:00.000000Z'}
ATTACKER = '10.20.30.9'


def suricata(src, sid, ts='2026-11-14T00:10:00.000000+0000'):
    return json.dumps({'timestamp': ts, 'event_type': 'alert', 'src_ip': src, 'src_port': 40000, 'dest_ip': '10.20.32.80',
                       'dest_port': 80, 'proto': 'TCP', 'alert': {'signature_id': sid, 'severity': 2, 'action': 'allowed',
                                                                   'signature': f'xoc-web-01 probe {sid}'}}).encode()


@pytest.fixture
def sources(tmp_path):
    store = Store(tmp_path / 'siem')
    store.ingest('suricata', 'ips-eve', 1, suricata(ATTACKER, 9100001), observed='2026-11-14T00:10:01.000000Z')
    store.ingest('suricata', 'ips-eve', 2, suricata('10.20.30.50', 9100002), observed='2026-11-14T00:11:01.000000Z')
    store.ingest('suricata', 'ips-eve', 3, suricata(ATTACKER, 9100003), observed='2026-11-14T03:00:00.000000Z')
    alert = {'rule': {'id': '100201', 'level': 10, 'groups': ['xoc', 'web_attack']}, 'full_log': 'xoc-web-01 marker'}
    raw = json.dumps(alert).encode()
    # Real stores keep the alert in `raw` with an empty `document` (verified on an installed Core).
    store.db.execute('INSERT INTO wazuh_alerts(id, observed, raw, sha256, document) VALUES (?,?,?,?,?)',
                     ('a1', '2026-11-14T00:12:00.000000Z', raw, 'f' * 64, ''))
    store.db.execute('INSERT INTO wazuh_alerts(id, observed, raw, sha256, document) VALUES (?,?,?,?,?)',
                     ('a2', '2026-11-14T00:13:00.000000Z', b'not json', 'e' * 64, ''))
    store.db.commit()
    policy = tmp_path / 'ips-policy'; policy.mkdir()
    (policy / 'current.conf').write_text('alert http any any -> any any (msg:"xoc"; sid:9100001;)\n')
    root = tmp_path / 'web-root'; (root / 'tmp').mkdir(parents=True)
    (root / 'tmp' / 'shell.php').write_text('<?php echo "pwned"; ?>')
    os.symlink('/etc/hostname', root / 'tmp' / 'link')
    return Sources(tmp_path / 'siem' / 'events.sqlite3', policy={'ips': policy},
                   processes=lambda service: ['apache2', 'apache2'] if service == 'web' else [])


def query(*checks, **extra):
    return {'schema_version': QUERY, 'request_id': 'r1', 'window': WINDOW, 'attacker_ips': [ATTACKER],
            'checks': [dict(id=f'c{i}', **c) for i, c in enumerate(checks)], **extra}


def results(sources, *checks, **extra):
    return [(r['result'], r['count']) for r in evaluate(sources, query(*checks, **extra))['results']]


def test_c1_events_filter_by_producer_window_field_and_attacker(sources):
    assert results(sources,
                   {'type': 'c1_event', 'target': 'siem', 'params': {'producer': 'suricata'}},
                   {'type': 'c1_event', 'target': 'siem', 'params': {'producer': 'suricata', 'source_is_attacker': True}},
                   {'type': 'c1_event', 'target': 'siem', 'params': {'producer': 'suricata', 'where': {'rule.id': '9100002'}}},
                   {'type': 'c1_event', 'target': 'siem', 'params': {'producer': 'suricata', 'min_count': 3}},
                   {'type': 'c1_event', 'target': 'siem', 'params': {'producer': 'modsecurity'}}) == [
        ('passed', 2), ('passed', 1), ('passed', 1), ('failed', 2), ('failed', 0)]


def test_evidence_references_and_parameter_hash(sources):
    out = evaluate(sources, query({'type': 'c1_event', 'target': 'siem', 'params': {'producer': 'suricata', 'source_is_attacker': True}}))
    result = out['results'][0]
    assert result['evidence'][0]['ref'].startswith('c1:') and len(result['evidence'][0]['sha256']) == 64
    assert len(result['params_sha256']) == 64 and 'score' not in json.dumps(out)


def test_wazuh_alerts_by_rule_group_level_and_literal(sources):
    assert results(sources,
                   {'type': 'wazuh_alert', 'target': 'siem', 'params': {'rule_id': '100201'}},
                   {'type': 'wazuh_alert', 'target': 'siem', 'params': {'groups': ['web_attack'], 'min_level': 10}},
                   {'type': 'wazuh_alert', 'target': 'siem', 'params': {'pattern': 'xoc-web-01'}},
                   {'type': 'wazuh_alert', 'target': 'siem', 'params': {'groups': ['authentication_failed']}},
                   {'type': 'wazuh_alert', 'target': 'siem', 'params': {'pattern': '%'}}) == [
        ('passed', 1), ('passed', 1), ('passed', 1), ('failed', 0), ('failed', 0)]


def test_every_alert_of_a_period_by_level_only_needs_v04(sources):
    """Evidence query v0.4 (JF ADR 0006 revision 2026-12-17): an agent counts every alert of a period by naming only a
    minimum level, instead of trying rule groups one by one. Older query versions still need a rule, group or text."""
    from xocrange.evidence import QUERY_V4
    only = {'type': 'wazuh_alert', 'target': 'siem', 'params': {'min_level': 0}}
    assert results(sources, only, {**only, 'params': {'min_level': 11}}, schema_version=QUERY_V4) == [('passed', 1), ('failed', 0)]
    assert evaluate(sources, query(only, schema_version=QUERY_V4))['schema_version'] == 'xoc.evidence-result/0.4.0'
    with pytest.raises(XocError):
        evaluate(sources, query(only))
    with pytest.raises(Exception):                                             # nothing at all is still not a question
        evaluate(sources, query({'type': 'wazuh_alert', 'target': 'siem', 'params': {}}, schema_version=QUERY_V4))


def test_raw_device_records_must_match_the_device(sources):
    assert results(sources,
                   {'type': 'log_contains', 'target': 'ips', 'params': {'log': 'suricata', 'pattern': 'probe 9100002'}},
                   {'type': 'log_contains', 'target': 'web', 'params': {'log': 'suricata', 'pattern': 'probe'}}) == [
        ('passed', 1), ('inconclusive', 0)]


def test_applied_device_policy(sources):
    assert results(sources,
                   {'type': 'device_config', 'target': 'ips', 'params': {'contains': 'sid:9100001'}},
                   {'type': 'device_config', 'target': 'ips', 'params': {'absent': 'sid:9100001'}},
                   {'type': 'device_config', 'target': 'fw', 'params': {'contains': 'x'}}) == [
        ('passed', 1), ('failed', 0), ('inconclusive', 0)]


def test_service_state_ports_and_processes(sources):
    listener = socket.socket(); listener.bind(('127.0.0.1', 0)); listener.listen()
    port = listener.getsockname()[1]
    sources.pid = lambda service: os.getpid() if service == 'web' else None
    try:
        assert results(sources,
                       {'type': 'port_listening', 'target': 'web', 'params': {'port': port}},
                       {'type': 'port_listening', 'target': 'web', 'params': {'port': 1}},
                       {'type': 'port_listening', 'target': 'juice', 'params': {'port': port}},
                       {'type': 'process_running', 'target': 'web', 'params': {'name': 'apache2'}},
                       {'type': 'process_running', 'target': 'web', 'params': {'name': 'nc'}}) == [
            ('passed', 1), ('failed', 0), ('inconclusive', 0), ('passed', 2), ('failed', 0)]
    finally:
        listener.close()


def test_files_only_in_allowed_locations_without_links(sources, tmp_path):
    root = tmp_path / 'web-root'
    assert read_bounded(root, 'tmp/shell.php').startswith(b'<?php')
    with pytest.raises(XocError):
        read_bounded(root, 'tmp/link')
    with pytest.raises(XocError):
        read_bounded(root, 'tmp/../etc/passwd')
    (root / 'tmp' / 'big').write_bytes(b'x' * (256 * 1024 + 1))
    with pytest.raises(XocError):
        read_bounded(root, 'tmp/big')
    # /proc/<pid>/root of this test process: the allow-list is checked before any read.
    sources.pid = lambda service: os.getpid()
    assert results(sources, {'type': 'file_exists', 'target': 'web', 'params': {'path': '/etc/passwd'}}) == [('inconclusive', 0)]


@pytest.mark.parametrize('check', [
    {'type': 'process_running', 'target': 'web', 'params': {'name': 'apache2; id'}},
    {'type': 'c1_event', 'target': 'siem', 'params': {'producer': 'suricata', 'where': {"event') OR 1=1 --": 'x'}}},
    {'type': 'file_contains', 'target': 'web', 'params': {'path': '/tmp/../etc/shadow', 'pattern': 'root'}},
    {'type': 'command_ran', 'target': 'attacker', 'params': {'pattern': 'nmap'}},
])
def test_unsafe_queries_are_rejected_before_evaluation(sources, check):
    with pytest.raises(XocError):
        evaluate(sources, query(check))


def test_every_query_closes_the_store_it_opened(sources):
    """The service runs for weeks: a query must not keep the store (and its -wal file) open. Before the fix each query
    kept two descriptors, and after about 510 queries accept() failed with EMFILE and the module's socket went quiet."""
    opened = lambda: sum(1 for fd in os.listdir('/proc/self/fd')
                         if os.path.realpath(f'/proc/self/fd/{fd}').startswith(str(sources.store)))
    ask = lambda: evaluate(sources, query({'type': 'c1_event', 'target': 'siem', 'params': {'producer': 'suricata'}}))
    ask()                       # SQLite may keep one closed descriptor for reuse while this process also writes the store
    after_one = opened()
    for _ in range(25):
        ask()
    assert opened() == after_one


def test_missing_store_is_reported(tmp_path):
    with pytest.raises(XocError):
        evaluate(Sources(tmp_path / 'none.sqlite3'), query({'type': 'wazuh_alert', 'target': 'siem', 'params': {'rule_id': '1'}}))


def test_socket_handler_answers_only_the_module_uid(sources, tmp_path, monkeypatch):
    import xocrange.evidence as ev
    monkeypatch.setattr(ev, 'AUDIT', tmp_path / 'audit.jsonl')
    request = json.dumps(query({'type': 'wazuh_alert', 'target': 'siem', 'params': {'rule_id': '100201'}})).encode() + b'\n'
    for uid, ok in ((os.getuid(), True), (os.getuid() + 1, False)):
        server, client = socket.socketpair()
        client.sendall(request)
        ev.handle(server, 'M15', uid, sources)
        answer = json.loads(client.recv(1 << 20))
        client.close()
        assert ('results' in answer) is ok and (answer.get('error') == 'peer_not_allowed') is (not ok)
    lines = [json.loads(l) for l in (tmp_path / 'audit.jsonl').read_text().splitlines()]
    assert [l.get('error') for l in lines] == [None, 'peer_not_allowed']
    assert lines[0]['checks'][0]['params_sha256'] and lines[0]['results'][0]['result'] == 'passed'
    assert '100201' not in json.dumps(lines)  # parameters are hashed, not logged


def test_socket_handler_rejects_garbage(sources, tmp_path, monkeypatch):
    import xocrange.evidence as ev
    monkeypatch.setattr(ev, 'AUDIT', tmp_path / 'audit.jsonl')
    server, client = socket.socketpair()
    client.sendall(b'{"schema_version": "xoc.evidence-query/0.1.0", "checks": "rm -rf /"}\n')
    ev.handle(server, 'M15', os.getuid(), sources)
    assert json.loads(client.recv(65536)) == {'error': 'schema_violation'}


def test_socket_handler_answers_internal_errors(sources, tmp_path, monkeypatch):
    import xocrange.evidence as ev
    monkeypatch.setattr(ev, 'AUDIT', tmp_path / 'audit.jsonl')
    def broken(*args, **kwargs):
        import sqlite3
        raise sqlite3.OperationalError('malformed JSON')
    monkeypatch.setattr(ev, 'evaluate', broken)
    server, client = socket.socketpair()
    client.sendall(json.dumps(query({'type': 'wazuh_alert', 'target': 'siem', 'params': {'rule_id': '1'}})).encode() + b'\n')
    ev.handle(server, 'M15', os.getuid(), sources)
    assert json.loads(client.recv(65536)) == {'error': 'internal_error'}


def test_only_range_services_can_be_inspected(sources):
    sources.pid = lambda service: os.getpid()
    sources.processes = lambda service: ['python3']
    for target in ('siem', 'platform', 'indexer', 'm15-assessor'):
        assert results(sources,
                       {'type': 'file_exists', 'target': target, 'params': {'path': '/tmp/x'}},
                       {'type': 'process_running', 'target': target, 'params': {'name': 'python3'}},
                       {'type': 'port_listening', 'target': target, 'params': {'port': 22}}) == [('inconclusive', 0)] * 3


def test_evidence_carries_bounded_excerpts_for_instructors(sources):
    out = evaluate(sources, query({'type': 'wazuh_alert', 'target': 'siem', 'params': {'pattern': 'xoc-web-01'}},
                                  {'type': 'c1_event', 'target': 'siem', 'params': {'producer': 'suricata', 'source_is_attacker': True}}))
    alert, event = (r['evidence'][0] for r in out['results'])
    assert alert['excerpt'] == 'rule 100201 L10 : xoc-web-01 marker'
    assert ATTACKER in event['excerpt'] and 'xoc-evidence' not in event['excerpt']
    assert all(len(e['excerpt']) <= 1000 for r in out['results'] for e in r['evidence'])


def test_c1_aggregate_gives_per_source_facts_over_days(tmp_path):
    """Evidence query v0.2: per-source aggregation for Joint Force skills (facts, never scores)."""
    from xocrange.evidence import QUERY_V2
    store = Store(tmp_path / 'siem')
    rows = [  # (source, sid, observed UTC); KST = UTC+9, business hours Mon-Fri 09-18 KST
        ('203.0.113.7', 1, '2026-11-10T15:00:00.000000Z'),   # 11-11 Wed 00:00 KST  off hours
        ('203.0.113.7', 2, '2026-11-11T16:30:00.000000Z'),   # 11-12 Thu 01:30 KST  off hours
        ('203.0.113.7', 2, '2026-11-12T01:00:00.000000Z'),   # 11-12 Thu 10:00 KST  business
        ('203.0.113.7', 2, '2026-11-13T17:00:00.000000Z'),   # 11-14 Sat 02:00 KST  off hours
        ('198.51.100.9', 3, '2026-11-12T02:00:00.000000Z'),  # Thu 11:00 KST  business
    ]
    for n, (src, sid, observed) in enumerate(rows):
        store.ingest('suricata', 'ips-eve', n + 1, suricata(src, sid, observed.replace('Z', '+0000')), observed=observed)
    store.db.commit()
    sources = Sources(tmp_path / 'siem' / 'events.sqlite3', now=lambda: __import__('datetime').datetime(2026, 11, 14, 12, tzinfo=__import__('datetime').timezone.utc))
    check = {'id': 'agg', 'type': 'c1_aggregate', 'target': 'siem',
             'params': {'group_by': 'network.source.ip', 'since_days': 30, 'producers': ['suricata'],
                        'business_hours': {'start': 9, 'end': 18, 'weekdays': [1, 2, 3, 4, 5], 'utc_offset_minutes': 540}}}
    result = evaluate(sources, {'schema_version': QUERY_V2, 'request_id': 'r2', 'checks': [check]})
    assert result['schema_version'] == 'xoc.evidence-result/0.2.0'
    item, = result['results']
    assert item['result'] == 'passed' and item['count'] == 2
    top, other = item['groups']
    assert top['key'] == '203.0.113.7' and top['events'] == 4 and top['distinct_days'] == 3 and top['off_hours'] == 3   # local days
    assert top['producers'] == {'suricata': 4} and top['top_rules'][0] == {'id': '2', 'count': 3} and top['destination_ports'] == 1
    assert top['first_seen'] == '2026-11-10T15:00:00.000000Z' and top['last_seen'] == '2026-11-13T17:00:00.000000Z'
    assert other['key'] == '198.51.100.9' and other['off_hours'] == 0
    few = dict(check, params={**check['params'], 'min_events': 2, 'top': 5})
    assert [g['key'] for g in evaluate(sources, {'schema_version': QUERY_V2, 'request_id': 'r3', 'checks': [few]})['results'][0]['groups']] == ['203.0.113.7']
    with pytest.raises(XocError):                                   # aggregation is not part of v0.1
        evaluate(sources, {'schema_version': QUERY, 'request_id': 'r4', 'checks': [check]})
    with pytest.raises(XocError):                                   # at most 180 days
        evaluate(sources, {'schema_version': QUERY_V2, 'request_id': 'r5', 'checks': [dict(check, params={**check['params'], 'since_days': 365})]})


def test_agent_activity_is_stored_without_native_forwarding_and_left_out_of_source_facts(tmp_path):
    """C1 v0.3: an agent's tool receipts land in the SIEM store; they never become Wazuh input and,
    having no network source, never show up as an address in per-source aggregation."""
    from xocrange.evidence import QUERY_V2
    store = Store(tmp_path / 'siem')
    store.set_cursor('native-input-enabled', True)
    receipt = {"schema_version": "xoc.agent-activity/0.1.0", "at": "2026-11-14T00:20:00Z", "role": "operator",
               "tool": "siem_search", "decision": "allow", "receipt": "rcpt-0123456789abcdef", "module": "m7-operator"}
    store.ingest('xoc-agent', 'agent-m7-operator', 1, json.dumps(receipt).encode(), observed='2026-11-14T00:20:01.000000Z')
    store.ingest('suricata', 'ips-eve', 1, suricata(ATTACKER, 9100001), observed='2026-11-14T00:10:01.000000Z')
    alarm = {"schema_version": "xoc.facility-event/0.1.0", "at": "2026-11-14T00:21:00Z", "kind": "alarm", "level": "warning",
             "alarm": "aisle_temp_high.A", "message": "경보: 구역 온도 상승 (2F A열)"}
    store.ingest('xoc-facility', 'facility-events', 1, json.dumps(alarm).encode(), observed='2026-11-14T00:21:01.000000Z')
    store.db.commit()
    rows = [tuple(r) for r in store.db.execute("SELECT producer, json_extract(event,'$.schema_version') FROM events ORDER BY producer")]
    assert rows == [('suricata', 'xoc.event/0.2.0'), ('xoc-agent', 'xoc.event/0.3.0'), ('xoc-facility', 'xoc.event/0.4.0')]
    assert [r[0] for r in store.db.execute('SELECT source FROM native_inputs')] == ['suricata']
    sources = Sources(tmp_path / 'siem' / 'events.sqlite3', now=lambda: __import__('datetime').datetime(2026, 11, 14, 12, tzinfo=__import__('datetime').timezone.utc))
    result = evaluate(sources, {'schema_version': QUERY_V2, 'request_id': 'r1', 'checks': [
        {'id': 's', 'type': 'c1_aggregate', 'target': 'siem', 'params': {'group_by': 'network.source.ip', 'since_days': 180}}]})
    assert [g['key'] for g in result['results'][0]['groups']] == [ATTACKER]


def test_unchanged_health_is_not_rewritten_every_loop(tmp_path, monkeypatch):
    """Each health write is a commit; unchanged statuses refresh at most every HEALTH_REFRESH s."""
    import time as clock
    store = Store(tmp_path / 'siem')
    t = [1000.0]
    monkeypatch.setattr(clock, 'monotonic', lambda: t[0])
    store.health('fw-nftables', 'ready')
    first = store.db.execute("SELECT checked FROM health WHERE source='fw-nftables'").fetchone()[0]
    writes = []
    store.db.set_trace_callback(lambda sql: writes.append(sql) if 'health' in sql else None)
    t[0] += 5; store.health('fw-nftables', 'ready')                 # unchanged, recent: skipped
    assert writes == []
    t[0] += 1; store.health('fw-nftables', 'lagging')               # changed: written at once
    t[0] += 30; store.health('fw-nftables', 'lagging')              # unchanged but old: refreshed
    assert len([w for w in writes if w.startswith('INSERT')]) == 2
    assert store.db.execute("SELECT status FROM health WHERE source='fw-nftables'").fetchone()[0] == 'lagging'
    assert first


def test_a_module_added_on_an_enrolled_core_gets_the_enrollment_credentials(tmp_path, monkeypatch):
    """`xoc module add` on an enrolled Core hands the module the Core's Range Control credentials, so the operator does
    not have to remember `xoc module credentials`. It never replaces credentials a module already has."""
    from xocrange import evidence
    enrolled, volume = tmp_path / 'enrolled', tmp_path / 'volume'
    enrolled.mkdir(); volume.mkdir()
    installed = []
    result = {'compose': {'name': 'xoc-core'}}
    monkeypatch.setattr(evidence, '_installed', lambda: (None, None, result))
    monkeypatch.setattr(evidence, 'credential_modules', lambda found: {'m4-facility': (['m4-facility'], 10001)})
    monkeypatch.setattr(evidence, '_volume', lambda engine, project, short: volume)
    monkeypatch.setattr(evidence, 'install_credentials',
                        lambda identifier, source: installed.append((identifier, Path(source))) or {'status': 'installed'})

    assert evidence.enrolled_credentials('m4-facility', enrolled) is None and installed == []        # the Core is not enrolled
    for name in evidence.CREDENTIAL_FILES[:-1]:
        (enrolled / name).write_text('x')
    assert evidence.enrolled_credentials('m4-facility', enrolled) is None and installed == []        # an incomplete enrollment folder
    (enrolled / evidence.CREDENTIAL_FILES[-1]).write_text('x')
    assert evidence.enrolled_credentials('target-dvwa', enrolled) is None and installed == []        # a module without a credentials volume
    assert evidence.enrolled_credentials('m4-facility', enrolled) == {'status': 'installed'}
    assert installed == [('m4-facility', enrolled)]
    for name in evidence.CREDENTIAL_FILES:
        (volume / name).write_text('by hand')
    assert evidence.enrolled_credentials('m4-facility', enrolled) is None and len(installed) == 1    # what it has is kept


# ── ADR 0019: what the learner ran in the web terminal ──────────────────────
def _journal(path, rows):
    """A journal written by the terminal's own code, so the writer and the reader are tested against each other."""
    import importlib.util
    spec = importlib.util.spec_from_file_location('xoc_web_terminal_for_evidence', Path(__file__).resolve().parents[1] / 'components/web-terminal/server.py')
    server = importlib.util.module_from_spec(spec); spec.loader.exec_module(server)
    journal = server.Journal(path)
    for number, (user, target, at, command, status, output) in enumerate(rows, 1):
        journal.add(user, target, {'id': number, 'at': at, 'seconds': 0.5, 'command': command, 'exit': status, 'output': output, 'interactive': False, 'truncated': False})
    journal.db.close()


def test_terminal_commands_are_answered_from_the_terminal_journal(sources, tmp_path):
    from datetime import datetime, timezone
    from xocrange.evidence import QUERY_V2, QUERY_V3
    at = lambda text: int(datetime.fromisoformat(text).replace(tzinfo=timezone.utc).timestamp())
    path = tmp_path / 'records.sqlite3'
    _journal(path, [('alice', 'attacker', at('2026-11-14T00:05:00'), 'nmap -sT 10.20.30.1', 0, 'Starting Nmap\n' + 'x' * 900 + '\n80/tcp open  http\n443/tcp closed'),
                    ('alice', 'attacker', at('2026-11-14T00:06:00'), 'nmap -sV 10.20.30.9', 1, 'Failed to resolve'),
                    ('alice', 'office-pc', at('2026-11-14T00:07:00'), 'nmap -sT 10.20.30.1', 0, '80/tcp open  http'),
                    ('alice', 'attacker', at('2026-11-14T02:00:00'), 'nmap -sT 10.20.30.1', 0, '80/tcp open  http'),          # after the window
                    ('alice', 'attacker', at('2026-11-14T00:08:00'), 'sqlmap -u http://dvwa.xoc.range/?id=1 --batch', None, '')])
    sources.terminal = path
    ask = lambda *checks: evaluate(sources, query(*[{'type': 'terminal_command', **c} for c in checks], schema_version=QUERY_V3))
    answer = ask({'target': 'attacker', 'params': {'pattern': 'nmap'}},
                 {'target': 'attacker', 'params': {'pattern': 'nmap', 'exit_code': 0}},
                 {'target': 'attacker', 'params': {'pattern': 'nmap', 'output_pattern': '80/tcp open'}},
                 {'target': 'attacker', 'params': {'pattern': 'nmap', 'min_count': 3}},
                 {'target': 'office-pc', 'params': {'pattern': 'nmap -sT'}},
                 {'target': 'attacker', 'params': {'pattern': 'hydra'}},
                 {'target': 'attacker', 'params': {'pattern': 'sqlmap', 'exit_code': 0}},                # no end mark: the status is unknown, not 0
                 {'target': 'attacker', 'params': {'pattern': "nmap' OR '1'='1"}},
                 {'target': 'web', 'params': {'pattern': 'nmap'}})
    assert answer['schema_version'] == 'xoc.evidence-result/0.3.0'
    assert [(r['result'], r['count']) for r in answer['results']] == [('passed', 2), ('passed', 1), ('passed', 1), ('failed', 2), ('passed', 1),
                                                                      ('failed', 0), ('failed', 0), ('failed', 0), ('failed', 0)]
    first = answer['results'][0]['evidence']
    assert [e['kind'] for e in first] == ['terminal_record'] * 2 and first[0]['ref'] == 'terminal:attacker:1' and first[0]['observed_at'] == '2026-11-14T00:05:00.000000Z'
    assert first[0]['excerpt'].startswith('$ nmap -sT 10.20.30.1 [exit 0] Starting Nmap') and len(first[0]['excerpt']) <= 600
    assert 'alice' not in json.dumps(answer)                                                          # the account's name does not leave the appliance
    shown = answer['results'][2]['evidence'][0]['excerpt']
    assert '80/tcp open' in shown and '…' in shown and len(shown) <= 600                              # the part that was asked for is in view
    assert len({e['sha256'] for r in answer['results'] for e in r['evidence']}) == 3
    # An older query version cannot ask for it; an appliance without the terminal says so instead of "failed".
    for version in (QUERY, QUERY_V2):
        with pytest.raises(XocError) as refused:
            evaluate(sources, query({'type': 'terminal_command', 'target': 'attacker', 'params': {'pattern': 'nmap'}}, schema_version=version))
        assert refused.value.code == 'schema_violation'
    for missing in (None, tmp_path / 'nothing.sqlite3', tmp_path):
        sources.terminal = missing
        got = ask({'target': 'attacker', 'params': {'pattern': 'nmap'}})['results'][0]
        assert (got['result'], got['reason']) == ('inconclusive', 'terminal_records_unavailable')
    (tmp_path / 'rubbish.sqlite3').write_bytes(b'not a database' * 100); sources.terminal = tmp_path / 'rubbish.sqlite3'
    assert ask({'target': 'attacker', 'params': {'pattern': 'nmap'}})['results'][0]['reason'] == 'terminal_records_unavailable'
    # Closed parameters.
    sources.terminal = path
    for params in ({}, {'pattern': ''}, {'pattern': 'a', 'regex': '.*'}, {'pattern': 'a', 'exit_code': 300}, {'pattern': 'a', 'user': 'alice'}, {'pattern': 'a\nb'}):
        with pytest.raises(XocError):
            ask({'target': 'attacker', 'params': params})
    # The other checks still answer in the same query, and the reader leaves the journal as it was.
    mixed = evaluate(sources, query({'type': 'terminal_command', 'target': 'attacker', 'params': {'pattern': 'nmap'}},
                                    {'type': 'c1_event', 'target': 'siem', 'params': {'producer': 'suricata'}}, schema_version=QUERY_V3))
    assert [r['result'] for r in mixed['results']] == ['passed', 'passed']
    assert not list(tmp_path.glob('records.sqlite3-*'))


def test_the_host_wiring_finds_the_terminal_journal_only_when_the_terminal_is_installed(tmp_path, monkeypatch):
    from xocrange import evidence
    monkeypatch.setattr(evidence, '_volume', lambda engine, project, short: tmp_path / short)
    base = {'compose': {'name': 'xoc-core', 'services': {}, 'volumes': {}}}
    assert evidence.host_sources(None, base).terminal is None
    with_terminal = {'compose': {'name': 'xoc-core', 'services': {}, 'volumes': {'terminal-data': {}, 'terminal-config': {}}}}
    assert evidence.host_sources(None, with_terminal).terminal == tmp_path / 'terminal-data' / 'records.sqlite3'
    assert evidence.host_sources(None, with_terminal).homes == {}
    with_endpoints = {'compose': {'name': 'xoc-core', 'services': {}, 'volumes': {'terminal-data': {}, 'attacker-home': {}, 'office-home': {}}}}
    found = evidence.host_sources(None, with_endpoints)
    assert found.homes == {'attacker': str(tmp_path / 'attacker-home'), 'office-pc': str(tmp_path / 'office-home')} and found.members('web') == set()


def _process(store, number, utc, command, directory='/', parent_pid=1, guid=None, parent='{00000000-0000-0000-0000-000000000000}', lag=4):
    """One host Sysmon process-start record as the collector stores it: observed a few seconds after the process started."""
    from datetime import datetime, timedelta, timezone
    from xml.sax.saxutils import escape
    started = datetime.fromisoformat(utc).replace(tzinfo=timezone.utc)
    fields = {'RuleName': '-', 'UtcTime': started.strftime('%Y-%m-%d %H:%M:%S.%f')[:-3], 'ProcessGuid': guid or '{guid-%d}' % number, 'ProcessId': str(4000 + number),
              'Image': '/usr/bin/' + command.split()[0].rsplit('/', 1)[-1], 'CommandLine': command, 'CurrentDirectory': directory, 'User': 'ccc',
              'ParentProcessGuid': parent, 'ParentProcessId': str(parent_pid), 'ParentImage': '/usr/bin/bash', 'ParentCommandLine': 'bash'}
    raw = ('<Event><System><Provider Name="Linux-Sysmon" Guid="{ff032593-a8d3-4f13-b0d6-01fc615a0f97}"/><EventID>1</EventID><Version>5</Version>'
           f'<TimeCreated SystemTime="{started.strftime("%Y-%m-%dT%H:%M:%S.%f")}000Z"/><Computer>xoc-core</Computer></System><EventData>'
           + ''.join(f'<Data Name="{k}">{escape(v)}</Data>' for k, v in fields.items()) + '</EventData></Event>')
    observed = (started + timedelta(seconds=lag)).isoformat(timespec='microseconds').replace('+00:00', 'Z')
    store.ingest('sysmon', 'host-sysmon', f'cursor-{number}', raw.encode(), observed=observed)
    store.db.commit()


def test_a_terminal_record_is_checked_against_the_hosts_own_process_records(sources, tmp_path):
    """ADR 0019 (2026-12-06): the terminal's record is written from what the learner's shell prints; the host's
    process record is not. Where the host saw the same command start on that endpoint, its record is attached."""
    from datetime import datetime, timezone
    from xocrange.evidence import QUERY_V3
    at = lambda text: int(datetime.fromisoformat(text).replace(tzinfo=timezone.utc).timestamp())
    home = '/var/lib/xocrange/data/docker/volumes/xoc-core_attacker-home/_data'
    seen = '/home' + home + '/student'                       # how the host record shows a directory on the endpoint's /home volume
    path = tmp_path / 'records.sqlite3'
    _journal(path, [('alice', 'attacker', at('2026-11-14T00:05:00'), 'nmap -sT 10.20.30.1', 0, '80/tcp open'),
                    ('alice', 'attacker', at('2026-11-14T00:06:00'), 'hydra -l admin -P p.txt ssh://10.20.30.1', 0, 'password: found'),      # printed, never run
                    ('alice', 'attacker', at('2026-11-14T00:07:00'), 'sudo masscan 10.20.30.0/24 > out.txt', 0, ''),
                    ('alice', 'attacker', at('2026-11-14T00:08:00'), 'cd /tmp && gobuster dir -u http://dvwa', 0, ''),
                    ('alice', 'attacker', at('2026-11-14T00:09:00'), 'echo sqlmap --batch', 0, 'sqlmap --batch'),                         # a shell built-in: no process
                    ('alice', 'attacker', at('2026-11-14T00:10:00'), 'nikto -h dvwa', 0, ''),
                    ('alice', 'attacker', at('2026-11-14T00:20:00'), 'curl http://dvwa/a', 0, ''), ('alice', 'attacker', at('2026-11-14T00:21:00'), 'curl http://dvwa/b', 0, '')])
    store = Store(tmp_path / 'siem')
    _process(store, 1, '2026-11-14T00:05:00.400', 'nmap -sT 10.20.30.1', seen)
    _process(store, 2, '2026-11-14T00:30:00.000', 'hydra -l admin -P p.txt ssh://10.20.30.1', seen)                 # the real thing, but half an hour later
    _process(store, 3, '2026-11-14T00:06:00.200', 'hydra -l admin -P p.txt ssh://10.20.30.1', '/home' + home.replace('attacker', 'office') + '/user')   # another endpoint
    _process(store, 4, '2026-11-14T00:07:00.100', 'sudo masscan 10.20.30.0/24', seen, guid='{sudo}')
    _process(store, 5, '2026-11-14T00:07:00.300', 'masscan 10.20.30.0/24', '/root', guid='{masscan}', parent='{sudo}', parent_pid=4004)
    _process(store, 6, '2026-11-14T00:08:00.300', 'gobuster dir -u http://dvwa', '/tmp', parent_pid=777)           # outside /home: known by its living shell
    _process(store, 7, '2026-11-14T00:10:00.300', 'nikto -h dvwa', '/tmp', parent_pid=555)                          # outside /home and its shell is gone
    _process(store, 8, '2026-11-14T00:20:00.300', 'curl http://dvwa/a', seen)
    sources.terminal, sources.homes, sources.members = path, {'attacker': home}, lambda target: {777} if target == 'attacker' else set()
    ask = lambda *patterns, **more: evaluate(sources, query(*[{'type': 'terminal_command', 'target': 'attacker', 'params': {'pattern': p, **more}} for p in patterns],
                                                            schema_version=QUERY_V3))['results']
    answers = ask('nmap', 'hydra', 'masscan', 'gobuster', 'sqlmap', 'nikto')
    assert [r['result'] for r in answers] == ['passed'] * 6                      # the result follows the terminal records, as before
    kinds = [[e['kind'] for e in r['evidence']] for r in answers]
    assert kinds == [['terminal_record', 'c1_event'], ['terminal_record'], ['terminal_record', 'c1_event'], ['terminal_record', 'c1_event'],
                     ['terminal_record'], ['terminal_record']]
    host = answers[0]['evidence'][1]
    assert host['ref'].startswith('c1:') and host['observed_at'] == '2026-11-14T00:05:04.400000Z'
    assert host['excerpt'] == 'host process record: /usr/bin/nmap started as: nmap -sT 10.20.30.1' and 'ccc' not in json.dumps(answers)
    assert 'masscan 10.20.30.0/24' in answers[2]['evidence'][1]['excerpt']
    # Attached only when as many records as the check asks for each have a host record.
    two, = ask('curl http://dvwa', min_count=2)
    assert (two['result'], two['count'], [e['kind'] for e in two['evidence']]) == ('passed', 2, ['terminal_record'] * 2)
    _process(store, 9, '2026-11-14T00:21:00.900', 'curl http://dvwa/b', seen)
    two, = ask('curl http://dvwa', min_count=2)
    assert [e['kind'] for e in two['evidence']] == ['terminal_record'] * 2 + ['c1_event'] * 2
    # No host records at all (Sysmon excluded by the operator, or pruned), or a container engine that does not answer: not found, never an error.
    store.db.execute("DELETE FROM events WHERE producer='sysmon'"); store.db.commit()
    def broken(target):
        raise RuntimeError('engine')
    sources.members = broken
    assert [[e['kind'] for e in r['evidence']] for r in ask('nmap', 'gobuster')] == [['terminal_record']] * 2
