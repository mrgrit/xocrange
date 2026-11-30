"""C1 v0.5 `xoc-cloud`: practice-cloud audit records (ADR 0015 §4) — normalizer, pull from Range Control, SIEM wiring."""
import copy
import json
from pathlib import Path
import xml.etree.ElementTree as ET

import pytest

from xocrange import cloud_pull
from xocrange.documents import validate
from xocrange.errors import XocError
from xocrange.event_store import Store
from xocrange.events import Context, normalize

ROOT = Path(__file__).resolve().parents[1]
ACCOUNT = "665579346985"
RECORD = {"eventVersion": "1.09", "userIdentity": {"type": "IAMUser", "principalId": "AIDAEXAMPLE", "arn": f"arn:aws:iam::{ACCOUNT}:user/admin",
                                                    "accountId": ACCOUNT, "accessKeyId": "AKIAIOSFODNN7EXAMPLE", "userName": "admin"},
          "eventTime": "2026-11-29T11:02:03Z", "eventSource": "ec2.amazonaws.com", "eventName": "AuthorizeSecurityGroupIngress",
          "awsRegion": "ap-northeast-2", "sourceIPAddress": "203.0.113.9", "userAgent": "aws-cli/2.17.0",
          "requestParameters": {"groupId": "sg-0123456789abcdef0", "ipPermissions": [{"ipProtocol": "tcp", "fromPort": 22, "toPort": 22}]},
          "responseElements": {"return": True}, "requestID": "3f1c2d4e-0000-4000-8000-000000000001",
          "eventID": "7d9a1f66-0000-4000-8000-000000000002", "readOnly": False, "eventType": "AwsApiCall", "managementEvent": True,
          "recipientAccountId": ACCOUNT, "eventCategory": "Management"}


def item(**changes):
    return json.dumps({"account_id": ACCOUNT, "record": RECORD | changes}).encode()


@pytest.fixture
def context():
    return Context("community", "range-01", "cloud-audit", "fixture://cloud/1", "2026-11-29T11:02:10Z")


def test_cloud_record_is_c1_v05_with_server_side_identity(context):
    event, = normalize("xoc-cloud", item(), context)
    validate(event, "c1-event")
    assert event["schema_version"] == "xoc.event/0.5.0" and event["producer"] == "xoc-cloud"
    assert event["tenant_id"] == "community" and event["range_id"] == "range-01"          # never from the record
    assert event["event"] == {"category": "cloud", "type": "audit", "action": "AuthorizeSecurityGroupIngress", "outcome": "success", "severity": 60}
    assert event["timestamp"].startswith("2026-11-29T11:02:03") and event["time_basis"] == "source"
    assert event["cloud"] == {"service": "ec2", "action": "AuthorizeSecurityGroupIngress", "event_type": "AwsApiCall", "account_id": ACCOUNT,
                              "event_id": RECORD["eventID"], "region": "ap-northeast-2", "principal_type": "IAMUser",
                              "access_key_id": "AKIAIOSFODNN7EXAMPLE", "request_id": RECORD["requestID"],
                              "principal": f"arn:aws:iam::{ACCOUNT}:user/admin", "source": "203.0.113.9", "user_agent": "aws-cli/2.17.0",
                              "read_only": False, "resources": ["sg-0123456789abcdef0"]}
    assert event["user"] == {"id": f"arn:aws:iam::{ACCOUNT}:user/admin"} and event["network"] == {"source": {"ip": "203.0.113.9"}}
    assert "requestParameters" not in json.dumps(event) and "ipPermissions" not in json.dumps(event)   # bodies stay in the evidence only


def test_outcomes_and_display_weights(context):
    read, = normalize("xoc-cloud", item(eventName="DescribeInstances", readOnly=True, requestParameters=None, responseElements=None), context)
    assert read["event"] == {"category": "cloud", "type": "access", "action": "DescribeInstances", "outcome": "success", "severity": 10}
    denied, = normalize("xoc-cloud", item(eventName="RunInstances", errorCode="UnauthorizedOperation", errorMessage="no"), context)
    assert denied["event"]["outcome"] == "failure" and denied["event"]["severity"] == 50 and denied["cloud"]["error_code"] == "UnauthorizedOperation"
    failed, = normalize("xoc-cloud", item(eventName="RunInstances", errorCode="InstanceLimitExceeded"), context)
    assert failed["event"]["severity"] == 40
    login, = normalize("xoc-cloud", item(eventSource="signin.amazonaws.com", eventName="ConsoleLogin", eventType="AwsConsoleSignIn",
                                         responseElements={"ConsoleLogin": "Failure"}, requestParameters=None,
                                         sourceIPAddress="cloudtrail.amazonaws.com"), context)
    validate(login, "c1-event")
    assert login["event"]["outcome"] == "failure" and login["event"]["severity"] == 50 and login["cloud"]["service"] == "signin"
    assert "network" not in login and login["cloud"]["source"] == "cloudtrail.amazonaws.com"          # a service name is not an address


def test_optional_fields_that_do_not_fit_are_left_out(context):
    event, = normalize("xoc-cloud", item(userAgent="bad\nagent", awsRegion="AP NORTHEAST", errorCode=None,
                                         userIdentity={"type": "IAMUser", "arn": "x" * 300, "accessKeyId": "short"}), context)
    validate(event, "c1-event")
    assert "user_agent" not in event["cloud"] and "region" not in event["cloud"] and "access_key_id" not in event["cloud"]
    assert len(event["cloud"]["principal"]) == 256


@pytest.mark.parametrize("change", [{"eventSource": "EC2 amazonaws"}, {"eventName": "Run Instances"}, {"eventName": None}, {"eventID": "a b"},
                                    {"eventID": None}, {"eventType": "Aws Api"}, {"eventTime": "yesterday"}])
def test_required_fields_fail_closed(context, change):
    with pytest.raises(XocError):
        normalize("xoc-cloud", item(**change), context)


def test_items_without_a_record_or_account_are_refused(context):
    for raw in (b'{"record": {}}', b'[]', json.dumps({"account_id": "12", "record": RECORD}).encode(), json.dumps({"record": RECORD}).encode()):
        with pytest.raises(XocError):
            normalize("xoc-cloud", raw, context)


# ── Security logs: VPC flow log records and Network Firewall alerts ─────────
FLOW = {"version": 2, "account-id": ACCOUNT, "interface-id": "eni-0a1b2c3d4e5f60718", "srcaddr": "203.0.113.9", "dstaddr": "10.0.1.4", "srcport": 40000,
        "dstport": 22, "protocol": 6, "packets": 4, "bytes": 240, "start": 1795953600, "end": 1795953660, "action": "REJECT", "log-status": "OK",
        "vpc-id": "vpc-0123456789abcdef0", "subnet-id": "subnet-0123456789abcdef0", "instance-id": "-", "flow-direction": "ingress"}
ALERT = {"firewall_name": "edge", "availability_zone": "ap-northeast-2a", "event_timestamp": "1795953700", "event": {
    "timestamp": "2026-11-29T16:00:00.000000+0000", "flow_id": 1234, "event_type": "alert", "src_ip": "10.0.1.4", "src_port": 51000,
    "dest_ip": "93.184.216.34", "dest_port": 80, "proto": "TCP", "app_proto": "http",
    "alert": {"action": "blocked", "gid": 1, "signature_id": 2, "rev": 1, "signature": "not matching any HTTP allowlisted FQDNs", "category": "", "severity": 1},
    "http": {"hostname": "blocked.example", "url": "/"}}}


def log_item(kind, record, **changes):
    return json.dumps({"account_id": ACCOUNT, "kind": kind, "region": "ap-northeast-2", "record": record} | changes).encode()


def test_flow_log_record_is_a_cloud_event_with_the_network_fields(context):
    event, = normalize("xoc-cloud", log_item("vpc-flow", FLOW), context)
    validate(event, "c1-event")
    assert event["schema_version"] == "xoc.event/0.5.0" and event["producer"] == "xoc-cloud" and event["range_id"] == "range-01"
    assert event["event"] == {"category": "cloud", "type": "transaction", "action": "reject", "outcome": "blocked", "severity": 40}
    assert event["timestamp"].startswith("2026-11-29T12:01:00") and event["time_basis"] == "source"          # the end of the minute it covers
    assert event["network"] == {"source": {"ip": "203.0.113.9", "port": 40000}, "destination": {"ip": "10.0.1.4", "port": 22}, "protocol": "tcp"}
    cloud = event["cloud"]
    assert len(cloud.pop("event_id")) == 32
    assert cloud == {"service": "vpc-flow-logs", "action": "REJECT", "event_type": "VpcFlowLog", "account_id": ACCOUNT, "region": "ap-northeast-2",
                     "interface_id": "eni-0a1b2c3d4e5f60718", "vpc_id": "vpc-0123456789abcdef0", "subnet_id": "subnet-0123456789abcdef0",
                     "direction": "ingress", "packets": 4, "bytes": 240}                                     # instance-id "-" is left out
    accepted, = normalize("xoc-cloud", log_item("vpc-flow", FLOW | {"action": "ACCEPT", "protocol": "1", "srcport": "0", "dstport": 0, "packets": "7"}), context)
    validate(accepted, "c1-event")
    assert accepted["event"]["outcome"] == "allowed" and accepted["event"]["severity"] == 0 and accepted["network"]["protocol"] == "icmp"
    assert accepted["cloud"]["packets"] == 7 and accepted["event_id"] != event["event_id"]
    other, = normalize("xoc-cloud", log_item("vpc-flow", FLOW | {"protocol": 47}), context)
    assert other["network"]["protocol"] == "47"


def test_firewall_alert_is_a_cloud_event_with_the_rule(context):
    event, = normalize("xoc-cloud", log_item("network-firewall-alert", ALERT), context)
    validate(event, "c1-event")
    assert event["event"] == {"category": "cloud", "type": "alert", "action": "rule-match", "outcome": "blocked", "severity": 80}
    assert event["timestamp"].startswith("2026-11-29T16:00:00") and event["rule"] == {"id": "2", "original_severity": "1"}
    assert event["network"] == {"source": {"ip": "10.0.1.4", "port": 51000}, "destination": {"ip": "93.184.216.34", "port": 80}, "protocol": "tcp"}
    cloud = event["cloud"]
    assert len(cloud.pop("event_id")) == 32
    assert cloud == {"service": "network-firewall", "action": "alert", "event_type": "NetworkFirewallAlert", "account_id": ACCOUNT, "region": "ap-northeast-2",
                     "firewall_name": "edge", "availability_zone": "ap-northeast-2a", "signature": "not matching any HTTP allowlisted FQDNs",
                     "app_protocol": "http", "hostname": "blocked.example"}
    watched = copy.deepcopy(ALERT)
    watched["event"]["alert"].update(action="allowed", severity=3, signature="admin page\nsecond line")
    watched["event"].update(app_proto="failed", tls={"sni": "shop.example"})
    del watched["event"]["http"], watched["event"]["src_port"]
    event, = normalize("xoc-cloud", log_item("network-firewall-alert", watched), context)
    validate(event, "c1-event")
    assert event["event"]["outcome"] == "observed" and event["event"]["severity"] == 20 and event["network"]["source"] == {"ip": "10.0.1.4"}
    assert event["cloud"]["hostname"] == "shop.example" and "app_protocol" not in event["cloud"] and "signature" not in event["cloud"]


@pytest.mark.parametrize("kind, record", [
    ("vpc-flow", FLOW | {"action": "MAYBE"}), ("vpc-flow", FLOW | {"srcaddr": "not-an-address"}), ("vpc-flow", FLOW | {"dstport": 70000}),
    ("vpc-flow", FLOW | {"packets": -1}), ("vpc-flow", FLOW | {"end": "soon"}), ("vpc-flow", FLOW | {"protocol": True}),
    ("vpc-flow", {k: v for k, v in FLOW.items() if k != "bytes"}),
    ("network-firewall-alert", ALERT | {"event": {"event_type": "flow"}}), ("network-firewall-alert", ALERT | {"event": "text"}),
    ("network-firewall-alert", ALERT | {"event": ALERT["event"] | {"alert": {"severity": 9, "signature_id": 2}}}),
    ("network-firewall-alert", ALERT | {"event": ALERT["event"] | {"dest_ip": "nowhere"}}),
    ("network-firewall-alert", ALERT | {"event": ALERT["event"] | {"timestamp": "yesterday"}}),
    ("something-newer", FLOW), (7, FLOW)])
def test_security_log_records_fail_closed(context, kind, record):
    with pytest.raises(XocError):
        normalize("xoc-cloud", log_item(kind, record), context)
    with pytest.raises(XocError):
        normalize("xoc-cloud", log_item("vpc-flow", FLOW, account_id="12"), context)


def test_pull_asks_for_security_logs_and_ingests_them_once(tmp_path):
    """The Core names the kinds it understands; flow records and alerts arrive in the same stream as audit records."""
    store, credentials = Store(tmp_path / "store"), enroll(tmp_path)
    mixed = {"schema": cloud_pull.SCHEMAS[1], "connected": True, "linked": True, "more": False, "next": "s1", "records": [
        {"account_id": ACCOUNT, "record": RECORD},
        {"account_id": ACCOUNT, "kind": "vpc-flow", "region": "ap-northeast-2", "record": FLOW},
        {"account_id": ACCOUNT, "kind": "vpc-flow", "region": "ap-northeast-2", "record": FLOW | {"srcport": 40001}},
        {"account_id": ACCOUNT, "kind": "network-firewall-alert", "region": "ap-northeast-2", "record": ALERT},
        {"account_id": ACCOUNT, "kind": "something-newer", "region": "ap-northeast-2", "record": {}}]}
    assert cloud_pull.pull(store, credentials, lambda *a, **k: mixed) == "ready"
    cloud_pull.pull(store, credentials, lambda *a, **k: mixed)                                          # the same reply again: nothing doubles
    rows = [tuple(r) for r in store.db.execute("SELECT json_extract(event,'$.cloud.service'), json_extract(event,'$.event.outcome') FROM events ORDER BY rowid")]
    assert rows == [("ec2", "success"), ("vpc-flow-logs", "blocked"), ("vpc-flow-logs", "blocked"), ("network-firewall", "blocked")]
    assert store.db.execute("SELECT COUNT(*) FROM records WHERE error IS NOT NULL").fetchone()[0] == 1   # the unknown kind is kept as quarantined evidence
    # What the Core asks Range Control for.
    seen = {}

    class Reply:
        def __enter__(self): return self
        def __exit__(self, *a): return False
        def read(self, n): return json.dumps(reply([], "")).encode()

    def opened(request, context=None, timeout=None):
        seen["url"] = request.full_url
        return Reply()
    import ssl
    import urllib.request
    original, context_maker = urllib.request.urlopen, ssl.create_default_context
    try:
        urllib.request.urlopen = opened
        ssl.create_default_context = lambda cafile=None: type("C", (), {"minimum_version": None, "load_cert_chain": lambda self, *a: None})()
        cloud_pull.fetch(credentials, "c7")
    finally:
        urllib.request.urlopen, ssl.create_default_context = original, context_maker
    assert seen["url"] == "https://rc.test:9443/v1/range/cloud/events?after=c7&limit=500&kinds=vpc-flow%2Cnetwork-firewall-alert"


# ── Pull from Range Control ─────────────────────────────────────────────────
def enroll(tmp_path):
    credentials = tmp_path / "credentials"
    credentials.mkdir()
    for name in ("range-control.url", "client.crt", "client.key", "ca.crt"):
        (credentials / name).write_text("https://rc.test:9443\n" if name.endswith("url") else "x")
    return credentials


def reply(records, nxt, more=False, linked=True, connected=True):
    return {"schema": cloud_pull.SCHEMAS[0], "connected": connected, "linked": linked, "more": more, "next": nxt,
            "records": [{"account_id": ACCOUNT, "record": r} for r in records]}


def test_pull_ingests_once_and_keeps_the_cursor(tmp_path):
    store, credentials, asked = Store(tmp_path / "store"), enroll(tmp_path), []
    first = [RECORD | {"eventID": f"e-{n}"} for n in range(3)]
    pages = {"": reply(first[:2], "c1", more=True), "c1": reply(first[2:], "c2"), "c2": reply([], "c2")}

    def fetch(_, after, limit=cloud_pull.LIMIT):
        asked.append(after)
        return pages[after]
    assert cloud_pull.pull(store, credentials, fetch) == "ready" and asked == ["", "c1"]
    rows = store.db.execute("SELECT producer, json_extract(event,'$.cloud.event_id'), json_extract(event,'$.range_id') FROM events ORDER BY rowid").fetchall()
    assert [tuple(r) for r in rows] == [("xoc-cloud", "e-0", "local"), ("xoc-cloud", "e-1", "local"), ("xoc-cloud", "e-2", "local")]
    assert store.cursor("cloud-audit") == {"after": "c2"}
    assert cloud_pull.pull(store, credentials, fetch) == "ready" and asked[-1] == "c2"
    # A reply that repeats a record (cursor lost on the other side) does not duplicate it.
    pages["c2"] = reply(first[2:], "c2")
    cloud_pull.pull(store, credentials, fetch)
    assert store.db.execute("SELECT COUNT(*) FROM events").fetchone()[0] == 3
    assert store.db.execute("SELECT COUNT(*) FROM records WHERE error IS NOT NULL").fetchone()[0] == 0


def test_pull_states_and_untrusted_replies(tmp_path):
    store, credentials = Store(tmp_path / "store"), enroll(tmp_path)
    assert cloud_pull.pull(store, tmp_path / "absent", lambda *a, **k: 1 / 0) is None                 # not enrolled: no such source, no call
    assert cloud_pull.pull(store, credentials, lambda *a, **k: reply([], "", linked=False)) == "awaiting-file"
    assert cloud_pull.pull(store, credentials, lambda *a, **k: reply([], "", connected=False)) == "awaiting-file"
    for bad in ({}, [], reply([], 5), {**reply([], ""), "schema": "other"}, {**reply([], ""), "records": "x"}):
        with pytest.raises(XocError) as refused:
            cloud_pull.pull(store, credentials, lambda *a, **k: bad)
        assert refused.value.code == "cloud_feed_invalid"
    # A malformed record is kept as quarantined evidence, not dropped, and the cursor still advances.
    cloud_pull.pull(store, credentials, lambda *a, **k: reply([RECORD | {"eventName": "Bad Name"}], "c9"))
    assert store.db.execute("SELECT COUNT(*) FROM records WHERE error IS NOT NULL").fetchone()[0] == 1
    assert store.cursor("cloud-audit") == {"after": "c9"}


def test_oversized_record_keeps_its_identity_without_bodies(tmp_path):
    store, credentials = Store(tmp_path / "store"), enroll(tmp_path)
    big = RECORD | {"requestParameters": {"policy": "x" * (cloud_pull.MAX_RECORD + 10)}}
    cloud_pull.pull(store, credentials, lambda *a, **k: reply([big], "c1"))
    raw, = store.db.execute("SELECT raw FROM records").fetchone()
    kept = json.loads(raw)["record"]
    assert len(raw) < 4096 and kept["requestParameters"] is None and kept["xocBodiesOmitted"] is True and kept["eventID"] == RECORD["eventID"]
    assert store.db.execute("SELECT COUNT(*) FROM events WHERE producer='xoc-cloud'").fetchone()[0] == 1


def test_collector_reports_the_source_and_survives_range_control_being_away(tmp_path, monkeypatch):
    from xocrange.collector import Collector
    c = Collector.__new__(Collector); c.store = Store(tmp_path / "store")
    status = lambda: {r["source"]: r["status"] for r in c.store.status()["sources"]}
    monkeypatch.setattr(cloud_pull, "pull", lambda store: None)
    c.cloud_audit()
    assert "cloud-audit" not in status()                                                    # a Core without enrollment has no such source
    monkeypatch.setattr(cloud_pull, "pull", lambda store: "ready"); c._cloud_next = 0
    c.cloud_audit()
    assert status()["cloud-audit"] == "ready"

    def away(store):
        raise XocError("range_control_unreachable", "x")
    monkeypatch.setattr(cloud_pull, "pull", away); c._cloud_next = 0
    c.cloud_audit()
    assert status()["cloud-audit"] == "offline" and c._cloud_next > __import__("time").monotonic() + 60
    assert c.store.status()["status"] == "ready"                                            # the class server being away is not this SIEM's fault

    def broken(store):
        raise XocError("cloud_feed_invalid", "x")
    monkeypatch.setattr(cloud_pull, "pull", broken); c._cloud_next = 0
    c.cloud_audit()
    assert status()["cloud-audit"] == "cloud_feed_invalid" and c.store.status()["status"] == "degraded"
    monkeypatch.setattr(cloud_pull, "pull", lambda store: None); c._cloud_next = 0
    c.cloud_audit()
    assert "cloud-audit" not in status()                                                    # enrollment removed: the row goes away


# ── SIEM wiring ─────────────────────────────────────────────────────────────
def test_rules_queue_manifest_and_index_know_v05():
    rules = ET.fromstring((ROOT / "components/siem/c1-rules.xml").read_text())
    assert "^xoc.event/0.5.0$" in rules.find("rule[@id='110000']/field[@name='schema_version']").text.split("|")
    base = rules.find("rule[@id='110030']")
    assert base.find("field[@name='producer']").text == "^xoc-cloud$" and base.get("level") == "3"
    for rule in rules.iter("rule"):
        for field in rule.iter("field"):
            assert "[" not in field.text                                                    # OS_Regex has no character classes
    assert "'xoc.event/0.5.0'" in (ROOT / "components/siem/queue.py").read_text()
    manifest = json.loads((ROOT / "src/xocrange/contracts/manifest.json").read_text())
    assert "0.5.0" in json.dumps(manifest)
    from xocrange.indexer import mapping_digest, reexport_scope
    template = json.loads((ROOT / "components/siem-ui/index-template.json").read_text())
    before = copy.deepcopy(template); del before["template"]["mappings"]["properties"]["cloud"]
    assert reexport_scope(mapping_digest(before), template) == ("xoc-cloud",)             # only cloud events are exported again
    fields = set(template["template"]["mappings"]["properties"]["cloud"]["properties"])
    event, = normalize("xoc-cloud", item(), Context("community", "range-01", "cloud-audit", "fixture://cloud/1", "2026-11-29T11:02:10Z"))
    assert set(event["cloud"]) <= fields


def test_access_document_keeps_addresses_and_names_and_drops_everything_else(tmp_path):
    """ADR 0015 §3: what the host observer publishes for the practice-cloud page. Values from Range Control are checked."""
    from xocrange import cloud_pull
    from xocrange.errors import XocError
    assert cloud_pull.access(tmp_path, fetch=lambda c: 1/0) is None                       # not enrolled: Range Control is not asked
    for name in ('range-control.url', 'client.crt', 'client.key', 'ca.crt'):
        (tmp_path/name).write_text('x')
    reply = {'schema': 'xoc.range-cloud/0.1.0', 'connected': True, 'linked': True, 'endpoint_url': 'https://cloud.example.lab:4567',
             'console_url': 'https://cloud.example.lab:4567/console/', 'credentials_url': 'javascript:alert(1)', 'secret': 'x',
             'accounts': [{'class': '1반', 'account_id': '235015505978', 'user_name': 'student', 'secret_access_key': 'never'},
                          {'class': '1반', 'account_id': '<script>', 'user_name': 'student'}, 'x']}
    value = cloud_pull.access(tmp_path, fetch=lambda c: reply)
    assert value['schema_version'] == 'xoc.cloud-access/0.1.0' and value['state'] == 'ready' and value['connected'] is True and value['linked'] is True
    assert value['accounts'] == [{'account_id': '235015505978', 'user_name': 'student', 'class': '1반'}]
    assert value['endpoint_url'] == 'https://cloud.example.lab:4567' and value['credentials_url'] is None
    assert set(value) == {'schema_version', 'observed_at', 'state', 'connected', 'linked', 'endpoint_url', 'console_url', 'credentials_url', 'accounts'}

    def fails(code):
        def fetch(credentials):
            raise XocError(code, 'x')
        return fetch
    assert cloud_pull.access(tmp_path, fetch=fails('cloud_feed_absent')) is None            # an older Range Control: no entry
    assert cloud_pull.access(tmp_path, fetch=fails('range_control_unreachable'))['state'] == 'unreachable'
    assert cloud_pull.access(tmp_path, fetch=fails('cloud_feed_refused'))['state'] == 'refused'
    assert cloud_pull.access(tmp_path, fetch=lambda c: {'schema': 'other'})['state'] == 'refused'


def test_observer_refreshes_the_access_document_once_a_minute_and_keeps_the_last_addresses(tmp_path):
    import json
    from datetime import datetime, timedelta, timezone
    from xocrange import cloud_pull
    from xocrange.errors import XocError
    target, credentials = tmp_path/'cloud.json', tmp_path/'credentials'
    credentials.mkdir()
    publish = lambda value: target.write_text(json.dumps(value))
    reply = {'schema': 'xoc.range-cloud/0.1.0', 'connected': True, 'linked': True, 'endpoint_url': 'https://cloud.example.lab:4567', 'console_url': None,
             'credentials_url': None, 'accounts': [{'class': '1반', 'account_id': '235015505978', 'user_name': 'student'}]}
    asked = []
    def fetch(c):
        asked.append(1)
        return reply
    def away(c):
        raise XocError('range_control_unreachable', 'x')
    start = datetime(2026, 11, 30, tzinfo=timezone.utc)
    target.write_text('left over')
    assert cloud_pull.refresh_access(target, publish, credentials, fetch, start) == 'absent' and not target.exists() and not asked   # not enrolled
    for name in ('range-control.url', 'client.crt', 'client.key', 'ca.crt'):
        (credentials/name).write_text('x')
    assert cloud_pull.refresh_access(target, publish, credentials, fetch, start) == 'ready' and len(asked) == 1
    assert cloud_pull.refresh_access(target, publish, credentials, fetch, start + timedelta(seconds=30)) == 'fresh' and len(asked) == 1
    assert cloud_pull.refresh_access(target, publish, credentials, away, start + timedelta(seconds=70)) == 'unreachable'
    kept = json.loads(target.read_text())
    assert kept['state'] == 'unreachable' and kept['endpoint_url'] == reply['endpoint_url'] and kept['accounts'][0]['account_id'] == '235015505978'
    assert kept['observed_at'] == (start + timedelta(seconds=70)).isoformat()
    assert cloud_pull.refresh_access(target, publish, credentials, fetch, start + timedelta(seconds=140)) == 'ready' and json.loads(target.read_text())['state'] == 'ready'
    def gone(c):
        raise XocError('cloud_feed_absent', 'x')
    assert cloud_pull.refresh_access(target, publish, credentials, gone, start + timedelta(seconds=210)) == 'absent' and not target.exists()
