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


# ── Pull from Range Control ─────────────────────────────────────────────────
def enroll(tmp_path):
    credentials = tmp_path / "credentials"
    credentials.mkdir()
    for name in ("range-control.url", "client.crt", "client.key", "ca.crt"):
        (credentials / name).write_text("https://rc.test:9443\n" if name.endswith("url") else "x")
    return credentials


def reply(records, nxt, more=False, linked=True, connected=True):
    return {"schema": cloud_pull.SCHEMA, "connected": connected, "linked": linked, "more": more, "next": nxt,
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
