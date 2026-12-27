"""The practice cloud on the Core's own machine (ADR 0015, revision of 2026-12-04): Core reads it on the loopback
in the shapes Range Control uses for a shared cloud. No cloud code is in Core; the cloud here is a small HTTP stand-in."""
import json
import os
import threading
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

from xocrange import cloud_local, cloud_pull
from xocrange.errors import XocError
from xocrange.event_store import Store

from test_cloud_events import ALERT, FLOW, RECORD

ACCOUNT = RECORD["userIdentity"]["accountId"]
CA = "-----BEGIN CERTIFICATE-----\nMIIBszCCAVmgAwIBAgIUexample\n-----END CERTIFICATE-----\n"


class Cloud:
    """The administration API of a practice cloud: one account, audit records and security logs by sequence."""
    def __init__(self):
        self.token, self.status, self.audit, self.logs, self.asked = "t-1", "active", [], [], []
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def do_GET(self):
                outer.asked.append(self.path)
                if self.headers.get("authorization") != "Bearer " + outer.token:
                    return self.answer(401, {"error": {"code": "Unauthorized"}})
                path, _, query = self.path.partition("?")
                values = dict(part.split("=") for part in query.split("&") if part)
                if path == f"/_xoc/accounts/{ACCOUNT}":
                    return self.answer(200, {"account_id": ACCOUNT, "account_name": "learner", "status": outer.status,
                                             "secret_access_key": "never-asked-for"})
                feed = {f"/_xoc/accounts/{ACCOUNT}/events": outer.audit, f"/_xoc/accounts/{ACCOUNT}/security-logs": outer.logs}.get(path)
                if feed is None:
                    return self.answer(404, {"error": {"code": "NoSuchAccount"}})
                after, limit = int(values["after"]), int(values["limit"])
                page = feed[after:after + limit]
                self.answer(200, {"records": page, "next": after + len(page), "more": after + len(page) < len(feed)})

            def answer(self, code, value):
                body = json.dumps(value).encode()
                self.send_response(code)
                self.send_header("content-length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        self.server = HTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def settings(self, folder):
        value = {"schema": cloud_local.SCHEMA, "api": f"http://127.0.0.1:{self.server.server_port}",
                 "endpoint_url": "https://cloud.core2.lab:4567", "console_url": "https://cloud.core2.lab:4567/console/",
                 "account_id": ACCOUNT, "user_name": "admin", "address": "192.0.2.11", "public_range": "198.18.0.0/16",
                 "credentials_file": str(folder / "learner.json")}
        (folder / "local.json").write_text(json.dumps(value))
        (folder / "ca.crt").write_text(CA)
        token = folder / "admin.token"
        token.write_text(self.token + "\n")
        token.chmod(0o600)
        return value


@pytest.fixture
def cloud(tmp_path, monkeypatch):
    value = Cloud()
    folder = tmp_path / "cloud"
    folder.mkdir()
    value.folder = folder
    value.settings(folder)
    monkeypatch.setattr(cloud_local, "LOCAL", folder)
    yield value
    value.server.shutdown()


def test_settings_are_checked_and_hold_no_secret(cloud):
    local = cloud_local.settings()
    assert local["account_id"] == ACCOUNT and not any("secret" in k or "password" in k or "token" in k for k in local)
    for change in ({"api": "http://203.0.113.5:4566"}, {"api": "https://127.0.0.1:4566"}, {"endpoint_url": "http://cloud.core2.lab"},
                   {"account_id": "12"}, {"user_name": "a b"}, {"schema": "other"}):
        (cloud.folder / "local.json").write_text(json.dumps({**local, **change}))
        assert cloud_local.settings() is None                                   # the API is the loopback only; names are checked
    (cloud.folder / "local.json").write_text("not json")
    assert cloud_local.settings() is None


def test_the_core_shows_its_own_cloud_without_an_enrollment(cloud, tmp_path):
    """No Range Control is involved: the access document comes from the local cloud and says so."""
    value = cloud_pull.access(tmp_path / "not-enrolled")
    assert value["state"] == "ready" and value["local"] is True and value["connected"] is True and value["linked"] is True
    assert value["endpoint_url"] == "https://cloud.core2.lab:4567" and value["credentials_url"] is None
    assert value["accounts"] == [{"account_id": ACCOUNT, "user_name": "admin", "class": "-"}]
    assert value["hosts_line"] == "192.0.2.11 cloud.core2.lab" and value["route"] == "198.18.0.0/16 via 192.0.2.11" and value["ca_certificate"] == CA
    assert "never-asked-for" not in json.dumps(value) and "t-1" not in json.dumps(value)        # nothing secret reaches the platform's document
    cloud.status = "suspended"
    assert cloud_pull.access(tmp_path / "not-enrolled")["accounts"] == []                       # a suspended account is not offered
    (cloud.folder / "ca.crt").write_text("<script>")
    assert cloud_pull.access(tmp_path / "not-enrolled")["ca_certificate"] is None               # only a certificate is passed on


def test_a_local_cloud_that_is_down_keeps_its_addresses_on_the_page(cloud, tmp_path):
    cloud.server.shutdown()
    cloud.server.server_close()
    value = cloud_pull.access(tmp_path / "not-enrolled")
    assert value["state"] == "unreachable" and value["local"] is True and value["connected"] is True
    assert value["endpoint_url"] == "https://cloud.core2.lab:4567" and value["accounts"] == [] and value["hosts_line"]
    assert cloud_local.status()["status"] == "offline"


def test_the_token_file_must_be_private_and_a_wrong_token_is_a_refusal(cloud, tmp_path):
    (cloud.folder / "admin.token").chmod(0o644)
    assert cloud_pull.access(tmp_path / "not-enrolled")["state"] == "refused" and not cloud.asked      # not even sent
    (cloud.folder / "admin.token").chmod(0o600)
    cloud.token = "t-2"                                                                                 # replaced on the cloud's side
    assert cloud_pull.access(tmp_path / "not-enrolled")["state"] == "refused"
    with pytest.raises(XocError) as refused:
        cloud_local.fetch_events(cloud_local.settings(), "")
    assert refused.value.code == "cloud_feed_refused"


def test_the_observer_switches_between_the_school_cloud_and_the_local_one(cloud, tmp_path):
    target, published = tmp_path / "cloud.json", []
    publish = lambda value: (published.append(value), target.write_text(json.dumps(value)))
    start = datetime(2026, 12, 4, 9, 0, tzinfo=timezone.utc)
    assert cloud_pull.refresh_access(target, publish, tmp_path / "not-enrolled", None, start) == "ready" and published[-1]["local"] is True
    asked = len(cloud.asked)
    assert cloud_pull.refresh_access(target, publish, tmp_path / "not-enrolled", None, start + timedelta(seconds=30)) == "fresh" and len(cloud.asked) == asked
    # The local cloud is removed: the document does not stay "fresh" on its old kind, and an unenrolled Core has nothing to show.
    (cloud.folder / "local.json").unlink()
    assert cloud_pull.refresh_access(target, publish, tmp_path / "not-enrolled", None, start + timedelta(seconds=40)) == "absent" and not target.exists()


def test_records_of_the_local_cloud_reach_the_siem_once(cloud, tmp_path):
    cloud.audit = [RECORD | {"eventID": f"e-{n}"} for n in range(3)]
    cloud.logs = [{"kind": "vpc-flow", "region": "ap-northeast-2", "record": FLOW},
                  {"kind": "something-newer", "region": "ap-northeast-2", "record": {}},
                  {"kind": "network-firewall-alert", "region": "ap-northeast-2", "record": ALERT}]
    store = Store(tmp_path / "store")
    store.set_cursor("cloud-audit", {"after": "eyJhIjp7fX0"})                  # a cursor Range Control issued earlier: another cloud's positions
    assert cloud_pull.pull(store, tmp_path / "not-enrolled") == "ready"
    rows = [tuple(r) for r in store.db.execute("SELECT producer, json_extract(event,'$.cloud.service'), json_extract(event,'$.range_id') FROM events ORDER BY rowid")]
    assert rows == [("xoc-cloud", "ec2", "local")] * 3 + [("xoc-cloud", "vpc-flow-logs", "local"), ("xoc-cloud", "network-firewall", "local")]
    assert store.cursor("cloud-audit") == {"after": "local:3:3"}                # the unknown kind is passed over, not held back
    cloud.audit.append(RECORD | {"eventID": "e-3"})
    assert cloud_pull.pull(store, tmp_path / "not-enrolled") == "ready"
    assert store.db.execute("SELECT COUNT(*) FROM events").fetchone()[0] == 6 and store.cursor("cloud-audit") == {"after": "local:4:3"}
    assert "after=3&" in cloud.asked[-2] and "after=3&" in cloud.asked[-1]      # asked from where it stopped
    # The cloud is removed and the Core is enrolled: the local position is not sent to Range Control.
    (cloud.folder / "local.json").unlink()
    from test_cloud_events import enroll, reply
    seen = []
    assert cloud_pull.pull(store, enroll(tmp_path), lambda _, after, **k: (seen.append(after), reply([], "c1"))[1]) == "ready" and seen == [""]


def test_a_page_larger_than_asked_and_a_position_that_goes_back_are_refused(cloud):
    local = cloud_local.settings()
    answers = {"events": {"records": [RECORD] * 5, "next": 5, "more": False}, "security-logs": {"records": [], "next": 0, "more": False}}
    call = lambda _local, path, *a, **k: answers[path.split("/")[-1].split("?")[0]]
    assert len(cloud_local.fetch_events(local, "", limit=2, call=call)["records"]) == 2
    for bad in ({"records": [], "next": -1}, {"records": [], "next": "7"}, {"records": "x", "next": 1}, [], {"records": [], "next": True}):
        answers["events"] = bad
        with pytest.raises(XocError) as refused:
            cloud_local.fetch_events(local, "local:3:0", call=call)
        assert refused.value.code == "cloud_feed_invalid"


def test_install_needs_a_known_tier_and_the_cloud_package(tmp_path):
    package = tmp_path / "xocrange_cloud"
    (package / "deploy").mkdir(parents=True)
    (package / "src" / "xoccloud").mkdir(parents=True)
    (package / "deploy" / "install.sh").write_text("#!/bin/bash\n")
    assert cloud_local.plan(tmp_path, package, "192.0.2.11", "core2.lab", "community", kvm=True)[1] == "cloud.core2.lab"   # ADR 0031
    for tier in (None, "other"):
        with pytest.raises(XocError) as refused:
            cloud_local.plan(tmp_path, package, "192.0.2.11", "core2.lab", tier)
        assert refused.value.code == "cloud_not_licensed"
    with pytest.raises(XocError) as refused:
        cloud_local.plan(tmp_path, tmp_path, "192.0.2.11", "core2.lab", "live-fire")
    assert refused.value.code == "cloud_package"
    with pytest.raises(XocError) as refused:
        cloud_local.plan(tmp_path, package, "core.example", "core2.lab", "live-fire")
    assert refused.value.code == "cloud_network"
    argv, name = cloud_local.plan(tmp_path, package, "192.0.2.11", "core2.lab", "live-fire", kvm=True)
    assert name == "cloud.core2.lab" and argv[:2] == ["bash", str(package / "deploy" / "install.sh")]
    assert argv[argv.index("--address") + 1] == "192.0.2.11" and argv[argv.index("--driver") + 1] == "kvm" and "--gateway" not in argv
    argv, name = cloud_local.plan(tmp_path, package, "192.0.2.11", None, "joint-force", kvm=False)
    assert name == "cloud.xoc.range" and argv[argv.index("--driver") + 1] == "tcg"


def test_credentials_and_install_are_for_root(cloud):
    if os.geteuid() == 0:
        pytest.skip("runs as an ordinary user")
    for call in (cloud_local.credentials, lambda: cloud_local.install("/", "/", "192.0.2.11", None, "live-fire")):
        with pytest.raises(XocError) as refused:
            call()
        assert refused.value.code == "root_required"
