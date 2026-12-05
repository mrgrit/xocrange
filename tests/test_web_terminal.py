"""Browser terminal of the lab (ADR 0016): tickets, shells that survive a dropped connection, the entrance route."""
import asyncio
import importlib.util
import json
import shutil
import time
import urllib.error
import urllib.request
from pathlib import Path

import pytest
import yaml

from xocrange.errors import XocError
from xocrange.planner import plan

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("xoc_web_terminal", ROOT / "components/web-terminal/server.py")
server = importlib.util.module_from_spec(spec)
spec.loader.exec_module(server)
KEY = b"k" * 64


def test_a_ticket_is_signed_short_lived_and_usable_once():
    seen, now = {}, 1_800_000_000
    ticket = server.issue(KEY, "alice", "attacker", now)
    assert server.verify(ticket, KEY, seen, now + 5) == ("alice", "attacker")
    for bad, reason, at in ((ticket, "used", now + 6),                                           # replay
                            (server.issue(KEY, "alice", "attacker", now), "expired", now + 31),
                            (server.issue(b"x" * 64, "alice", "attacker", now), "ticket", now),      # another key
                            (ticket[:-1] + ("0" if ticket[-1] != "0" else "1"), "ticket", now),
                            (server.issue(KEY, "alice", "attacker", now + 3600), "expired", now),     # claims to live longer than a ticket can
                            (server.issue(KEY, "a b", "attacker", now), "ticket", now),
                            (server.issue(KEY, "alice", "../host", now), "ticket", now),
                            (server.issue(KEY, "alice", "attacker", now, nonce="zz"), "ticket", now),
                            ("", "ticket", now), (None, "ticket", now), ("x" * 2000, "ticket", now)):
        with pytest.raises(server.Refused) as refused:
            server.verify(bad, KEY, seen, at)
        assert str(refused.value) == reason
    assert len(seen) == 1 and not server.verify(server.issue(KEY, "bob", "office-pc", now + 100), KEY, seen, now + 100) is None and len(seen) == 1   # old nonces are forgotten


def test_settings_accept_only_addresses_ports_and_a_lab_account(tmp_path):
    good = {"username": "student", "targets": {"attacker": {"host": "10.20.30.202", "port": 22}}}
    (tmp_path / "ticket.key").write_text("a" * 64 + "\n")
    (tmp_path / "config.json").write_text(json.dumps(good))
    assert server.settings(tmp_path) == {"targets": {"attacker": ("10.20.30.202", 22)}, "username": "student", "key": b"a" * 64, "asks": frozenset(), "consoles": {}}
    with_host = {**good, "targets": {**good["targets"], "host": {"host": "10.20.30.254", "port": 22, "login": "ask"}}}
    (tmp_path / "config.json").write_text(json.dumps(with_host))
    assert server.settings(tmp_path)["asks"] == {"host"} and server.settings(tmp_path)["targets"]["host"] == ("10.20.30.254", 22)
    (tmp_path / "config.json").write_text(json.dumps({**good, "targets": {"host": {"host": "10.20.30.254", "port": 22, "login": "key"}}}))
    with pytest.raises(ValueError):
        server.settings(tmp_path)
    for change in ({"username": "root; id"}, {"targets": {"attacker": {"host": "host.example -oProxyCommand=id", "port": 22}}},
                   {"targets": {"attacker": {"host": "10.20.30.202", "port": "22"}}}, {"targets": {"Bad Name": {"host": "10.20.30.202", "port": 22}}}):
        (tmp_path / "config.json").write_text(json.dumps({**good, **change}))
        with pytest.raises(ValueError):
            server.settings(tmp_path)
    (tmp_path / "config.json").write_text(json.dumps(good))
    (tmp_path / "ticket.key").write_text("short\n")
    with pytest.raises(ValueError):
        server.settings(tmp_path)


def test_the_ssh_command_never_carries_the_password_and_uses_no_user_configuration():
    argv = server.command("10.20.30.202", 22, "student")
    assert argv[0] == "ssh" and argv[-2:] == ["student@10.20.30.202", server.REMOTE] and "-F" in argv and argv[argv.index("-F") + 1] == "none"
    assert "PubkeyAuthentication=no" in argv and "StrictHostKeyChecking=accept-new" in argv
    assert server.ENVIRONMENT["SSH_ASKPASS"] == "/app/askpass.sh" and server.ENVIRONMENT["SSH_ASKPASS_REQUIRE"] == "force"
    assert not any("sshpass" in a for a in argv) and set(server.ENVIRONMENT) == {"PATH", "HOME", "TERM", "LANG", "SSH_ASKPASS", "SSH_ASKPASS_REQUIRE"}
    assert "cat /run/xoc-terminal/password" in (ROOT / "components/web-terminal/askpass.sh").read_text()


def test_static_page_is_served_from_a_fixed_list_with_a_content_policy():
    status, kind, body, headers = server.page("/terminal/")
    assert status == 200 and kind.startswith("text/html") and b"/terminal/assets/terminal.js" in body
    assert "frame-ancestors 'self'" in headers["Content-Security-Policy"] and "script-src 'self'" in headers["Content-Security-Policy"]
    assert "unsafe-inline" not in headers["Content-Security-Policy"].split("script-src")[1].split(";")[0]
    assert server.page("/terminal/assets/xterm.js")[0] == 200 and server.page("/terminal/health")[2] == b"ok\n"
    for path in ("/terminal/assets/../server.py", "/terminal/assets/index.html", "/terminal/server.py", "/", "/core/", "/terminal/assets/LICENSE.xterm.txt"):
        assert server.page(path)[0] == 404
    assert server.page("/terminal/ws") is None
    declared = yaml.safe_load((ROOT / "components/web-terminal/component.yaml").read_text())["build_inputs"]
    assert {"static/" + name for name in server.ASSETS} | {"static/index.html"} <= set(declared)        # every served file is a declared build input


async def _serve(config, monkeypatch, command=None, home=None):
    """The real server loop on a free local port, with `sh` standing in for the SSH client."""
    from websockets.asyncio.server import serve
    loop = asyncio.get_running_loop()
    terminals = server.Terminals(config, loop, command=command or (lambda host, port, user: ["sh", "-i"]),
                                 environment={"PATH": "/usr/bin:/bin", "PS1": "$ ", "HOME": str(home or "/tmp"), "TERM": "dumb", "ENV": "", "LANG": "C.UTF-8"})
    listener = await serve(lambda websocket: server.serve_terminal(websocket, terminals), "127.0.0.1", 0,
                           process_request=lambda connection, request: server.respond(terminals, request), compression=None)
    return listener, terminals, listener.sockets[0].getsockname()[1]


async def _open(port, ticket, fresh=False, origin=None):
    from websockets.asyncio.client import connect
    socket = await connect(f"ws://127.0.0.1:{port}/terminal/ws", origin=origin or f"https://127.0.0.1:{port}", compression=None)
    await socket.send(json.dumps({"ticket": ticket, "fresh": fresh}))
    return socket


async def _until(socket, text, seconds=10):
    seen, end = b"", time.monotonic() + seconds
    while text not in seen:
        chunk = await asyncio.wait_for(socket.recv(), max(0.1, end - time.monotonic()))
        if isinstance(chunk, bytes):
            seen += chunk
    return seen


def test_a_shell_survives_a_dropped_connection_and_comes_back_with_its_output(monkeypatch):
    config = {"targets": {"attacker": ("10.20.30.202", 22)}, "username": "student", "key": KEY}

    async def scenario():
        from websockets.exceptions import ConnectionClosed
        listener, terminals, port = await _serve(config, monkeypatch)
        try:
            # The page and a refusal over plain HTTP on the same port.
            page = await asyncio.to_thread(lambda: urllib.request.urlopen(f"http://127.0.0.1:{port}/terminal/").read())
            assert b"xterm.js" in page
            with pytest.raises(urllib.error.HTTPError) as missing:
                await asyncio.to_thread(lambda: urllib.request.urlopen(f"http://127.0.0.1:{port}/terminal/assets/nothing.js"))
            assert missing.value.code == 404

            first = await _open(port, server.issue(KEY, "alice", "attacker"))
            assert json.loads(await first.recv()) == {"state": "attached", "resumed": False, "target": "attacker"}
            await first.send(json.dumps({"resize": [100, 30]}))
            await first.send(b"KEPT=still-here; echo mark-$((40+2))\n")
            await _until(first, b"mark-42")
            await first.close()                                                     # the browser tab goes away
            await asyncio.sleep(0.2)
            assert ("alice", "attacker") in terminals.sessions                      # the shell does not

            second = await _open(port, server.issue(KEY, "alice", "attacker"))
            assert json.loads(await second.recv())["resumed"] is True
            assert b"mark-42" in await _until(second, b"mark-42")                   # the output on record is replayed
            await second.send(b"echo $KEPT\n")
            await _until(second, b"still-here")                                     # and it is the same shell

            # Another user gets a shell of their own; a ticket cannot be used twice; a foreign page is refused.
            other = await _open(port, server.issue(KEY, "bob", "attacker"))
            assert json.loads(await other.recv())["resumed"] is False
            await other.send(b"echo ${KEPT:-nothing-of-alice}\n")
            await _until(other, b"nothing-of-alice")
            used = server.issue(KEY, "carol", "attacker")
            await (await _open(port, used)).close()
            for ticket, origin, code in ((used, None, 4401), ("forged", None, 4401), (server.issue(KEY, "dave", "office-pc"), None, 4401),
                                         (server.issue(KEY, "erin", "attacker"), "https://elsewhere.example", 4403),
                                         (server.issue(KEY, "erin", "attacker"), f"http://127.0.0.1:{port}", 4403)):
                with pytest.raises(ConnectionClosed) as closed:
                    refused = await _open(port, ticket, origin=origin)
                    await asyncio.wait_for(refused.recv(), 5)
                assert closed.value.rcvd.code == code

            # A second tab of the same user takes the shell over; the first is told so.
            third = await _open(port, server.issue(KEY, "alice", "attacker"))
            assert json.loads(await third.recv())["resumed"] is True
            with pytest.raises(ConnectionClosed) as taken:
                while True:
                    await asyncio.wait_for(second.recv(), 5)
            assert (taken.value.rcvd.code, taken.value.rcvd.reason) == (4001, "replaced")

            # "New session" ends the old shell and starts another; a shell that exits tells the browser.
            fresh = await _open(port, server.issue(KEY, "alice", "attacker"), fresh=True)
            assert json.loads(await fresh.recv())["resumed"] is False
            await fresh.send(b"echo ${KEPT:-gone}\n")
            await _until(fresh, b"gone")
            await fresh.send(b"exit\n")
            with pytest.raises(ConnectionClosed) as ended:
                while True:
                    await asyncio.wait_for(fresh.recv(), 5)
            assert ended.value.rcvd.code == 4000 and ("alice", "attacker") not in terminals.sessions

            # A shell nobody came back to is closed after the idle time.
            await other.close()
            await asyncio.sleep(0.2)
            terminals.sessions[("bob", "attacker")].detached_at -= server.IDLE_SECONDS + 1
            terminals.sweep()
            assert ("bob", "attacker") not in terminals.sessions
        finally:
            for session in list(terminals.sessions.values()):
                session.close()
            listener.close()
            await listener.wait_closed()
            await asyncio.sleep(0.6)                                                # children are reaped
    asyncio.run(scenario())


def test_shell_marks_become_a_list_of_commands_with_status_and_output():
    """The marks may be cut anywhere between two reads; what is kept is text, bounded, and never a full-screen program's screen."""
    import base64
    start = lambda text: b"\x1b]133;C;" + base64.b64encode(("  42  " + text).encode()) + b"\x07"
    end = lambda code: b"\x1b]133;D;" + str(code).encode() + b"\x07"
    stream = (end(0) + b"prompt$ " + start("nmap -sT 10.20.30.1") + b"\x1b[1mStarting\x1b[0m Nmap\r\n80/tcp open\r\n" + end(0)
              + b"prompt$ " + start("ls /nope") + b"ls: cannot access\r\n" + end(2)
              + b"prompt$ " + start("wget x") + b"10%\r50%\r100% done\r\nab\bc\r\n" + end(0)
              + b"prompt$ " + start("vim notes.txt") + b"\x1b[?1049h\x1b[2Jsecret screen\x1b[?1049l" + end(0)
              + b"prompt$ " + start("yes") + b"y\r\n" * 40000 + end(130) + b"prompt$ ")
    for size in (1, 7, 4096, len(stream)):
        records = server.Records()
        for at in range(0, len(stream), size):
            records.feed(stream[at:at + size])
        got = [(r["command"], r["exit"], r["output"] if len(r["output"]) < 60 else len(r["output"]), r["interactive"], r["truncated"]) for r in records.items]
        assert got == [("nmap -sT 10.20.30.1", 0, "Starting Nmap\n80/tcp open", False, False), ("ls /nope", 2, "ls: cannot access", False, False),
                       ("wget x", 0, "100% done\nac", False, False), ("vim notes.txt", 0, "", True, False),
                       ("yes", 130, got[4][2], False, True)], size
        assert got[4][2] <= server.RECORD_OUTPUT and [r["id"] for r in records.items] == [1, 2, 3, 4, 5]
    many = server.Records()
    for n in range(server.RECORDS + 20):
        many.feed(start(f"echo {n}") + b"x\r\n" + end(0))
    assert len(many.items) == server.RECORDS and many.items[-1]["command"] == f"echo {server.RECORDS + 19}"
    odd = server.Records()
    odd.feed(start("first") + b"out\r\n" + start("second") + b"more\r\n" + end(1) + b"\x1b]133;C;!!notbase64!!\x07" + b"\x1b]133;D;abc\x07" + b"\x1b]133;C;" + b"A" * 9000)
    assert [(r["command"], r["exit"]) for r in odd.items] == [("first", None), ("second", 1)]      # a missing end mark closes the command; rubbish is ignored
    assert server.plain(b"\x1b]0;title\x07\x1b[31mred\x1b[0m \x1b[2Ktext\x00\x07") == "red text"


@pytest.mark.skipif(shutil.which("bash") is None, reason="needs bash")
def test_a_real_shell_is_recorded_and_only_its_user_reads_the_list(monkeypatch, tmp_path):
    """The remote command as it runs on an endpoint, here with a local bash: the list holds what was typed, the exit
    status and the output, and it is given only for a ticket of the same user and endpoint."""
    config = {"targets": {"attacker": ("10.20.30.202", 22)}, "username": "student", "key": KEY}

    def records(port, ticket, forget=False):
        request = urllib.request.Request(f"http://127.0.0.1:{port}/terminal/records", headers={"X-Xoc-Ticket": ticket, **({"X-Xoc-Forget": "1"} if forget else {})})
        try:
            with urllib.request.urlopen(request) as reply:
                return reply.status, json.loads(reply.read())
        except urllib.error.HTTPError as problem:
            return problem.code, json.loads(problem.read())

    async def scenario():
        listener, terminals, port = await _serve(config, monkeypatch, command=lambda *a: ["bash", "-c", server.REMOTE], home=tmp_path)
        try:
            alice = await _open(port, server.issue(KEY, "alice", "attacker"))
            await alice.recv()
            await asyncio.sleep(1.0)
            for line in (b"echo web-$((6*7))\n", b"ls /no-such-directory\n", b"\n", b"printf 'one\\ntwo\\n' | sort -r\n"):
                await alice.send(line)
                await asyncio.sleep(0.6)
            status, value = await asyncio.to_thread(records, port, server.issue(KEY, "alice", "attacker"))
            assert status == 200 and value["schema"] == "xoc.terminal-records/0.1.0" and value["target"] == "attacker"
            assert [(r["command"], r["exit"], r["output"]) for r in value["records"]] == [
                ("echo web-$((6*7))", 0, "web-42"), ("ls /no-such-directory", 2, value["records"][1]["output"]), ("printf 'one\\ntwo\\n' | sort -r", 0, "two\none")]
            assert "No such file" in value["records"][1]["output"] and all(isinstance(r["at"], int) for r in value["records"])
            # Another user, a used ticket, a forged one, none at all: no list.
            assert (await asyncio.to_thread(records, port, server.issue(KEY, "bob", "attacker")))[1]["records"] == []
            used = server.issue(KEY, "alice", "attacker")
            assert (await asyncio.to_thread(records, port, used))[0] == 200
            for ticket in (used, "forged.00", ""):
                assert (await asyncio.to_thread(records, port, ticket))[0] == 403
            # The list outlives the shell, and the user can empty it.
            await alice.send(b"exit\n")
            await asyncio.sleep(0.8)
            assert ("alice", "attacker") not in terminals.sessions
            assert len((await asyncio.to_thread(records, port, server.issue(KEY, "alice", "attacker")))[1]["records"]) == 3
            assert len((await asyncio.to_thread(records, port, server.issue(KEY, "alice", "attacker"), True))[1]["records"]) == 3
            assert (await asyncio.to_thread(records, port, server.issue(KEY, "alice", "attacker")))[1]["records"] == []
            terminals.records[("alice", "attacker")].touched -= server.RECORD_HOURS * 3600 + 1
            terminals.sweep()
            assert ("alice", "attacker") not in terminals.records                   # forgotten after the keeping time
        finally:
            for session in list(terminals.sessions.values()):
                session.close()
            listener.close()
            await listener.wait_closed()
            await asyncio.sleep(0.6)
    asyncio.run(scenario())


def test_the_number_of_shells_is_bounded(monkeypatch):
    async def scenario():
        loop = asyncio.get_running_loop()
        terminals = server.Terminals({"targets": {"attacker": ("10.20.30.202", 22)}, "username": "student", "key": KEY}, loop,
                                     command=lambda *a: ["sleep", "30"], environment={"PATH": "/usr/bin:/bin"})
        monkeypatch.setattr(server, "SESSIONS", 3)
        try:
            held = [terminals.open(f"user{n}", "attacker")[0] for n in range(3)]
            for session in held:
                session.attach()                                                    # all three are in use
            with pytest.raises(server.Refused) as busy:
                terminals.open("user9", "attacker")
            assert str(busy.value) == "busy"
            held[1].detach(held[1].client)                                          # one browser left: its place can be taken
            assert terminals.open("user9", "attacker")[1] is False and ("user1", "attacker") not in terminals.sessions
            with pytest.raises(server.Refused):
                terminals.open("user0", "nowhere")
        finally:
            for session in list(terminals.sessions.values()):
                session.close()
            await asyncio.sleep(0.6)
    asyncio.run(scenario())


def test_the_planner_accepts_only_the_reviewed_terminal(tmp_path):
    """The terminal sits on the external network only, unprivileged and read-only; any other shape is refused."""
    checkout = tmp_path / "checkout"
    shutil.copytree(ROOT / "components", checkout / "components", ignore=shutil.ignore_patterns("__pycache__"))
    for name in ("presets", "modules", "contents"):
        if (ROOT / name).is_dir():
            shutil.copytree(ROOT / name, checkout / name, ignore=shutil.ignore_patterns("__pycache__"))
    compose = plan(checkout, preset="security-path", include=["web-terminal", "attacker", "management"], allow_experimental=True)["compose"]
    terminal = compose["services"]["terminal"]
    assert terminal["networks"] == {"ext": {"ipv4_address": "10.20.30.21"}} and "ports" not in terminal and "cap_add" not in terminal
    assert terminal["read_only"] is True and terminal["cap_drop"] == ["ALL"] and terminal["user"] == "65532:65532"
    assert not any("docker.sock" in volume for volume in terminal["volumes"])
    path = checkout / "components/web-terminal/compose.yaml"
    for change in (lambda s: s.update(privileged=True), lambda s: s["volumes"].append("/var/run/docker.sock:/var/run/docker.sock"),
                   lambda s: s.update(user="0:0"), lambda s: s["networks"].update(int={})):
        fragment = yaml.safe_load((ROOT / "components/web-terminal/compose.yaml").read_text())
        change(fragment["services"]["terminal"])
        path.write_text(yaml.safe_dump(fragment))
        with pytest.raises(XocError) as error:
            plan(checkout, preset="security-path", include=["web-terminal", "management"], allow_experimental=True)
        assert error.value.code == "schema_violation"


def test_the_entrance_sends_only_the_terminal_path_to_the_terminal():
    from xocrange.ui_setup import ingress_config
    without, with_terminal = ingress_config("192.0.2.10"), ingress_config("192.0.2.10", terminal=True)
    assert "10.20.30.21" not in without and "use_backend" not in without
    assert "    use_backend terminal if { path_beg /terminal/ }\n    default_backend security_path\n" in with_terminal
    assert "backend terminal\n    mode http\n    timeout tunnel 1h\n    timeout server 60s\n    server terminal 10.20.30.21:8080\n" in with_terminal
    assert with_terminal.replace("    use_backend terminal if { path_beg /terminal/ }\n", "").replace(
        "backend terminal\n    mode http\n    timeout tunnel 1h\n    timeout server 60s\n    server terminal 10.20.30.21:8080\n", "") == without


def test_finished_commands_are_kept_in_a_journal_that_survives_a_restart_and_obeys_forget(tmp_path):
    """ADR 0019: the journal on the terminal's own volume. What the learner clears is gone there too; old rows
    are pruned; a journal that cannot be written never stops the terminal."""
    import base64, sqlite3, stat
    start = lambda text: b"\x1b]133;C;" + base64.b64encode(("  7  " + text).encode()) + b"\x07"
    end = lambda code: b"\x1b]133;D;" + str(code).encode() + b"\x07"
    config = {"targets": {"attacker": ("10.20.30.202", 22), "office-pc": ("10.20.30.1", 2222)}, "username": "student", "key": KEY}
    path = tmp_path/"records.sqlite3"
    terminals = server.Terminals(config, None, journal=server.Journal(path))
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    alice = terminals.records.setdefault(("alice", "attacker"), terminals._list(("alice", "attacker")))
    bob = terminals.records.setdefault(("bob", "attacker"), terminals._list(("bob", "attacker")))
    alice.feed(start("nmap -sT 10.20.30.1") + b"80/tcp open\r\n" + end(0) + start("ls /nope") + b"ls: cannot access\r\n" + end(2))
    bob.feed(start("id") + b"uid=1000\r\n" + end(0))
    rows = sqlite3.connect(path).execute("SELECT user, target, number, command, exit, output, interactive, truncated FROM records ORDER BY id").fetchall()
    assert rows == [("alice", "attacker", 1, "nmap -sT 10.20.30.1", 0, "80/tcp open", 0, 0), ("alice", "attacker", 2, "ls /nope", 2, "ls: cannot access", 0, 0),
                    ("bob", "attacker", 1, "id", 0, "uid=1000", 0, 0)]
    # A restarted terminal has the lists again, numbered on.
    again = server.Terminals(config, None, journal=server.Journal(path))
    assert [r["command"] for r in again.recorded("alice", "attacker")] == ["nmap -sT 10.20.30.1", "ls /nope"]
    again.records[("alice", "attacker")].feed(start("whoami") + b"student\r\n" + end(0))
    assert [r["id"] for r in again.recorded("alice", "attacker")] == [1, 2, 3]
    # "Forget" empties the learner's list and the journal's rows of it; another learner's stay.
    assert len(again.recorded("alice", "attacker", forget=True)) == 3 and again.recorded("alice", "attacker") == []
    assert sqlite3.connect(path).execute("SELECT user, command FROM records").fetchall() == [("bob", "id")]
    # Rows older than a day go; the journal holds a bounded number.
    db = sqlite3.connect(path)
    db.execute("UPDATE records SET at=?", (int(time.time()) - server.JOURNAL_HOURS * 3600 - 5,)); db.commit()
    again.sweep()
    assert db.execute("SELECT count(*) FROM records").fetchone()[0] == 0
    journal = server.Journal(path)
    for n in range(server.JOURNAL_ROWS + 30):
        journal.add("alice", "attacker", {"id": n, "at": int(time.time()), "seconds": 0.1, "command": f"echo {n}", "exit": 0, "output": "", "interactive": False, "truncated": False})
    journal.prune()
    assert db.execute("SELECT count(*), min(number) FROM records").fetchone() == (server.JOURNAL_ROWS, 30)
    # Nothing older than the list's own lifetime comes back after a restart.
    db.execute("UPDATE records SET at=? WHERE number<1000", (int(time.time()) - server.RECORD_HOURS * 3600 - 5,)); db.commit()
    assert len(server.Terminals(config, None, journal=server.Journal(path)).recorded("alice", "attacker")) == server.RECORDS
    assert server.Terminals(config, None, journal=server.Journal(path)).recorded("alice", "attacker")[0]["command"] == f"echo {server.JOURNAL_ROWS + 30 - server.RECORDS}"
    # No journal (a directory in its place, a closed database): the terminal goes on in memory.
    broken = server.Terminals(config, None, journal=server.Journal(tmp_path))
    listed = broken.records.setdefault(("alice", "attacker"), broken._list(("alice", "attacker")))
    listed.feed(start("id") + b"uid\r\n" + end(0))
    assert [r["command"] for r in broken.recorded("alice", "attacker", forget=True)] == ["id"]
    closed = server.Journal(tmp_path/"other.sqlite3"); closed.db.close()
    closed.add("a", "attacker", {"id": 1, "at": 1, "seconds": 0, "command": "x", "exit": 0, "output": "", "interactive": False, "truncated": False})
    assert closed.db is None and closed.recent() == {}


def test_the_core_menu_has_an_entry_for_the_terminal_shown_only_when_it_is_installed():
    control = ROOT / 'components/platform/control'
    page, script = (control / 'page.html').read_text(), (control / 'app.js').read_text()
    assert '<button type="button" id="terminal-nav" hidden>' in page and '<symbol id="i-terminal"' in page
    assert "$('terminal-open').hidden=$('terminal-nav').hidden=!(session.terminal||[]).length" in script
    assert "$('terminal-open').onclick=$('terminal-nav').onclick=" in script


def test_the_installation_host_asks_for_its_own_account_and_is_not_recorded(monkeypatch, tmp_path):
    """ADR 0020: no account is held for the host. The name typed at the prompt reaches the SSH client as one argument
    after `-l`, the password prompt is the client's own (no ask-pass helper), and nothing run there is listed."""
    import subprocess
    fake = tmp_path / "bin"
    fake.mkdir()
    (fake / "ssh").write_text('#!/bin/sh\nprintf "%s\\n" "$@" > "$OUT"\nenv | grep -c SSH_ASKPASS >> "$OUT"\nexit 0\n')
    (fake / "ssh").chmod(0o755)
    argv = server.login_command("10.20.30.254", 22)
    assert argv[:2] == ["sh", "-c"] and argv[3:6] == ["login", "10.20.30.254", "22"]

    def typed(name):
        out = tmp_path / "out"
        out.unlink(missing_ok=True)
        done = subprocess.run(argv, input=name + "\n", text=True, capture_output=True, timeout=10,
                              env={"PATH": f"{fake}:/usr/bin:/bin", "OUT": str(out)})
        return done.returncode, out.read_text().split("\n") if out.exists() else None

    code, seen = typed("ccc")
    assert code == 0 and seen[seen.index("-l") + 1] == "ccc" and seen[seen.index("--") + 1] == "10.20.30.254"
    assert "PubkeyAuthentication=no" in seen and "none" == seen[seen.index("-F") + 1] and seen[-2] == "0"      # no ask-pass variable
    for bad in ("", "-oProxyCommand=id", "ccc -oProxyCommand=id", "a;id", "$(id)", "한글"):
        assert typed(bad) == (1, None)                                                                    # the client is not started

    async def scenario():
        loop = asyncio.get_running_loop()
        config = {"targets": {"attacker": ("10.20.30.202", 22), "host": ("10.20.30.254", 22)}, "username": "student", "key": KEY, "asks": {"host"}}
        monkeypatch.setattr(server, "login_command", lambda host, port: ["sh", "-c", 'env | grep -c SSH_ASKPASS; echo "$0"; sleep 30', f"{host}:{port}"])
        terminals = server.Terminals(config, loop, command=lambda *a: ["sleep", "30"],
                                     environment={"PATH": "/usr/bin:/bin", "SSH_ASKPASS": "/app/askpass.sh", "SSH_ASKPASS_REQUIRE": "force"})
        try:
            session, resumed = terminals.open("admin", "host")
            await asyncio.sleep(0.8)
            assert resumed is False and session.records is None and ("admin", "host") not in terminals.records
            assert bytes(session.buffer).split() == [b"0", b"10.20.30.254:22"]                           # no helper in its environment
            assert terminals.open("admin", "host")[0] is session                                         # the same shell comes back
            with pytest.raises(server.Refused):
                terminals.recorded("admin", "host")                                                      # there is no list to read
            assert terminals.open("admin", "attacker")[0].records is not None
        finally:
            for session in list(terminals.sessions.values()):
                session.close()
            await asyncio.sleep(0.6)
    asyncio.run(scenario())


# ---- Windows practice PC screen (ADR 0021) ---------------------------------------------------------------------

VIEWER = b'<!doctype html><script type="module">import "./app/ui.js";</script><script src="app/x.js"></script>'


async def _viewer():
    """A stand-in for the console's own web server (noVNC behind nginx): a page with an inline module script, and
    a WebSocket that echoes."""
    from http import HTTPStatus
    from websockets.asyncio.server import serve
    from websockets.datastructures import Headers
    from websockets.http11 import Response
    seen = []

    def answer(connection, request):
        seen.append(request.path)
        if request.path in ("/websockify", "/audio", "/status"):
            return None
        if request.path == "/vnc.html":
            return Response(200, "OK", Headers({"Content-Type": "text/html", "Content-Length": str(len(VIEWER))}), VIEWER)
        return Response(404, "Not Found", Headers({"Content-Type": "text/plain", "Content-Length": "2"}), b"no")

    async def echo(websocket):
        async for message in websocket:
            await websocket.send(message)

    listener = await serve(echo, "127.0.0.1", 0, process_request=answer, compression=None)
    return listener, listener.sockets[0].getsockname()[1], seen


async def _get(port, path, cookie=None):
    """(status, headers, body) of one plain GET to the terminal server."""
    reader, writer = await asyncio.open_connection("127.0.0.1", port)
    writer.write((f"GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n" + (f"Cookie: {cookie}\r\n" if cookie else "") + "\r\n").encode())
    raw = await reader.read()
    writer.close()
    head, _, body = raw.partition(b"\r\n\r\n")
    lines = head.decode().split("\r\n")
    headers = {}
    for line in lines[1:]:
        name, _, value = line.partition(":")
        headers.setdefault(name.strip().lower(), value.strip())
    return int(lines[0].split()[1]), headers, body


def test_settings_take_a_console_only_with_an_address_and_a_name_of_its_own(tmp_path):
    good = {"username": "student", "targets": {"office-pc": {"host": "10.20.30.1", "port": 2222}}}
    (tmp_path / "ticket.key").write_text("a" * 64 + "\n")
    (tmp_path / "config.json").write_text(json.dumps({**good, "consoles": {"windows": {"host": "10.20.30.1", "port": 8006}}}))
    assert server.settings(tmp_path)["consoles"] == {"windows": ("10.20.30.1", 8006)}
    for consoles in ({"ws": {"host": "10.20.30.1", "port": 8006}}, {"office-pc": {"host": "10.20.30.1", "port": 8006}},
                     {"windows": {"host": "x -oProxyCommand=id", "port": 8006}}, {"windows": {"host": "10.20.30.1", "port": "8006"}},
                     {"Win dows": {"host": "10.20.30.1", "port": 8006}}):
        (tmp_path / "config.json").write_text(json.dumps({**good, "consoles": consoles}))
        with pytest.raises(ValueError):
            server.settings(tmp_path)


def test_the_windows_screen_opens_with_a_ticket_and_then_only_with_its_cookie(monkeypatch):
    """Ticket once → cookie for /terminal/windows/ only → the viewer's pages and WebSocket pass through; nothing
    else does, and a console ticket opens no shell."""
    async def scenario():
        from websockets.asyncio.client import connect
        from websockets.asyncio.server import serve
        from websockets.exceptions import ConnectionClosed
        upstream, upstream_port, seen = await _viewer()
        loop = asyncio.get_running_loop()
        config = {"targets": {"office-pc": ("10.20.30.1", 2222)}, "username": "student", "key": KEY,
                  "consoles": {"windows": ("127.0.0.1", upstream_port)}}
        terminals = server.Terminals(config, loop, command=lambda *a: ["sh", "-i"], environment={"PATH": "/usr/bin:/bin"})
        listener = await serve(lambda websocket: server.handle(websocket, terminals), "127.0.0.1", 0,
                               process_request=lambda connection, request: server.answer(terminals, request), compression=None)
        port = listener.sockets[0].getsockname()[1]
        try:
            assert (await _get(port, "/terminal/windows/vnc.html"))[0] == 403 and seen == []          # no cookie, nothing passed on
            assert (await _get(port, "/terminal/windows/open?ticket=" + server.issue(KEY, "alice", "office-pc")))[0] == 403
            ticket = server.issue(KEY, "alice", "windows")
            status, headers, _ = await _get(port, "/terminal/windows/open?ticket=" + ticket)
            assert status == 303 and headers["location"].startswith("/terminal/windows/vnc.html?") and headers["location"].endswith("&path=websockify")
            cookie = headers["set-cookie"]
            for part in ("Path=/terminal/windows/", "HttpOnly", "Secure", "SameSite=Strict", "Max-Age=28800"):
                assert part in cookie
            assert (await _get(port, "/terminal/windows/open?ticket=" + ticket))[0] == 403                # a ticket is used once
            value = cookie.split(";")[0]
            status, headers, body = await _get(port, "/terminal/windows/vnc.html", value)
            assert status == 200 and body == VIEWER and seen == ["/vnc.html"]
            import base64, hashlib
            digest = base64.b64encode(hashlib.sha256(b'import "./app/ui.js";').digest()).decode()
            policy = headers["content-security-policy"]
            assert f"'sha256-{digest}'" in policy and "unsafe-inline" not in policy.split("script-src")[1].split(";")[0]
            assert "frame-ancestors 'self'" in policy and headers["x-content-type-options"] == "nosniff"
            assert (await _get(port, "/terminal/windows/missing.js", value))[0] == 404
            for bad in ("/terminal/windows/app/../../core/", "/terminal/windows/.hidden", "/terminal/windows/a//b", "/terminal/windows/%2e%2e/x"):
                assert (await _get(port, bad, value))[0] == 404
            assert seen == ["/vnc.html", "/missing.js"]
            assert (await _get(port, "/terminal/windows/vnc.html", "xoc_console=forged"))[0] == 403
            assert json.loads((await _get(port, "/terminal/consoles"))[2]) == {"consoles": {"windows": True}}

            origin = f"https://127.0.0.1:{port}"
            socket = await connect(f"ws://127.0.0.1:{port}/terminal/windows/websockify", origin=origin, additional_headers={"Cookie": value}, compression=None)
            await socket.send(b"\x00frame" * 20000)                                                   # larger than a terminal message may be
            assert await asyncio.wait_for(socket.recv(), 5) == b"\x00frame" * 20000
            await socket.close()
            from websockets.exceptions import InvalidStatus
            with pytest.raises(InvalidStatus) as refused:                                             # no cookie: no handshake at all
                await connect(f"ws://127.0.0.1:{port}/terminal/windows/websockify", origin=origin, compression=None)
            assert refused.value.response.status_code == 403
            socket = await connect(f"ws://127.0.0.1:{port}/terminal/windows/websockify", origin="https://elsewhere.example",
                                   additional_headers={"Cookie": value}, compression=None)
            with pytest.raises(ConnectionClosed):
                await asyncio.wait_for(socket.recv(), 5)
            assert socket.close_code == 4403
            socket = await _open(port, server.issue(KEY, "alice", "windows"), origin=origin)       # a console ticket opens no shell
            with pytest.raises(ConnectionClosed):
                await asyncio.wait_for(socket.recv(), 5)
            assert socket.close_code == 4401
            upstream.close()
            await upstream.wait_closed()
            status, _, body = await _get(port, "/terminal/windows/vnc.html", value)
            assert status == 502 and "sudo xoc windows status".encode() in body
            assert json.loads((await _get(port, "/terminal/consoles"))[2]) == {"consoles": {"windows": False}}
        finally:
            listener.close()
            await listener.wait_closed()
    asyncio.run(scenario())


def test_a_chunked_answer_is_put_back_together():
    assert server.unchunk(b"4\r\nWiki\r\n5;x=y\r\npedia\r\n0\r\n\r\n") == b"Wikipedia"
    assert server.unchunk(b"") == b"" and server.unchunk(b"zz\r\n") == b""


def test_the_installer_lists_the_windows_screen_only_with_the_office_network():
    source = (ROOT / "src/xocrange/platform_setup.py").read_text()
    assert "'consoles': {'windows': {'host': '10.20.30.1', 'port': 8006}} if 'office-pc' in endpoints else {}" in source
    assert "'consoles': ['windows'] if 'office-pc' in endpoints else []" in source
