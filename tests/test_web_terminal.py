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
    assert server.settings(tmp_path) == {"targets": {"attacker": ("10.20.30.202", 22)}, "username": "student", "key": b"a" * 64}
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
    assert argv[0] == "ssh" and argv[-1] == "student@10.20.30.202" and "-F" in argv and argv[argv.index("-F") + 1] == "none"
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


async def _serve(config, monkeypatch):
    """The real server loop on a free local port, with `sh` standing in for the SSH client."""
    from websockets.asyncio.server import serve
    from websockets.datastructures import Headers
    from websockets.http11 import Response
    loop = asyncio.get_running_loop()
    terminals = server.Terminals(config, loop, command=lambda host, port, user: ["sh", "-i"],
                                 environment={"PATH": "/usr/bin:/bin", "PS1": "$ ", "HOME": "/tmp", "TERM": "dumb", "ENV": ""})

    def plain(connection, request):
        found = server.page(request.path)
        if found is None:
            return None
        status, kind, body, headers = found
        return Response(status.value, status.phrase, Headers({**headers, "Content-Type": kind, "Content-Length": str(len(body))}), body)
    listener = await serve(lambda websocket: server.serve_terminal(websocket, terminals), "127.0.0.1", 0, process_request=plain, compression=None)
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
