"""Browser terminal of the lab (ADR 0016).

One small server behind the HTTPS entrance, under /terminal/:

- GET /terminal/ and /terminal/assets/<name>: the terminal page (static files, no secrets);
- GET /terminal/ws: a WebSocket. Its first message is a ticket the platform issued to a signed-in Core user
  (`POST /core/api/terminal/ticket`): who, which endpoint, valid for seconds, usable once. No cookie is read here.

A ticket opens a shell on one of the lab endpoints the installer listed (the attack terminal, the office PC) with
the lab account, through the SSH client in a pseudo-terminal. Never on the installation host. The shell lives in
this server, not in the browser tab: when the connection drops, the same user gets the same shell back with the
last screens of output. Nothing is scored, analysed or sent anywhere else.
"""
import asyncio
import base64
import fcntl
import hashlib
import hmac
import json
import os
import re
import signal
import struct
import subprocess
import termios
import time
from pathlib import Path
from urllib.parse import urlsplit

CONFIG = Path(os.environ.get('XOC_TERMINAL_CONFIG', '/run/xoc-terminal'))
DATA = Path(os.environ.get('XOC_TERMINAL_DATA', '/var/lib/xoc-terminal'))
STATIC = Path(__file__).resolve().parent / 'static'
ASSETS = {'terminal.js': 'text/javascript; charset=utf-8', 'terminal.css': 'text/css; charset=utf-8',
          'xterm.js': 'text/javascript; charset=utf-8', 'xterm.css': 'text/css; charset=utf-8',
          'addon-fit.js': 'text/javascript; charset=utf-8'}
# The emulator writes its colours and cell sizes into <style> elements it creates, so styles may be inline on this
# page only. Scripts are this server's own files; the page may be shown inside a Core page of the same origin.
POLICY = ("default-src 'none'; script-src 'self'; style-src 'self' 'unsafe-inline'; connect-src 'self'; font-src 'self'; "
          "img-src 'self' data:; frame-ancestors 'self'; base-uri 'none'; form-action 'none'")

TICKET_SECONDS = 60             # a ticket older than this is refused whatever it says
SCROLLBACK = 256 * 1024         # bytes of output kept for a returning browser
IDLE_SECONDS = 30 * 60          # a shell nobody is attached to is closed after this
SESSIONS = 24                   # shells at most, over all users
FIRST_MESSAGE_SECONDS = 10
USER = re.compile(r'[A-Za-z0-9_.@-]{1,150}\Z')
TARGET = re.compile(r'[a-z][a-z0-9-]{0,31}\Z')
NAME = re.compile(r'[a-z][a-z0-9-]{1,30}\Z')
HOST = re.compile(r'[0-9]{1,3}(?:\.[0-9]{1,3}){3}\Z')


class Refused(Exception):
    pass


def settings(directory=None):
    """Which endpoints may be opened and with which lab account; written by the installer."""
    directory = directory or CONFIG
    value = json.loads((directory / 'config.json').read_text())
    targets = {}
    for name, target in value['targets'].items():
        if not TARGET.match(name) or not HOST.match(target['host']) or type(target['port']) is not int or not 0 < target['port'] < 65536:
            raise ValueError('target')
        targets[name] = (target['host'], target['port'])
    if not NAME.match(value['username']):
        raise ValueError('username')
    key = (directory / 'ticket.key').read_bytes().strip()
    if len(key) < 32:
        raise ValueError('key')
    return {'targets': targets, 'username': value['username'], 'key': key}


def issue(key, user, target, now=None, nonce=None):
    """A ticket as the platform makes it (the platform has its own copy of these few lines; this one is for tests)."""
    body = base64.urlsafe_b64encode(json.dumps({'u': user, 't': target, 'e': int(now or time.time()) + 30,
                                                'n': nonce or os.urandom(12).hex()}, separators=(',', ':')).encode()).decode().rstrip('=')
    return body + '.' + hmac.new(key, body.encode(), hashlib.sha256).hexdigest()


def verify(ticket, key, seen, now=None):
    """(user, target) of a valid ticket. A ticket is refused when its signature is wrong, when it expired, when it
    claims to live longer than a ticket can, or when it was used before."""
    now = time.time() if now is None else now
    if not isinstance(ticket, str) or len(ticket) > 1024:
        raise Refused('ticket')
    body, _, mac = ticket.partition('.')
    if not hmac.compare_digest(hmac.new(key, body.encode(), hashlib.sha256).hexdigest(), mac):
        raise Refused('ticket')
    try:
        value = json.loads(base64.urlsafe_b64decode(body + '=' * (-len(body) % 4)))
        user, target, expires, nonce = value['u'], value['t'], value['e'], value['n']
    except (ValueError, KeyError, TypeError):
        raise Refused('ticket') from None
    if (not isinstance(user, str) or not USER.match(user) or not isinstance(target, str) or not TARGET.match(target)
            or type(expires) is not int or not isinstance(nonce, str) or not re.fullmatch(r'[0-9a-f]{16,64}', nonce)):
        raise Refused('ticket')
    if not now <= expires <= now + TICKET_SECONDS:
        raise Refused('expired')
    for old in [n for n, until in seen.items() if until < now]:
        del seen[old]
    if nonce in seen:
        raise Refused('used')
    seen[nonce] = expires
    return user, target


def command(host, port, username):
    """The SSH client for one endpoint. The password comes from the ask-pass helper, never from the command line."""
    return ['ssh', '-tt', '-p', str(port), '-o', 'StrictHostKeyChecking=accept-new', '-o', f'UserKnownHostsFile={DATA}/known_hosts',
            '-o', 'GlobalKnownHostsFile=/dev/null', '-o', 'PreferredAuthentications=password', '-o', 'PubkeyAuthentication=no',
            '-o', 'NumberOfPasswordPrompts=1', '-o', 'ConnectTimeout=10', '-o', 'ServerAliveInterval=30', '-o', 'ServerAliveCountMax=4',
            '-o', 'LogLevel=ERROR', '-F', 'none', f'{username}@{host}']


ENVIRONMENT = {'PATH': '/usr/local/bin:/usr/bin:/bin', 'HOME': '/tmp', 'TERM': 'xterm-256color', 'LANG': 'C.UTF-8',
               'SSH_ASKPASS': '/app/askpass.sh', 'SSH_ASKPASS_REQUIRE': 'force'}


class Session:
    """One shell: a child process on a pseudo-terminal, the last output, and at most one attached browser."""

    def __init__(self, key, argv, environment, loop, closed):
        self.key, self.loop, self.closed = key, loop, closed
        self.buffer, self.client, self.detached_at, self.done = bytearray(), None, time.monotonic(), False
        # The child gets the pseudo-terminal as its controlling terminal (`setsid --ctty`), so the SSH client and the
        # remote shell see a real terminal: line editing, Ctrl+C, window size.
        self.fd, slave = os.openpty()
        try:
            self.process = subprocess.Popen(['setsid', '--ctty', *argv], stdin=slave, stdout=slave, stderr=slave, env=environment, close_fds=True)
        finally:
            os.close(slave)
        self.pid = self.process.pid
        os.set_blocking(self.fd, False)
        loop.add_reader(self.fd, self._output)

    def _output(self):
        try:
            data = os.read(self.fd, 65536)
        except BlockingIOError:
            return
        except OSError:                             # EIO: the child closed its side
            data = b''
        if not data:
            return self.close()
        self.buffer += data
        if len(self.buffer) > SCROLLBACK:
            del self.buffer[:len(self.buffer) - SCROLLBACK]
        if self.client is not None:
            try:
                self.client.put_nowait(data)
            except asyncio.QueueFull:               # a browser that does not keep up is dropped; it comes back to the buffer
                self.detach(self.client, overflow=True)

    def attach(self):
        """A queue of output for a newly attached browser, starting with what is on record. The browser attached
        before it (another tab of the same user) is told to leave."""
        if self.client is not None:
            self.detach(self.client, replaced=True)
        self.client = asyncio.Queue(maxsize=512)
        if self.buffer:
            self.client.put_nowait(bytes(self.buffer))
        return self.client

    def detach(self, queue, replaced=False, overflow=False):
        if self.client is queue:
            self.client, self.detached_at = None, time.monotonic()
        if replaced or overflow:
            while not queue.empty():
                queue.get_nowait()
            queue.put_nowait('replaced' if replaced else 'overflow')

    def write(self, data):
        if self.done:
            return
        try:
            os.write(self.fd, data[:65536])
        except OSError:
            self.close()

    def resize(self, columns, rows):
        if not self.done and 2 <= columns <= 500 and 2 <= rows <= 300:
            fcntl.ioctl(self.fd, termios.TIOCSWINSZ, struct.pack('HHHH', rows, columns, 0, 0))

    def close(self):
        if self.done:
            return
        self.done = True
        self.loop.remove_reader(self.fd)
        self._signal(signal.SIGHUP)
        os.close(self.fd)
        self.loop.call_later(0.3, self._reap)
        if self.client is not None:
            queue, self.client = self.client, None
            try:
                queue.put_nowait(None)              # None: the shell ended
            except asyncio.QueueFull:
                pass
        self.closed(self)

    def _signal(self, number):
        try:
            os.killpg(self.pid, number)             # the child leads its own session and process group
        except (ProcessLookupError, PermissionError):
            pass

    def _reap(self, tries=20):
        if self.process.poll() is None and tries:
            if tries == 12:
                self._signal(signal.SIGKILL)
            self.loop.call_later(0.3, self._reap, tries - 1)


class Terminals:
    def __init__(self, config, loop, command=command, environment=None):
        self.config, self.loop, self.command, self.environment = config, loop, command, environment or ENVIRONMENT
        self.sessions, self.seen = {}, {}

    def open(self, user, target, fresh=False):
        """The user's shell on the endpoint: the one already running, or a new one. (session, resumed)"""
        if target not in self.config['targets']:
            raise Refused('target')
        key = (user, target)
        session = self.sessions.get(key)
        if session is not None and fresh:
            session.close()
            session = None
        if session is not None:
            return session, True
        if len(self.sessions) >= SESSIONS:
            self.sweep(force=True)
        if len(self.sessions) >= SESSIONS:
            raise Refused('busy')
        host, port = self.config['targets'][target]
        session = Session(key, self.command(host, port, self.config['username']), self.environment, self.loop,
                          lambda ended: self.sessions.pop(ended.key, None) if self.sessions.get(ended.key) is ended else None)
        self.sessions[key] = session
        return session, False

    def sweep(self, force=False):
        """Close shells nobody came back to. With `force`, the one left alone longest goes first when all places are taken."""
        now = time.monotonic()
        alone = sorted((s for s in self.sessions.values() if s.client is None), key=lambda s: s.detached_at)
        for session in alone:
            if now - session.detached_at > IDLE_SECONDS:
                session.close()
        if force and len(self.sessions) >= SESSIONS:
            alone = [s for s in alone if not s.done]
            if alone:
                alone[0].close()


async def serve_terminal(websocket, terminals):
    """One browser connection: ticket, then the shell's bytes both ways until either side ends."""
    origin, host = websocket.request.headers.get('Origin'), websocket.request.headers.get('Host')
    if not origin or not host or urlsplit(origin).scheme != 'https' or urlsplit(origin).netloc != host:
        return await websocket.close(4403, 'origin')
    try:
        first = await asyncio.wait_for(websocket.recv(), FIRST_MESSAGE_SECONDS)
        request = json.loads(first) if isinstance(first, str) else None
        if not isinstance(request, dict):
            raise Refused('ticket')
        user, target = verify(request.get('ticket'), terminals.config['key'], terminals.seen)
        session, resumed = terminals.open(user, target, fresh=request.get('fresh') is True)
    except (asyncio.TimeoutError, ValueError):
        return await websocket.close(4401, 'ticket')
    except Refused as problem:
        return await websocket.close(4429 if str(problem) == 'busy' else 4401, str(problem))
    from websockets.exceptions import ConnectionClosed
    queue = session.attach()

    async def output():
        while True:
            item = await queue.get()
            if item is None:
                return await websocket.close(4000, 'ended')
            if isinstance(item, str):
                return await websocket.close(4001, item)
            await websocket.send(item)

    sender = None
    try:
        await websocket.send(json.dumps({'state': 'attached', 'resumed': resumed, 'target': target}))
        sender = asyncio.ensure_future(output())
        async for message in websocket:
            if isinstance(message, bytes):
                session.write(message)
            else:
                try:
                    control = json.loads(message)
                    columns, rows = control['resize']
                    if type(columns) is int and type(rows) is int:
                        session.resize(columns, rows)
                except (ValueError, KeyError, TypeError):
                    pass
    except ConnectionClosed:                        # the browser went away, or this server closed with one of its own codes
        pass
    finally:
        if sender is not None:
            sender.cancel()
        session.detach(queue)


def page(path):
    """(status, content type, body, headers) for a plain request, or None for the WebSocket path."""
    from http import HTTPStatus
    common = {'Content-Security-Policy': POLICY, 'X-Content-Type-Options': 'nosniff', 'Referrer-Policy': 'no-referrer',
              'Cache-Control': 'no-store'}
    path = path.split('?')[0]
    if path == '/terminal/ws':
        return None
    if path == '/terminal/health':
        return HTTPStatus.OK, 'text/plain; charset=utf-8', b'ok\n', common
    if path == '/terminal/':
        return HTTPStatus.OK, 'text/html; charset=utf-8', (STATIC / 'index.html').read_bytes(), common
    name = path.removeprefix('/terminal/assets/')
    if path.startswith('/terminal/assets/') and name in ASSETS:
        return HTTPStatus.OK, ASSETS[name], (STATIC / name).read_bytes(), common
    return HTTPStatus.NOT_FOUND, 'text/plain; charset=utf-8', b'not found\n', common


async def main(host='0.0.0.0', port=8080):
    from websockets.asyncio.server import serve
    from websockets.datastructures import Headers
    from websockets.http11 import Response
    loop = asyncio.get_running_loop()
    terminals = Terminals(settings(), loop)

    def plain(connection, request):
        found = page(request.path)
        if found is None:
            return None
        status, kind, body, headers = found
        return Response(status.value, status.phrase, Headers({**headers, 'Content-Type': kind, 'Content-Length': str(len(body))}), body)

    async def sweeper():
        while True:
            await asyncio.sleep(60)
            terminals.sweep()

    stop = loop.create_future()
    loop.add_signal_handler(signal.SIGTERM, lambda: stop.done() or stop.set_result(None))
    async with serve(lambda websocket: serve_terminal(websocket, terminals), host, port, process_request=plain,
                     ping_interval=20, ping_timeout=40, max_size=65536, max_queue=64, compression=None):
        cleaner = asyncio.ensure_future(sweeper())
        await stop
        cleaner.cancel()
        for session in list(terminals.sessions.values()):
            session.close()


if __name__ == '__main__':
    asyncio.run(main())
