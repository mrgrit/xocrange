"""Browser terminal of the lab (ADR 0016).

One small server behind the HTTPS entrance, under /terminal/:

- GET /terminal/ and /terminal/assets/<name>: the terminal page (static files, no secrets);
- GET /terminal/ws: a WebSocket. Its first message is a ticket the platform issued to a signed-in Core user
  (`POST /core/api/terminal/ticket`): who, which endpoint, valid for seconds, usable once. No cookie is read here.

A ticket opens a shell on one of the lab endpoints the installer listed (the attack terminal, the office PC) with
the lab account, through the SSH client in a pseudo-terminal. The shell lives in this server, not in the browser
tab: when the connection drops, the same user gets the same shell back with the last screens of output. Nothing is
scored, analysed or sent anywhere else.

The installer may also list the installation host itself (ADR 0020). That one is different: this server holds no
account for it. The person types the host's own account and password at the SSH client's prompts, and what is run
there is not recorded.

A graphical console may be listed too (ADR 0021: the Windows practice PC, `consoles` in the configuration). Its ticket
is exchanged once at /terminal/<name>/open for a cookie of this server only (Path=/terminal/<name>/); with that cookie
the pages and WebSockets under /terminal/<name>/ are passed to the console's own web viewer (noVNC) through the
firewall. The Core sign-in cookie is still not read here.
"""
import asyncio
import base64
import fcntl
import hashlib
import hmac
import json
import os
import re
import secrets
import signal
import sqlite3
import struct
import subprocess
import termios
import time
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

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
RESERVED = frozenset({'ws', 'health', 'records', 'assets', 'consoles'})     # paths of this server; no console takes them


class Refused(Exception):
    pass


def settings(directory=None):
    """Which endpoints may be opened and with which lab account; written by the installer."""
    directory = directory or CONFIG
    value = json.loads((directory / 'config.json').read_text())
    targets, asks = {}, set()
    for name, target in value['targets'].items():
        if not TARGET.match(name) or not HOST.match(target['host']) or type(target['port']) is not int or not 0 < target['port'] < 65536:
            raise ValueError('target')
        if target.get('login') not in (None, 'ask'):
            raise ValueError('target')
        targets[name] = (target['host'], target['port'])
        if target.get('login') == 'ask':
            asks.add(name)
    if not NAME.match(value['username']):
        raise ValueError('username')
    consoles = {}
    for name, target in (value.get('consoles') or {}).items():
        if (not TARGET.match(name) or name in RESERVED or name in targets or not HOST.match(target['host'])
                or type(target['port']) is not int or not 0 < target['port'] < 65536):
            raise ValueError('console')
        consoles[name] = (target['host'], target['port'])
    key = (directory / 'ticket.key').read_bytes().strip()
    if len(key) < 32:
        raise ValueError('key')
    return {'targets': targets, 'username': value['username'], 'key': key, 'asks': frozenset(asks), 'consoles': consoles}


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
            '-o', 'LogLevel=ERROR', '-F', 'none', f'{username}@{host}', REMOTE]


# For a target whose account this server does not hold (the installation host, ADR 0020): ask for the account name,
# then let the SSH client ask for the password itself. Nothing is stored, no ask-pass helper, no command marks.
LOGIN = ('printf "이 장비의 계정: "; IFS= read -r account || exit 1; '
         'case "$account" in ""|-*|*[!A-Za-z0-9_.-]*) echo "계정 이름을 확인해 주세요."; exit 1;; esac; '
         'exec ssh -tt -p "$2" -o StrictHostKeyChecking=accept-new -o "UserKnownHostsFile=$3" -o GlobalKnownHostsFile=/dev/null '
         '-o PreferredAuthentications=password -o PubkeyAuthentication=no -o NumberOfPasswordPrompts=3 -o ConnectTimeout=10 '
         '-o ServerAliveInterval=30 -o ServerAliveCountMax=4 -o LogLevel=ERROR -F none -l "$account" -- "$1"')


def login_command(host, port):
    """The SSH client for a target that asks for its own account: the name is read from the terminal, checked, and
    passed as one argument; the password prompt is the SSH client's."""
    return ['sh', '-c', LOGIN, 'login', host, str(port), f'{DATA}/known_hosts']


# What runs on the endpoint: the account's login shell, told through two shell variables to mark where each command
# starts and ends (the "semantic prompt" marks many terminals understand, OSC 133). The start mark carries the command
# as the shell recorded it, the end mark its exit status. The marks are invisible on the screen; this server reads
# them to keep a list of what was run (see Records). Nothing is installed on the endpoint.
REMOTE = ("exec env PS0='$(printf \"\\033]133;C;%s\\007\" \"$(HISTTIMEFORMAT= history 1 | base64 -w0)\")' "
          "PROMPT_COMMAND='printf \"\\033]133;D;%s\\007\" \"$?\"' bash -l")


ENVIRONMENT = {'PATH': '/usr/local/bin:/usr/bin:/bin', 'HOME': '/tmp', 'TERM': 'xterm-256color', 'LANG': 'C.UTF-8',
               'SSH_ASKPASS': '/app/askpass.sh', 'SSH_ASKPASS_REQUIRE': 'force'}


RECORDS = 300                   # commands kept per user and endpoint
RECORD_OUTPUT = 64 * 1024       # bytes of output kept per command
RECORD_HOURS = 12               # a list nobody added to is forgotten after this
JOURNAL_HOURS = 24              # a finished command stays in the journal (on this installation's disk) this long
JOURNAL_ROWS = 2000             # and the journal holds at most this many, over all users
MARK = re.compile(rb'\x1b\]133;(C|D);([A-Za-z0-9+/=]{0,8192})\x07')
_SEQUENCE = re.compile(r'\x1b\][^\x07\x1b]*(?:\x07|\x1b\\\\)|\x1b\[[0-9;?<=>!]*[ -/]*[@-~]|\x1b[()][0-9A-Za-z]|\x1b[=>78DEHMNOZc]')
_MARK_START = b'\x1b]133;'
_FULL_SCREEN = re.compile(rb'\x1b\[\?(?:1049|1047|47)h')


def plain(raw):
    """Terminal output as text: control sequences removed, carriage returns and backspaces applied line by line."""
    text = _SEQUENCE.sub('', raw.decode('utf-8', 'replace')).replace('\r\n', '\n')
    lines = []
    for line in text.split('\n'):
        line = line.rsplit('\r', 1)[-1]                  # a progress line rewritten in place: its last state
        while '\b' in line:
            at = line.index('\b')
            line = line[:max(0, at - 1)] + line[at + 1:]
        lines.append(''.join(c for c in line if c == '\t' or c >= ' '))
    return '\n'.join(lines).strip('\n')


class Journal:
    """Finished commands on the terminal's own volume (ADR 0019): the list survives a restart of the terminal, and
    the installation's evidence service can answer an entitled assessor module's question about what was run.
    Nothing here scores or judges. A journal that cannot be opened or written never stops the terminal."""

    def __init__(self, path):
        self.db = None
        try:
            self.db = sqlite3.connect(path, isolation_level=None, timeout=2)
            os.chmod(path, 0o600)
            self.db.execute('CREATE TABLE IF NOT EXISTS records(id INTEGER PRIMARY KEY, user TEXT NOT NULL, target TEXT NOT NULL, '
                            'number INTEGER NOT NULL, at INTEGER NOT NULL, seconds REAL NOT NULL, command TEXT NOT NULL, exit INTEGER, '
                            'output TEXT NOT NULL, interactive INTEGER NOT NULL, truncated INTEGER NOT NULL)')
            self.db.execute('CREATE INDEX IF NOT EXISTS records_at ON records(at)')
            self.db.execute('CREATE INDEX IF NOT EXISTS records_owner ON records(user, target)')
        except (sqlite3.Error, OSError) as problem:
            self._broken(problem)

    def _broken(self, problem):
        print(json.dumps({'event': 'journal_unavailable', 'reason': type(problem).__name__}), flush=True)
        self.db = None

    def _run(self, statement, values=()):
        if self.db is None:
            return []
        try:
            return self.db.execute(statement, values).fetchall()
        except sqlite3.Error as problem:
            self._broken(problem)
            return []

    def add(self, user, target, item):
        self._run('INSERT INTO records(user, target, number, at, seconds, command, exit, output, interactive, truncated) VALUES (?,?,?,?,?,?,?,?,?,?)',
                  (user, target, item['id'], item['at'], item['seconds'], item['command'], item['exit'], item['output'],
                   int(item['interactive']), int(item['truncated'])))

    def forget(self, user, target):
        self._run('DELETE FROM records WHERE user=? AND target=?', (user, target))

    def prune(self, now=None):
        self._run('DELETE FROM records WHERE at<?', (int((now or time.time()) - JOURNAL_HOURS * 3600),))
        self._run('DELETE FROM records WHERE id<=(SELECT id FROM records ORDER BY id DESC LIMIT 1 OFFSET ?)', (JOURNAL_ROWS,))

    def recent(self, now=None):
        """(user, target) -> the items a restarted terminal shows again: those the list would still hold."""
        found = {}
        for user, target, number, at, seconds, command, status, output, interactive, truncated in self._run(
                'SELECT user, target, number, at, seconds, command, exit, output, interactive, truncated FROM records WHERE at>=? ORDER BY id',
                (int((now or time.time()) - RECORD_HOURS * 3600),)):
            found.setdefault((user, target), []).append({'id': number, 'at': at, 'seconds': seconds, 'command': command, 'exit': status,
                                                         'output': output, 'interactive': bool(interactive), 'truncated': bool(truncated)})
        return found


class Records:
    """What one user ran on one endpoint, as the shell marked it: command, exit status, output. For the user to put
    into their own lesson notes; each finished command also goes to `sink` (the journal). Nothing here scores or
    judges it."""

    def __init__(self, sink=None, items=()):
        self.items, self.open, self.carry, self.touched = list(items)[-RECORDS:], None, b'', time.time()
        self.number, self.sink = (self.items[-1]['id'] if self.items else 0), sink

    def feed(self, data):
        """Read a piece of the shell's output. Marks may arrive split over two pieces."""
        data, self.carry = self.carry + data, b''
        position = 0
        for found in MARK.finditer(data):
            self._output(data[position:found.start()])
            position = found.end()
            if found[1] == b'C':
                self._start(found[2])
            else:
                self._finish(found[2])
        rest = data[position:]
        cut = rest.rfind(b'\x1b')
        tail = rest[cut:] if cut >= 0 else b''
        if tail and len(tail) < 8300 and (tail.startswith(_MARK_START) if len(tail) >= len(_MARK_START) else _MARK_START.startswith(tail)):
            rest, self.carry = rest[:cut], tail             # what may be the beginning of a mark waits for the rest of it
        self._output(rest)

    def _output(self, data):
        if self.open is None or not data:
            return
        if _FULL_SCREEN.search(self.open['seam'] + data):       # the sequence itself may be cut between two reads
            self.open['interactive'] = True
        self.open['seam'] = (self.open['seam'] + data)[-12:]
        room = RECORD_OUTPUT - len(self.open['raw'])
        if room < len(data):
            self.open['truncated'] = True
        self.open['raw'] += data[:max(0, room)]

    def _start(self, encoded):
        if self.open is not None:
            self._finish(b'')                               # no end mark came (the shell's prompt hook was replaced)
        try:
            command = base64.b64decode(encoded, validate=True).decode('utf-8', 'replace')
        except ValueError:
            command = ''
        command = re.sub(r'^\s*[0-9]+\*?\s+', '', command, count=1).strip()        # `history 1` puts the entry's number first
        self.open = {'command': command[:4096], 'at': time.time(), 'raw': bytearray(), 'seam': b'', 'interactive': False, 'truncated': False} if command else None

    def _finish(self, status):
        if self.open is None:
            return                                          # the first prompt, or an empty line
        item, self.open = self.open, None
        self.number += 1
        self.touched = time.time()
        self.items.append({'id': self.number, 'at': int(item['at']), 'seconds': round(time.time() - item['at'], 1), 'command': item['command'],
                           'exit': int(status) if status.isdigit() and len(status) <= 3 else None,
                           'output': '' if item['interactive'] else plain(bytes(item['raw'])),
                           'interactive': item['interactive'], 'truncated': item['truncated']})
        del self.items[:-RECORDS]
        if self.sink is not None:
            self.sink(self.items[-1])


class Session:
    """One shell: a child process on a pseudo-terminal, the last output, and at most one attached browser."""

    def __init__(self, key, argv, environment, loop, closed, records=None):
        self.key, self.loop, self.closed, self.records = key, loop, closed, records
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
        if self.records is not None:
            self.records.feed(data)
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
    def __init__(self, config, loop, command=command, environment=None, journal=None):
        self.config, self.loop, self.command, self.environment = config, loop, command, environment or ENVIRONMENT
        self.sessions, self.seen, self.records, self.journal, self.passes = {}, {}, {}, journal, {}
        if journal is not None:
            journal.prune()
            for key, items in journal.recent().items():
                self.records[key] = self._list(key, items)

    def _list(self, key, items=()):
        return Records((lambda item: self.journal.add(key[0], key[1], item)) if self.journal is not None else None, items)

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
        closed = lambda ended: self.sessions.pop(ended.key, None) if self.sessions.get(ended.key) is ended else None
        if target in self.config.get('asks', ()):   # the person signs in there with that machine's own account; not recorded
            session = Session(key, login_command(host, port), {k: v for k, v in self.environment.items() if not k.startswith('SSH_ASKPASS')},
                              self.loop, closed)
        else:
            session = Session(key, self.command(host, port, self.config['username']), self.environment, self.loop, closed,
                              self.records.setdefault(key, self._list(key)))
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
        for key in [k for k, r in self.records.items() if k not in self.sessions and time.time() - r.touched > RECORD_HOURS * 3600]:
            del self.records[key]
        if self.journal is not None:
            self.journal.prune()

    def recorded(self, user, target, forget=False):
        """The commands the user ran on the endpoint, oldest first. With `forget`, the list is emptied, and so is
        what the journal holds of it."""
        if target not in self.config['targets'] or target in self.config.get('asks', ()):
            raise Refused('target')
        if forget and self.journal is not None:
            self.journal.forget(user, target)
        records = self.records.get((user, target))
        if records is None:
            return []
        items = list(records.items)
        if forget:
            records.items.clear()
        return items

# ---------------------------------------------------------------------------------------------------------------
# Graphical consoles (ADR 0021). The viewer is the console's own web page (noVNC in the Windows container); this
# server only checks who may see it and passes requests through. Nothing on the screen is recorded or analysed.

CONSOLE_COOKIE = 'xoc_console'
CONSOLE_HOURS = 8
CONSOLE_PASSES = 64             # cookies at most, over all users; the oldest goes first
CONSOLE_BODY = 16 * 1024 * 1024
CONSOLE_SOCKETS = ('websockify', 'audio', 'status')
# noVNC 1.7 takes `path` relative to the page's own folder: "websockify" is /terminal/<name>/websockify.
CONSOLE_START = 'vnc.html?autoconnect=1&resize=scale&reconnect=1&path=websockify'
CONSOLE_FILE = re.compile(r'(?:[A-Za-z0-9_~-][A-Za-z0-9._~-]{0,127}/){0,8}[A-Za-z0-9_~-][A-Za-z0-9._~-]{0,127}\Z')
CONSOLE_TYPE = re.compile(r'[a-z]+/[a-z0-9.+-]+(?:; ?charset=[A-Za-z0-9_-]+)?\Z')
_INLINE_SCRIPT = re.compile(rb'<script\b([^>]*)>(.*?)</script\s*>', re.S | re.I)


def console_path(config, path):
    """(console name, the rest of the path) for a path under /terminal/<console>/, else (None, None)."""
    path = path.split('?')[0]
    for name in config.get('consoles', {}):
        prefix = f'/terminal/{name}/'
        if path == prefix[:-1] or path.startswith(prefix):
            return name, path[len(prefix):]
    return None, None


def console_pass(terminals, ticket, name, now=None):
    """Exchange a console ticket for a cookie value. The ticket must name this console."""
    now = time.time() if now is None else now
    user, target = verify(ticket, terminals.config['key'], terminals.seen, now)
    if target != name or name not in terminals.config.get('consoles', {}):
        raise Refused('target')
    passes = terminals.passes
    for old in [token for token, (_, _, until) in passes.items() if until < now]:
        del passes[old]
    while len(passes) >= CONSOLE_PASSES:
        del passes[min(passes, key=lambda token: passes[token][2])]
    token = secrets.token_urlsafe(32)
    passes[token] = (user, name, now + CONSOLE_HOURS * 3600)
    print(json.dumps({'event': 'console_open', 'user': user, 'console': name}), flush=True)
    return token


def console_user(terminals, headers, name, now=None):
    """The user a request's cookie was given to, when it is for this console and still valid; else None."""
    now = time.time() if now is None else now
    for header in headers.get_all('Cookie'):
        for part in header.split(';'):
            key, _, value = part.strip().partition('=')
            found = terminals.passes.get(value) if key == CONSOLE_COOKIE else None
            if found is not None and found[1] == name and found[2] >= now:
                return found[0]
    return None


def console_policy(body, html):
    """The viewer's page carries an inline module script; it may run by its hash, nothing else inline may."""
    hashes = ''
    if html:
        for attributes, code in _INLINE_SCRIPT.findall(body):
            if b'src=' not in attributes.lower() and code.strip():
                hashes += " 'sha256-" + base64.b64encode(hashlib.sha256(code).digest()).decode() + "'"
    return ("default-src 'none'; script-src 'self'" + hashes + "; style-src 'self' 'unsafe-inline'; connect-src 'self'; "
            "img-src 'self' data: blob:; font-src 'self' data:; media-src 'self' blob:; worker-src 'self' blob:; manifest-src 'self'; "
            "frame-ancestors 'self'; base-uri 'self'; form-action 'none'; object-src 'none'")


def unchunk(data):
    """The body of a chunked HTTP/1.1 answer."""
    out, at = bytearray(), 0
    while True:
        end = data.find(b'\r\n', at)
        try:
            size = int(data[at:end].split(b';')[0].strip() or b'0', 16) if end >= 0 else 0
        except ValueError:
            size = 0
        if size <= 0:
            return bytes(out)
        out += data[end + 2:end + 2 + size]
        at = end + 2 + size + 2


async def fetch(host, port, path, seconds=20):
    """(status, content type, body) of one GET to the console's web server; the connection closes after it."""
    reader, writer = await asyncio.wait_for(asyncio.open_connection(host, port), 5)
    try:
        writer.write(f'GET {path} HTTP/1.1\r\nHost: {host}:{port}\r\nUser-Agent: xoc-terminal\r\nConnection: close\r\n\r\n'.encode())
        await writer.drain()
        raw, end = bytearray(), time.monotonic() + seconds
        while len(raw) <= CONSOLE_BODY + 65536:
            chunk = await asyncio.wait_for(reader.read(65536), max(0.1, end - time.monotonic()))
            if not chunk:
                break
            raw += chunk
    finally:
        writer.close()
    head, _, body = bytes(raw).partition(b'\r\n\r\n')
    lines = head.decode('latin-1').split('\r\n')
    status = int(lines[0].split(' ')[1]) if lines[0].startswith('HTTP/1.') and len(lines[0].split(' ')) > 1 and lines[0].split(' ')[1].isdigit() else 502
    fields = {k.strip().lower(): v.strip() for k, _, v in (line.partition(':') for line in lines[1:])}
    if fields.get('transfer-encoding', '').lower() == 'chunked':
        body = unchunk(body)
    elif fields.get('content-length', '').isdigit():
        body = body[:int(fields['content-length'])]
    kind = fields.get('content-type', '')
    return status, kind if CONSOLE_TYPE.match(kind) else 'application/octet-stream', body[:CONSOLE_BODY]


def _notice(status, title, text):
    from http import HTTPStatus
    body = (f'<!doctype html><meta charset="utf-8"><title>{title}</title>'
            f'<body style="font-family:sans-serif;padding:2em"><h1 style="font-size:1.2em">{title}</h1><p>{text}</p>').encode()
    phrase = HTTPStatus(status).phrase
    return status, phrase, {'Content-Type': 'text/html; charset=utf-8', 'Content-Security-Policy': "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'self'"}, body


async def console_request(terminals, request, name, rest):
    """(status, phrase, headers, body) for a plain request under /terminal/<name>/, or None to go on with a WebSocket."""
    common = {'X-Content-Type-Options': 'nosniff', 'Referrer-Policy': 'no-referrer', 'Cache-Control': 'no-store'}
    prefix = f'/terminal/{name}/'
    if rest == 'open':
        try:
            ticket = (parse_qs(urlsplit(request.path).query).get('ticket') or [None])[0]
            token = console_pass(terminals, ticket, name)
        except Refused:
            return _notice(403, '화면을 열 수 없습니다', 'Core 화면에서 다시 여세요. 접속 토큰은 30초 안에 한 번만 사용할 수 있습니다.')
        cookie = f'{CONSOLE_COOKIE}={token}; Path={prefix}; HttpOnly; Secure; SameSite=Strict; Max-Age={CONSOLE_HOURS * 3600}'
        return 303, 'See Other', {**common, 'Set-Cookie': cookie, 'Location': prefix + CONSOLE_START.format(name=name)}, b''
    if rest == '':                                  # the cookie is not sent without the final slash: go to the viewer's page
        return 303, 'See Other', {**common, 'Location': prefix + CONSOLE_START.format(name=name)}, b''
    if console_user(terminals, request.headers, name) is None:
        return _notice(403, '화면을 열 수 없습니다', 'Core에 로그인한 뒤 데이터센터 4층의 PC에서 "Windows 화면 열기"를 누르세요.')
    if rest in CONSOLE_SOCKETS:
        return None
    if not CONSOLE_FILE.match(rest) or any(part in ('.', '..') for part in rest.split('/')):
        return 404, 'Not Found', {**common, 'Content-Type': 'text/plain; charset=utf-8'}, b'not found\n'
    host, port = terminals.config['consoles'][name]
    try:
        status, kind, body = await fetch(host, port, '/' + rest)
    except (OSError, asyncio.TimeoutError, ValueError):
        return _notice(502, '화면에 연결할 수 없습니다', '실습 PC가 설치되어 있지 않거나 켜져 있지 않습니다. '
                       'Core에서 <code>sudo xoc windows status</code>로 확인하세요.')
    from http import HTTPStatus
    phrase = HTTPStatus(status).phrase if status in HTTPStatus._value2member_map_ else 'Upstream'
    return status, phrase, {**common, 'Content-Type': kind,
                                                           'Content-Security-Policy': console_policy(body, kind.startswith('text/html'))}, body


async def consoles_state(terminals):
    """Which consoles answer at all (a TCP connection to their web server). No ticket: says nothing but yes or no."""
    found = {}
    for name, (host, port) in terminals.config.get('consoles', {}).items():
        try:
            _, writer = await asyncio.wait_for(asyncio.open_connection(host, port), 1.5)
            writer.close()
            found[name] = True
        except (OSError, asyncio.TimeoutError):
            found[name] = False
    return found


async def serve_console(websocket, terminals, name, socket):
    """A WebSocket of the console's viewer (the screen, its sound, its status), relayed as it is."""
    from websockets.asyncio.client import connect
    from websockets.exceptions import ConnectionClosed, WebSocketException
    origin, host = websocket.request.headers.get('Origin'), websocket.request.headers.get('Host')
    if not origin or not host or urlsplit(origin).scheme != 'https' or urlsplit(origin).netloc != host:
        return await websocket.close(4403, 'origin')
    if console_user(terminals, websocket.request.headers, name) is None:
        return await websocket.close(4401, 'pass')
    websocket.protocol.max_size = 4 * 1024 * 1024           # a pasted clipboard is larger than a key press
    address, port = terminals.config['consoles'][name]
    try:
        upstream = await asyncio.wait_for(connect(f'ws://{address}:{port}/{socket}', max_size=None, compression=None,
                                                  ping_interval=None, open_timeout=10), 12)
    except (OSError, asyncio.TimeoutError, WebSocketException):
        return await websocket.close(4502, 'console')

    async def pump(source, sink):
        try:
            async for message in source:
                await sink.send(message)
        except ConnectionClosed:
            pass

    pumps = [asyncio.ensure_future(pump(websocket, upstream)), asyncio.ensure_future(pump(upstream, websocket))]
    try:
        await asyncio.wait(pumps, return_when=asyncio.FIRST_COMPLETED)
    finally:
        for task in pumps:
            task.cancel()
        await upstream.close()
        await websocket.close()


async def handle(websocket, terminals):
    """Every WebSocket of this server: a console's, or the terminal's."""
    name, rest = console_path(terminals.config, websocket.request.path)
    if name is not None and rest in CONSOLE_SOCKETS:
        return await serve_console(websocket, terminals, name, rest)
    return await serve_terminal(websocket, terminals)


async def answer(terminals, request):
    """process_request of the server: consoles and their state here, everything else in `respond`."""
    from websockets.datastructures import Headers
    from websockets.http11 import Response
    found = None
    if request.path.split('?')[0] == '/terminal/consoles':
        body = json.dumps({'consoles': await consoles_state(terminals)}).encode()
        found = 200, 'OK', {'Content-Type': 'application/json', 'Cache-Control': 'no-store', 'X-Content-Type-Options': 'nosniff'}, body
    else:
        name, rest = console_path(terminals.config, request.path)
        if name is None:
            return respond(terminals, request)
        found = await console_request(terminals, request, name, rest)
        if found is None:
            return None
    status, phrase, headers, body = found
    return Response(status, phrase, Headers({**headers, 'Content-Length': str(len(body))}), body)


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


def respond(terminals, request):
    """The answer to a plain request (the WebSocket library's request and response types), or None for the
    WebSocket path. Besides the page: GET /terminal/records with a ticket in `X-Xoc-Ticket` returns what that user
    ran on that endpoint (`X-Xoc-Forget: 1` empties the list). The library reads GET requests only."""
    from http import HTTPStatus
    from websockets.datastructures import Headers
    from websockets.http11 import Response
    if request.path.split('?')[0] == '/terminal/records':
        common = {'X-Content-Type-Options': 'nosniff', 'Cache-Control': 'no-store', 'Referrer-Policy': 'no-referrer'}
        try:
            user, target = verify(request.headers.get('X-Xoc-Ticket'), terminals.config['key'], terminals.seen)
            items = terminals.recorded(user, target, forget=request.headers.get('X-Xoc-Forget') == '1')
            status, value = HTTPStatus.OK, {'schema': 'xoc.terminal-records/0.1.0', 'target': target, 'records': items}
        except Refused as problem:
            status, value = HTTPStatus.FORBIDDEN, {'error': 'ticket_' + str(problem) if str(problem) != 'ticket' else 'ticket'}
        body = json.dumps(value, ensure_ascii=False).encode()
        return Response(status.value, status.phrase, Headers({**common, 'Content-Type': 'application/json; charset=utf-8', 'Content-Length': str(len(body))}), body)
    found = page(request.path)
    if found is None:
        return None
    status, kind, body, headers = found
    return Response(status.value, status.phrase, Headers({**headers, 'Content-Type': kind, 'Content-Length': str(len(body))}), body)


async def main(host='0.0.0.0', port=8080):
    from websockets.asyncio.server import serve
    loop = asyncio.get_running_loop()
    terminals = Terminals(settings(), loop, journal=Journal(DATA / 'records.sqlite3'))

    async def sweeper():
        while True:
            await asyncio.sleep(60)
            terminals.sweep()

    stop = loop.create_future()
    loop.add_signal_handler(signal.SIGTERM, lambda: stop.done() or stop.set_result(None))
    async with serve(lambda websocket: handle(websocket, terminals), host, port, process_request=lambda connection, request: answer(terminals, request),
                     ping_interval=20, ping_timeout=40, max_size=65536, max_queue=64, compression=None):
        cleaner = asyncio.ensure_future(sweeper())
        await stop
        cleaner.cancel()
        for session in list(terminals.sessions.values()):
            session.close()


if __name__ == '__main__':
    asyncio.run(main())
