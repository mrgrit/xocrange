"""Read-only evidence queries for entitled commercial modules (ADR-0008).

Core answers closed, literal questions about what it recorded (C1 events, raw
device records, Wazuh alerts, applied device policy, service state, files in
allowed locations) and returns facts with evidence references. It never scores.
"""
from __future__ import annotations

import contextlib
from datetime import datetime, timedelta, timezone
import hashlib
import html
import json
import os
from pathlib import Path
import re
import sqlite3
import stat

from .documents import validate
from .errors import XocError

QUERY = 'xoc.evidence-query/0.1.0'
RESULT = 'xoc.evidence-result/0.1.0'
QUERY_V2 = 'xoc.evidence-query/0.2.0'   # adds c1_aggregate (Joint Force skills)
RESULT_V2 = 'xoc.evidence-result/0.2.0'
QUERY_V3 = 'xoc.evidence-query/0.3.0'   # adds terminal_command (ADR 0019)
RESULT_V3 = 'xoc.evidence-result/0.3.0'
QUERY_V4 = 'xoc.evidence-query/0.4.0'   # an alert question may name only min_level: every alert of the period (JF ADR 0006 revision)
RESULT_V4 = 'xoc.evidence-result/0.4.0'
MAX_GROUPS = 200
MAX_EVIDENCE = 16
MAX_FILE = 256 * 1024
MAX_SCAN = 20000
EXCERPT = 600  # characters of each evidence item shown to instructors (contract maximum 1000)
# A web terminal record checked against the host's own process records (ADR 0019, 2026-12-06).
HOST_SLACK = 2    # seconds around the recorded command: the terminal notes whole seconds
HOST_LAG = 120    # seconds a host record may take to reach the store (the collector's cycle; about 4 s measured)
HOST_DEPTH = 8    # parents followed (sudo, sh -c, timeout …) up to the endpoint's shell
HOST_HITS = 16    # terminal records looked up per check
HOMES = {'attacker': 'attacker-home', 'office-pc': 'office-home'}   # terminal endpoint -> the volume its /home is on


def excerpt(text) -> str:
    """Bounded, printable excerpt of one evidence item for instructor review."""
    if isinstance(text, (bytes, bytearray, memoryview)):
        text = bytes(text).decode('utf-8', 'replace')
    text = ''.join(ch if ch.isprintable() else ' ' for ch in str(text))
    return text[:EXCERPT]


def alert_excerpt(raw) -> str:
    try:
        alert = json.loads(bytes(raw) if isinstance(raw, memoryview) else raw)
        rule = alert.get('rule') or {}
        return excerpt(f"rule {rule.get('id')} L{rule.get('level')} {rule.get('description', '')}: {alert.get('full_log', '')}")
    except (ValueError, TypeError, AttributeError):
        return excerpt(raw)


def record_excerpt(command, status, output, needle=None) -> str:
    """One terminal record for instructor review: the command, its exit status, and the output around what was asked for."""
    head = f"$ {command[:200]} [exit {'?' if status is None else status}] "
    room = EXCERPT - len(head)
    at = output.find(needle) if needle else -1
    start = max(0, at - room // 3) if at > 0 else 0
    return excerpt(head + ('…' if start else '') + output[start:start + room])


_SYSMON_FIELD = re.compile(r'<Data Name="(\w+)">([^<]*)</Data>')


def process_start(raw):
    """The fields of one host process-start record (Sysmon event 1) that the cross-check reads, or None."""
    text = bytes(raw).decode('utf-8', 'replace') if isinstance(raw, (bytes, bytearray, memoryview)) else str(raw)
    if '<EventID>1</EventID>' not in text:
        return None
    fields = {name: html.unescape(value) for name, value in _SYSMON_FIELD.findall(text)}
    try:
        started = datetime.strptime(fields['UtcTime'], '%Y-%m-%d %H:%M:%S.%f').replace(tzinfo=timezone.utc).timestamp()
        return {'started': started, 'guid': fields['ProcessGuid'], 'parent': fields.get('ParentProcessGuid'),
                'parent_pid': int(fields.get('ParentProcessId') or 0), 'image': fields.get('Image', ''),
                'command': fields.get('CommandLine', ''), 'directory': fields.get('CurrentDirectory', '')}
    except (KeyError, ValueError):
        return None


def event_excerpt(event: str) -> str:
    try:
        data = json.loads(event)
        data.pop('evidence', None)
        return excerpt(json.dumps(data, ensure_ascii=False, sort_keys=True, separators=(',', ':')))
    except ValueError:
        return excerpt(event)
# ADR 0026: the fields the Core SIEM search shows for one event, as a small JSON object (always under 1000 characters).
SHOWN = ('timestamp', 'event.action', 'event.outcome', 'event.severity', 'network.protocol', 'network.source.ip',
         'network.destination.ip', 'network.destination.port', 'rule.id', 'http.request.method', 'url.path',
         'http.response.status_code', 'process.name', 'user.name', 'host.name')


def event_fields(event: str) -> str:
    try:
        data = json.loads(event)
    except ValueError:
        return excerpt(event)
    out = {}
    for name in SHOWN:
        value = data
        for part in name.split('.'):
            value = value.get(part) if isinstance(value, dict) else None
        if isinstance(value, (str, int, float)) and not isinstance(value, bool):
            out[name] = excerpt(value)[:56] if isinstance(value, str) else value
    return json.dumps(out, ensure_ascii=False, separators=(',', ':'))[:1000]
# Raw device record sources by Assessor log name (collector FILES).
LOG_SOURCES = {'nftables': 'nftables', 'suricata': 'suricata', 'modsec': 'modsecurity',
               'apache-access': 'apache-access', 'apache-error': 'apache-error'}
LOG_SERVICE = {'nftables': 'fw', 'suricata': 'ips', 'modsec': 'web', 'apache-access': 'web', 'apache-error': 'web'}
# Applied device policy written by the console brokers (planner console-*-state volumes).
POLICY_FILES = {'fw': 'current.conf', 'ips': 'current.conf', 'waf': 'current.conf'}
# Files may be read only below these prefixes; device configuration is device_config.
RANGE_SERVICES = ('fw', 'ips', 'web')
FILE_PREFIXES = ('/tmp/', '/var/tmp/', '/dev/shm/', '/var/www/html/')


def canonical(value) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(',', ':'), ensure_ascii=False).encode()


def params_sha256(params) -> str:
    return hashlib.sha256(canonical(params)).hexdigest()


def stamp(moment: datetime) -> str:
    return moment.astimezone(timezone.utc).isoformat(timespec='microseconds').replace('+00:00', 'Z')


def parse(value: str) -> datetime:
    return datetime.fromisoformat(value.replace('Z', '+00:00'))


class Sources:
    """Where evidence lives. Production wiring is in `host_sources`; tests pass fakes."""

    def __init__(self, store: Path, policy: dict | None = None, pid=None, processes=None, now=None, services=None, terminal=None,
                 homes=None, members=None):
        self.store = Path(store)
        # The web terminal's journal of finished commands (ADR 0019), if this appliance has the terminal.
        self.terminal = Path(terminal) if terminal else None
        # What tells a host process record apart as one of a terminal endpoint's: where the endpoint's /home
        # volume is on the host, and the host pids living in the endpoint's container right now.
        self.homes = {target: str(path).rstrip('/') for target, path in (homes or {}).items()}
        self.members = members or (lambda target: set())
        # Services whose files, ports and processes may be inspected: the range's security
        # devices and learner targets only, never Core infrastructure or other modules.
        self.services = frozenset(services if services is not None else RANGE_SERVICES)
        self.policy = policy or {}            # device -> directory holding current.conf
        self.pid = pid or (lambda service: None)            # service -> host pid of its main process
        self.processes = processes or (lambda service: [])  # service -> process names
        self.now = now or (lambda: datetime.now(timezone.utc))

    @contextlib.contextmanager
    def database(self):
        """One read-only connection for one query, closed afterwards. sqlite3's own `with connect(...)` only ends a
        transaction and leaves the file open: the service then lost two descriptors per query until accept() hit the
        1024 limit and the module's socket stopped answering (192.168.16.52, 2026-12-04, about 17 hours after a start)."""
        if not self.store.is_file():
            raise XocError('evidence_unavailable', 'The SIEM evidence store is not available.')
        db = sqlite3.connect(f'file:{self.store}?mode=ro', uri=True, timeout=10)
        try:
            yield db
        finally:
            db.close()


class Evaluator:
    def __init__(self, sources: Sources, request: dict):
        self.sources = sources
        self.request = request
        self.attackers = set(request.get('attacker_ips') or [])
        self.living = {}

    def window(self, params):
        window = self.request.get('window')
        if window:
            return window['since'], window['until']
        until = self.sources.now()
        return stamp(until - timedelta(seconds=params.get('since_sec', 3600))), stamp(until)

    def run(self) -> dict:
        results = []
        with self.sources.database() as db:
            self.db = db
            for check in self.request['checks']:
                try:
                    groups = None
                    if check['type'] == 'c1_aggregate':
                        passed, count, groups = self.check_c1_aggregate(check)
                        evidence, reason = [], None
                    else:
                        passed, count, evidence, reason = getattr(self, 'check_' + check['type'])(check)
                    result = 'passed' if passed else 'failed'
                except XocError as exc:
                    passed, count, evidence, reason, result, groups = False, 0, [], exc.code, 'inconclusive', None
                item = {'check_id': check['id'], 'params_sha256': params_sha256(check['params']),
                        'result': result, 'count': count, 'evidence': evidence[:MAX_EVIDENCE]}
                if groups is not None:
                    item['groups'] = groups
                if reason:
                    item['reason'] = reason[:500]
                results.append(item)
        version = {QUERY_V2: RESULT_V2, QUERY_V3: RESULT_V3, QUERY_V4: RESULT_V4}.get(self.request.get('schema_version'), RESULT)
        return {'schema_version': version, 'request_id': self.request['request_id'],
                'evaluated_at': stamp(self.sources.now()), 'results': results}

    # ── SIEM store ──────────────────────────────────────────────
    def check_c1_event(self, check):
        p = check['params']
        since, until = self.window(p)
        clauses, args = ['producer=?', 'observed>=?', 'observed<=?'], [p['producer'], since, until]
        for field, value in (p.get('where') or {}).items():
            clauses.append(f"json_extract(event, '$.{field}')=?")
            args.append(value)
        if p.get('contains'):
            clauses.append(f"instr(json_extract(event, '$.{p['contains']['field']}'), ?)>0")
            args.append(p['contains']['value'])
        if p.get('source_is_attacker'):
            if not self.attackers:
                raise XocError('attacker_unknown', 'source_is_attacker needs attacker_ips in the request.')
            clauses.append("json_extract(event, '$.network.source.ip') IN (%s)" % ','.join('?' * len(self.attackers)))
            args.extend(sorted(self.attackers))
        newest = bool(p.get('newest_first'))      # ADR 0026: the Core SIEM search shows the latest first, as fields
        rows = self.db.execute('SELECT id, observed, event FROM events WHERE ' + ' AND '.join(clauses)
                               + ' ORDER BY observed' + (' DESC' if newest else '') + ' LIMIT ?', (*args, MAX_SCAN)).fetchall()
        evidence = [{'kind': 'c1_event', 'ref': 'c1:' + r[0], 'sha256': hashlib.sha256(r[2].encode()).hexdigest(),
                     'observed_at': r[1], 'excerpt': (event_fields if newest else event_excerpt)(r[2])} for r in rows[:MAX_EVIDENCE]]
        return len(rows) >= p.get('min_count', 1), len(rows), evidence, None

    def check_c1_aggregate(self, check):
        """Per-source facts over up to 180 days (query v0.2): how much, on how many days and hours,
        how much outside business hours, first and last seen, which producers, top rules, how many
        destination ports. Facts only, no scores; the skill's own program decides what is unusual."""
        p = check['params']
        until = self.sources.now()
        since = stamp(until - timedelta(days=p['since_days']))
        hours = p.get('business_hours')
        shift = f"{hours['utc_offset_minutes']:+d} minutes" if hours else '+0 minutes'
        local = f"datetime(substr(observed, 1, 19), '{shift}')"
        source = "json_extract(event, '$.network.source.ip')"
        clauses, args = [f'{source} IS NOT NULL', 'observed>=?', 'observed<=?'], [since, stamp(until)]
        if p.get('producers'):
            clauses.append('producer IN (%s)' % ','.join('?' * len(p['producers'])))
            args.extend(p['producers'])
        where = ' AND '.join(clauses)
        off = ''
        if hours:
            days = ','.join(str(int(d)) for d in hours['weekdays'])
            off = (f", sum(CASE WHEN CAST(strftime('%w', {local}) AS INTEGER) IN ({days}) "
                   f"AND CAST(strftime('%H', {local}) AS INTEGER) >= {int(hours['start'])} "
                   f"AND CAST(strftime('%H', {local}) AS INTEGER) < {int(hours['end'])} THEN 0 ELSE 1 END)")
        rows = self.db.execute(
            f"SELECT {source} AS k, count(*), count(DISTINCT substr({local}, 1, 10)), count(DISTINCT substr({local}, 1, 13)), "
            f"min(observed), max(observed), count(DISTINCT json_extract(event, '$.network.destination.port')){off} "
            f"FROM events WHERE {where} GROUP BY k HAVING count(*) >= ? ORDER BY count(*) DESC, k LIMIT ?",
            (*args, p.get('min_events', 1), min(p.get('top', 50), MAX_GROUPS))).fetchall()
        groups, keys = {}, [r[0] for r in rows]
        for r in rows:
            groups[r[0]] = {'key': str(r[0])[:64], 'events': r[1], 'distinct_days': r[2], 'active_hours': r[3],
                            'first_seen': self.iso(r[4]), 'last_seen': self.iso(r[5]), 'destination_ports': r[6],
                            'producers': {}, 'top_rules': []}
            if hours:
                groups[r[0]]['off_hours'] = r[7]
        if keys:
            marks = ','.join('?' * len(keys))
            for k, producer, n in self.db.execute(
                    f"SELECT {source}, producer, count(*) FROM events WHERE {where} AND {source} IN ({marks}) GROUP BY 1, 2",
                    (*args, *keys)):
                groups[k]['producers'][producer] = n
            ranked = {}
            for k, rule, n in self.db.execute(
                    f"SELECT {source}, json_extract(event, '$.rule.id'), count(*) FROM events WHERE {where} AND {source} IN ({marks}) "
                    f"AND json_extract(event, '$.rule.id') IS NOT NULL GROUP BY 1, 2", (*args, *keys)):
                ranked.setdefault(k, []).append((n, str(rule)[:128]))
            for k, items in ranked.items():
                groups[k]['top_rules'] = [{'id': rule, 'count': n} for n, rule in sorted(items, key=lambda x: (-x[0], x[1]))[:5]]
        return bool(rows), len(rows), [groups[k] for k in keys]

    @staticmethod
    def iso(value):
        return value if value.endswith('Z') else stamp(parse(value))

    def check_wazuh_alert(self, check):
        p = check['params']
        since, until = self.window(p)
        clauses, args = ['observed>=?', 'observed<=?'], [since, until]
        # The stored alert is `raw` (the search `document` column is empty since K12 storage
        # changes); guard so one malformed record cannot fail the whole query.
        alert = "(CASE WHEN json_valid(CAST(raw AS TEXT)) THEN CAST(raw AS TEXT) END)"
        if 'rule_id' in p:
            clauses.append(f"json_extract({alert}, '$.rule.id')=?"); args.append(p['rule_id'])
        if 'min_level' in p:
            clauses.append(f"CAST(json_extract({alert}, '$.rule.level') AS INTEGER)>=?"); args.append(p['min_level'])
        for group in p.get('groups') or []:
            clauses.append(f"EXISTS (SELECT 1 FROM json_each({alert}, '$.rule.groups') WHERE value=?)"); args.append(group)
        if 'pattern' in p:
            clauses.append('instr(CAST(raw AS TEXT), ?)>0'); args.append(p['pattern'])
        rows = self.db.execute('SELECT id, observed, sha256 FROM wazuh_alerts WHERE ' + ' AND '.join(clauses)
                               + ' ORDER BY observed LIMIT ?', (*args, MAX_SCAN)).fetchall()
        evidence = []
        for r in rows[:MAX_EVIDENCE]:
            raw = self.db.execute('SELECT raw FROM wazuh_alerts WHERE id=?', (r[0],)).fetchone()[0]
            evidence.append({'kind': 'alert', 'ref': 'wazuh:' + r[0], 'sha256': r[2], 'observed_at': r[1], 'excerpt': alert_excerpt(raw)})
        return bool(rows), len(rows), evidence, None

    def check_log_contains(self, check):
        p = check['params']
        if LOG_SERVICE[p['log']] != check['target']:
            raise XocError('log_target', 'The log does not belong to the requested device.')
        since, until = self.window(p)
        rows = self.db.execute('SELECT ref, observed, sha256, substr(CAST(raw AS TEXT), 1, 2000) FROM records WHERE source=? AND observed>=? AND observed<=? '
                               'AND instr(CAST(raw AS TEXT), ?)>0 ORDER BY observed LIMIT ?',
                               (LOG_SOURCES[p['log']], since, until, p['pattern'], MAX_SCAN)).fetchall()
        evidence = [{'kind': 'c1_event', 'ref': r[0], 'sha256': r[2], 'observed_at': r[1], 'excerpt': excerpt(r[3])}
                    for r in rows[:MAX_EVIDENCE]]
        return bool(rows), len(rows), evidence, None

    # ── What the learner ran in the web terminal (ADR 0019) ─────
    def check_terminal_command(self, check):
        """Commands finished in the web terminal on one endpoint. The record is written from marks the learner's own
        shell prints, so it says what the session showed — a learner can make the shell print anything. It is a fact
        about the session, not proof that a program ran; the module that asks decides how far to trust it."""
        store = self.sources.terminal
        if store is None or not store.is_file():
            raise XocError('terminal_records_unavailable', 'This appliance keeps no web terminal records.')
        p = check['params']
        since, until = self.window(p)
        try:
            db = sqlite3.connect(f'file:{store}?mode=ro', uri=True, timeout=10)
            try:
                rows = db.execute('SELECT id, at, command, exit, output, seconds FROM records WHERE target=? AND at>=? AND at<=? AND instr(command, ?)>0 '
                                  'ORDER BY at, id LIMIT ?', (check['target'], int(parse(since).timestamp()), int(parse(until).timestamp()) + 1,
                                                              p['pattern'], MAX_SCAN)).fetchall()
            finally:
                db.close()
        except sqlite3.Error:
            raise XocError('terminal_records_unavailable', 'The web terminal records could not be read.')
        hits = [r for r in rows if ('exit_code' not in p or r[3] == p['exit_code']) and ('output_pattern' not in p or p['output_pattern'] in r[4])]
        # The host's own record of the same command, where there is one: evidence the learner's shell did not write.
        # It is attached only when as many records as the check asks for each have one, so its presence means
        # "the host saw these commands start"; the result itself still follows the terminal records alone.
        seen = [(r, found[0]) for r in hits[:HOST_HITS] if (found := self.host_processes(check['target'], p['pattern'], r))]
        confirmed = seen if len(seen) >= p.get('min_count', 1) else []
        first = [r for r, _ in confirmed]
        shown = (first + [r for r in hits if r not in first])[:MAX_EVIDENCE // 2 if confirmed else MAX_EVIDENCE]
        evidence = [{'kind': 'terminal_record', 'ref': f'terminal:{check["target"]}:{r[0]}',
                     'sha256': hashlib.sha256(canonical({'target': check['target'], 'at': r[1], 'command': r[2], 'exit': r[3], 'output': r[4]})).hexdigest(),
                     'observed_at': stamp(datetime.fromtimestamp(r[1], timezone.utc)), 'excerpt': record_excerpt(r[2], r[3], r[4], p.get('output_pattern'))}
                    for r in shown]
        evidence += [{'kind': 'c1_event', 'ref': 'c1:' + row[0], 'sha256': hashlib.sha256(row[2].encode()).hexdigest(), 'observed_at': row[1],
                      'excerpt': excerpt(f"host process record: {start['image']} started as: {start['command']}")}
                     for _, (row, start) in confirmed[:MAX_EVIDENCE // 2]]
        return len(hits) >= p.get('min_count', 1), len(hits), evidence, None

    def host_processes(self, target, pattern, record):
        """Host process records (Sysmon process start, written by the host and not by the learner's shell) that
        carry the same literal in their command line, started while the recorded command ran, by a process of
        that terminal endpoint. Shell built-ins start no process and are never found here. A fact for the asking
        module; any trouble reading it means "not found", never a failed check."""
        since, until = record[1] - HOST_SLACK, record[1] + (record[5] or 0) + HOST_SLACK
        moment = lambda seconds: stamp(datetime.fromtimestamp(seconds, timezone.utc))
        try:
            rows = self.db.execute(
                "SELECT e.id, e.observed, e.event, r.raw FROM events e JOIN records r ON r.ref=e.ref WHERE e.producer='sysmon' "
                "AND e.observed>=? AND e.observed<=? AND json_extract(e.event, '$.sysmon.event_id')=1 ORDER BY e.observed LIMIT ?",
                (moment(since), moment(until + HOST_LAG), MAX_SCAN)).fetchall()
        except sqlite3.Error:
            return []
        starts = {}
        for row in rows:
            start = process_start(row[3])
            if start:
                starts[start['guid']] = (row, start)
        return [(row, start) for row, start in starts.values()
                if since <= start['started'] <= until and pattern in start['command'] and self.of_endpoint(target, start, starts)]

    def of_endpoint(self, target, start, starts):
        """Whether a host process record belongs to the terminal endpoint: it, or a parent that started in the same
        moments (sudo, sh -c), ran in the endpoint's /home volume — the host record shows that volume's host path —
        or is a child of a process living in the endpoint's container now (its shell)."""
        home = self.sources.homes.get(target)
        if target not in self.living:
            try:
                self.living[target] = set(self.sources.members(target))
            except Exception:           # the container engine not answering must not fail an evidence query
                self.living[target] = set()
        for _ in range(HOST_DEPTH):
            if home and (home + '/') in start['directory'] + '/':
                return True
            if start['parent_pid'] in self.living[target]:
                return True
            if start['parent'] not in starts:
                return False
            start = starts[start['parent']][1]
        return False

    # ── Device policy and service state ─────────────────────────
    def check_device_config(self, check):
        directory = self.sources.policy.get(check['target'])
        if directory is None:
            raise XocError('policy_unavailable', 'The device policy is not managed on this appliance.')
        data = read_bounded(Path(directory), POLICY_FILES.get(check['target'], 'current.conf'))
        text = data.decode('utf-8', 'replace')
        p = check['params']
        passed = p['contains'] in text if 'contains' in p else p['absent'] not in text
        ref = f'policy:{check["target"]}'
        return passed, int(passed), [{'kind': 'device_config', 'ref': ref, 'sha256': hashlib.sha256(data).hexdigest()}], None

    def check_port_listening(self, check):
        pid = self.service_pid(check['target'])
        port, protocol = check['params']['port'], check['params'].get('protocol', 'tcp')
        tables = ('tcp', 'tcp6') if protocol == 'tcp' else ('udp', 'udp6')
        listening = False
        for table in tables:
            path = Path(f'/proc/{pid}/net/{table}')
            if not path.is_file():
                continue
            for line in path.read_text().splitlines()[1:]:
                fields = line.split()
                if len(fields) > 3 and int(fields[1].rsplit(':', 1)[1], 16) == port and (protocol == 'udp' or fields[3] == '0A'):
                    listening = True
        digest = hashlib.sha256(f'{check["target"]}:{protocol}:{port}:{listening}'.encode()).hexdigest()
        return listening, int(listening), [{'kind': 'service_state', 'ref': f'service:{check["target"]}', 'sha256': digest}], None

    def check_process_running(self, check):
        self.allowed(check['target'])
        names = self.sources.processes(check['target'])
        running = check['params']['name'] in names
        digest = hashlib.sha256(canonical(sorted(set(names)))).hexdigest()
        return running, names.count(check['params']['name']), [{'kind': 'service_state', 'ref': f'service:{check["target"]}', 'sha256': digest}], None

    def check_file_exists(self, check):
        data = self.container_file(check)
        return data is not None, int(data is not None), self.file_evidence(check, data), None

    def check_file_contains(self, check):
        data = self.container_file(check)
        passed = data is not None and check['params']['pattern'] in data.decode('utf-8', 'replace')
        return passed, int(passed), self.file_evidence(check, data), None

    def check_file_hash(self, check):
        data = self.container_file(check)
        passed = data is not None and hashlib.sha256(data).hexdigest() == check['params']['sha256']
        return passed, int(passed), self.file_evidence(check, data), None

    def allowed(self, service):
        if service not in self.sources.services:
            raise XocError('service_not_allowed', 'Only range devices and learner targets can be inspected.')

    def service_pid(self, service):
        self.allowed(service)
        pid = self.sources.pid(service)
        if not pid:
            raise XocError('service_unavailable', 'The service is not running on this appliance.')
        return pid

    def container_file(self, check):
        path = check['params']['path']
        if not path.startswith(FILE_PREFIXES):
            raise XocError('path_not_allowed', 'Files may be read only from allowed locations.')
        root = Path(f'/proc/{self.service_pid(check["target"])}/root')
        try:
            return read_bounded(root, path.lstrip('/'))
        except FileNotFoundError:
            return None

    @staticmethod
    def file_evidence(check, data):
        if data is None:
            return []
        return [{'kind': 'file', 'ref': f'file:{check["target"]}:{check["params"]["path"]}', 'sha256': hashlib.sha256(data).hexdigest()}]


def read_bounded(base: Path, relative: str) -> bytes:
    """Open base/relative one component at a time without following links."""
    parts = [p for p in relative.split('/') if p]
    if not parts or any(p in ('.', '..') for p in parts):
        raise XocError('path_not_allowed', 'Unexpected path component.')
    fd = os.open(base, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    try:
        for part in parts[:-1]:
            next_fd = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=fd)
            os.close(fd)
            fd = next_fd
        try:
            leaf = os.open(parts[-1], os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=fd)
        except OSError as exc:
            if exc.errno == 40:  # ELOOP: a link where a file was expected
                raise XocError('path_not_allowed', 'Links are not followed.') from exc
            raise
        try:
            info = os.fstat(leaf)
            if not stat.S_ISREG(info.st_mode):
                raise XocError('path_not_allowed', 'Only regular files can be read.')
            if info.st_size > MAX_FILE:
                raise XocError('file_too_large', 'The file exceeds the evidence size limit.')
            return os.read(leaf, MAX_FILE + 1)[:MAX_FILE]
        finally:
            os.close(leaf)
    except NotADirectoryError as exc:
        raise FileNotFoundError(relative) from exc
    finally:
        os.close(fd)


def evaluate(sources: Sources, request: dict) -> dict:
    validate(request, 'evidence-query')
    if 'checks' not in request or request.get('schema_version') not in (QUERY, QUERY_V2, QUERY_V3, QUERY_V4):
        raise XocError('schema_violation', 'Expected an evidence query.')
    if request['schema_version'] not in (QUERY_V3, QUERY_V4) and any(c.get('type') == 'terminal_command' for c in request['checks']):
        raise XocError('schema_violation', 'terminal_command needs evidence query v0.3.')
    if request['schema_version'] != QUERY_V4 and any(c.get('type') == 'wazuh_alert' and not {'rule_id', 'groups', 'pattern'} & set(c.get('params') or {})
                                                     for c in request['checks']):
        raise XocError('schema_violation', 'An alert question with only min_level needs evidence query v0.4.')
    if request['schema_version'] == QUERY and any(c.get('type') == 'c1_aggregate' for c in request['checks']):
        raise XocError('schema_violation', 'c1_aggregate needs evidence query v0.2.')
    return validate(Evaluator(sources, request).run(), 'evidence-query')


# ── Host service (root): one socket per entitled module ─────────────────────
STATE = Path('/var/lib/xocrange')
AUDIT = Path('/var/log/xocrange/evidence.jsonl')
SOCKET_NAME = 'evidence.sock'
CREDENTIAL_FILES = ('range-control.url', 'client.crt', 'client.key', 'ca.crt')
MAX_REQUEST = 512 * 1024


def _installed():
    from .lab import Docker, checked_plan
    install = json.loads((STATE / 'last-install.json').read_text())
    release = Path(install['release'])
    plan_dir, result = checked_plan(release, install['plan'], entitlement_action='read')
    return release, Docker(plan_dir / 'compose.yaml', result['compose']['name']), result


def _volume(engine, project, short):
    info, = json.loads(engine.run(['volume', 'inspect', f'{project}_{short}']))
    labels = info.get('Labels') or {}
    mount = Path(info['Mountpoint'])
    if (labels.get('com.docker.compose.project') != project or labels.get('com.docker.compose.volume') != short
            or info.get('Driver') != 'local' or not mount.is_absolute() or any(p.is_symlink() for p in (mount, *mount.parents))):
        raise XocError('untrusted_volume', 'Volume ownership differs from the validated plan.')
    return mount


def evidence_modules(result):
    """Selected modules entitled to evidence-query: id -> (service names, container uid)."""
    from .planner import EVIDENCE
    modules = {}
    services = result['compose']['services']
    for identifier in result['lock']['selected']:
        owned = [name for name, service in services.items()
                 if f'evidence-{identifier}:/run/xoc-evidence:ro' in service.get('volumes', [])]
        if owned:
            uid = int(str(services[owned[0]]['user']).split(':')[0])
            modules[identifier] = (owned, uid)
    return modules


def credential_modules(result):
    """Selected modules that hold a Range Control credentials volume: id -> (service names, container uid)."""
    modules = {}
    services = result['compose']['services']
    for identifier in result['lock']['selected']:
        owned = [name for name, service in services.items()
                 if f'module-{identifier}-credentials:/run/xoc-module:ro' in service.get('volumes', [])]
        if owned:
            modules[identifier] = (owned, int(str(services[owned[0]]['user']).split(':')[0]))
    return modules


def host_sources(engine, result):
    project = result['compose']['name']
    policy = {}
    for device in ('fw', 'ips', 'waf'):
        if f'console-{device}-state' in (result['compose'].get('volumes') or {}):
            policy[device] = _volume(engine, project, f'console-{device}-state')

    def container(service):
        ids = engine.run(['ps', '-q', service], compose=True).split()
        return ids[0] if ids else None

    def pid(service):
        if service not in result['compose']['services']:
            return None
        cid = container(service)
        return int(engine.run(['inspect', '--format', '{{.State.Pid}}', cid]).strip() or 0) if cid else None

    def processes(service):
        cid = container(service) if service in result['compose']['services'] else None
        if not cid:
            return []
        # Docker needs a PID column in the ps output (`-eo comm` alone is refused).
        rows = engine.run(['top', cid, '-o', 'pid,comm']).splitlines()[1:]
        return [row.split(None, 1)[1].strip() for row in rows if len(row.split(None, 1)) == 2]

    def members(target):
        # Host pids living in a terminal endpoint's container (ADR 0019 cross-check).
        cid = container(target) if target in HOMES and target in result['compose']['services'] else None
        if not cid:
            return set()
        rows = engine.run(['top', cid, '-o', 'pid']).splitlines()[1:]
        return {int(row.split()[0]) for row in rows if row.split() and row.split()[0].isdigit()}

    targets = {t['service'] for t in result.get('registry', {}).get('targets', [])}
    terminal, homes = None, {}
    volumes = result['compose'].get('volumes') or {}
    if 'terminal-data' in volumes:
        terminal = Path(_volume(engine, project, 'terminal-data')) / 'records.sqlite3'
        homes = {target: _volume(engine, project, short) for target, short in HOMES.items() if short in volumes}
    return Sources(STATE / 'siem' / 'events.sqlite3', policy=policy, pid=pid, processes=processes,
                   services=set(RANGE_SERVICES) | targets, terminal=terminal, homes=homes, members=members)


def audit(module, request, response=None, error=None):
    entry = {'at': stamp(datetime.now(timezone.utc)), 'module': module, 'request_id': request.get('request_id') if isinstance(request, dict) else None}
    if isinstance(request, dict) and isinstance(request.get('checks'), list):
        entry['checks'] = [{'id': c.get('id'), 'type': c.get('type'), 'target': c.get('target'),
                            'params_sha256': params_sha256(c.get('params'))} for c in request['checks'] if isinstance(c, dict)]
    if response:
        entry['results'] = [{'id': r['check_id'], 'result': r['result'], 'count': r['count']} for r in response['results']]
    if error:
        entry['error'] = error
    AUDIT.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(AUDIT, os.O_WRONLY | os.O_APPEND | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    with os.fdopen(fd, 'a') as handle:
        handle.write(json.dumps(entry, ensure_ascii=False) + '\n')


def handle(connection, module, uid, sources):
    """One newline-terminated JSON query per connection from the module's own uid."""
    import socket
    import struct
    peer_pid, peer_uid, _ = struct.unpack('3i', connection.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize('3i')))
    request, response = None, None
    try:
        if peer_uid != uid:
            raise XocError('peer_not_allowed', 'Only the module container user may query its evidence socket.')
        connection.settimeout(10)
        data = b''
        while not data.endswith(b'\n'):
            chunk = connection.recv(65536)
            if not chunk:
                break
            data += chunk
            if len(data) > MAX_REQUEST:
                raise XocError('request_too_large', 'Evidence query exceeds the size limit.')
        request = json.loads(data)
        response = evaluate(sources, request)
        connection.sendall(canonical(response) + b'\n')
        audit(module, request, response)
    except Exception as exc:  # noqa: BLE001 — every failure gets an answer and an audit line
        code = exc.code if isinstance(exc, XocError) else ('invalid_request' if isinstance(exc, ValueError) else 'internal_error')
        try:
            connection.sendall(canonical({'error': code}) + b'\n')
        except OSError:
            pass
        audit(module, request or {}, error=code)
    finally:
        connection.close()


def serve():
    """Serve every entitled module's socket until stopped (systemd: xocrange-evidence)."""
    import socket
    import sys
    import threading
    import time
    _, engine, result = _installed()
    modules = evidence_modules(result)
    if not modules:
        return {'status': 'idle', 'modules': []}
    sources = host_sources(engine, result)
    project = result['compose']['name']
    listeners = []
    for module, (_, uid) in modules.items():
        directory = _volume(engine, project, f'evidence-{module}')
        path = directory / SOCKET_NAME
        if path.exists() or path.is_symlink():
            path.unlink()
        listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        listener.bind(str(path))
        os.chown(path, uid, 0)
        os.chmod(path, 0o600)
        os.chown(directory, uid, 0)
        os.chmod(directory, 0o500)
        try:                                       # C1 v0.3 activity log: written by the module only
            activity = _volume(engine, project, f'activity-{module}')
            os.chown(activity, uid, 0)
            os.chmod(activity, 0o700)
        except XocError:
            pass                                   # plans from before C1 v0.3 have no activity volume
        listener.listen(16)
        listeners.append((module, uid, listener))

    def accept(module, uid, listener):
        while True:
            try:
                connection, _ = listener.accept()
            except OSError as exc:              # e.g. EMFILE: wait and accept again instead of losing the socket for good
                print(f'evidence: {module}: accept failed: {exc}', file=sys.stderr, flush=True)
                time.sleep(1)
                continue
            try:
                threading.Thread(target=handle, args=(connection, module, uid, sources), daemon=True).start()
            except RuntimeError as exc:         # no thread could be started: refuse this one connection, keep serving
                print(f'evidence: {module}: {exc}', file=sys.stderr, flush=True)
                connection.close()

    threads = [threading.Thread(target=accept, args=item, daemon=True) for item in listeners]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    return {'status': 'stopped', 'modules': sorted(modules)}


def install_credentials(identifier, source: Path):
    """Copy a module's Range Control URL, client certificate/key and CA into its credentials volume."""
    if os.geteuid() != 0:
        raise XocError('root_required', 'Module credentials require sudo.')
    _, engine, result = _installed()
    modules = credential_modules(result)
    if identifier not in modules:
        raise XocError('module_not_entitled', 'The module is not installed with a Range Control credentials volume.')
    target = _volume(engine, result['compose']['name'], f'module-{identifier}-credentials')
    uid = modules[identifier][1]
    for name in CREDENTIAL_FILES:
        data = read_bounded(Path(source), name)
        tmp = target / f'.{name}.tmp'
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW | os.O_CLOEXEC, 0o400)
        with os.fdopen(fd, 'wb') as handle:
            handle.write(data)
        os.chown(tmp, uid, 0)
        os.replace(tmp, target / name)
    os.chown(target, uid, 0)
    os.chmod(target, 0o500)
    return {'status': 'installed', 'module': identifier, 'files': list(CREDENTIAL_FILES)}


ENROLLED_CREDENTIALS = Path('/etc/xocrange/livefire/credentials')      # written by the installer when the Core enrolls


def enrolled_credentials(identifier, source=ENROLLED_CREDENTIALS):
    """A module added on an enrolled Core gets the Core's Range Control credentials, unless it already has some.

    Without this the operator has to run `xoc module credentials <id> --from ...` after every `xoc module add`, and a
    module added without it runs but stays disconnected from the school's Range Control. Returns what
    `install_credentials` returns, or None when it does not apply: the Core is not enrolled, the module has no
    credentials volume, or the volume already holds credentials (those may have been installed by hand)."""
    source = Path(source)
    if not all((source / name).is_file() for name in CREDENTIAL_FILES):
        return None
    _, engine, result = _installed()
    if identifier not in credential_modules(result):
        return None
    target = _volume(engine, result['compose']['name'], f'module-{identifier}-credentials')
    if all((target / name).exists() for name in CREDENTIAL_FILES):
        return None
    return install_credentials(identifier, source)


def reload_service():
    import subprocess
    if Path('/etc/systemd/system/xocrange-evidence.service').exists():
        subprocess.run(['systemctl', 'restart', 'xocrange-evidence'], capture_output=True, timeout=60)
