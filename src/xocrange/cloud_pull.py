"""Pull this Core's practice-cloud records from the school's Range Control (ADR 0015 §4): audit records, and the
VPC flow log records and Network Firewall alerts the learner turned on.

The practice cloud (M20) is never part of Core. Where it runs is one of two places (ADR 0015):

- on a class server shared by the class: Range Control hands an enrolled Core the records of the accounts held by
  the learner assigned to it; the Core asks with its range certificate, over the same mutual-TLS gateway as license
  renewal, and keeps the cursor;
- on this Core's own machine, for its one learner (`cloud_local.py`, Live Fire license or above): the Core reads
  the cloud's administration API on the loopback instead. When there is one, it takes the place of the school's.

Either way the Core pulls; nothing is pushed into it.

Everything in the reply is untrusted input: the shape is checked here and every record again by the C1 normalizer
(`cloud_events.py`). tenant_id/range_id of the resulting events come from this collector's identity.
"""
import json
import re
import ssl
import urllib.error
import urllib.parse
import urllib.request

from .documents import canonical
from .entitlements import LIVEFIRE_CREDENTIALS
from .errors import XocError

SCHEMAS = ('xoc.range-cloud-events/0.1.0', 'xoc.range-cloud-events/0.2.0')
# Security log records this Core can turn into events, besides audit records (cloud_events.KINDS). A Range Control
# from before these existed ignores the request and answers with audit records only (0.1.0).
KINDS = 'vpc-flow,network-firewall-alert'
SOURCE, SOURCE_ID, CURSOR = 'xoc-cloud', 'cloud-audit', 'cloud-audit'
INTERVAL = 30           # seconds between pulls
RETRY = 120             # seconds before the next try after Range Control did not answer
PAGES = 4               # replies per pull at most; the rest waits for the next pull
LIMIT = 500             # records asked per reply
MAX_REPLY = 16 * 1024**2
MAX_RECORD = 512 * 1024  # a larger record is stored without its request and response bodies


def enrolled(credentials=None):
    credentials = credentials or LIVEFIRE_CREDENTIALS
    return all((credentials / name).is_file() for name in ('range-control.url', 'client.crt', 'client.key', 'ca.crt'))


def _get(credentials, path, agent, timeout=10, limit=MAX_REPLY):
    """One GET on Range Control's gateway with this Core's range certificate; the reply as parsed JSON."""
    try:
        url = (credentials / 'range-control.url').read_text().strip().rstrip('/')
        if not url.startswith('https://'):
            raise ValueError('url')
        context = ssl.create_default_context(cafile=str(credentials / 'ca.crt'))
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        context.load_cert_chain(str(credentials / 'client.crt'), str(credentials / 'client.key'))
    except (OSError, ValueError, ssl.SSLError) as exc:
        raise XocError('not_enrolled', 'This Core has no usable Range Control enrollment.') from exc
    request = urllib.request.Request(url + path, headers={'user-agent': agent})
    try:
        with urllib.request.urlopen(request, context=context, timeout=timeout) as response:
            raw = response.read(limit + 1)
    except urllib.error.HTTPError as exc:
        # 404: a Range Control from before this feed existed. Not an outage of this Core.
        raise XocError('cloud_feed_absent' if exc.code == 404 else 'cloud_feed_refused',
                       f'Range Control answered HTTP {exc.code} to the practice-cloud request.') from exc
    except (OSError, ssl.SSLError) as exc:
        raise XocError('range_control_unreachable', 'Range Control could not be reached.') from exc
    if len(raw) > limit:
        raise XocError('cloud_feed_invalid', 'The practice-cloud reply exceeds its size limit.')
    try:
        return json.loads(raw)
    except ValueError as exc:
        raise XocError('cloud_feed_invalid', 'The practice-cloud reply is not JSON.') from exc


def fetch(credentials, after, limit=LIMIT):
    """One reply of Range Control's `/v1/range/cloud/events` as a dict."""
    query = urllib.parse.urlencode({'after': after, 'limit': limit, 'kinds': KINDS})
    return _get(credentials, f'/v1/range/cloud/events?{query}', 'xoc-cloud-audit/1')


# ── Where the practice cloud is, for the "클라우드 실습" page (ADR 0015 §3) ──
ACCESS_SCHEMA = 'xoc.range-cloud/0.1.0'         # Range Control's answer
ACCESS_DOCUMENT = 'xoc.cloud-access/0.1.0'      # what the host observer publishes to the platform
ACCESS_SECONDS = 60                             # the observer asks at most this often
_URL = re.compile(r'https?://[A-Za-z0-9.-]{1,120}(?::[0-9]{1,5})?(?:/[A-Za-z0-9._~/-]{0,120})?\Z')
_ACCOUNT = re.compile(r'[0-9]{12}\Z')
_USER = re.compile(r'[A-Za-z0-9+=,.@_-]{1,64}\Z')


def _local():
    """This Core's own practice cloud, when it has one: it then takes the place of the school's shared cloud."""
    from . import cloud_local
    return cloud_local.settings()


def access(credentials=None, fetch=None, now=None):
    """The document the platform shows on its practice-cloud page, or None when this Core is not enrolled or the
    school's Range Control has no such answer (then there is no menu entry).

    It holds addresses and account names only. Access keys and console passwords are not asked for and Range
    Control does not send them to a Core: the platform's observation volume is a file on this host.
    Every value from Range Control is checked here; anything else in the reply is dropped.
    """
    from datetime import datetime, timezone
    credentials = credentials or LIVEFIRE_CREDENTIALS
    local = _local() if fetch is None else None
    if local is None and not enrolled(credentials):
        return None
    document = {'schema_version': ACCESS_DOCUMENT, 'observed_at': (now or datetime.now(timezone.utc)).isoformat()}
    if local:
        document['local'] = True                    # the cloud is on this Core's own machine (ADR 0015, 2026-12-04)
    try:
        if local:
            from . import cloud_local
            reply = cloud_local.fetch_access(local)
        else:
            reply = (fetch or (lambda c: _get(c, '/v1/range/cloud', 'xoc-cloud-access/1', timeout=5, limit=65536)))(credentials)
    except XocError as exc:
        if exc.code == 'cloud_feed_absent':
            return None
        state = 'unreachable' if exc.code in ('range_control_unreachable', 'cloud_unreachable') else 'refused'
        if local:                                   # its addresses are this Core's own settings: shown also while it is down
            from . import cloud_local
            return {**document, **cloud_local.reach(local), 'state': state, 'connected': True, 'linked': False,
                    'endpoint_url': local['endpoint_url'], 'console_url': local['console_url'], 'credentials_url': None, 'accounts': []}
        return {**document, 'state': state}
    if not isinstance(reply, dict) or reply.get('schema') != ACCESS_SCHEMA or not isinstance(reply.get('accounts'), list):
        return {**document, 'state': 'refused'}
    url = lambda name: reply[name] if isinstance(reply.get(name), str) and _URL.match(reply[name]) else None
    accounts = [{'account_id': a['account_id'], 'user_name': a['user_name'],
                 'class': a['class'][:80] if isinstance(a.get('class'), str) else '-'}
                for a in reply['accounts'][:20]
                if isinstance(a, dict) and isinstance(a.get('account_id'), str) and _ACCOUNT.match(a['account_id'])
                and isinstance(a.get('user_name'), str) and _USER.match(a['user_name'])]
    if local:
        from . import cloud_local
        document.update(cloud_local.reach(local))   # how the learner's PC reaches it: hosts line, route, CA certificate
    return {**document, 'state': 'ready', 'connected': reply.get('connected') is True, 'linked': bool(accounts),
            'endpoint_url': url('endpoint_url'), 'console_url': url('console_url'), 'credentials_url': url('credentials_url'),
            'accounts': accounts}


def refresh_access(target, publish, credentials=None, fetch=None, now=None):
    """Keep the published access document current (called by the host observer every 15 seconds).
    Asks Range Control when the document is older than ACCESS_SECONDS; removes it when this Core has nothing to
    show; when Range Control does not answer, the last known addresses stay and the state says so."""
    from datetime import datetime, timezone
    credentials = credentials or LIVEFIRE_CREDENTIALS
    now = now or datetime.now(timezone.utc)
    previous = None
    try:
        previous = json.loads(target.read_text())
        age = (now - datetime.fromisoformat(previous['observed_at'])).total_seconds()
        if previous.get('schema_version') != ACCESS_DOCUMENT:
            previous = None
        elif (enrolled(credentials) or (fetch is None and _local())) and 0 <= age < ACCESS_SECONDS - 5 \
                and bool(previous.get('local')) == bool(fetch is None and _local()):
            return 'fresh'
    except (OSError, ValueError, KeyError, TypeError, AttributeError):
        previous = None
    value = access(credentials, fetch, now)
    if value is None:
        target.unlink(missing_ok=True)
        return 'absent'
    if value['state'] != 'ready' and previous and bool(previous.get('local')) == bool(value.get('local')):
        value = {**{k: v for k, v in previous.items() if k not in ('observed_at', 'state')}, **value}
    publish(value)
    return value['state']


RESOURCES_DOCUMENT = 'xoc.cloud-resources/0.1.0'
INVENTORY_SCHEMA = 'xoc.cloud-inventory/0.1.0'


def resources(now=None, local=None, fetch=None, agents=None):
    """ADR 0030: what the accounts of this Core's own practice cloud hold, for the 6F page: the learner's account and
    the accounts of agent modules. None when this Core has no cloud of its own (a school's shared cloud is not read
    here: Range Control does not hand a Core its administration token). The platform checks every value again."""
    from datetime import datetime, timezone
    from . import cloud_local
    local = local if local is not None else _local()
    if local is None:
        return None
    fetch = fetch or (lambda account: cloud_local.fetch_inventory(local, account))
    wanted = [{'role': 'learner', 'module': None, 'account_id': local['account_id'], 'user_name': local['user_name']}]
    wanted += [{'role': 'agent', **item} for item in (cloud_local.agent_accounts() if agents is None else agents)]
    accounts = []
    for item in wanted:
        try:
            reply = fetch(item['account_id'])
            if not isinstance(reply, dict) or reply.get('schema') != INVENTORY_SCHEMA or reply.get('account_id') != item['account_id']:
                raise XocError('cloud_feed_invalid', 'The inventory reply has an unexpected shape.')
            accounts.append({**item, 'state': 'ready', 'regions': reply.get('regions'), 'buckets': reply.get('buckets')})
        except XocError as exc:
            accounts.append({**item, 'state': 'unreachable' if exc.code == 'cloud_unreachable' else 'refused'})
    return {'schema_version': RESOURCES_DOCUMENT, 'observed_at': (now or datetime.now(timezone.utc)).isoformat(), 'accounts': accounts}


def refresh_resources(target, publish, **more):
    """Publish the resources document (host observer, every run) or remove it when this Core has no cloud."""
    value = resources(**more)
    if value is None:
        target.unlink(missing_ok=True)
        return 'absent'
    publish(value)
    return 'ready'


def _checked(reply):
    if (not isinstance(reply, dict) or reply.get('schema') not in SCHEMAS or not isinstance(reply.get('records'), list)
            or len(reply['records']) > 1000 or not isinstance(reply.get('next'), str) or len(reply['next']) > 8192):
        raise XocError('cloud_feed_invalid', 'The cloud audit reply has an unexpected shape.')
    return reply


def _raw(item):
    """The bytes kept as evidence for one item, and its position (stable across repeated replies)."""
    raw = canonical(item)
    if len(raw) > MAX_RECORD and isinstance(item, dict) and isinstance(item.get('record'), dict):
        item = {**item, 'record': {**item['record'], 'requestParameters': None, 'responseElements': None, 'xocBodiesOmitted': True}}
        raw = canonical(item)
    record = item.get('record') if isinstance(item, dict) else None
    event = record.get('eventID') if isinstance(record, dict) else None
    account = item.get('account_id') if isinstance(item, dict) else None
    if isinstance(event, str) and isinstance(account, str) and len(event) <= 64 and len(account) <= 12:
        return raw, f'{account}:{event}'
    import hashlib
    return raw, 'item:' + hashlib.sha256(raw).hexdigest()


def pull(store, credentials=None, fetch=None):
    """One pull. Returns the source's health: 'ready' (records can arrive), 'awaiting-file' (no cloud account is
    linked to this Core yet, or the school has no practice cloud), or None when this Core is not enrolled and has
    no practice cloud of its own. A Core with its own cloud reads that one, not the school's."""
    credentials = credentials or LIVEFIRE_CREDENTIALS
    local = _local() if fetch is None else None
    if local:
        from . import cloud_local
        fetch = lambda _credentials, after: cloud_local.fetch_events(local, after, LIMIT, tuple(KINDS.split(',')))
    elif not enrolled(credentials):
        return None
    fetch = fetch or globals()['fetch']
    state = store.cursor(CURSOR) or {'after': ''}
    if not local and state['after'].startswith('local:'):
        state = {'after': ''}                       # a position in a cloud this Core no longer has means nothing to Range Control
    reply = {}
    for _ in range(PAGES):
        reply = _checked(fetch(credentials, state['after']))
        with store.transaction():
            for item in reply['records']:
                raw, position = _raw(item)
                store.ingest(SOURCE, SOURCE_ID, position, raw)
            state = {'after': reply['next']}
            store.set_cursor(CURSOR, state)
        if not reply.get('more'):
            break
    return 'ready' if reply.get('linked') is True and reply.get('connected') is True else 'awaiting-file'
