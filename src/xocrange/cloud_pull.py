"""Pull this Core's practice-cloud records from the school's Range Control (ADR 0015 §4): audit records, and the
VPC flow log records and Network Firewall alerts the learner turned on.

The practice cloud (M20) runs on a class server, not in this Core. Range Control hands an enrolled Core the
records of the accounts held by the learner assigned to it; the Core asks with its range certificate, over the same
mutual-TLS gateway as license renewal, and keeps the cursor. Nothing is pushed into the Core.

Everything in the reply is untrusted input: the shape is checked here and every record again by the C1 normalizer
(`cloud_events.py`). tenant_id/range_id of the resulting events come from this collector's identity.
"""
import json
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


def fetch(credentials, after, limit=LIMIT):
    """One reply of Range Control's `/v1/range/cloud/events` as a dict."""
    try:
        url = (credentials / 'range-control.url').read_text().strip().rstrip('/')
        if not url.startswith('https://'):
            raise ValueError('url')
        context = ssl.create_default_context(cafile=str(credentials / 'ca.crt'))
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        context.load_cert_chain(str(credentials / 'client.crt'), str(credentials / 'client.key'))
    except (OSError, ValueError, ssl.SSLError) as exc:
        raise XocError('not_enrolled', 'This Core has no usable Range Control enrollment.') from exc
    query = urllib.parse.urlencode({'after': after, 'limit': limit, 'kinds': KINDS})
    request = urllib.request.Request(f'{url}/v1/range/cloud/events?{query}', headers={'user-agent': 'xoc-cloud-audit/1'})
    try:
        with urllib.request.urlopen(request, context=context, timeout=10) as response:
            raw = response.read(MAX_REPLY + 1)
    except urllib.error.HTTPError as exc:
        # 404: a Range Control from before this feed existed. Not an outage of this Core.
        raise XocError('cloud_feed_absent' if exc.code == 404 else 'cloud_feed_refused',
                       f'Range Control answered HTTP {exc.code} to the cloud audit request.') from exc
    except (OSError, ssl.SSLError) as exc:
        raise XocError('range_control_unreachable', 'Range Control could not be reached.') from exc
    if len(raw) > MAX_REPLY:
        raise XocError('cloud_feed_invalid', 'The cloud audit reply exceeds its size limit.')
    try:
        return json.loads(raw)
    except ValueError as exc:
        raise XocError('cloud_feed_invalid', 'The cloud audit reply is not JSON.') from exc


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


def pull(store, credentials=None, fetch=fetch):
    """One pull. Returns the source's health: 'ready' (records can arrive), 'awaiting-file' (no cloud account is
    linked to this Core yet, or the school has no practice cloud), or None when this Core is not enrolled."""
    credentials = credentials or LIVEFIRE_CREDENTIALS
    if not enrolled(credentials):
        return None
    state = store.cursor(CURSOR) or {'after': ''}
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
