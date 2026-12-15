"""ADR 0026: SIEM search inside Core, for administrators.

The platform asks the host evidence service closed questions (fixed fields, literal text, bounded time) through its own
socket, the same way an entitled module does (ADR-0008). It never runs a query language and never reads the store."""
import json
import secrets
import socket

from django.conf import settings
from django.http import JsonResponse
from django.views.decorators.http import require_POST

from .security import protected

PRODUCERS = ['modsecurity', 'suricata', 'nftables', 'apache-access', 'apache-error', 'osquery', 'sysmon', 'auditd']
FIELDS = ['network.source.ip', 'network.destination.ip', 'network.destination.port', 'event.action', 'event.outcome',
          'event.type', 'rule.id', 'http.request.method', 'http.response.status_code', 'url.path', 'process.name',
          'user.name', 'file.path', 'host.name']
NUMBERS = {'network.destination.port', 'http.response.status_code'}


def ask(check):
    path = getattr(settings, 'EVIDENCE_SOCKET', '/run/xoc-evidence/evidence.sock')
    request = {'schema_version': 'xoc.evidence-query/0.2.0', 'request_id': 'core-' + secrets.token_hex(6), 'checks': [check]}
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as conn:
        conn.settimeout(60)
        conn.connect(str(path))
        conn.sendall(json.dumps(request).encode() + b'\n')
        data = b''
        while not data.endswith(b'\n'):
            chunk = conn.recv(65536)
            if not chunk:
                break
            data += chunk
            if len(data) > 4 * 1024 * 1024:
                raise ValueError('answer too large')
    return json.loads(data)


@require_POST
@protected('audit.read')
def search(request):
    try:
        q = json.loads(request.body or b'{}')
        if not isinstance(q, dict) or not all(isinstance(v, (str, int)) for v in q.values()):
            raise ValueError
        q = {k: str(v) for k, v in q.items()}
    except ValueError:
        return JsonResponse({'error': 'invalid_query'}, status=400)
    producer, field, value, match = q.get('producer', 'modsecurity'), q.get('field', ''), q.get('value', '').strip(), q.get('match', 'contains')
    try:
        minutes = int(q.get('minutes', '60'))
    except ValueError:
        minutes = 0
    if producer not in PRODUCERS or (field and field not in FIELDS) or match not in ('contains', 'equals') \
            or not 1 <= minutes <= 1440 or len(value) > 200 or any(ord(c) < 32 for c in value) or (value and not field):
        return JsonResponse({'error': 'invalid_query'}, status=400)
    params = {'producer': producer, 'since_sec': minutes * 60, 'newest_first': True}
    if value:
        if match == 'equals':
            params['where'] = {field: int(value) if field in NUMBERS and value.isdigit() else value}
        else:
            params['contains'] = {'field': field, 'value': value}
    query = {'producer': producer, 'field': field, 'value': value, 'match': match, 'minutes': minutes}
    try:
        reply = ask({'id': 'search', 'type': 'c1_event', 'target': 'siem', 'params': params})
    except (OSError, ValueError):
        return JsonResponse({'error': 'siem_unavailable', 'query': query}, status=503)
    if 'error' in reply:
        return JsonResponse({'error': 'siem_refused', 'reason': str(reply['error'])[:100], 'query': query}, status=503)
    result = (reply.get('results') or [{}])[0]
    if result.get('result') in ('inconclusive', 'error'):
        return JsonResponse({'error': 'siem_unavailable', 'reason': str(result.get('reason', ''))[:200], 'query': query}, status=503)
    events = []
    for item in result.get('evidence', []):
        try:
            fields = json.loads(item.get('excerpt') or '{}')
        except ValueError:
            fields = {}
        events.append({'observed_at': item.get('observed_at'), 'fields': fields if isinstance(fields, dict) else {}})
    return JsonResponse({'query': query, 'count': result.get('count', 0), 'events': events,
                         'evaluated_at': reply.get('evaluated_at'), 'producers': PRODUCERS, 'fields': FIELDS})
