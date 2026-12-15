"""Agent definitions and skills an administrator edits on the 8F screen (ADR 0027).

The module that holds `agent-office` keeps the documents, their versions and the rules for what a document may
contain. Core only carries text: it writes the administrator's request as a file, reads the module's state back
and shows it. Core runs no agent and calls no model; without the module there is no 8F office.
"""
from datetime import datetime, timedelta, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
from django.conf import settings
from django.core.exceptions import ValidationError
from django.http import JsonResponse
from django.views.decorators.http import require_GET, require_POST
from .security import protected, audit
from . import entitlements

CAPABILITY = 'agent-office'
KINDS = ('agent', 'skill')
NAME = re.compile(r'[a-z0-9][a-z0-9-]{0,63}')
RID = re.compile(r'[0-9a-f]{32}')
STAMP = re.compile(r'\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z')
HASH = re.compile(r'[0-9a-f]{64}')
CONTROL = re.compile(r'[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]')
CONTENT_LIMIT = 65536
STATE_LIMIT = 1048576
STALE_SECONDS = 60             # the module rewrites its state every few seconds
REQUEST_TTL = timedelta(minutes=10)
REQUEST_LIMIT = 16


def _state_dir():
    return Path(getattr(settings, 'AGENT_OFFICE_STATE_DIR', '/run/xoc-agent-office'))


def _request_dir():
    return Path(getattr(settings, 'AGENT_OFFICE_REQUEST_DIR', '/run/xoc-agent-office-requests'))


def module(data):
    return next((c for c in data['components'] if CAPABILITY in (c.get('requires') or {}).get('capabilities', [])), None)


def offered():
    """The module is installed and its license allows using it."""
    from .workspace import registry, access
    try:
        component = module(registry())
        if component is None:
            return False
        access(component, 'execute')
        return True
    except (entitlements.Denied, OSError, ValueError, KeyError, TypeError):
        return False


def _load(path, limit):
    with path.open('rb') as stream:
        raw = stream.read(limit + 1)
    if len(raw) > limit:
        raise ValueError('too large')
    return raw


def _stamp(value):
    return isinstance(value, str) and STAMP.fullmatch(value)


def state():
    """The module's state as the page may show it. Anything outside the contract discards the whole document."""
    def fail():
        raise ValueError('agent_office_state')
    value = json.loads(_load(_state_dir()/'state.json', STATE_LIMIT))
    if not isinstance(value, dict) or set(value) != {'schema_version', 'updated_at', 'documents', 'handled'}:
        fail()
    if value['schema_version'] != 'xoc.agent-office-state/0.1.0' or not _stamp(value['updated_at']):
        fail()
    documents, handled = value['documents'], value['handled']
    if not isinstance(documents, list) or len(documents) > 200 or not isinstance(handled, list) or len(handled) > 100:
        fail()
    keys = {'kind', 'name', 'version', 'sha256', 'size', 'updated_at', 'updated_by', 'origin', 'protected', 'description'}
    seen = set()
    for d in documents:
        if not isinstance(d, dict) or set(d) != keys or d['kind'] not in KINDS or not isinstance(d['name'], str) or not NAME.fullmatch(d['name']):
            fail()
        if (d['kind'], d['name']) in seen:
            fail()
        seen.add((d['kind'], d['name']))
        if isinstance(d['version'], bool) or not isinstance(d['version'], int) or d['version'] < 1:
            fail()
        if not isinstance(d['sha256'], str) or not HASH.fullmatch(d['sha256']) or isinstance(d['size'], bool) or not isinstance(d['size'], int) or not 1 <= d['size'] <= CONTENT_LIMIT:
            fail()
        if not _stamp(d['updated_at']) or not isinstance(d['updated_by'], str) or not 1 <= len(d['updated_by']) <= 150 or CONTROL.search(d['updated_by']):
            fail()
        if d['origin'] not in ('default', 'web') or not isinstance(d['protected'], bool):
            fail()
        if not isinstance(d['description'], str) or len(d['description']) > 1024 or CONTROL.search(d['description']):
            fail()
    for h in handled:
        if not isinstance(h, dict) or not {'request_id', 'status', 'at'} <= set(h) <= {'request_id', 'status', 'at', 'reason'}:
            fail()
        if not isinstance(h['request_id'], str) or not RID.fullmatch(h['request_id']) or h['status'] not in ('applied', 'rejected') or not _stamp(h['at']):
            fail()
        if 'reason' in h and (not isinstance(h['reason'], str) or len(h['reason']) > 300 or CONTROL.search(h['reason'])):
            fail()
    at = datetime.strptime(value['updated_at'], '%Y-%m-%dT%H:%M:%SZ').replace(tzinfo=timezone.utc)
    value['alive'] = abs((datetime.now(timezone.utc) - at).total_seconds()) <= STALE_SECONDS
    return value


def _prune(handled, now):
    """Remove requests the module answered and ones nobody picked up. Returns how many still wait."""
    waiting = 0
    for path in _request_dir().iterdir():
        if not re.fullmatch(r'[0-9a-f]{32}\.json', path.name):
            continue
        try:
            old = now - datetime.fromtimestamp(path.stat().st_mtime, timezone.utc) > REQUEST_TTL
            if path.stem in handled or old:
                path.unlink()
            else:
                waiting += 1
        except OSError:
            pass
    return waiting


def _available():
    from .workspace import registry, access
    component = module(registry())
    if component is None:
        return JsonResponse({'error': 'agent_office_not_installed'}, status=404)
    access(component, 'execute')
    return None


@require_GET
@protected('audit.read')
def overview(request):
    try:
        missing = _available()
        if missing:
            return missing
        value = state()
        waiting = _prune({h['request_id'] for h in value['handled']}, datetime.now(timezone.utc))
    except entitlements.Denied as exc:
        return JsonResponse({'error': exc.code}, status=403)
    except (OSError, ValueError, KeyError, TypeError, RecursionError):
        return JsonResponse({'error': 'agent_office_unavailable'}, status=503)
    return JsonResponse({'documents': value['documents'], 'handled': value['handled'], 'alive': value['alive'],
                         'updated_at': value['updated_at'], 'waiting': waiting})


@require_GET
@protected('audit.read')
def document(request, kind, name):
    if kind not in KINDS or not NAME.fullmatch(name):
        return JsonResponse({'error': 'not_found'}, status=404)
    try:
        missing = _available()
        if missing:
            return missing
        entry = next((d for d in state()['documents'] if d['kind'] == kind and d['name'] == name), None)
        if entry is None:
            return JsonResponse({'error': 'not_found'}, status=404)
        raw = _load(_state_dir()/'documents'/kind/(name + '.md'), CONTENT_LIMIT)
        if hashlib.sha256(raw).hexdigest() != entry['sha256']:
            return JsonResponse({'error': 'agent_office_changed'}, status=503)       # caught between two writes, or tampered
        content = raw.decode('utf-8')
    except entitlements.Denied as exc:
        return JsonResponse({'error': exc.code}, status=403)
    except (OSError, ValueError, KeyError, TypeError, RecursionError, UnicodeDecodeError):
        return JsonResponse({'error': 'agent_office_unavailable'}, status=503)
    return JsonResponse(dict(entry, content=content))


def _hand_over(request, document_):
    """Write one request file for the module. Returns an error response or None."""
    value = state()
    if _prune({h['request_id'] for h in value['handled']}, datetime.now(timezone.utc)) >= REQUEST_LIMIT:
        return JsonResponse({'error': 'agent_office_requests_waiting'}, status=429)
    directory = _request_dir()
    staged = directory/('.' + document_['request_id'] + '.tmp')
    with open(staged, 'x', encoding='utf-8') as stream:
        json.dump(document_, stream, ensure_ascii=False)
        stream.flush(); os.fsync(stream.fileno())
    os.chmod(staged, 0o644)
    staged.replace(directory/(document_['request_id'] + '.json'))
    return None


def _request(request, kind, name, action, content=None):
    if kind not in KINDS or not NAME.fullmatch(name):
        return JsonResponse({'error': 'invalid_input'}, status=400)
    document_ = {'schema_version': 'xoc.agent-office-request/0.1.0', 'request_id': secrets.token_hex(16),
                 'created_at': datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ'),
                 'requested_by': request.user.username[:150], 'action': action, 'kind': kind, 'name': name}
    if content is not None:
        document_['content'] = content
    target = kind + ':' + name
    try:
        missing = _available()
        if missing:
            return missing
        problem = _hand_over(request, document_)
        if problem:
            return problem
    except entitlements.Denied as exc:
        audit(request, 'agent_office_' + action, 'denied', target)
        return JsonResponse({'error': exc.code}, status=403)
    except (OSError, ValueError, KeyError, TypeError, RecursionError):
        return JsonResponse({'error': 'agent_office_unavailable'}, status=503)
    after = {'request_id': document_['request_id']}
    if content is not None:
        after.update(size=len(content.encode()), sha256=hashlib.sha256(content.encode()).hexdigest())
    audit(request, 'agent_office_' + action, 'requested', target, after=after)
    return JsonResponse({'request_id': document_['request_id']}, status=202)


@require_POST
@protected('users.manage')
def save(request, kind, name):
    from .views import data as body
    try:
        value = body(request, ('content',), ())
        content = value['content']
        if not isinstance(content, str) or not content.strip() or len(content.encode()) > CONTENT_LIMIT or CONTROL.search(content):
            raise ValueError
    except (ValueError, TypeError, KeyError, ValidationError):
        return JsonResponse({'error': 'invalid_input'}, status=400)
    return _request(request, kind, name, 'put', content)


@require_POST
@protected('users.manage')
def delete(request, kind, name):
    return _request(request, kind, name, 'delete')
