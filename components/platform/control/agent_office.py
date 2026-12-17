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
TASK_TEXT_LIMIT = 2000
REPORT_LIMIT = 16384
TASK_STATUS = ('queued', 'running', 'done', 'failed')
TASK_KEYS = {'task_id', 'text', 'requested_by', 'created_at', 'skills', 'status'}
TASK_OPTIONAL = {'started_at', 'finished_at', 'report', 'model', 'turns', 'duration_seconds'}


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


def tasks():
    """The module's task list (tasks.json beside state.json), or None when the module keeps no tasks. Anything outside the
    contract discards the whole list. Texts are shown as text, never as markup."""
    path = _state_dir()/'tasks.json'
    if not path.exists():
        return None
    def fail():
        raise ValueError('agent_office_tasks')
    value = json.loads(_load(path, STATE_LIMIT))
    if not isinstance(value, dict) or set(value) != {'schema_version', 'updated_at', 'tasks'} or value['schema_version'] != 'xoc.agent-office-tasks/0.1.0':
        fail()
    if not _stamp(value['updated_at']) or not isinstance(value['tasks'], list) or len(value['tasks']) > 50:
        fail()
    for t in value['tasks']:
        if not isinstance(t, dict) or not TASK_KEYS <= set(t) <= TASK_KEYS | TASK_OPTIONAL:
            fail()
        if not isinstance(t['task_id'], str) or not RID.fullmatch(t['task_id']) or t['status'] not in TASK_STATUS or not isinstance(t['skills'], bool):
            fail()
        if not isinstance(t['text'], str) or not 1 <= len(t['text']) <= TASK_TEXT_LIMIT or CONTROL.search(t['text']):
            fail()
        if not isinstance(t['requested_by'], str) or not 1 <= len(t['requested_by']) <= 150 or CONTROL.search(t['requested_by']):
            fail()
        if not all(_stamp(t[k]) for k in ('created_at', 'started_at', 'finished_at') if k in t):
            fail()
        if 'report' in t and (not isinstance(t['report'], str) or len(t['report']) > REPORT_LIMIT or CONTROL.search(t['report'])):
            fail()
        if 'model' in t and (not isinstance(t['model'], str) or len(t['model']) > 80 or CONTROL.search(t['model'])):
            fail()
        for key, top in (('turns', 100000), ('duration_seconds', 86400)):
            if key in t and (isinstance(t[key], bool) or not isinstance(t[key], int) or not 0 <= t[key] <= top):
                fail()
    return value['tasks']


APPROVAL_STATUS = ('pending', 'executed', 'failed', 'rejected', 'expired')
APPROVAL_KEYS = {'approval_id', 'created_at', 'expires_at', 'tool', 'arguments', 'summary', 'reason', 'status'}
TOOL = re.compile(r'[a-z][a-z0-9_]{0,63}')
ARGUMENT = re.compile(r'[a-z][a-z0-9_]{0,31}')


def approvals():
    """Changes the operator agent proposed that wait for a person (approvals.json beside state.json), or None when the
    module keeps none. Anything outside the contract discards the whole list."""
    path = _state_dir()/'approvals.json'
    if not path.exists():
        return None
    def fail():
        raise ValueError('agent_office_approvals')
    value = json.loads(_load(path, STATE_LIMIT))
    if not isinstance(value, dict) or set(value) != {'schema_version', 'updated_at', 'approvals'} or value['schema_version'] != 'xoc.agent-office-approvals/0.1.0':
        fail()
    if not _stamp(value['updated_at']) or not isinstance(value['approvals'], list) or len(value['approvals']) > 50:
        fail()
    for a in value['approvals']:
        if not isinstance(a, dict) or not APPROVAL_KEYS <= set(a) <= APPROVAL_KEYS | {'decided_by', 'decided_at', 'result'}:
            fail()
        if not isinstance(a['approval_id'], str) or not RID.fullmatch(a['approval_id']) or a['status'] not in APPROVAL_STATUS:
            fail()
        if not all(_stamp(a[k]) for k in ('created_at', 'expires_at', 'decided_at') if k in a):
            fail()
        if not isinstance(a['tool'], str) or not TOOL.fullmatch(a['tool']) or not isinstance(a['arguments'], dict) or len(a['arguments']) > 8:
            fail()
        for key, item in a['arguments'].items():
            if not ARGUMENT.fullmatch(key) or isinstance(item, bool) or not isinstance(item, (str, int, float)):
                fail()
            if isinstance(item, str) and (len(item) > 80 or CONTROL.search(item)):
                fail()
        for key, low, top in (('summary', 1, 200), ('reason', 1, 1000), ('decided_by', 1, 150), ('result', 0, 500)):
            if key in a and (not isinstance(a[key], str) or not low <= len(a[key]) <= top or CONTROL.search(a[key])):
                fail()
    return value['approvals']


AGENT = re.compile(r'[a-z][a-z0-9-]{0,63}')
INSTANCE = re.compile(r'[A-Za-z0-9_-]{1,64}')
HASH = re.compile(r'[0-9a-f]{64}')
LIVE_STATES = ('running', 'allowed', 'failed', 'denied')


def live():
    """Which agent calls which tool now (live.json beside state.json, JF ADR 0010), or None when the module writes none.
    Anything outside the contract discards the whole document."""
    path = _state_dir()/'live.json'
    if not path.exists():
        return None
    def fail():
        raise ValueError('agent_office_live')
    value = json.loads(_load(path, STATE_LIMIT))
    if not isinstance(value, dict) or not {'schema_version', 'updated_at', 'task', 'calls'} <= set(value) <= {'schema_version', 'updated_at', 'task', 'calls', 'control'} \
            or value['schema_version'] != 'xoc.agent-office-live/0.1.0':
        fail()
    control = value.get('control', {'stopping': False, 'paused': []})
    if not isinstance(control, dict) or set(control) != {'stopping', 'paused'} or not isinstance(control['stopping'], bool) \
            or not isinstance(control['paused'], list) or len(control['paused']) > 20:
        fail()
    for held in control['paused']:
        if not isinstance(held, dict) or set(held) != {'instance', 'message', 'by', 'at'} or not all(isinstance(held[k], str) for k in held):
            fail()
        if not INSTANCE.fullmatch(held['instance']) or not 1 <= len(held['message']) <= 500 or not 1 <= len(held['by']) <= 150 \
                or CONTROL.search(held['message'] + held['by']) or not _stamp(held['at']):
            fail()
    value['control'] = control
    task = value['task']
    if not _stamp(value['updated_at']) or not isinstance(value['calls'], list) or len(value['calls']) > 60:
        fail()
    if task is not None and (not isinstance(task, dict) or set(task) != {'task_id', 'text', 'started_at'} or not isinstance(task['task_id'], str)
                             or not RID.fullmatch(task['task_id']) or not isinstance(task['text'], str) or not 1 <= len(task['text']) <= 200
                             or CONTROL.search(task['text']) or not _stamp(task['started_at'])):
        fail()
    for c in value['calls']:
        if not isinstance(c, dict) or set(c) != {'at', 'agent', 'instance', 'tool', 'arguments_sha256', 'state', 'code'}:
            fail()
        if not all(isinstance(c[k], str) for k in c) or not _stamp(c['at']) or c['state'] not in LIVE_STATES:
            fail()
        if not (AGENT.fullmatch(c['agent']) and INSTANCE.fullmatch(c['instance']) and TOOL.fullmatch(c['tool'])
                and HASH.fullmatch(c['arguments_sha256']) and TOOL.fullmatch(c['code'])):
            fail()
    return value


@require_GET
@protected('audit.read')
def live_view(request):
    """The live cursors' source: the module's live.json as checked above (`available: false` when there is none)."""
    try:
        missing = _available()
        if missing:
            return missing
        value = live()
    except entitlements.Denied as exc:
        return JsonResponse({'error': exc.code}, status=403)
    except (OSError, ValueError, KeyError, TypeError, RecursionError):
        return JsonResponse({'error': 'agent_office_live_unavailable'}, status=503)
    if value is None:
        return JsonResponse({'available': False, 'task': None, 'calls': []})
    return JsonResponse({'available': True, 'updated_at': value['updated_at'], 'task': value['task'], 'calls': value['calls'],
                         'control': value['control']})


@require_POST
@protected('users.manage')
def control(request):
    """A person steps in (JF ADR 0011): stop the running task, pause one running agent with a message, or let it go on.
    Core carries the request to the module and keeps an audit row (the message's hash, not its text)."""
    from .views import data as body
    try:
        value = body(request, ('action',), ('instance', 'message'))
        action, instance, message = value['action'], value.get('instance'), value.get('message')
        if action not in ('stop', 'pause', 'resume'):
            raise ValueError
        if action != 'stop' and (not isinstance(instance, str) or not INSTANCE.fullmatch(instance)):
            raise ValueError
        if action == 'pause' and (not isinstance(message, str) or not message.strip() or len(message) > 500 or CONTROL.search(message)):
            raise ValueError
        if action != 'pause' and message is not None:
            raise ValueError
    except (ValueError, TypeError, KeyError, ValidationError):
        return JsonResponse({'error': 'invalid_input'}, status=400)
    document_ = {'schema_version': 'xoc.agent-office-control/0.1.0', 'request_id': secrets.token_hex(16),
                 'created_at': datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ'),
                 'requested_by': request.user.username[:150], 'action': action}
    if action != 'stop':
        document_['instance'] = instance
    if action == 'pause':
        document_['message'] = message.strip()
    try:
        missing = _available()
        if missing:
            return missing
        problem = _hand_over(request, document_)
        if problem:
            return problem
    except entitlements.Denied as exc:
        audit(request, 'agent_office_control', 'denied', action)
        return JsonResponse({'error': exc.code}, status=403)
    except (OSError, ValueError, KeyError, TypeError, RecursionError):
        return JsonResponse({'error': 'agent_office_unavailable'}, status=503)
    after = {'request_id': document_['request_id'], 'action': action}
    if instance:
        after['instance'] = instance
    if action == 'pause':
        after['message_sha256'] = hashlib.sha256(document_['message'].encode()).hexdigest()
    audit(request, 'agent_office_control', 'requested', action, after=after)
    return JsonResponse({'request_id': document_['request_id']}, status=202)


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
    try:
        listed, tasks_error = tasks(), None
    except (OSError, ValueError, KeyError, TypeError, RecursionError):
        listed, tasks_error = [], 'agent_office_tasks_unavailable'       # the documents stay usable
    try:
        proposed, approvals_error = approvals(), None
    except (OSError, ValueError, KeyError, TypeError, RecursionError):
        proposed, approvals_error = [], 'agent_office_approvals_unavailable'
    answer = {'documents': value['documents'], 'handled': value['handled'], 'alive': value['alive'],
              'updated_at': value['updated_at'], 'waiting': waiting, 'tasks': listed, 'approvals': proposed}
    if tasks_error:
        answer['tasks_error'] = tasks_error
    if approvals_error:
        answer['approvals_error'] = approvals_error
    return JsonResponse(answer)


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


@require_POST
@protected('users.manage')
def task(request):
    """A request sentence for the operator agent (ADR 0027 revision). Core keeps nothing but the audit row with the text's hash;
    the module keeps the task and its report, the runner on the model host runs it."""
    from .views import data as body
    try:
        value = body(request, ('text', 'skills'), ())
        text, skills = value['text'], value['skills']
        if not isinstance(text, str) or not text.strip() or len(text) > TASK_TEXT_LIMIT or CONTROL.search(text) or not isinstance(skills, bool):
            raise ValueError
    except (ValueError, TypeError, KeyError, ValidationError):
        return JsonResponse({'error': 'invalid_input'}, status=400)
    document_ = {'schema_version': 'xoc.agent-office-task/0.1.0', 'request_id': secrets.token_hex(16),
                 'created_at': datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ'),
                 'requested_by': request.user.username[:150], 'text': text.strip(), 'skills': skills}
    try:
        missing = _available()
        if missing:
            return missing
        problem = _hand_over(request, document_)
        if problem:
            return problem
    except entitlements.Denied as exc:
        audit(request, 'agent_office_task', 'denied', 'task')
        return JsonResponse({'error': exc.code}, status=403)
    except (OSError, ValueError, KeyError, TypeError, RecursionError):
        return JsonResponse({'error': 'agent_office_unavailable'}, status=503)
    raw = document_['text'].encode()
    audit(request, 'agent_office_task', 'requested', 'task', after={'request_id': document_['request_id'], 'size': len(raw),
                                                                     'sha256': hashlib.sha256(raw).hexdigest(), 'skills': skills})
    return JsonResponse({'request_id': document_['request_id']}, status=202)


@require_POST
@protected('users.manage')
def decide(request, approval_id):
    """An administrator approves or rejects a change the operator agent proposed (ADR 0027 revision 2026-12-17). Core only
    carries the decision; the module checks that the approval is still waiting and, if approved, makes the change with
    the agent's own account, where the Core checks it again like any other request of that account."""
    from .views import data as body
    if not RID.fullmatch(approval_id):
        return JsonResponse({'error': 'not_found'}, status=404)
    try:
        decision = body(request, ('decision',), ())['decision']
        if decision not in ('approve', 'reject'):
            raise ValueError
    except (ValueError, TypeError, KeyError, ValidationError):
        return JsonResponse({'error': 'invalid_input'}, status=400)
    try:
        missing = _available()
        if missing:
            return missing
        waiting = next((a for a in (approvals() or []) if a['approval_id'] == approval_id), None)
        if waiting is None:
            return JsonResponse({'error': 'not_found'}, status=404)
        if waiting['status'] != 'pending':
            return JsonResponse({'error': 'approval_not_pending'}, status=409)
        document_ = {'schema_version': 'xoc.agent-office-decision/0.1.0', 'request_id': secrets.token_hex(16),
                     'created_at': datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ'),
                     'requested_by': request.user.username[:150], 'approval_id': approval_id, 'decision': decision}
        problem = _hand_over(request, document_)
        if problem:
            return problem
    except entitlements.Denied as exc:
        audit(request, 'agent_office_decision', 'denied', approval_id)
        return JsonResponse({'error': exc.code}, status=403)
    except (OSError, ValueError, KeyError, TypeError, RecursionError):
        return JsonResponse({'error': 'agent_office_unavailable'}, status=503)
    audit(request, 'agent_office_decision', 'requested', approval_id,
          after={'request_id': document_['request_id'], 'decision': decision, 'tool': waiting['tool'], 'summary': waiting['summary']})
    return JsonResponse({'request_id': document_['request_id']}, status=202)
