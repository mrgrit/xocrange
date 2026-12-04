"""A draft of the learner's lab note from the module that holds `note-assist` (ADR 0017).

Core keeps the notebook and writes nothing into it here. On the learner's request it hands the
notebook's text to the entitled module as a file and shows the draft the module wrote back, after
checking every block. Core calls no model and holds no prompt: without the module there is no button.
The draft is a suggestion the learner may add to the notebook; it is not a grade.
"""
from datetime import datetime, timedelta, timezone
import json
import os
from pathlib import Path
import re
import secrets
from django.conf import settings
from django.http import JsonResponse
from django.views.decorators.http import require_GET, require_POST
from .models import MissionRecord
from .security import protected, audit
from . import entitlements

CAPABILITY = 'note-assist'
KINDS = ('heading', 'paragraph', 'code')
STALE_SECONDS = 60               # the module rewrites its state every second or two
WAIT = timedelta(minutes=6)      # the school's model may take five; after this the request has failed
REQUEST_TTL = timedelta(minutes=10)
REQUEST_LIMIT = 8                # waiting requests on one Core
DRAFT_LIMIT = 1048576
RID = re.compile(r'[0-9a-f]{32}')
STAMP = re.compile(r'\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z')
MODEL = re.compile(r'[A-Za-z0-9._:/ -]{0,80}')
UNSAFE = re.compile(r'[\x00-\x08\x0b-\x1f\x7f]')
ERRORS = ('no_credentials', 'unreachable', 'refused', 'not_supported', 'not_configured', 'quota', 'too_long', 'empty', 'model_unavailable',
          'model_answer', 'model_error', 'invalid_request', 'failed')
SESSION_KEY = 'note_assist_request'


def _request_dir():
    return Path(getattr(settings, 'NOTE_REQUEST_DIR', '/run/xoc-note-requests'))


def _draft_dir():
    return Path(getattr(settings, 'NOTE_DRAFT_DIR', '/run/xoc-note-drafts'))


def module(data):
    """The installed module that holds the capability, or None."""
    return next((c for c in data['components'] if CAPABILITY in (c.get('requires') or {}).get('capabilities', [])), None)


def offered():
    """Whether the notebook shows the button: the module is installed and its license allows using it."""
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
    return json.loads(raw)


def alive(now=None):
    """The module said it is running within the last minute."""
    now = now or datetime.now(timezone.utc)
    try:
        value = _load(_draft_dir()/'state.json', 4096)
        if not isinstance(value, dict) or value.get('schema_version') != 'xoc.note-assist-state/0.1.0' or not STAMP.fullmatch(str(value.get('updated_at'))):
            return False
        at = datetime.strptime(value['updated_at'], '%Y-%m-%dT%H:%M:%SZ').replace(tzinfo=timezone.utc)
        return abs((now - at).total_seconds()) <= STALE_SECONDS
    except (OSError, ValueError, RecursionError):
        return False


def checked(value, rid):
    """The draft as the page may show it. Anything outside the contract discards the whole document (ValueError)."""
    def fail():
        raise ValueError('note_draft')
    if not isinstance(value, dict) or value.get('schema_version') != 'xoc.note-draft/0.1.0' or value.get('request_id') != rid:
        fail()
    if not isinstance(value.get('created_at'), str) or not STAMP.fullmatch(value['created_at']):
        fail()
    if value.get('status') == 'failed':
        if set(value) != {'schema_version', 'request_id', 'created_at', 'status', 'error'} or value['error'] not in ERRORS:
            fail()
        return {'status': 'failed', 'error': value['error']}
    if value.get('status') != 'ready' or set(value) != {'schema_version', 'request_id', 'created_at', 'status', 'model', 'shortened', 'flags', 'blocks'}:
        fail()
    blocks, flags = value['blocks'], value['flags']
    if not isinstance(blocks, list) or not 1 <= len(blocks) <= 120 or not isinstance(value['shortened'], bool):
        fail()
    if not isinstance(flags, list) or len(set(map(str, flags))) != len(flags) or any(f != 'code_not_in_record' for f in flags):
        fail()
    if not isinstance(value['model'], str) or not MODEL.fullmatch(value['model']):
        fail()
    out, size = [], 0
    for block in blocks:
        if not isinstance(block, dict) or set(block) != {'type', 'text'} or block['type'] not in KINDS or not isinstance(block['text'], str):
            fail()
        text = block['text']
        if not text.strip() or len(text) > 20000 or UNSAFE.search(text):
            fail()
        size += len(text.encode())
        out.append({'type': block['type'], 'text': text})
    if size > 262144:
        fail()
    return {'status': 'ready', 'model': value['model'], 'shortened': value['shortened'], 'flags': flags, 'blocks': out}


def _prune(now):
    """Remove requests that were answered and ones nobody picked up. Returns how many still wait."""
    waiting, drafts = 0, _draft_dir()
    for path in _request_dir().iterdir():
        if not re.fullmatch(r'[0-9a-f]{32}\.json', path.name):
            continue
        try:
            old = now - datetime.fromtimestamp(path.stat().st_mtime, timezone.utc) > REQUEST_TTL
            if old:
                path.unlink()
            elif not (drafts/path.name).exists():
                waiting += 1
        except OSError:
            pass
    return waiting


@require_POST
@protected('content.read')
def request_draft(request):
    """Hand the learner's own notebook text to the module. Captures are not sent."""
    from .workspace import registry, access
    from .views import data as body
    from django.core.exceptions import ValidationError
    try:
        value = body(request, ('record',))
        if not isinstance(value['record'], str) or not re.fullmatch(r'[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}', value['record']):
            raise ValidationError('invalid_input')
    except ValidationError:
        return JsonResponse({'error': 'invalid_input'}, status=400)
    record = MissionRecord.objects.filter(id=value['record'], user=request.user, scope='lesson').first()
    if record is None:
        return JsonResponse({'error': 'not_found'}, status=404)
    target = record.course + '/' + record.lesson
    blocks = [{'type': b['type'], 'text': b['text']} for b in record.notebook
              if isinstance(b, dict) and b.get('type') in KINDS and isinstance(b.get('text'), str) and b['text'].strip()]
    images = sum(1 for b in record.notebook if isinstance(b, dict) and b.get('type') == 'image')
    if not blocks:
        return JsonResponse({'error': 'note_empty'}, status=400)
    try:
        component = module(registry())
        if component is None:
            return JsonResponse({'error': 'note_assist_not_installed'}, status=404)
        access(component, 'execute')
        now = datetime.now(timezone.utc)
        if not alive(now):
            return JsonResponse({'error': 'note_assist_unavailable'}, status=503)
        directory = _request_dir()
        waiting = _prune(now)
        mine = request.session.get(SESSION_KEY)
        if isinstance(mine, str) and RID.fullmatch(mine) and (directory/(mine + '.json')).exists() and not (_draft_dir()/(mine + '.json')).exists():
            return JsonResponse({'error': 'note_assist_waiting', 'request_id': mine}, status=409)
        if waiting >= REQUEST_LIMIT:
            return JsonResponse({'error': 'note_assist_busy'}, status=429)
        from .academy import course
        try:
            course_title = str(course(record.course).get('title') or '')[:200]
        except Exception:                       # the lesson's package was removed: the note is still the learner's
            course_title = ''
        document = {'schema_version': 'xoc.note-request/0.1.0', 'request_id': secrets.token_hex(16),
                    'created_at': now.strftime('%Y-%m-%dT%H:%M:%SZ'),
                    'lesson': {'course': UNSAFE.sub('', course_title), 'title': UNSAFE.sub('', record.title)[:200]}, 'blocks': blocks}
        staged = directory/('.' + document['request_id'] + '.tmp')
        with open(staged, 'x', encoding='utf-8') as stream:
            json.dump(document, stream, ensure_ascii=False)
            stream.flush(); os.fsync(stream.fileno())
        os.chmod(staged, 0o644)
        staged.replace(directory/(document['request_id'] + '.json'))
    except entitlements.Denied as exc:
        audit(request, 'note_assist', 'denied', target)
        return JsonResponse({'error': exc.code}, status=403)
    except (OSError, ValueError, KeyError, TypeError):
        return JsonResponse({'error': 'note_assist_failed'}, status=503)
    request.session[SESSION_KEY] = document['request_id']
    # The audit record says that a draft was asked for and for which lesson, never what the note says.
    audit(request, 'note_assist', 'requested', target, after={'request_id': document['request_id'], 'blocks': len(blocks), 'images_not_sent': images})
    return JsonResponse({'request_id': document['request_id'], 'images_not_sent': images}, status=202)


@require_GET
@protected('content.read')
def draft(request, rid):
    """The draft for the request this session made: pending, ready (checked blocks) or failed (a known reason)."""
    if not RID.fullmatch(rid) or request.session.get(SESSION_KEY) != rid:
        return JsonResponse({'error': 'not_found'}, status=404)
    path = _draft_dir()/(rid + '.json')
    try:
        value = _load(path, DRAFT_LIMIT)
    except OSError:
        asked = _request_dir()/(rid + '.json')
        try:
            late = datetime.now(timezone.utc) - datetime.fromtimestamp(asked.stat().st_mtime, timezone.utc) > WAIT
        except OSError:
            late = True
        return JsonResponse({'status': 'failed', 'error': 'timeout'} if late else {'status': 'pending'})
    except (ValueError, RecursionError):
        return JsonResponse({'status': 'failed', 'error': 'invalid_draft'})
    try:
        return JsonResponse(checked(value, rid))
    except (ValueError, KeyError, TypeError):
        return JsonResponse({'status': 'failed', 'error': 'invalid_draft'})
