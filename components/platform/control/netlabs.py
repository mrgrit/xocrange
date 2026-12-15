"""ADR 0029: network simulator labs kept on the Core.

The simulator still runs in the browser (and, for a Joint Force agent, in its tool server); the Core keeps the lab
document (`net.toJSON()` of the simulator, format `xoc-netsim`, sent as a JSON string) for its owner, so the same lab opens on the 6F screen
wherever it was changed. The Core checks the document's shape and size only; it does not run, grade or interpret it.
An administrator may watch (read only) the labs of agent accounts: what an agent builds is seen from the datacenter.
"""
import json
import re
import uuid

from django.core.exceptions import ValidationError
from django.db import transaction
from django.http import JsonResponse
from django.views.decorators.http import require_GET, require_POST

from .models import NetLab
from .security import audit, protected
from .views import data

DOCUMENT_LIMIT = 512 * 1024
LABS_PER_ACCOUNT = 50
SOURCE = re.compile(r'[a-z0-9][a-z0-9-]{0,63}')
CONTROL = re.compile(r'[\x00-\x1f\x7f]')


def _title(value):
    if not isinstance(value, str) or not value.strip() or len(value) > 80 or CONTROL.search(value):
        raise ValidationError('invalid_title')
    return value.strip()


def _document(text):
    # The document travels as one JSON string: the WAF exempts that one field on these routes (its IOS command text reads
    # as command injection to CRS), and parsing every device field as a request argument costs the WAF seconds per save.
    if not isinstance(text, str) or len(text.encode()) > DOCUMENT_LIMIT:
        raise ValidationError('invalid_document' if not isinstance(text, str) else 'document_too_large')
    try:
        value = json.loads(text)
    except (ValueError, RecursionError):
        raise ValidationError('invalid_document')
    if not isinstance(value, dict) or value.get('format') != 'xoc-netsim' or type(value.get('version')) is not int:
        raise ValidationError('invalid_document')
    if not isinstance(value.get('devices'), list) or len(value['devices']) > 200 or not all(isinstance(d, dict) for d in value['devices']):
        raise ValidationError('invalid_document')
    if not isinstance(value.get('links', []), list) or len(value.get('links', [])) > 800 or not isinstance(value.get('meta', {}), dict):
        raise ValidationError('invalid_document')
    if len(json.dumps(value, ensure_ascii=False).encode()) > DOCUMENT_LIMIT:
        raise ValidationError('document_too_large')
    return value


def _agent(user):
    profile = getattr(user, 'profile', None)
    return bool(profile and profile.agent_module)


def _row(lab, watch=False):
    profile = getattr(lab.user, 'profile', None)
    return {'id': str(lab.id), 'title': lab.title, 'source': lab.source or None, 'revision': lab.revision,
            'updated_at': lab.updated_at.isoformat(), 'owner': lab.user.username,
            'agent_module': (profile.agent_module or None) if profile else None, 'read_only': watch}


def _find(request, lab_id, write=False):
    """The lab and whether it is only watched. Owners read and write their own labs; an administrator reads the labs
    of agent accounts. Anything else is answered as absent."""
    try:
        lab = NetLab.objects.select_related('user__profile').get(id=uuid.UUID(str(lab_id)))
    except (ValueError, NetLab.DoesNotExist):
        return None, False
    if lab.user_id == request.user.id:
        return lab, False
    if not write and request.user.profile.role == 'admin' and _agent(lab.user):
        return lab, True
    return None, False


@protected('content.read')
def labs(request):
    if request.method == 'GET':
        own = NetLab.objects.filter(user=request.user).select_related('user__profile').order_by('-updated_at')
        result = {'labs': [_row(lab) for lab in own], 'watch': []}
        if request.user.profile.role == 'admin':
            agents = NetLab.objects.exclude(user=request.user).exclude(user__profile__agent_module='').select_related('user__profile').order_by('-updated_at')[:50]
            result['watch'] = [_row(lab, watch=True) for lab in agents]
        return JsonResponse(result)
    if request.method != 'POST':
        return JsonResponse({'error': 'method_not_allowed'}, status=405)
    try:
        body = data(request, ['title', 'document'], ['source'])
        title, document = _title(body['title']), _document(body['document'])
        source = body.get('source') or ''
        if source and (not isinstance(source, str) or not SOURCE.fullmatch(source)):
            raise ValidationError('invalid_source')
    except ValidationError as error:
        return JsonResponse({'error': error.message}, status=400)
    with transaction.atomic():
        if NetLab.objects.select_for_update().filter(user=request.user).count() >= LABS_PER_ACCOUNT:
            return JsonResponse({'error': 'too_many_labs'}, status=409)
        lab = NetLab.objects.create(user=request.user, title=title, source=source, document=document)
        audit(request, 'netsim_lab_create', 'created', str(lab.id), after={'title': title, 'source': source or None})
    return JsonResponse(_row(lab), status=201)


@require_GET
@protected('content.read')
def lab(request, lab_id):
    found, watch = _find(request, lab_id)
    if found is None:
        return JsonResponse({'error': 'not_found'}, status=404)
    return JsonResponse({**_row(found, watch), 'document': found.document})


@require_POST
@protected('content.read')
def save(request, lab_id):
    try:
        body = data(request, ['document', 'revision'], ['title'])
        document = _document(body['document'])
        title = _title(body['title']) if 'title' in body else None
        if type(body['revision']) is not int:
            raise ValidationError('invalid_revision')
    except ValidationError as error:
        return JsonResponse({'error': error.message}, status=400)
    with transaction.atomic():
        found, _ = _find(request, lab_id, write=True)
        if found is None:
            return JsonResponse({'error': 'not_found'}, status=404)
        found = NetLab.objects.select_for_update().get(id=found.id)
        if found.revision != body['revision']:
            return JsonResponse({'error': 'stale_revision', 'revision': found.revision}, status=409)
        found.document, found.revision = document, found.revision + 1
        if title:
            found.title = title
        found.save()
    return JsonResponse({'id': str(found.id), 'revision': found.revision})


@require_POST
@protected('content.read')
def delete(request, lab_id):
    found, _ = _find(request, lab_id, write=True)
    if found is None:
        return JsonResponse({'error': 'not_found'}, status=404)
    audit(request, 'netsim_lab_delete', 'deleted', str(found.id), before={'title': found.title})
    found.delete()
    return JsonResponse({'ok': True})
