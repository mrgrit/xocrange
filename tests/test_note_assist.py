"""ADR 0017: a draft of the learner's lab note from the module that holds `note-assist`. Core hands over the
notebook's text as a file and shows the checked draft; it calls no model and never writes the draft into the notebook."""
import copy
from datetime import datetime, timedelta, timezone
import json
import os
from pathlib import Path
import pytest
from jsonschema import Draft7Validator

from test_platform_security import application, app, login, send
from test_entitlements import issuer, IDENTITY
from test_registry import registry_files
from test_academy import CID
from conftest import checkout

ROOT = Path(__file__).resolve().parents[1]
CONTRACT = {name: Draft7Validator(json.loads((ROOT/f'src/xocrange/contracts/{name}.json').read_text())) for name in ('note-request', 'note-draft', 'note-assist-state')}
MODULE = {'id': 'm15-notes', 'title': 'AI lab note drafts', 'version': '0.1.0', 'commercial': True, 'minimum_tier': 'live-fire',
          'provides': ['note-drafts'], 'requires': {'components': [], 'capabilities': ['note-assist']}}
BLOCKS = [{'id': 'b1', 'type': 'heading', 'text': '포트 스캔'}, {'id': 'b2', 'type': 'paragraph', 'text': '열린 포트를 확인했다. <b>표시</b>'},
          {'id': 'b3', 'type': 'code', 'text': '$ nmap -sT 10.20.30.1\n80/tcp open http'}, {'id': 'b4', 'type': 'paragraph', 'text': '  '}]


def stamp(delta=0):
    return (datetime.now(timezone.utc) + timedelta(seconds=delta)).strftime('%Y-%m-%dT%H:%M:%SZ')


def ready(rid, **changes):
    return {'schema_version': 'xoc.note-draft/0.1.0', 'request_id': rid, 'created_at': stamp(), 'status': 'ready', 'model': 'sonnet', 'shortened': False,
            'flags': [], 'blocks': [{'type': 'heading', 'text': '1. 열린 포트 확인'}, {'type': 'paragraph', 'text': '80번 포트가 열려 있다. <script>alert(1)</script>'},
                                    {'type': 'code', 'text': '$ nmap -sT 10.20.30.1\n80/tcp open http'}]} | changes


@pytest.fixture
def assist(app, registry_files, issuer, tmp_path, monkeypatch):
    from django.conf import settings
    data, files, _ = registry_files; sign, keys = issuer
    directory = tmp_path/'license'; (directory/'trust').mkdir(parents=True)
    (directory/'identity.json').write_text(json.dumps(IDENTITY))
    (directory/'trust/ephemeral-test.pem').write_text(keys['ephemeral-test'])
    token = directory/'license.json'
    monkeypatch.setattr(settings, 'ENTITLEMENT_DIR', str(directory), raising=False)
    monkeypatch.setattr(settings, 'ACADEMY_DIR', str(ROOT/'contents/academy'), raising=False)
    requests, drafts = tmp_path/'requests', tmp_path/'drafts'
    requests.mkdir(); drafts.mkdir()
    monkeypatch.setattr(settings, 'NOTE_REQUEST_DIR', str(requests), raising=False)
    monkeypatch.setattr(settings, 'NOTE_DRAFT_DIR', str(drafts), raising=False)

    def install(licensed=True, running=True, **changes):
        data['components'] = [c for c in data['components'] if c['id'] != MODULE['id']] + [MODULE]
        files['REGISTRY_FILE'].write_text(json.dumps(data))
        if licensed:
            token.write_text(json.dumps(sign(modules={'m15-notes': '>=0.1.0 <0.2.0'}, **changes)))
        if running:
            (drafts/'state.json').write_text(json.dumps({'schema_version': 'xoc.note-assist-state/0.1.0', 'updated_at': stamp(), 'version': '0.1.0', 'credentials': True}))
    return install, requests, drafts


def notebook(app, blocks=BLOCKS):
    body = dict(course=CID, lesson='case-01', mission='', scope='lesson', input='', output='', interpretation='', status='draft', revision=0,
                notebook=json.dumps(blocks), save_mode='manual')
    answer = send(app, 'academy/records', body)
    assert answer.status_code in (200, 201), answer.content
    return answer.json()['id']


def test_without_the_module_or_its_license_there_is_no_button_and_no_request(app, assist):
    install, requests, drafts = assist
    login(app)
    record = notebook(app)
    assert app.get('/core/api/session').json()['note_assist'] is False
    assert send(app, 'academy/notes/assist', {'record': record}).json() == {'error': 'note_assist_not_installed'}
    install(licensed=False)
    assert app.get('/core/api/session').json()['note_assist'] is False
    assert send(app, 'academy/notes/assist', {'record': record}).status_code == 403
    install(expires_at='2021-01-01T00:00:00Z')
    assert app.get('/core/api/session').json()['note_assist'] is False
    assert send(app, 'academy/notes/assist', {'record': record}).json() == {'error': 'entitlement_expired'}
    install(running=False); (drafts/'state.json').unlink(missing_ok=True)
    assert app.get('/core/api/session').json()['note_assist'] is True                       # licensed: the button is there
    assert send(app, 'academy/notes/assist', {'record': record}).json() == {'error': 'note_assist_unavailable'}        # but the module is not running
    (drafts/'state.json').write_text(json.dumps({'schema_version': 'xoc.note-assist-state/0.1.0', 'updated_at': stamp(-300), 'version': '0.1.0', 'credentials': True}))
    assert send(app, 'academy/notes/assist', {'record': record}).status_code == 503
    assert not list(requests.glob('*.json'))


def test_the_notebook_text_becomes_a_request_file_and_the_checked_draft_comes_back(app, assist):
    from control.models import Audit, MissionRecord
    install, requests, drafts = assist; install(); login(app)
    record = notebook(app)
    before = MissionRecord.objects.get(id=record).notebook
    answer = send(app, 'academy/notes/assist', {'record': record})
    assert answer.status_code == 202 and answer.json()['images_not_sent'] == 0
    rid = answer.json()['request_id']
    written = json.loads((requests/(rid + '.json')).read_text())
    assert not list(CONTRACT['note-request'].iter_errors(written)), list(CONTRACT['note-request'].iter_errors(written))
    assert written['blocks'] == [{'type': b['type'], 'text': b['text']} for b in BLOCKS[:3]]            # text only: no block ids, no empty block
    assert written['lesson']['title'] and 'admin' not in json.dumps(written)                           # who wrote it is not sent
    assert (requests/(rid + '.json')).stat().st_mode & 0o777 == 0o644 and not list(requests.glob('.*'))
    row = Audit.objects.filter(action='note_assist').get()
    assert row.outcome == 'requested' and row.target == CID + '/case-01' and row.after == {'request_id': rid, 'blocks': 3, 'images_not_sent': 0}
    assert 'nmap' not in json.dumps(row.after)
    assert app.get('/core/api/academy/notes/assist/' + rid).json() == {'status': 'pending'}
    assert send(app, 'academy/notes/assist', {'record': record}).json() == {'error': 'note_assist_waiting', 'request_id': rid}      # one at a time
    draft = ready(rid)
    assert not list(CONTRACT['note-draft'].iter_errors(draft))
    (drafts/(rid + '.json')).write_text(json.dumps(draft))
    value = app.get('/core/api/academy/notes/assist/' + rid).json()
    assert value == {'status': 'ready', 'model': 'sonnet', 'shortened': False, 'flags': [], 'blocks': draft['blocks']}
    assert MissionRecord.objects.get(id=record).notebook == before                                      # the draft is shown, not written
    again = send(app, 'academy/notes/assist', {'record': record})
    assert again.status_code == 202 and app.get('/core/api/academy/notes/assist/' + rid).status_code == 404     # only the latest request of this session
    failed = {'schema_version': 'xoc.note-draft/0.1.0', 'request_id': again.json()['request_id'], 'created_at': stamp(), 'status': 'failed', 'error': 'not_configured'}
    assert not list(CONTRACT['note-draft'].iter_errors(failed))
    (drafts/(failed['request_id'] + '.json')).write_text(json.dumps(failed))
    assert app.get('/core/api/academy/notes/assist/' + failed['request_id']).json() == {'status': 'failed', 'error': 'not_configured'}
    for reason in ('not_supported', 'no_credentials', 'quota', 'model_answer'):
        failed['error'] = reason
        assert not list(CONTRACT['note-draft'].iter_errors(failed))
        (drafts/(failed['request_id'] + '.json')).write_text(json.dumps(failed))
        assert app.get('/core/api/academy/notes/assist/' + failed['request_id']).json() == {'status': 'failed', 'error': reason}


def test_a_draft_outside_the_contract_is_discarded_whole(app, assist):
    from control.notes import checked
    install, requests, drafts = assist; install(); login(app)
    rid = send(app, 'academy/notes/assist', {'record': notebook(app)}).json()['request_id']
    good = ready(rid)
    assert checked(good, rid)['status'] == 'ready'
    def edit(path, value):
        document = copy.deepcopy(good); node = document
        for key in path[:-1]:
            node = node[key]
        if value is KeyError:
            del node[path[-1]]
        else:
            node[path[-1]] = value
        return document
    broken = [edit(['schema_version'], 'xoc.note-draft/9'), edit(['request_id'], 'f'*32), edit(['created_at'], 'today'), edit(['status'], 'graded'),
              edit(['model'], '<img src=x>'), edit(['model'], 'm'*81), edit(['shortened'], 'no'), edit(['flags'], ['made_up']), edit(['flags'], ['code_not_in_record']*2),
              edit(['blocks'], []), edit(['blocks'], good['blocks']*41), edit(['blocks', 0, 'type'], 'image'), edit(['blocks', 0, 'text'], ' '),
              edit(['blocks', 0, 'text'], 'x'*20001), edit(['blocks', 0, 'text'], 'a\x00b'), edit(['blocks', 0, 'text'], 'a\x1b[31mb'), edit(['blocks', 0, 'id'], 'b1'),
              edit(['blocks', 0, 'image_id'], 'x'), edit(['score'], 95), edit(['error'], 'quota'), edit(['blocks'], KeyError), edit(['model'], KeyError),
              {**{k: good[k] for k in ('schema_version', 'request_id', 'created_at')}, 'status': 'failed', 'error': 'because'},
              {**{k: good[k] for k in ('schema_version', 'request_id', 'created_at')}, 'status': 'failed', 'error': 'quota', 'blocks': good['blocks']}]
    for document in broken:
        assert list(CONTRACT['note-draft'].iter_errors(document)) or document['request_id'] != rid, document
        with pytest.raises((ValueError, KeyError, TypeError)):
            checked(document, rid)
        (drafts/(rid + '.json')).write_text(json.dumps(document))
        assert app.get('/core/api/academy/notes/assist/' + rid).json() == {'status': 'failed', 'error': 'invalid_draft'}
    (drafts/(rid + '.json')).write_text('{"blocks":' + '[' * 100000)
    assert app.get('/core/api/academy/notes/assist/' + rid).json() == {'status': 'failed', 'error': 'invalid_draft'}
    (drafts/(rid + '.json')).write_text('x' * 1100000)
    assert app.get('/core/api/academy/notes/assist/' + rid).json() == {'status': 'failed', 'error': 'invalid_draft'}
    flagged = ready(rid, flags=['code_not_in_record'], shortened=True)
    (drafts/(rid + '.json')).write_text(json.dumps(flagged))
    value = app.get('/core/api/academy/notes/assist/' + rid).json()
    assert value['flags'] == ['code_not_in_record'] and value['shortened'] is True


def test_only_the_owner_asks_for_their_own_lesson_notebook_and_reads_their_own_draft(app, assist):
    install, requests, drafts = assist; install(); login(app)
    record = notebook(app)
    captures = notebook(app, [{'id': 'b1', 'type': 'paragraph', 'text': ' \n '}])
    assert send(app, 'academy/notes/assist', {'record': captures}).json() == {'error': 'note_empty'}
    for body in ({}, {'record': 5}, {'record': 'x'}, {'record': '-' * 36}, {'record': record.upper() + 'x'}, {'record': record, 'blocks': []},
                 {'record': '00000000-0000-0000-0000-000000000000'}):
        assert send(app, 'academy/notes/assist', body).status_code in (400, 404), body
    rid = send(app, 'academy/notes/assist', {'record': record}).json()['request_id']
    (drafts/(rid + '.json')).write_text(json.dumps(ready(rid)))
    for other in ('f'*32, '../state', rid.upper()):
        assert app.get('/core/api/academy/notes/assist/' + other).status_code == 404
    send(app, 'logout', {}); login(app, 'operator')
    assert app.get('/core/api/academy/notes/assist/' + rid).status_code == 404                         # another user's draft
    assert send(app, 'academy/notes/assist', {'record': record}).status_code == 404                    # another user's notebook
    assert len(list(requests.glob('*.json'))) == 1


def test_old_requests_are_removed_a_backlog_is_refused_and_silence_becomes_a_failure(app, assist):
    from control import notes
    install, requests, drafts = assist; install(); login(app)
    record = notebook(app)
    rid = send(app, 'academy/notes/assist', {'record': record}).json()['request_id']
    late = (datetime.now(timezone.utc) - notes.WAIT - timedelta(seconds=5)).timestamp()
    os.utime(requests/(rid + '.json'), (late, late))
    assert app.get('/core/api/academy/notes/assist/' + rid).json() == {'status': 'failed', 'error': 'timeout'}
    old = (datetime.now(timezone.utc) - notes.REQUEST_TTL - timedelta(seconds=5)).timestamp()
    os.utime(requests/(rid + '.json'), (old, old))
    (requests/'.core').write_text(''); (requests/'keep.txt').write_text('kept')
    for index in range(notes.REQUEST_LIMIT):
        (requests/(f'{index:032x}.json')).write_text('{}')
    assert send(app, 'academy/notes/assist', {'record': record}).json() == {'error': 'note_assist_busy'}
    assert not (requests/(rid + '.json')).exists() and (requests/'keep.txt').exists() and (requests/'.core').exists()      # the old one went; other files stay
    for index in range(notes.REQUEST_LIMIT):
        (drafts/(f'{index:032x}.json')).write_text('{}')                                             # answered: no longer waiting
    assert send(app, 'academy/notes/assist', {'record': record}).status_code == 202


def _licensed(tmp_path, issuer):
    from test_entitlements import _grant_dir
    sign, keys = issuer
    return _grant_dir(tmp_path, sign, keys)


def test_only_the_module_and_the_platform_share_the_note_volumes(checkout, issuer, tmp_path):
    import shutil
    from xocrange.errors import XocError
    from xocrange.planner import plan
    from test_entitlements import module
    shutil.copytree(ROOT/'components', checkout/'components', dirs_exist_ok=True)
    shutil.copytree(ROOT/'contents', checkout/'contents', dirs_exist_ok=True)
    module(checkout, 'M7', commercial=True, minimum_tier='live-fire', version='1.2.0', requires={'components': [], 'capabilities': ['note-assist']})
    compose = plan(checkout, preset='security-path', include=['M7', 'academy-reader'], entitlement_dir=_licensed(tmp_path, issuer), allow_experimental=True)['compose']
    assert compose['services']['m7']['volumes'] == ['note-drafts:/run/xoc-note-drafts', 'note-requests:/run/xoc-note-requests:ro',
                                                     'module-M7-credentials:/run/xoc-module:ro']       # the model is at Range Control
    assert {'note-drafts:/run/xoc-note-drafts:ro', 'note-requests:/run/xoc-note-requests'} <= set(compose['services']['platform']['volumes'])
    others = [n for n, s in compose['services'].items() if n not in ('m7', 'platform') and any('note-' in str(v) for v in s.get('volumes', []))]
    assert others == [] and {'note-drafts', 'note-requests'} <= set(compose['volumes'])
    plain = plan(checkout, preset='security-path', include=['academy-reader'], allow_experimental=True)['compose']
    assert not any('note-' in str(v) for s in plain['services'].values() for v in s.get('volumes', [])) and 'note-drafts' not in plain.get('volumes', {})
    with pytest.raises(XocError) as exc:                                                               # not without the Academy
        plan(checkout, preset='security-path', include=['M7'], without=['academy-reader'], entitlement_dir=_licensed(tmp_path/'b', issuer), allow_experimental=True)
    assert exc.value.code == 'missing_capability'
    shutil.rmtree(checkout/'modules.d/M7')
    module(checkout, 'free-ext', requires={'components': [], 'capabilities': ['note-assist']})
    with pytest.raises(XocError) as exc:                                                               # not for a free module
        plan(checkout, preset='security-path', include=['free-ext', 'academy-reader'], allow_experimental=True)
    assert exc.value.code == 'capability_not_permitted'


def test_core_holds_no_model_call_and_no_prompt_for_note_drafts():
    source = (ROOT/'components/platform/control/notes.py').read_text()
    for word in ('urllib', 'requests.post', 'http.client', 'socket', 'subprocess', 'anthropic', 'openai', 'ollama', 'prompt ='):
        assert word not in source, word
    state = {'schema_version': 'xoc.note-assist-state/0.1.0', 'updated_at': stamp(), 'version': '0.1.0', 'credentials': False}
    assert not list(CONTRACT['note-assist-state'].iter_errors(state)) and list(CONTRACT['note-assist-state'].iter_errors(state | {'model': 'x'}))
