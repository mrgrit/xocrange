"""Exercise actual Django CSRF/session/transaction behavior, not mocked middleware."""
import json
import os
from pathlib import Path
import sys
import time
import pytest


@pytest.fixture(scope='module')
def application(tmp_path_factory):
    directory = tmp_path_factory.mktemp('platform')
    config = directory/'config.json'
    config.write_text(json.dumps({'secret_key':'unit-test-only-not-a-deployed-secret', 'public_host':'xoc.test', 'database':str(directory/'db.sqlite3')}))
    os.environ['XOC_PLATFORM_CONFIG'] = str(config)
    os.environ['DJANGO_SETTINGS_MODULE'] = 'settings'
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]/'components/platform'))
    import django
    django.setup()
    from django.core.management import call_command
    call_command('migrate', verbosity=0)
    yield


@pytest.fixture
def app(application):
    from django.core.management import call_command
    from django.contrib.auth.models import User
    from django.test import Client
    from control.models import Profile, DevicePolicy
    call_command('flush', verbosity=0, interactive=False)
    for name in ('admin','operator','viewer'):
        user=User.objects.create_user(name,password='Initial-Test-Password-987!')
        Profile.objects.create(user=user,role=name,must_change_password=False)
    for name in ('fw','ips','waf'): DevicePolicy.objects.create(device=name)
    return Client(enforce_csrf_checks=True, HTTP_HOST='platform', HTTP_X_FORWARDED_PROTO='https')


def send(client, path, body, **headers):
    csrf=client.get('/core/api/session').json()['csrf_token']
    options={'HTTP_ORIGIN':'https://xoc.test','HTTP_X_CSRFTOKEN':csrf, **headers}
    return client.post('/core/api/'+path, data=json.dumps(body), content_type='application/json', **options)


def login(client, name='admin'):
    response=send(client,'login',{'username':name,'password':'Initial-Test-Password-987!'})
    assert response.status_code==200, response.content
    return response


@pytest.mark.parametrize('path,body',[('devices/fw',{'write_enabled':True,'version':1}),('users',{'username':'attacker','role':'admin','active':True,'password':'Strong-Test-Password-987!'}),('password',{'current_password':'x','password':'y'}),('logout',{})])
def test_anonymous_changes_rejected(app,path,body):
    assert send(app,path,body).status_code==401


def test_requests_without_a_sign_in_do_not_fill_the_audit_log(app):
    """A page left open after its session ended asks every few seconds; so can anyone on the network. Each is
    refused, but the audit log gets one row a minute at most (a class machine wrote 970 rows in 80 minutes)."""
    from datetime import timedelta
    from control import security
    from control.models import Audit
    Audit.objects.all().delete()
    for _ in range(12):
        assert app.get('/core/api/facility').status_code==401
        assert app.get('/core/api/users').status_code==401
    rows=Audit.objects.filter(action='access',outcome='denied',actor='anonymous')
    assert rows.count()==1
    # A minute later the next refusal is recorded again: the log still shows that it goes on.
    Audit.objects.update(at=rows.first().at-timedelta(seconds=security.ANONYMOUS_DENIAL_EVERY+1))
    assert app.get('/core/api/facility').status_code==401 and app.get('/core/api/facility').status_code==401
    assert Audit.objects.filter(action='access',outcome='denied',actor='anonymous').count()==2
    # A signed-in account's refusals for want of permission are still recorded each time.
    login(app,'viewer')
    before=Audit.objects.filter(action='authorization',outcome='denied').count()
    assert app.get('/core/api/users').status_code==403 and app.get('/core/api/users').status_code==403
    assert Audit.objects.filter(action='authorization',outcome='denied').count()==before+2


@pytest.mark.parametrize('name',['viewer','operator'])
def test_nonadmins_cannot_change_policy_or_users(app,name):
    login(app,name)
    assert app.get('/core/api/devices').status_code==200
    assert send(app,'devices/fw',{'write_enabled':True,'version':1}).status_code==403
    assert send(app,'users',{'username':'newuser','role':'admin','active':True,'password':'Strong-Test-Password-987!'}).status_code==403
    assert app.get('/core/api/audit').status_code==403


@pytest.mark.parametrize('headers',[{'HTTP_ORIGIN':'https://evil.test'},{'HTTP_X_CSRFTOKEN':''},{'HTTP_SEC_FETCH_SITE':'cross-site'},{'HTTP_ORIGIN':''}])
def test_csrf_rejects_even_login(app,headers):
    assert send(app,'login',{'username':'admin','password':'Initial-Test-Password-987!'},**headers).status_code==403


def test_login_rotates_session_and_sets_secure_cookie(app):
    before=app.session.session_key
    response=login(app)
    cookie=response.cookies['__Host-xoc_session']
    assert cookie['secure'] and cookie['httponly'] and cookie['samesite']=='Strict' and cookie['path']=='/'
    assert app.session.session_key!=before
    assert send(app,'logout',{}).status_code==200
    assert app.get('/core/api/devices').status_code==401


def test_audit_and_policy_are_atomic_and_redacted(app,monkeypatch):
    from control.models import Audit,DevicePolicy
    from django.db import OperationalError
    login(app)
    assert send(app,'devices/fw',{'write_enabled':True,'version':1}).status_code==200
    assert send(app,'devices/fw',{'write_enabled':False,'version':1}).status_code==409
    event=Audit.objects.get(action='device_policy')
    assert event.before=={'write_enabled':False,'version':1}
    assert event.after=={'write_enabled':True,'version':2}
    def unavailable(**kwargs):raise OperationalError('simulated disk failure')
    monkeypatch.setattr(Audit.objects,'create',unavailable)
    assert send(app,'devices/fw',{'write_enabled':False,'version':2}).status_code==503
    assert DevicePolicy.objects.get(device='fw').write_enabled


def test_password_change_revokes_other_sessions(app):
    from django.test import Client
    other=Client(enforce_csrf_checks=True,HTTP_HOST='platform',HTTP_X_FORWARDED_PROTO='https')
    login(app); login(other)
    assert send(app,'password',{'current_password':'Initial-Test-Password-987!','password':'Changed-Strong-Password-123!'}).status_code==200
    assert other.get('/core/api/devices').status_code==401
    assert app.get('/core/api/devices').status_code==200
    from control.models import Audit
    assert 'Password' not in json.dumps(list(Audit.objects.values()),default=str)


def test_role_change_revokes_existing_session(app):
    from django.test import Client
    other=Client(enforce_csrf_checks=True,HTTP_HOST='platform',HTTP_X_FORWARDED_PROTO='https')
    login(app); login(other,'operator')
    assert send(app,'users',{'username':'operator','role':'viewer','active':True}).status_code==200
    assert other.get('/core/api/devices').status_code==401


def test_absolute_session_expiry(app):
    login(app)
    session=app.session; session['authenticated_at']=time.time()-28801;session.save()
    assert app.get('/core/api/devices').status_code==401


def test_force_password_change_and_unknown_fields(app):
    from control.models import Profile
    Profile.objects.filter(user__username='admin').update(must_change_password=True)
    login(app)
    assert app.get('/core/api/devices').status_code==403
    assert send(app,'password',{'current_password':'Initial-Test-Password-987!','password':'New-Strong-Password-994!','role':'admin'}).status_code==400


def test_rate_limit_and_header_identity_spoof(app):
    from control.models import LoginWindow
    LoginWindow.objects.create(key='all',started=time.time(),attempts=100)
    assert send(app,'login',{'username':'admin','password':'Initial-Test-Password-987!'},HTTP_X_FORWARDED_FOR='1.2.3.4').status_code==429
    assert app.get('/core/api/devices',HTTP_X_USER='admin',HTTP_X_ROLE='admin').status_code==401


def test_rate_limit_counts_only_failed_logins(app):
    from django.test import Client
    from control.models import LoginWindow
    for _ in range(12):
        login(Client(enforce_csrf_checks=True,HTTP_HOST='platform',HTTP_X_FORWARDED_PROTO='https'))
    assert set(LoginWindow.objects.values_list('attempts',flat=True))=={0}
    for _ in range(10):
        assert send(app,'login',{'username':'operator','password':'wrong-password'}).status_code==401
    # The account window is spent: even the right password waits; other accounts do not.
    assert send(app,'login',{'username':'operator','password':'Initial-Test-Password-987!'}).status_code==429
    login(app,'viewer')


def test_method_query_and_body_limits(app):
    assert app.put('/core/api/users',content_type='application/json').status_code==405
    assert app.get('/core/api/session?password=secret').status_code==400
    assert app.post('/core/api/login',data='x'*16385,content_type='application/json').status_code==413


def test_unknown_device_and_self_demotion(app):
    login(app)
    assert send(app,'devices/shell',{'write_enabled':True,'version':1}).status_code==404
    assert send(app,'users',{'username':'admin','role':'viewer','active':False}).status_code==403


def test_console_uses_same_auth_role_lock_and_csrf_boundary(app,monkeypatch):
    from django.conf import settings
    from control import console
    from control.models import DevicePolicy,Audit
    monkeypatch.setitem(settings.CONFIG,'consoles',['fw'])
    calls=[]
    def device(name,body):
        calls.append((name,body));return {'ok':True,'data':{'version':1}}
    monkeypatch.setattr(console,'rpc',device)
    assert app.get('/core/api/console/fw').status_code==401
    login(app,'viewer')
    assert app.get('/core/api/console/fw').status_code==200
    calls.clear()
    assert send(app,'console/fw/preview',{'version':0,'payload':{}}).status_code==403
    assert send(app,'console/fw/apply',{'version':0,'token':'a'}).status_code==403
    assert calls==[]
    send(app,'logout',{});login(app,'operator')
    assert send(app,'console/fw/preview',{'version':0,'payload':{}}).status_code==200
    calls.clear()
    assert send(app,'console/fw/apply',{'version':0,'token':'a'}).status_code==403
    DevicePolicy.objects.filter(device='fw').update(write_enabled=True)
    assert send(app,'console/fw/apply',{'version':0,'token':'a'},HTTP_X_CSRFTOKEN='').status_code==403
    assert calls==[]
    assert send(app,'console/fw/apply',{'version':0,'token':'a'}).status_code==200
    assert calls[-1][1]['actor']=='operator'
    assert Audit.objects.filter(action='console_apply',outcome='applied').exists()
    assert app.get('/core/api/console/ips').status_code==404


def test_console_audit_failure_prevents_device_call(app,monkeypatch):
    from django.conf import settings
    from django.db import OperationalError
    from control import console
    from control.models import Audit,DevicePolicy
    monkeypatch.setitem(settings.CONFIG,'consoles',['fw']);login(app)
    DevicePolicy.objects.filter(device='fw').update(write_enabled=True)
    def fail(**kwargs): raise OperationalError('audit unavailable')
    monkeypatch.setattr(Audit.objects,'create',fail)
    monkeypatch.setattr(console,'rpc',lambda *args:pytest.fail('Device must not be contacted'))
    assert send(app,'console/fw/apply',{'version':0,'token':'a'}).status_code==503


def test_outcome_audit_failure_still_reports_the_device_result(app,monkeypatch):
    from django.conf import settings
    from django.db import OperationalError
    from control import console
    from control.models import Audit,DevicePolicy
    monkeypatch.setitem(settings.CONFIG,'consoles',['fw']);login(app)
    DevicePolicy.objects.filter(device='fw').update(write_enabled=True)
    create=Audit.objects.create
    def outcome_fails(**kwargs):
        if kwargs.get('outcome')=='applied': raise OperationalError('audit unavailable')
        return create(**kwargs)
    monkeypatch.setattr(Audit.objects,'create',outcome_fails)
    monkeypatch.setattr(console,'rpc',lambda *args:{'ok':True,'data':{'version':1}})
    response=send(app,'console/fw/apply',{'version':0,'token':'a'})
    assert response.status_code==200 and response.json()['audit']=='incomplete'
    assert Audit.objects.filter(action='console_apply',outcome='requested').exists()


def test_the_release_name_is_told_only_to_a_signed_in_person(app, monkeypatch):
    from django.conf import settings
    monkeypatch.setitem(settings.CONFIG, 'release', 'xocrange-core-20261206-ab12cd3')
    assert 'release' not in app.get('/core/api/session').json()
    login(app, 'viewer')
    assert app.get('/core/api/session').json()['release'] == 'xocrange-core-20261206-ab12cd3'
