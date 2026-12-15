"""Authenticated C4/C5 readers; the web process has no Docker or host access."""
from datetime import datetime, timezone
import json
import re
from pathlib import Path
from django.conf import settings
from django.http import JsonResponse
from django.views.decorators.http import require_GET, require_POST
from .security import protected, ROLES
from . import entitlements


def access(component, action='register', **resource):
    if not entitlements.paid(component) and not resource:
        return entitlements.authorize(None, component, action)
    directory = getattr(settings, 'ENTITLEMENT_DIR', '/run/xoc-platform/entitlements')
    grant = entitlements.load(directory, '0.1.0')
    return entitlements.authorize(grant, component, action, **resource)


def document(name, default):
    path = Path(getattr(settings, name, default))
    with path.open('rb') as stream:
        raw = stream.read(1048577)
    if len(raw) > 1048576:
        raise ValueError('Document too large')
    return json.loads(raw)


def registry():
    value = document('REGISTRY_FILE', '/run/xoc-platform/registry.json')
    if not isinstance(value, dict) or value.get('schema_version') != 'xoc.registry/0.1.0':
        raise ValueError('Unsupported registry')
    return value


def panels(data, role):
    selected = {c['id'] for c in data['components']}
    allowed = set()
    for component in data['components']:
        try:
            access(component)
            allowed.add(component['id'])
        except (OSError, ValueError, KeyError, TypeError):
            pass
    return [p for p in data['panels'] if p['component_id'] in selected & allowed and p['permission'] in ROLES.get(role, set())]


@require_GET
@protected('registry.read')
def module_status(request, identifier):
    """Owned status route disappears with the selected module's registration."""
    try:
        data = registry()
        component = next((c for c in data['components'] if c['id'] == identifier), None)
        if component is None:
            return JsonResponse({'error': 'component_not_installed'}, status=404)
        permission = access(component, 'read')
        return JsonResponse({'component': component, 'access': permission,
                             'assets': [a for a in snapshot(data)['assets'] if a['component_id'] == identifier]})
    except entitlements.Denied as exc:
        return JsonResponse({'error': exc.code}, status=403)
    except (OSError, ValueError, KeyError, TypeError):
        return JsonResponse({'error': 'registry_unavailable'}, status=503)


def session_navigation(role):
    try:
        return panels(registry(), role)
    except (OSError, ValueError, KeyError, TypeError):
        return []


EDITION_LABELS = {'community': 'Community', 'live-fire': 'Live Fire', 'joint-force': 'Joint Force'}


def edition():
    """The edition this installation runs under, for display only. Access is decided by
    authorize(); an unreadable or untrusted license is shown as Community, never as paid."""
    directory = getattr(settings, 'ENTITLEMENT_DIR', '/run/xoc-platform/entitlements')
    try:
        grant = entitlements.load(directory, '0.1.0')
    except (entitlements.Denied, OSError, ValueError, KeyError, TypeError):
        return {'tier': 'community', 'label': EDITION_LABELS['community'], 'state': 'invalid'}
    if grant is None or grant.get('tier') not in EDITION_LABELS:
        return {'tier': 'community', 'label': EDITION_LABELS['community'], 'state': 'none'}
    return {'tier': grant['tier'], 'label': EDITION_LABELS[grant['tier']], 'state': 'expired' if grant['expired'] else 'active',
            'expires_at': grant.get('expires_at')}


def snapshot(data):
    checked = datetime.now(timezone.utc)
    observation, age, fresh = {}, None, False
    try:
        observation = document('OBSERVATION_FILE', '/run/xoc-observation/health.json')
        observed = datetime.fromisoformat(observation['observed_at'])
        age = (checked - observed).total_seconds()
        fresh = observation['schema_version'] == 'xoc.health/0.1.0' and observation['plan_id'] == data['plan_id'] and 0 <= age <= 45 and isinstance(observation.get('assets'), dict)
    except (OSError, ValueError, KeyError, TypeError):
        observation = {}
    assets = []
    for asset in data['assets']:
        health = {'state':'unknown','reason':'observation_stale' if age is not None else 'observation_unavailable'}
        if fresh:
            item = observation.get('assets', {}).get(asset['asset_id'], {})
            if not isinstance(item, dict):
                item = {}
            allowed = ('running','degraded','exited','paused','restarting','created','dead','missing','unknown')
            health = {'state':item.get('state') if item.get('state') in allowed else 'unknown'}
            if type(item.get('restarts')) is int and item['restarts'] >= 0:
                health['restarts'] = item['restarts']
            if isinstance(item.get('started_at'), str):
                health['started_at'] = item['started_at'][:40]
        assets.append(dict(asset, health=health))
    return {'assets':assets,'observation':{'fresh':fresh,'observed_at':observation.get('observed_at') if fresh else None,
            'age_seconds':round(age) if age is not None and age >= 0 else None,'max_age_seconds':45,'scope':'container_state'},
            'served_at':checked.isoformat(), 'edition':edition()}


LAB_SEGMENTS = [('ext', '외부망', '10.20.30.0/24', '외부 요청이 처음 수신되는 구간. 공격 실습 단말이 여기 있습니다.'),
                ('pipe', '중계망', '10.20.31.0/24', '방화벽과 IPS만 잇는 구간.'),
                ('dmz', 'DMZ', '10.20.32.0/24', 'IPS와 웹 방화벽 사이. 외부 공개 웹 서비스 구간.'),
                ('int', '내부망', '10.20.40.0/24', '웹 방화벽 내측. 실습 대상과 내부 서비스.'),
                ('office', '업무망', '10.20.70.0/24', '내부 근무자의 PC가 있는 구간. IPS 뒤.')]


TERMINAL_TARGETS = ('attacker', 'office-pc')
TICKET_SECONDS = 30


def terminal_targets():
    """Lab endpoints the browser terminal may open (ADR 0016); empty when the terminal is not installed."""
    config = settings.CONFIG.get('terminal') or {}
    key = config.get('key')
    if not isinstance(key, str) or len(key) < 32 or not isinstance(config.get('targets'), list):
        return []
    return [name for name in TERMINAL_TARGETS if name in config['targets']]


def terminal_consoles():
    """Graphical consoles the browser terminal passes on (ADR 0021: the Windows practice PC on the office network).
    Listed when the office network is installed; whether Windows itself is installed, the terminal answers."""
    return [name for name in ('windows',) if terminal_targets() and name in ((settings.CONFIG.get('terminal') or {}).get('consoles') or [])]


def terminal_host():
    """Whether the browser terminal may also open the installation host (ADR 0020). The host asks for its own
    account there; the platform holds none. Only together with the terminal itself."""
    return bool(terminal_targets()) and (settings.CONFIG.get('terminal') or {}).get('host') is True


@require_POST
@protected('registry.read')
def terminal_ticket(request):
    """A ticket for the browser terminal: this user, one lab endpoint, valid for seconds, usable once.
    The terminal service checks the signature; it reads no cookie and asks the platform nothing.
    Whoever sees the lab page already sees the lab account, so the same permission opens the terminal."""
    import base64
    import hashlib
    import hmac
    import secrets
    import time
    from django.core.exceptions import ValidationError
    from .security import audit
    from .views import data
    try:
        body = data(request, ('target',), ('purpose',))
    except ValidationError:
        return JsonResponse({'error': 'invalid_body'}, status=400)
    target, purpose = body['target'], body.get('purpose', 'shell')
    if purpose not in ('shell', 'records', 'console'):
        return JsonResponse({'error': 'invalid_body'}, status=400)
    # The installation host (ADR 0020) is a shell only: nothing run there is recorded, so there is no list to read.
    # A console (ADR 0021) is a screen only: its ticket opens no shell and reads no list, and no shell ticket opens it.
    if purpose == 'console':
        allowed = isinstance(target, str) and target in terminal_consoles()
    else:
        allowed = isinstance(target, str) and (target in terminal_targets() or (target == 'host' and purpose == 'shell' and terminal_host()))
    if not allowed:
        return JsonResponse({'error': 'terminal_not_available'}, status=404)
    body = base64.urlsafe_b64encode(json.dumps({'u': request.user.username, 't': target, 'e': int(time.time()) + TICKET_SECONDS,
                                                'n': secrets.token_hex(12)}, separators=(',', ':')).encode()).decode().rstrip('=')
    ticket = body + '.' + hmac.new(settings.CONFIG['terminal']['key'].encode(), body.encode(), hashlib.sha256).hexdigest()
    # The same ticket opens the shell or reads the user's own command list; the audit record says which was asked for.
    audit(request, {'shell': 'terminal_open', 'records': 'terminal_records', 'console': 'console_open'}[purpose], 'allowed', target)
    return JsonResponse({'ticket': ticket, 'expires_in': TICKET_SECONDS})


@require_GET
@protected('registry.read')
def lab(request):
    """Where to practise: target names, the lab hosts and how to reach them. Read-only."""
    try:
        data = registry()
        config = settings.CONFIG.get('lab') or {}
        host, domain = settings.CONFIG['public_host'], config.get('domain')
        installed = {c['id'] for c in data['components']}
        targets = [{'id': t, 'names': [t + '.xoc.range'] + ([t + '.' + domain] if domain else [])} for t in config.get('targets', [])]
        names = [n for t in targets for n in t['names']]
        user, password = config.get('username'), config.get('password')
        endpoints = []
        if 'attacker' in installed and user and password:
            endpoints.append({'id': 'attacker', 'title': '공격 실습 단말', 'segment': 'ext', 'address': '10.20.30.202',
                              'ssh': f'ssh -p 2202 {user}@{host}', 'username': user, 'password': password,
                              'note': '교재의 공격 명령을 여기서 실행합니다. 보낸 요청은 방화벽·IPS·웹 방화벽을 거치며 이 단말의 주소가 출발지로 기록됩니다.',
                              'inside': [f'curl http://{names[0]}/' if names else None,
                                         f'ssh -p 2222 {user}@10.20.30.1' if 'office-pc' in installed else None]})
        if 'office-pc' in installed and user and password:
            endpoints.append({'id': 'office-pc', 'title': '업무용 PC', 'segment': 'office', 'address': '10.20.70.21',
                              'ssh': f'ssh -p 2222 {user}@{host}', 'username': user, 'password': password,
                              'note': '내부 근무자의 리눅스 PC입니다. 로그인·sudo·계정 변경 기록이 SIEM에 agent.name: office-pc01로 남습니다.',
                              'inside': []})
        for item in endpoints:
            item['inside'] = [x for x in item['inside'] if x]
        return JsonResponse({'host': host, 'domain': domain, 'targets': targets,
                             'hosts_line': (host + ' ' + ' '.join(names)) if names else None, 'endpoints': endpoints,
                             'siem': '/siem/' if settings.CONFIG.get('siem_available') else None,
                             'terminal': terminal_targets(),
                             'desktops': terminal_consoles(),
                             'segments': [dict(id=i, title=t, subnet=n, role=r) for i, t, n, r in LAB_SEGMENTS
                                          if i != 'office' or 'office-pc' in installed or any('office' in a.get('zones', []) for a in data['assets'])],
                             'path': ['HTTPS 진입점', '방화벽', 'IPS', '웹 방화벽', '실습 대상']})
    except (OSError, ValueError, KeyError, TypeError):
        return JsonResponse({'error': 'registry_unavailable'}, status=503)


CLOUD_FRESH_SECONDS = 300      # the host observer asks Range Control once a minute


def cloud_access():
    """Where the practice cloud is (ADR 0015 §3), as the host observer last read it: from this Core's own machine when
    it runs one (`local`), otherwise from the school's Range Control. None when there is neither: then there is no
    menu entry. The document never holds access keys or passwords."""
    try:
        value = document('CLOUD_FILE', '/run/xoc-observation/cloud.json')
        if value.get('schema_version') != 'xoc.cloud-access/0.1.0' or value.get('state') not in ('ready', 'unreachable', 'refused'):
            return None
        age = (datetime.now(timezone.utc) - datetime.fromisoformat(value['observed_at'])).total_seconds()
    except (OSError, ValueError, KeyError, TypeError, AttributeError):
        return None
    if value.get('connected') is not True or not isinstance(value.get('accounts'), list):
        return None                                 # the school's server has no practice cloud, or it is not known yet
    text = lambda name: value[name] if isinstance(value.get(name), str) and len(value[name]) <= 300 else None
    accounts = [{k: str(a.get(k, ''))[:80] for k in ('class', 'account_id', 'user_name')} for a in value['accounts'][:20] if isinstance(a, dict)]
    result = {'state': value['state'] if 0 <= age <= CLOUD_FRESH_SECONDS else 'stale', 'observed_at': value['observed_at'],
              'endpoint_url': text('endpoint_url'), 'console_url': text('console_url'), 'credentials_url': text('credentials_url'),
              'accounts': accounts, 'local': value.get('local') is True}
    if result['local']:
        # The cloud runs on this Core's own machine (ADR 0015, 2026-12-04): what the learner's PC needs to reach it.
        # Public values only; the access key and the console password are printed on the machine by `xoc cloud credentials`.
        authority = value.get('ca_certificate')
        pem = isinstance(authority, str) and len(authority) <= 4000 and re.fullmatch(
            r'-----BEGIN CERTIFICATE-----\n[A-Za-z0-9+/=\n]+-----END CERTIFICATE-----\n?', authority)
        result.update(hosts_line=text('hosts_line'), route=text('route'), ca_certificate=authority if pem else None)
    return result


@require_GET
@protected('registry.read')
def cloud(request):
    """The practice-cloud page: addresses, the learner's account names and how to set up the tools. Read-only."""
    value = cloud_access()
    if value is None:
        return JsonResponse({'error': 'cloud_not_available'}, status=404)
    return JsonResponse(dict(value, edition=edition(), siem='/siem/' if settings.CONFIG.get('siem_available') else None))


# ADR 0030: the resources of this Core's own practice cloud, as the host observer last read them (every 15 s).
RESOURCE_KINDS = {
    'vpcs': ('id', 'name', 'cidr', 'default', 'state'),
    'subnets': ('id', 'name', 'vpc', 'cidr', 'zone', 'public_ip_on_launch'),
    'instances': ('id', 'name', 'state', 'type', 'vpc', 'subnet', 'private_ip', 'public_ip', 'security_groups', 'launched'),
    'security_groups': ('id', 'name', 'vpc', 'inbound'),
    'load_balancers': ('name', 'type', 'scheme', 'state', 'dns_name', 'vpc'),
    'databases': ('id', 'engine', 'state', 'class', 'public', 'address'),
}
BUCKET_FIELDS = ('name', 'region', 'created', 'public_access_blocked', 'public_policy', 'versioning')
RESOURCE_LIMIT = 200
RESOURCES_FRESH_SECONDS = 60     # the host observer reads them every 15 s


def _value(value):
    """A scalar the page may show: short text, a number or a flag. Anything else is dropped."""
    if isinstance(value, bool) or value is None:
        return value
    if isinstance(value, int) and -1 <= value <= 65535:
        return value
    if isinstance(value, str):
        return value[:120]
    return None


def _item(raw, fields):
    item = {}
    for name in fields:
        value = raw.get(name)
        if name == 'security_groups':
            item[name] = [str(g)[:40] for g in value[:10] if isinstance(g, str)] if isinstance(value, list) else []
        elif name == 'inbound':
            item[name] = [{k: _value(r.get(k)) for k in ('protocol', 'from_port', 'to_port', 'source')}
                          for r in value[:30] if isinstance(r, dict)] if isinstance(value, list) else []
        else:
            item[name] = _value(value)
    return item


def _account(raw):
    if not isinstance(raw, dict) or raw.get('role') not in ('learner', 'agent') or not re.fullmatch(r'[0-9]{12}', str(raw.get('account_id'))):
        return None
    module = raw.get('module') if isinstance(raw.get('module'), str) and re.fullmatch(r'[a-z][a-z0-9-]{0,63}', raw['module']) else None
    account = {'role': raw['role'], 'module': module, 'account_id': raw['account_id'], 'user_name': str(raw.get('user_name', ''))[:64],
               'state': raw.get('state') if raw.get('state') in ('ready', 'unreachable', 'refused') else 'refused', 'regions': {}, 'buckets': []}
    regions = raw.get('regions') if isinstance(raw.get('regions'), dict) else {}
    for region, kinds in list(regions.items())[:8]:
        if not re.fullmatch(r'[a-z]{2}-[a-z]+-[0-9]', str(region)) or not isinstance(kinds, dict):
            continue
        account['regions'][region] = {kind: [_item(r, fields) for r in (kinds.get(kind) or [])[:RESOURCE_LIMIT] if isinstance(r, dict)]
                                      if isinstance(kinds.get(kind), list) else [] for kind, fields in RESOURCE_KINDS.items()}
    buckets = raw.get('buckets') if isinstance(raw.get('buckets'), list) else []
    account['buckets'] = [_item(b, BUCKET_FIELDS) for b in buckets[:RESOURCE_LIMIT] if isinstance(b, dict)]
    return account


def cloud_resources_document():
    try:
        value = document('CLOUD_RESOURCES_FILE', '/run/xoc-observation/cloud-resources.json')
        if not isinstance(value, dict) or value.get('schema_version') != 'xoc.cloud-resources/0.1.0' or not isinstance(value.get('accounts'), list):
            return None
        age = (datetime.now(timezone.utc) - datetime.fromisoformat(value['observed_at'])).total_seconds()
    except (OSError, ValueError, KeyError, TypeError, AttributeError):
        return None
    accounts = [a for a in (_account(raw) for raw in value['accounts'][:9]) if a]
    return {'observed_at': value['observed_at'], 'fresh': 0 <= age <= RESOURCES_FRESH_SECONDS, 'accounts': accounts}


@require_GET
@protected('registry.read')
def cloud_resources(request):
    """ADR 0030: what the accounts of this Core's own practice cloud hold. A person sees the learner's account; an
    administrator also sees the accounts of agent modules (read only); an agent account sees only its module's."""
    value = cloud_resources_document()
    if value is None:
        return JsonResponse({'error': 'cloud_not_available'}, status=404)
    profile = request.user.profile
    agent = profile.agent_module or None
    shown = []
    for account in value['accounts']:
        if agent:
            allowed = account['role'] == 'agent' and account['module'] == agent
        else:
            allowed = account['role'] == 'learner' or profile.role == 'admin'
        if allowed:
            shown.append({**account, 'read_only': account['role'] == 'agent' and not agent})
    return JsonResponse({'observed_at': value['observed_at'], 'fresh': value['fresh'], 'accounts': shown})


@require_GET
@protected('users.manage')
def license_status(request):
    """Administrators see the active license and what is installed. Display only."""
    try:
        grant = None
        try:
            grant = entitlements.load(getattr(settings, 'ENTITLEMENT_DIR', '/run/xoc-platform/entitlements'), '0.1.0')
        except (entitlements.Denied, OSError, ValueError, KeyError, TypeError):
            grant = None
        components = [{k: c.get(k) for k in ('id', 'title', 'version', 'commercial', 'minimum_tier')} for c in registry()['components']]
        return JsonResponse({'edition': edition(),
                             'license': {k: grant.get(k) for k in ('license_id', 'institution_id', 'range_id', 'domain', 'expires_at', 'modules')} if grant else None,
                             'components': components})
    except (OSError, ValueError, KeyError, TypeError):
        return JsonResponse({'error': 'registry_unavailable'}, status=503)


@require_GET
@protected('registry.read')
def inventory(request, screen='registry'):
    try:
        data = registry()
        if screen == 'noc' and not any(c['id'] == 'noc' for c in data['components']):
            return JsonResponse({'error':'component_not_installed'},status=404)
        result = {k:data[k] for k in ('schema_version','plan_id','components')}
        result.update(snapshot(data), panels=panels(data,request.user.profile.role), floor='2F')
        return JsonResponse(result)
    except (OSError, ValueError, KeyError, TypeError):
        return JsonResponse({'error':'registry_unavailable'},status=503)


@require_GET
@protected('content.read')
def library(request, article=None):
    try:
        data = registry(); selected = {c['id'] for c in data['components']}
        if 'academy-reader' not in selected:
            return JsonResponse({'error':'component_not_installed'},status=404)
        content = document('BUNDLE_FILE', '/run/xoc-platform/bundle.json')
        available = [a for a in content['articles'] if set(a['requires']) <= selected]
        allowed = {p['id']:p for p in panels(data,request.user.profile.role)}
        if article is not None:
            item = next((a for a in available if a['id'] == article), None)
            if item is None:
                return JsonResponse({'error':'not_found'},status=404)
            return JsonResponse(dict(item, related_panels=[allowed[p] for p in item['related_panels'] if p in allowed], bundle_version=content['version']))
        return JsonResponse({k:content[k] for k in ('schema_version','id','version','title')} | {
            'articles':[{k:a[k] for k in ('id','title','summary','minutes')} for a in available]})
    except (OSError, ValueError, KeyError, TypeError):
        return JsonResponse({'error':'content_unavailable'},status=503)


# ADR 0025: a licensed module's screen layer, and the agent tool calls it shows.
def screen_layers():
    """Installed modules that ship a screen layer and whose license allows them now."""
    try:
        data = registry()
    except (OSError, ValueError, KeyError, TypeError):
        return []
    installed = {c['id']: c for c in data['components']}
    out = []
    for layer in data.get('layers', []):
        component = installed.get(layer.get('component_id'))
        if component is None:
            continue
        try:
            access(component)
        except Exception:  # noqa: BLE001 - an unlicensed or unreadable module gets no layer
            continue
        out.append(component['id'])
    return out


@require_GET
@protected('audit.read')
def screen_layer(request, identifier):
    import hashlib
    from django.http import HttpResponse
    if identifier not in screen_layers():
        return JsonResponse({'error': 'not_found'}, status=404)
    expected = next(l['sha256'] for l in registry()['layers'] if l['component_id'] == identifier)
    path = Path(getattr(settings, 'LAYER_DIR', '/run/xoc-platform/layers'))/(identifier + '.js')
    try:
        with path.open('rb') as stream:
            raw = stream.read(1048577)
    except OSError:
        return JsonResponse({'error': 'layer_unavailable'}, status=503)
    if len(raw) > 1048576 or hashlib.sha256(raw).hexdigest() != expected:
        return JsonResponse({'error': 'layer_integrity'}, status=503)
    response = HttpResponse(raw, content_type='text/javascript')
    response['Cache-Control'] = 'no-store'
    return response


@require_GET
@protected('audit.read')
def agent_activity(request):
    try:
        value = document('AGENT_ACTIVITY_FILE', '/run/xoc-observation/agent-activity.json')
        if value.get('schema_version') != 'xoc.agent-activity-view/0.1.0' or not isinstance(value.get('records'), list):
            raise ValueError
    except (OSError, ValueError, AttributeError):
        return JsonResponse({'records': [], 'available': False})
    return JsonResponse({'records': value['records'][-1000:], 'observed_at': value.get('observed_at'), 'available': True})
