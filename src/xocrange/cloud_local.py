"""The practice cloud on this Core's own machine (ADR 0015, revision of 2026-12-04).

Any Core, Community included (ADR 0031, owner decision 2026-12-27), may run the practice cloud (M20) beside itself, for its one
learner. The class server shared by a class stays Live Fire. The cloud is a host service with its own installer and repository: no cloud code lives in Core. This module is the glue:

- `install` runs the cloud package's installer with this Core's addresses, makes the learner's
  account and records where the cloud is (`/etc/xocrange/cloud/local.json`, no secrets in it);
- `fetch_access` and `fetch_events` read the local cloud's administration API on the loopback and answer in the
  shapes Range Control uses for a school's shared cloud, so the rest of Core (`cloud_pull.py`, the page, the SIEM
  source) works the same way with either.

Secrets stay out of the platform: the administration token (`admin.token`, root only) is read by the host
collector and observer, and the learner's access key and console password are printed by `xoc cloud credentials`.
Everything the cloud answers is untrusted input and is checked again by `cloud_pull` and the C1 normalizer.
"""
import json
import os
import re
import subprocess
import urllib.error
import urllib.request
from pathlib import Path

from .errors import XocError

LOCAL = Path('/etc/xocrange/cloud')
SCHEMA = 'xoc.core-cloud/0.1.0'
TIERS = ('community', 'live-fire', 'joint-force')  # every tier may run the cloud for its one learner (ADR 0031)
ACCOUNT_NAME = 'learner'
PUBLIC_RANGE = '198.18.0.0/16'
TLS_PORT = 4567
IMAGES = 'ubuntu,debian'                        # Debian is what EKS nodes boot
_API = re.compile(r'http://127\.0\.0\.1:[0-9]{2,5}\Z')
_URL = re.compile(r'https://[A-Za-z0-9.-]{1,120}(?::[0-9]{1,5})?(?:/[A-Za-z0-9._~/-]{0,120})?\Z')
_ACCOUNT = re.compile(r'[0-9]{12}\Z')
_USER = re.compile(r'[A-Za-z0-9+=,.@_-]{1,64}\Z')
_NAME = re.compile(r'[a-z0-9](?:[a-z0-9.-]{0,100}[a-z0-9])?\Z')
MAX_REPLY = 16 * 1024**2


def checked(value):
    """A settings document that this Core can use, or None."""
    text = lambda name, pattern: isinstance(value.get(name), str) and pattern.match(value[name])
    if (not isinstance(value, dict) or value.get('schema') != SCHEMA or not text('api', _API) or not text('endpoint_url', _URL)
            or not text('console_url', _URL) or not text('account_id', _ACCOUNT) or not text('user_name', _USER)):
        return None
    return value


def settings(directory=None):
    """Where this Core's own practice cloud is, or None when it has none. Holds no secret."""
    directory = directory or LOCAL
    try:
        return checked(json.loads((directory / 'local.json').read_text()))
    except (OSError, ValueError):
        return None


def _call(local, path, directory=None, timeout=10, limit=MAX_REPLY):
    """One GET on the local cloud's administration API with the token; the reply as parsed JSON."""
    directory = directory or LOCAL
    try:
        token_file = directory / 'admin.token'
        if token_file.is_symlink() or token_file.stat().st_mode & 0o077:
            raise OSError('token')
        token = token_file.read_text().strip()
    except OSError as exc:
        raise XocError('cloud_feed_refused', 'The administration token of the practice cloud cannot be read.') from exc
    request = urllib.request.Request(local['api'] + path, headers={'authorization': 'Bearer ' + token, 'user-agent': 'xoc-core-cloud/1'})
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            raw = response.read(limit + 1)
    except urllib.error.HTTPError as exc:
        raise XocError('cloud_feed_refused', f'The practice cloud answered HTTP {exc.code}.') from exc
    except OSError as exc:
        raise XocError('cloud_unreachable', 'The practice cloud on this machine does not answer.') from exc
    if len(raw) > limit:
        raise XocError('cloud_feed_invalid', 'The practice-cloud reply exceeds its size limit.')
    try:
        return json.loads(raw)
    except ValueError as exc:
        raise XocError('cloud_feed_invalid', 'The practice-cloud reply is not JSON.') from exc


def fetch_access(local, directory=None, call=_call):
    """What Range Control answers on `/v1/range/cloud` for a shared cloud, made here from the local cloud:
    its addresses and the learner's one account. The account must still exist and be active."""
    directory = directory or LOCAL
    summary = call(local, f"/_xoc/accounts/{local['account_id']}", directory, timeout=5, limit=65536)
    live = isinstance(summary, dict) and summary.get('account_id') == local['account_id'] and summary.get('status') == 'active'
    return {'schema': 'xoc.range-cloud/0.1.0', 'connected': True, 'linked': live,
            'endpoint_url': local['endpoint_url'], 'console_url': local['console_url'], 'credentials_url': None,
            'accounts': [{'class': '-', 'account_id': local['account_id'], 'user_name': local['user_name']}] if live else []}


def _position(after):
    """Last sequence read of audit records and of security logs. A cursor this module did not make (one issued by
    Range Control before the Core got its own cloud) starts from the beginning: those were another cloud's records."""
    found = re.fullmatch(r'local:([0-9]{1,18}):([0-9]{1,18})', after or '')
    return (int(found[1]), int(found[2])) if found else (0, 0)


def fetch_events(local, after, limit=500, kinds=('vpc-flow', 'network-firewall-alert'), directory=None, call=_call):
    """What Range Control answers on `/v1/range/cloud/events` (shape 0.2.0), read from the local cloud: the learner's
    audit records first, then the security logs the learner turned on."""
    directory = directory or LOCAL
    audit, logs = _position(after)
    account, records, more = local['account_id'], [], False
    limit = max(1, min(limit, 1000))
    page = call(local, f'/_xoc/accounts/{account}/events?after={audit}&limit={limit}', directory)
    if not isinstance(page, dict) or not isinstance(page.get('records', []), list):
        raise XocError('cloud_feed_invalid', 'The audit records of the practice cloud have an unexpected shape.')
    records += [{'account_id': account, 'record': record} for record in page.get('records', [])[:limit]]
    audit, more = _sequence(page, audit), bool(page.get('more'))
    room = limit - len(records)
    if room > 0:
        page = call(local, f'/_xoc/accounts/{account}/security-logs?after={logs}&limit={room}', directory)
        if not isinstance(page, dict) or not isinstance(page.get('records', []), list):
            raise XocError('cloud_feed_invalid', 'The security logs of the practice cloud have an unexpected shape.')
        records += [{'account_id': account, 'kind': item.get('kind'), 'region': item.get('region'), 'record': item.get('record')}
                    for item in page.get('records', [])[:room] if isinstance(item, dict) and item.get('kind') in kinds]
        logs, more = _sequence(page, logs), more or bool(page.get('more'))
    else:
        more = True
    return {'schema': 'xoc.range-cloud-events/0.2.0', 'connected': True, 'linked': True, 'records': records,
            'next': f'local:{audit}:{logs}', 'more': more}


def _sequence(page, previous):
    value = page.get('next', previous)
    if type(value) is not int or not previous <= value < 10**18:
        raise XocError('cloud_feed_invalid', 'The practice cloud returned a position that is not a sequence.')
    return value


# ── Installing it (root, on the host) ────────────────────────────────

def _run(argv, **more):
    return subprocess.run(argv, text=True, **more)


def _uplink():
    """The interface of the default route: where the learner's PC and the internet are."""
    done = _run(['ip', '-j', 'route', 'show', 'default'], capture_output=True)
    try:
        return json.loads(done.stdout)[0]['dev']
    except (ValueError, LookupError, TypeError) as exc:
        raise XocError('cloud_network', 'This machine has no default route to take as the uplink of the practice cloud.') from exc


def _private(path, text):
    temporary = path.with_name('.' + path.name + '.tmp')
    fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    with os.fdopen(fd, 'w') as stream:
        stream.write(text)
    os.replace(temporary, path)


def plan(root, package, public_host, domain, tier, kvm=None):
    """What `install` will run, after the checks that need no root: (installer arguments, endpoint name)."""
    import ipaddress
    if tier not in TIERS:
        raise XocError('cloud_not_licensed', 'Unknown tier for the practice cloud on the Core.')
    package = Path(package).resolve()
    if not (package / 'deploy' / 'install.sh').is_file() or not (package / 'src' / 'xoccloud').is_dir():
        raise XocError('cloud_package', 'The package folder is not the practice cloud (deploy/install.sh and src/xoccloud are expected).')
    try:
        ipaddress.ip_address(public_host)
    except ValueError as exc:
        raise XocError('cloud_network', "The Core's address must be an IP address for the practice cloud's certificate.") from exc
    name = f'cloud.{domain}' if domain else 'cloud.xoc.range'
    if not _NAME.match(name):
        raise XocError('cloud_network', 'The lab domain cannot be used in the name of the practice cloud.')
    kvm = os.path.exists('/dev/kvm') if kvm is None else kvm
    return (['bash', str(package / 'deploy' / 'install.sh'), '--with-node', '--with-databases', '--with-kubernetes', '--with-images', IMAGES,
             '--endpoint-name', name, '--tls-port', str(TLS_PORT), '--address', public_host, '--public-range', PUBLIC_RANGE,
             '--driver', 'kvm' if kvm else 'tcg'], name)


def install(root, package, public_host, domain, tier, directory=None):
    """Install (or update) the practice cloud on this machine from its package and connect this Core to it."""
    directory = directory or LOCAL
    if os.geteuid() != 0:
        raise XocError('root_required', 'Installing the practice cloud requires sudo.')
    argv, name = plan(root, package, public_host, domain, tier)
    argv += ['--uplink', _uplink()]                 # other settings (regions, upstream DNS, limits) stay as the cloud's own file has them
    import sys
    done = _run(argv, stdout=sys.stderr, env={**os.environ, 'NEEDRESTART_MODE': 'l', 'DEBIAN_FRONTEND': 'noninteractive'})   # stdout is this command's JSON
    if done.returncode:
        raise XocError('cloud_install_failed', f'The installer of the practice cloud ended with status {done.returncode}.')
    state, as_cloud = CLOUD_STATE, _as_cloud
    directory.mkdir(mode=0o755, parents=True, exist_ok=True)
    issued = state / 'issued'
    if not issued.is_dir():
        _run(['install', '-d', '-o', 'xoccloud', '-g', 'xoccloud', '-m', '0700', str(issued)], check=True)
    # The learner's account: made once; an update keeps it.
    account = issued / f'{ACCOUNT_NAME}.json'
    if not account.is_file():
        made = as_cloud('account', 'create', ACCOUNT_NAME, '--out', str(account))
        if made.returncode:
            raise XocError('cloud_install_failed', 'The learner account could not be made: ' + (made.stderr or made.stdout).strip()[-300:])
    try:
        keys = json.loads(account.read_text())
        account_id, user_name = keys['account_id'], keys.get('user_name', 'admin')
    except (OSError, ValueError, KeyError) as exc:
        raise XocError('cloud_install_failed', 'The learner account file of the practice cloud cannot be read.') from exc
    # The administration token for this Core's collector and observer. Making one replaces the token before it, so it
    # is made only when this Core has none (a cloud that Range Control administers keeps its token).
    if not (directory / 'admin.token').is_file():
        handed = issued / '.core-admin-token'
        handed.unlink(missing_ok=True)
        made = as_cloud('admin-token', '--out', str(handed))
        if made.returncode:
            raise XocError('cloud_install_failed', 'The administration token could not be made: ' + (made.stderr or made.stdout).strip()[-300:])
        _private(directory / 'admin.token', handed.read_text())
        handed.unlink()
    authority = as_cloud('ca')
    if authority.returncode == 0 and 'BEGIN CERTIFICATE' in authority.stdout:
        (directory / 'ca.crt').write_text(authority.stdout)
        os.chmod(directory / 'ca.crt', 0o644)
    port = _cloud_env().get('XOC_CLOUD_PORT', '4566')
    local = {'schema': SCHEMA, 'api': f'http://127.0.0.1:{port}', 'endpoint_url': f'https://{name}:{TLS_PORT}',
             'console_url': f'https://{name}:{TLS_PORT}/console/', 'account_id': account_id, 'user_name': user_name,
             'address': public_host, 'public_range': PUBLIC_RANGE, 'credentials_file': str(account)}
    if checked(local) is None:
        raise XocError('cloud_install_failed', 'The practice cloud returned an account this Core cannot use.')
    (directory / 'local.json').write_text(json.dumps(local, indent=2) + '\n')
    os.chmod(directory / 'local.json', 0o644)
    os.chmod(directory, 0o755)                      # local.json and ca.crt are public; admin.token is 0600
    return status(directory)


CLOUD_TOOL = '/opt/xocrange-cloud/venv/bin/xoc-cloud'
CLOUD_STATE = Path('/var/lib/xocrange-cloud')
_MODULE = re.compile(r'[a-z][a-z0-9-]{0,63}\Z')
INVENTORY_LIMIT = 4 * 1024**2


def _as_cloud(*argv):
    """The cloud's own command line, as the cloud's service user (it owns the state)."""
    return _run(['setpriv', '--reuid=xoccloud', '--regid=xoccloud', '--clear-groups', CLOUD_TOOL, *argv], capture_output=True,
                env={'PATH': '/usr/sbin:/usr/bin:/sbin:/bin', 'XOC_CLOUD_STATE': str(CLOUD_STATE), **_cloud_env()})


def agent_accounts(directory=None):
    """ADR 0030: the practice-cloud accounts of agent modules on this machine, [{module, account_id, user_name}].
    Public values only (`agents.json`); the keys stay in the cloud's state and the module's own volume."""
    directory = directory or LOCAL
    try:
        value = json.loads((directory / 'agents.json').read_text())
    except (OSError, ValueError):
        return []
    found = []
    for module, item in sorted(value.items()) if isinstance(value, dict) else ():
        if (_MODULE.match(module) and isinstance(item, dict) and isinstance(item.get('account_id'), str) and _ACCOUNT.match(item['account_id'])
                and isinstance(item.get('user_name'), str) and _USER.match(item['user_name'])):
            found.append({'module': module, 'account_id': item['account_id'], 'user_name': item['user_name']})
    return found[:8]


def agent_account(module, directory=None, as_cloud=None, state=None):
    """ADR 0030: the practice-cloud account of an agent module, made once and kept across updates. Returns
    (the issued keys as `xoc-cloud account create --out` wrote them, this Core's cloud settings), or None when this
    Core has no practice cloud of its own. Called by the installer (root)."""
    directory, as_cloud, state = directory or LOCAL, as_cloud or _as_cloud, state or CLOUD_STATE
    local = settings(directory)
    if local is None:
        return None
    if not _MODULE.match(module):
        raise XocError('cloud_account_failed', 'The module identifier cannot name a practice-cloud account.')
    name = ('agent-' + module)[:63]
    issued = state / 'issued' / f'{name}.json'
    if not issued.is_file():
        made = as_cloud('account', 'create', name, '--out', str(issued))
        if made.returncode:
            raise XocError('cloud_account_failed', f'The practice-cloud account of {module} could not be made: ' + (made.stderr or made.stdout).strip()[-300:])
    try:
        keys = json.loads(issued.read_text())
        account = {'account_id': keys['account_id'], 'user_name': keys.get('user_name', 'admin')}
    except (OSError, ValueError, KeyError, TypeError) as exc:
        raise XocError('cloud_account_failed', f'The practice-cloud account file of {module} cannot be read.') from exc
    if not _ACCOUNT.match(str(account['account_id'])) or not _USER.match(str(account['user_name'])):
        raise XocError('cloud_account_failed', 'The practice cloud returned an account this Core cannot use.')
    try:
        known = json.loads((directory / 'agents.json').read_text())
        known = known if isinstance(known, dict) else {}
    except (OSError, ValueError):
        known = {}
    if known.get(module) != account:
        known[module] = account
        temporary = directory / '.agents.json.tmp'
        temporary.write_text(json.dumps(known, indent=2, sort_keys=True) + '\n')
        os.chmod(temporary, 0o644)
        temporary.replace(directory / 'agents.json')
    return keys, local


def fetch_inventory(local, account_id, directory=None, call=_call):
    """ADR 0030: one account's resources (`xoc.cloud-inventory/0.1.0`) for the Core's practice-cloud page."""
    if not _ACCOUNT.match(str(account_id)):
        raise XocError('cloud_feed_invalid', 'Not an account ID.')
    return call(local, f'/_xoc/accounts/{account_id}/inventory', directory or LOCAL, timeout=5, limit=INVENTORY_LIMIT)


def _cloud_env():
    """The cloud's own settings file, as the environment its command line expects."""
    values = {}
    try:
        for line in Path('/etc/xocrange-cloud/cloud.env').read_text().splitlines():
            key, found, value = line.partition('=')
            if found and re.fullmatch(r'XOC_CLOUD_[A-Z0-9_]+', key.strip()):
                values[key.strip()] = value.strip()
    except OSError:
        pass
    return values


def reach(local, directory=None):
    """What the learner's PC needs to reach this cloud: a hosts line for its name, the route to the public addresses of
    its instances, and the certificate of its practice CA (public values, shown on the Core's page)."""
    directory = directory or LOCAL
    name = local['endpoint_url'].split('//')[1].split(':')[0]
    address = local.get('address') if isinstance(local.get('address'), str) else None
    try:
        authority = (directory / 'ca.crt').read_text()
        authority = authority if len(authority) <= 4000 and re.fullmatch(
            r'-----BEGIN CERTIFICATE-----\n[A-Za-z0-9+/=\n]+-----END CERTIFICATE-----\n?', authority) else None
    except OSError:
        authority = None
    return {'hosts_line': f'{address} {name}' if address else None,
            'route': f"{local.get('public_range', PUBLIC_RANGE)} via {address}" if address else None, 'ca_certificate': authority}


def status(directory=None):
    directory = directory or LOCAL
    if os.geteuid() != 0 and not os.access(directory.parent, os.X_OK):
        raise XocError('root_required', 'The state of the practice cloud is read with sudo.')      # /etc/xocrange is root's
    local = settings(directory)
    if local is None:
        return {'status': 'not-installed'}
    try:
        reply = fetch_access(local, directory)
        state = 'ready' if reply['linked'] else 'account-missing'
    except XocError as exc:
        state = 'offline' if exc.code == 'cloud_unreachable' else exc.code
    how = reach(local, directory)
    return {'status': state, 'endpoint_url': local['endpoint_url'], 'console_url': local['console_url'], 'account_id': local['account_id'],
            'user_name': local['user_name'], 'ca_certificate': str(directory / 'ca.crt'), 'hosts_line': how['hosts_line'], 'route': how['route'],
            'credentials': 'sudo xoc cloud credentials'}


def credentials(directory=None):
    """The learner's access key and console password, for the operator of this machine (root)."""
    directory = directory or LOCAL
    if os.geteuid() != 0:
        raise XocError('root_required', 'Practice-cloud credentials require sudo.')
    local = settings(directory)
    if local is None:
        raise XocError('cloud_not_installed', 'This Core has no practice cloud of its own.')
    try:
        keys = json.loads(Path(local['credentials_file']).read_text())
    except (OSError, ValueError, KeyError, TypeError) as exc:
        raise XocError('cloud_credentials', 'The learner account file of the practice cloud cannot be read.') from exc
    wanted = ('account_id', 'user_name', 'access_key_id', 'secret_access_key', 'console_password')
    return {'endpoint_url': local['endpoint_url'], 'console_url': local['console_url'],
            **{name: keys[name] for name in wanted if name in keys}, 'ca_certificate': str(directory / 'ca.crt')}
