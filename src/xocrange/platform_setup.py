"""Provision the common gateway and private management volumes without SIEM."""
import hashlib
import json
import os
import re
from pathlib import Path
import secrets
import subprocess
import uuid
from .registry import build_registry
from .ui_setup import STATE as TLS_STATE, certificate, ensure_ca, host_rule, ingress_config, ingress_names, owned_volume, private_json, public_host, write
from .errors import XocError

STATE = Path('/var/lib/xocrange/platform')


def prepare(engine, project, root, selected, host=None, state=STATE, tls=TLS_STATE, planned=None):
    if os.geteuid() != 0:
        raise XocError('root_required', 'Platform provisioning requires the installer.')
    for directory in (state, tls):
        if any(p.is_symlink() for p in (directory, *directory.parents)):
            raise XocError('unsafe_config', 'Private platform paths cannot traverse symlinks.')
        directory.mkdir(parents=True, exist_ok=True, mode=0o700)
        if directory.stat().st_mode & 0o077:
            raise XocError('unsafe_config', 'Platform state must be private.')
    path = state/'credentials.json'
    config = private_json(path) if path.exists() else {'secret_key': secrets.token_urlsafe(64), 'bootstrap_password': secrets.token_urlsafe(32)}
    previous = private_json(tls/'credentials.json').get('public_host') if (tls/'credentials.json').exists() else None
    host = public_host(host or config.get('public_host') or previous or json.loads(subprocess.check_output(['ip','-j','-4','route','get','1.1.1.1'],text=True))[0]['prefsrc'])
    config.update(public_host=host, siem_available='siem-ui' in selected, consoles=[d for d in ('fw','ips','waf') if 'console-'+d in selected])
    installer_user = os.environ.get('SUDO_USER', '')
    if installer_user != 'root' and re.fullmatch(r'[a-z_][a-z0-9_-]{0,31}', installer_user):
        config.setdefault('ssh_username', installer_user)
    config.setdefault('ssh_username', None)
    config.setdefault('installation_id', str(uuid.uuid4()))
    write(path, json.dumps(config))
    ensure_ca(tls, host)
    from .entitlements import learner_domain
    domain = learner_domain(root)
    certificate('web', ingress_names(host, domain), tls)
    def volume(name, uid, gid=None, mode=0o700):
        base = owned_volume(engine, project, name)
        os.chown(base, uid, uid if gid is None else gid); base.chmod(mode)
        return base
    config_volume = volume('platform-config', 65532)
    from .entitlements import sync_platform
    sync_platform(config_volume)
    platform_config = {k:config[k] for k in ('secret_key','bootstrap_password','public_host','siem_available','consoles','ssh_username')}
    # The lab page (실습 환경) shows where to practise: target names and, when the office PC
    # or the attack terminal is selected, the lab account. The account is for the lab only.
    from .office_setup import USERNAME
    lab = {'domain': domain, 'targets': sorted({t['id'] for t in (planned or {}).get('registry', {}).get('targets', [])
                                                if not str(t.get('component_id', '')).startswith('fixture-')})}
    if {'office-pc', 'attacker'} & set(selected):
        config.setdefault('office_username', USERNAME)
        config.setdefault('office_password', secrets.token_urlsafe(12))
        write(path, json.dumps(config))
        lab.update(username=config['office_username'], password=config['office_password'])
    platform_config['lab'] = lab
    # The browser terminal (ADR 0016): the platform signs tickets with a key it shares with the terminal service,
    # for the lab endpoints that are installed. The terminal reaches them as SSH from outside does.
    endpoints = {name: address for name, address in (('attacker', ('10.20.30.202', 22)), ('office-pc', ('10.20.30.1', 2222))) if name in selected}
    if 'web-terminal' in selected and endpoints:
        config.setdefault('terminal_key', secrets.token_hex(32))
        write(path, json.dumps(config))
        # ADR 0020: the same terminal may open this machine itself. No account is stored for it: the person types the
        # machine's own account and password. The address is this machine's side of the lab's external network.
        # ADR 0021: with the office network, the terminal also passes on the Windows practice PC's screen (optional install,
        # `xoc windows install`); the firewall forwards only the terminal's own address to it.
        platform_config['terminal'] = {'key': config['terminal_key'], 'targets': sorted(endpoints), 'host': True,
                                       'consoles': ['windows'] if 'office-pc' in endpoints else []}
    from .settings import platform_limits
    platform_config['limits'] = platform_limits()
    # Which release file this installation runs (the installer keeps its RELEASE.json); None when it was
    # installed from a source checkout. Shown at the foot of the page so two machines can be compared.
    try:
        platform_config['release'] = str(json.loads((root/'RELEASE.json').read_text())['name'])[:64]
    except (OSError, ValueError, KeyError, TypeError):
        platform_config['release'] = None
    # ADR 0028: a module's own Core account. The password stays in this machine's private state; the platform
    # gets it to create or reset the account at start, the module gets it in a volume only it mounts.
    accounts = module_accounts(planned)
    if accounts:
        stored = config.setdefault('module_accounts', {})
        for item in accounts:
            stored.setdefault(item['module'], secrets.token_urlsafe(32))
        write(path, json.dumps(config))
        ca = (tls/'ca.pem').read_bytes()
        for item in accounts:
            base = volume(item['volume'], item['uid'], item['gid'], 0o500)
            write(base/'account.json', json.dumps({'username': item['username'], 'password': stored[item['module']],
                                                   'url': 'https://' + host, 'role': item['role']}), item['uid'], 0o400)
            write(base/'ca.pem', ca, item['uid'], 0o444)
    # ADR 0030: a module's own practice-cloud account, when this Core runs a practice cloud. The keys go into the
    # module's volume only; the platform sees the account ID through the host observer, never the keys.
    clouds = module_cloud_accounts(planned)
    if clouds:
        from . import cloud_local
        for item in clouds:
            base = volume(item['volume'], item['uid'], item['gid'], 0o500)
            issued = cloud_local.agent_account(item['module'])
            for old in ('account.json', 'ca.crt', 'endpoint.json'):
                (base/old).unlink(missing_ok=True)
            if issued is None:
                continue                            # no practice cloud on this machine: the module goes without
            keys, local = issued
            wanted = ('account_id', 'user_name', 'access_key_id', 'secret_access_key')
            write(base/'account.json', json.dumps({k: keys[k] for k in wanted if k in keys}), item['uid'], 0o400)
            address = local.get('address') or host
            write(base/'endpoint.json', json.dumps({'endpoint_url': f"https://{address}:{cloud_local.TLS_PORT}",
                                                    'console_url': local['console_url']}), item['uid'], 0o444)
            authority = cloud_local.LOCAL/'ca.crt'
            if authority.is_file():
                write(base/'ca.crt', authority.read_bytes(), item['uid'], 0o444)
    platform_config['module_accounts'] = [{'module': i['module'], 'username': i['username'], 'role': i['role'],
                                           'password': config['module_accounts'][i['module']]} for i in accounts]
    write(config_volume/'config.json', json.dumps(platform_config), 65532)
    if planned is not None:
        write(config_volume/'registry.json', json.dumps(build_registry(planned, config['installation_id'])), 65532)
        # ADR 0025: module screen layers, copied from the hashed release tree; the platform checks the hash again.
        layers = config_volume/'layers'
        layers.mkdir(mode=0o700, exist_ok=True)
        os.chown(layers, 65532, 65532)
        wanted = set()
        for layer in planned['registry'].get('layers', []):
            data = (root/layer['source']).read_bytes()
            if hashlib.sha256(data).hexdigest() != layer['sha256']:
                raise XocError('screen_layer', 'A module screen layer changed after planning.')
            write(layers/(layer['component_id'] + '.js'), data, 65532)
            wanted.add(layer['component_id'] + '.js')
        for old in layers.iterdir():
            if old.name not in wanted:
                old.unlink()
    volume('platform-observation', 0, 33, 0o750)
    if 'academy-reader' in selected:
        from .content import bundle
        write(config_volume/'bundle.json', json.dumps(bundle(root)), 65532)
        (config_volume/'catalog').mkdir(mode=0o700, exist_ok=True)
        os.chown(config_volume/'catalog', 65532, 65532)
        write(config_volume/'catalog/academy.json', (root/'contents/catalog/academy.json').read_bytes(), 65532)
        from .academy_content import catalog
        import shutil
        import tempfile
        _, files = catalog(root)
        staged = Path(tempfile.mkdtemp(prefix='.academy-',dir=config_volume))
        try:
            for file in files:
                destination = staged/file.relative_to(root/'contents/academy')
                destination.parent.mkdir(parents=True,exist_ok=True)
                shutil.copyfile(file,destination)
            for item in [staged,*staged.rglob('*')]:
                os.chown(item,65532,65532);item.chmod(0o700 if item.is_dir() else 0o600)
            target = config_volume/'academy'
            if target.exists(): shutil.rmtree(target)
            staged.rename(target)
        finally:
            if staged.exists(): shutil.rmtree(staged)
    else:
        (config_volume/'bundle.json').unlink(missing_ok=True)
        (config_volume/'catalog/academy.json').unlink(missing_ok=True)
        import shutil
        shutil.rmtree(config_volume/'academy',ignore_errors=True)
    volume('platform-data', 65532)
    volume('platform-socket', 65532, 33, 0o770)
    for device in ('fw','ips','waf'):
        volume('console-'+device+'-state', 33 if device=='waf' else 0)
        if 'console-'+device in selected:
            volume('console-'+device+'-socket', 33 if device=='waf' else 0, 33, 0o770)
    services = (planned or {}).get('compose', {}).get('services', {})
    writers = [v for v in services.values() if 'facility-state:/run/xoc-facility' in v.get('volumes', [])]
    if writers:
        # ADR 0014: the module writes its state, the platform only reads it; the platform writes
        # requests, the module only reads them. Each side owns the directory it writes.
        uid, gid = (int(x) for x in str(writers[0]['user']).split(':'))
        volume('facility-state', uid, gid, 0o755)
        requests = volume('facility-requests', 65532, 65532, 0o755)
        # Docker copies an image directory's owner onto a volume that is empty at first mount.
        # A module image that carries this path must not be able to take the directory that way.
        write(requests/'.core', b'', 0, 0o444)
    writers = [v for v in services.values() if 'note-drafts:/run/xoc-note-drafts' in v.get('volumes', [])]
    if writers:
        # ADR 0017: the same two-directory channel for lab note drafts. The module owns the drafts,
        # the platform owns the requests. Only these two containers mount the volumes.
        uid, gid = (int(x) for x in str(writers[0]['user']).split(':'))
        volume('note-drafts', uid, gid, 0o755)
        requests = volume('note-requests', 65532, 65532, 0o755)
        write(requests/'.core', b'', 0, 0o444)
    writers = [v for v in services.values() if 'agent-office-state:/run/xoc-agent-office' in v.get('volumes', [])]
    if writers:
        # ADR 0027: the same two-directory channel for agent definitions and skills.
        uid, gid = (int(x) for x in str(writers[0]['user']).split(':'))
        volume('agent-office-state', uid, gid, 0o755)
        requests = volume('agent-office-requests', 65532, 65532, 0o755)
        write(requests/'.core', b'', 0, 0o444)
    if 'office-pc' in selected:
        from .office_setup import account
        account(volume('office-config', 0), config)
        write(path, json.dumps(config))
    if 'attacker' in selected:
        from .office_setup import account, lab_hosts
        terminal = volume('attacker-config', 0)
        account(terminal, config)       # the same lab account as the office PC
        write(terminal/'hosts', lab_hosts(planned, domain))
        write(path, json.dumps(config))
    if 'web-terminal' in selected:
        terminal = volume('terminal-config', 65532)
        write(terminal/'config.json', json.dumps({'username': config.get('office_username', 'student'),
                                                  'targets': {**{name: {'host': address[0], 'port': address[1]} for name, address in endpoints.items()},
                                                              **({'host': {'host': '10.20.30.254', 'port': 22, 'login': 'ask'}} if endpoints else {})},
                                                  'consoles': {'windows': {'host': '10.20.30.1', 'port': 8006}} if 'office-pc' in endpoints else {}}), 65532)
        write(terminal/'ticket.key', config.get('terminal_key', secrets.token_hex(32)) + '\n', 65532)
        write(terminal/'password', config.get('office_password', '') + '\n', 65532)
        volume('terminal-data', 65532)
    ingress = volume('ingress-config', 65532)
    write(ingress/'haproxy.cfg', ingress_config(host, terminal='web-terminal' in selected), 65532)
    write(ingress/'ingress.pem', (tls/'web.pem').read_bytes()+(tls/'web-key.pem').read_bytes(), 65532)
    web = volume('web-tls', 33)
    for name, value in {'ca.pem':(tls/'ca.pem').read_bytes(), 'host-rule.conf':host_rule(host),
                        'learner-domains.json':json.dumps([domain] if domain else []),
                        'logo.png':(root/'assets/branding/xoc-range-logo.png').read_bytes()}.items():
        write(web/name, value, 33)
    write(Path('/etc/xocrange/ca.crt'), (tls/'ca.pem').read_bytes(), mode=0o644)
    return {'url':'https://'+host+'/core/', 'bootstrap_credentials':str(path)}


def module_cloud_accounts(planned):
    """ADR 0030: [{module, volume, uid, gid}] from the planned services that mount a practice-cloud account."""
    found = {}
    for service in ((planned or {}).get('compose', {}).get('services', {})).values():
        for mount in service.get('volumes', []):
            match = re.fullmatch(r'cloud-account-([a-z][a-z0-9-]{0,63}):/run/xoc-cloud-account:ro', str(mount))
            if not match:
                continue
            uid, gid = (int(x) for x in str(service.get('user', '65532:65532')).split(':'))
            item = {'module': match.group(1), 'volume': match.group(0).split(':')[0], 'uid': uid, 'gid': gid}
            if found.setdefault(item['module'], item)['uid'] != uid:
                raise XocError('unsafe_config', 'The services of one module must run as one user to share its cloud account.')
    return sorted(found.values(), key=lambda i: i['module'])


def module_accounts(planned):
    """ADR 0028: [{module, role, username, volume, uid, gid}] from the planned services that mount a Core account."""
    found = {}
    for service in ((planned or {}).get('compose', {}).get('services', {})).values():
        for mount in service.get('volumes', []):
            match = re.fullmatch(r'core-account-([a-z][a-z0-9-]{0,63})-(viewer|operator):/run/xoc-core-account:ro', str(mount))
            if not match:
                continue
            uid, gid = (int(x) for x in str(service.get('user', '65532:65532')).split(':'))
            item = {'module': match.group(1), 'role': match.group(2), 'username': ('agent-' + match.group(1))[:32],
                    'volume': match.group(0).split(':')[0], 'uid': uid, 'gid': gid}
            if found.setdefault(item['module'], item)['uid'] != uid:
                raise XocError('unsafe_config', 'The services of one module must run as one user to share its Core account.')
    return sorted(found.values(), key=lambda i: i['module'])
