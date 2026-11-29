"""Operator settings: one file, /etc/xocrange/settings.toml, for the limits an operator may tune.

Every key has a default, a unit and a supported range. A missing file or a missing key means the default, so
Community works without the file. Unknown keys, wrong types and values outside the range are refused, never
clamped. Security boundaries (request-body caps, session and login limits, protocol frame sizes, contract
maximums) are not settings and stay in code.

`applies` says what has to happen before a changed value takes effect:
  immediate  read each time it is used
  collector  `systemctl restart xocrange-collector`
  platform   `xoc settings apply` (rewrites the platform configuration and restarts the platform container)
  install    read by the next installation or update
"""
import os
from pathlib import Path
import tomllib

from .errors import XocError

PATH = Path('/etc/xocrange/settings.toml')

MiB = 1024**2
GiB = 1024**3

# key: (default, minimum, maximum, unit, applies, description)
SCHEMA = {
    'content.course_package_max_mib': (512, 16, 8192, 'MiB', 'immediate', 'Largest course package (all files of one course).'),
    'content.course_asset_max_mib': (8, 1, 256, 'MiB', 'immediate', 'Largest single screenshot in a course package.'),
    'content.content_module_max_mib': (512, 16, 8192, 'MiB', 'immediate', 'Largest content module (expanded).'),
    'content.content_file_max_mib': (8, 1, 256, 'MiB', 'immediate', 'Largest single file in a content module.'),
    'content.module_install_max_mib': (512, 16, 8192, 'MiB', 'immediate', 'Largest module package source accepted by `xoc module add`.'),
    'siem.days': (1, 1, 90, 'days', 'collector', 'Days of collected evidence kept in the local store.'),
    'siem.archive_days': (2, 1, 90, 'days', 'collector', 'Days of rotated device and manager logs kept.'),
    'siem.index_days': (7, 1, 365, 'days', 'collector', 'Days kept in the search index (SIEM screen).'),
    'siem.ingest_gib': (24, 1, 1023, 'GiB', 'collector', 'Store size at which collection stops accepting new input.'),
    'siem.database_gib': (32, 2, 1024, 'GiB', 'collector', 'Hard size of the evidence database; at least ingest_gib + 1.'),
    'siem.reserve_mib': (2048, 256, 65536, 'MiB', 'collector', 'Free disk space kept in reserve; collection pauses below it.'),
    'academy.image_quota_mib': (512, 64, 16384, 'MiB', 'platform', 'Screenshot storage per user in practice notes.'),
    'academy.revision_storage_mib': (256, 64, 16384, 'MiB', 'platform', 'Saved revision history per user in practice notes.'),
    'academy.records_per_user': (2000, 100, 100000, 'records', 'platform', 'Practice notes and mission records per user.'),
    'install.siem_backlog_stall_minutes': (15, 5, 240, 'minutes', 'install', 'Acceptance gives up when the SIEM backlog stops shrinking this long.'),
    'install.siem_backlog_max_hours': (4, 1, 24, 'hours', 'install', 'Acceptance gives up when the SIEM backlog is not drained in this time.'),
}


def _flatten(table, prefix=''):
    out = {}
    for key, value in table.items():
        name = prefix + key
        if isinstance(value, dict):
            out.update(_flatten(value, name + '.'))
        else:
            out[name] = value
    return out


def _read(path):
    path = Path(path)
    if not path.exists() and not path.is_symlink():
        return {}
    info = path.lstat()
    if path.is_symlink() or not path.is_file():
        raise XocError('unsafe_settings', f'{path} must be a regular file.')
    if info.st_uid not in (0, os.geteuid()) or info.st_mode & 0o022:
        raise XocError('unsafe_settings', f'{path} must be owned by root and writable only by its owner.')
    try:
        return _flatten(tomllib.loads(path.read_text()))
    except (tomllib.TOMLDecodeError, UnicodeDecodeError) as exc:
        raise XocError('invalid_settings', f'{path} is not valid TOML: {exc}')


def load(path=None):
    """{key: value} for every key: the file's value where given, the default elsewhere."""
    path = path or PATH
    supplied = _read(path)
    unknown = sorted(set(supplied) - set(SCHEMA))
    if unknown:
        raise XocError('invalid_settings', f'Unknown setting(s) in {path}: {", ".join(unknown)}.')
    result = {}
    for key, (default, low, high, unit, _, _) in SCHEMA.items():
        value = supplied.get(key, default)
        if type(value) is not int or not low <= value <= high:
            raise XocError('invalid_settings', f'{key} must be a whole number of {unit} from {low} to {high}.')
        result[key] = value
    if result['siem.ingest_gib'] > result['siem.database_gib'] - 1:
        raise XocError('invalid_settings', 'siem.ingest_gib must be at least 1 GiB below siem.database_gib.')
    return result


def get(key, path=None):
    return load(path)[key]


def supplied(path=None):
    """Keys the file sets (validated)."""
    path = path or PATH
    load(path)
    return set(_read(path))


def show(path=None):
    path = path or PATH
    values, given = load(path), supplied(path)
    from .retention import legacy_policy_file
    legacy = legacy_policy_file()
    out = {'path': str(path), 'exists': Path(path).exists(), 'settings': {}}
    for key, (default, low, high, unit, applies, about) in SCHEMA.items():
        entry = {'value': values[key], 'default': default, 'unit': unit, 'range': [low, high], 'applies': applies,
                 'source': 'file' if key in given else 'default', 'about': about}
        if key.startswith('siem.') and legacy:
            entry['source'] = str(legacy)
            entry['note'] = 'retention.json exists and takes precedence for siem.* until it is removed.'
        out['settings'][key] = entry
    return out


def template():
    """The file the installer writes when none exists: every key, set to its default, with its range."""
    lines = ['# xOC Range operator settings. Edit a value, then see `applies` in `xoc settings show`:',
             '#   immediate: used from the next operation; collector: systemctl restart xocrange-collector;',
             '#   platform: xoc settings apply; install: used by the next installation or update.',
             '# Check the file with `xoc settings check`. Removing a line restores its default.', '']
    section = None
    for key, (default, low, high, unit, applies, about) in SCHEMA.items():
        group, name = key.split('.', 1)
        if group != section:
            lines += ([''] if section else []) + [f'[{group}]']
            section = group
        lines += [f'# {about} ({unit}, {low}-{high}; {applies})', f'{name} = {default}']
    return '\n'.join(lines) + '\n'


def init(path=None):
    """Write the template if the file does not exist; never overwrite an operator's file."""
    path = Path(path or PATH)
    if path.exists() or path.is_symlink():
        load(path)
        return {'path': str(path), 'created': False}
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(path.name + '.new')
    temporary.write_text(template())
    temporary.chmod(0o644)
    os.replace(temporary, path)
    return {'path': str(path), 'created': True}


def platform_limits(values=None):
    """The part of the settings the platform container reads (config.json `limits`)."""
    values = values or load()
    return {'image_quota_bytes': values['academy.image_quota_mib'] * MiB,
            'revision_storage_bytes': values['academy.revision_storage_mib'] * MiB,
            'records_per_user': values['academy.records_per_user']}


def apply():
    """Make `platform` and `collector` settings take effect on the installed appliance (root)."""
    import json
    import subprocess
    if os.geteuid() != 0:
        raise XocError('root_required', 'Applying settings requires root.')
    values = load()
    from .operations import installed, operation_lock
    from .lab import Docker, checked_plan
    from .ui_setup import owned_volume, write
    done = []
    with operation_lock():
        state = installed()
        release = Path(state['release'])
        directory, result = checked_plan(release, state['plan'], entitlement_action='read')
        project = result['compose']['name']
        engine = Docker(directory / 'compose.yaml', project)
        if 'platform' in result['lock']['selected']:
            path = owned_volume(engine, project, 'platform-config') / 'config.json'
            config = json.loads(path.read_text())
            if config.get('limits') != platform_limits(values):
                config['limits'] = platform_limits(values)
                write(path, json.dumps(config), 65532)
                engine.run(['restart', 'platform'], compose=True, timeout=180)
                done.append('platform restarted')
        if 'siem' in result['lock']['selected']:
            subprocess.run(['systemctl', 'restart', 'xocrange-collector.service'], check=True, timeout=180)
            done.append('collector restarted')
    return {'status': 'applied', 'actions': done, 'note': 'immediate and install settings need no action here.'}
