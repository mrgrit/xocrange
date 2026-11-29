"""Rename device logs, reopen writers, and retain unread generations for SIEM."""
import base64
import json
import os
from pathlib import Path
import re
import shutil
import signal
import sqlite3
import time
from . import operations as ops

LIMIT = 32*1024**2
MAX_AGE = 86400
SOURCES = {'fw-logs':('events.log',), 'ips-logs':('eve.json',),
           'web-logs':('access.log','error.log','modsec_audit.json')}


def history(path):
    path = Path(path)
    return sorted((p for p in path.parent.glob(path.name+'.xoc-*')
                   if re.fullmatch(re.escape(path.name)+r'\.xoc-\d{20}', p.name) and p.is_file() and not p.is_symlink()),
                  key=lambda p:p.stat().st_mtime_ns)


def open_inodes():
    opened = set()
    for process in Path('/proc').glob('[0-9]*'):
        try:
            for fd in (process/'fd').iterdir():
                try:
                    info = fd.stat(); opened.add((info.st_dev, info.st_ino))
                except OSError:
                    pass
        except OSError:
            pass
    return opened


def removable(path, states, opened, *, now=None, siem=True):
    info = path.stat()
    if (now or time.time())-info.st_mtime < MAX_AGE or (info.st_dev,info.st_ino) in opened:
        return False
    if not siem:
        return True
    suffix = f':{info.st_dev}:{info.st_ino}'
    candidates = [v for n,v in states.items() if n.endswith(suffix) and not v.get('buffer') and v.get('offset',0) >= info.st_size]
    if not candidates:
        return False
    # Inode numbers are reused after deletion. A stale cursor of an earlier
    # generation must not mark a new, unread file as read: require the same
    # leading bytes the collector anchored when it read this file.
    with path.open('rb') as stream:
        head = stream.read(64)
    return any(head.startswith(base64.b64decode(v.get('anchor', ''))) and (v.get('anchor') or not info.st_size) for v in candidates)


AUDIT_RUN = Path('/run/audit')
# Resume only with the same free space the SIEM keeps for itself.
AUDIT_RESUME_FREE = 2*1024**3


def audit_resume_free():
    """The SIEM's reserve (siem.reserve_mib in the operator settings), so both follow one value."""
    from .settings import get, MiB
    return get('siem.reserve_mib') * MiB


def audit_state(run=AUDIT_RUN, max_age=180):
    """auditd's own state report if recent; None when unavailable or stale."""
    path = run/'auditd.state'
    try:
        if path.is_symlink() or time.time()-path.stat().st_mtime > max_age:
            return None
        return path.read_text(errors='replace')
    except OSError:
        return None


def audit_logging(run=AUDIT_RUN, log_directory=Path('/var/log/audit'), wait=3.0, proc=Path('/proc'), free=AUDIT_RESUME_FREE):
    """Resume auditd after its partition was full.

    Ubuntu's auditd.conf uses disk_full_action/admin_space_left_action=SUSPEND,
    and auditd never resumes by itself once space returns: the host audit
    source then stays silent for good. The host-owned configuration is not
    changed; auditd is asked for its state (SIGCONT, as `auditctl --signal
    state`) and told to resume (SIGUSR2, `--signal resume`) when space is back.
    Signals instead of auditctl keep this minute job from spawning processes
    that Sysmon would record.
    """
    try:
        pid = int((run/'auditd.pid').read_text().strip())
        if (proc/str(pid)/'comm').read_text().strip() != 'auditd':
            return 'inactive'
        state = run/'auditd.state'
        before = state.stat().st_mtime_ns if state.exists() else 0
        os.kill(pid, signal.SIGCONT)
        deadline = time.monotonic()+wait
        while (state.stat().st_mtime_ns if state.exists() else 0) == before:
            if time.monotonic() >= deadline:
                return 'unknown'
            time.sleep(0.05)
        if 'logging suspended = yes' not in state.read_text(errors='replace'):
            return 'writing'
        if shutil.disk_usage(log_directory).free < free:
            return 'suspended'
        os.kill(pid, signal.SIGUSR2)
        return 'resumed'
    except (OSError, ValueError):
        return 'unknown'


def maintain():
    state = ops.installed(); selected = set(state['selected'])
    volumes = ops.volume_paths(); states = {}
    database = ops.STATE/'siem/events.sqlite3'
    if 'siem' in selected and database.exists():
        with sqlite3.connect('file:'+str(database)+'?mode=ro',uri=True) as db:
            states = {name:json.loads(value) for name,value in db.execute('SELECT name,value FROM cursors')}
    opened = open_inodes(); rotated = []; removed = []
    for volume, names in SOURCES.items():
        if volume not in volumes:
            continue
        for name in names:
            path = volumes[volume]/name
            if path.is_symlink():
                continue
            if path.exists() and path.stat().st_size >= LIMIT:
                target = path.with_name(path.name+'.xoc-'+str(time.time_ns()).zfill(20))
                path.rename(target); rotated.append((volume,name))
            for old in history(path):
                if removable(old, states, opened, siem='siem' in selected):
                    old.unlink(); removed.append(old.name)
    affected = {v for v,_ in rotated}
    if 'ips-logs' in affected:
        ops.command(['docker','--context','default','kill','--signal','HUP',ops.PROJECT+'-ips-1'])
    if 'web-logs' in affected:
        ops.command(['docker','--context','default','exec','--user','33:33',ops.PROJECT+'-web-1','apache2ctl','graceful'])
    return {'rotated':[n for _,n in rotated],'removed':len(removed),'unread_generations_preserved':True,
            'auditd':audit_logging(free=audit_resume_free())}
