"""One authorization gate for every device API, including future K08 handlers."""
from datetime import timedelta
from functools import wraps
from django.http import JsonResponse
from django.utils import timezone
from .models import Audit, DevicePolicy, Profile

ANONYMOUS_DENIAL_EVERY = 60    # seconds between audit rows for requests refused for want of a sign-in
ROLES = {'viewer': {'devices.read'}, 'operator': {'devices.read', 'devices.preview'},
         'admin': {'devices.read', 'devices.preview', 'devices.policy', 'users.manage', 'audit.read', 'facility.instruct'}}
# facility.instruct: 강사 도구(시설 장애 넣기·되돌리기). 학생 계정은 운영자, 강사는 관리자 역할로 운영한다.
for permissions in ROLES.values():
    permissions.update({'registry.read', 'content.read'})


def audit(request, action, outcome, target='', before=None, after=None):
    # Callers supply fixed identifiers and an allowlisted state diff, never input bodies.
    Audit.objects.create(actor=request.user.username if request.user.is_authenticated else 'anonymous',
                         action=action, target=target, outcome=outcome, before=before or {}, after=after or {},
                         request_id=request.request_id)


def protected(permission=None):
    def decorate(function):
        @wraps(function)
        def wrapped(request, *args, **kwargs):
            if not request.user.is_authenticated:
                # One row a minute at most. A page left open after its session ended asks every few seconds, and
                # anyone on the network can ask without signing in: a row each time buried the real records
                # (a class machine wrote 970 of its 1,006 rows this way in 80 minutes, 2026-12-05).
                since = timezone.now() - timedelta(seconds=ANONYMOUS_DENIAL_EVERY)
                if not Audit.objects.filter(action='access', outcome='denied', actor='anonymous', at__gte=since).exists():
                    audit(request, 'access', 'denied')
                return JsonResponse({'error': 'authentication_required'}, status=401)
            profile = getattr(request.user, 'profile', None)
            if not profile or request.session.get('generation') != profile.generation:
                request.session.flush()
                return JsonResponse({'error': 'session_revoked'}, status=401)
            if permission and (profile.must_change_password or permission not in ROLES.get(profile.role, set())):
                audit(request, 'authorization', 'denied')
                return JsonResponse({'error': 'permission_denied'}, status=403)
            return function(request, *args, **kwargs)
        return wrapped
    return decorate


def device_permission(request, device, *, write=False, preview=False):
    """K08 must call this inside its serialized, audited apply transaction."""
    if device not in ('fw', 'ips', 'waf') or not request.user.is_authenticated:
        return False
    profile = Profile.objects.select_related('user').filter(user=request.user).first()
    if not profile or not profile.user.is_active or profile.must_change_password or request.session.get('generation') != profile.generation:
        return False
    role = profile.role
    if preview:
        return 'devices.preview' in ROLES.get(role, set())
    if not write:
        return 'devices.read' in ROLES.get(role, set())
    return role in ('admin', 'operator') and DevicePolicy.objects.get(device=device).write_enabled
