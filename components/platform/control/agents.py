"""ADR 0028: a module's own agent account on this Core.

The installer decides which modules have an account and with which role; the platform creates the account or puts
it back to that state at every start. An administrator may switch an agent account off (and on again), not change its
role or password. When the module is removed, its account no longer signs in.
"""
from django.contrib.auth.models import User
from django.db import transaction

from .models import Profile


def sync_module_accounts(accounts):
    """accounts: [{module, username, role, password}] from the platform configuration. Returns the names it skipped."""
    wanted = {a['username']: a for a in accounts if a.get('role') in ('viewer', 'operator')}
    skipped = []
    with transaction.atomic():
        for name, item in wanted.items():
            user = User.objects.filter(username=name).first()
            if user is not None and not Profile.objects.filter(user=user, agent_module=item['module']).exists():
                skipped.append(name)                 # a person already has that name: never take it over
                continue
            if user is None:
                user = User.objects.create_user(name)
            profile, _ = Profile.objects.get_or_create(user=user, defaults={'role': item['role']})
            if not user.check_password(item['password']):
                user.set_password(item['password'])
                user.save()
            if (profile.role, profile.agent_module, profile.must_change_password) != (item['role'], item['module'], False):
                profile.role, profile.agent_module, profile.must_change_password = item['role'], item['module'], False
                profile.generation += 1
                profile.save()
        for profile in Profile.objects.exclude(agent_module='').exclude(user__username__in=list(wanted)).select_related('user'):
            if profile.user.is_active:
                profile.user.is_active = False
                profile.user.save()
                profile.generation += 1
                profile.save()
    return skipped
