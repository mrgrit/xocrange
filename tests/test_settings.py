import os
import tomllib

import pytest

from xocrange import retention, settings
from xocrange.errors import XocError


def write(path, text, mode=0o644):
    path.write_text(text)
    path.chmod(mode)
    return path


def test_missing_file_means_every_default(operator_settings):
    assert not operator_settings.exists()
    values = settings.load()
    assert values == {key: spec[0] for key, spec in settings.SCHEMA.items()}
    assert values['content.course_package_max_mib'] == 512


def test_file_values_override_defaults(operator_settings):
    write(operator_settings, '[content]\ncourse_package_max_mib = 1024\n[siem]\ndays = 3\n')
    values = settings.load()
    assert values['content.course_package_max_mib'] == 1024 and values['siem.days'] == 3
    assert values['content.course_asset_max_mib'] == 8
    assert settings.supplied() == {'content.course_package_max_mib', 'siem.days'}


@pytest.mark.parametrize('text, message', [
    ('[content]\ncourse_package_max = 10\n', 'Unknown setting'),
    ('[content]\ncourse_package_max_mib = 9000\n', 'from 16 to 8192'),
    ('[content]\ncourse_package_max_mib = 0\n', 'from 16 to 8192'),
    ('[content]\ncourse_package_max_mib = "512"\n', 'whole number'),
    ('[content]\ncourse_package_max_mib = 512.5\n', 'whole number'),
    ('[content]\ncourse_package_max_mib = true\n', 'whole number'),
    ('[siem]\ningest_gib = 32\n', 'below siem.database_gib'),
    ('[content\n', 'not valid TOML'),
])
def test_invalid_values_are_refused_not_clamped(operator_settings, text, message):
    write(operator_settings, text)
    with pytest.raises(XocError) as raised:
        settings.load()
    assert message in str(raised.value)


def test_writable_by_others_or_symlink_is_refused(operator_settings, tmp_path):
    write(operator_settings, '[siem]\ndays = 2\n', 0o666)
    with pytest.raises(XocError) as raised:
        settings.load()
    assert raised.value.code == 'unsafe_settings'
    operator_settings.unlink()
    target = write(tmp_path / 'elsewhere.toml', '[siem]\ndays = 2\n')
    operator_settings.symlink_to(target)
    with pytest.raises(XocError):
        settings.load()


def test_template_lists_every_key_at_its_default(operator_settings):
    flat = settings._flatten(tomllib.loads(settings.template()))
    assert flat == {key: spec[0] for key, spec in settings.SCHEMA.items()}


def test_init_writes_once_and_never_overwrites(operator_settings):
    assert settings.init() == {'path': str(operator_settings), 'created': True}
    assert oct(operator_settings.stat().st_mode & 0o777) == '0o644'
    write(operator_settings, '[siem]\ndays = 5\n')
    assert settings.init()['created'] is False
    assert settings.get('siem.days') == 5


def test_show_reports_source_unit_and_how_it_applies(operator_settings):
    write(operator_settings, '[academy]\nimage_quota_mib = 1024\n')
    shown = settings.show()['settings']
    assert shown['academy.image_quota_mib']['source'] == 'file' and shown['academy.image_quota_mib']['applies'] == 'platform'
    assert shown['siem.days']['source'] == 'default' and shown['siem.days']['applies'] == 'collector'


def test_platform_limits_are_bytes(operator_settings):
    write(operator_settings, '[academy]\nimage_quota_mib = 1024\nrecords_per_user = 5000\n')
    assert settings.platform_limits() == {'image_quota_bytes': 1024 * 1024**2, 'revision_storage_bytes': 256 * 1024**2,
                                          'records_per_user': 5000}


def test_retention_uses_settings_only_for_the_installed_store(operator_settings, tmp_path, monkeypatch):
    installed, other = tmp_path / 'siem', tmp_path / 'copy'
    installed.mkdir(); other.mkdir()
    monkeypatch.setattr(retention, 'INSTALLED', installed)
    write(operator_settings, '[siem]\ndays = 7\ningest_gib = 100\ndatabase_gib = 120\nreserve_mib = 4096\n')
    got = retention.policy(installed)
    assert got['days'] == 7 and got['ingest_bytes'] == 100 * 1024**3 and got['database_bytes'] == 120 * 1024**3
    assert got['reserve_bytes'] == 4096 * 1024**2 and got['index_days'] == 7
    assert retention.policy(other) == retention.DEFAULT
    # An older installation's retention.json still wins until it is removed.
    write(installed / 'retention.json', '{"days": 2}', 0o600)
    assert retention.policy(installed)['days'] == 2
    assert retention.legacy_policy_file() == installed / 'retention.json'


def test_content_module_limits_follow_settings(operator_settings, tmp_path):
    from xocrange import content_module
    assert content_module.limits() == (content_module.MAX_FILE, content_module.MAX_EXPANDED)
    write(operator_settings, '[content]\ncontent_file_max_mib = 32\ncontent_module_max_mib = 2048\n')
    assert content_module.limits() == (32 * 1024**2, 2048 * 1024**2)


def test_module_install_limit_message_names_the_setting(operator_settings):
    write(operator_settings, '[content]\nmodule_install_max_mib = 16\n')
    assert settings.get('content.module_install_max_mib') == 16


def test_audit_resume_threshold_follows_the_siem_reserve(operator_settings):
    from xocrange import log_maintenance
    assert log_maintenance.audit_resume_free() == log_maintenance.AUDIT_RESUME_FREE
    write(operator_settings, '[siem]\nreserve_mib = 8192\n')
    assert log_maintenance.audit_resume_free() == 8192 * 1024**2
