"""Control names and sub-screen addresses (ADR 0023): every Core screen names its controls for tools that operate it."""
from pathlib import Path
import re

from test_platform_security import application, app  # noqa: F401  (fixtures)

CONTROL = Path(__file__).resolve().parents[1]/'components/platform/control'


def test_the_naming_script_is_served_recorded_and_loaded_before_the_screens(app):
    response = app.get('/core/assets/acts.js')
    assert response.status_code == 200 and response.content == (CONTROL/'acts.js').read_bytes()
    page = app.get('/core/').content.decode()
    assert page.index('/core/assets/acts.js') < page.index('/core/assets/places.js') < page.index('/core/assets/app.js')
    assert '- control/acts.js' in (CONTROL.parent/'component.yaml').read_text()


def test_names_come_from_fixed_attributes_and_a_person_approves_what_is_hard_to_reverse():
    text = (CONTROL/'acts.js').read_text()
    assert not re.search(r'\bfetch\(|XMLHttpRequest|WebSocket|EventSource|sendBeacon', text)     # names only; it calls nothing
    rule = re.compile(re.search(r'const IRREVERSIBLE=/(.*)/;', text).group(1))                  # the same pattern reads alike in Python
    for name in ('review.apply', 'fw.delete.7', 'waf.rollback', 'access.permission.fw', 'password-form.field.password', 'ui.logout'):
        assert rule.search(name), name
    for name in ('dc.zoom.reset', 'dc.floor.2F', 'fw.edit.7', 'fw.new', 'place.terminal-attacker', 'editor.validate-button', 'review-diff'):
        assert not rule.search(name), name                                                        # moving around and drafting are not changes


def test_screens_keep_their_sub_screen_address():
    app_js, dc = (CONTROL/'app.js').read_text(), (CONTROL/'datacenter.js').read_text()
    assert 'function openSub()' in app_js and "'/'+(row?encodeURIComponent(row.id):'new')" in app_js
    assert "addEventListener('close'" in app_js                                                    # closing the dialog drops its part of the address
    assert 'function where()' in dc and 'async function follow(want)' in dc and 'history.replaceState' in dc


def test_the_live_screens_are_served_recorded_and_read_only_this_core(app):
    # ADR 0024: the dark operations look, the "now" strip and the live path stage.
    manifest = (CONTROL.parent/'component.yaml').read_text()
    page = app.get('/core/').content.decode()
    for name in ('live.js', 'noc-stage.js', 'ops.css'):
        response = app.get('/core/assets/' + name)
        assert response.status_code == 200 and response.content == (CONTROL/name).read_bytes(), name
        assert '- control/' + name in manifest and '/core/assets/' + name in page, name
    live, stage = (CONTROL/'live.js').read_text(), (CONTROL/'noc-stage.js').read_text()
    assert re.findall(r"fetch\('([^']*)'", live) == ['/core/api/audit']                    # reads the audit list, nothing else
    assert 'fetch(' not in stage and 'XMLHttpRequest' not in live + stage and 'http' not in stage.replace('https', '')
    assert page.index('/core/assets/ops.css') > page.index('/core/assets/brand.css')         # the theme comes last


def test_a_work_pane_holds_the_whole_first_screen_and_keeps_what_it_opens():
    # ADR 0022 revision 2026-12-17: one worker per pane (Joint Force: one agent per pane).
    text = (CONTROL/'places.js').read_text()
    assert "src=\"/core/#datacenter\" data-in-place=\"\"" in text                     # the first screen, not one function
    assert "hasAttribute('data-in-place')" in text
    assert "if(own&&place.kind!=='desktop'){location.href=address(place);return;}" in text
    assert text.index('if(own&&') < text.index('window.parent.Places.open(place)')        # before handing it to the outer screen
    assert 'function oldest(){return (panes.find(p=>!p.work)||panes[0]).id;}' in text      # screen panes give way first
    assert text.count('close(oldest())') == 2 and 'close(panes[0].id)' not in text
    assert 'open,close,work,' in text
