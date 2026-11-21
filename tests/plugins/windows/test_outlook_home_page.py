"""Tests for the outlook_home_page check: WebView folder URLs (T1137.004)."""

from __future__ import annotations

from pathlib import Path

import pytest
from pyrsistencesniper.core.models import AccessLevel, Finding
from pyrsistencesniper.plugins.windows.T1137.outlook_home_page import OutlookHomePage

from .conftest import make_node, make_plugin, make_user_profiles, setup_keys

_WEBVIEW_KEY = r"Software\Microsoft\Office\16.0\Outlook\WebView"
_URL = "http://evil.example.com/payload.html"


def _webview(**folders: dict[str, object]) -> object:
    """Build a WebView key holding one subkey per Outlook folder."""
    return make_node(
        name="WebView",
        children={
            folder: make_node(name=folder, values=values)
            for folder, values in folders.items()
        },
    )


def _scan(tmp_path: Path, keys: dict[str, object]) -> list[Finding]:
    """Run the check for one user over an NTUSER.DAT answering the given keys."""
    plugin = make_plugin(
        OutlookHomePage, tmp_path, user_profiles=make_user_profiles("alice")
    )
    setup_keys(plugin, keys)
    return plugin.run()


def test_folder_url_is_reported_for_the_mailbox_owner(tmp_path: Path) -> None:
    """A WebView URL runs in the mailbox owner's context, so it is USER access."""
    (finding,) = _scan(tmp_path, {_WEBVIEW_KEY: _webview(Inbox={"URL": _URL})})

    assert finding.path == rf"HKU\alice\{_WEBVIEW_KEY}\Inbox\URL"
    assert finding.value == _URL
    assert finding.access_gained is AccessLevel.USER


@pytest.mark.parametrize("folder", ["Archive", "Posteingang"])
def test_any_folder_name_is_covered(tmp_path: Path, folder: str) -> None:
    """A home page can sit on a user-created or a localized folder alike."""
    findings = _scan(tmp_path, {_WEBVIEW_KEY: _webview(**{folder: {"URL": _URL}})})

    assert [finding.path for finding in findings] == [
        rf"HKU\alice\{_WEBVIEW_KEY}\{folder}\URL"
    ]


@pytest.mark.parametrize("version", ["14.0", "15.0", "16.0"])
def test_every_supported_office_version_is_read(tmp_path: Path, version: str) -> None:
    """Outlook 2010, 2013 and 2016 onward each keep WebView below their own key."""
    key_path = rf"Software\Microsoft\Office\{version}\Outlook\WebView"

    findings = _scan(tmp_path, {key_path: _webview(Inbox={"URL": _URL})})

    assert [finding.path for finding in findings] == [
        rf"HKU\alice\{key_path}\Inbox\URL"
    ]


def test_image_without_user_hives_reports_nothing(tmp_path: Path) -> None:
    """An image with no collected user hives yields no findings."""
    assert make_plugin(OutlookHomePage, tmp_path).run() == []


def test_folder_without_a_url_is_not_reported(tmp_path: Path) -> None:
    """A WebView folder key without a URL loads nothing and is not persistence."""
    findings = _scan(
        tmp_path,
        {_WEBVIEW_KEY: _webview(Inbox={"Flags": 1}, Calendar={"URL": "   "})},
    )

    assert findings == []


def test_webview_key_without_folders_stays_quiet(tmp_path: Path) -> None:
    """An Outlook profile that never set a home page carries no folder subkey."""
    assert _scan(tmp_path, {_WEBVIEW_KEY: _webview()}) == []
