"""Tests for the content_index_dll check (T1574)."""

from __future__ import annotations

from typing import TYPE_CHECKING

from pyrsistencesniper.core.models import AccessLevel
from pyrsistencesniper.plugins.windows.T1574.content_index_dll import ContentIndexDll

from .conftest import make_node, make_plugin, setup_keys

if TYPE_CHECKING:
    from pathlib import Path

_LANGUAGE_KEY = r"ControlSet001\Control\ContentIndex\Language"
_LANGUAGE_PATH = r"HKLM\SYSTEM\ControlSet001\Control\ContentIndex\Language"


def test_override_of_every_language_is_reported(tmp_path: Path) -> None:
    """Each language subkey is read, and one without the value yields no row."""
    languages = {
        "English_US": make_node(
            name="English_US", values={"DLLOverridePath": r"C:\en.dll"}
        ),
        "German": make_node(name="German", values={"DLLOverridePath": r"C:\de.dll"}),
        "Neutral": make_node(name="Neutral", values={"WBreakerClass": "{clsid}"}),
    }
    plugin = make_plugin(ContentIndexDll, tmp_path)
    setup_keys(plugin, {_LANGUAGE_KEY: make_node(children=languages)})

    findings = plugin.run()

    assert [
        (finding.path, finding.value, finding.access_gained) for finding in findings
    ] == [
        (
            rf"{_LANGUAGE_PATH}\English_US\DLLOverridePath",
            r"C:\en.dll",
            AccessLevel.SYSTEM,
        ),
        (rf"{_LANGUAGE_PATH}\German\DLLOverridePath", r"C:\de.dll", AccessLevel.SYSTEM),
    ]


def test_value_on_the_language_key_itself_stays_quiet(tmp_path: Path) -> None:
    """The override belongs to one language, so a value on the parent is ignored."""
    plugin = make_plugin(ContentIndexDll, tmp_path)
    setup_keys(
        plugin, {_LANGUAGE_KEY: make_node(values={"DLLOverridePath": r"C:\evil.dll"})}
    )

    assert plugin.run() == []
