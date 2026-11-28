"""Tests for the content_index_dll check (T1574)."""

from __future__ import annotations

from typing import TYPE_CHECKING

from pyrsistencesniper.core.models import AccessLevel
from pyrsistencesniper.plugins.windows.T1574.content_index_dll import ContentIndexDll

from .conftest import make_node, make_plugin, setup_keys

if TYPE_CHECKING:
    from pathlib import Path

_LANGUAGE_KEY = r"ControlSet001\Control\ContentIndex\Language"
_LANGUAGE_PATH = rf"HKLM\SYSTEM\{_LANGUAGE_KEY}"
_SERVER_2019_GERMAN_WORD_BREAKER = "{45EACA36-DBE9-4e4a-A26D-5C201902346D}"
_SERVER_2019_NEUTRAL_WORD_BREAKER = "{1D49F57D-47D2-4AEE-A69B-593EC558773F}"


def test_word_breaker_and_stemmer_overrides_of_every_language_are_reported(
    tmp_path: Path,
) -> None:
    """Every language subkey is read, and one without an override yields no row."""
    languages = {
        "English_US": make_node(
            values={
                "StemmerDLLPathOverride": r"C:\en_stemmer.dll",
                "WBDLLPathOverride": r"C:\en_breaker.dll",
            }
        ),
        "German_German": make_node(
            values={
                "WBreakerClass": _SERVER_2019_GERMAN_WORD_BREAKER,
                "WBDLLPathOverride": r"C:\de_breaker.dll",
            }
        ),
        "Neutral": make_node(
            values={"WBreakerClass": _SERVER_2019_NEUTRAL_WORD_BREAKER}
        ),
    }
    plugin = make_plugin(ContentIndexDll, tmp_path)
    setup_keys(plugin, {_LANGUAGE_KEY: make_node(children=languages)})

    findings = plugin.run()

    assert [
        (finding.path, finding.value, finding.access_gained) for finding in findings
    ] == [
        (
            rf"{_LANGUAGE_PATH}\English_US\WBDLLPathOverride",
            r"C:\en_breaker.dll",
            AccessLevel.SYSTEM,
        ),
        (
            rf"{_LANGUAGE_PATH}\English_US\StemmerDLLPathOverride",
            r"C:\en_stemmer.dll",
            AccessLevel.SYSTEM,
        ),
        (
            rf"{_LANGUAGE_PATH}\German_German\WBDLLPathOverride",
            r"C:\de_breaker.dll",
            AccessLevel.SYSTEM,
        ),
    ]


def test_dll_override_path_value_yields_no_row(tmp_path: Path) -> None:
    """A DLLOverridePath value under a language subkey yields no row."""
    languages = {"English_US": make_node(values={"DLLOverridePath": r"C:\en.dll"})}
    plugin = make_plugin(ContentIndexDll, tmp_path)
    setup_keys(plugin, {_LANGUAGE_KEY: make_node(children=languages)})

    assert plugin.run() == []


def test_value_on_the_language_key_itself_stays_quiet(tmp_path: Path) -> None:
    """The override belongs to one language, so a value on the parent is ignored."""
    plugin = make_plugin(ContentIndexDll, tmp_path)
    setup_keys(
        plugin,
        {_LANGUAGE_KEY: make_node(values={"WBDLLPathOverride": r"C:\evil.dll"})},
    )

    assert plugin.run() == []
