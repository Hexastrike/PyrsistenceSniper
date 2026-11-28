"""Tests for the office_ai_hijack check: the ClickToRun Office AI key (T1137.006)."""

from __future__ import annotations

from pathlib import Path

from pyrsistencesniper.core.models import AccessLevel, Finding
from pyrsistencesniper.plugins.windows.T1137.office_ai_hijack import OfficeAiHijack

from .conftest import make_node, make_plugin, make_user_profiles, setup_keys

_AI_KEY = (
    r"Microsoft\Office\ClickToRun\REGISTRY\MACHINE"
    r"\Software\Microsoft\Office\16.0\Common\AI"
)


def _scan(tmp_path: Path, values: dict[str, object]) -> list[Finding]:
    """Run the check for one user over hives that all hold the AI key's values."""
    plugin = make_plugin(
        OfficeAiHijack, tmp_path, user_profiles=make_user_profiles("alice")
    )
    setup_keys(plugin, {_AI_KEY: make_node(values=values)})
    return plugin.run()


def test_each_value_of_the_ai_key_is_reported_once_from_the_machine_hive(
    tmp_path: Path,
) -> None:
    """Each value of the AI key is reported once, from the machine hive alone."""
    ai_dll = r"C:\ProgramData\ai.dll"

    (finding,) = _scan(tmp_path, {"SomeFeature": ai_dll})

    assert finding.path == rf"HKLM\SOFTWARE\{_AI_KEY}\SomeFeature"
    assert finding.value == ai_dll
    assert finding.access_gained is AccessLevel.SYSTEM


def test_multi_string_value_yields_one_finding_per_dll(tmp_path: Path) -> None:
    """A multi-string reaches the report as one finding per string."""
    findings = _scan(tmp_path, {"Feature": ["a.dll", "b.dll"]})

    assert [finding.value for finding in findings] == ["a.dll", "b.dll"]


def test_blank_value_yields_no_finding(tmp_path: Path) -> None:
    """A value holding nothing names no DLL and yields no finding."""
    assert _scan(tmp_path, {"Empty": "", "Spaces": "   "}) == []
