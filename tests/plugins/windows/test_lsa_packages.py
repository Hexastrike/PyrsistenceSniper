"""Tests for the LSA package and LSA protection flag checks (T1547)."""

from __future__ import annotations

import hashlib
from dataclasses import replace
from typing import TYPE_CHECKING

import pytest
from pyrsistencesniper.core.models import AccessLevel, Severity
from pyrsistencesniper.plugins.windows.T1547.lsa_packages import (
    AuthenticationPackages,
    LsaCfgFlags,
    LsaRunAsPPL,
    SecurityPackages,
)
from pyrsistencesniper.windows.resolver import WindowsResolver

from .conftest import (
    make_node,
    make_plugin,
    setup_filesystem,
    setup_keys,
    shipped_profile,
)

if TYPE_CHECKING:
    from pathlib import Path

_LSA_KEY = r"ControlSet001\Control\Lsa"
_LSA_PATH = rf"HKLM\SYSTEM\{_LSA_KEY}"
_PAYLOAD = b"MZ planted package"

_PACKAGE_CHECKS: list[tuple[type, str, str]] = [
    (AuthenticationPackages, "Authentication Packages", "evil_pkg"),
    (SecurityPackages, "Security Packages", "evil_ssp"),
]
_PACKAGE_VALUES = [(cls, value_name) for cls, value_name, _package in _PACKAGE_CHECKS]
_PACKAGE_IDS = [case[0].__name__ for case in _PACKAGE_CHECKS]
_FLAG_CHECKS: list[tuple[type, str]] = [
    (LsaRunAsPPL, "RunAsPPL"),
    (LsaCfgFlags, "LsaCfgFlags"),
]
_FLAG_IDS = [flag_name for _cls, flag_name in _FLAG_CHECKS]


@pytest.mark.parametrize(
    ("plugin_cls", "value_name", "package"), _PACKAGE_CHECKS, ids=_PACKAGE_IDS
)
def test_package_is_read_from_the_lsa_key(
    tmp_path: Path, plugin_cls: type, value_name: str, package: str
) -> None:
    """Each package check reports its own value of the active control set's Lsa key."""
    plugin = make_plugin(plugin_cls, tmp_path)
    setup_keys(plugin, {_LSA_KEY: make_node(values={value_name: package})})

    findings = plugin.run()

    assert [(finding.path, finding.value) for finding in findings] == [
        (rf"{_LSA_PATH}\{value_name}", package)
    ]
    assert findings[0].access_gained is AccessLevel.SYSTEM


def test_each_package_of_the_list_is_its_own_finding(tmp_path: Path) -> None:
    """A package appended to the multi-string is reported beside the default."""
    plugin = make_plugin(AuthenticationPackages, tmp_path)
    setup_keys(
        plugin,
        {
            _LSA_KEY: make_node(
                values={"Authentication Packages": ["msv1_0", "evil_pkg"]}
            )
        },
    )

    assert [(finding.path, finding.value) for finding in plugin.run()] == [
        (rf"{_LSA_PATH}\Authentication Packages", "msv1_0"),
        (rf"{_LSA_PATH}\Authentication Packages", "evil_pkg"),
    ]


def test_quoted_placeholder_of_the_stock_lsa_list_yields_no_row(tmp_path: Path) -> None:
    """Windows Server 2019 ships Security Packages as one string of two quote marks."""
    plugin = make_plugin(SecurityPackages, tmp_path)
    setup_keys(plugin, {_LSA_KEY: make_node(values={"Security Packages": ['""']})})

    assert plugin.run() == []


@pytest.mark.parametrize(
    ("package", "resolve_target"),
    [
        ("evil_ssp", "evil_ssp.dll"),
        ("evil_ssp.drv", "evil_ssp.drv"),
        ("evil_ssp.", "evil_ssp."),
        (r"C:\ProgramData\evil_ssp", r"C:\ProgramData\evil_ssp.dll"),
        ("ProgramData/evil_ssp", r"Windows\System32\ProgramData\evil_ssp.dll"),
    ],
    ids=["bare-name", "own-extension", "trailing-period", "full-path", "slashed"],
)
@pytest.mark.parametrize(
    ("plugin_cls", "value_name"), _PACKAGE_VALUES, ids=_PACKAGE_IDS
)
def test_package_resolves_at_the_library_lsass_loads(
    tmp_path: Path, plugin_cls: type, value_name: str, package: str, resolve_target: str
) -> None:
    """A package gets .dll as LoadLibrary adds it, a relative folder below System32."""
    plugin = make_plugin(plugin_cls, tmp_path)
    setup_keys(plugin, {_LSA_KEY: make_node(values={value_name: package})})

    (finding,) = plugin.run()

    assert finding.resolve_target == resolve_target
    assert finding.command == ""


@pytest.mark.parametrize(
    ("plugin_cls", "value_name"), _PACKAGE_VALUES, ids=_PACKAGE_IDS
)
def test_planted_package_dll_in_system32_is_resolved(
    tmp_path: Path, plugin_cls: type, value_name: str
) -> None:
    """The DLL LSA loads for a bare package name is found in System32 and hashed."""
    plugin = make_plugin(plugin_cls, tmp_path)
    setup_keys(plugin, {_LSA_KEY: make_node(values={value_name: "evil_ssp"})})
    setup_filesystem(plugin, {r"Windows\System32\evil_ssp.dll": _PAYLOAD})

    (finding,) = plugin.run()
    resolved = WindowsResolver(plugin.filesystem).resolve(finding)

    assert resolved.exists is True
    assert resolved.sha256 == hashlib.sha256(_PAYLOAD).hexdigest()
    assert resolved.is_in_os_directory is True


@pytest.mark.parametrize(
    ("plugin_cls", "value_name"), _PACKAGE_VALUES, ids=_PACKAGE_IDS
)
def test_planted_dll_of_a_full_package_path_without_extension_is_resolved(
    tmp_path: Path, plugin_cls: type, value_name: str
) -> None:
    """A full package path without an extension resolves at the .dll lsass loads."""
    plugin = make_plugin(plugin_cls, tmp_path)
    setup_keys(
        plugin, {_LSA_KEY: make_node(values={value_name: r"C:\ProgramData\evil_ssp"})}
    )
    setup_filesystem(plugin, {r"ProgramData\evil_ssp.dll": _PAYLOAD})

    (finding,) = plugin.run()
    resolved = WindowsResolver(plugin.filesystem).resolve(finding)

    assert resolved.exists is True
    assert resolved.sha256 == hashlib.sha256(_PAYLOAD).hexdigest()


@pytest.mark.parametrize(
    ("plugin_cls", "value_name", "package"),
    [
        (AuthenticationPackages, "Authentication Packages", "msv1_0"),
        (SecurityPackages, "Security Packages", "kerberos"),
    ],
    ids=["authentication-msv1_0", "security-kerberos"],
)
@pytest.mark.parametrize(
    ("signer", "severity"),
    [("Microsoft Windows", Severity.INFO), ("", Severity.LOW)],
    ids=["microsoft-signed", "unsigned"],
)
def test_stock_package_is_rated_info_only_with_a_microsoft_signer(
    tmp_path: Path,
    plugin_cls: type,
    value_name: str,
    package: str,
    signer: str,
    severity: Severity,
) -> None:
    """A stock package name rates INFO when Microsoft signed its DLL, LOW without."""
    plugin = make_plugin(plugin_cls, tmp_path)
    setup_keys(plugin, {_LSA_KEY: make_node(values={value_name: package})})
    setup_filesystem(plugin, {rf"Windows\System32\{package}.dll": _PAYLOAD})

    (finding,) = plugin.run()
    resolved = replace(
        WindowsResolver(plugin.filesystem).resolve(finding), signer=signer
    )
    policy = shipped_profile().policy_for(plugin.definition.id)

    assert policy.classify(resolved) is severity


def test_missing_package_dll_resolves_as_absent(tmp_path: Path) -> None:
    """A bare package name with no DLL in the search folders resolves as missing."""
    plugin = make_plugin(SecurityPackages, tmp_path)
    setup_keys(plugin, {_LSA_KEY: make_node(values={"Security Packages": "evil_ssp"})})

    (finding,) = plugin.run()

    assert WindowsResolver(plugin.filesystem).resolve(finding).exists is False


@pytest.mark.parametrize(("plugin_cls", "flag_name"), _FLAG_CHECKS, ids=_FLAG_IDS)
@pytest.mark.parametrize("stored", [0, 3])
def test_flag_that_leaves_the_protection_off_is_reported(
    tmp_path: Path, plugin_cls: type, flag_name: str, stored: int
) -> None:
    """A number other than 1 or 2 leaves the protection off and is reported."""
    plugin = make_plugin(plugin_cls, tmp_path)
    setup_keys(plugin, {_LSA_KEY: make_node(values={flag_name: stored})})

    findings = plugin.run()

    assert [(finding.path, finding.value) for finding in findings] == [
        (rf"{_LSA_PATH}\{flag_name}", str(stored))
    ]
    assert findings[0].access_gained is AccessLevel.SYSTEM
    assert findings[0].mitre_id == "T1547.008"


@pytest.mark.parametrize(("plugin_cls", "flag_name"), _FLAG_CHECKS, ids=_FLAG_IDS)
@pytest.mark.parametrize("stored", [1, 2])
def test_flag_that_turns_the_protection_on_yields_no_row(
    tmp_path: Path, plugin_cls: type, flag_name: str, stored: int
) -> None:
    """A flag of 1 or 2 weakens nothing, so run() itself drops the value."""
    plugin = make_plugin(plugin_cls, tmp_path)
    setup_keys(plugin, {_LSA_KEY: make_node(values={flag_name: stored})})

    assert plugin.run() == []


@pytest.mark.parametrize(("plugin_cls", "flag_name"), _FLAG_CHECKS, ids=_FLAG_IDS)
@pytest.mark.parametrize(
    "stored", ["0", b"\x00\x00\x00\x00", ["0"]], ids=["string", "binary", "multi"]
)
def test_flag_stored_as_text_or_bytes_yields_no_row(
    tmp_path: Path, plugin_cls: type, flag_name: str, stored: object
) -> None:
    """A flag stored as a string, a multi-string or binary data yields no row."""
    plugin = make_plugin(plugin_cls, tmp_path)
    setup_keys(plugin, {_LSA_KEY: make_node(values={flag_name: stored})})

    assert plugin.run() == []


@pytest.mark.parametrize(("plugin_cls", "flag_name"), _FLAG_CHECKS, ids=_FLAG_IDS)
def test_lsa_key_without_the_flag_yields_no_row(
    tmp_path: Path, plugin_cls: type, flag_name: str
) -> None:
    """An Lsa key without the flag gives the check no value to report."""
    plugin = make_plugin(plugin_cls, tmp_path)
    setup_keys(plugin, {_LSA_KEY: make_node(values={"LimitBlankPasswordUse": 1})})

    assert plugin.run() == []


@pytest.mark.parametrize(("plugin_cls", "flag_name"), _FLAG_CHECKS, ids=_FLAG_IDS)
def test_flag_is_read_from_the_active_control_set_only(
    tmp_path: Path, plugin_cls: type, flag_name: str
) -> None:
    """A stale copy of the flag in another control set is left out."""
    plugin = make_plugin(plugin_cls, tmp_path)
    plugin.context.active_controlset = "ControlSet002"
    setup_keys(
        plugin,
        {
            _LSA_KEY: make_node(values={flag_name: 0}),
            r"ControlSet002\Control\Lsa": make_node(values={flag_name: 1}),
        },
    )

    assert plugin.run() == []
