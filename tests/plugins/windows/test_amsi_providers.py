"""Tests for the AMSI providers check (T1546.015)."""

from __future__ import annotations

from typing import TYPE_CHECKING

import pytest
from pyrsistencesniper.core.models import AccessLevel, Finding, Severity
from pyrsistencesniper.plugins.windows.T1546.amsi_providers import AmsiProviders

from .conftest import make_node, make_plugin, setup_keys, shipped_profile

if TYPE_CHECKING:
    from pathlib import Path

    from pyrsistencesniper.windows.registry import RegistryNode

_CLSID = "{2781761E-28E0-4109-99FE-B9D127C57AFE}"
_UNREGISTERED_CLSID = "{8F6D5A1E-0000-0000-0000-000000000000}"
_PROVIDERS_KEY = r"Microsoft\AMSI\Providers"
_SECOND_PROVIDERS_KEY = r"Microsoft\AMSI\Providers2"
_WOW64_PROVIDERS_KEY = rf"Wow6432Node\{_PROVIDERS_KEY}"
_NATIVE_SERVER_KEY = rf"Classes\CLSID\{_CLSID}\InprocServer32"
_WOW64_SERVER_KEY = rf"Classes\Wow6432Node\CLSID\{_CLSID}\InprocServer32"
_PROVIDER_PATH = rf"HKLM\SOFTWARE\{_PROVIDERS_KEY}\{_CLSID}"
_WOW64_PROVIDER_PATH = rf"HKLM\SOFTWARE\{_WOW64_PROVIDERS_KEY}\{_CLSID}"
_PLATFORM = r"Microsoft\Windows Defender\Platform\4.18.26100.4-0"
_NATIVE_DLL = rf'"%ProgramData%\{_PLATFORM}\MpOav.dll"'
_WOW64_DLL = rf'"C:\ProgramData\{_PLATFORM}\X86\MpOav.dll"'
_EVIL_DLL = r"C:\evil_amsi.dll"
_AMSI32_DLL = r"C:\ProgramData\amsi32.dll"
_UNRESOLVED_DESCRIPTION_START = (
    "An AMSI provider is registered whose CLSID has no InprocServer32 COM server "
    "stored as a string in the machine classes of its registry view"
)


def _providers_tree(clsid: str) -> RegistryNode:
    """Build a Providers key holding one provider registration."""
    return make_node(children={clsid: make_node(name=clsid)})


def _server(default: object) -> RegistryNode:
    """Build an InprocServer32 key whose default value holds this data."""
    return make_node(values={"(Default)": default})


def test_provider_is_reported_with_its_native_com_server(tmp_path: Path) -> None:
    """A provider of the native list is reported by the DLL its CLSID registers."""
    plugin = make_plugin(AmsiProviders, tmp_path)
    setup_keys(
        plugin,
        {
            _PROVIDERS_KEY: _providers_tree(_CLSID),
            _NATIVE_SERVER_KEY: _server(_EVIL_DLL),
        },
    )

    findings = plugin.run()

    assert [(f.path, f.value, f.access_gained) for f in findings] == [
        (_PROVIDER_PATH, _EVIL_DLL, AccessLevel.SYSTEM)
    ]
    assert findings[0].description == AmsiProviders.definition.description


def test_provider_of_the_32_bit_view_is_reported_with_its_32_bit_server(
    tmp_path: Path,
) -> None:
    """32-bit processes read the Wow6432Node list and load the 32-bit registration."""
    plugin = make_plugin(AmsiProviders, tmp_path)
    setup_keys(
        plugin,
        {
            _WOW64_PROVIDERS_KEY: _providers_tree(_CLSID),
            _WOW64_SERVER_KEY: _server(_AMSI32_DLL),
        },
    )

    findings = plugin.run()

    assert [(f.path, f.value) for f in findings] == [
        (_WOW64_PROVIDER_PATH, _AMSI32_DLL)
    ]


def test_provider_listed_in_both_views_yields_one_row_per_view(
    tmp_path: Path,
) -> None:
    """Defender registers in both views, so each view's DLL is its own row."""
    plugin = make_plugin(AmsiProviders, tmp_path)
    setup_keys(
        plugin,
        {
            _PROVIDERS_KEY: _providers_tree(_CLSID),
            _WOW64_PROVIDERS_KEY: _providers_tree(_CLSID),
            _NATIVE_SERVER_KEY: _server(_NATIVE_DLL),
            _WOW64_SERVER_KEY: _server(_WOW64_DLL),
        },
    )

    findings = plugin.run()

    assert [(f.path, f.value) for f in findings] == [
        (_PROVIDER_PATH, _NATIVE_DLL),
        (_WOW64_PROVIDER_PATH, _WOW64_DLL),
    ]


def test_native_provider_resolves_in_the_native_classes_alone(
    tmp_path: Path,
) -> None:
    """A native provider's CLSID is looked up in the native classes alone."""
    plugin = make_plugin(AmsiProviders, tmp_path)
    setup_keys(
        plugin,
        {
            _PROVIDERS_KEY: _providers_tree(_CLSID),
            _WOW64_SERVER_KEY: _server(_AMSI32_DLL),
        },
    )

    findings = plugin.run()

    assert [(f.path, f.value) for f in findings] == [(_PROVIDER_PATH, _CLSID)]
    assert findings[0].description.startswith(_UNRESOLVED_DESCRIPTION_START)


def test_provider_of_the_second_list_is_reported(tmp_path: Path) -> None:
    """AMSI loads the providers of the Providers2 list the same way."""
    plugin = make_plugin(AmsiProviders, tmp_path)
    setup_keys(
        plugin,
        {
            _SECOND_PROVIDERS_KEY: _providers_tree(_CLSID),
            _NATIVE_SERVER_KEY: _server(_EVIL_DLL),
        },
    )

    findings = plugin.run()

    assert [(f.path, f.value) for f in findings] == [
        (rf"HKLM\SOFTWARE\{_SECOND_PROVIDERS_KEY}\{_CLSID}", _EVIL_DLL)
    ]


def test_provider_without_com_server_is_reported_by_its_clsid(
    tmp_path: Path,
) -> None:
    """A provider whose CLSID names no server keeps its row, described as unresolved."""
    plugin = make_plugin(AmsiProviders, tmp_path)
    setup_keys(plugin, {_PROVIDERS_KEY: _providers_tree(_CLSID)})

    findings = plugin.run()

    assert [(f.path, f.value) for f in findings] == [(_PROVIDER_PATH, _CLSID)]
    assert findings[0].description.startswith(_UNRESOLVED_DESCRIPTION_START)


@pytest.mark.parametrize(
    "default",
    [
        pytest.param([r"C:\a.dll", r"C:\b.dll"], id="multi-string"),
        pytest.param(7, id="dword"),
    ],
)
def test_provider_with_a_non_string_server_is_reported_by_its_clsid(
    tmp_path: Path, default: object
) -> None:
    """amsi.dll reads the server as a string, so a list or a number loads no DLL."""
    plugin = make_plugin(AmsiProviders, tmp_path)
    setup_keys(
        plugin,
        {
            _PROVIDERS_KEY: _providers_tree(_CLSID),
            _NATIVE_SERVER_KEY: _server(default),
        },
    )

    findings = plugin.run()

    assert [(f.path, f.value) for f in findings] == [(_PROVIDER_PATH, _CLSID)]
    assert findings[0].description.startswith(_UNRESOLVED_DESCRIPTION_START)


@pytest.mark.parametrize(
    "provider_name",
    [
        pytest.param("EvilProvider", id="no-brace"),
        pytest.param("{evil}", id="braced-non-guid"),
        pytest.param(f"{_CLSID}x", id="trailing-character"),
    ],
)
def test_provider_named_without_a_braced_guid_is_reported_by_its_name(
    tmp_path: Path, provider_name: str
) -> None:
    """amsi.dll parses provider names as braced GUIDs, so other names load no DLL."""
    plugin = make_plugin(AmsiProviders, tmp_path)
    setup_keys(
        plugin,
        {
            _PROVIDERS_KEY: _providers_tree(provider_name),
            rf"Classes\CLSID\{provider_name}\InprocServer32": _server(_EVIL_DLL),
        },
    )

    findings = plugin.run()

    assert [(f.path, f.value) for f in findings] == [
        (rf"HKLM\SOFTWARE\{_PROVIDERS_KEY}\{provider_name}", provider_name)
    ]
    assert findings[0].description == (
        "An AMSI provider is registered under a name that is no braced CLSID, so AMSI "
        "skips it and loads no DLL for it."
    )


def test_defender_provider_is_allowed_by_the_shipped_profile() -> None:
    """The one provider a clean install ships is suppressed by the profile."""
    finding = Finding(
        path=_PROVIDER_PATH,
        value=rf"C:\ProgramData\{_PLATFORM}\MpOav.dll",
        check_id="amsi_providers",
        signer="Microsoft",
    )

    policy = shipped_profile().policy_for("amsi_providers")

    assert policy.classify(finding) is Severity.INFO


def test_unresolvable_provider_stays_medium_under_the_shipped_profile() -> None:
    """A provider naming no DLL keeps medium severity under the shipped profile."""
    finding = Finding(
        path=rf"HKLM\SOFTWARE\{_PROVIDERS_KEY}\{_UNREGISTERED_CLSID}",
        value=_UNREGISTERED_CLSID,
        check_id="amsi_providers",
    )

    policy = shipped_profile().policy_for("amsi_providers")

    assert policy.classify(finding) is Severity.MEDIUM


def test_missing_software_hive_yields_no_row(tmp_path: Path) -> None:
    """An image without a SOFTWARE hive registers no providers."""
    plugin = make_plugin(AmsiProviders, tmp_path)
    plugin.context.hive_path.return_value = None

    assert plugin.run() == []


def test_missing_providers_key_yields_no_row(tmp_path: Path) -> None:
    """A host with no AMSI Providers key registers no providers."""
    plugin = make_plugin(AmsiProviders, tmp_path)
    setup_keys(plugin, {r"Microsoft\AMSI": make_node()})

    assert plugin.run() == []
