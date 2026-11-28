"""Tests for the snmp_extension_agent check (T1574)."""

from __future__ import annotations

from typing import TYPE_CHECKING

import pytest
from pyrsistencesniper.core.models import AccessLevel
from pyrsistencesniper.plugins.windows.T1574.snmp_extension import SnmpExtensionAgent

from .conftest import make_node, make_plugin, setup_keys

if TYPE_CHECKING:
    from pathlib import Path

    from pyrsistencesniper.windows.registry import RegistryNode

_PARAMETERS_KEY = r"ControlSet001\Services\SNMP\Parameters"
_AGENTS_KEY = rf"{_PARAMETERS_KEY}\ExtensionAgents"
_AGENTS_PATH = rf"HKLM\SYSTEM\{_AGENTS_KEY}"
_IIS_AGENT_KEY = r"Microsoft\W3SVC\CurrentVersion"
_IIS_AGENT_POINTER = rf"Software\{_IIS_AGENT_KEY}"
_IIS_AGENT_DLL = r"%windir%\system32\inetsrv\httpmib.dll"
_EVIL_AGENT_KEY = r"EvilCorp\EvilAgent"


def _agent_plugin(
    tmp_path: Path, pointer: str, agent_keys: dict[str, RegistryNode]
) -> object:
    """Build the check over one agent pointer and these keys of any hive."""
    plugin = make_plugin(SnmpExtensionAgent, tmp_path)
    setup_keys(plugin, {_AGENTS_KEY: make_node(values={"1": pointer}), **agent_keys})
    return plugin


def _iis_agent_plugin(tmp_path: Path, agent_keys: dict[str, RegistryNode]) -> object:
    """Build the check over the IIS agent pointer and these keys below SOFTWARE."""
    return _agent_plugin(tmp_path, _IIS_AGENT_POINTER, agent_keys)


def _agent_dll(tmp_path: Path, pathname: str) -> str:
    """Return the file the check resolves an agent's Pathname to."""
    plugin = _agent_plugin(
        tmp_path,
        rf"SOFTWARE\{_EVIL_AGENT_KEY}",
        {_EVIL_AGENT_KEY: make_node(values={"Pathname": pathname})},
    )
    (finding,) = plugin.run()
    return finding.resolve_target


def test_every_extension_agent_pointer_is_reported(tmp_path: Path) -> None:
    """Each numbered value points at the key of one agent the service loads."""
    plugin = make_plugin(SnmpExtensionAgent, tmp_path)
    setup_keys(
        plugin,
        {
            _AGENTS_KEY: make_node(
                values={
                    "1": r"SOFTWARE\Microsoft\RFC1156Agent\CurrentVersion",
                    "2": r"SOFTWARE\EvilCorp\EvilAgent\CurrentVersion",
                }
            )
        },
    )

    findings = plugin.run()

    assert [
        (finding.path, finding.value, finding.access_gained) for finding in findings
    ] == [
        (
            rf"{_AGENTS_PATH}\1",
            r"SOFTWARE\Microsoft\RFC1156Agent\CurrentVersion",
            AccessLevel.SYSTEM,
        ),
        (
            rf"{_AGENTS_PATH}\2",
            r"SOFTWARE\EvilCorp\EvilAgent\CurrentVersion",
            AccessLevel.SYSTEM,
        ),
    ]


def test_pointer_is_resolved_at_the_dll_its_agent_key_names(tmp_path: Path) -> None:
    """The service loads the DLL named by the Pathname of the key a pointer names."""
    plugin = _iis_agent_plugin(
        tmp_path, {_IIS_AGENT_KEY: make_node(values={"PathName": _IIS_AGENT_DLL})}
    )

    (finding,) = plugin.run()

    assert (finding.value, finding.command, finding.resolve_target) == (
        _IIS_AGENT_POINTER,
        "",
        r"Windows\system32\inetsrv\httpmib.dll",
    )


@pytest.mark.parametrize(
    "agent_keys",
    [
        pytest.param({}, id="agent-key-missing"),
        pytest.param(
            {_IIS_AGENT_KEY: make_node(values={"Description": "IIS"})},
            id="pathname-missing",
        ),
        pytest.param(
            {_IIS_AGENT_KEY: make_node(values={"Pathname": [_IIS_AGENT_DLL]})},
            id="pathname-of-another-type",
        ),
    ],
)
def test_pointer_without_an_agent_dll_names_no_file(
    tmp_path: Path, agent_keys: dict[str, RegistryNode]
) -> None:
    """A pointer whose key holds no Pathname text is a row with no file to inspect."""
    plugin = _iis_agent_plugin(tmp_path, agent_keys)

    (finding,) = plugin.run()

    assert (finding.value, finding.command, finding.resolve_target) == (
        _IIS_AGENT_POINTER,
        "",
        "",
    )


def test_values_of_the_parameters_key_yield_no_row(tmp_path: Path) -> None:
    """Values on the SNMP Parameters key itself are settings and yield no finding."""
    plugin = make_plugin(SnmpExtensionAgent, tmp_path)
    setup_keys(
        plugin,
        {
            _PARAMETERS_KEY: make_node(
                values={"1": r"SOFTWARE\EvilCorp\EvilAgent\CurrentVersion"}
            )
        },
    )

    assert plugin.run() == []


@pytest.mark.parametrize(
    ("pathname", "loaded_dll"),
    [
        pytest.param("evilagent.dll", r"Windows\System32\evilagent.dll", id="bare"),
        pytest.param(
            r"agents\evil.dll", r"Windows\System32\agents\evil.dll", id="relative"
        ),
        pytest.param("evilagent", r"Windows\System32\evilagent.dll", id="no-extension"),
        pytest.param(r"C:\agents\evil", r"C:\agents\evil.dll", id="full-no-extension"),
        pytest.param(r"\agents\evil.dll", r"\agents\evil.dll", id="rooted"),
        pytest.param(r"C:\agents.d\evil", r"C:\agents.d\evil.dll", id="dotted-folder"),
        pytest.param(r"C:\agents\evil.", r"C:\agents\evil", id="trailing-period"),
        pytest.param(
            r"%SystemRoot%\System32\evil.dll",
            r"Windows\System32\evil.dll",
            id="variable",
        ),
    ],
)
def test_pathname_is_resolved_as_loadlibrary_from_system32(
    tmp_path: Path, pathname: str, loaded_dll: str
) -> None:
    """A relative name loads from System32 and a last name with no period gets .dll."""
    assert _agent_dll(tmp_path, pathname) == loaded_dll


def test_pointer_into_current_control_set_reads_the_active_set(tmp_path: Path) -> None:
    """An offline SYSTEM hive stores the set CurrentControlSet links to by number."""
    plugin = _agent_plugin(
        tmp_path,
        r"system\currentcontrolset\Services\EvilAgent",
        {
            r"ControlSet001\Services\EvilAgent": make_node(
                values={"Pathname": r"C:\agents\evil.dll"}
            )
        },
    )

    (finding,) = plugin.run()

    assert finding.resolve_target == r"C:\agents\evil.dll"


@pytest.mark.parametrize(
    "hive_name",
    [
        pytest.param("DEFAULT", id="default-hive"),
        pytest.param("\N{LATIN SMALL LETTER LONG S}OFTWARE", id="look-alike"),
    ],
)
def test_pointer_outside_the_hklm_hives_names_no_file(
    tmp_path: Path, hive_name: str
) -> None:
    """HKLM mounts SOFTWARE, SYSTEM, SAM and SECURITY, so other names open no key."""
    plugin = _agent_plugin(
        tmp_path,
        rf"{hive_name}\{_EVIL_AGENT_KEY}",
        {_EVIL_AGENT_KEY: make_node(values={"Pathname": r"C:\agents\evil.dll"})},
    )

    (finding,) = plugin.run()

    assert finding.resolve_target == ""
    assert [call.args[0] for call in plugin.context.hive_path.call_args_list] == [
        "SYSTEM"
    ]
