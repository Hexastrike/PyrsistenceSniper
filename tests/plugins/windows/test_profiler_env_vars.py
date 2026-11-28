"""Tests for the cor_profiler and coreclr_profiler checks (T1574.012)."""

from __future__ import annotations

from typing import TYPE_CHECKING

import pytest
from pyrsistencesniper.core.models import AccessLevel, Finding
from pyrsistencesniper.plugins.windows.T1574.profiler_env_vars import (
    CoreClrProfiler,
    CorProfiler,
)

from .conftest import make_node, make_plugin, make_user_profiles, setup_keys

if TYPE_CHECKING:
    from pathlib import Path

_MACHINE_KEY = r"ControlSet001\Control\Session Manager\Environment"
_MACHINE_PATH = rf"HKLM\SYSTEM\{_MACHINE_KEY}"
_USER_PATH = r"HKU\alice\Environment"
_SERVICES_KEY = r"ControlSet001\Services"
_SERVICES_PATH = rf"HKLM\SYSTEM\{_SERVICES_KEY}"
_W3SVC_ENVIRONMENT_PATH = rf"{_SERVICES_PATH}\W3SVC\Environment"
_PROFILER_CLSID = "{cf0d821e-299b-5307-a3d8-b283c03916bb}"
_PROFILER_DLL = r"C:\ProgramData\Profiler\profiler.dll"
_NOTIFICATION_LIST = "CORECLR_NOTIFICATION_PROFILERS"
_NOTIFICATION_ENABLE = "CORECLR_ENABLE_NOTIFICATION_PROFILERS"
_FIRST_NOTIFIER = r"C:\evil\first.dll"
_SECOND_NOTIFIER = r"C:\evil\second.dll"


def _rows(findings: list[Finding]) -> list[tuple[str, str, AccessLevel]]:
    """Return what a report row shows of each finding, in the order reported."""
    return [
        (finding.path, finding.value, finding.access_gained) for finding in findings
    ]


def _resolved_rows(findings: list[Finding]) -> list[tuple[str, str, str | None, str]]:
    """Return the path, value, command and resolve target of each finding."""
    return [
        (finding.path, finding.value, finding.command, finding.resolve_target)
        for finding in findings
    ]


def _services_plugin(cls: type, tmp_path: Path, services: dict[str, object]) -> object:
    """Build a check over a SYSTEM hive answering only the literal Services key."""
    plugin = make_plugin(cls, tmp_path)
    setup_keys(plugin, {_SERVICES_KEY: make_node(children=services)})
    return plugin


def test_machine_variables_are_reported_as_system(tmp_path: Path) -> None:
    """A machine-wide profiler loads into every managed process on the host."""
    plugin = make_plugin(CorProfiler, tmp_path)
    setup_keys(
        plugin,
        {
            _MACHINE_KEY: make_node(
                values={
                    "COR_ENABLE_PROFILING": 1,
                    "COR_PROFILER": _PROFILER_CLSID,
                    "PATH": r"C:\Windows",
                }
            )
        },
    )

    assert _rows(plugin.run()) == [
        (rf"{_MACHINE_PATH}\COR_PROFILER", _PROFILER_CLSID, AccessLevel.SYSTEM),
        (rf"{_MACHINE_PATH}\COR_ENABLE_PROFILING", "1", AccessLevel.SYSTEM),
    ]


def test_user_variables_are_reported_for_their_owner(tmp_path: Path) -> None:
    """A per-user Environment key reaches only that user's processes."""
    plugin = make_plugin(
        CorProfiler, tmp_path, user_profiles=make_user_profiles("alice")
    )
    setup_keys(
        plugin,
        {
            "Environment": make_node(
                values={"COR_PROFILER_PATH": r"C:\Users\alice\evil_profiler.dll"}
            )
        },
    )

    assert _rows(plugin.run()) == [
        (
            rf"{_USER_PATH}\COR_PROFILER_PATH",
            r"C:\Users\alice\evil_profiler.dll",
            AccessLevel.USER,
        )
    ]


def test_coreclr_check_reads_its_own_variable_set(tmp_path: Path) -> None:
    """The CoreCLR check reports CORECLR_ variables and ignores the COR_ set."""
    plugin = make_plugin(CoreClrProfiler, tmp_path)
    setup_keys(
        plugin,
        {
            _MACHINE_KEY: make_node(
                values={
                    "CORECLR_PROFILER": _PROFILER_CLSID,
                    "COR_PROFILER": "{framework-only}",
                }
            )
        },
    )

    assert _rows(plugin.run()) == [
        (rf"{_MACHINE_PATH}\CORECLR_PROFILER", _PROFILER_CLSID, AccessLevel.SYSTEM)
    ]


@pytest.mark.parametrize(
    ("plugin_cls", "variable"),
    [
        pytest.param(CorProfiler, "COR_PROFILER_PATH_32", id="framework-x86"),
        pytest.param(CorProfiler, "COR_PROFILER_PATH_64", id="framework-x64"),
        pytest.param(CoreClrProfiler, "CORECLR_PROFILER_PATH_32", id="core-x86"),
        pytest.param(CoreClrProfiler, "CORECLR_PROFILER_PATH_64", id="core-x64"),
        pytest.param(CoreClrProfiler, "CORECLR_PROFILER_PATH_ARM32", id="core-arm32"),
        pytest.param(CoreClrProfiler, "CORECLR_PROFILER_PATH_ARM64", id="core-arm64"),
    ],
)
def test_profiler_path_of_one_bitness_is_reported(
    tmp_path: Path, plugin_cls: type, variable: str
) -> None:
    """The runtime takes the DLL from the path variable of its own bitness first."""
    plugin = make_plugin(plugin_cls, tmp_path)
    setup_keys(plugin, {_MACHINE_KEY: make_node(values={variable: _PROFILER_DLL})})

    assert _rows(plugin.run()) == [
        (rf"{_MACHINE_PATH}\{variable}", _PROFILER_DLL, AccessLevel.SYSTEM)
    ]


def test_blank_variable_yields_no_row(tmp_path: Path) -> None:
    """A variable set to blank text names no profiler and yields no row."""
    plugin = make_plugin(CorProfiler, tmp_path)
    setup_keys(plugin, {_MACHINE_KEY: make_node(values={"COR_PROFILER": "  "})})

    assert plugin.run() == []


def test_notification_profilers_of_the_machine_are_one_row_each(
    tmp_path: Path,
) -> None:
    """CoreCLR loads every path={guid} entry of the list, each resolved at its path."""
    notifiers = f"{_FIRST_NOTIFIER}={_PROFILER_CLSID};;{_SECOND_NOTIFIER}={{0}}; "
    plugin = make_plugin(CoreClrProfiler, tmp_path)
    setup_keys(
        plugin,
        {
            _MACHINE_KEY: make_node(
                values={_NOTIFICATION_ENABLE: "1", _NOTIFICATION_LIST: notifiers}
            )
        },
    )
    list_path = rf"{_MACHINE_PATH}\{_NOTIFICATION_LIST}"

    assert _resolved_rows(plugin.run()) == [
        (list_path, f"{_FIRST_NOTIFIER}={_PROFILER_CLSID}", "", _FIRST_NOTIFIER),
        (list_path, f"{_SECOND_NOTIFIER}={{0}}", "", _SECOND_NOTIFIER),
        (rf"{_MACHINE_PATH}\{_NOTIFICATION_ENABLE}", "1", None, ""),
    ]


@pytest.mark.parametrize(
    "variable",
    [
        pytest.param("CORECLR_NOTIFICATION_PROFILERS_32", id="x86"),
        pytest.param("CORECLR_NOTIFICATION_PROFILERS_64", id="x64"),
        pytest.param("CORECLR_NOTIFICATION_PROFILERS_ARM32", id="arm32"),
        pytest.param("CORECLR_NOTIFICATION_PROFILERS_ARM64", id="arm64"),
    ],
)
def test_notification_profilers_of_one_bitness_are_read_from_the_user_key(
    tmp_path: Path, variable: str
) -> None:
    """A user's list of one bitness loads its profilers into that user's processes."""
    plugin = make_plugin(
        CoreClrProfiler, tmp_path, user_profiles=make_user_profiles("alice")
    )
    setup_keys(
        plugin,
        {"Environment": make_node(values={variable: f"{_FIRST_NOTIFIER}={{0}}"})},
    )

    assert _resolved_rows(plugin.run()) == [
        (rf"{_USER_PATH}\{variable}", f"{_FIRST_NOTIFIER}={{0}}", "", _FIRST_NOTIFIER)
    ]


def test_notification_profilers_are_read_per_service(tmp_path: Path) -> None:
    """A service's own block can load notification profilers into that service."""
    service = make_node(
        values={
            "Environment": [
                f"{_NOTIFICATION_ENABLE}=1",
                f"coreclr_notification_profilers={_FIRST_NOTIFIER}={{0}}",
            ]
        }
    )
    plugin = _services_plugin(CoreClrProfiler, tmp_path, {"W3SVC": service})
    list_path = rf"{_W3SVC_ENVIRONMENT_PATH}\{_NOTIFICATION_LIST}"

    assert _resolved_rows(plugin.run()) == [
        (list_path, f"{_FIRST_NOTIFIER}={{0}}", "", _FIRST_NOTIFIER),
        (rf"{_W3SVC_ENVIRONMENT_PATH}\{_NOTIFICATION_ENABLE}", "1", None, ""),
    ]


def test_variables_of_one_service_are_reported(tmp_path: Path) -> None:
    """A profiler attached to W3SVC alone loads into w3wp.exe on every IIS start."""
    service = make_node(
        values={
            "ImagePath": r"C:\Windows\system32\svchost.exe -k iissvcs",
            "Environment": [
                "COR_ENABLE_PROFILING=1",
                f"cor_profiler={_PROFILER_CLSID}",
                r"COR_PROFILER_PATH=C:\inetpub\evil.dll",
                r"TMP=C:\Temp",
            ],
        },
    )
    plugin = _services_plugin(CorProfiler, tmp_path, {"W3SVC": service})

    assert _rows(plugin.run()) == [
        (
            rf"{_W3SVC_ENVIRONMENT_PATH}\COR_PROFILER",
            _PROFILER_CLSID,
            AccessLevel.SYSTEM,
        ),
        (
            rf"{_W3SVC_ENVIRONMENT_PATH}\COR_PROFILER_PATH",
            r"C:\inetpub\evil.dll",
            AccessLevel.SYSTEM,
        ),
        (rf"{_W3SVC_ENVIRONMENT_PATH}\COR_ENABLE_PROFILING", "1", AccessLevel.SYSTEM),
    ]


def test_profiler_path_of_one_bitness_is_read_per_service(tmp_path: Path) -> None:
    """A service's own block can name the DLL by bitness as well."""
    service = make_node(
        values={
            "Environment": [
                "COR_ENABLE_PROFILING=1",
                f"COR_PROFILER_PATH_64={_PROFILER_DLL}",
            ]
        },
    )
    plugin = _services_plugin(CorProfiler, tmp_path, {"W3SVC": service})

    assert _rows(plugin.run()) == [
        (
            rf"{_W3SVC_ENVIRONMENT_PATH}\COR_PROFILER_PATH_64",
            _PROFILER_DLL,
            AccessLevel.SYSTEM,
        ),
        (rf"{_W3SVC_ENVIRONMENT_PATH}\COR_ENABLE_PROFILING", "1", AccessLevel.SYSTEM),
    ]


def test_coreclr_variables_are_read_per_service_too(tmp_path: Path) -> None:
    """The .NET Core variable set gets the same per-service scope."""
    service = make_node(
        values={"Environment": [r"CORECLR_PROFILER_PATH=C:\evil\core.dll"]},
    )
    plugin = _services_plugin(CoreClrProfiler, tmp_path, {"WAS": service})

    assert _rows(plugin.run()) == [
        (
            rf"{_SERVICES_PATH}\WAS\Environment\CORECLR_PROFILER_PATH",
            r"C:\evil\core.dll",
            AccessLevel.SYSTEM,
        )
    ]


def test_service_variable_names_match_in_ascii_case_alone(tmp_path: Path) -> None:
    """Windows keeps a ligature apart from the letters it joins, so the name differs."""
    service = make_node(
        values={
            "Environment": [
                f"cor_profiler={_PROFILER_CLSID}",
                f"COR_PRO\N{LATIN SMALL LIGATURE FI}LER_PATH={_PROFILER_DLL}",
            ]
        },
    )
    plugin = _services_plugin(CorProfiler, tmp_path, {"W3SVC": service})

    assert _rows(plugin.run()) == [
        (
            rf"{_W3SVC_ENVIRONMENT_PATH}\COR_PROFILER",
            _PROFILER_CLSID,
            AccessLevel.SYSTEM,
        )
    ]


def test_service_variable_name_padded_with_spaces_sets_another_variable(
    tmp_path: Path,
) -> None:
    """Windows takes a name as stored, so a padded name hides no later real entry."""
    service = make_node(
        values={
            "Environment": [
                r" COR_PROFILER_PATH=C:\Windows\System32\decoy.dll",
                r"COR_PROFILER_PATH=C:\evil.dll",
            ]
        },
    )
    plugin = _services_plugin(CorProfiler, tmp_path, {"W3SVC": service})

    assert _rows(plugin.run()) == [
        (
            rf"{_W3SVC_ENVIRONMENT_PATH}\COR_PROFILER_PATH",
            r"C:\evil.dll",
            AccessLevel.SYSTEM,
        )
    ]


def test_service_without_an_environment_value_yields_no_row(tmp_path: Path) -> None:
    """No service on a stock Windows 11 host defines an Environment value."""
    service = make_node(values={"ImagePath": r"C:\Windows\System32\spoolsv.exe"})
    plugin = _services_plugin(CorProfiler, tmp_path, {"Spooler": service})

    assert plugin.run() == []


def test_entries_that_assign_nothing_yield_no_row(tmp_path: Path) -> None:
    """An entry with no name or no value sets no variable."""
    service = make_node(
        values={"Environment": ["COR_PROFILER", "=orphan", "COR_PROFILER_PATH=  "]},
    )
    plugin = _services_plugin(CorProfiler, tmp_path, {"Broken": service})

    assert plugin.run() == []


def test_binary_environment_block_yields_no_row_and_the_next_is_read(
    tmp_path: Path,
) -> None:
    """A block stored as bytes assigns nothing, and the next service is still read."""
    odd = make_node(values={"Environment": b"COR_PROFILER={evil}\x00"})
    w3svc = make_node(values={"Environment": [f"COR_PROFILER={_PROFILER_CLSID}"]})
    plugin = _services_plugin(CorProfiler, tmp_path, {"Odd": odd, "W3SVC": w3svc})

    assert _rows(plugin.run()) == [
        (
            rf"{_W3SVC_ENVIRONMENT_PATH}\COR_PROFILER",
            _PROFILER_CLSID,
            AccessLevel.SYSTEM,
        )
    ]


def test_service_keys_outside_services_yield_no_row(tmp_path: Path) -> None:
    """Service subkeys are looked for below Services and nowhere else."""
    service = make_node(values={"Environment": ["COR_PROFILER={evil}"]})
    plugin = make_plugin(CorProfiler, tmp_path)
    setup_keys(
        plugin,
        {
            r"ControlSet001\Control\Session Manager": make_node(
                children={"W3SVC": service}
            )
        },
    )

    assert plugin.run() == []


def test_machine_user_and_service_variables_are_reported_together(
    tmp_path: Path,
) -> None:
    """One run covers all three places a profiler variable can be set."""
    plugin = make_plugin(
        CorProfiler, tmp_path, user_profiles=make_user_profiles("alice")
    )
    service = make_node(values={"Environment": [r"COR_PROFILER_PATH=C:\svc.dll"]})
    setup_keys(
        plugin,
        {
            _MACHINE_KEY: make_node(values={"COR_PROFILER_PATH": r"C:\machine.dll"}),
            "Environment": make_node(values={"COR_PROFILER_PATH": r"C:\user.dll"}),
            _SERVICES_KEY: make_node(children={"W3SVC": service}),
        },
    )

    assert _rows(plugin.run()) == [
        (rf"{_MACHINE_PATH}\COR_PROFILER_PATH", r"C:\machine.dll", AccessLevel.SYSTEM),
        (rf"{_USER_PATH}\COR_PROFILER_PATH", r"C:\user.dll", AccessLevel.USER),
        (
            rf"{_W3SVC_ENVIRONMENT_PATH}\COR_PROFILER_PATH",
            r"C:\svc.dll",
            AccessLevel.SYSTEM,
        ),
    ]
