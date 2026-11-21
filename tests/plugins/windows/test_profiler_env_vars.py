"""Tests for the cor_profiler and coreclr_profiler checks (T1574.012)."""

from __future__ import annotations

from typing import TYPE_CHECKING

from pyrsistencesniper.core.models import AccessLevel, Finding
from pyrsistencesniper.plugins.windows.T1574.profiler_env_vars import (
    CoreClrProfiler,
    CorProfiler,
)

from .conftest import make_node, make_plugin, make_user_profiles, setup_keys

if TYPE_CHECKING:
    from pathlib import Path

_MACHINE_KEY = r"ControlSet001\Control\Session Manager\Environment"
_MACHINE_PATH = r"HKLM\SYSTEM\ControlSet001\Control\Session Manager\Environment"
_USER_KEY = "Environment"
_SERVICES_KEY = r"ControlSet001\Services"
_SERVICES_PATH = r"HKLM\SYSTEM\ControlSet001\Services"
_PROFILER_CLSID = "{cf0d821e-299b-5307-a3d8-b283c03916bb}"


def _rows(findings: list[Finding]) -> list[tuple[str, str, AccessLevel]]:
    """Return what a report row shows of each finding, in the order reported."""
    return [
        (finding.path, finding.value, finding.access_gained) for finding in findings
    ]


def _services_plugin(cls: type, tmp_path: Path, services: dict[str, object]) -> object:
    """Build a check over a SYSTEM hive answering only the literal Services key."""
    plugin = make_plugin(cls, tmp_path)
    setup_keys(plugin, {_SERVICES_KEY: make_node(children=services)})
    return plugin


class TestMachineAndUserEnvironment:
    """Cases for the Environment keys every process of a machine or user inherits."""

    def test_machine_variables_are_reported_as_system(self, tmp_path: Path) -> None:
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
            (_MACHINE_PATH + r"\COR_PROFILER", _PROFILER_CLSID, AccessLevel.SYSTEM),
            (_MACHINE_PATH + r"\COR_ENABLE_PROFILING", "1", AccessLevel.SYSTEM),
        ]

    def test_user_variables_are_reported_for_their_owner(self, tmp_path: Path) -> None:
        """A per-user Environment key reaches only that user's processes."""
        plugin = make_plugin(
            CorProfiler, tmp_path, user_profiles=make_user_profiles("alice")
        )
        setup_keys(
            plugin,
            {
                _USER_KEY: make_node(
                    values={"COR_PROFILER_PATH": r"C:\Users\alice\evil_profiler.dll"}
                )
            },
        )

        assert _rows(plugin.run()) == [
            (
                r"HKU\alice\Environment\COR_PROFILER_PATH",
                r"C:\Users\alice\evil_profiler.dll",
                AccessLevel.USER,
            )
        ]

    def test_coreclr_check_reads_its_own_variable_set(self, tmp_path: Path) -> None:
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
            (_MACHINE_PATH + r"\CORECLR_PROFILER", _PROFILER_CLSID, AccessLevel.SYSTEM)
        ]

    def test_blank_variable_is_not_reported(self, tmp_path: Path) -> None:
        """A variable set to nothing names no profiler, here as in the registry key."""
        plugin = make_plugin(CorProfiler, tmp_path)
        setup_keys(plugin, {_MACHINE_KEY: make_node(values={"COR_PROFILER": "  "})})

        assert plugin.run() == []


class TestServiceEnvironment:
    """Cases for the Environment value the SCM injects into one service."""

    def test_variables_of_one_service_are_reported(self, tmp_path: Path) -> None:
        """A profiler attached to W3SVC alone loads into w3wp.exe on every IIS start."""
        service = make_node(
            name="W3SVC",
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
        block = _SERVICES_PATH + r"\W3SVC\Environment"

        assert _rows(plugin.run()) == [
            (block + r"\COR_PROFILER", _PROFILER_CLSID, AccessLevel.SYSTEM),
            (block + r"\COR_PROFILER_PATH", r"C:\inetpub\evil.dll", AccessLevel.SYSTEM),
            (block + r"\COR_ENABLE_PROFILING", "1", AccessLevel.SYSTEM),
        ]

    def test_coreclr_variables_are_read_per_service_too(self, tmp_path: Path) -> None:
        """The .NET Core variable set gets the same per-service scope."""
        service = make_node(
            name="WAS",
            values={"Environment": [r"CORECLR_PROFILER_PATH=C:\evil\core.dll"]},
        )
        plugin = _services_plugin(CoreClrProfiler, tmp_path, {"WAS": service})

        assert _rows(plugin.run()) == [
            (
                _SERVICES_PATH + r"\WAS\Environment\CORECLR_PROFILER_PATH",
                r"C:\evil\core.dll",
                AccessLevel.SYSTEM,
            )
        ]

    def test_service_without_an_environment_value_stays_quiet(
        self, tmp_path: Path
    ) -> None:
        """No service on a stock Windows 11 host defines Environment at all."""
        service = make_node(
            name="Spooler", values={"ImagePath": r"C:\Windows\System32\spoolsv.exe"}
        )
        plugin = _services_plugin(CorProfiler, tmp_path, {"Spooler": service})

        assert plugin.run() == []

    def test_entries_that_assign_nothing_stay_quiet(self, tmp_path: Path) -> None:
        """An entry with no name or no value sets no variable."""
        service = make_node(
            name="Broken",
            values={"Environment": ["COR_PROFILER", "=orphan", "COR_PROFILER_PATH=  "]},
        )
        plugin = _services_plugin(CorProfiler, tmp_path, {"Broken": service})

        assert plugin.run() == []

    def test_environment_stored_as_binary_stays_quiet(self, tmp_path: Path) -> None:
        """A block that is not text assigns nothing and does not stop the check."""
        service = make_node(
            name="Odd", values={"Environment": b"COR_PROFILER={evil}\x00"}
        )
        plugin = _services_plugin(CorProfiler, tmp_path, {"Odd": service})

        assert plugin.run() == []

    def test_services_key_is_the_key_read(self, tmp_path: Path) -> None:
        """Service subkeys are looked for below Services and nowhere else."""
        service = make_node(
            name="W3SVC", values={"Environment": ["COR_PROFILER={evil}"]}
        )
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
    service = make_node(
        name="W3SVC", values={"Environment": [r"COR_PROFILER_PATH=C:\svc.dll"]}
    )
    setup_keys(
        plugin,
        {
            _MACHINE_KEY: make_node(values={"COR_PROFILER_PATH": r"C:\machine.dll"}),
            _USER_KEY: make_node(values={"COR_PROFILER_PATH": r"C:\user.dll"}),
            _SERVICES_KEY: make_node(children={"W3SVC": service}),
        },
    )

    assert _rows(plugin.run()) == [
        (_MACHINE_PATH + r"\COR_PROFILER_PATH", r"C:\machine.dll", AccessLevel.SYSTEM),
        (r"HKU\alice\Environment\COR_PROFILER_PATH", r"C:\user.dll", AccessLevel.USER),
        (
            _SERVICES_PATH + r"\W3SVC\Environment\COR_PROFILER_PATH",
            r"C:\svc.dll",
            AccessLevel.SYSTEM,
        ),
    ]
