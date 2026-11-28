"""Tests for the IFEO Debugger, Silent Process Exit and Verifier DLL checks."""

from __future__ import annotations

import hashlib
from typing import TYPE_CHECKING

import pytest
from pyrsistencesniper.core.models import AccessLevel
from pyrsistencesniper.plugins.windows.T1546.ifeo import (
    IfeoDebugger,
    IfeoSilentProcessExit,
    IfeoVerifierDlls,
)

from .conftest import make_node, make_plugin, setup_filesystem, setup_keys

if TYPE_CHECKING:
    from pathlib import Path

    from pyrsistencesniper.core.models import Finding
    from pyrsistencesniper.windows.registry import RegistryNode

_IFEO_KEY = r"Microsoft\Windows NT\CurrentVersion\Image File Execution Options"
_SILENT_PROCESS_EXIT_KEY = r"Microsoft\Windows NT\CurrentVersion\SilentProcessExit"
_WOW64_IFEO_KEY = rf"Wow6432Node\{_IFEO_KEY}"
_WOW64_SILENT_PROCESS_EXIT_KEY = rf"Wow6432Node\{_SILENT_PROCESS_EXIT_KEY}"

_IFEO_PATH = rf"HKLM\SOFTWARE\{_IFEO_KEY}"
_WOW64_IFEO_PATH = rf"HKLM\SOFTWARE\{_WOW64_IFEO_KEY}"
_SILENT_PROCESS_EXIT_PATH = rf"HKLM\SOFTWARE\{_SILENT_PROCESS_EXIT_KEY}"

_TARGET_VERIFIER_DLLS_PATH = rf"{_IFEO_PATH}\target.exe\VerifierDlls"

_PROVIDER_DLL = "vfbasics.dll"
_EVIL_DLL = "evil.dll"


def _images(values_by_image: dict[str, dict[str, object]]) -> RegistryNode:
    """Build a key whose image subkeys hold these values."""
    return make_node(
        children={
            image: make_node(values=values) for image, values in values_by_image.items()
        }
    )


def _findings(
    check: type, tmp_path: Path, keys: dict[str, RegistryNode]
) -> list[Finding]:
    """Run a check over a SOFTWARE hive that holds these keys alone."""
    plugin = make_plugin(check, tmp_path)
    setup_keys(plugin, keys)
    return plugin.run()


def _rows(
    check: type, tmp_path: Path, keys: dict[str, RegistryNode]
) -> list[tuple[str, str, AccessLevel]]:
    """Return the path, value and access of every row a check reports over the keys."""
    return [
        (finding.path, finding.value, finding.access_gained)
        for finding in _findings(check, tmp_path, keys)
    ]


def test_debugger_of_an_image_is_a_system_row(tmp_path: Path) -> None:
    """A Debugger value under an image key is reported at its path as SYSTEM."""
    keys = {_IFEO_KEY: _images({"notepad.exe": {"Debugger": "evil.exe"}})}

    assert _rows(IfeoDebugger, tmp_path, keys) == [
        (rf"{_IFEO_PATH}\notepad.exe\Debugger", "evil.exe", AccessLevel.SYSTEM)
    ]


def test_image_key_without_a_debugger_yields_no_row(tmp_path: Path) -> None:
    """An image key holding other IFEO values yields no Debugger row."""
    keys = {_IFEO_KEY: _images({"ExtExport.exe": {"MitigationOptions": 256}})}

    assert _rows(IfeoDebugger, tmp_path, keys) == []


def test_each_image_with_a_debugger_is_its_own_row(tmp_path: Path) -> None:
    """Each hijacked image is its own row, so none hides behind the first."""
    keys = {
        _IFEO_KEY: _images(
            {"a.exe": {"Debugger": "bad1.exe"}, "b.exe": {"Debugger": "bad2.exe"}}
        )
    }

    assert _rows(IfeoDebugger, tmp_path, keys) == [
        (rf"{_IFEO_PATH}\a.exe\Debugger", "bad1.exe", AccessLevel.SYSTEM),
        (rf"{_IFEO_PATH}\b.exe\Debugger", "bad2.exe", AccessLevel.SYSTEM),
    ]


def test_debugger_in_a_use_filter_subkey_is_reported(tmp_path: Path) -> None:
    """UseFilter moves the Debugger one level down, into a filter subkey."""
    filter_key = make_node(
        values={
            "FilterFullPath": r"C:\Windows\System32\notepad.exe",
            "Debugger": r"C:\ProgramData\svc.exe",
        }
    )
    image_key = make_node(values={"UseFilter": 1}, children={"{a1b2c3d4}": filter_key})
    keys = {_IFEO_KEY: make_node(children={"notepad.exe": image_key})}

    assert _rows(IfeoDebugger, tmp_path, keys) == [
        (
            rf"{_IFEO_PATH}\notepad.exe\{{a1b2c3d4}}\Debugger",
            r"C:\ProgramData\svc.exe",
            AccessLevel.SYSTEM,
        )
    ]


def test_shipped_notepad_filters_yield_no_row(tmp_path: Path) -> None:
    """The notepad.exe filter subkeys Windows 11 ships hold no Debugger."""
    filters = {
        name: make_node(
            values={
                "AppExecutionAliasRedirect": 1,
                "AppExecutionAliasRedirectPackages": "*",
                "FilterFullPath": full_path,
            }
        )
        for name, full_path in (
            ("0", r"C:\Windows\System32\notepad.exe"),
            ("1", r"C:\Windows\SysWOW64\notepad.exe"),
            ("2", r"C:\Windows\notepad.exe"),
        )
    }
    image_key = make_node(values={"UseFilter": 1}, children=filters)
    keys = {_IFEO_KEY: make_node(children={"notepad.exe": image_key})}

    assert _rows(IfeoDebugger, tmp_path, keys) == []


def test_debugger_two_levels_below_the_image_key_is_reported(tmp_path: Path) -> None:
    """A Debugger at any depth below an image key is reported at its path."""
    inner = make_node(values={"Debugger": "evil.exe"})
    image_key = make_node(children={"outer": make_node(children={"inner": inner})})
    keys = {_IFEO_KEY: make_node(children={"notepad.exe": image_key})}

    assert _rows(IfeoDebugger, tmp_path, keys) == [
        (
            rf"{_IFEO_PATH}\notepad.exe\outer\inner\Debugger",
            "evil.exe",
            AccessLevel.SYSTEM,
        )
    ]


def test_empty_named_subkey_stays_in_the_reported_path(tmp_path: Path) -> None:
    """A subkey with an empty name, which a crafted hive can hold, stays in the path."""
    image_key = make_node(values={"Debugger": "evil.exe"})
    keys = {
        _IFEO_KEY: make_node(
            children={"": make_node(children={"notepad.exe": image_key})}
        )
    }

    assert _rows(IfeoDebugger, tmp_path, keys) == [
        (rf"{_IFEO_PATH}\\notepad.exe\Debugger", "evil.exe", AccessLevel.SYSTEM)
    ]


def test_debugger_in_the_wow6432node_view_is_a_system_row(tmp_path: Path) -> None:
    """A Debugger under the Wow6432Node IFEO key of a hive is reported there."""
    keys = {_WOW64_IFEO_KEY: _images({"setup32.exe": {"Debugger": "evil32.exe"}})}

    assert _rows(IfeoDebugger, tmp_path, keys) == [
        (
            rf"{_WOW64_IFEO_PATH}\setup32.exe\Debugger",
            "evil32.exe",
            AccessLevel.SYSTEM,
        )
    ]


def test_filter_subkey_of_the_wow6432node_view_is_searched(tmp_path: Path) -> None:
    """Filter subkeys of the Wow6432Node IFEO key are searched like native ones."""
    filter_key = make_node(
        values={
            "FilterFullPath": r"C:\Windows\SysWOW64\setup32.exe",
            "Debugger": r"C:\ProgramData\svc32.exe",
        }
    )
    image_key = make_node(values={"UseFilter": 1}, children={"{b2}": filter_key})
    keys = {_WOW64_IFEO_KEY: make_node(children={"setup32.exe": image_key})}

    assert _rows(IfeoDebugger, tmp_path, keys) == [
        (
            rf"{_WOW64_IFEO_PATH}\setup32.exe\{{b2}}\Debugger",
            r"C:\ProgramData\svc32.exe",
            AccessLevel.SYSTEM,
        )
    ]


def test_mitigation_values_of_the_wow6432node_view_yield_no_debugger_row(
    tmp_path: Path,
) -> None:
    """Mitigation values under the Wow6432Node IFEO key yield no Debugger row."""
    keys = {
        _WOW64_IFEO_KEY: _images(
            {
                "iexplore.exe": {"MitigationOptions": 256, "CFGOptions": 1},
                "ExtExport.exe": {"DisableExceptionChainValidation": 0},
            }
        )
    }

    assert _rows(IfeoDebugger, tmp_path, keys) == []


def test_debuggers_of_both_views_are_reported(tmp_path: Path) -> None:
    """The native and the Wow6432Node IFEO key are each read, the native first."""
    keys = {
        _IFEO_KEY: _images({"a.exe": {"Debugger": "bad64.exe"}}),
        _WOW64_IFEO_KEY: _images({"b.exe": {"Debugger": "bad32.exe"}}),
    }

    assert _rows(IfeoDebugger, tmp_path, keys) == [
        (rf"{_IFEO_PATH}\a.exe\Debugger", "bad64.exe", AccessLevel.SYSTEM),
        (rf"{_WOW64_IFEO_PATH}\b.exe\Debugger", "bad32.exe", AccessLevel.SYSTEM),
    ]


def test_debugger_outside_the_ifeo_keys_yields_no_row(tmp_path: Path) -> None:
    """A Debugger value under another SOFTWARE key yields no row."""
    keys = {
        r"Microsoft\Windows NT\CurrentVersion\Winlogon": _images(
            {"notepad.exe": {"Debugger": "evil.exe"}}
        )
    }

    assert _rows(IfeoDebugger, tmp_path, keys) == []


@pytest.mark.parametrize(
    ("check", "key_path", "report_path", "value_name"),
    [
        (IfeoDebugger, _IFEO_KEY, _IFEO_PATH, "Debugger"),
        (
            IfeoSilentProcessExit,
            _SILENT_PROCESS_EXIT_KEY,
            _SILENT_PROCESS_EXIT_PATH,
            "MonitorProcess",
        ),
    ],
    ids=["debugger", "monitor-process"],
)
def test_command_line_with_arguments_stays_one_row(
    tmp_path: Path, check: type, key_path: str, report_path: str, value_name: str
) -> None:
    """A Debugger or MonitorProcess command line with arguments stays one row."""
    command_line = r"C:\Windows\System32\cmd.exe /c C:\ProgramData\run.bat"
    keys = {key_path: _images({"notepad.exe": {value_name: command_line}})}

    assert _rows(check, tmp_path, keys) == [
        (rf"{report_path}\notepad.exe\{value_name}", command_line, AccessLevel.SYSTEM)
    ]


@pytest.mark.parametrize(
    ("check", "key_path", "value_name"),
    [
        (IfeoDebugger, _IFEO_KEY, "Debugger"),
        (IfeoSilentProcessExit, _SILENT_PROCESS_EXIT_KEY, "MonitorProcess"),
        (IfeoVerifierDlls, _IFEO_KEY, "VerifierDlls"),
    ],
    ids=["debugger", "monitor-process", "verifier-dlls"],
)
def test_blank_value_yields_no_row(
    tmp_path: Path, check: type, key_path: str, value_name: str
) -> None:
    """A value holding blanks alone names nothing and yields no row."""
    keys = {key_path: _images({"notepad.exe": {value_name: " \t "}})}

    assert _rows(check, tmp_path, keys) == []


def test_monitor_process_of_an_image_is_a_system_row(tmp_path: Path) -> None:
    """A MonitorProcess value under an image key is reported at its path as SYSTEM."""
    keys = {
        _SILENT_PROCESS_EXIT_KEY: _images({"calc.exe": {"MonitorProcess": "bad.exe"}})
    }

    assert _rows(IfeoSilentProcessExit, tmp_path, keys) == [
        (
            rf"{_SILENT_PROCESS_EXIT_PATH}\calc.exe\MonitorProcess",
            "bad.exe",
            AccessLevel.SYSTEM,
        )
    ]


def test_monitor_process_description_names_what_arms_it(tmp_path: Path) -> None:
    """The row names the ReportingMode and GlobalFlag bits the monitor runs under."""
    keys = {
        _SILENT_PROCESS_EXIT_KEY: _images({"calc.exe": {"MonitorProcess": "bad.exe"}})
    }

    findings = _findings(IfeoSilentProcessExit, tmp_path, keys)

    assert [finding.description for finding in findings] == [
        "A SilentProcessExit MonitorProcess value names a program Windows starts when "
        "the monitored process exits. It runs when the key's ReportingMode has bit "
        "0x1 and the image's IFEO GlobalFlag has 0x200. A 32-bit process is "
        "configured through the Wow6432Node view."
    ]


def test_image_key_without_a_monitor_process_yields_no_row(tmp_path: Path) -> None:
    """A SilentProcessExit image key without MonitorProcess yields no row."""
    keys = {
        _SILENT_PROCESS_EXIT_KEY: _images(
            {"calc.exe": {"ReportingMode": 1, "IgnoreSelfExits": 1}}
        )
    }

    assert _rows(IfeoSilentProcessExit, tmp_path, keys) == []


def test_monitor_process_in_a_nested_subkey_is_reported(tmp_path: Path) -> None:
    """A MonitorProcess in a subkey of an image key is reported at its own path."""
    nested = make_node(values={"MonitorProcess": "bad.exe"})
    image_key = make_node(values={"ReportingMode": 1}, children={"{f1}": nested})
    keys = {_SILENT_PROCESS_EXIT_KEY: make_node(children={"calc.exe": image_key})}

    assert _rows(IfeoSilentProcessExit, tmp_path, keys) == [
        (
            rf"{_SILENT_PROCESS_EXIT_PATH}\calc.exe\{{f1}}\MonitorProcess",
            "bad.exe",
            AccessLevel.SYSTEM,
        )
    ]


def test_nested_dump_settings_yield_no_row(tmp_path: Path) -> None:
    """Dump settings in a subkey of an image key yield no MonitorProcess row."""
    nested = make_node(values={"LocalDumpFolder": r"C:\Dumps", "DumpType": 2})
    image_key = make_node(values={"ReportingMode": 1}, children={"{f1}": nested})
    keys = {_SILENT_PROCESS_EXIT_KEY: make_node(children={"calc.exe": image_key})}

    assert _rows(IfeoSilentProcessExit, tmp_path, keys) == []


def test_monitor_process_in_the_wow6432node_view_is_a_system_row(
    tmp_path: Path,
) -> None:
    """A monitor a 32-bit program writes lands under Wow6432Node and is read there."""
    keys = {
        _WOW64_SILENT_PROCESS_EXIT_KEY: _images(
            {"legacy32.exe": {"MonitorProcess": "bad32.exe"}}
        )
    }

    assert _rows(IfeoSilentProcessExit, tmp_path, keys) == [
        (
            rf"HKLM\SOFTWARE\{_WOW64_SILENT_PROCESS_EXIT_KEY}"
            r"\legacy32.exe\MonitorProcess",
            "bad32.exe",
            AccessLevel.SYSTEM,
        )
    ]


def test_dump_settings_of_the_wow6432node_view_yield_no_row(tmp_path: Path) -> None:
    """Dump settings under the Wow6432Node SilentProcessExit key yield no row."""
    keys = {
        _WOW64_SILENT_PROCESS_EXIT_KEY: _images(
            {"legacy32.exe": {"ReportingMode": 2, "LocalDumpFolder": r"C:\Dumps"}}
        )
    }

    assert _rows(IfeoSilentProcessExit, tmp_path, keys) == []


@pytest.mark.parametrize(
    "image_values",
    [
        {"VerifierDlls": _EVIL_DLL, "GlobalFlag": 0x100},
        {"VerifierDlls": _EVIL_DLL, "GlobalFlag": 0x300},
        {"VerifierDlls": _EVIL_DLL, "GlobalFlag": "0x100"},
        {"VerifierDlls": _EVIL_DLL},
    ],
    ids=["dword-flag", "flag-among-other-bits", "string-flag", "no-flag"],
)
def test_verifier_dlls_is_a_system_row_whatever_the_global_flag(
    tmp_path: Path, image_values: dict[str, object]
) -> None:
    """VerifierDlls is reported with GlobalFlag as a DWORD, as a string or absent."""
    keys = {_IFEO_KEY: _images({"target.exe": image_values})}

    assert _rows(IfeoVerifierDlls, tmp_path, keys) == [
        (_TARGET_VERIFIER_DLLS_PATH, _EVIL_DLL, AccessLevel.SYSTEM)
    ]


@pytest.mark.parametrize(
    "separator", [" ", "\t", " \t "], ids=["space", "tab", "blank-run"]
)
def test_each_dll_of_a_verifier_dlls_list_is_its_own_row(
    tmp_path: Path, separator: str
) -> None:
    """Each DLL of a VerifierDlls list is its own row, split at spaces and tabs."""
    image_values = {
        "VerifierDlls": f"{_PROVIDER_DLL}{separator}{_EVIL_DLL}",
        "GlobalFlag": 0x100,
    }
    keys = {_IFEO_KEY: _images({"target.exe": image_values})}

    assert _rows(IfeoVerifierDlls, tmp_path, keys) == [
        (_TARGET_VERIFIER_DLLS_PATH, _PROVIDER_DLL, AccessLevel.SYSTEM),
        (_TARGET_VERIFIER_DLLS_PATH, _EVIL_DLL, AccessLevel.SYSTEM),
    ]


def test_each_listed_verifier_dll_resolves_to_its_own_file(tmp_path: Path) -> None:
    """A DLL listed after a System32 provider is resolved and hashed on its own."""
    plugin = make_plugin(IfeoVerifierDlls, tmp_path)
    payload_dll = r"C:\ProgramData\evil.dll"
    image_values = {"VerifierDlls": f"{_PROVIDER_DLL}\t{payload_dll}"}
    setup_keys(plugin, {_IFEO_KEY: _images({"target.exe": image_values})})
    setup_filesystem(
        plugin,
        {
            rf"Windows\System32\{_PROVIDER_DLL}": b"MZ verifier provider",
            r"ProgramData\evil.dll": b"MZ payload",
        },
    )

    resolved = [plugin.context.resolve(finding) for finding in plugin.run()]

    assert [
        (finding.value, finding.exists, finding.sha256) for finding in resolved
    ] == [
        (_PROVIDER_DLL, True, hashlib.sha256(b"MZ verifier provider").hexdigest()),
        (payload_dll, True, hashlib.sha256(b"MZ payload").hexdigest()),
    ]


@pytest.mark.parametrize(
    ("raw_value", "text"),
    [
        ([_PROVIDER_DLL, _EVIL_DLL], f"{_PROVIDER_DLL}, {_EVIL_DLL}"),
        (b"\x01\x02", "01 02"),
    ],
    ids=["multi-string", "binary"],
)
def test_verifier_dlls_of_another_type_stays_one_row(
    tmp_path: Path, raw_value: object, text: str
) -> None:
    """A REG_MULTI_SZ or REG_BINARY VerifierDlls value stays one row of its text."""
    keys = {_IFEO_KEY: _images({"target.exe": {"VerifierDlls": raw_value}})}

    assert _rows(IfeoVerifierDlls, tmp_path, keys) == [
        (_TARGET_VERIFIER_DLLS_PATH, text, AccessLevel.SYSTEM)
    ]


def test_verifier_dlls_in_a_filter_subkey_is_reported(tmp_path: Path) -> None:
    """VerifierDlls inside a filter subkey is reported at the subkey's path."""
    filter_key = make_node(
        values={
            "FilterFullPath": r"C:\Windows\explorer.exe",
            "VerifierDlls": _EVIL_DLL,
            "GlobalFlag": "0x100",
        }
    )
    image_key = make_node(values={"UseFilter": 1}, children={"{f1}": filter_key})
    keys = {_IFEO_KEY: make_node(children={"explorer.exe": image_key})}

    assert _rows(IfeoVerifierDlls, tmp_path, keys) == [
        (
            rf"{_IFEO_PATH}\explorer.exe\{{f1}}\VerifierDlls",
            _EVIL_DLL,
            AccessLevel.SYSTEM,
        )
    ]


def test_global_flag_without_verifier_dlls_yields_no_row(tmp_path: Path) -> None:
    """GlobalFlag alone is a debugging setting with no DLL to load."""
    keys = {_IFEO_KEY: _images({"target.exe": {"GlobalFlag": 0x100}})}

    assert _rows(IfeoVerifierDlls, tmp_path, keys) == []


def test_shipped_mitigation_values_yield_no_verifier_dlls_row(tmp_path: Path) -> None:
    """Mitigation values a Windows Server 2019 hive holds under IFEO yield no row."""
    keys = {
        _IFEO_KEY: _images(
            {
                "iexplore.exe": {
                    "MitigationOptions": 256,
                    "DisableUserModeCallbackFilter": 1,
                },
                "svchost.exe": {"MinimumStackCommitInBytes": 32768},
            }
        )
    }

    assert _rows(IfeoVerifierDlls, tmp_path, keys) == []


def test_verifier_dlls_in_the_wow6432node_view_is_a_system_row(tmp_path: Path) -> None:
    """VerifierDlls under the Wow6432Node IFEO key of a hive is reported there."""
    keys = {
        _WOW64_IFEO_KEY: _images(
            {"legacy32.exe": {"VerifierDlls": "evil32.dll", "GlobalFlag": 0x100}}
        )
    }

    assert _rows(IfeoVerifierDlls, tmp_path, keys) == [
        (
            rf"{_WOW64_IFEO_PATH}\legacy32.exe\VerifierDlls",
            "evil32.dll",
            AccessLevel.SYSTEM,
        )
    ]


def test_mitigation_values_of_the_wow6432node_view_yield_no_verifier_dlls_row(
    tmp_path: Path,
) -> None:
    """Mitigation values under the Wow6432Node IFEO key yield no VerifierDlls row."""
    keys = {
        _WOW64_IFEO_KEY: _images(
            {
                "ielowutil.exe": {"MitigationOptions": 256},
                "msfeedssync.exe": {"ImageExpansionMitigation": 0},
            }
        )
    }

    assert _rows(IfeoVerifierDlls, tmp_path, keys) == []


def test_verifier_dlls_outside_the_ifeo_keys_yields_no_row(tmp_path: Path) -> None:
    """A VerifierDlls value under another SOFTWARE key yields no row."""
    keys = {
        r"Microsoft\Windows NT\CurrentVersion\Winlogon": _images(
            {"target.exe": {"VerifierDlls": _EVIL_DLL}}
        )
    }

    assert _rows(IfeoVerifierDlls, tmp_path, keys) == []
