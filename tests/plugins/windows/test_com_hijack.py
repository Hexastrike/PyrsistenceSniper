"""Tests for the ComHijack check, whose id is com_treat_as."""

from __future__ import annotations

from typing import TYPE_CHECKING

import pytest
from pyrsistencesniper.core.models import AccessLevel, Finding, Severity
from pyrsistencesniper.plugins.windows.T1546.com_hijack import ComHijack
from pyrsistencesniper.windows.registry import RegistryNode

from .conftest import (
    key_lookup,
    make_node,
    make_plugin,
    make_user_profiles,
    setup_keys,
    shipped_profile,
)

if TYPE_CHECKING:
    from pathlib import Path

_MACHINE_NATIVE_KEY = r"Classes\CLSID"
_MACHINE_WOW64_KEY = r"Classes\Wow6432Node\CLSID"
_USRCLASS_NATIVE_KEY = "CLSID"
_USRCLASS_WOW64_KEY = r"Wow6432Node\CLSID"

_MACHINE_NATIVE_PATH = r"HKLM\SOFTWARE\Classes\CLSID"
_MACHINE_WOW64_PATH = r"HKLM\SOFTWARE\Classes\Wow6432Node\CLSID"
_ALICE_NATIVE_PATH = r"HKU\alice\Software\Classes\CLSID"
_ALICE_WOW64_PATH = r"HKU\alice\Software\Classes\Wow6432Node\CLSID"

_SOURCE = "{SOURCE}"
_TARGET = "{TARGET}"
_EVIL = "{EVIL}"
_SHARED = "{SHARED}"

_EVIL_DLL = r"C:\Users\bob\AppData\Local\evil.dll"
_SHELL32_DLL = r"C:\Windows\system32\shell32.dll"
_USER_VARIABLE_DLL = r"%LOCALAPPDATA%\evil.dll"
_ALICE_EXPANDED_DLL = r"C:\Users\alice\AppData\Local\evil.dll"
_SERVER64_DLL = r"C:\Windows\System32\server64.dll"
_ALICE_SERVER32_DLL = r"C:\Users\alice\server32.dll"

_EXCEL_SOURCE = "{00020810-0000-0000-C000-000000000046}"
_EXCEL_TARGET = "{00020820-0000-0000-C000-000000000046}"
_PACKAGER_SOURCE = "{00020C01-0000-0000-C000-000000000046}"
_PACKAGER_TARGET = "{F20DA720-C02F-11CE-927B-0800095AE340}"
_UNKNOWN_CLSID = "{DEADBEEF-1111-2222-3333-444444444444}"


def _clsid(name: str, **subkeys: str) -> RegistryNode:
    """Build one CLSID key whose named subkeys each carry a (Default) value."""
    return make_node(
        name=name,
        children={
            subkey: make_node(values={"(Default)": value})
            for subkey, value in subkeys.items()
        },
    )


def _clsid_tree(*clsid_nodes: RegistryNode) -> RegistryNode:
    """Build a CLSID container key holding the given CLSID subkeys."""
    return make_node(children={node.name: node for node in clsid_nodes})


def _setup_hive_files(
    plugin: object, keys_by_file: dict[object, dict[str, object]]
) -> None:
    """Answer the key paths wired to each hive file, and None out of any other file."""
    lookups = {hive_file: key_lookup(keys) for hive_file, keys in keys_by_file.items()}

    def _open_hive(hive_file: Path) -> Path:
        """Stand in for an opened hive by the path of its file."""
        return hive_file

    def _open_key(hive: Path, key_path: str) -> object | None:
        """Answer a key path out of the keys wired to the opened hive file."""
        lookup = lookups.get(hive)
        return None if lookup is None else lookup(hive, key_path)

    plugin.registry.open_hive.side_effect = _open_hive
    plugin.registry.open_key.side_effect = _open_key


def test_native_view_treatas_is_reported(tmp_path: Path) -> None:
    """A TreatAs under the 64-bit machine CLSID key is reported at its path."""
    plugin = make_plugin(ComHijack, tmp_path)
    setup_keys(
        plugin, {_MACHINE_NATIVE_KEY: _clsid_tree(_clsid(_SOURCE, TreatAs=_EVIL))}
    )

    findings = plugin.run()

    assert [
        (finding.path, finding.value, finding.access_gained) for finding in findings
    ] == [(rf"{_MACHINE_NATIVE_PATH}\{_SOURCE}\TreatAs", _EVIL, AccessLevel.SYSTEM)]


def test_wow6432node_view_treatas_is_reported(tmp_path: Path) -> None:
    """A TreatAs under the machine's Wow6432Node CLSID key is reported as well."""
    clsid = "{0002DF01-0000-0000-C000-000000000046}"
    plugin = make_plugin(ComHijack, tmp_path)
    setup_keys(plugin, {_MACHINE_WOW64_KEY: _clsid_tree(_clsid(clsid, TreatAs=_EVIL))})

    findings = plugin.run()

    assert [(finding.path, finding.access_gained) for finding in findings] == [
        (rf"{_MACHINE_WOW64_PATH}\{clsid}\TreatAs", AccessLevel.SYSTEM)
    ]


def test_both_machine_views_are_reported_separately(tmp_path: Path) -> None:
    """The same CLSID redirected in both machine views yields one row per view."""
    plugin = make_plugin(ComHijack, tmp_path)
    setup_keys(
        plugin,
        {
            _MACHINE_NATIVE_KEY: _clsid_tree(_clsid(_SOURCE, TreatAs=_EVIL)),
            _MACHINE_WOW64_KEY: _clsid_tree(_clsid(_SOURCE, TreatAs=_EVIL)),
        },
    )

    assert [finding.path for finding in plugin.run()] == [
        rf"{_MACHINE_NATIVE_PATH}\{_SOURCE}\TreatAs",
        rf"{_MACHINE_WOW64_PATH}\{_SOURCE}\TreatAs",
    ]


def test_clsid_without_treatas_is_quiet(tmp_path: Path) -> None:
    """A CLSID key without a TreatAs subkey yields no row."""
    plugin = make_plugin(ComHijack, tmp_path)
    setup_keys(plugin, {_MACHINE_NATIVE_KEY: _clsid_tree(_clsid("{NORMAL}"))})

    assert plugin.run() == []


def test_treatas_with_empty_default_is_quiet(tmp_path: Path) -> None:
    """A TreatAs holding a blank (Default) redirects nothing and yields no row."""
    plugin = make_plugin(ComHijack, tmp_path)
    setup_keys(plugin, {_MACHINE_NATIVE_KEY: _clsid_tree(_clsid(_SOURCE, TreatAs=""))})

    assert plugin.run() == []


def test_machine_server_registration_is_quiet(tmp_path: Path) -> None:
    """A machine CLSID's own server registration yields no row."""
    plugin = make_plugin(ComHijack, tmp_path)
    setup_keys(
        plugin,
        {
            _MACHINE_NATIVE_KEY: _clsid_tree(
                _clsid("{STOCK}", InprocServer32=_SHELL32_DLL)
            )
        },
    )

    assert plugin.run() == []


def test_usrclass_treatas_is_reported(tmp_path: Path) -> None:
    """A TreatAs in a user's UsrClass.dat is reported under the user's classes key."""
    plugin = make_plugin(ComHijack, tmp_path, user_profiles=make_user_profiles("alice"))
    setup_keys(
        plugin, {_USRCLASS_NATIVE_KEY: _clsid_tree(_clsid(_SOURCE, TreatAs=_EVIL))}
    )

    findings = plugin.run()

    assert [(finding.path, finding.access_gained) for finding in findings] == [
        (rf"{_ALICE_NATIVE_PATH}\{_SOURCE}\TreatAs", AccessLevel.USER)
    ]


def test_users_treat_as_row_describes_the_programs_it_redirects(tmp_path: Path) -> None:
    """A user's TreatAs redirects the programs reading its classes; the row says so."""
    plugin = make_plugin(ComHijack, tmp_path, user_profiles=make_user_profiles("alice"))
    setup_keys(
        plugin, {_USRCLASS_NATIVE_KEY: _clsid_tree(_clsid(_SOURCE, TreatAs=_EVIL))}
    )

    assert [finding.description for finding in plugin.run()] == [
        "A TreatAs subkey under a CLSID redirects activation of that COM class to "
        "the CLSID it names, so the programs that read these classes run the "
        "substitute's server."
    ]


def test_usrclass_wow6432node_treatas_is_reported(tmp_path: Path) -> None:
    """A TreatAs below a user's Wow6432Node CLSID key is reported as the user's."""
    plugin = make_plugin(ComHijack, tmp_path, user_profiles=make_user_profiles("alice"))
    setup_keys(
        plugin, {_USRCLASS_WOW64_KEY: _clsid_tree(_clsid(_SOURCE, TreatAs=_EVIL))}
    )

    assert [finding.path for finding in plugin.run()] == [
        rf"{_ALICE_WOW64_PATH}\{_SOURCE}\TreatAs"
    ]


def test_classes_key_of_ntuser_dat_yields_no_row(tmp_path: Path) -> None:
    """UsrClass.dat holds a user's classes, so NTUSER.DAT's classes key is skipped."""
    plugin = make_plugin(ComHijack, tmp_path, user_profiles=make_user_profiles("alice"))
    setup_keys(
        plugin,
        {r"SOFTWARE\Classes\CLSID": _clsid_tree(_clsid(_SOURCE, TreatAs=_EVIL))},
    )

    assert plugin.run() == []


def test_shadowing_inproc_server_is_reported(tmp_path: Path) -> None:
    """A per-user InprocServer32 on a machine class is reported as shadowing it."""
    machine_clsid = "{FBEB8A05-BEEE-4442-804E-409D6C4515E9}"
    user_clsid = machine_clsid.lower()
    plugin = make_plugin(ComHijack, tmp_path, user_profiles=make_user_profiles("alice"))
    setup_keys(
        plugin,
        {
            _MACHINE_NATIVE_KEY: _clsid_tree(
                _clsid(machine_clsid, InprocServer32=_SHELL32_DLL)
            ),
            _USRCLASS_NATIVE_KEY: _clsid_tree(
                _clsid(user_clsid, InprocServer32=_EVIL_DLL)
            ),
        },
    )

    findings = plugin.run()

    assert [
        (finding.path, finding.value, finding.access_gained) for finding in findings
    ] == [
        (
            rf"{_ALICE_NATIVE_PATH}\{user_clsid}\InprocServer32",
            _EVIL_DLL,
            AccessLevel.USER,
        )
    ]
    assert findings[0].description == (
        "A per-user CLSID registers a COM server for a class that is also "
        "registered machine-wide. COM reads the user's classes before the machine's, "
        "so the user's programs that use the class load this server, and writing it "
        "requires no administrator rights."
    )


def test_shadowing_local_server_is_reported(tmp_path: Path) -> None:
    """A per-user LocalServer32 on a machine-registered class is reported as well."""
    plugin = make_plugin(ComHijack, tmp_path, user_profiles=make_user_profiles("alice"))
    setup_keys(
        plugin,
        {
            _MACHINE_NATIVE_KEY: _clsid_tree(
                _clsid(_SHARED, LocalServer32=r"C:\Windows\system32\wbem.exe")
            ),
            _USRCLASS_NATIVE_KEY: _clsid_tree(
                _clsid(_SHARED, LocalServer32=r"C:\Users\bob\evil.exe")
            ),
        },
    )

    assert [(finding.path, finding.value) for finding in plugin.run()] == [
        (rf"{_ALICE_NATIVE_PATH}\{_SHARED}\LocalServer32", r"C:\Users\bob\evil.exe")
    ]


def test_shadowing_the_machine_wow64_view_is_reported(tmp_path: Path) -> None:
    """A class registered only in the 32-bit machine view is shadowed there too."""
    plugin = make_plugin(ComHijack, tmp_path, user_profiles=make_user_profiles("alice"))
    setup_keys(
        plugin,
        {
            _MACHINE_WOW64_KEY: _clsid_tree(
                _clsid(_SHARED, InprocServer32=r"C:\Windows\SysWOW64\shell32.dll")
            ),
            _USRCLASS_WOW64_KEY: _clsid_tree(_clsid(_SHARED, InprocServer32=_EVIL_DLL)),
        },
    )

    assert [finding.path for finding in plugin.run()] == [
        rf"{_ALICE_WOW64_PATH}\{_SHARED}\InprocServer32"
    ]


def test_per_user_only_server_registration_is_quiet(tmp_path: Path) -> None:
    """An application's own per-user class, OneDrive's here, shadows nothing."""
    plugin = make_plugin(ComHijack, tmp_path, user_profiles=make_user_profiles("alice"))
    setup_keys(
        plugin,
        {
            _MACHINE_NATIVE_KEY: _clsid_tree(
                _clsid("{UNRELATED}", InprocServer32=r"C:\Windows\system32\ole32.dll")
            ),
            _USRCLASS_NATIVE_KEY: _clsid_tree(
                _clsid(
                    "{20894375-46AE-46E2-BAFD-CB38975CDCE6}",
                    InprocServer32=(
                        r"C:\Users\alice\AppData\Local\Microsoft\OneDrive"
                        r"\26.150.0804.0011\FileSyncShell64.dll"
                    ),
                )
            ),
        },
    )

    assert plugin.run() == []


def test_inproc_server_target_is_expanded(tmp_path: Path) -> None:
    """An InprocServer32 target is expanded and recorded for resolution."""
    plugin = make_plugin(ComHijack, tmp_path)
    setup_keys(
        plugin,
        {
            _MACHINE_NATIVE_KEY: _clsid_tree(
                _clsid(_SOURCE, TreatAs=_TARGET),
                _clsid(_TARGET, InprocServer32=r"%SystemRoot%\system32\packager.dll"),
            )
        },
    )

    assert [finding.resolve_target for finding in plugin.run()] == [
        r"C:\Windows\system32\packager.dll"
    ]


def test_unquoted_local_server_keeps_its_spaces(tmp_path: Path) -> None:
    """An unquoted LocalServer32 path with spaces is resolved whole."""
    executable = r"C:\Program Files\Microsoft Office\Root\Office16\EXCEL.EXE"
    plugin = make_plugin(ComHijack, tmp_path)
    setup_keys(
        plugin,
        {
            _MACHINE_NATIVE_KEY: _clsid_tree(
                _clsid(_SOURCE, TreatAs=_TARGET),
                _clsid(_TARGET, LocalServer32=executable),
            )
        },
    )

    assert [finding.resolve_target for finding in plugin.run()] == [executable]


@pytest.mark.parametrize(
    ("server", "target"),
    [
        pytest.param(
            r"%ComSpec% /c C:\Users\Public\evil.bat",
            r"C:\Users\Public\evil.bat",
            id="comspec_runs_a_script",
        ),
        pytest.param(
            r"%ProgramFiles%\App\app.exe /automation",
            r"C:\Program Files\App\app.exe",
            id="program_files_without_quotes",
        ),
    ],
)
def test_local_server_variables_expand_before_the_line_is_read(
    tmp_path: Path, server: str, target: str
) -> None:
    """A LocalServer32 line names what it runs once its variables are expanded."""
    plugin = make_plugin(ComHijack, tmp_path)
    setup_keys(
        plugin,
        {
            _MACHINE_NATIVE_KEY: _clsid_tree(
                _clsid(_SOURCE, TreatAs=_TARGET),
                _clsid(_TARGET, LocalServer32=server),
            )
        },
    )

    assert [finding.resolve_target for finding in plugin.run()] == [target]


def test_dangling_target_resolves_to_nothing(tmp_path: Path) -> None:
    """A TreatAs target registered nowhere leaves resolve_target empty."""
    plugin = make_plugin(ComHijack, tmp_path)
    setup_keys(
        plugin,
        {_MACHINE_NATIVE_KEY: _clsid_tree(_clsid(_SOURCE, TreatAs="{MISSING}"))},
    )

    assert [finding.resolve_target for finding in plugin.run()] == [""]


def test_target_registered_only_per_user_is_resolved(tmp_path: Path) -> None:
    """A machine TreatAs whose target only a user registers resolves in that class."""
    plugin = make_plugin(ComHijack, tmp_path, user_profiles=make_user_profiles("alice"))
    setup_keys(
        plugin,
        {
            _MACHINE_NATIVE_KEY: _clsid_tree(_clsid(_SOURCE, TreatAs=_TARGET)),
            _USRCLASS_NATIVE_KEY: _clsid_tree(
                _clsid(_TARGET, InprocServer32=_EVIL_DLL)
            ),
        },
    )

    assert [finding.resolve_target for finding in plugin.run()] == [_EVIL_DLL]


def test_machine_treat_as_resolves_the_machines_registration_first(
    tmp_path: Path,
) -> None:
    """A machine TreatAs target resolves in the machine's classes before a user's."""
    plugin = make_plugin(ComHijack, tmp_path, user_profiles=make_user_profiles("alice"))
    setup_keys(
        plugin,
        {
            _MACHINE_NATIVE_KEY: _clsid_tree(
                _clsid(_SOURCE, TreatAs=_TARGET),
                _clsid(_TARGET, InprocServer32=_SHELL32_DLL),
            ),
            _USRCLASS_NATIVE_KEY: _clsid_tree(
                _clsid(_TARGET, InprocServer32=_EVIL_DLL)
            ),
        },
    )

    assert [(finding.path, finding.resolve_target) for finding in plugin.run()] == [
        (rf"{_MACHINE_NATIVE_PATH}\{_SOURCE}\TreatAs", _SHELL32_DLL),
        (rf"{_ALICE_NATIVE_PATH}\{_TARGET}\InprocServer32", ""),
    ]


def test_users_treat_as_resolves_the_users_own_registration_first(
    tmp_path: Path,
) -> None:
    """COM reads a user's classes before the machine's, so the user's server wins."""
    plugin = make_plugin(ComHijack, tmp_path, user_profiles=make_user_profiles("alice"))
    setup_keys(
        plugin,
        {
            _MACHINE_NATIVE_KEY: _clsid_tree(
                _clsid(_TARGET, InprocServer32=_SHELL32_DLL)
            ),
            _USRCLASS_NATIVE_KEY: _clsid_tree(
                _clsid(_SOURCE, TreatAs=_TARGET),
                _clsid(_TARGET, InprocServer32=_EVIL_DLL),
            ),
        },
    )

    assert [(finding.path, finding.resolve_target) for finding in plugin.run()] == [
        (rf"{_ALICE_NATIVE_PATH}\{_SOURCE}\TreatAs", _EVIL_DLL),
        (rf"{_ALICE_NATIVE_PATH}\{_TARGET}\InprocServer32", ""),
    ]


def test_users_treat_as_resolves_in_the_machines_classes_without_its_own(
    tmp_path: Path,
) -> None:
    """A user's TreatAs target registered only machine-wide resolves to that server."""
    plugin = make_plugin(ComHijack, tmp_path, user_profiles=make_user_profiles("alice"))
    setup_keys(
        plugin,
        {
            _MACHINE_NATIVE_KEY: _clsid_tree(
                _clsid(_TARGET, InprocServer32=_SHELL32_DLL)
            ),
            _USRCLASS_NATIVE_KEY: _clsid_tree(_clsid(_SOURCE, TreatAs=_TARGET)),
        },
    )

    assert [(finding.path, finding.resolve_target) for finding in plugin.run()] == [
        (rf"{_ALICE_NATIVE_PATH}\{_SOURCE}\TreatAs", _SHELL32_DLL)
    ]


def test_target_key_without_a_server_falls_through_to_the_machines(
    tmp_path: Path,
) -> None:
    """A user's target key holding no server key leaves the machine's server to load."""
    plugin = make_plugin(ComHijack, tmp_path, user_profiles=make_user_profiles("alice"))
    setup_keys(
        plugin,
        {
            _MACHINE_NATIVE_KEY: _clsid_tree(
                _clsid(_TARGET, InprocServer32=_SHELL32_DLL)
            ),
            _USRCLASS_NATIVE_KEY: _clsid_tree(
                _clsid(_SOURCE, TreatAs=_TARGET),
                _clsid(_TARGET, ProgID="Vendor.Class.1"),
            ),
        },
    )

    assert [(finding.path, finding.resolve_target) for finding in plugin.run()] == [
        (rf"{_ALICE_NATIVE_PATH}\{_SOURCE}\TreatAs", _SHELL32_DLL)
    ]


def test_users_treat_as_skips_another_users_registration(tmp_path: Path) -> None:
    """A user's TreatAs target is sought in that user's and the machine's classes."""
    alice, bob = make_user_profiles("alice", "bob")
    plugin = make_plugin(ComHijack, tmp_path, user_profiles=[alice, bob])
    _setup_hive_files(
        plugin,
        {
            alice.usrclass_path: {
                _USRCLASS_NATIVE_KEY: _clsid_tree(_clsid(_SOURCE, TreatAs=_TARGET))
            },
            bob.usrclass_path: {
                _USRCLASS_NATIVE_KEY: _clsid_tree(
                    _clsid(_TARGET, InprocServer32=_EVIL_DLL)
                )
            },
        },
    )

    assert [(finding.path, finding.resolve_target) for finding in plugin.run()] == [
        (rf"{_ALICE_NATIVE_PATH}\{_SOURCE}\TreatAs", "")
    ]


def test_32_bit_treat_as_resolves_in_the_32_bit_view_first(tmp_path: Path) -> None:
    """A TreatAs that 32-bit programs read resolves its target below Wow6432Node."""
    wow64_dll = r"C:\Windows\SysWOW64\server32.dll"
    plugin = make_plugin(ComHijack, tmp_path)
    setup_keys(
        plugin,
        {
            _MACHINE_NATIVE_KEY: _clsid_tree(
                _clsid(_TARGET, InprocServer32=_SERVER64_DLL)
            ),
            _MACHINE_WOW64_KEY: _clsid_tree(
                _clsid(_SOURCE, TreatAs=_TARGET),
                _clsid(_TARGET, InprocServer32=wow64_dll),
            ),
        },
    )

    assert [(finding.path, finding.resolve_target) for finding in plugin.run()] == [
        (rf"{_MACHINE_WOW64_PATH}\{_SOURCE}\TreatAs", wow64_dll)
    ]


def test_machine_32_bit_treat_as_resolves_in_a_users_32_bit_view_first(
    tmp_path: Path,
) -> None:
    """A 32-bit machine TreatAs takes the 32-bit server of a user registering both."""
    plugin = make_plugin(ComHijack, tmp_path, user_profiles=make_user_profiles("alice"))
    setup_keys(
        plugin,
        {
            _MACHINE_WOW64_KEY: _clsid_tree(_clsid(_SOURCE, TreatAs=_TARGET)),
            _USRCLASS_NATIVE_KEY: _clsid_tree(
                _clsid(_TARGET, InprocServer32=r"C:\Users\alice\server64.dll")
            ),
            _USRCLASS_WOW64_KEY: _clsid_tree(
                _clsid(_TARGET, InprocServer32=_ALICE_SERVER32_DLL)
            ),
        },
    )

    assert [(finding.path, finding.resolve_target) for finding in plugin.run()] == [
        (rf"{_MACHINE_WOW64_PATH}\{_SOURCE}\TreatAs", _ALICE_SERVER32_DLL)
    ]


def test_machine_32_bit_treat_as_takes_a_users_32_bit_server_over_a_64_bit_one(
    tmp_path: Path,
) -> None:
    """A 32-bit TreatAs takes a user's 32-bit server over the machine's 64-bit one."""
    plugin = make_plugin(ComHijack, tmp_path, user_profiles=make_user_profiles("alice"))
    setup_keys(
        plugin,
        {
            _MACHINE_NATIVE_KEY: _clsid_tree(
                _clsid(_TARGET, InprocServer32=_SERVER64_DLL)
            ),
            _MACHINE_WOW64_KEY: _clsid_tree(_clsid(_SOURCE, TreatAs=_TARGET)),
            _USRCLASS_WOW64_KEY: _clsid_tree(
                _clsid(_TARGET, InprocServer32=_ALICE_SERVER32_DLL)
            ),
        },
    )

    assert [(finding.path, finding.resolve_target) for finding in plugin.run()] == [
        (rf"{_MACHINE_WOW64_PATH}\{_SOURCE}\TreatAs", _ALICE_SERVER32_DLL),
        (rf"{_ALICE_WOW64_PATH}\{_TARGET}\InprocServer32", ""),
    ]


def test_treat_as_target_of_the_other_bitness_is_resolved(tmp_path: Path) -> None:
    """A target whose local server only the other view registers resolves there."""
    executable = r"C:\Program Files (x86)\Vendor\server.exe"
    plugin = make_plugin(ComHijack, tmp_path)
    setup_keys(
        plugin,
        {
            _MACHINE_NATIVE_KEY: _clsid_tree(_clsid(_SOURCE, TreatAs=_TARGET)),
            _MACHINE_WOW64_KEY: _clsid_tree(_clsid(_TARGET, LocalServer32=executable)),
        },
    )

    assert [finding.resolve_target for finding in plugin.run()] == [executable]


def test_other_bitness_target_resolves_its_local_server_over_its_dll(
    tmp_path: Path,
) -> None:
    """A target only the other view registers resolves to its local server first."""
    dll = r"C:\Program Files (x86)\Vendor\server32.dll"
    executable = r"C:\Program Files (x86)\Vendor\server.exe"
    plugin = make_plugin(ComHijack, tmp_path)
    setup_keys(
        plugin,
        {
            _MACHINE_NATIVE_KEY: _clsid_tree(_clsid(_SOURCE, TreatAs=_TARGET)),
            _MACHINE_WOW64_KEY: _clsid_tree(
                _clsid(_TARGET, InprocServer32=dll, LocalServer32=executable)
            ),
        },
    )

    assert [finding.resolve_target for finding in plugin.run()] == [executable]


def test_other_bitness_target_with_only_a_dll_resolves_to_it(tmp_path: Path) -> None:
    """A target only the other view registers falls back to its in-process DLL."""
    dll = r"C:\Program Files (x86)\Vendor\server32.dll"
    plugin = make_plugin(ComHijack, tmp_path)
    setup_keys(
        plugin,
        {
            _MACHINE_NATIVE_KEY: _clsid_tree(_clsid(_SOURCE, TreatAs=_TARGET)),
            _MACHINE_WOW64_KEY: _clsid_tree(_clsid(_TARGET, InprocServer32=dll)),
        },
    )

    assert [finding.resolve_target for finding in plugin.run()] == [dll]


def test_users_treat_as_target_expands_the_users_variables(tmp_path: Path) -> None:
    """A server path a user's TreatAs loads is expanded with that user's variables."""
    plugin = make_plugin(ComHijack, tmp_path, user_profiles=make_user_profiles("alice"))
    setup_keys(
        plugin,
        {
            _USRCLASS_NATIVE_KEY: _clsid_tree(
                _clsid(_SOURCE, TreatAs=_TARGET),
                _clsid(_TARGET, InprocServer32=_USER_VARIABLE_DLL),
            )
        },
    )

    assert [finding.resolve_target for finding in plugin.run()] == [_ALICE_EXPANDED_DLL]


def test_machine_treat_as_target_of_a_user_expands_that_users_variables(
    tmp_path: Path,
) -> None:
    """A machine TreatAs resolved in a user's classes expands that user's variables."""
    plugin = make_plugin(ComHijack, tmp_path, user_profiles=make_user_profiles("alice"))
    setup_keys(
        plugin,
        {
            _MACHINE_NATIVE_KEY: _clsid_tree(_clsid(_SOURCE, TreatAs=_TARGET)),
            _USRCLASS_NATIVE_KEY: _clsid_tree(
                _clsid(_TARGET, InprocServer32=_USER_VARIABLE_DLL)
            ),
        },
    )

    assert [finding.resolve_target for finding in plugin.run()] == [_ALICE_EXPANDED_DLL]


@pytest.mark.parametrize(
    ("source_clsid", "path_tail", "target", "expected"),
    [
        pytest.param(
            _EXCEL_SOURCE, "TreatAs", _EXCEL_TARGET, Severity.INFO, id="excel_pair"
        ),
        pytest.param(
            _PACKAGER_SOURCE,
            "TreatAs",
            _PACKAGER_TARGET,
            Severity.INFO,
            id="packager_pair",
        ),
        pytest.param(
            _EXCEL_SOURCE,
            "TreatAs",
            _UNKNOWN_CLSID,
            Severity.MEDIUM,
            id="shipped_source_repointed",
        ),
        pytest.param(
            _UNKNOWN_CLSID,
            "TreatAs",
            _EXCEL_TARGET,
            Severity.MEDIUM,
            id="unknown_source_at_a_shipped_target",
        ),
        pytest.param(
            _EXCEL_SOURCE,
            r"TreatAs\Extra",
            _EXCEL_TARGET,
            Severity.MEDIUM,
            id="path_continuing_past_treatas",
        ),
        pytest.param(
            _PACKAGER_SOURCE,
            "TreatAs",
            f"{_PACKAGER_TARGET} {_UNKNOWN_CLSID}",
            Severity.MEDIUM,
            id="value_holding_more_than_the_target",
        ),
    ],
)
def test_shipped_profile_allows_only_the_treatas_pairs_microsoft_ships(
    source_clsid: str, path_tail: str, target: str, expected: Severity
) -> None:
    """A forwarding is quiet only when both its source and its target are shipped."""
    finding = Finding(
        path=rf"{_MACHINE_NATIVE_PATH}\{source_clsid}\{path_tail}",
        value=target,
        check_id="com_treat_as",
    )

    assert shipped_profile().policy_for("com_treat_as").classify(finding) is expected
