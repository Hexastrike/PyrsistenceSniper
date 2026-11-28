"""Tests for the office_addins check: Office add-in registrations (T1137.006)."""

from __future__ import annotations

import sys
from pathlib import Path

import pytest
from pyrsistencesniper.core.models import AccessLevel, Finding, Severity
from pyrsistencesniper.plugins.windows.T1137.office_addins import OfficeAddins

from .conftest import (
    key_lookup,
    make_node,
    make_plugin,
    make_user_profiles,
    setup_keys,
    shipped_profile,
)

_HKLM_ADDINS_KEY = r"Microsoft\Office\Word\Addins"
_HKU_ADDINS_KEY = rf"Software\{_HKLM_ADDINS_KEY}"
_OUTLOOK_ADDINS_KEY = r"Microsoft\Office\Outlook\Addins"
_CLICK_TO_RUN = r"Microsoft\Office\ClickToRun\REGISTRY\MACHINE\Software"

_PROGID = "Updater.Connect"
_HKLM_ADDIN_PATH = rf"HKLM\SOFTWARE\{_HKLM_ADDINS_KEY}\{_PROGID}"
_ADDIN_CLSID = "{11111111-2222-3333-4444-555566667777}"
_PROGID_KEY = rf"{_PROGID}\CLSID"
_SERVER_KEY = rf"CLSID\{_ADDIN_CLSID}\InprocServer32"
_WOW64_SERVER_KEY = rf"Wow6432Node\{_SERVER_KEY}"
_PAYLOAD_DLL = r"C:\ProgramData\upd.dll"
_PAYLOAD_32_BIT_DLL = r"C:\ProgramData\upd32.dll"
_VSTO_ADDIN = "Odd"
_VSTO_MANIFEST = r"C:\odd.vsto"

_DESCRIPTION = (
    "Each add-in key under an Office application's Addins key names code that "
    "application loads: the file of a Manifest, FileName or Path value or, for "
    "a COM add-in, the DLL its ProgID or CLSID leads to in Software\\Classes. "
    "LoadBehavior sets when it loads."
)
_LOADS_AT_STARTUP = "LoadBehavior: 3 (loads automatically at application startup)"
_SERVER_DETAILS = f"{_LOADS_AT_STARTUP}; COM server {_ADDIN_CLSID}"
_32_BIT_SERVER_DETAILS = f"{_LOADS_AT_STARTUP}; 32-bit COM server {_ADDIN_CLSID}"

_USERNAME = "alice"
_MACHINE_HIVE = "hive"
_NTUSER = "NTUSER.DAT"
_USRCLASS = "UsrClass.dat"

_ONEDRIVE = r"C:\Users\alice\AppData\Local\Microsoft\OneDrive\26.150.0804.0011"
_SIGNER = "Microsoft Corporation"


def _addins(name: str, **values: object) -> object:
    """Build an Addins key holding one add-in subkey carrying the given values."""
    return make_node(children={name: make_node(name=name, values=values)})


def _default(text: str) -> object:
    """Build a key whose unnamed value holds the given text."""
    return make_node(values={"(Default)": text})


def _scan_machine(tmp_path: Path, keys: dict[str, object]) -> list[Finding]:
    """Run the check over a SOFTWARE hive answering only the given keys."""
    plugin = make_plugin(OfficeAddins, tmp_path)
    setup_keys(plugin, keys)
    return plugin.run()


def _scan_hives(
    tmp_path: Path, keys_by_hive_file: dict[str, dict[str, object]]
) -> list[Finding]:
    """Run the check for alice over the hives given keys, each answering its own."""
    plugin = make_plugin(
        OfficeAddins, tmp_path, user_profiles=make_user_profiles(_USERNAME)
    )
    lookups = {name: key_lookup(keys) for name, keys in keys_by_hive_file.items()}

    def open_hive(hive_file: Path) -> str | None:
        """Open a hive file the test gave keys for, by name, and leave others absent."""
        name = Path(hive_file).name
        return name if name in lookups else None

    def open_key(hive: str, key_path: str) -> object | None:
        """Answer a key out of the hive file it was asked of."""
        return lookups[hive](hive, key_path)

    plugin.registry.open_hive.side_effect = open_hive
    plugin.registry.open_key.side_effect = open_key
    return plugin.run()


def _described(details: str) -> str:
    """Return the check's description with one add-in's details appended."""
    return f"{_DESCRIPTION} ({details})"


def test_machine_manifest_is_reported_under_its_value_name(tmp_path: Path) -> None:
    """A machine Addins key's Manifest is reported at its value with system access."""
    manifest = r"C:\evil.manifest"

    (finding,) = _scan_machine(
        tmp_path, {_HKLM_ADDINS_KEY: _addins("EvilAddin", Manifest=manifest)}
    )

    assert finding.path == rf"HKLM\SOFTWARE\{_HKLM_ADDINS_KEY}\EvilAddin\Manifest"
    assert finding.value == manifest
    assert finding.access_gained is AccessLevel.SYSTEM
    assert finding.description == _described("LoadBehavior: absent")


def test_versioned_application_key_is_read(tmp_path: Path) -> None:
    """An add-in registered below a version key is found like an unversioned one."""
    addins_key = r"Microsoft\Office\16.0\Excel\Addins"
    addin_file = r"C:\x.xll"

    findings = _scan_machine(tmp_path, {addins_key: _addins("Xl", Path=addin_file)})

    assert [(finding.path, finding.value) for finding in findings] == [
        (rf"HKLM\SOFTWARE\{addins_key}\Xl\Path", addin_file)
    ]


def test_multi_string_value_yields_one_finding_per_file(tmp_path: Path) -> None:
    """A multi-string reaches the report as one finding per string."""
    addin_files = [r"C:\a.dll", r"C:\b.dll"]

    findings = _scan_machine(
        tmp_path, {_HKLM_ADDINS_KEY: _addins("Multi", FileName=addin_files)}
    )

    assert [finding.value for finding in findings] == addin_files


def test_machine_com_addin_is_reported_by_its_inproc_server(tmp_path: Path) -> None:
    """A COM add-in naming no file is followed via its ProgID and CLSID to its DLL."""
    (finding,) = _scan_machine(
        tmp_path,
        {
            _HKLM_ADDINS_KEY: _addins(
                _PROGID, FriendlyName="Office Updater", LoadBehavior=3
            ),
            rf"Classes\{_PROGID_KEY}": _default(_ADDIN_CLSID),
            rf"Classes\{_SERVER_KEY}": _default(_PAYLOAD_DLL),
        },
    )

    assert finding.path == _HKLM_ADDIN_PATH
    assert finding.value == _PAYLOAD_DLL
    assert finding.access_gained is AccessLevel.SYSTEM
    assert finding.command is None
    assert finding.description == _described(_SERVER_DETAILS)


def test_addin_keyed_by_its_clsid_needs_no_progid(tmp_path: Path) -> None:
    """An add-in key named by a CLSID is resolved without a ProgID lookup."""
    findings = _scan_machine(
        tmp_path,
        {
            _HKLM_ADDINS_KEY: _addins(_ADDIN_CLSID, LoadBehavior=3),
            rf"Classes\{_SERVER_KEY}": _default(_PAYLOAD_DLL),
        },
    )

    assert [finding.value for finding in findings] == [_PAYLOAD_DLL]


def test_click_to_run_addin_resolves_through_the_mirrored_classes(
    tmp_path: Path,
) -> None:
    """A Click-to-Run add-in resolves through the classes of the mirrored registry."""
    addins_key = rf"{_CLICK_TO_RUN}\{_OUTLOOK_ADDINS_KEY}"

    findings = _scan_machine(
        tmp_path,
        {
            addins_key: _addins(_PROGID, LoadBehavior=3),
            rf"{_CLICK_TO_RUN}\Classes\{_PROGID_KEY}": _default(_ADDIN_CLSID),
            rf"{_CLICK_TO_RUN}\Classes\{_SERVER_KEY}": _default(_PAYLOAD_DLL),
        },
    )

    assert [(finding.path, finding.value) for finding in findings] == [
        (rf"HKLM\SOFTWARE\{addins_key}\{_PROGID}", _PAYLOAD_DLL)
    ]


def test_32_bit_machine_addin_loads_the_32_bit_server(tmp_path: Path) -> None:
    """An add-in of the Wow6432Node Addins key resolves its class in the 32-bit view."""
    addins_key = rf"Wow6432Node\{_HKLM_ADDINS_KEY}"

    findings = _scan_machine(
        tmp_path,
        {
            addins_key: _addins(_PROGID, LoadBehavior=3),
            rf"Classes\{_PROGID_KEY}": _default(_ADDIN_CLSID),
            rf"Classes\{_SERVER_KEY}": _default(_PAYLOAD_DLL),
            rf"Classes\{_WOW64_SERVER_KEY}": _default(_PAYLOAD_32_BIT_DLL),
        },
    )

    assert [
        (finding.path, finding.value, finding.description) for finding in findings
    ] == [
        (
            rf"HKLM\SOFTWARE\{addins_key}\{_PROGID}",
            _PAYLOAD_32_BIT_DLL,
            _described(_32_BIT_SERVER_DETAILS),
        )
    ]


def test_click_to_run_32_bit_addin_loads_the_mirrored_32_bit_server(
    tmp_path: Path,
) -> None:
    """A 32-bit Click-to-Run add-in resolves in the mirror's Wow6432Node classes."""
    addins_key = rf"{_CLICK_TO_RUN}\Wow6432Node\{_OUTLOOK_ADDINS_KEY}"

    findings = _scan_machine(
        tmp_path,
        {
            addins_key: _addins(_PROGID, LoadBehavior=3),
            rf"{_CLICK_TO_RUN}\Classes\{_PROGID_KEY}": _default(_ADDIN_CLSID),
            rf"{_CLICK_TO_RUN}\Classes\{_WOW64_SERVER_KEY}": _default(
                _PAYLOAD_32_BIT_DLL
            ),
        },
    )

    assert [(finding.path, finding.value) for finding in findings] == [
        (rf"HKLM\SOFTWARE\{addins_key}\{_PROGID}", _PAYLOAD_32_BIT_DLL)
    ]


def test_native_addin_resolves_its_class_in_the_native_view_alone(
    tmp_path: Path,
) -> None:
    """A native Addins key's add-in resolves its class in the native view alone."""
    (finding,) = _scan_machine(
        tmp_path,
        {
            _HKLM_ADDINS_KEY: _addins(_PROGID, LoadBehavior=3),
            rf"Classes\{_PROGID_KEY}": _default(_ADDIN_CLSID),
            rf"Classes\{_WOW64_SERVER_KEY}": _default(_PAYLOAD_32_BIT_DLL),
        },
    )

    assert finding.path == _HKLM_ADDIN_PATH
    assert finding.value == _ADDIN_CLSID
    assert finding.command == ""


def test_progid_is_looked_up_in_the_shared_classes_alone(tmp_path: Path) -> None:
    """A ProgID that only a Wow6432Node classes key registers stays unresolved."""
    (finding,) = _scan_machine(
        tmp_path,
        {
            _HKLM_ADDINS_KEY: _addins(_PROGID, LoadBehavior=3),
            rf"Classes\Wow6432Node\{_PROGID_KEY}": _default(_ADDIN_CLSID),
            rf"Classes\{_SERVER_KEY}": _default(_PAYLOAD_DLL),
        },
    )

    assert finding.value == _PROGID
    assert finding.command == ""


def test_user_com_addin_resolves_through_the_users_own_classes(tmp_path: Path) -> None:
    """A per-user COM add-in is followed through the user's UsrClass.dat."""
    (finding,) = _scan_hives(
        tmp_path,
        {
            _NTUSER: {_HKU_ADDINS_KEY: _addins(_PROGID, LoadBehavior=3)},
            _USRCLASS: {
                _PROGID_KEY: _default(_ADDIN_CLSID),
                _SERVER_KEY: _default(_PAYLOAD_DLL),
            },
        },
    )

    assert finding.path == rf"HKU\{_USERNAME}\{_HKU_ADDINS_KEY}\{_PROGID}"
    assert finding.value == _PAYLOAD_DLL
    assert finding.access_gained is AccessLevel.USER


def test_users_own_class_registration_wins_over_the_machines(tmp_path: Path) -> None:
    """A class a user registered overrides the machine's for that user's add-in."""
    findings = _scan_hives(
        tmp_path,
        {
            _NTUSER: {_HKU_ADDINS_KEY: _addins(_ADDIN_CLSID, LoadBehavior=3)},
            _USRCLASS: {_SERVER_KEY: _default(r"C:\user.dll")},
            _MACHINE_HIVE: {rf"Classes\{_SERVER_KEY}": _default(r"C:\machine.dll")},
        },
    )

    assert [finding.value for finding in findings] == [r"C:\user.dll"]


def test_user_com_addin_falls_back_to_the_machine_classes(tmp_path: Path) -> None:
    """A per-user add-in whose class only the machine registers is still resolved."""
    findings = _scan_hives(
        tmp_path,
        {
            _NTUSER: {_HKU_ADDINS_KEY: _addins(_PROGID, LoadBehavior=3)},
            _MACHINE_HIVE: {
                rf"Classes\{_PROGID_KEY}": _default(_ADDIN_CLSID),
                rf"Classes\{_SERVER_KEY}": _default(_PAYLOAD_DLL),
            },
        },
    )

    assert [finding.value for finding in findings] == [_PAYLOAD_DLL]


def test_user_com_addin_reports_the_server_of_each_view(tmp_path: Path) -> None:
    """A per-user add-in loads into 64-bit and 32-bit Office, each server reported."""
    findings = _scan_hives(
        tmp_path,
        {
            _NTUSER: {_HKU_ADDINS_KEY: _addins(_PROGID, LoadBehavior=3)},
            _MACHINE_HIVE: {
                rf"Classes\{_PROGID_KEY}": _default(_ADDIN_CLSID),
                rf"Classes\{_SERVER_KEY}": _default(_PAYLOAD_DLL),
                rf"Classes\{_WOW64_SERVER_KEY}": _default(_PAYLOAD_32_BIT_DLL),
            },
        },
    )

    assert [(finding.value, finding.description) for finding in findings] == [
        (_PAYLOAD_DLL, _described(_SERVER_DETAILS)),
        (_PAYLOAD_32_BIT_DLL, _described(_32_BIT_SERVER_DETAILS)),
    ]


def test_user_com_addin_whose_views_share_one_server_is_reported_once(
    tmp_path: Path,
) -> None:
    """A server both views name alike is one finding, described by the native view."""
    findings = _scan_hives(
        tmp_path,
        {
            _NTUSER: {_HKU_ADDINS_KEY: _addins(_ADDIN_CLSID, LoadBehavior=3)},
            _USRCLASS: {
                _SERVER_KEY: _default("mscoree.dll"),
                _WOW64_SERVER_KEY: _default("mscoree.dll"),
            },
        },
    )

    assert [(finding.value, finding.description) for finding in findings] == [
        ("mscoree.dll", _described(_SERVER_DETAILS))
    ]


def test_server_spelled_in_two_ascii_cases_is_reported_once(tmp_path: Path) -> None:
    """One DLL spelled in two ASCII cases is one finding, with the native spelling."""
    findings = _scan_hives(
        tmp_path,
        {
            _NTUSER: {_HKU_ADDINS_KEY: _addins(_ADDIN_CLSID, LoadBehavior=3)},
            _USRCLASS: {
                _SERVER_KEY: _default(r"C:\Tools\Addin.dll"),
                _WOW64_SERVER_KEY: _default(r"c:\tools\addin.DLL"),
            },
        },
    )

    assert [(finding.value, finding.description) for finding in findings] == [
        (r"C:\Tools\Addin.dll", _described(_SERVER_DETAILS))
    ]


@pytest.mark.parametrize(
    ("native_server", "wow64_server"),
    [
        ("C:\\Tools\\\u00c4dd.dll", "C:\\Tools\\\u00e4dd.dll"),
        ("C:\\x\\\u0524.dll", "C:\\x\\\u0525.dll"),
        ("C:\\x\\\u13a0.dll", "C:\\x\\\uab70.dll"),
        (r"C:\Tools\straße.dll", r"C:\Tools\strasse.dll"),
        (r"C:\Tools\straße.dll", r"C:\Tools\straẞe.dll"),
        (r"C:\Tools\Iz.dll", "C:\\Tools\\\u0131z.dll"),
        (r"C:\Tools\Kz.dll", "C:\\Tools\\\u212az.dll"),
        ("C:\\Tools\\\U00010400.dll", "C:\\Tools\\\U00010428.dll"),
    ],
    ids=[
        "a umlaut",
        "cyrillic pe with descender",
        "cherokee a",
        "sharp s",
        "capital sharp s",
        "dotless i",
        "kelvin sign",
        "deseret",
    ],
)
def test_servers_differing_outside_ascii_letters_are_each_reported(
    tmp_path: Path, native_server: str, wow64_server: str
) -> None:
    """DLL names that differ in a character outside A to Z are two findings."""
    findings = _scan_hives(
        tmp_path,
        {
            _NTUSER: {_HKU_ADDINS_KEY: _addins(_ADDIN_CLSID, LoadBehavior=3)},
            _USRCLASS: {
                _SERVER_KEY: _default(native_server),
                _WOW64_SERVER_KEY: _default(wow64_server),
            },
        },
    )

    assert [(finding.value, finding.description) for finding in findings] == [
        (native_server, _described(_SERVER_DETAILS)),
        (wow64_server, _described(_32_BIT_SERVER_DETAILS)),
    ]


@pytest.mark.parametrize(
    ("load_behavior", "load_state"),
    [
        (0, "unloaded, loads when a user enables it"),
        (1, "loaded, skipped at the next startup"),
        (2, "unloaded, loads at startup once a user enables it"),
        (8, "unloaded, loads on demand once a user enables it"),
        (9, "loads on demand"),
        (16, "loads at the first application start, then on demand"),
    ],
    ids=[
        "unloaded",
        "loaded",
        "startup unloaded",
        "on demand unloaded",
        "on demand",
        "first start",
    ],
)
def test_com_addin_is_described_by_its_load_state(
    tmp_path: Path, load_behavior: int, load_state: str
) -> None:
    """A COM add-in is reported with the load state its LoadBehavior DWORD sets."""
    (finding,) = _scan_machine(
        tmp_path,
        {
            _HKLM_ADDINS_KEY: _addins(_PROGID, LoadBehavior=load_behavior),
            rf"Classes\{_PROGID_KEY}": _default(_ADDIN_CLSID),
            rf"Classes\{_SERVER_KEY}": _default(_PAYLOAD_DLL),
        },
    )

    assert finding.description == _described(
        f"LoadBehavior: {load_behavior} ({load_state}); COM server {_ADDIN_CLSID}"
    )


def test_binary_load_behavior_is_described_by_its_bytes(tmp_path: Path) -> None:
    """A binary LoadBehavior is described as its bytes in hex, unrecognized."""
    (finding,) = _scan_machine(
        tmp_path,
        {
            _HKLM_ADDINS_KEY: _addins(
                _VSTO_ADDIN, Manifest=_VSTO_MANIFEST, LoadBehavior=b"\x03\x00"
            )
        },
    )

    assert finding.description == _described("LoadBehavior: 03 00 (unrecognized)")


@pytest.mark.parametrize(
    "text",
    ["3", "0x" + "f" * sys.int_info.default_max_str_digits],
    ids=["decimal", "hex past the integer string limit"],
)
def test_load_behavior_stored_as_text_is_described_as_unrecognized(
    tmp_path: Path, text: str
) -> None:
    """Only a DWORD LoadBehavior names a load state; text is quoted as unrecognized."""
    (finding,) = _scan_machine(
        tmp_path,
        {
            _HKLM_ADDINS_KEY: _addins(
                _VSTO_ADDIN, Manifest=_VSTO_MANIFEST, LoadBehavior=text
            )
        },
    )

    assert finding.description == _described(f"LoadBehavior: {text} (unrecognized)")


def test_com_addin_whose_class_names_no_server_is_reported_by_its_clsid(
    tmp_path: Path,
) -> None:
    """A class that names no in-process server is reported by its CLSID."""
    (finding,) = _scan_machine(
        tmp_path,
        {
            _HKLM_ADDINS_KEY: _addins(_PROGID, LoadBehavior=3),
            rf"Classes\{_PROGID_KEY}": _default(_ADDIN_CLSID),
        },
    )

    assert finding.path == _HKLM_ADDIN_PATH
    assert finding.value == _ADDIN_CLSID
    assert finding.command == ""
    assert finding.description == _described(
        f"{_LOADS_AT_STARTUP}; COM class {_ADDIN_CLSID} registers no in-process "
        "server in the hives that were read"
    )


def test_com_addin_whose_progid_names_no_class_is_reported_by_its_progid(
    tmp_path: Path,
) -> None:
    """An add-in whose ProgID maps to no class is reported by its ProgID."""
    progid = "Gone.Connect"

    (finding,) = _scan_machine(
        tmp_path, {_HKLM_ADDINS_KEY: _addins(progid, LoadBehavior=3)}
    )

    assert finding.path == rf"HKLM\SOFTWARE\{_HKLM_ADDINS_KEY}\{progid}"
    assert finding.value == progid
    assert finding.command == ""
    assert finding.description == _described(
        f"{_LOADS_AT_STARTUP}; ProgID {progid} registers no COM class in the "
        "hives that were read"
    )


def test_addin_key_without_load_behavior_or_file_yields_no_finding(
    tmp_path: Path,
) -> None:
    """A key with no LoadBehavior and no file value yields no finding."""
    findings = _scan_machine(
        tmp_path,
        {
            _HKLM_ADDINS_KEY: _addins("SomeAddin", FriendlyName="Some add-in"),
            r"Classes\SomeAddin\CLSID": _default(_ADDIN_CLSID),
            rf"Classes\{_SERVER_KEY}": _default(_PAYLOAD_DLL),
        },
    )

    assert findings == []


def test_user_file_addin_is_reported_as_user_access(tmp_path: Path) -> None:
    """A file named by a per-user add-in is reported with user access."""
    addin_file = r"C:\addin.dll"

    (finding,) = _scan_hives(
        tmp_path,
        {_NTUSER: {_HKU_ADDINS_KEY: _addins("UserAddin", FileName=addin_file)}},
    )

    assert finding.path == rf"HKU\{_USERNAME}\{_HKU_ADDINS_KEY}\UserAddin\FileName"
    assert finding.value == addin_file
    assert finding.access_gained is AccessLevel.USER


@pytest.mark.parametrize(
    ("value", "signer", "expected"),
    [
        (rf"{_ONEDRIVE}\FileCoAuthLib64.dll", _SIGNER, Severity.INFO),
        (rf"{_ONEDRIVE}\i386\FileCoAuthLib.dll", _SIGNER, Severity.INFO),
        (rf"{_ONEDRIVE}\FileCoAuthLib64.dll", "", Severity.LOW),
        (
            r"C:\Users\alice\AppData\Roaming\Microsoft\OneDrive\x\FileCoAuthLib64.dll",
            _SIGNER,
            Severity.MEDIUM,
        ),
        (
            r"C:\ProgramData\Microsoft\OneDrive\x\i386\FileSyncShell.dll",
            _SIGNER,
            Severity.MEDIUM,
        ),
    ],
    ids=[
        "signed 64-bit",
        "signed 32-bit",
        "unsigned in the install",
        "roaming look-alike",
        "machine-wide look-alike",
    ],
)
def test_shipped_rule_allows_only_the_per_user_onedrive_integration(
    value: str, signer: str, expected: Severity
) -> None:
    """The rule is anchored to the OneDrive install, and its signer decides the rest."""
    finding = Finding(
        value=value, check_id="office_addins", signer=signer, is_lolbin=False
    )

    policy = shipped_profile().policy_for("office_addins")

    assert policy.classify(finding) is expected
