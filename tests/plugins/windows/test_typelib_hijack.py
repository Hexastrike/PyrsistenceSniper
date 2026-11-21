"""Tests for the TypeLibHijack check."""

from __future__ import annotations

from typing import TYPE_CHECKING

import pytest
from pyrsistencesniper.core.models import AccessLevel, Finding, Severity
from pyrsistencesniper.core.profile import DetectionProfile
from pyrsistencesniper.plugins.windows.T1546.typelib_hijack import TypeLibHijack
from pyrsistencesniper.windows.context import WINDOWS, UserProfile

from .conftest import (
    make_node,
    make_plugin,
    make_user_profiles,
    setup_keys,
    setup_usrclass_only,
    shipped_profile,
)

if TYPE_CHECKING:
    from pathlib import Path


_SHIPPED_POLICY = DetectionProfile.load(WINDOWS.default_profile).policy_for(
    "typelib_hijack"
)


def _alice_plugin(tmp_path: Path) -> object:
    """Build the plugin over one profile whose UsrClass.dat was collected."""
    return make_plugin(
        TypeLibHijack, tmp_path, user_profiles=make_user_profiles("alice")
    )


def _typelib_tree(
    guid: str,
    version: str,
    platform: str,
    target: str,
    lcid: str = "0",
) -> object:
    """Build a TypeLib subtree with one registered library path."""
    platform_node = make_node(name=platform, values={"(Default)": target})
    lcid_node = make_node(name=lcid, children={platform: platform_node})
    version_node = make_node(name=version, children={lcid: lcid_node})
    guid_node = make_node(name=guid, children={version: version_node})
    return make_node(children={guid: guid_node})


def test_script_moniker_flagged(tmp_path: Path) -> None:
    """A script: moniker registered as a type library is reported."""
    plugin = _alice_plugin(tmp_path)
    setup_usrclass_only(
        plugin,
        {
            "TypeLib": _typelib_tree(
                "{evil-guid}", "1.0", "win32", "script:http://evil.example/a.sct"
            )
        },
    )

    findings = plugin.run()

    assert len(findings) == 1
    assert findings[0].path == (
        r"HKU\alice\Software\Classes\TypeLib\{evil-guid}\1.0\0\win32"
    )
    assert findings[0].value == "script:http://evil.example/a.sct"
    assert findings[0].access_gained is AccessLevel.USER


def test_user_writable_path_flagged(tmp_path: Path) -> None:
    """A type library outside the system directories is reported."""
    plugin = _alice_plugin(tmp_path)
    setup_usrclass_only(
        plugin,
        {
            "TypeLib": _typelib_tree(
                "{other-guid}", "2.0", "win64", r"C:\Users\alice\evil.tlb"
            )
        },
    )

    assert [(finding.path, finding.value) for finding in plugin.run()] == [
        (
            r"HKU\alice\Software\Classes\TypeLib\{other-guid}\2.0\0\win64",
            r"C:\Users\alice\evil.tlb",
        )
    ]


def test_system_path_still_reported(tmp_path: Path) -> None:
    """A registration whose path lies in a system directory is still reported."""
    plugin = _alice_plugin(tmp_path)
    setup_usrclass_only(
        plugin,
        {
            "TypeLib": _typelib_tree(
                "{ok-guid}", "1.0", "win32", r"C:\Windows\System32\stdole2.tlb"
            )
        },
    )

    assert [(finding.path, finding.value) for finding in plugin.run()] == [
        (
            r"HKU\alice\Software\Classes\TypeLib\{ok-guid}\1.0\0\win32",
            r"C:\Windows\System32\stdole2.tlb",
        )
    ]


def test_world_writable_directory_named_program_files_flagged(tmp_path: Path) -> None:
    """A path containing "\\Program Files\\" is not proof it is under Program Files."""
    plugin = _alice_plugin(tmp_path)
    payload = r"C:\Users\Public\Program Files\payload.dll"
    setup_usrclass_only(
        plugin, {"TypeLib": _typelib_tree("{g}", "2.0", "win32", payload)}
    )

    assert [finding.value for finding in plugin.run()] == [payload]


def test_signed_system_library_is_allowed_by_the_shipped_profile() -> None:
    """A Microsoft-signed type library is suppressed by the shipped profile."""
    finding = Finding(
        path=r"HKU\alice\Software\Classes\TypeLib\{g}\1.0\0\win32",
        value=r"%SystemRoot%\System32\stdole2.tlb",
        check_id="typelib_hijack",
        signer="Microsoft Windows",
    )

    assert _SHIPPED_POLICY.classify(finding) is Severity.INFO


def test_unsigned_library_in_a_system_path_stays_medium() -> None:
    """An unsigned payload under a world-writable system subdirectory is reported."""
    finding = Finding(
        path=r"HKU\alice\Software\Classes\TypeLib\{g}\1.0\0\win32",
        value=r"C:\Windows\System32\spool\drivers\color\payload.dll",
        check_id="typelib_hijack",
        signer="",
    )

    assert _SHIPPED_POLICY.classify(finding) is Severity.MEDIUM


def test_non_zero_lcid_registration_flagged(tmp_path: Path) -> None:
    """A registration under a localised LCID subkey is read and reported."""
    plugin = _alice_plugin(tmp_path)
    setup_usrclass_only(
        plugin,
        {
            "TypeLib": _typelib_tree(
                "{g}", "2.0", "win32", r"C:\Users\alice\evil.dll", lcid="409"
            )
        },
    )

    findings = plugin.run()

    assert [(finding.path, finding.value) for finding in findings] == [
        (
            r"HKU\alice\Software\Classes\TypeLib\{g}\2.0\409\win32",
            r"C:\Users\alice\evil.dll",
        )
    ]


def test_reads_the_hive_root_not_a_software_classes_prefix(tmp_path: Path) -> None:
    """The key asked for is TypeLib: UsrClass.dat's root is the classes key."""
    plugin = _alice_plugin(tmp_path)
    setup_usrclass_only(
        plugin,
        {
            r"Software\Classes\TypeLib": _typelib_tree(
                "{evil-guid}", "1.0", "win32", "script:http://evil.example/a.sct"
            )
        },
    )

    assert plugin.run() == []


# Without stripping the trailing resource number the path matches nothing on
# disk and the signer stays empty.
def test_embedded_library_resolves_to_the_image_file(tmp_path: Path) -> None:
    """A type library embedded in a PE resolves to the image file."""
    plugin = _alice_plugin(tmp_path)
    registered = r"C:\Users\alice\AppData\Local\Microsoft\OneDrive\OneDrive.exe\1"
    setup_usrclass_only(
        plugin, {"TypeLib": _typelib_tree("{g}", "1.0", "win32", registered)}
    )

    findings = plugin.run()

    assert findings[0].value == registered
    assert findings[0].resolve_target == (
        r"C:\Users\alice\AppData\Local\Microsoft\OneDrive\OneDrive.exe"
    )


def test_environment_variable_expanded_for_resolution(tmp_path: Path) -> None:
    """An unexpanded path resolves to nothing, so the resolve target is expanded."""
    plugin = _alice_plugin(tmp_path)
    setup_usrclass_only(
        plugin,
        {
            "TypeLib": _typelib_tree(
                "{g}", "1.0", "win32", r"%SystemRoot%\System32\stdole2.tlb"
            )
        },
    )

    findings = plugin.run()

    assert findings[0].value == r"%SystemRoot%\System32\stdole2.tlb"
    assert findings[0].resolve_target == r"Windows\System32\stdole2.tlb"


def test_user_environment_variable_expanded_for_the_owning_profile(
    tmp_path: Path,
) -> None:
    """A per-user variable expands against the profile the hive belongs to."""
    plugin = _alice_plugin(tmp_path)
    setup_usrclass_only(
        plugin,
        {"TypeLib": _typelib_tree("{g}", "1.0", "win32", r"%LOCALAPPDATA%\evil.dll")},
    )

    assert plugin.run()[0].resolve_target == (r"Users\alice\AppData\Local\evil.dll")


def test_script_moniker_has_no_file_to_resolve(tmp_path: Path) -> None:
    """A script: moniker names no file, so the resolve target stays empty."""
    plugin = _alice_plugin(tmp_path)
    setup_usrclass_only(
        plugin,
        {
            "TypeLib": _typelib_tree(
                "{g}", "1.0", "win32", "script:http://evil.example/a.sct"
            )
        },
    )

    assert plugin.run()[0].resolve_target == ""


def test_plain_library_path_resolves_unchanged(tmp_path: Path) -> None:
    """A standalone .tlb path carries no resource index to strip."""
    plugin = _alice_plugin(tmp_path)
    library = r"C:\Users\alice\AppData\Local\evil.tlb"
    setup_usrclass_only(
        plugin, {"TypeLib": _typelib_tree("{g}", "1.0", "win32", library)}
    )

    assert plugin.run()[0].resolve_target == library


def test_image_without_profiles_reports_nothing(tmp_path: Path) -> None:
    """An image with no user profiles produces no findings."""
    assert make_plugin(TypeLibHijack, tmp_path).run() == []


def test_profile_without_usrclass_is_skipped(tmp_path: Path) -> None:
    """A profile whose UsrClass.dat was never collected is passed over."""
    profile = UserProfile(
        username="alice",
        profile_path=tmp_path / "Users" / "alice",
        ntuser_path=tmp_path / "NTUSER.DAT",
    )
    plugin = make_plugin(TypeLibHijack, tmp_path, user_profiles=[profile])
    setup_keys(plugin, {"TypeLib": _typelib_tree("{g}", "1.0", "win32", "x.tlb")})

    assert plugin.run() == []


def test_both_platforms_of_one_library_are_reported(tmp_path: Path) -> None:
    """A registration carrying a 32-bit and a 64-bit library yields a row for each."""
    plugin = _alice_plugin(tmp_path)
    lcid_node = make_node(
        name="0",
        children={
            "win32": make_node(name="win32", values={"(Default)": r"C:\a32.tlb"}),
            "win64": make_node(name="win64", values={"(Default)": r"C:\a64.tlb"}),
        },
    )
    version_node = make_node(name="1.0", children={"0": lcid_node})
    guid_node = make_node(name="{g}", children={"1.0": version_node})
    setup_usrclass_only(plugin, {"TypeLib": make_node(children={"{g}": guid_node})})

    assert [(finding.path, finding.value) for finding in plugin.run()] == [
        (r"HKU\alice\Software\Classes\TypeLib\{g}\1.0\0\win32", r"C:\a32.tlb"),
        (r"HKU\alice\Software\Classes\TypeLib\{g}\1.0\0\win64", r"C:\a64.tlb"),
    ]


# Office regenerates MSForms.exd in the user's own temp folder on every form
# load. The file is unsigned by nature, so the rule pins it by its whole path.
@pytest.mark.parametrize(
    ("value", "expected"),
    [
        pytest.param(
            r"C:\Users\alice\AppData\Local\Temp\Word8.0\MSForms.exd",
            Severity.INFO,
            id="word_forms_cache",
        ),
        pytest.param(
            r"C:\Users\alice\AppData\Local\Temp\Excel8.0\MSForms.exd",
            Severity.INFO,
            id="excel_forms_cache",
        ),
        pytest.param(
            r"C:\ProgramData\Evil\AppData\Local\Temp\Word8.0\MSForms.exd",
            Severity.MEDIUM,
            id="appdata_tail_under_another_folder",
        ),
        pytest.param(
            r"C:\Windows\Temp\Excel8.0\MSForms.exd",
            Severity.MEDIUM,
            id="machine_temp_folder",
        ),
        pytest.param(
            r"\\attacker\share\AppData\Local\Temp\Word8.0\MSForms.exd",
            Severity.MEDIUM,
            id="network_share",
        ),
    ],
)
def test_shipped_profile_allows_only_the_office_forms_cache_of_a_user(
    value: str, expected: Severity
) -> None:
    """Only the real per-user temp path is the cache; any other tail is planted."""
    finding = Finding(value=value, check_id="typelib_hijack", signer="")

    assert shipped_profile().policy_for("typelib_hijack").classify(finding) is expected
