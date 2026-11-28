"""Tests for hive and profile discovery, the Windows context and its inventory."""

from __future__ import annotations

import hashlib
from datetime import datetime
from pathlib import Path

import pytest
from pyrsistencesniper.core import ledger
from pyrsistencesniper.core.models import (
    AccessLevel,
    ChangeEvidence,
    CheckFailure,
    Finding,
    SourceRecord,
    SourceStatus,
)
from pyrsistencesniper.windows.context import (
    ClassRoot,
    UnsupportedArtifactError,
    UserProfile,
    WindowsContext,
    build_context,
    detects,
    discover_hives,
    discover_profiles,
    is_standalone_hive,
)
from pyrsistencesniper.windows.engine import HiveScope, RegistryTarget, read_targets
from pyrsistencesniper.windows.filesystem import WindowsImage
from pyrsistencesniper.windows.registry import HIVE_NOT_READ, Registry

from .conftest import (
    EventLogs,
    FakeEventRecord,
    HiveFiles,
    UnresolvablePath,
    link_directory,
)
from .test_mft import build_file_record

_CONFIG = ("Windows", "System32", "config")
_COMPUTER_NAME = r"Control\ComputerName\ComputerName"
_PROFILE_LIST = r"Microsoft\Windows NT\CurrentVersion\ProfileList"
_RUN = r"Software\Microsoft\Windows\CurrentVersion\Run"
_CLSID = "{11111111-2222-3333-4444-555555555555}"
_ALICE_SID = "S-1-5-21-7-8-9-1001"
_SUPPORTED_HIVES = "DEFAULT, NTUSER.DAT, SAM, SOFTWARE, SYSTEM, USRCLASS.DAT"


def _hive(root: Path, *parts: str) -> Path:
    """Create a file standing for a hive that nothing has registered to open."""
    path = root.joinpath(*parts)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(b"regf")
    return path


def _not_collected(name: str, essential: bool) -> SourceRecord:
    """Return the inventory record of a machine hive missing from the image."""
    return SourceRecord(
        name=name,
        status=SourceStatus.NOT_COLLECTED,
        essential=essential,
        loss=HIVE_NOT_READ,
    )


def _described(root: ClassRoot) -> tuple[str, str, AccessLevel, str]:
    """Return the fields of a class root other than its hive handle."""
    return (root.key_path, root.canonical_path, root.access, root.username)


@pytest.mark.parametrize(
    "name",
    [
        "SOFTWARE",
        "system",
        "SAM",
        "DEFAULT",
        "NTUSER.DAT",
        "ntuser.dat",
        "UsrClass.dat",
    ],
)
def test_file_named_as_a_hive_is_a_standalone_target(tmp_path: Path, name: str) -> None:
    """A hive file is scanned on its own, whatever case its name is written in."""
    assert is_standalone_hive(_hive(tmp_path, name)) is True
    assert detects(tmp_path / name) is True


@pytest.mark.parametrize("target", ["", "absent"], ids=["directory", "missing_path"])
def test_what_is_no_file_is_not_a_standalone_target(
    tmp_path: Path, target: str
) -> None:
    """A directory is an image root, and so is a path that names nothing yet."""
    assert is_standalone_hive(tmp_path / target) is False


@pytest.mark.parametrize(
    "name", ["Security.evtx", "readme.txt", "SOFTWARE.LOG1", "SECURITY", "Amcache.hve"]
)
def test_file_that_is_no_hive_is_refused_by_name(tmp_path: Path, name: str) -> None:
    """Scanning another file would report an empty result, so it is an error."""
    target = _hive(tmp_path, name)

    with pytest.raises(UnsupportedArtifactError) as refusal:
        build_context(target)

    assert str(refusal.value) == (
        f"'{name}' is not a supported registry hive. "
        f"Pass an image root directory or one of: {_SUPPORTED_HIVES}"
    )
    assert is_standalone_hive(target) is False
    assert detects(target) is False


def test_discover_hives_prefers_the_config_folder_over_the_image_root(
    tmp_path: Path,
) -> None:
    """Hives are named in upper case and found where Windows keeps them first."""
    root = tmp_path.resolve()
    software = _hive(root, *_CONFIG, "SOFTWARE")
    system = _hive(root, *_CONFIG, "SYSTEM")
    _hive(root, "SOFTWARE")
    sam = _hive(root, "SAM")
    _hive(root, "readme.txt")
    (root / "DEFAULT").mkdir()

    assert discover_hives(WindowsImage(tmp_path)) == {
        "SAM": sam,
        "SOFTWARE": software,
        "SYSTEM": system,
    }


def test_discover_hives_matches_names_without_regard_to_case(tmp_path: Path) -> None:
    """A collection stored in another case yields its hives on any host."""
    stored = _hive(tmp_path.resolve(), "WINDOWS", "system32", "CONFIG", "software")

    hives = discover_hives(WindowsImage(tmp_path))

    assert list(hives) == ["SOFTWARE"]
    assert hives["SOFTWARE"].samefile(stored)


def test_discovery_does_not_follow_a_link_out_of_the_image(tmp_path: Path) -> None:
    """Discovery skips hives and profiles behind a link that leaves the image."""
    root = tmp_path / "image"
    root.mkdir()
    outside = tmp_path / "outside"
    _hive(outside, "Windows", "System32", "config", "SOFTWARE")
    _hive(outside, "Users", "alice", "NTUSER.DAT")
    link_directory(root / "Windows", outside / "Windows")
    link_directory(root / "Users", outside / "Users")
    image = WindowsImage(root)

    assert discover_hives(image) == {}
    assert discover_profiles(image) == []
    assert detects(root) is False


def test_discover_profiles_lists_each_profile_with_the_hives_it_holds(
    tmp_path: Path,
) -> None:
    """Profiles come in name order, each with the user hives found in it."""
    root = tmp_path.resolve()
    users = root / "Users"
    deep = ("AppData", "Local", "Microsoft", "Windows", "UsrClass.dat")
    alice_ntuser = _hive(users, "alice", "NTUSER.DAT")
    alice_usrclass = _hive(users, "alice", *deep)
    _hive(users, "alice", "UsrClass.dat")
    bob_usrclass = _hive(users, "Bob", "UsrClass.dat")
    (users / "Public").mkdir()
    _hive(users, "desktop.ini")

    assert discover_profiles(WindowsImage(tmp_path)) == [
        UserProfile("alice", users / "alice", alice_ntuser, alice_usrclass),
        UserProfile("Bob", users / "Bob", None, bob_usrclass),
        UserProfile("Public", users / "Public", None, None),
    ]


def test_discover_profiles_leaves_linked_profile_folders_out(tmp_path: Path) -> None:
    """Default User and All Users are links; each target is listed under its name."""
    root = tmp_path.resolve() / "image"
    users = root / "Users"
    ntuser = _hive(users, "Default", "NTUSER.DAT")
    (root / "ProgramData").mkdir()
    link_directory(users / "Default User", users / "Default")
    link_directory(users / "All Users", root / "ProgramData")

    assert discover_profiles(WindowsImage(root)) == [
        UserProfile("Default", users / "Default", ntuser, None)
    ]


def test_image_without_a_users_folder_has_no_profiles(tmp_path: Path) -> None:
    """An image that holds no Users folder yields no profile and no error."""
    assert discover_profiles(WindowsImage(tmp_path)) == []


def test_profile_home_is_its_folder_under_users(tmp_path: Path) -> None:
    """A profile's home is the image path Users\\<username>."""
    assert UserProfile("alice", tmp_path / "Users" / "alice").home == r"Users\alice"


@pytest.mark.parametrize(
    ("profiles_directory", "value", "expected"),
    [
        pytest.param(
            "Users",
            r"%USERPROFILE%\Documents",
            r"Users\alice\Documents",
            id="user_profile",
        ),
        pytest.param(
            r"Windows\ServiceProfiles",
            r"%USERPROFILE%\Documents",
            r"Windows\ServiceProfiles\alice\Documents",
            id="service_profile",
        ),
        pytest.param(
            r"Windows\ServiceProfiles",
            r"C:\Users\alice\Documents",
            r"C:\Users\alice\Documents",
            id="written_path",
        ),
        pytest.param(
            r"Windows\ServiceProfiles",
            r"%SYSTEMROOT%\Temp",
            r"Windows\Temp",
            id="machine_variable",
        ),
    ],
)
def test_per_user_variables_expand_inside_the_profile_home(
    tmp_path: Path, profiles_directory: str, value: str, expected: str
) -> None:
    """Per-user variables expand inside the home of the profile, wherever it lives."""
    profile = UserProfile("alice", tmp_path, profiles_directory=profiles_directory)

    assert profile.expand_variables(value) == expected


def test_service_profiles_are_listed_after_the_users_with_their_hives(
    tmp_path: Path,
) -> None:
    """LocalService and NetworkService under ServiceProfiles are profiles too."""
    root = tmp_path.resolve()
    service_profiles = root / "Windows" / "ServiceProfiles"
    deep = ("AppData", "Local", "Microsoft", "Windows", "UsrClass.dat")
    alice_ntuser = _hive(root, "Users", "alice", "NTUSER.DAT")
    local_ntuser = _hive(service_profiles, "LocalService", "NTUSER.DAT")
    local_usrclass = _hive(service_profiles, "LocalService", *deep)
    network_ntuser = _hive(service_profiles, "NetworkService", "NTUSER.DAT")
    _hive(service_profiles, "Other", "NTUSER.DAT")

    profiles = discover_profiles(WindowsImage(tmp_path))

    assert [
        (profile.home, profile.ntuser_path, profile.usrclass_path)
        for profile in profiles
    ] == [
        (r"Users\alice", alice_ntuser, None),
        (r"Windows\ServiceProfiles\LocalService", local_ntuser, local_usrclass),
        (r"Windows\ServiceProfiles\NetworkService", network_ntuser, None),
    ]
    assert profiles[1] == UserProfile(
        "LocalService",
        service_profiles / "LocalService",
        local_ntuser,
        local_usrclass,
        r"Windows\ServiceProfiles",
    )


def test_image_without_service_profiles_lists_only_its_users(tmp_path: Path) -> None:
    """An image holding no ServiceProfiles folder yields the Users profiles alone."""
    _hive(tmp_path, "Users", "alice", "NTUSER.DAT")
    (tmp_path / "Windows" / "System32").mkdir(parents=True)

    assert [profile.home for profile in discover_profiles(WindowsImage(tmp_path))] == [
        r"Users\alice"
    ]


@pytest.mark.parametrize(
    ("files", "expected"),
    [
        pytest.param([(*_CONFIG, "SYSTEM")], True, id="machine_hive"),
        pytest.param([("SAM",)], True, id="machine_hive_at_the_root"),
        pytest.param([("Users", "alice", "NTUSER.DAT")], True, id="user_hive_only"),
        pytest.param([("Users", "alice", "UsrClass.dat")], True, id="usrclass_only"),
        pytest.param(
            [("Users", "alice", "notes.txt")], False, id="profile_without_hive"
        ),
        pytest.param([("etc", "passwd")], False, id="another_system"),
        pytest.param([], False, id="empty_directory"),
    ],
)
def test_directory_holds_windows_evidence_when_it_holds_a_hive(
    tmp_path: Path, files: list[tuple[str, ...]], expected: bool
) -> None:
    """One hive of the machine or of a user is enough to call an image Windows."""
    for parts in files:
        _hive(tmp_path, *parts)

    assert detects(tmp_path) is expected


def test_build_context_binds_what_discovery_found(hive_files: HiveFiles) -> None:
    """An image root yields its hives, its profiles and a hostname from SYSTEM."""
    root = hive_files.root.resolve()
    hive_files.machine(
        "SYSTEM",
        {
            "Select": {"Current": 2},
            rf"ControlSet001\{_COMPUTER_NAME}": {"ComputerName": "OLD-NAME"},
            rf"ControlSet002\{_COMPUTER_NAME}": {"ComputerName": "WKSTN-07"},
        },
    )
    hive_files.ntuser("alice")

    context = build_context(hive_files.root)

    assert context.root == hive_files.root
    assert context.filesystem.image_root == hive_files.root
    assert context.hive_path("system") == root.joinpath(*_CONFIG, "SYSTEM")
    assert context.hive_path("SOFTWARE") is None
    assert context.user_profiles == [
        UserProfile(
            "alice", root / "Users" / "alice", hive_files.ntuser_path("alice").resolve()
        )
    ]
    assert context.active_controlset == "ControlSet002"
    assert context.hostname == "WKSTN-07"


def test_build_context_leaves_the_ledger_of_the_scan_alone(tmp_path: Path) -> None:
    """Building a context keeps the failures the ledger already holds."""
    ledger.record_check_failure("earlier_check", "lost before the context was built")

    build_context(tmp_path)

    assert ledger.failures() == (
        CheckFailure(
            check_id="earlier_check", error="lost before the context was built"
        ),
    )


@pytest.mark.parametrize(
    ("system_keys", "expected"),
    [
        pytest.param({"Select": {"Current": 1}}, "ControlSet001", id="current_1"),
        pytest.param({"Select": {"Current": 2}}, "ControlSet002", id="current_2"),
        pytest.param({"Select": {"Current": 12}}, "ControlSet012", id="current_12"),
        pytest.param(
            {
                "Select": {"Current": 0},
                rf"ControlSet002\{_COMPUTER_NAME}": {"ComputerName": "HOST"},
            },
            "ControlSet002",
            id="current_zero_falls_back_to_a_set_that_names_the_host",
        ),
        pytest.param(
            {
                "Select": {"Current": "2"},
                rf"ControlSet001\{_COMPUTER_NAME}": {"ComputerName": "HOST"},
                rf"ControlSet002\{_COMPUTER_NAME}": {"ComputerName": "HOST"},
            },
            "ControlSet001",
            id="current_that_is_no_number_falls_back_to_the_first_set",
        ),
        pytest.param(
            {rf"ControlSet002\{_COMPUTER_NAME}": {"ComputerName": ""}},
            "ControlSet001",
            id="no_select_key_and_no_named_set",
        ),
        pytest.param(None, "ControlSet001", id="no_system_hive"),
    ],
)
def test_active_controlset_is_read_from_the_select_key(
    hive_files: HiveFiles,
    system_keys: dict[str, dict[str, object]] | None,
    expected: str,
) -> None:
    """Every {controlset} target and service path follows the set Select names."""
    if system_keys is not None:
        hive_files.machine("SYSTEM", system_keys)

    assert build_context(hive_files.root).active_controlset == expected


@pytest.mark.parametrize(
    ("computer_name", "override", "expected"),
    [
        pytest.param("WKSTN-07", "", "WKSTN-07", id="read_from_the_hive"),
        pytest.param("WKSTN-07", "CASE-42", "CASE-42", id="override_wins"),
        pytest.param("", "", "", id="blank_name"),
        pytest.param(7, "", "", id="name_that_is_no_text"),
        pytest.param(None, "", "", id="no_name_value"),
    ],
)
def test_hostname(
    hive_files: HiveFiles, computer_name: object, override: str, expected: str
) -> None:
    """The hostname is the override, else the ComputerName of the active set."""
    values = {} if computer_name is None else {"ComputerName": computer_name}
    hive_files.machine("SYSTEM", {rf"ControlSet001\{_COMPUTER_NAME}": values})

    assert build_context(hive_files.root, hostname=override).hostname == expected


def test_image_without_a_system_hive_has_no_hostname(tmp_path: Path) -> None:
    """Without a SYSTEM hive the hostname stays blank."""
    assert build_context(tmp_path).hostname == ""


def test_machine_hive_and_key_are_none_without_the_hive_or_the_key(
    hive_files: HiveFiles,
) -> None:
    """A hive the image lacks and a key a hive lacks both answer None."""
    hive_files.machine("SOFTWARE", {"Classes": {"Present": "yes"}})
    software_path = hive_files.machine_path("SOFTWARE")
    context = WindowsContext(
        root=hive_files.root,
        hives={"software": software_path},
        user_profiles=[],
        registry=Registry(),
        filesystem=WindowsImage(hive_files.root),
    )

    assert context.hive_path("Software") == software_path
    assert context.machine_hive("SYSTEM") is None
    assert context.machine_key("SYSTEM", "Select") is None
    assert context.machine_key("SOFTWARE", "Missing") is None
    assert context.machine_key("SOFTWARE", "Classes").get("Present") == "yes"
    assert context.machine_hive("SOFTWARE") is context.machine_hive("software")
    assert hive_files.opened == [software_path.resolve()]
    assert hive_files.refused == []


def test_control_set_helpers_follow_the_active_control_set(
    hive_files: HiveFiles,
) -> None:
    """Keys, reported paths and services all name the set the image runs from."""
    hive_files.machine(
        "SYSTEM",
        {
            "Select": {"Current": 2},
            r"ControlSet001\Services\Stale": {"ImagePath": "stale.exe"},
            r"ControlSet002\Services\Evil": {"ImagePath": r"C:\Temp\evil.exe"},
            r"ControlSet002\Services\Other": {"Start": 3},
            r"ControlSet002\Control\Lsa": {"RunAsPPL": 1},
        },
    )
    context = build_context(hive_files.root)

    assert context.control_set_key(r"Control\Lsa").get("RunAsPPL") == 1
    assert context.control_set_key(r"Control\Missing") is None
    assert context.control_set_path(r"Control\Lsa") == (
        r"HKLM\SYSTEM\ControlSet002\Control\Lsa"
    )
    assert [(name, node.get("ImagePath")) for name, node in context.services()] == [
        ("Evil", r"C:\Temp\evil.exe"),
        ("Other", None),
    ]
    assert context.service_path("Evil") == r"HKLM\SYSTEM\ControlSet002\Services\Evil"


def test_image_without_a_system_hive_has_no_services(tmp_path: Path) -> None:
    """No SYSTEM hive means no service to iterate, and nothing raised."""
    context = build_context(tmp_path)

    assert list(context.services()) == []
    assert context.control_set_key("Services") is None


def test_profile_sids_map_each_profile_folder_to_its_account_sid(
    hive_files: HiveFiles,
) -> None:
    """ProfileImagePath is the one link between a profile folder and a SID."""
    hive_files.machine(
        "SOFTWARE",
        {
            rf"{_PROFILE_LIST}\{_ALICE_SID}": {"ProfileImagePath": r"C:\Users\Alice"},
            rf"{_PROFILE_LIST}\S-1-5-21-7-8-9-1002": {
                "ProfileImagePath": "D:/Home/bob/"
            },
            rf"{_PROFILE_LIST}\S-1-5-21-7-8-9-1003": {
                "ProfileImagePath": r"C:\USERS\ALICE"
            },
            rf"{_PROFILE_LIST}\S-1-5-18": {
                "ProfileImagePath": r"%systemroot%\system32\config\systemprofile"
            },
            rf"{_PROFILE_LIST}\S-1-5-19": {
                "ProfileImagePath": r"%systemroot%\ServiceProfiles\LocalService"
            },
            rf"{_PROFILE_LIST}\S-1-5-21-7-8-9-1004": {"ProfileImagePath": "  "},
            rf"{_PROFILE_LIST}\S-1-5-21-7-8-9-1005": {"ProfileImagePath": 7},
            rf"{_PROFILE_LIST}\S-1-5-21-7-8-9-1006": {"Flags": 0},
        },
    )

    assert build_context(hive_files.root).profile_sids == {
        "alice": _ALICE_SID,
        "bob": "S-1-5-21-7-8-9-1002",
        "systemprofile": "S-1-5-18",
        "localservice": "S-1-5-19",
    }


@pytest.mark.parametrize(
    ("profile_keys", "expected"),
    [
        pytest.param(
            {f"{_ALICE_SID}.bak": r"C:\Users\Alice"},
            {"alice": _ALICE_SID},
            id="backup_key_alone",
        ),
        pytest.param(
            {_ALICE_SID: r"C:\Users\TEMP", f"{_ALICE_SID}.BAK": r"C:\Users\Alice"},
            {"alice": _ALICE_SID, "temp": _ALICE_SID},
            id="temporary_profile",
        ),
        pytest.param(
            {f"{_ALICE_SID}.bak": r"C:\Users\Alice", _ALICE_SID: r"C:\Users\Alice"},
            {"alice": _ALICE_SID},
            id="both_keys_name_the_folder",
        ),
        pytest.param(
            {
                "S-1-5-21-7-8-9-1000.bak": r"C:\Users\Alice",
                _ALICE_SID: r"C:\Users\Alice",
            },
            {"alice": _ALICE_SID},
            id="live_key_of_a_recreated_account",
        ),
    ],
)
def test_profile_sids_map_a_backed_up_profile_to_its_account_sid(
    hive_files: HiveFiles, profile_keys: dict[str, str], expected: dict[str, str]
) -> None:
    """A .bak key names its account's SID without the suffix; a live key wins."""
    hive_files.machine(
        "SOFTWARE",
        {
            rf"{_PROFILE_LIST}\{key}": {"ProfileImagePath": folder}
            for key, folder in profile_keys.items()
        },
    )

    assert build_context(hive_files.root).profile_sids == expected


def test_reads_the_context_makes_for_itself_cost_no_coverage(tmp_path: Path) -> None:
    """The hostname and the timeline lookups leave the hives checks asked for alone."""
    context = build_context(tmp_path)

    assert context.hostname == ""
    assert context.profile_sids == {}
    assert context.active_controlset == "ControlSet001"
    assert context.inventory() == (
        _not_collected("DEFAULT", essential=False),
        _not_collected("SAM", essential=False),
        _not_collected("SOFTWARE", essential=False),
        _not_collected("SYSTEM", essential=False),
    )


@pytest.mark.parametrize(
    "software_keys", [None, {"Microsoft": {}}], ids=["no", "empty"]
)
def test_profile_sids_are_empty_without_a_profile_list(
    hive_files: HiveFiles, software_keys: dict[str, dict[str, object]] | None
) -> None:
    """No SOFTWARE hive or no ProfileList key gives an empty map and no error."""
    if software_keys is not None:
        hive_files.machine("SOFTWARE", software_keys)

    assert build_context(hive_files.root).profile_sids == {}


def test_user_hive_iteration_yields_only_the_hives_that_open(
    hive_files: HiveFiles,
) -> None:
    """A profile lacking the hive, or whose hive fails to open, is passed over."""
    hive_files.ntuser("alice", {_RUN: {"Evil": "alice.exe"}})
    hive_files.usrclass("alice", {"CLSID": {"Marker": "alice classes"}})
    hive_files.ntuser("bob", {_RUN: {"Evil": "bob.exe"}})
    _hive(hive_files.root, "Users", "carol", "NTUSER.DAT")
    _hive(hive_files.root, "Users", "carol", "UsrClass.dat")
    (hive_files.root / "Users" / "Public").mkdir()
    context = build_context(hive_files.root)

    assert [
        (profile.username, context.registry.open_key(hive, _RUN).get("Evil"))
        for profile, hive in context.iter_user_hives()
    ] == [("alice", "alice.exe"), ("bob", "bob.exe")]
    assert [
        (profile.username, context.registry.open_key(hive, "CLSID").get("Marker"))
        for profile, hive in context.iter_usrclass_hives()
    ] == [("alice", "alice classes")]


def test_class_roots_are_the_machine_root_then_the_root_of_each_user(
    hive_files: HiveFiles,
) -> None:
    """Machine classes sit below Classes; a user's own fill a hive from its root."""
    hive_files.machine("SOFTWARE")
    hive_files.usrclass("alice")
    hive_files.ntuser("bob")
    hive_files.usrclass("carol")
    context = build_context(hive_files.root)
    usrclass_hives = {
        profile.username: hive for profile, hive in context.iter_usrclass_hives()
    }

    roots = list(context.class_roots())

    assert [_described(root) for root in roots] == [
        ("Classes", r"HKLM\SOFTWARE\Classes", AccessLevel.SYSTEM, ""),
        ("", r"HKU\alice\Software\Classes", AccessLevel.USER, "alice"),
        ("", r"HKU\carol\Software\Classes", AccessLevel.USER, "carol"),
    ]
    assert roots[0].hive is context.machine_hive("SOFTWARE")
    assert roots[1].hive is usrclass_hives["alice"]
    assert roots[2].hive is usrclass_hives["carol"]


def test_class_roots_without_a_software_hive_are_the_users_alone(
    hive_files: HiveFiles,
) -> None:
    """A collection of user hives still offers the classes those users registered."""
    hive_files.usrclass("alice")

    roots = list(build_context(hive_files.root).class_roots())

    assert [root.canonical_path for root in roots] == [r"HKU\alice\Software\Classes"]


def test_user_class_roots_leave_the_software_hive_unrequested(
    hive_files: HiveFiles,
) -> None:
    """Only the users' own class roots are yielded, and SOFTWARE stays unread."""
    hive_files.machine("SOFTWARE")
    hive_files.usrclass("alice")
    context = build_context(hive_files.root)

    roots = list(context.user_class_roots())

    assert [_described(root) for root in roots] == [
        ("", r"HKU\alice\Software\Classes", AccessLevel.USER, "alice"),
    ]
    software = next(
        record for record in context.inventory() if record.name == "SOFTWARE"
    )
    assert software.essential is False


def test_wow64_view_reads_and_reports_below_wow6432node(hive_files: HiveFiles) -> None:
    """The 32-bit view of a class root sits below Wow6432Node in the same hive."""
    hive_files.machine("SOFTWARE")
    hive_files.usrclass("alice")
    roots = list(build_context(hive_files.root).class_roots())

    views = [root.wow64_view() for root in roots]

    assert [_described(view) for view in views] == [
        (
            r"Classes\Wow6432Node",
            r"HKLM\SOFTWARE\Classes\Wow6432Node",
            AccessLevel.SYSTEM,
            "",
        ),
        (
            "Wow6432Node",
            r"HKU\alice\Software\Classes\Wow6432Node",
            AccessLevel.USER,
            "alice",
        ),
    ]
    assert [view.hive for view in views] == [root.hive for root in roots]


@pytest.mark.parametrize(
    ("wow64", "user_server_key", "expected"),
    [
        pytest.param(False, "", "native.dll", id="machine_native_view"),
        pytest.param(True, "", "wow64.dll", id="machine_32_bit_view"),
        pytest.param(False, "CLSID", "user.dll", id="users_own_native_view_first"),
        pytest.param(
            True, r"Wow6432Node\CLSID", "user.dll", id="users_own_32_bit_view_first"
        ),
        pytest.param(
            True, "CLSID", "wow64.dll", id="users_native_view_unread_in_32_bit"
        ),
    ],
)
def test_view_inproc_server_falls_back_to_the_machine_view_of_its_bitness(
    hive_files: HiveFiles, wow64: bool, user_server_key: str, expected: str
) -> None:
    """A class missing from a user's view is read from the same-bitness machine view."""
    hive_files.machine(
        "SOFTWARE",
        {
            rf"Classes\CLSID\{_CLSID}\InprocServer32": {"(Default)": "native.dll"},
            rf"Classes\Wow6432Node\CLSID\{_CLSID}\InprocServer32": {
                "(Default)": "wow64.dll"
            },
        },
    )
    user_keys = (
        {rf"{user_server_key}\{_CLSID}\InprocServer32": {"(Default)": "user.dll"}}
        if user_server_key
        else {}
    )
    hive_files.usrclass("alice", user_keys)
    context = build_context(hive_files.root)
    (user_root,) = context.user_class_roots()
    view = user_root.wow64_view() if wow64 else user_root

    assert context.view_inproc_server(view, _CLSID, wow64) == expected


def test_view_inproc_server_without_a_software_hive_reads_the_view_alone(
    hive_files: HiveFiles,
) -> None:
    """Without SOFTWARE a class resolves from the user's view, else to nothing."""
    hive_files.usrclass(
        "alice", {rf"CLSID\{_CLSID}\InprocServer32": {"(Default)": "user.dll"}}
    )
    context = build_context(hive_files.root)
    (user_root,) = context.user_class_roots()

    assert context.view_inproc_server(user_root, _CLSID, wow64=False) == "user.dll"
    assert context.view_inproc_server(user_root.wow64_view(), _CLSID, wow64=True) == ""


def test_path_key_folds_case_as_windows_compares_names(tmp_path: Path) -> None:
    """Two spellings of one registry or file path share one key."""
    context = build_context(tmp_path)

    assert context.path_key(r"HKLM\SOFTWARE\Straße\RUN") == r"hklm\software\strasse\run"


def test_resolve_inspects_the_file_a_finding_names_inside_the_image(
    tmp_path: Path,
) -> None:
    """The context resolves against its own image, through its own filesystem."""
    payload = tmp_path / "Temp" / "evil.exe"
    payload.parent.mkdir()
    payload.write_bytes(b"MZ")

    resolved = build_context(tmp_path).resolve(Finding(value=r"C:\Temp\evil.exe -x"))

    assert resolved.exists is True
    assert resolved.sha256 == hashlib.sha256(b"MZ").hexdigest()


def test_timestamp_dates_a_user_key_through_the_sid_of_its_profile(
    hive_files: HiveFiles, event_logs: EventLogs
) -> None:
    """A registry finding is dated from the Sysmon record of the same write."""
    hive_files.machine(
        "SOFTWARE",
        {rf"{_PROFILE_LIST}\{_ALICE_SID}": {"ProfileImagePath": r"C:\Users\alice"}},
    )
    written = datetime(2024, 3, 5, 9, 30, 0)
    event_logs.seed(
        "Microsoft-Windows-Sysmon%4Operational.evtx",
        FakeEventRecord(
            13, "TargetObject", rf"HKU\{_ALICE_SID}\{_RUN}\Evil", 9, when=written
        ),
        FakeEventRecord(
            13,
            "TargetObject",
            r"HKLM\SYSTEM\CurrentControlSet\Services\Evil\ImagePath",
            10,
            when=written,
        ),
    )
    context = build_context(hive_files.root)

    user_key = context.timestamp(Finding(path=rf"HKU\alice\{_RUN}\Evil"))
    service = context.timestamp(
        Finding(path=r"HKLM\SYSTEM\ControlSet002\Services\Evil\ImagePath")
    )
    unknown_user = context.timestamp(Finding(path=rf"HKU\bob\{_RUN}\Evil"))

    assert (user_key.last_change, user_key.change_source) == (
        "2024-03-05 09:30:00",
        "event log",
    )
    assert (service.last_change, service.change_source) == (
        "2024-03-05 09:30:00",
        "event log",
    )
    assert unknown_user.change_evidence is ChangeEvidence.NOT_APPLICABLE


def test_timestamp_dates_a_file_from_the_mft_named_as_metadata_file(
    hive_files: HiveFiles,
) -> None:
    """The $MFT an operator names reaches the time sources of the context."""
    mft = hive_files.root.parent / "collected.mft"
    mft.write_bytes(build_file_record(0, parent=5, name="evil.exe"))
    context = build_context(hive_files.root, metadata_file=mft)

    dated = context.timestamp(Finding(path="evil.exe"))

    assert (dated.last_change, dated.change_source) == ("2026-07-21 23:25:25", "$MFT")


def test_standalone_machine_hive_is_the_whole_scan_target(
    hive_files: HiveFiles,
) -> None:
    """A single hive file is a valid target: its folder is the root, with no users."""
    hive_file = hive_files.root / "software"
    hive_files.add(hive_file, {"Classes": {"Present": "yes"}})

    context = build_context(hive_file, hostname="CASE-42")

    assert context.standalone is True
    assert context.resolve(Finding(value=r"C:\Temp\gone.exe")).exists is None
    assert context.root == hive_files.root
    assert context.filesystem.image_root == hive_files.root
    assert context.hive_path("SOFTWARE") == hive_file
    assert context.user_profiles == []
    assert context.hostname == "CASE-42"
    assert context.machine_key("SOFTWARE", "Classes").get("Present") == "yes"
    assert context.inventory() == (
        SourceRecord(
            name="SOFTWARE",
            status=SourceStatus.OPENED,
            path=str(hive_file),
            essential=True,
            loss=HIVE_NOT_READ,
        ),
    )


@pytest.mark.parametrize(
    ("file_name", "ntuser", "usrclass"),
    [
        pytest.param("NTUSER.DAT", True, False, id="ntuser"),
        pytest.param("usrclass.dat", False, True, id="usrclass_in_lower_case"),
    ],
)
def test_standalone_user_hive_is_reported_under_its_file_name(
    hive_files: HiveFiles, file_name: str, ntuser: bool, usrclass: bool
) -> None:
    """A lone user hive has no account to name, so no user is invented for it."""
    hive_file = hive_files.root / file_name
    hive_files.add(hive_file, {_RUN: {"Evil": "evil.exe"}, "CLSID": {"Evil": "x.dll"}})

    context = build_context(hive_file)

    assert context.user_profiles == [
        UserProfile(
            username=file_name,
            profile_path=hive_files.root,
            ntuser_path=hive_file if ntuser else None,
            usrclass_path=hive_file if usrclass else None,
        )
    ]
    assert context.hive_path(file_name) is None
    targets = (
        RegistryTarget(path=_RUN, scope=HiveScope.HKU),
        RegistryTarget(path=r"Software\Classes\CLSID", scope=HiveScope.HKU),
    )
    assert [hit.path for hit in read_targets(targets, context)] == [
        rf"HKU\{file_name}\{_RUN}\Evil"
        if ntuser
        else rf"HKU\{file_name}\Software\Classes\CLSID\Evil"
    ]
    assert [record.status for record in context.inventory()] == [SourceStatus.OPENED]


def test_inventory_states_what_became_of_every_hive(hive_files: HiveFiles) -> None:
    """Each expected hive is reported by name as opened, failed, unread or absent."""
    root = hive_files.root.resolve()
    hive_files.machine("SOFTWARE")
    system = _hive(root, *_CONFIG, "SYSTEM")
    sam = _hive(root, *_CONFIG, "SAM")
    hive_files.ntuser("alice")
    hive_files.usrclass("alice")
    context = build_context(hive_files.root)
    context.machine_hive("SOFTWARE")
    context.machine_hive("SYSTEM")
    list(context.iter_user_hives())

    assert context.inventory() == (
        SourceRecord(
            name="SAM", status=SourceStatus.NOT_READ, path=str(sam), loss=HIVE_NOT_READ
        ),
        SourceRecord(
            name="SOFTWARE",
            status=SourceStatus.OPENED,
            path=str(root.joinpath(*_CONFIG, "SOFTWARE")),
            essential=True,
            loss=HIVE_NOT_READ,
        ),
        SourceRecord(
            name="SYSTEM",
            status=SourceStatus.OPEN_FAILED,
            path=str(system),
            essential=True,
            error=f"OSError: pyregf_file_open: unable to open file: {system}",
            loss=HIVE_NOT_READ,
        ),
        SourceRecord(
            name="NTUSER.DAT",
            status=SourceStatus.OPENED,
            owner="alice",
            path=str(root / "Users" / "alice" / "NTUSER.DAT"),
            loss=HIVE_NOT_READ,
        ),
        SourceRecord(
            name="UsrClass.dat",
            status=SourceStatus.NOT_READ,
            owner="alice",
            path=str(hive_files.usrclass_path("alice").resolve()),
            loss=HIVE_NOT_READ,
        ),
        _not_collected("DEFAULT", essential=False),
    )


def test_inventory_of_an_empty_image_names_every_machine_hive(tmp_path: Path) -> None:
    """Every absent machine hive is named; those the scan asked for cost coverage."""
    context = build_context(tmp_path)
    context.machine_hive("sam")
    context.machine_key("SYSTEM", "Select")

    inventory = context.inventory()

    assert inventory == (
        _not_collected("DEFAULT", essential=False),
        _not_collected("SAM", essential=True),
        _not_collected("SOFTWARE", essential=False),
        _not_collected("SYSTEM", essential=True),
    )
    assert [record.name for record in inventory if record.loses_coverage] == [
        "SAM",
        "SYSTEM",
    ]


def _context_over(hive_files: HiveFiles, hive_path: Path) -> WindowsContext:
    """Build a context whose SOFTWARE hive lies at a path the test chose."""
    return WindowsContext(
        root=hive_files.root,
        hives={"SOFTWARE": hive_path},
        user_profiles=[],
        registry=Registry(),
        filesystem=WindowsImage(hive_files.root),
    )


def _path_of_length(root: Path, length: int) -> Path:
    """Return a hive path of exactly this length directly below a root."""
    padding = length - len(str(root)) - 1
    assert padding > 0, "the temporary root is already longer than the wanted length"
    return root / ("h" * padding)


@pytest.mark.parametrize(
    "spelling",
    ["detour", "unresolvable", "past_the_long_path_limit"],
)
def test_inventory_finds_the_attempt_of_a_hive_however_its_path_is_spelled(
    hive_files: HiveFiles, spelling: str
) -> None:
    """An opened hive is reported as opened whatever shape its path has."""
    if spelling == "detour":
        (hive_files.root / "sub").mkdir()
        hive_path = hive_files.root / "sub" / ".." / "SOFTWARE"
    elif spelling == "unresolvable":
        hive_path = UnresolvablePath(hive_files.root / "SOFTWARE")
    else:
        hive_path = _path_of_length(hive_files.root, 250)
    hive_files.add(Path(str(hive_path)))
    context = _context_over(hive_files, hive_path)

    assert context.machine_hive("SOFTWARE") is not None
    assert context.inventory() == (
        SourceRecord(
            name="SOFTWARE",
            status=SourceStatus.OPENED,
            path=str(hive_path),
            essential=True,
            loss=HIVE_NOT_READ,
        ),
        _not_collected("DEFAULT", essential=False),
        _not_collected("SAM", essential=False),
        _not_collected("SYSTEM", essential=False),
    )
