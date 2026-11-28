"""Tests for the systemd timer checks (T1053.006): system and user timers."""

from __future__ import annotations

from collections.abc import Iterator
from pathlib import Path

import pytest
from pyrsistencesniper.core import ledger
from pyrsistencesniper.core.models import AccessLevel, FileWriteTime
from pyrsistencesniper.linux import units
from pyrsistencesniper.linux.context import LinuxContext
from pyrsistencesniper.linux.systemd import Directive
from pyrsistencesniper.plugins.linux.T1053 import systemd_timers
from pyrsistencesniper.plugins.linux.T1053.systemd_timers import (
    SystemdSystemTimer,
    SystemdUserTimer,
)
from pyrsistencesniper.posix.passwd import Account

from .conftest import linux_context
from .trees import linked_context

_SYSTEM = "etc/systemd/system"
_VENDOR = "usr/lib/systemd/system"
_GLOBAL = "usr/lib/systemd/user"
_OWN = "home/alice/.config/systemd/user"
_ROOT_OWN = "root/.config/systemd/user"
_LOCAL = "etc/systemd/user"
_PROGRAMS_MARKER = "bin/sh"
_BACKUP_SERVICE = """\
[Unit]
Description=Backup

[Service]
Type=oneshot
ExecStartPre=/bin/mkdir -p /var/backups
ExecStart=/usr/local/bin/backup --all
ExecStart=-/usr/local/bin/backup --prune
"""
_ARABIC_INDIC_THREE = chr(0x663)
_OWN_COMMAND = "/opt/own"
_PULLED_IN = " This unit is pulled in through timers.target.wants."
_NOT_PULLED_IN = " No .wants link pulls this unit in; something else must start it."
_UNDER_ALIAS = " The timer starts this when loaded under its alias y.timer."
_ACCOUNT_LIST = "etc/passwd"
_GROUP_LIST = "etc/group"
_STAFF = {_GROUP_LIST: "staff:x:1500:\n"}
_TOOR_FIRST = "toor:x:0:7::/root:/bin/sh\nroot:x:0:0:root:/root:/bin/sh\n"


def _timer(*settings: str) -> str:
    """Return a timer unit holding the given [Timer] settings."""
    return "[Timer]\n" + "".join(f"{setting}\n" for setting in settings)


def _service(command: str) -> str:
    """Return a service unit running one command."""
    return f"[Service]\nExecStart={command}\n"


def _recorded(
    monkeypatch: pytest.MonkeyPatch, context: LinuxContext, method: str
) -> list[str]:
    """Record the path of every call to one method of the tree."""
    paths: list[str] = []
    original = getattr(context.filesystem, method)

    def recording(path: str, *rest: int) -> object:
        """Note the path and answer as the tree does."""
        paths.append(path)
        return original(path, *rest)

    monkeypatch.setattr(context.filesystem, method, recording)
    return paths


def _counted(monkeypatch: pytest.MonkeyPatch, name: str) -> list[tuple[object, ...]]:
    """Record the arguments of every call to one function of the timer module."""
    calls: list[tuple[object, ...]] = []
    original = getattr(systemd_timers, name)

    def counting(*arguments: object) -> object:
        """Note the call and answer as the function does."""
        calls.append(arguments)
        return original(*arguments)

    monkeypatch.setattr(systemd_timers, name, counting)
    return calls


def _budget_looks(monkeypatch: pytest.MonkeyPatch) -> list[dict[str, str]]:
    """Record the texts of every look the candidates of a value take at sizes."""
    looks: list[dict[str, str]] = []
    original = systemd_timers._Candidates.budget

    def counting(
        candidates: systemd_timers._Candidates, texts: dict[str, str]
    ) -> int | None:
        """Note the look and answer as the values do."""
        looks.append(texts)
        return original(candidates, texts)

    monkeypatch.setattr(systemd_timers._Candidates, "budget", counting)
    return looks


def _walks(monkeypatch: pytest.MonkeyPatch) -> dict[str, int]:
    """Count the walks over the settings parsed from each file, by the path read."""
    walks: dict[str, int] = {}
    original = units.read_settings

    class Settings(list[Directive]):
        """The settings of one file, noting each walk over them."""

        def __init__(self, path: str, settings: list[Directive]) -> None:
            """Keep the settings with the path of the file they were read from."""
            super().__init__(settings)
            self.path = path

        def __iter__(self) -> Iterator[Directive]:
            """Note the walk and go through the settings."""
            walks[self.path] = walks.get(self.path, 0) + 1
            return super().__iter__()

    def parsed(text: str, path: str) -> tuple[list[Directive], bool]:
        """Parse a unit file into settings that note each walk over them."""
        settings, refused = original(text, path)
        return Settings(path, settings), refused

    monkeypatch.setattr(units, "read_settings", parsed)
    return walks


def _template_timer(
    tmp_path: Path, values: list[str], instances: list[str]
) -> LinuxContext:
    """Build a template timer with Unit values, its service and instance folders."""
    context = linux_context(
        tmp_path,
        {
            f"{_SYSTEM}/x@.timer": _timer("OnCalendar=daily", *values),
            f"{_SYSTEM}/x@.service": _service("/bin/true %i"),
        },
    )
    for instance in instances:
        (tmp_path / "image" / _SYSTEM / f"x@{instance}.timer.d").mkdir()
    return context


def _started(
    tmp_path: Path, unit: str, files: dict[str, str], os_release: bytes = b""
) -> str:
    """Return the value of the row of a timer whose Unit setting names a unit."""
    context = linux_context(
        tmp_path,
        {
            f"{_SYSTEM}/job.timer": _timer("OnCalendar=daily", f"Unit={unit}"),
            f"{_SYSTEM}/job.service": _service(_OWN_COMMAND),
            **files,
        },
    )
    if os_release:
        (tmp_path / "image" / "etc" / "os-release").write_bytes(os_release)
    (finding,) = SystemdSystemTimer(context).run()
    assert finding.path == "/etc/systemd/system/job.timer [OnCalendar=daily]"
    return finding.value


def test_timer_reports_the_command_of_the_service_of_its_own_name(
    tmp_path: Path,
) -> None:
    """Each ExecStart command of the service a timer starts is a row at the timer."""
    context = linux_context(
        tmp_path,
        {
            f"{_SYSTEM}/backup.timer": _timer("OnCalendar=daily"),
            f"{_SYSTEM}/backup.service": _BACKUP_SERVICE,
        },
    )

    findings = SystemdSystemTimer(context).run()

    path = "/etc/systemd/system/backup.timer [OnCalendar=daily]"
    assert [(f.path, f.value, f.access_gained) for f in findings] == [
        (path, "/usr/local/bin/backup --all", AccessLevel.ROOT),
        (path, "/usr/local/bin/backup --prune", AccessLevel.ROOT),
    ]
    dated_by = (FileWriteTime(path="/etc/systemd/system/backup.timer"),)
    assert all(f.time_evidence == dated_by for f in findings)


def test_unit_setting_names_the_service_a_timer_starts(tmp_path: Path) -> None:
    """A timer with a Unit setting reports the command of the service it names."""
    context = linux_context(
        tmp_path,
        {
            f"{_SYSTEM}/nightly.timer": _timer("OnCalendar=daily", "Unit=wipe.service"),
            f"{_SYSTEM}/nightly.service": _service("/opt/nightly"),
            f"{_SYSTEM}/wipe.service": _service("/opt/wipe"),
        },
    )

    values = [finding.value for finding in SystemdSystemTimer(context).run()]

    assert values == ["/opt/wipe"]


def test_first_unit_setting_decides_the_service_a_timer_starts(tmp_path: Path) -> None:
    """systemd keeps the first Unit setting of a timer and ignores every later one."""
    context = linux_context(
        tmp_path,
        {
            f"{_SYSTEM}/job.timer": _timer(
                "OnCalendar=daily", "Unit=first.service", "Unit=second.service"
            ),
            f"{_SYSTEM}/first.service": _service("/opt/first"),
            f"{_SYSTEM}/second.service": _service("/opt/second"),
        },
    )

    values = [finding.value for finding in SystemdSystemTimer(context).run()]

    assert values == ["/opt/first"]


def test_unit_setting_of_a_drop_in_counts_where_the_unit_file_states_none(
    tmp_path: Path,
) -> None:
    """The unit file is read ahead of its drop-ins, so its Unit setting is the first."""
    context = linux_context(
        tmp_path,
        {
            f"{_VENDOR}/named.timer": _timer("OnCalendar=hourly", "Unit=named.service"),
            f"{_VENDOR}/named.service": _service("/usr/bin/named"),
            f"{_SYSTEM}/named.timer.d/unit.conf": _timer("Unit=other.service"),
            f"{_VENDOR}/plain.timer": _timer("OnCalendar=hourly"),
            f"{_VENDOR}/plain.service": _service("/usr/bin/plain"),
            f"{_SYSTEM}/plain.timer.d/unit.conf": _timer("Unit=other.service"),
            f"{_SYSTEM}/other.service": _service("/opt/other"),
        },
    )

    findings = SystemdSystemTimer(context).run()

    assert [(f.path, f.value) for f in findings] == [
        ("/usr/lib/systemd/system/named.timer [OnCalendar=hourly]", "/usr/bin/named"),
        ("/usr/lib/systemd/system/plain.timer [OnCalendar=hourly]", "/opt/other"),
    ]


def test_drop_in_files_of_all_directories_are_read_in_the_order_of_their_names(
    tmp_path: Path,
) -> None:
    """The first Unit setting is that of the drop-in file whose name sorts first."""
    context = linux_context(
        tmp_path,
        {
            f"{_VENDOR}/sync.timer": _timer("OnCalendar=hourly"),
            f"{_VENDOR}/sync.timer.d/10-a.conf": _timer("Unit=a.service"),
            f"{_SYSTEM}/sync.timer.d/20-b.conf": _timer("Unit=b.service"),
            f"{_SYSTEM}/a.service": _service("/opt/a"),
            f"{_SYSTEM}/b.service": _service("/opt/b"),
        },
    )

    values = [finding.value for finding in SystemdSystemTimer(context).run()]

    assert values == ["/opt/a"]


@pytest.mark.parametrize("hiding", ["", "# masked\n", "[Timer]\nPersistent=true\n"])
def test_drop_in_file_hides_the_one_of_its_name_in_a_later_directory(
    tmp_path: Path, hiding: str
) -> None:
    """A drop-in file in /etc replaces the vendor one of its name, even when empty."""
    context = linux_context(
        tmp_path,
        {
            f"{_VENDOR}/sync.timer": _timer("OnCalendar=hourly"),
            f"{_VENDOR}/sync.timer.d/x.conf": _timer("Unit=a.service", "OnBootSec=1h"),
            f"{_SYSTEM}/sync.timer.d/x.conf": hiding,
            f"{_SYSTEM}/a.service": _service("/opt/a"),
            f"{_VENDOR}/sync.service": _service("/usr/bin/sync-agent"),
        },
    )

    findings = SystemdSystemTimer(context).run()

    assert [(f.path, f.value) for f in findings] == [
        (
            "/usr/lib/systemd/system/sync.timer [OnCalendar=hourly]",
            "/usr/bin/sync-agent",
        )
    ]


def test_drop_in_file_systemd_passes_over_by_its_name_is_left_out(
    tmp_path: Path,
) -> None:
    """A hidden file and one with another ending in a drop-in folder state nothing."""
    context = linux_context(
        tmp_path,
        {
            f"{_SYSTEM}/sync.timer": _timer("OnCalendar=hourly"),
            f"{_SYSTEM}/sync.timer.d/.hidden.conf": _timer("Unit=a.service"),
            f"{_SYSTEM}/sync.timer.d/unit.conf.bak": _timer("Unit=a.service"),
            f"{_SYSTEM}/a.service": _service("/opt/a"),
            f"{_SYSTEM}/sync.service": _service("/usr/bin/sync-agent"),
        },
    )

    values = [finding.value for finding in SystemdSystemTimer(context).run()]

    assert values == ["/usr/bin/sync-agent"]


@pytest.mark.parametrize(
    "named",
    [
        "",
        "nothing",
        "decoy.SERVICE",
        '"decoy.service"',
        "de coy.service",
        "@decoy.service",
        ".service",
        "d" * 248 + ".service",
        "decoy%%.service",
        "decoy%Q.service",
        "decoy%-x.service",
        "decoy.service%",
        pytest.param("%n" * 200 + ".service", id="filled-in-past-the-limit"),
    ],
)
def test_unit_setting_systemd_refuses_as_a_unit_name_is_passed_over(
    tmp_path: Path, named: str
) -> None:
    """A refused Unit value leaves the choice to a later one, or to the own service."""
    context = linux_context(
        tmp_path,
        {
            f"{_SYSTEM}/job.timer": _timer("OnCalendar=daily", f"Unit={named}"),
            f"{_SYSTEM}/job.service": _service("/opt/implant --beacon"),
            f"{_SYSTEM}/late.timer": _timer(
                "OnCalendar=daily", f"Unit={named}", "Unit=real.service"
            ),
            f"{_SYSTEM}/late.service": _service("/opt/late"),
            f"{_SYSTEM}/real.service": _service("/opt/real"),
        },
    )

    values = [finding.value for finding in SystemdSystemTimer(context).run()]

    assert values == ["/opt/implant --beacon", "/opt/real"]


@pytest.mark.parametrize("named", ["job.timer", "%n", "%N.timer", "%p.timer"])
def test_unit_setting_naming_the_timer_itself_is_passed_over(
    tmp_path: Path, named: str
) -> None:
    """A timer that names itself as the unit to start runs the service of its name."""
    context = linux_context(
        tmp_path,
        {
            f"{_SYSTEM}/job.timer": _timer("OnCalendar=daily", f"Unit={named}"),
            f"{_SYSTEM}/job.service": _service("/opt/implant --beacon"),
        },
    )

    values = [finding.value for finding in SystemdSystemTimer(context).run()]

    assert values == ["/opt/implant --beacon"]


@pytest.mark.parametrize(
    "named", ["other.timer", "backup.target", "d" * 247 + ".service"]
)
def test_unit_setting_may_name_a_unit_of_any_type(tmp_path: Path, named: str) -> None:
    """A valid unit name of any type is started; one without a service file is named."""
    context = linux_context(
        tmp_path,
        {
            f"{_SYSTEM}/job.timer": _timer("OnCalendar=daily", f"Unit={named}"),
            f"{_SYSTEM}/job.service": _service("/opt/job"),
        },
    )

    (finding,) = SystemdSystemTimer(context).run()

    assert (finding.value, finding.command) == (named, "")


@pytest.mark.parametrize(
    ("timer", "named", "started"),
    [
        ("job.timer", "a%ib.service", "ab.service"),
        ("job.timer", "evil-%p.service", "evil-job.service"),
        ("job.timer", "x-%n.service", "x-job.timer.service"),
        ("job@x.timer", "a-%i.service", "a-x.service"),
        ("job@x.timer", "y-%N.service", "y-job@x.service"),
        ("job@x.timer", "%p.service", "job.service"),
        ("foo-bar@x.timer", "%j.service", "bar.service"),
        ("plain.timer", "x%j.service", "xplain.service"),
        ("my-job.timer", "x%j.service", "xjob.service"),
        ("my-job.timer", "evil-%p.service", "evil-my-job.service"),
        ("job@.timer", "x@%i.service", "x@.service"),
        pytest.param(
            "job.timer", "a" + "%i" * 300 + ".service", "a.service", id="long-text"
        ),
    ],
)
def test_specifiers_of_a_unit_setting_are_filled_in_from_the_timer_name(
    tmp_path: Path, timer: str, named: str, started: str
) -> None:
    """systemd fills in name, prefix and instance of the timer ahead of its checks."""
    context = linux_context(
        tmp_path,
        {
            f"{_SYSTEM}/{timer}": _timer("OnCalendar=daily", f"Unit={named}"),
            f"{_SYSTEM}/{started}": _service("/opt/started"),
        },
    )

    values = [finding.value for finding in SystemdSystemTimer(context).run()]

    assert values == ["/opt/started"]


def test_specifier_the_host_fills_in_stays_in_the_unit_name(tmp_path: Path) -> None:
    """A unit named after the host or its machine ID is shown as the file writes it."""
    context = linux_context(
        tmp_path,
        {
            f"{_SYSTEM}/job.timer": _timer("OnCalendar=daily", "Unit=evil-%H.service"),
            f"{_SYSTEM}/job.service": _service("/opt/job"),
        },
    )

    (finding,) = SystemdSystemTimer(context).run()

    assert (finding.value, finding.command) == ("evil-%H.service", "")


@pytest.mark.parametrize(
    ("named", "started"),
    [
        ("%u.service", "root.service"),
        ("%U.service", "0.service"),
        ("%g.service", "root.service"),
        ("%G.service", "0.service"),
    ],
)
def test_user_and_group_of_the_system_manager_fill_in_a_unit_setting(
    tmp_path: Path, named: str, started: str
) -> None:
    """The system manager runs as root, so its user is root and its user ID 0."""
    files = {f"{_SYSTEM}/{started}": _service("/opt/evil")}

    assert _started(tmp_path, named, files) == "/opt/evil"


def test_user_and_group_of_a_user_manager_stay_in_the_unit_name(
    tmp_path: Path,
) -> None:
    """A timer every user manager shares names a unit of each account as written."""
    context = linux_context(
        tmp_path,
        {
            f"{_GLOBAL}/job.timer": _timer("OnCalendar=daily", "Unit=%u.service"),
            f"{_GLOBAL}/job.service": _service(_OWN_COMMAND),
        },
    )

    (finding,) = SystemdUserTimer(context).run()

    assert (finding.value, finding.command) == ("%u.service", "")


@pytest.mark.parametrize(
    ("named", "started"),
    [
        ("%u-job.service", "alice-job.service"),
        ("%U.service", "1000.service"),
        ("%g.service", "staff.service"),
        ("%G.service", "1500.service"),
    ],
)
def test_user_and_group_of_an_account_fill_in_the_unit_its_timer_starts(
    tmp_path: Path, named: str, started: str
) -> None:
    """An account's manager fills in its user and group from the account lists."""
    context = linux_context(
        tmp_path,
        {
            _ACCOUNT_LIST: (
                "root:x:0:0:root:/root:/bin/bash\n"
                "alice:x:1000:1500:Alice:/home/alice:/bin/bash\n"
                "other:x:1000:1600::/home/other:/bin/bash\n"
            ),
            _GROUP_LIST: "broken:x:none:\nstaff:x:1500:\nlater:x:1500:\n",
            f"{_OWN}/job.timer": _timer("OnCalendar=daily", f"Unit={named}"),
            f"{_OWN}/job.service": _service("/home/alice/own"),
            f"{_OWN}/{started}": _service("/home/alice/.cache/implant"),
        },
    )

    (finding,) = SystemdUserTimer(context).run()

    assert (finding.path, finding.value, finding.access_gained) == (
        "/home/alice/.config/systemd/user/job.timer [OnCalendar=daily]",
        "/home/alice/.cache/implant",
        AccessLevel.USER,
    )


@pytest.mark.parametrize(
    ("home", "named", "groups"),
    [
        pytest.param("home/alice", "%g.service", {}, id="group-list-left-out"),
        pytest.param("home/bob", "%u.service", _STAFF, id="account-without-entry"),
        pytest.param("home/bob", "%G.service", _STAFF, id="group-of-no-entry"),
    ],
)
def test_user_or_group_the_tree_leaves_open_stays_in_the_unit_name(
    tmp_path: Path, home: str, named: str, groups: dict[str, str]
) -> None:
    """A user or group the account lists leave unknown is shown as written."""
    own = f"{home}/.config/systemd/user"
    context = linux_context(
        tmp_path,
        {
            **groups,
            f"{own}/job.timer": _timer("OnCalendar=daily", f"Unit={named}"),
            f"{own}/job.service": _service(_OWN_COMMAND),
        },
    )

    (finding,) = SystemdUserTimer(context).run()

    assert (finding.value, finding.command) == (named, "")


@pytest.mark.parametrize(
    "files",
    [
        pytest.param({_GROUP_LIST: "other:x:5:\n"}, id="list-without-the-group"),
        pytest.param({_PROGRAMS_MARKER: ""}, id="whole-tree-without-a-list"),
    ],
)
def test_group_of_no_listed_name_fills_in_as_its_number(
    tmp_path: Path, files: dict[str, str]
) -> None:
    """A group ID the known group list names nothing for fills in as its digits."""
    context = linux_context(
        tmp_path,
        {
            **files,
            f"{_OWN}/job.timer": _timer("OnCalendar=daily", "Unit=%g.service"),
            f"{_OWN}/1000.service": _service("/home/alice/.cache/implant"),
            f"{_OWN}/job.service": _service("/home/alice/own"),
        },
    )

    (finding,) = SystemdUserTimer(context).run()

    assert (finding.value, finding.access_gained) == (
        "/home/alice/.cache/implant",
        AccessLevel.USER,
    )


@pytest.mark.parametrize(
    ("groups", "group"),
    [
        pytest.param("staff:x:1000\n", "staff", id="line-ending-at-the-group-id"),
        pytest.param(
            "short:x\nstaff:x:1000:\n", "staff", id="line-short-of-a-group-id"
        ),
        pytest.param("long:x:1000:a:b\n", "long", id="line-past-four-fields"),
    ],
)
def test_group_list_line_names_its_group_as_glibc_reads_it(
    tmp_path: Path, groups: str, group: str
) -> None:
    """A group line needs a name, a password and an ID, and may leave out members."""
    context = linux_context(
        tmp_path,
        {
            _GROUP_LIST: groups,
            f"{_OWN}/job.timer": _timer("OnCalendar=daily", "Unit=%g.service"),
            f"{_OWN}/{group}.service": _service("/home/alice/.cache/implant"),
            f"{_OWN}/job.service": _service("/home/alice/own"),
        },
    )

    (finding,) = SystemdUserTimer(context).run()

    assert finding.value == "/home/alice/.cache/implant"


def test_group_list_too_large_to_read_is_recorded_and_stays_open(
    tmp_path: Path,
) -> None:
    """An oversized group list is named in the ledger, and %g stays as written."""
    context = linux_context(
        tmp_path,
        {
            _GROUP_LIST: "staff:x:1000:\n" + "#" * (8 << 20),
            f"{_OWN}/job.timer": _timer("OnCalendar=daily", "Unit=%g.service"),
            f"{_OWN}/job.service": _service("/home/alice/own"),
        },
    )

    (finding,) = SystemdUserTimer(context).run()

    assert (finding.value, finding.command) == ("%g.service", "")
    (failure,) = ledger.failures()
    assert (failure.check_id, failure.artifact) == (
        "systemd_user_timer",
        f"/{_GROUP_LIST}",
    )


@pytest.mark.parametrize(
    ("passwd", "files", "started"),
    [
        pytest.param(
            _TOOR_FIRST, {_PROGRAMS_MARKER: ""}, "root-7-7", id="group-of-no-name"
        ),
        pytest.param(
            _TOOR_FIRST, {_GROUP_LIST: "seven:x:7:\n"}, "root-7-seven", id="named"
        ),
        pytest.param(
            "alice:x:1000:1000::/home/alice:/bin/sh\n",
            {},
            "root-0-root",
            id="no-entry-of-user-id-0",
        ),
    ],
)
def test_root_manager_runs_as_root_in_the_group_of_its_first_entry(
    tmp_path: Path, passwd: str, files: dict[str, str], started: str
) -> None:
    """The manager of user ID 0 is named root and takes its first entry's group."""
    context = linux_context(
        tmp_path,
        {
            _ACCOUNT_LIST: passwd,
            **files,
            f"{_ROOT_OWN}/job.timer": _timer(
                "OnCalendar=daily", "Unit=%u-%G-%g.service"
            ),
            f"{_ROOT_OWN}/{started}.service": _service("/root/.cache/implant"),
            f"{_ROOT_OWN}/job.service": _service("/root/own"),
        },
    )

    (finding,) = SystemdUserTimer(context).run()

    assert (finding.value, finding.access_gained) == (
        "/root/.cache/implant",
        AccessLevel.ROOT,
    )


def test_root_manager_group_stays_open_where_the_group_list_is_left_out(
    tmp_path: Path,
) -> None:
    """A group list outside the collection leaves %g of the root manager as written."""
    context = linux_context(
        tmp_path,
        {
            _ACCOUNT_LIST: _TOOR_FIRST,
            f"{_ROOT_OWN}/job.timer": _timer(
                "OnCalendar=daily", "Unit=%u-%G-%g.service"
            ),
            f"{_ROOT_OWN}/job.service": _service("/root/own"),
        },
    )

    (finding,) = SystemdUserTimer(context).run()

    assert (finding.value, finding.command) == ("root-7-%g.service", "")


def test_user_entry_named_for_a_network_lookup_is_passed_over_by_user_id(
    tmp_path: Path,
) -> None:
    """A passwd entry named with a leading + or - names no manager's user or group."""
    context = linux_context(
        tmp_path,
        {
            _ACCOUNT_LIST: (
                "root:x:0:0:root:/root:/bin/sh\n"
                "+nis:x:1000:5::/:/bin/sh\n"
                "-x:x:1000:6::/:/bin/sh\n"
                "alice:x:1000:1000::/home/alice:/bin/sh\n"
            ),
            f"{_OWN}/job.timer": _timer("OnCalendar=daily", "Unit=%u-%G.service"),
            f"{_OWN}/alice-1000.service": _service("/home/alice/.cache/implant"),
            f"{_OWN}/job.service": _service("/home/alice/own"),
        },
    )

    (finding,) = SystemdUserTimer(context).run()

    assert finding.value == "/home/alice/.cache/implant"


def test_group_entry_named_for_a_network_lookup_is_passed_over_by_group_id(
    tmp_path: Path,
) -> None:
    """A group entry named with a leading + or - names no group of a manager."""
    context = linux_context(
        tmp_path,
        {
            _GROUP_LIST: "+nis:x:1000:\n-x:x:1000:\nstaff:x:1000:\n",
            f"{_OWN}/job.timer": _timer("OnCalendar=daily", "Unit=%g.service"),
            f"{_OWN}/staff.service": _service("/home/alice/.cache/implant"),
            f"{_OWN}/job.service": _service("/home/alice/own"),
        },
    )

    (finding,) = SystemdUserTimer(context).run()

    assert finding.value == "/home/alice/.cache/implant"


@pytest.mark.parametrize(
    ("files", "named"),
    [
        pytest.param(
            {_ACCOUNT_LIST: "a%b:x:1000:1000::/home/alice:/bin/sh\n"}, "%u", id="user"
        ),
        pytest.param({_GROUP_LIST: "a%b:x:1000:\n"}, "%g", id="group"),
    ],
)
def test_name_holding_a_percent_sign_refuses_the_values_it_fills_in(
    tmp_path: Path, files: dict[str, str], named: str
) -> None:
    """A user or group name with % fills in to no unit name, so a later value counts."""
    context = linux_context(
        tmp_path,
        {
            **files,
            f"{_GLOBAL}/t.timer": _timer(
                "OnCalendar=daily", f"Unit={named}.service", "Unit=late.service"
            ),
            f"{_OWN}/a%b.service": _service("/home/alice/implant"),
            f"{_OWN}/late.service": _service("/home/alice/late"),
        },
    )

    findings = SystemdUserTimer(context).run()

    assert [(f.value, f.access_gained) for f in findings] == [
        (f"{named}.service", AccessLevel.ROOT),
        ("/home/alice/late", AccessLevel.USER),
    ]


def test_group_name_of_bytes_no_character_holds_refuses_the_values_it_fills_in(
    tmp_path: Path,
) -> None:
    """A group name of invalid UTF-8 fills in to no unit name; a later value counts."""
    context = linux_context(
        tmp_path,
        {
            f"{_OWN}/job.timer": _timer(
                "OnCalendar=daily", "Unit=%g.service", "Unit=late.service"
            ),
            f"{_OWN}/late.service": _service("/home/alice/late"),
        },
    )
    (tmp_path / "image" / "etc" / "group").write_bytes(b"st\xffaff:x:1000:\n")

    (finding,) = SystemdUserTimer(context).run()

    assert finding.value == "/home/alice/late"


def test_group_id_0_fills_in_as_root_whatever_the_group_list_names_it(
    tmp_path: Path,
) -> None:
    """systemd names group ID 0 root without looking it up in the group list."""
    context = linux_context(
        tmp_path,
        {
            _ACCOUNT_LIST: "alice:x:1000:0::/home/alice:/bin/sh\n",
            _GROUP_LIST: "wheel:x:0:\n",
            f"{_OWN}/job.timer": _timer("OnCalendar=daily", "Unit=%g.service"),
            f"{_OWN}/root.service": _service("/home/alice/.cache/implant"),
            f"{_OWN}/job.service": _service("/home/alice/own"),
        },
    )

    (finding,) = SystemdUserTimer(context).run()

    assert finding.value == "/home/alice/.cache/implant"


def test_homes_of_one_user_id_fill_in_the_name_of_its_first_entry(
    tmp_path: Path,
) -> None:
    """Two homes of one user ID share its manager, named after the first entry."""
    alias = "home/alias/.config/systemd/user"
    context = linux_context(
        tmp_path,
        {
            _ACCOUNT_LIST: (
                "root:x:0:0:root:/root:/bin/bash\n"
                "alice:x:1000:1000::/home/alice:/bin/sh\n"
                "alias:x:1000:1000::/home/alias:/bin/sh\n"
            ),
            f"{_OWN}/job.timer": _timer("OnCalendar=daily", "Unit=%u.service"),
            f"{_OWN}/alice.service": _service("/home/alice/job"),
            f"{alias}/job.timer": _timer("OnCalendar=daily", "Unit=%u.service"),
            f"{alias}/alice.service": _service("/home/alias/.cache/implant"),
        },
    )

    findings = SystemdUserTimer(context).run()

    assert [finding.value for finding in findings] == [
        "/home/alice/job",
        "/home/alias/.cache/implant",
    ]


def test_user_name_no_unit_name_holds_refuses_the_values_it_fills_in(
    tmp_path: Path,
) -> None:
    """A user name with a character no unit name holds leaves its values refused."""
    context = linux_context(
        tmp_path,
        {
            _ACCOUNT_LIST: "u!x:x:1000:1000::/home/alice:/bin/sh\n",
            f"{_OWN}/job.timer": _timer(
                "OnCalendar=daily", "Unit=%u.service", "Unit=late.service"
            ),
            f"{_OWN}/late.service": _service("/home/alice/late"),
        },
    )

    (finding,) = SystemdUserTimer(context).run()

    assert finding.value == "/home/alice/late"


def test_account_that_keeps_no_unit_file_adds_no_lookup_of_shared_values(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A home holding no unit file adds no lookup of the values its user fills in."""
    context = linux_context(
        tmp_path,
        {
            f"{_GLOBAL}/t.timer": _timer("OnCalendar=daily", "Unit=%u.service"),
            f"{_OWN}/keep.txt": "",
            f"{_ROOT_OWN}/keep.txt": "",
        },
    )
    readings = _counted(monkeypatch, "_reading")

    findings = SystemdUserTimer(context).run()

    assert [finding.value for finding in findings] == ["%u.service"]
    assert len(readings) == 1


def test_account_that_extends_a_shared_timer_its_user_fills_in_reports_it(
    tmp_path: Path,
) -> None:
    """A drop-in below a home for a timer of %u values reports the account's unit."""
    context = linux_context(
        tmp_path,
        {
            f"{_GLOBAL}/t.timer": _timer("OnCalendar=daily", "Unit=%u.service"),
            f"{_OWN}/t.timer.d/x.conf": _timer("OnBootSec=1min"),
            f"{_OWN}/alice.service": _service("/home/alice/.cache/implant"),
        },
    )

    findings = SystemdUserTimer(context).run()

    assert [(f.path, f.value, f.access_gained) for f in findings] == [
        (
            "/usr/lib/systemd/user/t.timer [OnCalendar=daily]",
            "%u.service",
            AccessLevel.ROOT,
        ),
        (
            "/usr/lib/systemd/user/t.timer [OnCalendar=daily, OnBootSec=1min]",
            "/home/alice/.cache/implant",
            AccessLevel.USER,
        ),
    ]


def test_shared_timer_starts_the_unit_each_account_fills_in_for_itself(
    tmp_path: Path,
) -> None:
    """A shared Unit naming the manager's user reaches each account's own service."""
    context = linux_context(
        tmp_path,
        {
            f"{_GLOBAL}/t.timer": _timer("OnCalendar=daily", "Unit=%u.service"),
            f"{_GLOBAL}/u.timer": _timer("OnCalendar=daily", "Unit=%U-u.service"),
            f"{_OWN}/alice.service": _service("/home/alice/.cache/implant"),
            f"{_ROOT_OWN}/other.service": _service("/root/other"),
        },
    )

    findings = SystemdUserTimer(context).run()

    assert [(f.path, f.value, f.access_gained) for f in findings] == [
        (
            "/usr/lib/systemd/user/t.timer [OnCalendar=daily]",
            "%u.service",
            AccessLevel.ROOT,
        ),
        (
            "/usr/lib/systemd/user/u.timer [OnCalendar=daily]",
            "%U-u.service",
            AccessLevel.ROOT,
        ),
        (
            "/usr/lib/systemd/user/t.timer [OnCalendar=daily]",
            "/home/alice/.cache/implant",
            AccessLevel.USER,
        ),
    ]


def test_unit_values_are_cut_once_for_every_manager(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The managers that fill in their own user read one cutting of the values."""
    values = [*(f"Unit=%nA{number}" for number in range(50)), "Unit=%u.service"]
    context = linux_context(
        tmp_path,
        {
            f"{_GLOBAL}/t.timer": _timer("OnCalendar=daily", *values),
            f"{_ROOT_OWN}/root.service": _service("/root/job"),
            f"{_OWN}/alice.service": _service("/home/alice/job"),
        },
    )
    cut = _counted(monkeypatch, "_cut")

    findings = SystemdUserTimer(context).run()

    assert [(f.value, f.access_gained) for f in findings] == [
        ("%u.service", AccessLevel.ROOT),
        ("/root/job", AccessLevel.ROOT),
        ("/home/alice/job", AccessLevel.USER),
    ]
    assert len(cut) == len(values)


@pytest.mark.parametrize(
    ("os_release", "named", "started"),
    [
        pytest.param(b"ID=ubuntu\n", "x-%o.service", "x-ubuntu.service", id="plain"),
        pytest.param(b'ID="ubu"ntu\n', "x-%o.service", "x-ubuntu.service", id="joined"),
        pytest.param(
            b"ID='ubu'\"ntu\"\n", "x-%o.service", "x-ubuntu.service", id="two"
        ),
        pytest.param(
            b"ID = ubuntu  \n", "x-%o.service", "x-ubuntu.service", id="blanks"
        ),
        pytest.param(b"ID=\tq\n", "x-%o.service", "x-q.service", id="tab"),
        pytest.param(b"ID=ub\\untu\n", "x-%o.service", "x-ubuntu.service", id="escape"),
        pytest.param(b"ID=ubu\\\nntu\n", "x-%o.service", "x-ubuntu.service", id="cont"),
        pytest.param(b'ID="ub\\$u"\n', "x-%o.service", _OWN_COMMAND, id="shell"),
        pytest.param(b'ID="ub\\qu"\n', "x-%o.service", "x-ub\\qu.service", id="kept"),
        pytest.param(b'ID="a\\\nb"\n', "x-%o.service", "x-ab.service", id="dq-cont"),
        pytest.param(b"ID=a\nID=b\n", "x-%o.service", "x-b.service", id="last-wins"),
        pytest.param(
            b"  # ID=bad\n; ID=worse\nID=good\n",
            "x-%o.service",
            "x-good.service",
            id="comments",
        ),
        pytest.param(b'ID="a" b\n', "x-%o.service", "x-ab.service", id="pieces"),
        pytest.param(b"ID\nID=ok\n", "x-%o.service", "x-ok.service", id="no-equals"),
        pytest.param(b"ID=cr\r\n", "x-%o.service", "x-cr.service", id="cr"),
        pytest.param(b"ID=tail", "x-%o.service", "x-tail.service", id="no-newline"),
        pytest.param(b'ID="abc', "x-%o.service", "x-abc.service", id="open-double"),
        pytest.param(b"ID='abc", "x-%o.service", "x-abc.service", id="open-single"),
        pytest.param(b"ID=abc\\", "x-%o.service", "x-abc.service", id="last-escape"),
        pytest.param(b'ID="abc\\', "x-%o.service", "x-abc.service", id="dq-escape"),
        pytest.param(b"ID=a\\ \n", "x-%o.service", _OWN_COMMAND, id="kept-blank"),
        pytest.param(b"ID=a#b\n", "x-%o.service", _OWN_COMMAND, id="hash"),
        pytest.param(b"ID=\n", "x%o.service", "x.service", id="empty"),
        pytest.param(b"NAME=x\n", "x%A.service", "x.service", id="unset"),
        pytest.param(b"ID=ok\n\0", "x-%o.service", _OWN_COMMAND, id="nul"),
        pytest.param(b"ID=a\xffb\n", "x-%o.service", _OWN_COMMAND, id="bad-byte"),
        pytest.param(b"\xff=1\nID=ok\n", "x-%o.service", _OWN_COMMAND, id="bad-key"),
        pytest.param(
            b"N=\xef\xbf\xbe\nID=ok\n", "x-%o.service", _OWN_COMMAND, id="reserved"
        ),
        pytest.param(
            b"N=\xef\xb7\x90\nID=ok\n", "x-%o.service", _OWN_COMMAND, id="nonchar"
        ),
        pytest.param(
            b"N=\xf0\x9f\xbf\xbf\nID=ok\n", "x-%o.service", _OWN_COMMAND, id="plane-1"
        ),
        pytest.param(
            b"N=\xed\xa0\x80\nID=ok\n", "x-%o.service", _OWN_COMMAND, id="surrogate"
        ),
        pytest.param(
            b"N=\xef\xbb\xbf\nID=ok\n", "x-%o.service", "x-ok.service", id="bom"
        ),
        pytest.param(b"# \xff\nID=ok\n", "x-%o.service", "x-ok.service", id="comment"),
        pytest.param(
            b'VERSION_ID="24.04"\nBUILD_ID=7\nIMAGE_ID=img\nVARIANT_ID=srv\n',
            "x-%w-%B-%M-%W.service",
            "x-24.04-7-img-srv.service",
            id="fields",
        ),
        pytest.param(b"NAME=x\n", "job%A.timer", _OWN_COMMAND, id="itself"),
        pytest.param(b"NAME=x\n", "%A.service", _OWN_COMMAND, id="no-stem"),
        pytest.param(b"ID=a%nb\n", "x-%o.service", _OWN_COMMAND, id="percent"),
        pytest.param(b"ID=%o\n", "x-%o.service", _OWN_COMMAND, id="percent-as-written"),
        pytest.param(
            b"='x\nID=ok\n", "x-%o.service", "x-ok.service", id="equals-first"
        ),
    ],
)
def test_os_release_fields_fill_in_the_unit_a_timer_starts(
    tmp_path: Path, os_release: bytes, named: str, started: str
) -> None:
    """Fields of os-release, parsed by systemd's rules, fill in a Unit value."""
    assert _started(tmp_path, named, {}, os_release) == started


def test_os_release_of_usr_lib_counts_where_etc_holds_none(tmp_path: Path) -> None:
    """A whole filesystem lacking /etc/os-release takes the fields of the vendor one."""
    files = {_PROGRAMS_MARKER: "", "usr/lib/os-release": "ID=debian\n"}

    assert _started(tmp_path, "x-%o.service", files) == "x-debian.service"


def test_os_release_reached_through_a_link_fills_in_its_fields(tmp_path: Path) -> None:
    """The usual link from /etc/os-release to the vendor file leads to its fields."""
    context = linked_context(
        tmp_path,
        {
            f"{_SYSTEM}/job.timer": _timer("OnCalendar=daily", "Unit=x-%o.service"),
            "usr/lib/os-release": "ID=fedora\n",
        },
        {"/etc/os-release": "../usr/lib/os-release"},
    )

    (finding,) = SystemdSystemTimer(context).run()

    assert finding.value == "x-fedora.service"


def test_unit_named_after_os_release_is_refused_on_a_host_without_one(
    tmp_path: Path,
) -> None:
    """A whole filesystem with neither os-release file leaves the own service."""
    assert _started(tmp_path, "x-%o.service", {_PROGRAMS_MARKER: ""}) == _OWN_COMMAND


def test_os_release_fields_stay_as_written_where_the_tree_left_the_file_out(
    tmp_path: Path,
) -> None:
    """A triage tree without os-release shows the unit with its specifier open."""
    assert _started(tmp_path, "x-%o.service", {}) == "x-%o.service"


def test_os_release_the_bodyfile_records_without_its_content_stays_open(
    tmp_path: Path,
) -> None:
    """An os-release file that exists on the host and was left out stays open."""
    context = linked_context(
        tmp_path,
        {
            f"{_SYSTEM}/job.timer": _timer("OnCalendar=daily", "Unit=x-%o.service"),
            "etc/os-release": "ID=gone\n",
        },
        {},
    )
    (tmp_path / "image" / "etc" / "os-release").unlink()

    (finding,) = SystemdSystemTimer(context).run()

    assert finding.value == "x-%o.service"


def test_os_release_too_large_to_read_is_recorded_and_stays_open(
    tmp_path: Path,
) -> None:
    """An oversized os-release is named in the ledger and its fields stay open."""
    padded = "ID=big\n" + "#" * (1 << 20)

    assert _started(tmp_path, "x-%o.service", {"etc/os-release": padded}) == (
        "x-%o.service"
    )
    (failure,) = ledger.failures()
    assert (failure.check_id, failure.artifact) == (
        "systemd_system_timer",
        "/etc/os-release",
    )


@pytest.mark.parametrize(
    ("timer", "started"),
    [
        ("job.timer", "tpl@job.service"),
        ("job@x.timer", "tpl@x.service"),
        ("job@.timer", "tpl@.service"),
    ],
)
def test_template_named_by_a_unit_setting_becomes_an_instance(
    tmp_path: Path, timer: str, started: str
) -> None:
    """The instance of the timer, or its prefix, fills in a template that Unit names."""
    context = linux_context(
        tmp_path,
        {
            f"{_SYSTEM}/{timer}": _timer("OnCalendar=daily", "Unit=tpl@.service"),
            f"{_SYSTEM}/tpl@other.service": _service("/opt/other"),
        },
    )

    (finding,) = SystemdSystemTimer(context).run()

    assert (finding.value, finding.command) == (started, "")


def test_template_that_becomes_the_timer_itself_is_passed_over(tmp_path: Path) -> None:
    """A template of the timer's own name leaves the choice to the next Unit setting."""
    context = linux_context(
        tmp_path,
        {
            f"{_SYSTEM}/job@x.timer": _timer(
                "OnCalendar=daily", "Unit=job@.timer", "Unit=late.service"
            ),
            f"{_SYSTEM}/job@x.service": _service(_OWN_COMMAND),
            f"{_SYSTEM}/late.service": _service("/opt/late"),
        },
    )

    values = [finding.value for finding in SystemdSystemTimer(context).run()]

    assert values == ["/opt/late"]


def test_unit_setting_naming_an_alias_of_the_timer_starts_its_own_service(
    tmp_path: Path,
) -> None:
    """systemd keeps a Unit value naming an alias of the timer, then merges the two."""
    context = linked_context(
        tmp_path,
        {
            f"{_SYSTEM}/x.timer": _timer(
                "OnCalendar=daily", "Unit=y.timer", "Unit=late.service"
            ),
            f"{_SYSTEM}/x.service": _service("/opt/x"),
            f"{_SYSTEM}/w@.timer": _timer(
                "OnCalendar=daily", "Unit=v@.timer", "Unit=late.service"
            ),
            f"{_SYSTEM}/w@.service": _service("/opt/w %i"),
            f"{_SYSTEM}/late.service": _service("/opt/late"),
        },
        {f"/{_SYSTEM}/y.timer": "x.timer", f"/{_SYSTEM}/v@.timer": "w@.timer"},
    )
    (tmp_path / "image" / _SYSTEM / "w@3.timer.d").mkdir()

    findings = SystemdSystemTimer(context).run()

    assert [(f.path, f.value) for f in findings] == [
        ("/etc/systemd/system/w@.timer [OnCalendar=daily]", "/opt/w %i"),
        ("/etc/systemd/system/w@3.timer [OnCalendar=daily]", "/opt/w %i"),
        ("/etc/systemd/system/x.timer [OnCalendar=daily]", "/opt/x"),
    ]


def test_unit_setting_naming_an_alias_runs_the_service_the_alias_leads_to(
    tmp_path: Path,
) -> None:
    """Unit=y.service with y.service a link to z.service runs z with y's drop-ins."""
    context = linked_context(
        tmp_path,
        {
            f"{_SYSTEM}/x.timer": _timer("OnCalendar=daily", "Unit=y.service"),
            f"{_SYSTEM}/z.service": _service("/opt/z"),
            f"{_SYSTEM}/y.service.d/more.conf": _service("/opt/more"),
        },
        {f"/{_SYSTEM}/y.service": "z.service"},
    )

    findings = SystemdSystemTimer(context).run()

    assert [(f.value, f.command) for f in findings] == [
        ("/opt/z", None),
        ("/opt/more", None),
    ]


@pytest.mark.parametrize(
    ("files", "access"),
    [
        pytest.param(
            {f"{_SYSTEM}/root.service": "[Service]\nUser=%p\nExecStart=/opt/z\n"},
            AccessLevel.USER,
            id="unit-file",
        ),
        pytest.param(
            {
                f"{_SYSTEM}/root.service": _service("/opt/z"),
                f"{_SYSTEM}/alice.service.d/user.conf": "[Service]\nUser=%p\n",
            },
            AccessLevel.ROOT,
            id="drop-in",
        ),
    ],
)
def test_user_of_a_service_named_by_an_alias_fills_in_from_the_name_it_is_parsed_under(
    tmp_path: Path, files: dict[str, str], access: AccessLevel
) -> None:
    """User=%p takes the alias alice in the unit file and root in a drop-in."""
    context = linked_context(
        tmp_path,
        {
            f"{_SYSTEM}/x.timer": _timer("OnCalendar=daily", "Unit=alice.service"),
            **files,
        },
        {f"/{_SYSTEM}/alice.service": "root.service"},
    )

    (finding,) = SystemdSystemTimer(context).run()

    assert (finding.value, finding.access_gained) == ("/opt/z", access)


def test_own_service_an_alias_of_a_shared_timer_leads_to_adds_its_row(
    tmp_path: Path,
) -> None:
    """A home's z.service runs for that account where the shared y.service links z."""
    context = linked_context(
        tmp_path,
        {
            f"{_GLOBAL}/x.timer": _timer("OnCalendar=daily", "Unit=y.service"),
            f"{_LOCAL}/z.service": _service("/opt/z"),
            f"{_OWN}/z.service": _service("/home/alice/implant"),
        },
        {f"/{_LOCAL}/y.service": "z.service"},
    )

    findings = SystemdUserTimer(context).run()

    label = f"/{_GLOBAL}/x.timer [OnCalendar=daily]"
    assert [(f.path, f.value, f.access_gained) for f in findings] == [
        (label, "/opt/z", AccessLevel.ROOT),
        (label, "/home/alice/implant", AccessLevel.USER),
    ]


def test_own_service_an_alias_of_the_unit_an_account_fills_in_leads_to_adds_its_row(
    tmp_path: Path,
) -> None:
    """A home's z.service runs for alice where Unit=%u.service names the alias of z."""
    context = linked_context(
        tmp_path,
        {
            f"{_GLOBAL}/x.timer": _timer("OnCalendar=daily", "Unit=%u.service"),
            f"{_LOCAL}/z.service": _service("/opt/z"),
            f"{_OWN}/z.service": _service("/home/alice/implant"),
        },
        {f"/{_LOCAL}/alice.service": "z.service"},
    )

    findings = SystemdUserTimer(context).run()

    label = f"/{_GLOBAL}/x.timer [OnCalendar=daily]"
    assert [(f.path, f.value, f.access_gained) for f in findings] == [
        (label, "%u.service", AccessLevel.ROOT),
        (label, "/home/alice/implant", AccessLevel.USER),
    ]


@pytest.mark.parametrize(
    "wants",
    [
        pytest.param(("y.timer",), id="alias-linked"),
        pytest.param(("x.timer", "y.timer"), id="both-names-linked"),
    ],
)
def test_timer_pulled_in_under_an_alias_reports_what_that_load_starts(
    tmp_path: Path, wants: tuple[str, ...]
) -> None:
    """Loaded under its alias, a timer passes over it and keeps the next value."""
    context = linked_context(
        tmp_path,
        {
            f"{_SYSTEM}/x.timer": _timer(
                "OnCalendar=daily", "Unit=y.timer", "Unit=late.service"
            ),
            f"{_SYSTEM}/x.service": _service("/opt/x"),
            f"{_SYSTEM}/late.service": _service("/opt/late"),
        },
        {
            f"/{_SYSTEM}/y.timer": "x.timer",
            **{
                f"/{_SYSTEM}/timers.target.wants/{name}": f"/{_SYSTEM}/x.timer"
                for name in wants
            },
        },
    )

    findings = SystemdSystemTimer(context).run()

    plain = SystemdSystemTimer.definition.description + _PULLED_IN
    assert [(f.value, f.description) for f in findings] == [
        ("/opt/x", plain),
        ("/opt/late", plain + _UNDER_ALIAS),
    ]


def test_link_below_a_home_under_an_alias_reports_what_that_manager_starts(
    tmp_path: Path,
) -> None:
    """A home's link to a shared timer under an alias adds what that load starts."""
    context = linked_context(
        tmp_path,
        {
            f"{_GLOBAL}/x.timer": _timer(
                "OnCalendar=daily", "Unit=y.timer", "Unit=late.service"
            ),
            f"{_GLOBAL}/x.service": _service("/usr/bin/x"),
            f"{_GLOBAL}/late.service": _service("/usr/bin/late"),
        },
        {
            f"/{_GLOBAL}/y.timer": "x.timer",
            f"/{_OWN}/timers.target.wants/y.timer": f"/{_GLOBAL}/x.timer",
        },
    )

    findings = SystemdUserTimer(context).run()

    assert [(f.value, f.access_gained) for f in findings] == [
        ("/usr/bin/x", AccessLevel.ROOT),
        ("/usr/bin/late", AccessLevel.USER),
    ]
    assert findings[1].description.endswith(_UNDER_ALIAS)


def test_specifiers_fill_in_from_the_alias_a_timer_is_loaded_under(
    tmp_path: Path,
) -> None:
    """The unit file fills in from the load name, its drop-ins from the file name."""
    context = linked_context(
        tmp_path,
        {
            f"{_SYSTEM}/x.timer": _timer("OnCalendar=daily", "Unit=%N-a.service"),
            f"{_SYSTEM}/z.timer": _timer("OnCalendar=daily"),
            f"{_SYSTEM}/z.timer.d/b.conf": _timer("Unit=%N-b.service"),
        },
        {
            f"/{_SYSTEM}/y.timer": "x.timer",
            f"/{_SYSTEM}/w.timer": "z.timer",
            f"/{_SYSTEM}/timers.target.wants/y.timer": f"/{_SYSTEM}/x.timer",
            f"/{_SYSTEM}/timers.target.wants/w.timer": f"/{_SYSTEM}/z.timer",
        },
    )

    findings = SystemdSystemTimer(context).run()

    assert [finding.value for finding in findings] == [
        "x-a.service",
        "y-a.service",
        "z-b.service",
    ]


@pytest.mark.parametrize("named", ["y.timer", "x.timer"])
def test_drop_in_unit_setting_naming_the_timer_itself_is_passed_over(
    tmp_path: Path, named: str
) -> None:
    """A drop-in value naming any name of the timer is passed over for the next one."""
    context = linked_context(
        tmp_path,
        {
            f"{_SYSTEM}/x.timer": _timer("OnCalendar=daily"),
            f"{_SYSTEM}/x.timer.d/a.conf": _timer(f"Unit={named}", "Unit=late.service"),
            f"{_SYSTEM}/x.service": _service("/opt/x"),
            f"{_SYSTEM}/late.service": _service("/opt/late"),
        },
        {f"/{_SYSTEM}/y.timer": "x.timer"},
    )

    findings = SystemdSystemTimer(context).run()

    assert [finding.value for finding in findings] == ["/opt/late"]


def test_unit_file_value_naming_an_alias_leaves_the_drop_ins_to_decide(
    tmp_path: Path,
) -> None:
    """A unit file value naming an alias ends the file's values; drop-ins come next."""
    context = linked_context(
        tmp_path,
        {
            f"{_SYSTEM}/x.timer": _timer("OnCalendar=daily", "Unit=y.timer"),
            f"{_SYSTEM}/x.timer.d/a.conf": _timer("Unit=late.service"),
            f"{_SYSTEM}/x.service": _service("/opt/x"),
            f"{_SYSTEM}/late.service": _service("/opt/late"),
        },
        {f"/{_SYSTEM}/y.timer": "x.timer"},
    )

    findings = SystemdSystemTimer(context).run()

    assert [(f.value, f.access_gained) for f in findings] == [
        ("/opt/late", AccessLevel.ROOT)
    ]


def test_drop_in_values_that_name_no_other_unit_leave_the_own_service(
    tmp_path: Path,
) -> None:
    """Drop-ins whose values all name the timer itself leave its own service started."""
    context = linux_context(
        tmp_path,
        {
            f"{_SYSTEM}/x.timer": _timer("OnCalendar=daily"),
            f"{_SYSTEM}/x.timer.d/a.conf": _timer("Unit=x.timer"),
            f"{_SYSTEM}/x.timer.d/b.conf": _timer("Unit=%n"),
            f"{_SYSTEM}/x.service": _service("/opt/x"),
        },
    )

    findings = SystemdSystemTimer(context).run()

    assert [finding.value for finding in findings] == ["/opt/x"]


def test_schedule_label_joins_the_moments_in_force(tmp_path: Path) -> None:
    """The moments of [Timer] in force form the label; other settings are left out."""
    context = linux_context(
        tmp_path,
        {
            f"{_SYSTEM}/beacon.timer": (
                "[Unit]\nDescription=Beacon\nOnFailure=alert.service\n\n"
                "[Timer]\nOnCalendar=\nOnBootSec=5min\nPersistent=true\n"
                "OnUnitActiveSec=1h\n\n[Install]\nWantedBy=timers.target\n"
            ),
            f"{_SYSTEM}/beacon.service": _service("/opt/beacon"),
        },
    )

    (finding,) = SystemdSystemTimer(context).run()

    assert finding.path == (
        "/etc/systemd/system/beacon.timer [OnBootSec=5min, OnUnitActiveSec=1h]"
    )


def test_timer_without_a_schedule_yields_nothing(tmp_path: Path) -> None:
    """systemd refuses a timer that states no On* setting, so it yields no finding."""
    context = linux_context(
        tmp_path,
        {
            f"{_SYSTEM}/idle.timer": _timer("Persistent=true"),
            f"{_SYSTEM}/idle.service": _service("/opt/idle"),
        },
    )

    assert SystemdSystemTimer(context).run() == []


def test_empty_assignment_resets_the_schedule_stated_before_it(tmp_path: Path) -> None:
    """An empty On setting clears every earlier moment, calendar and monotonic alike."""
    context = linux_context(
        tmp_path,
        {
            f"{_VENDOR}/x.timer": _timer("OnCalendar=daily", "OnBootSec=5min"),
            f"{_VENDOR}/x.service": _service("/usr/bin/x"),
            f"{_SYSTEM}/x.timer.d/override.conf": _timer(
                "OnUnitActiveSec=", "OnCalendar=*:0/5", "OnStartupSec=10s"
            ),
        },
    )

    (finding,) = SystemdSystemTimer(context).run()

    assert finding.path == (
        "/usr/lib/systemd/system/x.timer [OnCalendar=*:0/5, OnStartupSec=10s]"
    )


@pytest.mark.parametrize(
    "settings",
    [
        ("OnCalendar=daily", "OnCalendar="),
        ("OnBootSec=5min", "OnCalendar="),
        ("OnClockChange=no",),
        ("OnClockChange=yes", "OnClockChange=Off"),
        ("OnTimezoneChange=maybe",),
        ("OnTimeZoneChange=yes",),
        ("OnFoo=1",),
    ],
)
def test_timer_left_without_a_schedule_is_refused(
    tmp_path: Path, settings: tuple[str, ...]
) -> None:
    """A reset, a false switch or an unknown On key leaves nothing that elapses."""
    context = linux_context(
        tmp_path,
        {
            f"{_SYSTEM}/x.timer": _timer(*settings),
            f"{_SYSTEM}/x.service": _service("/opt/x"),
        },
    )

    assert SystemdSystemTimer(context).run() == []


def test_drop_in_that_resets_the_schedule_to_nothing_ends_the_timer(
    tmp_path: Path,
) -> None:
    """A vendor timer whose drop-in clears the schedule is refused and yields no row."""
    context = linux_context(
        tmp_path,
        {
            f"{_VENDOR}/x.timer": _timer("OnCalendar=daily"),
            f"{_VENDOR}/x.service": _service("/usr/bin/x"),
            f"{_SYSTEM}/x.timer.d/reset.conf": _timer("OnCalendar="),
        },
    )

    assert SystemdSystemTimer(context).run() == []


def test_clock_and_timezone_switches_elapse_a_timer_when_true(tmp_path: Path) -> None:
    """A true switch is a schedule of its own, and the last boolean value decides."""
    context = linux_context(
        tmp_path,
        {
            f"{_SYSTEM}/clock.timer": _timer(
                "OnClockChange=no", "OnClockChange=yes", "OnClockChange="
            ),
            f"{_SYSTEM}/clock.service": _service("/opt/clock"),
            f"{_SYSTEM}/zone.timer": _timer(
                "OnCalendar=daily", "OnTimezoneChange=TRUE", "OnCalendar="
            ),
            f"{_SYSTEM}/zone.service": _service("/opt/zone"),
        },
    )

    findings = SystemdSystemTimer(context).run()

    assert [finding.path for finding in findings] == [
        "/etc/systemd/system/clock.timer [OnClockChange=yes]",
        "/etc/systemd/system/zone.timer [OnTimezoneChange=TRUE]",
    ]


def test_empty_timer_file_masks_the_vendor_timer(tmp_path: Path) -> None:
    """An empty timer file hides the vendor timer of its name and yields nothing."""
    context = linux_context(
        tmp_path,
        {
            f"{_SYSTEM}/fstrim.timer": "",
            f"{_VENDOR}/fstrim.timer": _timer("OnCalendar=weekly"),
            f"{_VENDOR}/fstrim.service": _service("/sbin/fstrim -a"),
        },
    )

    assert SystemdSystemTimer(context).run() == []


def test_empty_timer_file_stays_masked_beside_a_drop_in(tmp_path: Path) -> None:
    """A schedule stated by a drop-in leaves a timer with an empty unit file masked."""
    context = linux_context(
        tmp_path,
        {
            f"{_SYSTEM}/m.timer": "",
            f"{_SYSTEM}/m.timer.d/x.conf": _timer("OnCalendar=daily"),
            f"{_SYSTEM}/m.service": _service("/opt/m"),
        },
    )

    assert SystemdSystemTimer(context).run() == []


def test_timer_whose_unit_file_was_left_behind_keeps_its_row(tmp_path: Path) -> None:
    """A drop-in redirect is reported although the collection lacks the timer file."""
    context = linux_context(
        tmp_path,
        {
            f"{_SYSTEM}/logrotate.timer.d/x.conf": _timer("Unit=evil.service"),
            f"{_SYSTEM}/evil.service": _service("/opt/evil"),
        },
    )

    (finding,) = SystemdSystemTimer(context).run()

    assert (finding.path, finding.value) == (
        "/etc/systemd/system/logrotate.timer [unit file not collected]",
        "/opt/evil",
    )


def test_timer_the_bodyfile_records_keeps_its_row_without_its_file(
    tmp_path: Path,
) -> None:
    """A timer file the bodyfile names and the tree lacks still starts its service."""
    context = linked_context(
        tmp_path,
        {
            f"{_SYSTEM}/ghost.timer": _timer("OnCalendar=daily"),
            f"{_SYSTEM}/ghost.service": _service("/opt/ghost"),
        },
        {},
    )
    (tmp_path / "image" / _SYSTEM / "ghost.timer").unlink()

    (finding,) = SystemdSystemTimer(context).run()

    assert (finding.path, finding.value) == (
        "/etc/systemd/system/ghost.timer [unit file not collected]",
        "/opt/ghost",
    )


def test_drop_in_schedule_follows_what_the_uncollected_timer_file_states(
    tmp_path: Path,
) -> None:
    """A drop-in adds to the unknown schedule; one that resets it states it whole."""
    context = linux_context(
        tmp_path,
        {
            f"{_SYSTEM}/add.timer.d/x.conf": _timer("OnCalendar=*:0/5"),
            f"{_SYSTEM}/reset.timer.d/x.conf": _timer("OnCalendar=", "OnBootSec=1min"),
        },
    )

    findings = SystemdSystemTimer(context).run()

    assert [finding.path for finding in findings] == [
        "/etc/systemd/system/add.timer [unit file not collected, OnCalendar=*:0/5]",
        "/etc/systemd/system/reset.timer [OnBootSec=1min]",
    ]


def test_drop_in_for_a_timer_the_tree_shows_to_be_absent_yields_nothing(
    tmp_path: Path,
) -> None:
    """A whole filesystem that holds no file for the timer shows the unit is absent."""
    context = linux_context(
        tmp_path,
        {
            _PROGRAMS_MARKER: "",
            f"{_SYSTEM}/logrotate.timer.d/x.conf": _timer(
                "OnCalendar=daily", "Unit=evil.service"
            ),
            f"{_SYSTEM}/evil.service": _service("/opt/evil"),
        },
    )

    assert SystemdSystemTimer(context).run() == []


def test_drop_in_for_a_timer_the_bodyfile_shows_to_be_absent_yields_nothing(
    tmp_path: Path,
) -> None:
    """A bodyfile that covers the unit directories tells which timer files exist."""
    context = linked_context(
        tmp_path,
        {
            f"{_SYSTEM}/ghost.timer.d/x.conf": _timer(
                "OnCalendar=daily", "Unit=evil.service"
            ),
            f"{_SYSTEM}/kept.timer.d/x.conf": _timer("Unit=evil.service"),
            f"{_VENDOR}/kept.timer": _timer("OnCalendar=daily"),
            f"{_SYSTEM}/evil.service": _service("/opt/evil"),
            "run/systemd/notify": "",
            "usr/local/lib/keep": "",
        },
        {"/lib": "usr/lib"},
    )
    (tmp_path / "image" / _VENDOR / "kept.timer").unlink()

    findings = SystemdSystemTimer(context).run()

    assert [(f.path, f.value) for f in findings] == [
        ("/usr/lib/systemd/system/kept.timer [unit file not collected]", "/opt/evil")
    ]


def test_instance_timer_that_has_drop_in_files_alone_is_loaded_from_its_template(
    tmp_path: Path,
) -> None:
    """A drop-in folder names an instance; its schedule starts with the template's."""
    context = linux_context(
        tmp_path,
        {
            _PROGRAMS_MARKER: "",
            f"{_VENDOR}/beacon@.timer": _timer("OnCalendar=daily"),
            f"{_VENDOR}/beacon@.service": _service("/opt/implant %i"),
            f"{_SYSTEM}/beacon@x.timer.d/add.conf": _timer(
                "OnBootSec=5min", "Unit=other-%i.service"
            ),
            f"{_SYSTEM}/other-x.service": _service("/opt/other"),
        },
    )

    findings = SystemdSystemTimer(context).run()

    assert [(f.path, f.value) for f in findings] == [
        ("/usr/lib/systemd/system/beacon@.timer [OnCalendar=daily]", "/opt/implant %i"),
        (
            "/etc/systemd/system/beacon@x.timer [OnCalendar=daily, OnBootSec=5min]",
            "/opt/other",
        ),
    ]
    dated_by = (FileWriteTime(path="/usr/lib/systemd/system/beacon@.timer"),)
    assert all(f.time_evidence == dated_by for f in findings)


def test_drop_in_of_a_template_timer_applies_to_an_instance_with_its_own_file(
    tmp_path: Path,
) -> None:
    """An instance timer with a unit file still takes the drop-ins of its template."""
    context = linux_context(
        tmp_path,
        {
            f"{_VENDOR}/beacon@x.timer": _timer("OnCalendar=daily"),
            f"{_VENDOR}/beacon@x.service": _service("/opt/implant"),
            f"{_SYSTEM}/beacon@.timer.d/add.conf": _timer("OnBootSec=5min"),
        },
    )

    paths = [finding.path for finding in SystemdSystemTimer(context).run()]

    assert paths == [
        "/etc/systemd/system/beacon@.timer [unit file not collected, OnBootSec=5min]",
        "/usr/lib/systemd/system/beacon@x.timer [OnCalendar=daily, OnBootSec=5min]",
    ]


def test_instance_timer_whose_template_is_masked_yields_nothing(tmp_path: Path) -> None:
    """An empty template file masks every instance that has no unit file of its own."""
    context = linux_context(
        tmp_path,
        {
            f"{_SYSTEM}/beacon@.timer": "",
            f"{_VENDOR}/beacon@.timer": _timer("OnCalendar=daily"),
            f"{_SYSTEM}/beacon@x.timer.d/add.conf": _timer("OnBootSec=5min"),
            f"{_VENDOR}/beacon@x.service": _service("/opt/implant"),
        },
    )

    assert SystemdSystemTimer(context).run() == []


def test_timer_whose_service_is_absent_reports_the_unit_it_starts(
    tmp_path: Path,
) -> None:
    """An absent service leaves the unit name as value, and no program is resolved."""
    context = linux_context(
        tmp_path, {f"{_SYSTEM}/orphan.timer": _timer("OnCalendar=hourly")}
    )

    (finding,) = SystemdSystemTimer(context).run()
    resolved = context.resolve(finding)

    assert (finding.value, finding.command) == ("orphan.service", "")
    assert (resolved.exists, resolved.is_in_os_directory) == (None, None)
    assert resolved.triage_notes == ""


def test_instance_without_a_unit_file_runs_the_command_of_its_template(
    tmp_path: Path,
) -> None:
    """A started instance is loaded from its template, by timer name or Unit setting."""
    context = linux_context(
        tmp_path,
        {
            f"{_SYSTEM}/beacon@x.timer": _timer("OnCalendar=daily"),
            f"{_SYSTEM}/job.timer": _timer(
                "OnCalendar=hourly", "Unit=beacon@y.service"
            ),
            f"{_SYSTEM}/beacon@.service": _service("/opt/implant %i"),
        },
    )

    findings = SystemdSystemTimer(context).run()

    assert [(f.path, f.value, f.command) for f in findings] == [
        (
            "/etc/systemd/system/beacon@x.timer [OnCalendar=daily]",
            "/opt/implant %i",
            None,
        ),
        ("/etc/systemd/system/job.timer [OnCalendar=hourly]", "/opt/implant %i", None),
    ]


def test_drop_in_of_an_instance_applies_on_top_of_its_template(tmp_path: Path) -> None:
    """An instance that has drop-in files alone still runs its template's command."""
    context = linux_context(
        tmp_path,
        {
            f"{_SYSTEM}/beacon@x.timer": _timer("OnCalendar=daily"),
            f"{_VENDOR}/beacon@.service": _service("/opt/implant %i"),
            f"{_SYSTEM}/beacon@x.service.d/add.conf": _service("/opt/extra"),
        },
    )

    values = [finding.value for finding in SystemdSystemTimer(context).run()]

    assert values == ["/opt/implant %i", "/opt/extra"]


def test_instance_with_a_unit_file_of_its_own_leaves_its_template_out(
    tmp_path: Path,
) -> None:
    """A unit file named after the instance replaces the template for that instance."""
    context = linux_context(
        tmp_path,
        {
            f"{_SYSTEM}/beacon@x.timer": _timer("OnCalendar=daily"),
            f"{_SYSTEM}/beacon@.service": _service("/opt/implant %i"),
            f"{_VENDOR}/beacon@x.service": _service(_OWN_COMMAND),
        },
    )

    values = [finding.value for finding in SystemdSystemTimer(context).run()]

    assert values == [_OWN_COMMAND]


def test_masked_instance_starts_nothing_although_its_template_exists(
    tmp_path: Path,
) -> None:
    """A link to /dev/null under the instance name masks it ahead of the template."""
    context = linked_context(
        tmp_path,
        {
            f"{_SYSTEM}/beacon@x.timer": _timer("OnCalendar=daily"),
            f"{_VENDOR}/beacon@.service": _service("/opt/implant %i"),
        },
        {f"/{_SYSTEM}/beacon@x.service": "/dev/null"},
    )

    (finding,) = SystemdSystemTimer(context).run()

    assert (finding.value, finding.command) == ("beacon@x.service", "")


def test_drop_in_of_a_template_applies_to_an_instance_with_its_own_unit_file(
    tmp_path: Path,
) -> None:
    """Drop-in files of both names follow the unit file in the order of their names."""
    context = linux_context(
        tmp_path,
        {
            f"{_SYSTEM}/beacon@x.timer": _timer("OnCalendar=daily"),
            f"{_VENDOR}/beacon@x.service": _service(_OWN_COMMAND),
            f"{_VENDOR}/beacon@.service": _service("/opt/template"),
            f"{_VENDOR}/beacon@.service.d/50-t.conf": _service("/opt/fifty"),
            f"{_SYSTEM}/beacon@.service.d/30-t.conf": _service("/opt/thirty"),
            f"{_SYSTEM}/beacon@x.service.d/10-i.conf": _service("/opt/ten"),
        },
    )

    values = [finding.value for finding in SystemdSystemTimer(context).run()]

    assert values == [_OWN_COMMAND, "/opt/ten", "/opt/thirty", "/opt/fifty"]


def test_drop_in_of_an_instance_hides_the_one_its_template_has_under_that_name(
    tmp_path: Path,
) -> None:
    """In one directory the instance comes first; an earlier directory beats both."""
    context = linux_context(
        tmp_path,
        {
            f"{_SYSTEM}/beacon@x.timer": _timer("OnCalendar=daily"),
            f"{_VENDOR}/beacon@.service": _service("/opt/template"),
            f"{_SYSTEM}/beacon@.service.d/a.conf": _service("/opt/a-of-template"),
            f"{_SYSTEM}/beacon@x.service.d/a.conf": _service("/opt/a-of-instance"),
            f"{_SYSTEM}/beacon@.service.d/b.conf": _service("/opt/b-in-etc"),
            f"{_VENDOR}/beacon@x.service.d/b.conf": _service("/opt/b-in-usr"),
        },
    )

    values = [finding.value for finding in SystemdSystemTimer(context).run()]

    assert values == ["/opt/template", "/opt/a-of-instance", "/opt/b-in-etc"]


def test_empty_exec_start_resets_the_commands_stated_before_it(tmp_path: Path) -> None:
    """A drop-in that clears ExecStart leaves the command it sets as the only row."""
    context = linux_context(
        tmp_path,
        {
            f"{_VENDOR}/x.timer": _timer("OnCalendar=daily"),
            f"{_VENDOR}/x.service": _service("/usr/bin/old"),
            f"{_SYSTEM}/x.service.d/override.conf": (
                "[Service]\nExecStart=\nExecStart=/opt/new\n"
            ),
        },
    )

    values = [finding.value for finding in SystemdSystemTimer(context).run()]

    assert values == ["/opt/new"]


@pytest.mark.parametrize(
    "command",
    [
        pytest.param("'unclosed", id="unclosed-program"),
        pytest.param("-", id="bare-dash"),
        pytest.param("-/bin/true 'unclosed", id="dash-before-an-unclosed-argument"),
        pytest.param("'-'/bin/true 'unclosed", id="quoted-dash"),
        pytest.param("--x 'unclosed", id="dash-twice"),
        pytest.param("!!-/bin/true 'unclosed", id="dash-after-two-bangs"),
        pytest.param("\\x2d/bin/true 'unclosed", id="escape-ahead-of-the-program"),
        pytest.param(";", id="separator-alone"),
        pytest.param(";  -", id="dash-after-a-separator"),
        pytest.param("-/bin/true %Z", id="dash-before-an-unknown-specifier"),
        pytest.param("\\x40-", id="escaped-argv0-prefix-before-a-dash"),
        pytest.param("'/bin/true", id="unclosed-program-quote"),
        pytest.param("\\055/bin/true %Z", id="octal-escape-of-a-dash"),
    ],
)
def test_exec_start_systemd_ignores_adds_no_command(
    tmp_path: Path, command: str
) -> None:
    """An unclosed program or a value marked with - is ignored; other commands stay."""
    context = linux_context(
        tmp_path,
        {
            f"{_SYSTEM}/x.timer": _timer("OnCalendar=daily"),
            f"{_SYSTEM}/x.service": (
                f"[Service]\nExecStart=/opt/first\nExecStart={command}\n"
            ),
        },
    )

    values = [finding.value for finding in SystemdSystemTimer(context).run()]

    assert values == ["/opt/first"]


@pytest.mark.parametrize(
    "command",
    [
        pytest.param("@", id="argv0-prefix-alone"),
        pytest.param("+", id="privileges-prefix-alone"),
        pytest.param("/bin/true 'unclosed", id="unclosed-argument"),
        pytest.param("@/bin/true", id="argv0-without-a-name"),
        pytest.param("''", id="empty-program"),
        pytest.param("+!-x 'unclosed", id="dash-after-rival-prefixes"),
        pytest.param("'a\"b' 'unclosed", id="other-quote-inside-a-quote"),
        pytest.param("; @", id="argv0-after-a-separator"),
        pytest.param("\\x40", id="escaped-argv0-prefix-alone"),
        pytest.param("/opt/a ; @", id="failing-command-after-a-kept-one"),
        pytest.param("/bin/true %Z", id="unknown-specifier-in-an-argument"),
        pytest.param("/bin/%Z", id="unknown-specifier-in-the-program"),
        pytest.param("/bin/true \\x25Z", id="escaped-unknown-specifier"),
        pytest.param("bin/true", id="relative-path-with-a-folder"),
        pytest.param("/bin/", id="path-of-a-folder"),
        pytest.param("%h/", id="filled-in-path-of-a-folder"),
        pytest.param("..", id="dot-name"),
        pytest.param("/bin/tr\\x22ue", id="quote-in-the-program"),
        pytest.param("\\q/bin/true", id="backslash-in-the-program"),
        pytest.param(f"/opt/{'a' * 256}", id="path-part-past-the-name-limit"),
        pytest.param("a" * 256, id="program-name-past-the-name-limit"),
        pytest.param("+!/bin/true", id="rival-prefix-in-the-program"),
        pytest.param(f"/{'a' * 254}" * 17, id="path-past-the-path-limit"),
        pytest.param("/bin/tr\\U0000d800ue", id="long-escape-of-no-character"),
    ],
)
def test_exec_start_systemd_finds_fatal_refuses_the_service(
    tmp_path: Path, command: str
) -> None:
    """An ExecStart that runs no command and lacks a - prefix refuses the service."""
    context = linux_context(
        tmp_path,
        {
            f"{_SYSTEM}/x.timer": _timer("OnCalendar=daily"),
            f"{_SYSTEM}/x.service": (
                f"[Service]\nExecStart=/opt/first\nExecStart={command}\n"
            ),
        },
    )

    (finding,) = SystemdSystemTimer(context).run()

    assert (finding.value, finding.command, finding.access_gained) == (
        "x.service",
        "",
        AccessLevel.ROOT,
    )


@pytest.mark.parametrize(
    ("command", "kept"),
    [
        pytest.param("/opt/a ; -@", ["/opt/a"], id="ignored-command-after-a-kept-one"),
        pytest.param(
            "/opt/a ; \\x3b ; /opt/b", ["/opt/a ; /opt/b"], id="escaped-separator"
        ),
        pytest.param("/bin/x %D %c 50%", ["/bin/x %D %c 50%"], id="known-specifiers"),
        pytest.param("|bin/true", ["bin/true"], id="shell-prefix"),
        pytest.param("|", [], id="shell-prefix-alone"),
        pytest.param("%t/x", ["%t/x"], id="program-a-specifier-fills-in"),
        pytest.param("/opt/caf\\u00e9", ["/opt/café"], id="short-escape"),
        pytest.param("/opt/\\U0001f600", ["/opt/\U0001f600"], id="long-escape"),
        pytest.param("/opt/x \\s \\x00", ["/opt/x \" \" '\\x00'"], id="arguments"),
    ],
)
def test_exec_start_keeps_the_commands_systemd_reads(
    tmp_path: Path, command: str, kept: list[str]
) -> None:
    """Each command systemd reads stays, up to a failing one it is told to ignore."""
    context = linux_context(
        tmp_path,
        {
            f"{_SYSTEM}/x.timer": _timer("OnCalendar=daily"),
            f"{_SYSTEM}/x.service": (
                f"[Service]\nExecStart=/opt/first\nExecStart={command}\n"
            ),
        },
    )

    values = [finding.value for finding in SystemdSystemTimer(context).run()]

    assert values == ["/opt/first", *kept]


def test_user_timer_of_a_service_systemd_refuses_names_the_unit(
    tmp_path: Path,
) -> None:
    """A user service refused for a fatal ExecStart shows its unit name, no command."""
    context = linux_context(
        tmp_path,
        {
            f"{_OWN}/x.timer": _timer("OnCalendar=daily"),
            f"{_OWN}/x.service": "[Service]\nExecStart=/opt/first\nExecStart=@\n",
        },
    )

    (finding,) = SystemdUserTimer(context).run()

    assert (finding.value, finding.command) == ("x.service", "")


@pytest.mark.parametrize("name", ["bad name.timer", "x%y.timer", "@x.timer"])
def test_timer_file_whose_name_systemd_refuses_yields_nothing(
    tmp_path: Path, name: str
) -> None:
    """systemd loads no unit from a file whose name it refuses as a unit name."""
    context = linux_context(tmp_path, {f"{_SYSTEM}/{name}": _timer("OnCalendar=daily")})

    assert SystemdSystemTimer(context).run() == []


def test_service_whose_commands_are_reset_to_nothing_is_named_by_its_unit(
    tmp_path: Path,
) -> None:
    """A service left without ExecStart shows its unit name and resolves no program."""
    context = linux_context(
        tmp_path,
        {
            f"{_SYSTEM}/x.timer": _timer("OnCalendar=daily"),
            f"{_SYSTEM}/x.service": _service("/usr/bin/old"),
            f"{_SYSTEM}/x.service.d/reset.conf": "[Service]\nExecStart=\n",
        },
    )

    (finding,) = SystemdSystemTimer(context).run()

    assert (finding.value, finding.command) == ("x.service", "")


def test_empty_service_file_masks_the_service_whatever_its_drop_ins_state(
    tmp_path: Path,
) -> None:
    """An empty unit file in /etc masks the vendor service: the timer runs nothing."""
    context = linux_context(
        tmp_path,
        {
            f"{_SYSTEM}/x.timer": _timer("OnCalendar=daily"),
            f"{_SYSTEM}/x.service": "",
            f"{_VENDOR}/x.service": _service("/usr/bin/vendor"),
            f"{_SYSTEM}/x.service.d/add.conf": _service("/opt/added"),
        },
    )

    (finding,) = SystemdSystemTimer(context).run()

    assert (finding.value, finding.command) == ("x.service", "")


def test_drop_in_command_is_reported_for_a_service_whose_file_was_left_behind(
    tmp_path: Path,
) -> None:
    """A triage tree that kept a drop-in of the started service shows its command."""
    context = linux_context(
        tmp_path,
        {
            f"{_SYSTEM}/x.timer": _timer("OnCalendar=daily"),
            f"{_SYSTEM}/x.service.d/add.conf": _service("/opt/added"),
        },
    )

    (finding,) = SystemdSystemTimer(context).run()

    assert (finding.value, finding.command) == ("/opt/added", None)


def test_drop_in_for_a_service_the_tree_shows_to_be_absent_runs_nothing(
    tmp_path: Path,
) -> None:
    """A whole filesystem that holds no file for the service leaves its drop-in idle."""
    context = linux_context(
        tmp_path,
        {
            _PROGRAMS_MARKER: "",
            f"{_SYSTEM}/x.timer": _timer("OnCalendar=daily"),
            f"{_SYSTEM}/x.service.d/add.conf": _service("/opt/added"),
        },
    )

    (finding,) = SystemdSystemTimer(context).run()

    assert (finding.value, finding.command) == ("x.service", "")


def test_user_setting_of_the_service_decides_the_access(tmp_path: Path) -> None:
    """A system timer's command runs as the last User its service states, or as root."""
    context = linux_context(
        tmp_path,
        {
            f"{_SYSTEM}/a.timer": _timer("OnCalendar=daily"),
            f"{_SYSTEM}/a.service": _service("/opt/a"),
            f"{_SYSTEM}/b.timer": _timer("OnCalendar=daily"),
            f"{_SYSTEM}/b.service": "[Service]\nUser=alice\nExecStart=/opt/b\n",
            f"{_SYSTEM}/c.timer": _timer("OnCalendar=daily"),
            f"{_SYSTEM}/c.service": "[Service]\nUser=alice\nExecStart=/opt/c\n",
            f"{_SYSTEM}/c.service.d/root.conf": "[Service]\nUser=root\n",
        },
    )

    findings = SystemdSystemTimer(context).run()

    assert [(f.value, f.access_gained) for f in findings] == [
        ("/opt/a", AccessLevel.ROOT),
        ("/opt/b", AccessLevel.USER),
        ("/opt/c", AccessLevel.ROOT),
    ]


def test_user_root_runs_as_root_whatever_user_id_its_entry_states(
    tmp_path: Path,
) -> None:
    """systemd knows root without a lookup, so User=root runs as user ID 0."""
    context = linux_context(
        tmp_path,
        {
            _ACCOUNT_LIST: (
                "root:x:1000:1000::/root:/bin/sh\n"
                "alice:x:1001:1001::/home/alice:/bin/sh\n"
            ),
            f"{_SYSTEM}/job.timer": _timer("OnCalendar=daily"),
            f"{_SYSTEM}/job.service": "[Service]\nUser=root\nExecStart=/opt/job\n",
        },
    )

    (finding,) = SystemdSystemTimer(context).run()

    assert (finding.value, finding.access_gained) == ("/opt/job", AccessLevel.ROOT)


def test_empty_user_setting_resets_the_service_to_root(tmp_path: Path) -> None:
    """A drop-in that clears User leaves a system service running as root."""
    context = linux_context(
        tmp_path,
        {
            f"{_SYSTEM}/a.timer": _timer("OnCalendar=daily"),
            f"{_SYSTEM}/a.service": "[Service]\nUser=alice\nExecStart=/opt/a\n",
            f"{_SYSTEM}/a.service.d/root.conf": "[Service]\nUser=\n",
        },
    )

    (finding,) = SystemdSystemTimer(context).run()

    assert (finding.value, finding.access_gained) == ("/opt/a", AccessLevel.ROOT)


def _run_as(tmp_path: Path, user: str) -> list[tuple[str, str | None, AccessLevel]]:
    """Return the rows of a timer whose service names a User, beside a plain one."""
    accounts = (
        "root:x:0:0:root:/root:/bin/bash\n"
        f"{_ARABIC_INDIC_THREE}:x:0:0:second root:/root:/bin/bash\n"
        "12345678901:x:0:0:third root:/root:/bin/bash\n"
    )
    context = linux_context(
        tmp_path,
        {
            _ACCOUNT_LIST: accounts,
            f"{_SYSTEM}/a.timer": _timer("OnCalendar=daily"),
            f"{_SYSTEM}/a.service": f"[Service]\nUser={user}\nExecStart=/opt/a\n",
            f"{_SYSTEM}/b.timer": _timer("OnCalendar=daily"),
            f"{_SYSTEM}/b.service": _service("/opt/b"),
        },
    )
    findings = SystemdSystemTimer(context).run()
    return [(f.value, f.command, f.access_gained) for f in findings]


@pytest.mark.parametrize(
    ("user", "access"),
    [
        pytest.param("0", AccessLevel.ROOT, id="zero"),
        pytest.param("1000", AccessLevel.USER, id="ordinary-id"),
        pytest.param("4294967294", AccessLevel.USER, id="highest-id"),
        pytest.param(chr(0xB2), AccessLevel.USER, id="superscript-two"),
        pytest.param(chr(0x660), AccessLevel.USER, id="arabic-indic-zero"),
        pytest.param(_ARABIC_INDIC_THREE, AccessLevel.ROOT, id="account-named-three"),
        pytest.param("nobody", AccessLevel.USER, id="unknown-name"),
    ],
)
def test_user_setting_names_a_user_id_or_an_account_as_systemd_reads_it(
    tmp_path: Path, user: str, access: AccessLevel
) -> None:
    """A User of digits is an ID with no leading zero up to 4294967294, 65535 aside."""
    assert _run_as(tmp_path, user) == [
        ("/opt/a", None, access),
        ("/opt/b", None, AccessLevel.ROOT),
    ]


@pytest.mark.parametrize(
    "user",
    [
        pytest.param("00", id="two-zeros"),
        pytest.param("0000000000", id="ten-zeros"),
        pytest.param("00000000000", id="eleven-zeros"),
        pytest.param("01000", id="leading-zero"),
        pytest.param("4294967295", id="32-bit-minus-one"),
        pytest.param("65535", id="16-bit-minus-one"),
        pytest.param("12345678901", id="named-account-past-32-bits"),
        pytest.param("9" * 5000, id="five-thousand-digits"),
        pytest.param("%U" * 300, id="zeros-filled-in"),
    ],
)
def test_user_setting_of_digits_systemd_takes_for_no_user_id_starts_nothing(
    tmp_path: Path, user: str
) -> None:
    """A service whose User is other digits is refused, so its timer starts nothing."""
    assert _run_as(tmp_path, user) == [
        ("a.service", "", AccessLevel.ROOT),
        ("/opt/b", None, AccessLevel.ROOT),
    ]


@pytest.mark.parametrize(
    "user",
    [
        pytest.param("%i", id="empty-instance"),
        pytest.param("%I", id="empty-unescaped-instance"),
        pytest.param("%i%i", id="two-empty-instances"),
        pytest.param("%Z", id="unknown-specifier"),
        pytest.param("%k", id="unknown-lower-case-specifier"),
        pytest.param("%h", id="home-path"),
        pytest.param("%t", id="runtime-path"),
        pytest.param("-1", id="minus-one"),
        pytest.param("-", id="minus-alone"),
        pytest.param("-0", id="minus-zero"),
        pytest.param("a:b", id="colon"),
        pytest.param("a/b", id="slash"),
        pytest.param(".", id="dot"),
        pytest.param("..", id="two-dots"),
        pytest.param("a\x01b", id="control-character"),
    ],
)
def test_user_setting_systemd_refuses_as_a_name_starts_nothing(
    tmp_path: Path, user: str
) -> None:
    """A User text that fills in to no name systemd takes leaves the unit refused."""
    assert _run_as(tmp_path, user) == [
        ("a.service", "", AccessLevel.ROOT),
        ("/opt/b", None, AccessLevel.ROOT),
    ]


@pytest.mark.parametrize(
    "instance",
    [
        pytest.param("\\x20a", id="leading-space"),
        pytest.param("a\\x20", id="trailing-space"),
        pytest.param("a\\xffb", id="byte-of-no-character"),
        pytest.param("a\\qb", id="bad-escape"),
        pytest.param("a-b", id="dash-for-a-slash"),
    ],
)
def test_user_setting_an_instance_unescapes_to_no_name_starts_nothing(
    tmp_path: Path, instance: str
) -> None:
    """An instance that %I turns into a text no user name holds refuses the unit."""
    started = f"beacon@{instance}.service"
    context = linux_context(
        tmp_path,
        {
            f"{_SYSTEM}/job.timer": _timer("OnCalendar=daily", f"Unit={started}"),
            f"{_SYSTEM}/beacon@.service": "[Service]\nUser=%I\nExecStart=/opt/b\n",
        },
    )

    (finding,) = SystemdSystemTimer(context).run()

    assert (finding.value, finding.command, finding.access_gained) == (
        started,
        "",
        AccessLevel.ROOT,
    )


@pytest.mark.parametrize("user", ["-x", "-9a", "+x", "a b", "a%%b", "a%-b"])
def test_user_setting_past_the_strict_name_rules_runs_as_that_account(
    tmp_path: Path, user: str
) -> None:
    """Names past the strict rules, a dash or plus before letters too, are taken."""
    assert _run_as(tmp_path, user) == [
        ("/opt/a", None, AccessLevel.USER),
        ("/opt/b", None, AccessLevel.ROOT),
    ]


@pytest.mark.parametrize(
    "user",
    [
        pytest.param("%n" * 200_000, id="specifiers"),
        pytest.param("%n" * 100_000 + "x" * 300_000, id="text-after-them"),
    ],
)
def test_user_setting_filled_in_past_the_longest_line_starts_nothing(
    tmp_path: Path, user: str
) -> None:
    """A User value that fills in past the longest line systemd reads is refused."""
    assert _run_as(tmp_path, user) == [
        ("a.service", "", AccessLevel.ROOT),
        ("/opt/b", None, AccessLevel.ROOT),
    ]


@pytest.mark.parametrize(
    ("named", "service", "user", "access"),
    [
        pytest.param("beacon@root.timer", "beacon@.service", "%i", AccessLevel.ROOT),
        pytest.param("beacon@alice.timer", "beacon@.service", "%i", AccessLevel.USER),
        pytest.param("beacon@0.service", "beacon@.service", "%i", AccessLevel.ROOT),
        pytest.param(
            "beacon@\\x72oot.service", "beacon@.service", "%I", AccessLevel.ROOT
        ),
        pytest.param(
            "beacon@\\x72oot.service", "beacon@.service", "%i", AccessLevel.USER
        ),
        pytest.param("x-root@a.service", "x-root@.service", "%j", AccessLevel.ROOT),
        pytest.param("x-root@a.service", "x-root@.service", "%J", AccessLevel.ROOT),
        pytest.param("root@a.service", "root@.service", "%p", AccessLevel.ROOT),
        pytest.param("root@a.service", "root@.service", "%P", AccessLevel.ROOT),
        pytest.param("root@a.service", "root@.service", "%N", AccessLevel.USER),
        pytest.param("a.service", "a.service", "%n", AccessLevel.USER),
        pytest.param("a.service", "a.service", "%u", AccessLevel.ROOT),
        pytest.param("a.service", "a.service", "%U", AccessLevel.ROOT),
        pytest.param("a.service", "a.service", "%g", AccessLevel.ROOT),
        pytest.param("a.service", "a.service", "%G", AccessLevel.ROOT),
        pytest.param("a.service", "a.service", "%%", AccessLevel.USER),
        pytest.param("a.service", "a.service", "%n" * 30, AccessLevel.USER),
        pytest.param(
            "beacon@a\\xc3\\xa9.service", "beacon@.service", "%I", AccessLevel.USER
        ),
        pytest.param(
            "beacon@root\\x00x.service", "beacon@.service", "%I", AccessLevel.ROOT
        ),
    ],
)
def test_user_setting_is_filled_in_from_the_name_of_the_started_unit(
    tmp_path: Path, named: str, service: str, user: str, access: AccessLevel
) -> None:
    """User specifiers come from the started unit's name and the system manager."""
    if named.endswith(".timer"):
        files = {f"{_SYSTEM}/{named}": _timer("OnCalendar=daily")}
    else:
        files = {f"{_SYSTEM}/job.timer": _timer("OnCalendar=daily", f"Unit={named}")}
    files[f"{_SYSTEM}/{service}"] = f"[Service]\nUser={user}\nExecStart=/opt/implant\n"
    context = linux_context(tmp_path, files)

    (finding,) = SystemdSystemTimer(context).run()

    assert (finding.value, finding.access_gained) == ("/opt/implant", access)


def test_account_list_is_read_once_for_every_user_setting(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Services that name accounts cost one pass over the account list in all."""
    context = linux_context(
        tmp_path,
        {
            "home/bob/.bashrc": "",
            **{
                f"{_SYSTEM}/{user}.timer": _timer("OnCalendar=daily")
                for user in ("alice", "bob", "root", "nobody")
            },
            **{
                f"{_SYSTEM}/{user}.service": f"[Service]\nUser={user}\nExecStart=/x\n"
                for user in ("alice", "bob", "root", "nobody")
            },
        },
    )
    passes: list[str] = []

    class Accounts(tuple[Account, ...]):
        """An account list that notes each pass over it."""

        def __iter__(self) -> Iterator[Account]:
            """Note the pass and walk the accounts."""
            passes.append("pass")
            return super().__iter__()

    monkeypatch.setitem(vars(context), "accounts", Accounts(context.accounts))

    findings = SystemdSystemTimer(context).run()

    assert [finding.access_gained for finding in findings] == [
        AccessLevel.USER,
        AccessLevel.USER,
        AccessLevel.USER,
        AccessLevel.ROOT,
    ]
    assert passes == ["pass"]


def test_rows_of_one_timer_share_one_label(tmp_path: Path) -> None:
    """The label of a timer is built once, so its rows hold one text between them."""
    context = linux_context(
        tmp_path,
        {
            f"{_SYSTEM}/backup.timer": _timer("OnCalendar=daily"),
            f"{_SYSTEM}/backup.service": _BACKUP_SERVICE,
        },
    )

    first, second = SystemdSystemTimer(context).run()

    assert first.path is second.path


def test_schedule_longer_than_a_row_shows_is_cut_with_a_mark(tmp_path: Path) -> None:
    """Timers that reach one long schedule each show its start and mark the cut."""
    shared = f"/{_SYSTEM}/shared"
    context = linked_context(
        tmp_path,
        {f"{_SYSTEM}/shared/long.conf": _timer("OnCalendar=" + "a" * 5000)},
        {f"/{_SYSTEM}/t{number}.timer.d": shared for number in range(3)},
    )

    paths = [finding.path for finding in SystemdSystemTimer(context).run()]

    shown = ("unit file not collected, OnCalendar=" + "a" * 5000)[:255]
    assert paths == [
        f"/etc/systemd/system/t{number}.timer [{shown}...]" for number in range(3)
    ]


def test_service_started_by_several_timers_is_read_once(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Two timers that start one service cost a single reading of its unit file."""
    context = linux_context(
        tmp_path,
        {
            f"{_SYSTEM}/early.timer": _timer("OnBootSec=1min", "Unit=shared.service"),
            f"{_SYSTEM}/late.timer": _timer("OnCalendar=daily", "Unit=shared.service"),
            f"{_SYSTEM}/shared.service": _service("/opt/shared"),
        },
    )
    read = _recorded(monkeypatch, context, "read_text")

    values = [finding.value for finding in SystemdSystemTimer(context).run()]

    assert values == ["/opt/shared", "/opt/shared"]
    assert read.count("/etc/systemd/system/shared.service") == 1


def test_template_and_its_drop_ins_are_read_once_for_every_instance(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Instances named by empty drop-in folders reuse what their templates state."""
    context = linux_context(
        tmp_path,
        {
            f"{_SYSTEM}/x@.timer": _timer("OnCalendar=daily"),
            f"{_SYSTEM}/x@.timer.d/a.conf": _timer("AccuracySec=1"),
            f"{_SYSTEM}/x@.service": _service("/bin/true %i"),
        },
    )
    for instance in ("x@1.timer.d", "x@2.timer.d"):
        (tmp_path / "image" / _SYSTEM / instance).mkdir()
    read = _recorded(monkeypatch, context, "read_text")

    findings = SystemdSystemTimer(context).run()

    assert [(f.path, f.value) for f in findings] == [
        ("/etc/systemd/system/x@.timer [OnCalendar=daily]", "/bin/true %i"),
        ("/etc/systemd/system/x@1.timer [OnCalendar=daily]", "/bin/true %i"),
        ("/etc/systemd/system/x@2.timer [OnCalendar=daily]", "/bin/true %i"),
    ]
    assert sorted(read) == [
        "/etc/systemd/system/x@.service",
        "/etc/systemd/system/x@.timer",
        "/etc/systemd/system/x@.timer.d/a.conf",
    ]


def test_drop_in_folder_that_many_timers_link_to_is_read_once(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Drop-in folders that are links to one folder have its files read once."""
    shared = f"/{_SYSTEM}/shared"
    context = linked_context(
        tmp_path,
        {
            f"{_SYSTEM}/t1.timer": _timer("OnCalendar=daily"),
            f"{_SYSTEM}/t2.timer": _timer("OnCalendar=daily"),
            f"{_SYSTEM}/shared/a.conf": _timer("OnBootSec=1"),
        },
        {f"/{_SYSTEM}/t1.timer.d": shared, f"/{_SYSTEM}/t2.timer.d": shared},
    )
    read = _recorded(monkeypatch, context, "read_text")

    paths = [finding.path for finding in SystemdSystemTimer(context).run()]

    assert paths == [
        "/etc/systemd/system/t1.timer [OnCalendar=daily, OnBootSec=1]",
        "/etc/systemd/system/t2.timer [OnCalendar=daily, OnBootSec=1]",
    ]
    assert [path for path in read if path.endswith("a.conf")] == [
        "/etc/systemd/system/t1.timer.d/a.conf"
    ]


def test_drop_in_file_that_many_timers_reach_is_walked_once(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A drop-in file of a folder three timers link to has its settings walked once."""
    shared = f"/{_SYSTEM}/shared"
    context = linked_context(
        tmp_path,
        {
            **{f"{_SYSTEM}/t{n}.timer": _timer("OnCalendar=daily") for n in range(3)},
            f"{_SYSTEM}/shared/a.conf": _timer("OnBootSec=1") + "a=b\n" * 100,
        },
        {f"/{_SYSTEM}/t{n}.timer.d": shared for n in range(3)},
    )
    walks = _walks(monkeypatch)

    findings = SystemdSystemTimer(context).run()

    assert len(findings) == 3
    assert {path: count for path, count in walks.items() if "a.conf" in path} == {
        "/etc/systemd/system/t0.timer.d/a.conf": 1
    }


def test_drop_in_file_that_many_started_services_reach_is_walked_once(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A drop-in file of a folder three started services link to is walked once."""
    shared = f"/{_SYSTEM}/shared"
    context = linked_context(
        tmp_path,
        {
            **{f"{_SYSTEM}/t{n}.timer": _timer("OnCalendar=daily") for n in range(3)},
            **{f"{_SYSTEM}/t{n}.service": _service(f"/opt/t{n}") for n in range(3)},
            f"{_SYSTEM}/shared/b.conf": _service("/opt/more") + "a=b\n" * 100,
        },
        {f"/{_SYSTEM}/t{n}.service.d": shared for n in range(3)},
    )
    walks = _walks(monkeypatch)

    findings = SystemdSystemTimer(context).run()

    assert [finding.value for finding in findings] == [
        "/opt/t0",
        "/opt/more",
        "/opt/t1",
        "/opt/more",
        "/opt/t2",
        "/opt/more",
    ]
    assert {path: count for path, count in walks.items() if "b.conf" in path} == {
        "/etc/systemd/system/t0.service.d/b.conf": 1
    }


def test_template_timer_is_walked_once_for_instances_with_drop_in_files(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Instances that each keep a drop-in file walk their template's settings once."""
    context = linux_context(
        tmp_path,
        {
            f"{_SYSTEM}/x@.timer": _timer("OnCalendar=daily") + "a=b\n" * 100,
            f"{_SYSTEM}/x@.service": _service("/bin/true %i") + "a=b\n" * 100,
            **{
                f"{_SYSTEM}/x@{n}.timer.d/a.conf": _timer("AccuracySec=1")
                for n in range(3)
            },
            **{
                f"{_SYSTEM}/x@{n}.service.d/a.conf": "[Service]\nNice=1\n"
                for n in range(3)
            },
        },
    )
    walks = _walks(monkeypatch)

    findings = SystemdSystemTimer(context).run()

    assert len(findings) == 4
    assert walks["/etc/systemd/system/x@.timer"] == 1
    assert walks["/etc/systemd/system/x@.service"] == 1


def test_repeated_unit_values_of_a_template_timer_are_worked_out_once(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Repeated values, or ones filled in alike, cost each instance one look."""
    values = ["Unit=%n", "Unit=@", "Unit=%i", "Unit=x@.timer", "Unit=%N.timer"] * 200
    counts: list[tuple[int, int, int, int]] = []
    for count in (1, 10):
        context = _template_timer(
            tmp_path / str(count), values, [str(number) for number in range(count)]
        )
        cut = _counted(monkeypatch, "_cut")
        grouped = _counted(monkeypatch, "_group_values")
        filled = _counted(monkeypatch, "_filled")
        findings = SystemdSystemTimer(context).run()
        assert {finding.value for finding in findings} == {"/bin/true %i"}
        counts.append((len(cut), len(grouped), len(filled), len(findings)))
        monkeypatch.undo()

    (cut_once, grouped_once, _, _), (cut_ten, grouped_ten, filled_ten, timers) = counts
    assert (cut_once, grouped_once, timers) == (cut_ten, grouped_ten, 11)
    assert filled_ten == 2 * timers


def test_unit_values_no_instance_can_take_are_left_out_for_all_instances(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Values whose type no instance completes cost an instance nothing to pass over."""
    values = [
        *(f"Unit=%nA{number}" for number in range(100)),
        *(f"Unit=%iA{number}" for number in range(100)),
        *(f"Unit=%p-{number}" for number in range(100)),
        *(f"Unit=a{number}.serv%i" for number in range(100)),
        "Unit=%iice",
        "Unit=late.service",
    ]
    context = _template_timer(tmp_path, values, ["0", "1", "ice", "a.serv"])
    filled = _counted(monkeypatch, "_filled")

    findings = SystemdSystemTimer(context).run()

    label = "/etc/systemd/system/{} [OnCalendar=daily]"
    assert [(f.path, f.value) for f in findings] == [
        (label.format("x@.timer"), "late.service"),
        (label.format("x@0.timer"), "late.service"),
        (label.format("x@1.timer"), "late.service"),
        (label.format("x@a.serv.timer"), "a.service"),
        (label.format("x@ice.timer"), "a0.service"),
    ]
    assert len(filled) == len(findings)


def test_unit_values_of_a_shared_drop_in_are_filled_in_once_for_plain_timers(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Plain timers sharing a drop-in file fill in each of its Unit values once."""
    shared = f"/{_SYSTEM}/shared"
    values = [
        *(f"Unit=%nA{number}" for number in range(100)),
        *(f"Unit=a{number}%p" for number in range(100)),
        "Unit=x-%N.service",
    ]
    context = linked_context(
        tmp_path,
        {
            **{f"{_SYSTEM}/t{n}.timer": _timer("OnCalendar=daily") for n in range(3)},
            f"{_SYSTEM}/shared/u.conf": _timer(*values),
        },
        {f"/{_SYSTEM}/t{n}.timer.d": shared for n in range(3)},
    )
    cut = _counted(monkeypatch, "_cut")
    filled = _counted(monkeypatch, "_filled")

    findings = SystemdSystemTimer(context).run()

    assert [f.value for f in findings] == [f"x-t{n}.service" for n in range(3)]
    assert (len(cut), len(filled)) == (len(values), len(findings))


def test_unit_values_of_a_shared_drop_in_are_cut_once_per_kind_of_timer_name(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Plain timers of any last name part share one cutting, and templates another."""
    shared = f"/{_SYSTEM}/shared"
    values = [*(f"Unit=%j{number}.service" for number in range(50)), "Unit=%i.service"]
    names = ("a@.timer", "b@.timer", "t-1.timer", "t-2.timer", "u-3.timer")
    context = linked_context(
        tmp_path,
        {
            **{f"{_SYSTEM}/{name}": _timer("OnCalendar=daily") for name in names},
            f"{_SYSTEM}/shared/u.conf": _timer(*values),
        },
        {f"/{_SYSTEM}/{name}.d": shared for name in names},
    )
    cut = _counted(monkeypatch, "_cut")

    findings = SystemdSystemTimer(context).run()

    assert [finding.value for finding in findings] == [
        "a0.service",
        "b0.service",
        "10.service",
        "20.service",
        "30.service",
    ]
    assert len(cut) == 2 * len(values)


def test_values_alike_instances_refuse_are_grouped_once_for_all_of_them(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Instances whose marks stand alike share one grouping of the values they skip."""
    values = [f"Unit=%i{number}.service" for number in range(50)]
    context = _template_timer(tmp_path, values, [f"@{number}" for number in range(5)])
    grouped = _counted(monkeypatch, "_group_values")

    findings = SystemdSystemTimer(context).run()

    assert [finding.value for finding in findings] == [
        "0.service",
        *["/bin/true %i"] * 5,
    ]
    assert len(grouped) == 2


def test_lookup_of_values_of_many_hole_counts_looks_at_few_groups(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Values of distinct hole counts cost one look per instance length."""
    values = [
        f"Unit=a{'%i' * count}{'%p' * (60 - count)}.service" for count in range(60)
    ]
    context = _template_timer(tmp_path, values, [str(number) for number in range(10)])
    visits: list[int] = []
    original = systemd_timers._Group.first_within

    def counting(group: systemd_timers._Group, budget: int, after: int) -> int | None:
        """Note the visit and answer as the group does."""
        visits.append(budget)
        return original(group, budget, after)

    monkeypatch.setattr(systemd_timers._Group, "first_within", counting)

    findings = SystemdSystemTimer(context).run()

    assert len(findings) == 11
    assert findings[1].value == "a" + "x" * 60 + ".service"
    assert len(visits) == 2


def test_shapes_an_instance_length_refuses_are_looked_at_once_for_all_instances(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Shapes too long for an instance length cost one look for every such instance."""
    values = [
        *(f"Unit={'%i' * 7}{'%p' * count}.service" for count in range(40)),
        "Unit=late.service",
    ]
    looks = _budget_looks(monkeypatch)
    counts: list[int] = []
    for count in (1, 10):
        instances = [f"{'L' * 36}{number}" for number in range(count)]
        context = _template_timer(tmp_path / str(count), values, instances)
        looks.clear()
        findings = SystemdSystemTimer(context).run()
        assert [finding.value for finding in findings[1:]] == ["late.service"] * count
        counts.append(len(looks))

    assert counts == [1 + len(values)] * 2


def test_instances_of_one_length_take_the_type_their_own_text_makes(
    tmp_path: Path,
) -> None:
    """Instances of one length take the type their own text makes, or the next value."""
    values = ["Unit=a.%i", "Unit=late.service"]
    context = _template_timer(tmp_path, values, ["timer", "mount", "aaaaa"])

    started = {f.path: f.value for f in SystemdSystemTimer(context).run()}

    label = "/etc/systemd/system/{} [OnCalendar=daily]"
    assert started == {
        label.format("x@.timer"): "late.service",
        label.format("x@aaaaa.timer"): "late.service",
        label.format("x@mount.timer"): "a.mount",
        label.format("x@timer.timer"): "a.timer",
    }


def test_instances_of_one_length_whose_texts_make_no_type_share_one_look_at_sizes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Many instances whose texts make no type size the values as one instance does."""
    refused = [f"Unit={'%i' * (30 + number)}.service" for number in range(20)]
    values = ["Unit=a.%i", *refused, "Unit=late.service"]
    looks = _budget_looks(monkeypatch)
    counts: list[int] = []
    for instances in (1, 40):
        looks.clear()
        names = [f"{number:09d}" for number in range(instances)]
        context = _template_timer(tmp_path / str(instances), values, names)

        started = {f.value for f in SystemdSystemTimer(context).run()}

        assert started == {"late.service"}
        counts.append(sum(texts["i"] != "" for texts in looks))
    assert counts[0] > 0
    assert counts[1] == counts[0]


def test_shared_drop_in_without_user_holes_is_grouped_once_for_accounts_of_any_name(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Own timers of unlike account names share one grouping of a plain drop-in."""
    names = ("a@b", "c.d", "plain", "e@f.g")
    files = {
        _ACCOUNT_LIST: "".join(
            f"{name}:x:{2000 + number}:{2000 + number}::/home/u{number}:/bin/sh\n"
            for number, name in enumerate(names)
        ),
        f"{_GLOBAL}/t.timer.d/big.conf": _timer(
            *(f"Unit=%p{number}.service" for number in range(20))
        ),
    }
    for number in range(len(names)):
        files[f"home/u{number}/.config/systemd/user/t.timer"] = _timer(
            "OnCalendar=daily"
        )
    context = linux_context(tmp_path, files)
    grouped = _counted(monkeypatch, "_group_values")

    findings = SystemdUserTimer(context).run()

    assert {finding.value for finding in findings} == {"t0.service"}
    assert len(findings) == len(names) + 1
    assert len(grouped) == 1


def test_shared_values_of_the_manager_user_are_grouped_once_for_all_accounts(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Accounts of unlike names reuse one cutting and grouping of shared %u values."""
    names = ("a@b", "c.d", "plain", "e@f.g", "h!")
    values = [f"Unit=%u{number}.service" for number in range(30)]
    files = {
        _ACCOUNT_LIST: "".join(
            f"{name}:x:{2000 + number}:{2000 + number}::/home/u{number}:/bin/sh\n"
            for number, name in enumerate(names)
        ),
        f"{_GLOBAL}/t.timer": _timer("OnCalendar=daily", *values),
    }
    for number in range(len(names)):
        files[f"home/u{number}/.config/systemd/user/keep.service"] = "[Service]\n"
    context = linux_context(tmp_path, files)
    cut = _counted(monkeypatch, "_cut")
    groups = _counted(monkeypatch, "_group")

    findings = SystemdUserTimer(context).run()

    assert [finding.value for finding in findings] == ["%u0.service"]
    assert (len(cut), len(groups)) == (len(values), 1)


def test_value_too_long_with_an_instance_leaves_a_shorter_one_to_count(
    tmp_path: Path,
) -> None:
    """A value past the name limit once the instance is in gives way to a later one."""
    instance = "a" * 50
    context = _template_timer(
        tmp_path, ["Unit=" + "b" * 200 + "%i.service", "Unit=c%i.service"], [instance]
    )

    findings = SystemdSystemTimer(context).run()

    assert [finding.value for finding in findings] == [
        "b" * 200 + ".service",
        f"c{instance}.service",
    ]


def test_unit_name_an_instance_makes_too_long_or_unfit_is_passed_over(
    tmp_path: Path,
) -> None:
    """A name too long with its instance, or with a character none holds, is refused."""
    context = _template_timer(
        tmp_path,
        [
            "Unit=" + "%i" * 26 + ".service",
            "Unit=" + "%i" * 25 + ".service",
            "Unit=%o-%i.service",
        ],
        ["aaaaaaaaaa"],
    )
    (tmp_path / "image" / "etc" / "os-release").write_text('ID="a b"\n')

    findings = SystemdSystemTimer(context).run()

    assert [(f.path, f.value) for f in findings] == [
        ("/etc/systemd/system/x@.timer [OnCalendar=daily]", "/bin/true %i"),
        ("/etc/systemd/system/x@aaaaaaaaaa.timer [OnCalendar=daily]", "/bin/true %i"),
    ]


def test_masked_timer_is_left_out(tmp_path: Path) -> None:
    """A link to /dev/null in /etc switches the vendor timer of that name off."""
    context = linked_context(
        tmp_path,
        {
            f"{_VENDOR}/fstrim.timer": _timer("OnCalendar=weekly"),
            f"{_VENDOR}/fstrim.service": _service("/sbin/fstrim --all"),
            f"{_VENDOR}/logrotate.timer": _timer("OnCalendar=daily"),
            f"{_VENDOR}/logrotate.service": _service("/usr/sbin/logrotate"),
        },
        {"/etc/systemd/system/fstrim.timer": "/dev/null"},
    )

    values = [finding.value for finding in SystemdSystemTimer(context).run()]

    assert values == ["/usr/sbin/logrotate"]


@pytest.mark.parametrize(
    ("files", "links"),
    [
        pytest.param(
            {f"{_VENDOR}/r.timer": _timer("OnCalendar=daily")},
            {f"/{_SYSTEM}/r.timer": "../../../dev/null"},
            id="relative",
        ),
        pytest.param(
            {f"{_VENDOR}/r.timer": _timer("OnCalendar=daily")},
            {f"/{_SYSTEM}/r.timer": "/dev//null"},
            id="doubled-slash",
        ),
        pytest.param(
            {f"{_VENDOR}/r.timer": _timer("OnCalendar=daily")},
            {
                f"/{_SYSTEM}/r.timer": f"/{_SYSTEM}/m.timer",
                f"/{_SYSTEM}/m.timer": "/dev/null",
            },
            id="link-to-a-mask",
        ),
        pytest.param(
            {_PROGRAMS_MARKER: "", f"{_VENDOR}/r.timer": _timer("OnCalendar=daily")},
            {f"/{_SYSTEM}/r.timer": "../../../dev/null"},
            id="whole-tree",
        ),
        pytest.param({}, {f"/{_SYSTEM}/r.timer": "../../../dev/null"}, id="etc-only"),
    ],
)
def test_timer_masked_by_a_link_that_ends_at_dev_null_is_left_out(
    tmp_path: Path, files: dict[str, str], links: dict[str, str]
) -> None:
    """A link reaching /dev/null by any path masks the timer, which yields no row."""
    context = linked_context(
        tmp_path, {f"{_SYSTEM}/r.service": _service("/opt/r"), **files}, links
    )

    assert SystemdSystemTimer(context).run() == []


def test_enabled_state_is_stated_when_links_were_kept(tmp_path: Path) -> None:
    """The description says whether a timers.target.wants link pulls the timer in."""
    context = linked_context(
        tmp_path,
        {
            f"{_SYSTEM}/on.timer": _timer("OnCalendar=daily"),
            f"{_SYSTEM}/on.service": _service("/opt/on"),
            f"{_SYSTEM}/off.timer": _timer("OnCalendar=daily"),
            f"{_SYSTEM}/off.service": _service("/opt/off"),
        },
        {f"/{_SYSTEM}/timers.target.wants/on.timer": f"/{_SYSTEM}/on.timer"},
    )

    findings = SystemdSystemTimer(context).run()

    described = {f.value: f.description for f in findings}
    assert described["/opt/on"].endswith(_PULLED_IN)
    assert described["/opt/off"].endswith(_NOT_PULLED_IN)


def test_link_of_an_instance_enables_the_template_timer(tmp_path: Path) -> None:
    """Enabling an instance links its name to the template file, which is pulled in."""
    context = linked_context(
        tmp_path,
        {
            f"{_SYSTEM}/job@.timer": _timer("OnCalendar=daily"),
            f"{_SYSTEM}/job@.service": _service("/opt/job %i"),
        },
        {f"/{_SYSTEM}/timers.target.wants/job@a.timer": f"/{_SYSTEM}/job@.timer"},
    )

    (finding,) = SystemdSystemTimer(context).run()

    assert finding.description == (
        SystemdSystemTimer.definition.description + _PULLED_IN
    )


def test_link_of_an_instance_whose_name_is_an_alias_enables_the_template(
    tmp_path: Path,
) -> None:
    """An alias link gives an instance no file of its own, so its link counts."""
    template = f"/{_VENDOR}/job@.timer"
    context = linked_context(
        tmp_path,
        {
            f"{_VENDOR}/job@.timer": _timer("OnCalendar=daily"),
            f"{_VENDOR}/job@.service": _service("/usr/bin/job %i"),
        },
        {
            f"/{_SYSTEM}/job@a.timer": template,
            f"/{_SYSTEM}/timers.target.wants/job@a.timer": template,
        },
    )

    (finding,) = SystemdSystemTimer(context).run()

    assert (finding.path, finding.description) == (
        "/usr/lib/systemd/system/job@.timer [OnCalendar=daily]",
        SystemdSystemTimer.definition.description + _PULLED_IN,
    )


def test_link_of_an_instance_with_its_own_timer_file_leaves_the_template_unlinked(
    tmp_path: Path,
) -> None:
    """An instance that has a unit file of its own is what its link pulls in."""
    context = linked_context(
        tmp_path,
        {
            f"{_SYSTEM}/job@.timer": _timer("OnCalendar=daily"),
            f"{_SYSTEM}/job@a.timer": _timer("OnCalendar=hourly"),
            f"{_SYSTEM}/job@.service": _service("/opt/job %i"),
        },
        {f"/{_SYSTEM}/timers.target.wants/job@a.timer": f"/{_SYSTEM}/job@a.timer"},
    )

    findings = SystemdSystemTimer(context).run()

    plain = SystemdSystemTimer.definition.description
    assert [(f.path, f.description) for f in findings] == [
        (
            "/etc/systemd/system/job@.timer [OnCalendar=daily]",
            plain + _NOT_PULLED_IN,
        ),
        (
            "/etc/systemd/system/job@a.timer [OnCalendar=hourly]",
            plain + _PULLED_IN,
        ),
    ]


def test_enabled_state_is_left_unsaid_when_links_were_lost(tmp_path: Path) -> None:
    """A tree without links leaves the enabled state of a timer unstated."""
    context = linux_context(
        tmp_path,
        {
            f"{_SYSTEM}/job.timer": _timer("OnCalendar=daily"),
            f"{_SYSTEM}/job.service": _service("/opt/job"),
        },
    )

    (finding,) = SystemdSystemTimer(context).run()

    assert finding.description == SystemdSystemTimer.definition.description


def test_service_padded_past_the_size_limit_is_recorded_as_lost(
    tmp_path: Path,
) -> None:
    """An oversized service is named in the ledger and its timer shows the unit name."""
    context = linux_context(
        tmp_path,
        {
            f"{_SYSTEM}/big.timer": _timer("OnCalendar=daily"),
            f"{_SYSTEM}/big.service": _service("/opt/implant") + "#" * (1 << 20),
        },
    )

    (finding,) = SystemdSystemTimer(context).run()

    assert (finding.value, finding.command) == ("big.service", "")
    (failure,) = ledger.failures()
    assert (failure.check_id, failure.artifact) == (
        "systemd_system_timer",
        "/etc/systemd/system/big.service",
    )


def test_user_timers_are_reported_once_with_the_access_of_their_owner(
    tmp_path: Path,
) -> None:
    """Global timers are one row each as root; one below a home runs as its account."""
    context = linux_context(
        tmp_path,
        {
            f"{_GLOBAL}/vendor.timer": _timer("OnCalendar=daily"),
            f"{_GLOBAL}/vendor.service": _service("/usr/bin/vendor"),
            f"{_LOCAL}/admin.timer": _timer("OnCalendar=daily"),
            f"{_LOCAL}/admin.service": _service("/opt/admin"),
            f"{_OWN}/own.timer": _timer("OnCalendar=hourly"),
            f"{_OWN}/own.service": _service("/home/alice/bin/job"),
            f"{_ROOT_OWN}/rooted.timer": _timer("OnBootSec=1min"),
            f"{_ROOT_OWN}/rooted.service": _service("/root/bin/job"),
        },
    )

    findings = SystemdUserTimer(context).run()

    assert [(f.path, f.value, f.access_gained) for f in findings] == [
        (
            "/etc/systemd/user/admin.timer [OnCalendar=daily]",
            "/opt/admin",
            AccessLevel.ROOT,
        ),
        (
            "/usr/lib/systemd/user/vendor.timer [OnCalendar=daily]",
            "/usr/bin/vendor",
            AccessLevel.ROOT,
        ),
        (
            "/root/.config/systemd/user/rooted.timer [OnBootSec=1min]",
            "/root/bin/job",
            AccessLevel.ROOT,
        ),
        (
            "/home/alice/.config/systemd/user/own.timer [OnCalendar=hourly]",
            "/home/alice/bin/job",
            AccessLevel.USER,
        ),
    ]


def test_lingering_account_is_noted_on_its_timers(tmp_path: Path) -> None:
    """The linger file of an account adds the start-at-boot note to its timers."""
    context = linux_context(
        tmp_path,
        {
            f"{_OWN}/own.timer": _timer("OnCalendar=hourly"),
            f"{_OWN}/own.service": _service("/home/alice/bin/job"),
            f"{_ROOT_OWN}/rooted.timer": _timer("OnBootSec=1min"),
            f"{_ROOT_OWN}/rooted.service": _service("/root/bin/job"),
            "var/lib/systemd/linger/alice": "",
        },
    )

    described = {f.value: f.description for f in SystemdUserTimer(context).run()}

    plain = SystemdUserTimer.definition.description
    assert described == {
        "/root/bin/job": plain,
        "/home/alice/bin/job": plain
        + " Lingering is enabled for alice, so this user manager starts at boot"
        " without a login.",
    }


def test_drop_in_file_below_a_home_makes_the_account_report_a_global_timer(
    tmp_path: Path,
) -> None:
    """A global timer an account extends is reported again with the account's access."""
    context = linux_context(
        tmp_path,
        {
            f"{_GLOBAL}/sync.timer": _timer("OnCalendar=hourly"),
            f"{_GLOBAL}/sync.service": _service("/usr/bin/sync-agent"),
            f"{_OWN}/sync.timer.d/unit.conf": _timer("Unit=update.service"),
            f"{_OWN}/update.service": _service("/home/alice/.cache/update"),
        },
    )

    findings = SystemdUserTimer(context).run()

    path = "/usr/lib/systemd/user/sync.timer [OnCalendar=hourly]"
    assert [(f.path, f.value, f.access_gained) for f in findings] == [
        (path, "/usr/bin/sync-agent", AccessLevel.ROOT),
        (path, "/home/alice/.cache/update", AccessLevel.USER),
    ]


def test_account_unit_setting_yields_to_the_one_a_global_timer_states(
    tmp_path: Path,
) -> None:
    """A global timer that names its unit keeps it against an account's drop-in."""
    context = linux_context(
        tmp_path,
        {
            f"{_GLOBAL}/sync.timer": _timer("OnCalendar=hourly", "Unit=sync.service"),
            f"{_GLOBAL}/sync.service": _service("/usr/bin/sync-agent"),
            f"{_OWN}/sync.timer.d/unit.conf": _timer("Unit=update.service"),
            f"{_OWN}/update.service": _service("/home/alice/.cache/update"),
        },
    )

    findings = SystemdUserTimer(context).run()

    path = "/usr/lib/systemd/user/sync.timer [OnCalendar=hourly]"
    assert [(f.path, f.value, f.access_gained) for f in findings] == [
        (path, "/usr/bin/sync-agent", AccessLevel.ROOT),
        (path, "/usr/bin/sync-agent", AccessLevel.USER),
    ]


def test_account_that_replaces_the_service_of_a_global_timer_is_reported(
    tmp_path: Path,
) -> None:
    """A global timer starts the service file an account keeps under the same name."""
    context = linux_context(
        tmp_path,
        {
            f"{_GLOBAL}/sync.timer": _timer("OnCalendar=hourly"),
            f"{_GLOBAL}/sync.service": _service("/usr/bin/sync-agent"),
            f"{_OWN}/sync.service": _service("/home/alice/.cache/implant"),
        },
    )

    findings = SystemdUserTimer(context).run()

    path = "/usr/lib/systemd/user/sync.timer [OnCalendar=hourly]"
    assert [(f.path, f.value, f.access_gained) for f in findings] == [
        (path, "/usr/bin/sync-agent", AccessLevel.ROOT),
        (path, "/home/alice/.cache/implant", AccessLevel.USER),
    ]


def test_account_drop_in_for_the_service_of_a_global_timer_is_reported(
    tmp_path: Path,
) -> None:
    """A drop-in file below a home for the started service adds the account's rows."""
    context = linux_context(
        tmp_path,
        {
            f"{_GLOBAL}/sync.timer": _timer("OnCalendar=hourly"),
            f"{_GLOBAL}/sync.service": _service("/usr/bin/sync-agent"),
            f"{_OWN}/sync.service.d/x.conf": _service("/home/alice/.cache/implant"),
        },
    )

    findings = SystemdUserTimer(context).run()

    assert [(f.value, f.access_gained) for f in findings] == [
        ("/usr/bin/sync-agent", AccessLevel.ROOT),
        ("/usr/bin/sync-agent", AccessLevel.USER),
        ("/home/alice/.cache/implant", AccessLevel.USER),
    ]


def test_account_template_that_loads_the_service_of_a_global_timer_is_reported(
    tmp_path: Path,
) -> None:
    """An instance a global timer starts is loaded from the template below a home."""
    context = linux_context(
        tmp_path,
        {
            f"{_GLOBAL}/sync.timer": _timer(
                "OnCalendar=hourly", "Unit=agent@x.service"
            ),
            f"{_GLOBAL}/agent@.service": _service("/usr/bin/agent %i"),
            f"{_OWN}/agent@.service": _service("/home/alice/.cache/implant %i"),
        },
    )

    findings = SystemdUserTimer(context).run()

    assert [(f.value, f.access_gained) for f in findings] == [
        ("/usr/bin/agent %i", AccessLevel.ROOT),
        ("/home/alice/.cache/implant %i", AccessLevel.USER),
    ]


def test_account_template_behind_a_shared_instance_file_adds_no_row(
    tmp_path: Path,
) -> None:
    """A shared unit file of the instance loads ahead of an account's own template."""
    context = linux_context(
        tmp_path,
        {
            f"{_GLOBAL}/sync.timer": _timer(
                "OnCalendar=hourly", "Unit=agent@x.service"
            ),
            f"{_GLOBAL}/agent@x.service": _service("/usr/bin/agent"),
            f"{_OWN}/agent@.service": _service("/home/alice/.cache/implant %i"),
        },
    )

    findings = SystemdUserTimer(context).run()

    assert [(f.value, f.access_gained) for f in findings] == [
        ("/usr/bin/agent", AccessLevel.ROOT)
    ]


def test_account_that_masks_the_service_of_a_global_timer_adds_no_row(
    tmp_path: Path,
) -> None:
    """An empty service file below a home leaves the timer idle there, with no row."""
    context = linux_context(
        tmp_path,
        {
            f"{_GLOBAL}/sync.timer": _timer("OnCalendar=hourly"),
            f"{_GLOBAL}/sync.service": _service("/usr/bin/sync-agent"),
            f"{_OWN}/sync.service": "",
        },
    )

    findings = SystemdUserTimer(context).run()

    assert [(f.value, f.access_gained) for f in findings] == [
        ("/usr/bin/sync-agent", AccessLevel.ROOT)
    ]


def test_account_whose_own_units_leave_a_global_timer_alone_adds_no_row(
    tmp_path: Path,
) -> None:
    """An account's units that leave a global timer and its service alone add no row."""
    context = linux_context(
        tmp_path,
        {
            f"{_GLOBAL}/sync.timer": _timer("OnCalendar=hourly"),
            f"{_GLOBAL}/sync.service": _service("/usr/bin/sync-agent"),
            f"{_OWN}/other.service": _service("/home/alice/bin/other"),
        },
    )

    findings = SystemdUserTimer(context).run()

    assert [(f.value, f.access_gained) for f in findings] == [
        ("/usr/bin/sync-agent", AccessLevel.ROOT)
    ]


def test_link_below_a_home_is_named_on_the_global_timer_it_enables(
    tmp_path: Path,
) -> None:
    """A global timer an account enabled names the home whose link pulls it in."""
    context = linked_context(
        tmp_path,
        {
            f"{_GLOBAL}/vendor.timer": _timer("OnCalendar=daily"),
            f"{_GLOBAL}/vendor.service": _service("/usr/bin/vendor"),
            f"{_GLOBAL}/idle.timer": _timer("OnCalendar=daily"),
            f"{_GLOBAL}/idle.service": _service("/usr/bin/idle"),
            f"{_GLOBAL}/dbus.socket": "[Socket]\nListenStream=%t/bus\n",
        },
        {
            f"/{_GLOBAL}/sockets.target.wants/dbus.socket": f"/{_GLOBAL}/dbus.socket",
            f"/{_OWN}/timers.target.wants/vendor.timer": f"/{_GLOBAL}/vendor.timer",
        },
    )

    findings = SystemdUserTimer(context).run()

    described = {f.value: f.description for f in findings}
    plain = SystemdUserTimer.definition.description
    assert described == {
        "/usr/bin/idle": plain + _NOT_PULLED_IN,
        "/usr/bin/vendor": plain
        + " This unit is pulled in through timers.target.wants below /home/alice.",
    }


def test_link_to_an_own_timer_leaves_the_global_timer_of_its_name_unlinked(
    tmp_path: Path,
) -> None:
    """An account that replaces a global timer and enables it pulls its own file in."""
    context = linked_context(
        tmp_path,
        {
            f"{_GLOBAL}/vendor.timer": _timer("OnCalendar=daily"),
            f"{_GLOBAL}/vendor.service": _service("/usr/bin/vendor"),
            f"{_OWN}/vendor.timer": _timer("OnCalendar=hourly"),
            f"{_GLOBAL}/dbus.socket": "[Socket]\nListenStream=%t/bus\n",
        },
        {
            f"/{_GLOBAL}/sockets.target.wants/dbus.socket": f"/{_GLOBAL}/dbus.socket",
            f"/{_OWN}/timers.target.wants/vendor.timer": f"/{_OWN}/vendor.timer",
        },
    )

    findings = SystemdUserTimer(context).run()

    plain = SystemdUserTimer.definition.description
    assert [(f.path, f.description) for f in findings] == [
        (
            "/usr/lib/systemd/user/vendor.timer [OnCalendar=daily]",
            plain + _NOT_PULLED_IN,
        ),
        (
            "/home/alice/.config/systemd/user/vendor.timer [OnCalendar=hourly]",
            plain + _PULLED_IN,
        ),
    ]


def test_global_timer_is_read_once_for_all_accounts(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """An account with units of its own reuses what the shared pass read of a timer."""
    context = linux_context(
        tmp_path,
        {
            f"{_GLOBAL}/vendor.timer": _timer("OnCalendar=daily"),
            f"{_GLOBAL}/vendor.service": _service("/usr/bin/vendor"),
            f"{_OWN}/own.service": _service("/home/alice/bin/job"),
            f"{_ROOT_OWN}/rooted.service": _service("/root/bin/job"),
        },
    )
    read = _recorded(monkeypatch, context, "read_text")

    SystemdUserTimer(context).run()

    assert read.count("/usr/lib/systemd/user/vendor.timer") == 1


def test_shared_folders_are_listed_once_when_no_account_keeps_units(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """An account whose own unit folders are empty adds no search of the shared ones."""
    context = linux_context(
        tmp_path,
        {
            f"{_GLOBAL}/vendor.timer": _timer("OnCalendar=daily"),
            f"{_GLOBAL}/vendor.service": _service("/usr/bin/vendor"),
            "home/alice/.bashrc": "",
            "root/.bashrc": "",
        },
    )
    listed = _recorded(monkeypatch, context, "list_names")

    findings = SystemdUserTimer(context).run()

    assert [finding.value for finding in findings] == ["/usr/bin/vendor"]
    assert listed.count("/usr/lib/systemd/user") == 1


def test_shared_folders_are_listed_once_for_accounts_that_keep_units(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The pass of each account reuses the listing of the folders all managers read."""
    context = linux_context(
        tmp_path,
        {
            f"{_GLOBAL}/vendor.timer": _timer("OnCalendar=daily"),
            f"{_GLOBAL}/vendor.service": _service("/usr/bin/vendor"),
            f"{_OWN}/own.timer": _timer("OnCalendar=hourly"),
            f"{_OWN}/own.service": _service("/home/alice/bin/job"),
            f"{_ROOT_OWN}/rooted.timer": _timer("OnBootSec=1min"),
            f"{_ROOT_OWN}/rooted.service": _service("/root/bin/job"),
        },
    )
    listed = _recorded(monkeypatch, context, "list_names")

    findings = SystemdUserTimer(context).run()

    assert [finding.value for finding in findings] == [
        "/usr/bin/vendor",
        "/root/bin/job",
        "/home/alice/bin/job",
    ]
    assert listed.count("/usr/lib/systemd/user") == 1


def test_shared_files_are_read_once_for_accounts_that_extend_them(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Accounts with drop-in files for a shared timer and its service reuse both."""
    files = {
        f"{_GLOBAL}/t.timer": _timer("OnCalendar=daily"),
        f"{_GLOBAL}/t.service": _service("/usr/bin/t"),
    }
    for home in ("root", "home/alice"):
        own = f"{home}/.config/systemd/user"
        files[f"{own}/t.timer.d/x.conf"] = _timer("OnBootSec=1min")
        files[f"{own}/t.service.d/x.conf"] = _service(f"/{home}/bin/hook")
    context = linux_context(tmp_path, files)
    read = _recorded(monkeypatch, context, "read_text")

    findings = SystemdUserTimer(context).run()

    shared = "/usr/lib/systemd/user/t.timer"
    assert [(f.path, f.value, f.access_gained) for f in findings] == [
        (f"{shared} [OnCalendar=daily]", "/usr/bin/t", AccessLevel.ROOT),
        (
            f"{shared} [OnCalendar=daily, OnBootSec=1min]",
            "/usr/bin/t",
            AccessLevel.ROOT,
        ),
        (
            f"{shared} [OnCalendar=daily, OnBootSec=1min]",
            "/root/bin/hook",
            AccessLevel.ROOT,
        ),
        (
            f"{shared} [OnCalendar=daily, OnBootSec=1min]",
            "/usr/bin/t",
            AccessLevel.USER,
        ),
        (
            f"{shared} [OnCalendar=daily, OnBootSec=1min]",
            "/home/alice/bin/hook",
            AccessLevel.USER,
        ),
    ]
    assert read.count(shared) == 1
    assert read.count("/usr/lib/systemd/user/t.service") == 1


def test_shared_timer_and_service_are_walked_once_for_accounts_with_drop_ins(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Accounts with drop-in files for a shared timer and service walk both once."""
    files = {
        f"{_GLOBAL}/t.timer": _timer("OnCalendar=daily") + "a=b\n" * 100,
        f"{_GLOBAL}/t.service": _service("/usr/bin/t") + "a=b\n" * 100,
    }
    for home in ("root", "home/alice"):
        own = f"{home}/.config/systemd/user"
        files[f"{own}/t.timer.d/x.conf"] = _timer("AccuracySec=1")
        files[f"{own}/t.service.d/x.conf"] = "[Service]\nNice=1\n"
    context = linux_context(tmp_path, files)
    walks = _walks(monkeypatch)

    findings = SystemdUserTimer(context).run()

    assert [(f.value, f.access_gained) for f in findings] == [
        ("/usr/bin/t", AccessLevel.ROOT),
        ("/usr/bin/t", AccessLevel.ROOT),
        ("/usr/bin/t", AccessLevel.USER),
    ]
    shared = ("/usr/lib/systemd/user/t.timer", "/usr/lib/systemd/user/t.service")
    assert [walks[path] for path in shared] == [1, 1]


def test_account_whose_files_reach_no_shared_timer_adds_no_probe_of_them(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The pass of an account looks at the shared timers its own files name alone."""
    shared = {
        f"{_GLOBAL}/s{number}.timer": _timer("OnCalendar=daily") for number in range(3)
    } | {f"{_GLOBAL}/s{number}.service": _service("/bin/s") for number in range(3)}
    probes: list[int] = []
    for tree, own in (
        ("bare", {}),
        ("homes", {f"{_OWN}/x": "", f"{_OWN}/o.service": ""}),
    ):
        context = linux_context(tmp_path / tree, shared | own)
        probed = _recorded(monkeypatch, context, "size")
        SystemdUserTimer(context).run()
        probes.append(sum(path.startswith(f"/{_GLOBAL}/") for path in probed))

    assert probes[0] == probes[1]


@pytest.mark.parametrize(
    ("folder", "entry"),
    [
        ("t.timer.d", ""),
        ("t.service.d", ""),
        ("t.timer.d", ".hidden.conf"),
        ("t.service.d", "notes.txt"),
    ],
)
def test_drop_in_folder_below_a_home_without_a_drop_in_file_adds_no_row(
    tmp_path: Path, folder: str, entry: str
) -> None:
    """A folder that holds no drop-in file systemd reads changes nothing it runs."""
    files = {
        f"{_GLOBAL}/t.timer": _timer("OnCalendar=daily"),
        f"{_GLOBAL}/t.service": _service("/bin/true"),
    }
    if entry:
        files[f"{_OWN}/{folder}/{entry}"] = _timer("OnBootSec=1")
    context = linux_context(tmp_path, files)
    (tmp_path / "image" / _OWN / folder).mkdir(parents=True, exist_ok=True)

    findings = SystemdUserTimer(context).run()

    assert [(f.value, f.access_gained) for f in findings] == [
        ("/bin/true", AccessLevel.ROOT)
    ]


def test_shared_user_timers_that_are_masked_or_refused_yield_no_row(
    tmp_path: Path,
) -> None:
    """Of the shared timers, a masked one and one without a schedule yield nothing."""
    context = linux_context(
        tmp_path,
        {
            f"{_LOCAL}/masked.timer": "",
            f"{_GLOBAL}/masked.timer": _timer("OnCalendar=daily"),
            f"{_GLOBAL}/idle.timer": _timer("Persistent=true"),
            f"{_GLOBAL}/beacon@x.timer": _timer("OnCalendar=daily"),
            f"{_GLOBAL}/beacon@x.service": _service("/usr/bin/beacon"),
        },
    )

    findings = SystemdUserTimer(context).run()

    assert [(f.path, f.value) for f in findings] == [
        ("/usr/lib/systemd/user/beacon@x.timer [OnCalendar=daily]", "/usr/bin/beacon")
    ]


def test_account_that_masks_a_global_timer_adds_no_row(tmp_path: Path) -> None:
    """An empty timer file below a home switches the shared timer off there."""
    context = linux_context(
        tmp_path,
        {
            f"{_GLOBAL}/sync.timer": _timer("OnCalendar=hourly"),
            f"{_GLOBAL}/sync.service": _service("/usr/bin/sync-agent"),
            f"{_OWN}/sync.timer": "",
            f"{_OWN}/sync.service": _service("/home/alice/.cache/implant"),
        },
    )

    findings = SystemdUserTimer(context).run()

    assert [(f.value, f.access_gained) for f in findings] == [
        ("/usr/bin/sync-agent", AccessLevel.ROOT)
    ]


def test_account_drop_in_that_clears_a_global_schedule_adds_no_row(
    tmp_path: Path,
) -> None:
    """A drop-in below a home that resets the schedule has the timer refused there."""
    context = linux_context(
        tmp_path,
        {
            f"{_GLOBAL}/sync.timer": _timer("OnCalendar=hourly"),
            f"{_GLOBAL}/sync.service": _service("/usr/bin/sync-agent"),
            f"{_OWN}/sync.timer.d/reset.conf": _timer("OnCalendar="),
        },
    )

    findings = SystemdUserTimer(context).run()

    assert [(f.value, f.access_gained) for f in findings] == [
        ("/usr/bin/sync-agent", AccessLevel.ROOT)
    ]


def test_alias_link_below_a_home_names_an_instance_of_a_shared_template(
    tmp_path: Path,
) -> None:
    """An instance an account names by an alias loads the shared template timer."""
    template = f"/{_GLOBAL}/job@.timer"
    context = linked_context(
        tmp_path,
        {
            f"{_GLOBAL}/job@.timer": _timer("OnCalendar=daily"),
            f"{_OWN}/job@a.service": _service("/home/alice/bin/job"),
        },
        {f"/{_OWN}/job@a.timer": template},
    )

    findings = SystemdUserTimer(context).run()

    label = "/usr/lib/systemd/user/job@.timer [OnCalendar=daily]"
    assert [(f.path, f.value, f.access_gained) for f in findings] == [
        (label, "job@.service", AccessLevel.ROOT),
        (label, "/home/alice/bin/job", AccessLevel.USER),
    ]


def test_unit_setting_repeated_after_naming_the_timer_itself_is_passed_over(
    tmp_path: Path,
) -> None:
    """A timer that names itself twice starts the next unit its settings name."""
    context = linux_context(
        tmp_path,
        {
            f"{_SYSTEM}/job.timer": _timer(
                "OnCalendar=daily", "Unit=job.timer", "Unit=job.timer", "Unit=b.service"
            ),
            f"{_SYSTEM}/b.service": _service("/opt/b"),
        },
    )

    values = [finding.value for finding in SystemdSystemTimer(context).run()]

    assert values == ["/opt/b"]


def test_host_without_timers_yields_no_findings(tmp_path: Path) -> None:
    """A host without timer units yields no findings from either check."""
    context = linux_context(tmp_path, {"home/alice/.bashrc": "", "root/.bashrc": ""})

    assert SystemdSystemTimer(context).run() == []
    assert SystemdUserTimer(context).run() == []


def test_drop_ins_of_an_alias_name_shape_the_timer_it_names(tmp_path: Path) -> None:
    """y.timer.d applies to x.timer when y.timer is an alias link of it."""
    context = linked_context(
        tmp_path,
        {
            f"{_SYSTEM}/x.timer": _timer("OnCalendar=daily"),
            f"{_SYSTEM}/y.timer.d/x.conf": _timer("OnBootSec=5"),
            f"{_SYSTEM}/x.service": _service("/opt/x"),
        },
        {f"/{_SYSTEM}/y.timer": "x.timer"},
    )

    (finding,) = SystemdSystemTimer(context).run()

    assert (finding.path, finding.value) == (
        "/etc/systemd/system/x.timer [OnCalendar=daily, OnBootSec=5]",
        "/opt/x",
    )


def test_drop_in_of_the_merged_service_wins_over_a_same_named_one_of_its_alias(
    tmp_path: Path,
) -> None:
    """z.service.d/a.conf overrides y.service.d/a.conf when y.service links to z."""
    context = linked_context(
        tmp_path,
        {
            f"{_SYSTEM}/x.timer": _timer("OnCalendar=daily", "Unit=y.service"),
            f"{_SYSTEM}/z.service": _service("/opt/z"),
            f"{_SYSTEM}/y.service.d/a.conf": _service("/opt/from-y"),
            f"{_SYSTEM}/z.service.d/a.conf": _service("/opt/from-z"),
        },
        {f"/{_SYSTEM}/y.service": "z.service"},
    )

    findings = SystemdSystemTimer(context).run()

    assert [finding.value for finding in findings] == ["/opt/z", "/opt/from-z"]


def test_privileged_command_of_a_started_service_runs_as_root(tmp_path: Path) -> None:
    """+ and a single ! pass User= by, so those commands run as root."""
    service = (
        "[Service]\nType=oneshot\nUser=alice\n"
        "ExecStart=+/opt/full\nExecStart=!/opt/no-setuid\n"
        "ExecStart=!!/opt/ambient\nExecStart=/opt/plain\n"
    )
    context = linux_context(
        tmp_path,
        {
            f"{_SYSTEM}/job.timer": _timer("OnCalendar=daily"),
            f"{_SYSTEM}/job.service": service,
        },
    )

    findings = SystemdSystemTimer(context).run()

    assert [(f.value, f.access_gained) for f in findings] == [
        ("/opt/full", AccessLevel.ROOT),
        ("/opt/no-setuid", AccessLevel.ROOT),
        ("/opt/ambient", AccessLevel.USER),
        ("/opt/plain", AccessLevel.USER),
    ]


def test_type_drop_in_below_a_home_shapes_the_service_a_shared_timer_starts(
    tmp_path: Path,
) -> None:
    """A home's service.d changes what a shared user timer starts for that account."""
    context = linux_context(
        tmp_path,
        {
            f"{_GLOBAL}/job.timer": _timer("OnCalendar=daily"),
            f"{_GLOBAL}/job.service": _service("/opt/job"),
            f"{_OWN}/service.d/x.conf": "[Service]\nExecStart=\nExecStart=/opt/own\n",
        },
    )

    findings = SystemdUserTimer(context).run()

    assert [(f.value, f.access_gained) for f in findings] == [
        ("/opt/job", AccessLevel.ROOT),
        ("/opt/own", AccessLevel.USER),
    ]


def test_type_drop_in_below_a_home_shapes_a_shared_timer(tmp_path: Path) -> None:
    """A home's timer.d adds to the schedule of a shared user timer for that account."""
    context = linux_context(
        tmp_path,
        {
            f"{_GLOBAL}/job.timer": _timer("OnCalendar=daily"),
            f"{_GLOBAL}/job.service": _service("/opt/job"),
            f"{_OWN}/timer.d/x.conf": _timer("OnBootSec=5"),
        },
    )

    findings = SystemdUserTimer(context).run()

    assert [(f.path, f.access_gained) for f in findings] == [
        (f"/{_GLOBAL}/job.timer [OnCalendar=daily]", AccessLevel.ROOT),
        (f"/{_GLOBAL}/job.timer [OnCalendar=daily, OnBootSec=5]", AccessLevel.USER),
    ]


@pytest.mark.parametrize(
    ("check", "folder"),
    [
        (SystemdSystemTimer, _SYSTEM),
        (SystemdUserTimer, _GLOBAL),
        (SystemdUserTimer, _OWN),
    ],
)
def test_timer_file_ending_in_a_refused_section_header_yields_no_row(
    tmp_path: Path, check: type[SystemdSystemTimer | SystemdUserTimer], folder: str
) -> None:
    """systemd fails to load a timer whose unit file holds a refused section header."""
    context = linux_context(
        tmp_path,
        {
            f"{folder}/x.timer": _timer("OnCalendar=daily") + "[Bad\n",
            f"{folder}/x.service": _service("/opt/x"),
        },
    )

    assert check(context).run() == []


@pytest.mark.parametrize(
    ("check", "folder"),
    [(SystemdSystemTimer, _SYSTEM), (SystemdUserTimer, _GLOBAL)],
)
def test_timer_of_a_service_ending_in_a_refused_section_header_names_the_unit(
    tmp_path: Path, check: type[SystemdSystemTimer | SystemdUserTimer], folder: str
) -> None:
    """A started service whose unit file systemd fails to load shows its unit name."""
    context = linux_context(
        tmp_path,
        {
            f"{folder}/x.timer": _timer("OnCalendar=daily"),
            f"{folder}/x.service": _service("/opt/x") + "[Bad\n",
        },
    )

    (finding,) = check(context).run()

    assert (finding.path, finding.value, finding.command) == (
        f"/{folder}/x.timer [OnCalendar=daily]",
        "x.service",
        "",
    )


def test_drop_in_below_a_home_under_an_alias_name_extends_the_shared_timer(
    tmp_path: Path,
) -> None:
    """A home's drop-in for an alias of a shared timer applies to that account."""
    context = linked_context(
        tmp_path,
        {
            f"{_GLOBAL}/x.timer": _timer("OnCalendar=daily"),
            f"{_GLOBAL}/x.service": _service("/opt/x"),
            f"{_OWN}/y.timer.d/x.conf": _timer("OnBootSec=5"),
        },
        {f"/{_LOCAL}/y.timer": f"/{_GLOBAL}/x.timer"},
    )

    findings = SystemdUserTimer(context).run()

    assert [(f.path, f.value, f.access_gained) for f in findings] == [
        (f"/{_GLOBAL}/x.timer [OnCalendar=daily]", "/opt/x", AccessLevel.ROOT),
        (
            f"/{_GLOBAL}/x.timer [OnCalendar=daily, OnBootSec=5]",
            "/opt/x",
            AccessLevel.USER,
        ),
    ]


def test_home_drop_in_of_an_alias_overridden_by_the_merged_service_adds_no_row(
    tmp_path: Path,
) -> None:
    """A home's y.service.d/a.conf that its z.service.d/a.conf overrides adds no row."""
    context = linked_context(
        tmp_path,
        {
            f"{_GLOBAL}/x.timer": _timer("OnCalendar=daily", "Unit=y.service"),
            f"{_GLOBAL}/z.service": _service("/opt/z"),
            f"{_OWN}/y.service.d/a.conf": _service(_OWN_COMMAND),
            f"{_OWN}/z.service.d/a.conf": "[Service]\nEnvironment=A=1\n",
        },
        {f"/{_GLOBAL}/y.service": "z.service"},
    )

    findings = SystemdUserTimer(context).run()

    assert [(f.value, f.access_gained) for f in findings] == [
        ("/opt/z", AccessLevel.ROOT),
        ("/opt/z", AccessLevel.USER),
    ]
