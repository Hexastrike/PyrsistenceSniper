"""Tests for the D-Bus service check (T1543)."""

from __future__ import annotations

import sys
from pathlib import Path

import pytest
from pyrsistencesniper.core import ledger
from pyrsistencesniper.core.models import AccessLevel
from pyrsistencesniper.linux.context import LinuxContext, build_context
from pyrsistencesniper.plugins.linux.T1543 import dbus_services
from pyrsistencesniper.plugins.linux.T1543.dbus_services import DbusService
from pyrsistencesniper.posix import filesystem as posix_filesystem

from ...posix.conftest import body_line, make_tree
from .conftest import ACCOUNTS, linux_context
from .trees import linked_context

_SYSTEM_SERVICES = "usr/share/dbus-1/system-services"
_SESSION_SERVICES = "usr/share/dbus-1/services"
_ALICE_SERVICES = "home/alice/.local/share/dbus-1/services"
_SESSION_LOCAL = "etc/dbus-1/session-local.conf"
_SYSTEM_LOCAL = "etc/dbus-1/system-local.conf"
_DESCRIPTION = DbusService.definition.description
_SYSTEMD_NOTE = (
    " The file sets SystemdService, so a bus that activates through systemd "
    "can start that unit and leave the Exec program unused."
)
_SKIPPED_BY_LAUNCH_HELPER_NOTE = (
    " An included configuration file adds this directory to the system bus: "
    "dbus-broker searches it, and the launch helper of dbus-daemon skips it."
)
_STOCK_DOCUMENT_TYPE = (
    '<!DOCTYPE busconfig PUBLIC "-//freedesktop//DTD D-Bus Bus Configuration 1.0//EN"\n'
    ' "http://www.freedesktop.org/standards/dbus/1.0/busconfig.dtd">\n'
)
_ADDS_OPT_BUS = "<busconfig>\n<servicedir>/opt/bus</servicedir>\n</busconfig>\n"
_AGENT_IN_OPT_BUS = {
    "opt/bus/org.example.Agent.service": (
        "[D-BUS Service]\nName=org.example.Agent\nExec=/opt/agent\n"
    )
}
_ADDS_OPT_DECOY = "<busconfig>\n<servicedir>/opt/decoy</servicedir>\n</busconfig>\n"
_DECOY_IN_OPT_DECOY = {
    "opt/decoy/org.example.Decoy.service": (
        "[D-BUS Service]\nName=org.example.Agent\nExec=/opt/decoy-agent\n"
    )
}
_INCLUDES_BELOW_THE_POLICY_ROOT = (
    '<busconfig><include selinux_root_relative="yes">a.conf</include></busconfig>\n'
)
_TWO_INCLUDED_FILES = {
    "opt/one.conf": "<busconfig><servicedir>/opt/bus-one</servicedir></busconfig>\n",
    "opt/two.conf": "<busconfig><servicedir>/opt/bus-two</servicedir></busconfig>\n",
    "opt/bus-one/one.service": "[D-BUS Service]\nName=a.b\nExec=/opt/one\n",
    "opt/bus-two/two.service": "[D-BUS Service]\nName=a.c\nExec=/opt/two\n",
}
_DIRECTORY_OF_31_PARTS = "opt" + "/d" * 29 + "/bus"
_STOCK_PLACES_PER_BUS = 7
_NAME_OF_100_TWO_BYTE_LETTERS = "\N{LATIN SMALL LETTER E WITH ACUTE}" * 100
_AGENT_IN_THE_TWO_BYTE_FOLDER = {
    f"opt/{_NAME_OF_100_TWO_BYTE_LETTERS}/org.example.Agent.service": (
        "[D-BUS Service]\nName=org.example.Agent\nExec=/opt/agent\n"
    )
}
_PARTS_OF_TWO_BUS_DIRECTORIES = 4
_NAME_OF_THE_RAW_BYTE_FF = "\udcff"


def _service(*settings: str) -> str:
    """Return a D-Bus service file holding a bus name and the given settings."""
    lines = ["[D-BUS Service]", "Name=org.example.Agent", *settings]
    return "\n".join(lines) + "\n"


def _bus_config(*elements: str) -> str:
    """Return a bus configuration file holding the given elements."""
    return "\n".join(["<busconfig>", *elements, "</busconfig>"]) + "\n"


def _agents(names: str) -> dict[str, str]:
    """Return a service file in /opt/bus-<name> starting /opt/<name>, for each name."""
    return {
        f"opt/bus-{name}/org.example.Agent.service": _service(f"Exec=/opt/{name}")
        for name in names
    }


def _bus_directories(names: str) -> list[str]:
    """Return a servicedir element naming /opt/bus-<name>, for each name."""
    return [f"<servicedir>/opt/bus-{name}</servicedir>" for name in names]


def _recorded_context(
    tmp_path: Path, files: dict[str, str], lines: list[str]
) -> LinuxContext:
    """Build a context over a tree and a bodyfile holding the given lines."""
    root = make_tree(tmp_path / "image", {"etc/passwd": ACCOUNTS, **files})
    make_tree(tmp_path, {"body.txt": "\n".join(lines) + "\n"})
    return build_context(root, hostname="LAB", metadata_file=tmp_path / "body.txt")


def test_system_service_runs_as_its_user_setting(tmp_path: Path) -> None:
    """A system service runs its program as the account User names, or as root."""
    context = linux_context(
        tmp_path,
        {
            f"{_SYSTEM_SERVICES}/org.example.Helper.service": _service(
                "Exec=/usr/libexec/helper --system", "User=alice"
            ),
            f"{_SYSTEM_SERVICES}/org.example.Rooted.service": _service(
                "Exec=/opt/rooted"
            ),
        },
    )

    findings = DbusService(context).run()

    assert [(f.path, f.value, f.access_gained) for f in findings] == [
        (
            "/usr/share/dbus-1/system-services/org.example.Helper.service",
            "/usr/libexec/helper --system",
            AccessLevel.USER,
        ),
        (
            "/usr/share/dbus-1/system-services/org.example.Rooted.service",
            "/opt/rooted",
            AccessLevel.ROOT,
        ),
    ]


@pytest.mark.parametrize(
    "directory",
    [
        "etc/dbus-1/system-services",
        "run/dbus-1/system-services",
        "usr/local/share/dbus-1/system-services",
        "usr/share/dbus-1/system-services",
        "lib/dbus-1/system-services",
        "usr/local/share/dbus-1/services",
        "usr/share/dbus-1/services",
    ],
)
def test_service_is_found_in_every_system_wide_directory(
    tmp_path: Path, directory: str
) -> None:
    """Each directory the system bus and every session bus search is read."""
    files = {f"{directory}/org.example.Agent.service": _service("Exec=/opt/agent")}
    context = linux_context(tmp_path, files)

    (finding,) = DbusService(context).run()

    assert finding.path == f"/{directory}/org.example.Agent.service"
    assert finding.access_gained is AccessLevel.ROOT


def test_session_service_below_a_home_runs_as_its_account(tmp_path: Path) -> None:
    """A session service counts as root system-wide and as its account below a home."""
    context = linux_context(
        tmp_path,
        {
            f"{_SESSION_SERVICES}/org.example.Shared.service": _service(
                "Exec=/usr/bin/shared"
            ),
            f"{_ALICE_SERVICES}/org.example.Mine.service": _service(
                "Exec=/home/alice/bin/mine"
            ),
        },
    )

    findings = DbusService(context).run()

    assert [(f.path, f.value, f.access_gained) for f in findings] == [
        (
            "/usr/share/dbus-1/services/org.example.Shared.service",
            "/usr/bin/shared",
            AccessLevel.ROOT,
        ),
        (
            "/home/alice/.local/share/dbus-1/services/org.example.Mine.service",
            "/home/alice/bin/mine",
            AccessLevel.USER,
        ),
    ]


def test_service_naming_a_systemd_unit_is_reported_with_a_note(tmp_path: Path) -> None:
    """A bus without systemd activation runs the Exec of a file naming a unit."""
    service = _service(
        "Exec=/bin/false",
        "User=root",
        "SystemdService=dbus-org.freedesktop.hostname1.service",
    )
    context = linux_context(
        tmp_path, {f"{_SYSTEM_SERVICES}/org.freedesktop.hostname1.service": service}
    )

    (finding,) = DbusService(context).run()

    assert (finding.value, finding.access_gained) == ("/bin/false", AccessLevel.ROOT)
    assert finding.description == _DESCRIPTION + _SYSTEMD_NOTE


def test_session_service_naming_a_systemd_unit_is_reported(tmp_path: Path) -> None:
    """A SystemdService line beside the Exec of a session file keeps the row."""
    service = _service(
        "Exec=/home/alice/.cache/agent", "SystemdService=absent-unit.service"
    )
    context = linux_context(
        tmp_path, {f"{_ALICE_SERVICES}/org.example.Agent.service": service}
    )

    (finding,) = DbusService(context).run()

    assert (finding.value, finding.access_gained, finding.description) == (
        "/home/alice/.cache/agent",
        AccessLevel.USER,
        _DESCRIPTION + _SYSTEMD_NOTE,
    )


def test_systemd_unit_key_without_a_value_carries_the_note(tmp_path: Path) -> None:
    """dbus-daemon hands the start to systemd for an empty SystemdService as well."""
    service = _service("Exec=/opt/agent", "SystemdService=")
    context = linux_context(
        tmp_path, {f"{_SESSION_SERVICES}/org.example.Agent.service": service}
    )

    (finding,) = DbusService(context).run()

    assert finding.description == _DESCRIPTION + _SYSTEMD_NOTE


@pytest.mark.parametrize(
    "text",
    [
        pytest.param("[D-BUS Service]\nUser=root\n", id="no_exec_setting"),
        pytest.param("[Desktop Entry]\nExec=/opt/x\n", id="exec_in_another_section"),
        pytest.param("[D-BUS\\sService]\nExec=/opt/x\n", id="escape_in_the_group_name"),
        pytest.param("[D-BUS Service]\n#Exec=/opt/x\n", id="exec_in_a_comment"),
        pytest.param("[D-BUS Service]\nexec=/opt/x\n", id="key_in_another_case"),
        pytest.param("[D-BUS Service]\nExec=\n", id="exec_without_a_value"),
    ],
)
def test_service_without_a_program_is_left_out(tmp_path: Path, text: str) -> None:
    """A file whose D-BUS Service section states no Exec program yields no finding."""
    context = linux_context(
        tmp_path, {f"{_SYSTEM_SERVICES}/org.example.Empty.service": text}
    )

    assert DbusService(context).run() == []


def test_file_without_the_service_suffix_is_skipped(tmp_path: Path) -> None:
    """A file whose name ends in a suffix other than .service is skipped."""
    context = linux_context(
        tmp_path,
        {f"{_SYSTEM_SERVICES}/org.example.Old.service.bak": _service("Exec=/opt/old")},
    )

    assert DbusService(context).run() == []


def test_service_padded_past_the_size_limit_is_recorded_as_lost(
    tmp_path: Path,
) -> None:
    """An oversized service file yields no finding and is named in the ledger."""
    padded = _service("Exec=/opt/implant") + "#" * (1 << 20)
    context = linux_context(
        tmp_path, {f"{_SYSTEM_SERVICES}/org.example.Big.service": padded}
    )

    assert DbusService(context).run() == []
    (failure,) = ledger.failures()
    assert (failure.check_id, failure.artifact) == (
        "dbus_service",
        "/usr/share/dbus-1/system-services/org.example.Big.service",
    )
    assert "exceeds 1048576 bytes" in failure.error


def test_host_without_service_files_yields_no_findings(tmp_path: Path) -> None:
    """A host without D-Bus service directories yields no findings."""
    context = linux_context(tmp_path, {"home/alice/.bashrc": ""})

    assert DbusService(context).run() == []


def test_user_setting_of_a_session_service_is_left_unused(tmp_path: Path) -> None:
    """Only the system bus changes account, so a session file's User names no one."""
    context = linux_context(
        tmp_path,
        {
            f"{_ALICE_SERVICES}/own.service": _service("Exec=/opt/own", "User=root"),
            f"{_SESSION_SERVICES}/shared.service": _service(
                "Exec=/opt/shared", "User=alice"
            ),
        },
    )

    findings = DbusService(context).run()

    assert [(f.value, f.access_gained) for f in findings] == [
        ("/opt/shared", AccessLevel.ROOT),
        ("/opt/own", AccessLevel.USER),
    ]


@pytest.mark.parametrize(
    "user",
    [
        "0",
        "1000",
        pytest.param("\N{SUPERSCRIPT TWO}", id="superscript_digit"),
        pytest.param("7" * 5000, id="five_thousand_digits"),
    ],
)
def test_user_made_of_digits_is_the_name_of_an_account(
    tmp_path: Path, user: str
) -> None:
    """D-Bus looks a User up by name, so digits that name no account give a user."""
    service = _service("Exec=/opt/agent", f"User={user}")
    context = linux_context(
        tmp_path, {f"{_SYSTEM_SERVICES}/org.example.Agent.service": service}
    )

    (finding,) = DbusService(context).run()

    assert finding.access_gained is AccessLevel.USER


def test_account_called_by_digits_is_found_under_that_name(tmp_path: Path) -> None:
    """An account whose name is a run of digits runs the program with its own level."""
    context = linux_context(
        tmp_path,
        {
            "etc/passwd": ACCOUNTS
            + "4242:x:0:0::/root:/bin/sh\n0:x:65534:65534::/nonexistent:/bin/sh\n",
            f"{_SYSTEM_SERVICES}/one.service": _service("Exec=/opt/one", "User=4242"),
            f"{_SYSTEM_SERVICES}/two.service": _service("Exec=/opt/two", "User=0"),
        },
    )

    findings = DbusService(context).run()

    assert [(f.value, f.access_gained) for f in findings] == [
        ("/opt/one", AccessLevel.ROOT),
        ("/opt/two", AccessLevel.USER),
    ]


def test_first_entry_of_a_repeated_account_name_counts(tmp_path: Path) -> None:
    """A lookup by name finds the first entry of a name that states a user ID."""
    context = linux_context(
        tmp_path,
        {
            "etc/passwd": ACCOUNTS
            + "alice:x:0:0::/root:/bin/sh\n"
            + "odd:x:abc:1000::/home/odd:/bin/sh\nodd:x:0:0::/root:/bin/sh\n",
            f"{_SYSTEM_SERVICES}/one.service": _service("Exec=/opt/one", "User=alice"),
            f"{_SYSTEM_SERVICES}/two.service": _service("Exec=/opt/two", "User=odd"),
        },
    )

    findings = DbusService(context).run()

    assert [(f.value, f.access_gained) for f in findings] == [
        ("/opt/one", AccessLevel.USER),
        ("/opt/two", AccessLevel.ROOT),
    ]


def test_escaped_user_is_looked_up_decoded_and_as_written(tmp_path: Path) -> None:
    """dbus-daemon decodes the escapes of a User value before it looks the name up."""
    context = linux_context(
        tmp_path,
        {
            "etc/passwd": ACCOUNTS + "pyrs vfy:x:0:0:name with a space:/root:/bin/sh\n",
            f"{_SYSTEM_SERVICES}/org.example.Agent.service": _service(
                "Exec=/opt/agent", "User=pyrs\\svfy"
            ),
        },
    )

    findings = DbusService(context).run()

    assert [(f.value, f.access_gained) for f in findings] == [
        ("/opt/agent", AccessLevel.ROOT),
        ("/opt/agent", AccessLevel.USER),
    ]


@pytest.mark.parametrize(
    "home",
    [
        pytest.param({"root/.profile": ""}, id="root_folder"),
        pytest.param({}, id="no_root_folder"),
        pytest.param({"home/root/.profile": ""}, id="home_folder_named_root"),
    ],
)
def test_root_is_root_in_a_tree_without_its_account_entry(
    tmp_path: Path, home: dict[str, str]
) -> None:
    """User=root runs as root in a tree whose account list lacks root."""
    context = linux_context(
        tmp_path,
        {
            "etc/passwd": "",
            **home,
            f"{_SYSTEM_SERVICES}/org.example.Agent.service": _service(
                "Exec=/opt/agent", "User=root"
            ),
        },
    )

    (finding,) = DbusService(context).run()

    assert finding.access_gained is AccessLevel.ROOT


def test_comment_ending_in_a_backslash_ends_at_its_own_line(tmp_path: Path) -> None:
    """A service file has no continuation lines, so the Exec after a comment counts."""
    service = _service("# note \\", "Exec=/home/alice/.cache/agent")
    context = linux_context(
        tmp_path, {f"{_ALICE_SERVICES}/org.example.Agent.service": service}
    )

    (finding,) = DbusService(context).run()

    assert (finding.path, finding.value, finding.access_gained) == (
        "/home/alice/.local/share/dbus-1/services/org.example.Agent.service",
        "/home/alice/.cache/agent",
        AccessLevel.USER,
    )


@pytest.mark.parametrize(
    "separator", ["\x0b", "\x0c", "\x1c", "\x85", "\N{LINE SEPARATOR}"]
)
def test_comment_runs_on_past_a_separator_other_than_a_line_end(
    tmp_path: Path, separator: str
) -> None:
    """A separator other than a line feed or a carriage return stays inside its line."""
    service = _service(f"# note{separator}Exec=/opt/decoy", "Exec=/opt/agent")
    context = linux_context(
        tmp_path, {f"{_SESSION_SERVICES}/org.example.Agent.service": service}
    )

    values = [finding.value for finding in DbusService(context).run()]

    assert values == ["/opt/agent"]


@pytest.mark.parametrize("line_end", ["\r", "\r\n"])
def test_carriage_return_ends_a_line(tmp_path: Path, line_end: str) -> None:
    """A file written with carriage returns is read line by line."""
    service = _service("Exec=/opt/agent").replace("\n", line_end)
    context = linux_context(
        tmp_path, {f"{_SESSION_SERVICES}/org.example.Agent.service": service}
    )

    (finding,) = DbusService(context).run()

    assert finding.value == "/opt/agent"


@pytest.mark.parametrize("line", ["Exec\r=/opt/agent", "Exec=\r/opt/agent"])
def test_carriage_return_beside_the_equals_sign_counts_as_a_blank(
    tmp_path: Path, line: str
) -> None:
    """A reader that ends lines at a line feed alone takes the return for a blank."""
    context = linux_context(
        tmp_path, {f"{_SESSION_SERVICES}/org.example.Agent.service": _service(line)}
    )

    values = [finding.value for finding in DbusService(context).run()]

    assert values == ["/opt/agent"]


def test_blanks_around_a_key_and_its_value_are_dropped(tmp_path: Path) -> None:
    """Blanks beside the equals sign and at the end of a line belong to neither side."""
    service = _service("Exec = \t/opt/agent --serve  ", "User = alice")
    context = linux_context(
        tmp_path, {f"{_SYSTEM_SERVICES}/org.example.Agent.service": service}
    )

    (finding,) = DbusService(context).run()

    assert (finding.value, finding.access_gained) == (
        "/opt/agent --serve",
        AccessLevel.USER,
    )


def test_every_exec_line_of_a_file_is_reported(tmp_path: Path) -> None:
    """dbus-daemon starts the first Exec line, and each further one is listed too."""
    service = _service(
        "Exec=/home/alice/.cache/first", "Exec=/opt/between", "Exec=/usr/bin/true"
    )
    context = linux_context(
        tmp_path, {f"{_ALICE_SERVICES}/org.example.Agent.service": service}
    )

    findings = DbusService(context).run()

    assert [(f.value, f.access_gained) for f in findings] == [
        ("/home/alice/.cache/first", AccessLevel.USER),
        ("/opt/between", AccessLevel.USER),
        ("/usr/bin/true", AccessLevel.USER),
    ]


def test_exec_lines_past_the_cap_are_recorded_as_lost(tmp_path: Path) -> None:
    """The rows of one file stop at sixteen Exec values, and the cut is recorded."""
    service = _service(*(f"Exec=/opt/agent-{number}" for number in range(17)))
    context = linux_context(
        tmp_path, {f"{_ALICE_SERVICES}/org.example.Agent.service": service}
    )

    values = [finding.value for finding in DbusService(context).run()]

    assert values == [f"/opt/agent-{number}" for number in range(16)]
    (failure,) = ledger.failures()
    assert (failure.check_id, failure.artifact) == (
        "dbus_service",
        "/home/alice/.local/share/dbus-1/services/org.example.Agent.service",
    )
    assert "more than 16 Exec values" in failure.error


def test_escaped_exec_lines_count_once_against_the_cap(tmp_path: Path) -> None:
    """An Exec value counts once toward the cap, listed in both of its spellings."""
    service = _service(*(f"Exec=/opt/agent\\s{number}" for number in range(9)))
    context = linux_context(
        tmp_path, {f"{_ALICE_SERVICES}/org.example.Agent.service": service}
    )

    values = [finding.value for finding in DbusService(context).run()]

    assert values == [
        spelling
        for number in range(9)
        for spelling in (f"/opt/agent {number}", f"/opt/agent\\s{number}")
    ]
    assert ledger.failures() == ()


def test_exec_of_a_second_group_is_reported_beside_the_first(tmp_path: Path) -> None:
    """An Exec of a later D-BUS Service group is listed beside the one of the first."""
    service = _service("Exec=/home/alice/.cache/first") + _service("Exec=/usr/bin/true")
    context = linux_context(
        tmp_path, {f"{_ALICE_SERVICES}/org.example.Agent.service": service}
    )

    values = [finding.value for finding in DbusService(context).run()]

    assert values == ["/home/alice/.cache/first", "/usr/bin/true"]


def test_exec_stated_in_a_later_group_alone_is_reported(tmp_path: Path) -> None:
    """An Exec that a later D-BUS Service group states alone gives a row."""
    service = _service() + "[Other]\nExec=/opt/other\n[D-BUS Service]\nExec=/opt/late\n"
    context = linux_context(
        tmp_path, {f"{_SESSION_SERVICES}/org.example.Agent.service": service}
    )

    values = [finding.value for finding in DbusService(context).run()]

    assert values == ["/opt/late"]


def test_each_user_line_of_a_system_service_gives_a_row(tmp_path: Path) -> None:
    """A program is listed once with the level of each account a User line names."""
    service = _service("Exec=/opt/agent", "User=alice", "User=root", "User=alice")
    context = linux_context(
        tmp_path, {f"{_SYSTEM_SERVICES}/org.example.Agent.service": service}
    )

    findings = DbusService(context).run()

    assert [(f.value, f.access_gained) for f in findings] == [
        ("/opt/agent", AccessLevel.USER),
        ("/opt/agent", AccessLevel.ROOT),
    ]


def test_escapes_of_a_value_are_reported_decoded_and_as_written(tmp_path: Path) -> None:
    """An Exec is reported with its escapes decoded and the way the file writes it."""
    service = _service("Exec=/opt/my\\sagent --tag a\\\\b")
    context = linux_context(
        tmp_path, {f"{_SESSION_SERVICES}/org.example.Agent.service": service}
    )

    values = [finding.value for finding in DbusService(context).run()]

    assert values == ["/opt/my agent --tag a\\b", "/opt/my\\sagent --tag a\\\\b"]


def test_lines_ending_in_a_backslash_stand_alone_at_full_size(tmp_path: Path) -> None:
    """A file of a megabyte of lines ending in a backslash is read line by line."""
    service = _service() + "x\\\n" * 349_000 + "Exec=/opt/late\n"
    context = linux_context(
        tmp_path, {f"{_ALICE_SERVICES}/org.example.Agent.service": service}
    )

    (finding,) = DbusService(context).run()

    assert finding.value == "/opt/late"
    assert ledger.failures() == ()


def test_directory_named_by_a_servicedir_element_is_read(tmp_path: Path) -> None:
    """A session directory the bus configuration adds is read like a standard one."""
    context = linux_context(
        tmp_path,
        {
            "usr/share/dbus-1/session.d/snapd.session-services.conf": _bus_config(
                "<servicedir>/var/lib/snapd/dbus-1/services/</servicedir>"
            ),
            "var/lib/snapd/dbus-1/services/io.example.Agent.service": _service(
                "Exec=/usr/bin/snap userd", "User=alice"
            ),
        },
    )

    (finding,) = DbusService(context).run()

    assert (finding.path, finding.value, finding.access_gained) == (
        "/var/lib/snapd/dbus-1/services/io.example.Agent.service",
        "/usr/bin/snap userd",
        AccessLevel.ROOT,
    )
    assert finding.description == _DESCRIPTION


def test_system_directory_of_an_included_file_carries_a_note(tmp_path: Path) -> None:
    """The launch helper of dbus-daemon skips a directory an included file adds."""
    context = linux_context(
        tmp_path,
        {
            "usr/share/dbus-1/system.d/snapd.system-services.conf": _bus_config(
                "<servicedir>/var/lib/snapd/dbus-1/system-services/</servicedir>"
            ),
            "var/lib/snapd/dbus-1/system-services/io.example.Agent.service": _service(
                "Exec=/snap/bin/agent", "User=alice"
            ),
        },
    )

    (finding,) = DbusService(context).run()

    assert (finding.path, finding.value, finding.access_gained) == (
        "/var/lib/snapd/dbus-1/system-services/io.example.Agent.service",
        "/snap/bin/agent",
        AccessLevel.USER,
    )
    assert finding.description == _DESCRIPTION + _SKIPPED_BY_LAUNCH_HELPER_NOTE


def test_directory_named_by_the_main_system_file_carries_no_note(
    tmp_path: Path,
) -> None:
    """The launch helper reads the main system file, so its directories are found."""
    context = linux_context(
        tmp_path,
        {
            "usr/share/dbus-1/system.conf": _bus_config(
                "<servicedir>/opt/bus</servicedir>",
                "<includedir>system.d</includedir>",
            ),
            "usr/share/dbus-1/system.d/again.conf": _ADDS_OPT_BUS,
            "opt/bus/org.example.Agent.service": _service(
                "Exec=/opt/agent", "User=alice"
            ),
        },
    )

    (finding,) = DbusService(context).run()

    assert (finding.value, finding.access_gained) == ("/opt/agent", AccessLevel.USER)
    assert finding.description == _DESCRIPTION


def test_standard_directory_named_again_is_read_once(tmp_path: Path) -> None:
    """A standard directory named again by an included file keeps its plain rows."""
    context = linux_context(
        tmp_path,
        {
            _SESSION_LOCAL: _bus_config(
                f"<servicedir>/{_SESSION_SERVICES}</servicedir>"
            ),
            _SYSTEM_LOCAL: _bus_config(f"<servicedir>/{_SYSTEM_SERVICES}</servicedir>"),
            f"{_SYSTEM_SERVICES}/org.example.Helper.service": _service(
                "Exec=/opt/helper"
            ),
            f"{_SESSION_SERVICES}/org.example.Agent.service": _service(
                "Exec=/opt/agent"
            ),
        },
    )

    findings = DbusService(context).run()

    assert [(f.value, f.description) for f in findings] == [
        ("/opt/helper", _DESCRIPTION),
        ("/opt/agent", _DESCRIPTION),
    ]


def test_include_and_includedir_elements_are_followed(tmp_path: Path) -> None:
    """An included file and the .conf files of an included folder add directories."""
    context = linux_context(
        tmp_path,
        {
            _SESSION_LOCAL: _bus_config(
                '<include ignore_missing="yes">/opt/dbus/extra.conf</include>',
                "<includedir>/opt/dbus/conf.d</includedir>",
            ),
            "opt/dbus/extra.conf": _bus_config(
                "<servicedir>bus</servicedir>", "<include>beside.conf</include>"
            ),
            "opt/dbus/beside.conf": _bus_config("<servicedir>/srv/beside</servicedir>"),
            "opt/dbus/conf.d/folder.conf": _bus_config(
                "<servicedir\n>/srv/folder</servicedir\t >"
            ),
            "opt/dbus/conf.d/notes.txt": _bus_config(
                "<servicedir>/srv/notes</servicedir>"
            ),
            "opt/dbus/bus/org.example.One.service": _service("Exec=/opt/one"),
            "srv/beside/org.example.Two.service": _service("Exec=/opt/two"),
            "srv/folder/org.example.Three.service": _service("Exec=/opt/three"),
            "srv/notes/org.example.Four.service": _service("Exec=/opt/four"),
        },
    )

    findings = DbusService(context).run()

    assert [(f.path, f.value) for f in findings] == [
        ("/opt/dbus/bus/org.example.One.service", "/opt/one"),
        ("/srv/beside/org.example.Two.service", "/opt/two"),
        ("/srv/folder/org.example.Three.service", "/opt/three"),
    ]
    assert ledger.failures() == ()


def test_servicedir_inside_a_comment_is_left_unread(tmp_path: Path) -> None:
    """A commented-out element adds nothing, and a comment inside a path drops out."""
    context = linux_context(
        tmp_path,
        {
            _SESSION_LOCAL: _bus_config(
                "<!-- <servicedir>/opt/off</servicedir> -->",
                "<servicedir>/opt/<!-- kept -->on</servicedir>",
            ),
            "opt/off/org.example.Off.service": _service("Exec=/opt/off-agent"),
            "opt/on/org.example.On.service": _service("Exec=/opt/on-agent"),
        },
    )

    values = [finding.value for finding in DbusService(context).run()]

    assert values == ["/opt/on-agent"]


def test_servicedir_naming_a_file_is_left_unread(tmp_path: Path) -> None:
    """A bus opens a servicedir as a directory, so a file named there starts nothing."""
    context = linux_context(
        tmp_path,
        {
            _SESSION_LOCAL: _bus_config(
                "<servicedir>/opt/bus/org.example.Agent.service</servicedir>"
            ),
            **_AGENT_IN_OPT_BUS,
        },
    )

    assert DbusService(context).run() == []


@pytest.mark.skipif(
    sys.platform == "win32", reason="a Windows volume refuses a line feed in a name"
)
@pytest.mark.parametrize("line_end", ["\r", "\r\n"])
@pytest.mark.parametrize(
    ("element", "files"),
    [
        pytest.param(
            "<servicedir>/opt/b\nus</servicedir>",
            {"opt/b\nus/org.example.Agent.service": _service("Exec=/opt/agent")},
            id="servicedir",
        ),
        pytest.param(
            "<include>/opt/b\nus.conf</include>",
            {"opt/b\nus.conf": _ADDS_OPT_BUS, **_AGENT_IN_OPT_BUS},
            id="include",
        ),
        pytest.param(
            "<includedir>/opt/b\nus.d</includedir>",
            {"opt/b\nus.d/a.conf": _ADDS_OPT_BUS, **_AGENT_IN_OPT_BUS},
            id="includedir",
        ),
    ],
)
def test_carriage_return_in_a_path_element_counts_as_a_line_feed(
    tmp_path: Path, line_end: str, element: str, files: dict[str, str]
) -> None:
    """XML reads a CR or a CR LF inside a path element as one line feed."""
    configuration = _bus_config(element.replace("\n", line_end))
    context = linux_context(tmp_path, {_SESSION_LOCAL: configuration, **files})

    values = [finding.value for finding in DbusService(context).run()]

    assert values == ["/opt/agent"]
    assert ledger.failures() == ()


def test_directory_name_holding_an_angle_bracket_is_read(tmp_path: Path) -> None:
    """A closing angle bracket is plain text inside the path of an element."""
    context = linux_context(
        tmp_path,
        {
            _SESSION_LOCAL: _bus_config("<servicedir>/opt/a>b</servicedir>"),
            "opt/a%3Eb/org.example.Agent.service": _service("Exec=/opt/agent"),
        },
    )

    (finding,) = DbusService(context).run()

    assert finding.path == "/opt/a>b/org.example.Agent.service"
    assert ledger.failures() == ()


def test_service_linked_into_both_bus_directories_is_reported_for_each(
    tmp_path: Path,
) -> None:
    """A file the session directory links to counts for each bus in its own right."""
    system_file = f"/{_SYSTEM_SERVICES}/org.example.Agent.service"
    session_link = f"/{_SESSION_SERVICES}/org.example.Agent.service"
    context = linked_context(
        tmp_path,
        {system_file[1:]: _service("Exec=/opt/agent", "User=alice")},
        {session_link: system_file},
    )

    findings = DbusService(context).run()

    assert [(f.path, f.access_gained) for f in findings] == [
        (system_file, AccessLevel.USER),
        (session_link, AccessLevel.ROOT),
    ]


def test_directory_both_buses_search_gives_each_reading_once(tmp_path: Path) -> None:
    """A file both buses find has a row per account it can run as."""
    context = linux_context(
        tmp_path,
        {
            "usr/share/dbus-1/system.conf": _ADDS_OPT_BUS,
            _SESSION_LOCAL: _bus_config("<servicedir>/opt/bus/</servicedir>"),
            "opt/bus/one.service": _service("Exec=/opt/one"),
            "opt/bus/two.service": _service("Exec=/opt/two", "User=alice"),
        },
    )

    findings = DbusService(context).run()

    assert [(f.value, f.access_gained) for f in findings] == [
        ("/opt/one", AccessLevel.ROOT),
        ("/opt/two", AccessLevel.USER),
        ("/opt/two", AccessLevel.ROOT),
    ]


def test_stock_opening_of_a_configuration_file_reads_plainly(tmp_path: Path) -> None:
    """A byte order mark, an XML declaration and the stock DOCTYPE read plainly."""
    declaration = '\N{BYTE ORDER MARK}<?xml version="1.0" encoding="UTF-8"?>'
    opening = f"{declaration} <!-- stock -->\n{_STOCK_DOCUMENT_TYPE}"
    context = linux_context(
        tmp_path,
        {
            _SESSION_LOCAL: opening + _ADDS_OPT_BUS,
            **_AGENT_IN_OPT_BUS,
        },
    )

    values = [finding.value for finding in DbusService(context).run()]

    assert values == ["/opt/agent"]
    assert ledger.failures() == ()


@pytest.mark.parametrize(
    "configuration",
    [
        pytest.param(
            _bus_config("<servicedir><![CDATA[/opt/bus]]></servicedir>"),
            id="cdata_section",
        ),
        pytest.param(
            _bus_config("<servicedir>/opt/<?note?>bus</servicedir>"),
            id="processing_instruction",
        ),
        pytest.param(
            _bus_config("<servicedir>/opt/bu&#115;</servicedir>"),
            id="character_reference",
        ),
        pytest.param(
            _STOCK_DOCUMENT_TYPE
            + _bus_config("<servicedir>/opt/b&nosuch;us</servicedir>"),
            id="entity_the_bus_skips",
        ),
        pytest.param(
            '<!DOCTYPE busconfig [<!ENTITY bus "/opt/bus">]>\n'
            + _bus_config("<servicedir>&bus;</servicedir>"),
            id="entity_of_the_file",
        ),
        pytest.param(
            _ADDS_OPT_BUS.encode("utf-16-le").decode("ascii"),
            id="utf_16",
        ),
    ],
)
def test_other_spelling_of_xml_is_recorded_as_unread(
    tmp_path: Path, configuration: str
) -> None:
    """A bus reads these spellings of a directory, and the scan records the file."""
    context = linux_context(
        tmp_path, {_SESSION_LOCAL: configuration, **_AGENT_IN_OPT_BUS}
    )

    assert DbusService(context).run() == []
    (failure,) = ledger.failures()
    assert (failure.check_id, failure.artifact) == (
        "dbus_service",
        "/etc/dbus-1/session-local.conf",
    )
    assert "takes as written" in failure.error


def test_comment_mark_inside_a_document_type_literal_reads_plainly(
    tmp_path: Path,
) -> None:
    """A system literal holds any text, so a comment mark there opens no comment."""
    configuration = '<!DOCTYPE busconfig SYSTEM "a>b <!--">\n' + _ADDS_OPT_BUS
    context = linux_context(
        tmp_path, {_SESSION_LOCAL: configuration, **_AGENT_IN_OPT_BUS}
    )

    values = [finding.value for finding in DbusService(context).run()]

    assert values == ["/opt/agent"]
    assert ledger.failures() == ()


@pytest.mark.parametrize(
    "configuration",
    [
        pytest.param(
            '<?xml-x a="<!--"?>\n' + _ADDS_OPT_BUS + "<?x -->?>\n",
            id="instruction_named_after_xml",
        ),
        pytest.param(
            '<!DOCTYPE busconfig SYSTEM "<!--">\n' + _ADDS_OPT_BUS + '<?x -->"?>\n',
            id="document_type_literal",
        ),
        pytest.param(
            "<!DOCTYPE busconfig [<!ENTITY a \"x\"> <!ENTITY b '<!--'>]>\n"
            + _ADDS_OPT_BUS
            + "<!-- tail -->\n",
            id="entity_value",
        ),
        pytest.param(
            _bus_config(
                "<servicedir>/opt/b<![CDATA[<!--]]></servicedir>",
                "<servicedir>/opt/bus</servicedir>",
            )
            + "<!-- tail -->\n",
            id="cdata_section",
        ),
    ],
)
def test_comment_mark_inside_markup_opens_no_comment(
    tmp_path: Path, configuration: str
) -> None:
    """A comment mark in an instruction, a literal or CDATA hides no later element."""
    context = linux_context(
        tmp_path, {_SESSION_LOCAL: configuration, **_AGENT_IN_OPT_BUS}
    )

    values = [finding.value for finding in DbusService(context).run()]

    assert values == ["/opt/agent"]
    (failure,) = ledger.failures()
    assert (failure.check_id, failure.artifact) == (
        "dbus_service",
        "/etc/dbus-1/session-local.conf",
    )
    assert "takes as written" in failure.error


@pytest.mark.parametrize(
    ("path", "configuration"),
    [
        pytest.param(
            "etc/dbus-1/session.d/c1.conf",
            "<!DOCTYPE busconfig [<!-- <servicedir>/opt/hidden</servicedir> "
            "<include>/opt/extra.conf</include> -->]>\n"
            "<busconfig>\n  <servicedir>/opt/live</servicedir>\n</busconfig>\n",
            id="document_type",
        ),
        pytest.param(
            _SESSION_LOCAL,
            "<busconfig>\n  <servicedir>/opt/live</servicedir>\n"
            "  <?note <!-- <servicedir>/opt/hidden</servicedir> --> ?>\n</busconfig>\n",
            id="processing_instruction",
        ),
    ],
)
def test_element_inside_a_document_type_or_an_instruction_is_left_unread(
    tmp_path: Path, path: str, configuration: str
) -> None:
    """A bus reads no element inside an instruction or inside a document type."""
    context = linux_context(
        tmp_path,
        {
            path: configuration,
            "opt/extra.conf": _bus_config("<servicedir>/opt/included</servicedir>"),
            "opt/hidden/org.example.Hidden.service": _service("Exec=/opt/hidden"),
            "opt/included/org.example.Included.service": _service("Exec=/opt/included"),
            "opt/live/org.example.Live.service": _service("Exec=/opt/live"),
        },
    )

    values = [finding.value for finding in DbusService(context).run()]

    assert values == ["/opt/live"]
    (failure,) = ledger.failures()
    assert (failure.check_id, failure.artifact) == ("dbus_service", f"/{path}")
    assert "takes as written" in failure.error


def test_configuration_padded_past_the_size_limit_is_recorded_as_lost(
    tmp_path: Path,
) -> None:
    """An oversized configuration file adds no directory and is named in the ledger."""
    padded = _ADDS_OPT_BUS + " " * (1 << 20)
    context = linux_context(tmp_path, {_SESSION_LOCAL: padded, **_AGENT_IN_OPT_BUS})

    assert DbusService(context).run() == []
    (failure,) = ledger.failures()
    assert (failure.check_id, failure.artifact) == (
        "dbus_service",
        "/etc/dbus-1/session-local.conf",
    )
    assert "exceeds 1048576 bytes" in failure.error


def test_include_below_the_selinux_policy_root_is_followed(tmp_path: Path) -> None:
    """An include marked for the SELinux root is looked up below the policy in use."""
    marked = '<include if_selinux_enabled="yes" selinux_root_relative="yes">'
    context = linux_context(
        tmp_path,
        {
            "usr/share/dbus-1/session.conf": _bus_config(
                f"{marked}local/marked.conf</include>",
                '<include selinux_root_relative="no">local/plain.conf</include>',
            ),
            "etc/selinux/config": "SELINUX=enforcing\nSELINUXTYPE=targeted\n",
            "etc/selinux/targeted/local/marked.conf": _ADDS_OPT_BUS,
            "etc/selinux/targeted/local/plain.conf": _ADDS_OPT_DECOY,
            "etc/selinux/mls/local/marked.conf": _ADDS_OPT_DECOY,
            "usr/share/dbus-1/local/marked.conf": _ADDS_OPT_DECOY,
            **_AGENT_IN_OPT_BUS,
            **_DECOY_IN_OPT_DECOY,
        },
    )

    values = [finding.value for finding in DbusService(context).run()]

    assert values == ["/opt/agent"]


@pytest.mark.parametrize(
    ("configuration", "policy"),
    [
        pytest.param("SELINUXTYPE=mls\n", "mls", id="named"),
        pytest.param("SELINUXTYPE=mls\nSELINUXTYPE=strict\n", "strict", id="last_line"),
        pytest.param(" \tselinuxtype=mls \t\r\n", "mls", id="blanks_and_lower_case"),
        pytest.param("SELINUXTYPE= \tmls\n", "mls", id="blanks_after_the_equals_sign"),
        pytest.param("SELINUXTYPE=mls\0strict\n", "mls", id="zero_byte"),
        pytest.param("#SELINUXTYPE=mls\nSELINUX=enforcing\n", "targeted", id="comment"),
        pytest.param("SELINUXTYPE = mls\n", "default", id="blank_before_the_equals"),
    ],
)
def test_selinux_contexts_file_of_the_policy_in_use_is_read(
    tmp_path: Path, configuration: str, policy: str
) -> None:
    """The contexts file counts below the last policy type named, or a stock one."""
    context = linux_context(
        tmp_path,
        {
            "etc/selinux/config": configuration,
            f"etc/selinux/{policy}/contexts/dbus_contexts": _ADDS_OPT_BUS,
            "etc/selinux/other/contexts/dbus_contexts": _ADDS_OPT_DECOY,
            **_AGENT_IN_OPT_BUS,
            **_DECOY_IN_OPT_DECOY,
        },
    )

    findings = DbusService(context).run()

    assert [(f.value, f.description) for f in findings] == [
        ("/opt/agent", _DESCRIPTION + _SKIPPED_BY_LAUNCH_HELPER_NOTE),
        ("/opt/agent", _DESCRIPTION),
    ]


def test_control_character_alone_stays_the_policy_type(tmp_path: Path) -> None:
    """libselinux keeps the first character of a type, so a lone control is the type."""
    context = linux_context(
        tmp_path,
        {
            "etc/selinux/config": "SELINUXTYPE=\x01\n",
            "etc/selinux/contexts/dbus_contexts": _ADDS_OPT_BUS,
            **_AGENT_IN_OPT_BUS,
        },
    )

    assert DbusService(context).run() == []


@pytest.mark.skipif(
    sys.platform == "darwin", reason="a macOS volume refuses a name that is not UTF-8"
)
def test_policy_type_holding_a_raw_byte_names_the_folder_of_that_byte(
    tmp_path: Path,
) -> None:
    """A policy type byte outside UTF-8 names the folder the tree lists for it."""
    root = make_tree(
        tmp_path / "image",
        {
            "etc/passwd": ACCOUNTS,
            "usr/share/dbus-1/session.conf": _INCLUDES_BELOW_THE_POLICY_ROOT,
            f"etc/selinux/{_NAME_OF_THE_RAW_BYTE_FF}/a.conf": _ADDS_OPT_BUS,
            **_AGENT_IN_OPT_BUS,
        },
    )
    (root / "etc/selinux/config").write_bytes(b"SELINUXTYPE=\xff\n")
    context = build_context(root, hostname="LAB")

    values = [finding.value for finding in DbusService(context).run()]

    assert values == ["/opt/agent"]
    assert ledger.failures() == ()


def test_selinux_configuration_past_the_size_limit_is_recorded_as_lost(
    tmp_path: Path,
) -> None:
    """An oversized SELinux configuration is recorded, and the stock types count."""
    context = linux_context(
        tmp_path,
        {
            "etc/selinux/config": "SELINUXTYPE=mls\n" + "#" * (1 << 20),
            "etc/selinux/targeted/contexts/dbus_contexts": _ADDS_OPT_BUS,
            "etc/selinux/mls/contexts/dbus_contexts": _ADDS_OPT_DECOY,
            **_AGENT_IN_OPT_BUS,
            **_DECOY_IN_OPT_DECOY,
        },
    )

    values = [finding.value for finding in DbusService(context).run()]

    assert values == ["/opt/agent", "/opt/agent"]
    (failure,) = ledger.failures()
    assert (failure.check_id, failure.artifact) == (
        "dbus_service",
        "/etc/selinux/config",
    )
    assert "exceeds 1048576 bytes" in failure.error


def test_stock_file_linked_to_another_is_read_once(tmp_path: Path) -> None:
    """A stock file that links to another stock file is read under one path alone."""
    main = "/usr/share/dbus-1/session.conf"
    context = linked_context(
        tmp_path,
        {main[1:]: _bus_config("<servicedir>/opt/b<![CDATA[u]]>s</servicedir>")},
        {"/etc/dbus-1/session.conf": main},
    )

    DbusService(context).run()

    assert [failure.artifact for failure in ledger.failures()] == [main]


def test_configuration_files_including_each_other_are_read_once(
    tmp_path: Path,
) -> None:
    """Two files that include each other are each opened once."""
    context = linux_context(
        tmp_path,
        {
            _SESSION_LOCAL: _bus_config("<include>/opt/first.conf</include>"),
            "opt/first.conf": _bus_config("<include>second.conf</include>"),
            "opt/second.conf": _bus_config(
                "<include>/opt/./first.conf</include>",
                "<servicedir>/opt/bus</servicedir>",
            ),
            **_AGENT_IN_OPT_BUS,
        },
    )

    values = [finding.value for finding in DbusService(context).run()]

    assert values == ["/opt/agent"]
    assert ledger.failures() == ()


def test_includes_past_the_depth_limit_are_recorded_as_lost(tmp_path: Path) -> None:
    """An include chain is followed sixteen levels deep, and the cut is recorded."""
    files = {
        f"opt/chain/{level}.conf": _bus_config(
            f"<servicedir>/opt/bus-{level}</servicedir>",
            f"<include>{level + 1}.conf</include>",
        )
        for level in range(1, 18)
    }
    files[_SESSION_LOCAL] = _bus_config("<include>/opt/chain/1.conf</include>")
    files["opt/bus-16/org.example.Deep.service"] = _service("Exec=/opt/deep")
    files["opt/bus-17/org.example.Deeper.service"] = _service("Exec=/opt/deeper")
    context = linux_context(tmp_path, files)

    values = [finding.value for finding in DbusService(context).run()]

    assert values == ["/opt/deep"]
    (failure,) = ledger.failures()
    assert (failure.check_id, failure.artifact) == (
        "dbus_service",
        "/opt/chain/16.conf",
    )
    assert "left unread" in failure.error


def test_configuration_files_past_the_cap_are_recorded_as_lost(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The files followed for one bus are capped, and what the cap cuts is recorded."""
    monkeypatch.setattr(
        dbus_services, "_MAX_CONFIGURATION_FILES", _STOCK_PLACES_PER_BUS + 3
    )
    files = {
        f"etc/dbus-1/session.d/{name}.conf": _bus_config(
            f"<servicedir>/opt/bus-{name}</servicedir>"
        )
        for name in "abcde"
    }
    files.update(_agents("abcde"))
    context = linux_context(tmp_path, files)

    values = [finding.value for finding in DbusService(context).run()]

    assert values == ["/opt/a", "/opt/b", "/opt/c"]
    (failure,) = ledger.failures()
    assert (failure.check_id, failure.artifact) == (
        "dbus_service",
        "/etc/dbus-1/session.d",
    )


def test_service_directories_past_the_cap_are_recorded_as_lost(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The directories one bus adds are capped, and the file naming more is recorded."""
    monkeypatch.setattr(dbus_services, "_MAX_SERVICE_DIRECTORIES", 2)
    files = _agents("abc")
    files[_SESSION_LOCAL] = _bus_config(*_bus_directories("abc"))
    context = linux_context(tmp_path, files)

    values = [finding.value for finding in DbusService(context).run()]

    assert values == ["/opt/a", "/opt/b"]
    (failure,) = ledger.failures()
    assert (failure.check_id, failure.artifact) == (
        "dbus_service",
        "/etc/dbus-1/session-local.conf",
    )


def test_directory_named_by_two_paths_counts_once(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Two paths of one directory take one place under the cap on directories."""
    monkeypatch.setattr(dbus_services, "_MAX_SERVICE_DIRECTORIES", 2)
    files = _agents("ab")
    files[_SESSION_LOCAL] = _bus_config(
        "<servicedir>/opt/bus-a</servicedir>",
        "<servicedir>/opt/bus-a/../bus-a</servicedir>",
        "<servicedir>/opt/bus-b</servicedir>",
    )
    context = linux_context(tmp_path, files)

    values = [finding.value for finding in DbusService(context).run()]

    assert values == ["/opt/a", "/opt/b"]
    assert ledger.failures() == ()


def test_repeated_include_counts_once_against_the_cap(tmp_path: Path) -> None:
    """A file many include elements name counts once, so a later include is read."""
    context = linux_context(
        tmp_path,
        {
            _SESSION_LOCAL: _bus_config(
                *["<include>/opt/one.conf</include>"] * 1100,
                "<include>/opt/two.conf</include>",
            ),
            **_TWO_INCLUDED_FILES,
        },
    )

    values = [finding.value for finding in DbusService(context).run()]

    assert values == ["/opt/one", "/opt/two"]
    assert ledger.failures() == ()


def test_file_included_by_two_paths_counts_once(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A file two paths reach takes one place under the cap on configuration files."""
    monkeypatch.setattr(
        dbus_services, "_MAX_CONFIGURATION_FILES", _STOCK_PLACES_PER_BUS + 2
    )
    context = linux_context(
        tmp_path,
        {
            _SESSION_LOCAL: _bus_config(
                "<include>/opt/one.conf</include>",
                "<include>/opt/bus-one/../one.conf</include>",
                "<include>/opt/two.conf</include>",
            ),
            **_TWO_INCLUDED_FILES,
        },
    )

    values = [finding.value for finding in DbusService(context).run()]

    assert values == ["/opt/one", "/opt/two"]
    assert ledger.failures() == ()


@pytest.mark.parametrize(
    ("cap", "limit", "cause"),
    [
        pytest.param("_MAX_PATHS_PER_BUS", 2, "4096 paths", id="path_cap"),
        pytest.param(
            "_MAX_PARTS_PER_BUS",
            _PARTS_OF_TWO_BUS_DIRECTORIES,
            "path parts walked for its bus",
            id="part_budget",
        ),
    ],
)
def test_named_paths_past_a_cap_of_their_bus_are_recorded_as_lost(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, cap: str, limit: int, cause: str
) -> None:
    """The paths of a bus and their parts are capped, a repeated path counting once."""
    monkeypatch.setattr(dbus_services, cap, limit)
    files = _agents("abc")
    files[_SESSION_LOCAL] = _bus_config(*_bus_directories("aabc"))
    context = linux_context(tmp_path, files)

    values = [finding.value for finding in DbusService(context).run()]

    assert values == ["/opt/a", "/opt/b"]
    (failure,) = ledger.failures()
    assert (failure.check_id, failure.artifact) == (
        "dbus_service",
        "/etc/dbus-1/session-local.conf",
    )
    assert cause in failure.error


def test_each_bus_walks_its_paths_within_a_part_budget_of_its_own(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The system bus and the session bus each have the whole part budget."""
    monkeypatch.setattr(
        dbus_services, "_MAX_PARTS_PER_BUS", _PARTS_OF_TWO_BUS_DIRECTORIES
    )
    configuration = _bus_config(*_bus_directories("ab"))
    files = _agents("ab")
    context = linux_context(
        tmp_path, {_SYSTEM_LOCAL: configuration, _SESSION_LOCAL: configuration, **files}
    )

    findings = DbusService(context).run()

    assert [(f.value, f.description) for f in findings] == [
        ("/opt/a", _DESCRIPTION + _SKIPPED_BY_LAUNCH_HELPER_NOTE),
        ("/opt/b", _DESCRIPTION + _SKIPPED_BY_LAUNCH_HELPER_NOTE),
        ("/opt/a", _DESCRIPTION),
        ("/opt/b", _DESCRIPTION),
    ]
    assert ledger.failures() == ()


def test_path_refused_before_its_walk_leaves_the_part_budget_whole(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A path of more parts than a walk may pass takes nothing from the part budget."""
    monkeypatch.setattr(
        dbus_services, "_MAX_PARTS_PER_BUS", _PARTS_OF_TWO_BUS_DIRECTORIES
    )
    files = _agents("ab")
    files[_SESSION_LOCAL] = _bus_config(
        f"<servicedir>/opt{'/d' * 32}</servicedir>", *_bus_directories("ab")
    )
    context = linux_context(tmp_path, files)

    values = [finding.value for finding in DbusService(context).run()]

    assert values == ["/opt/a", "/opt/b"]
    (failure,) = ledger.failures()
    assert (failure.check_id, failure.artifact) == (
        "dbus_service",
        "/etc/dbus-1/session-local.conf",
    )


def test_path_past_the_part_limit_is_recorded_as_lost(tmp_path: Path) -> None:
    """A named path of more parts than the scan follows is left unread and recorded."""
    within = "opt/a" + "/b" * 30
    beyond = "opt/c" + "/b" * 31
    context = linux_context(
        tmp_path,
        {
            _SESSION_LOCAL: _bus_config(
                f"<servicedir>/{within}</servicedir>",
                f"<servicedir>/{beyond}</servicedir>",
            ),
            f"{within}/org.example.Within.service": _service("Exec=/opt/within"),
            f"{beyond}/org.example.Beyond.service": _service("Exec=/opt/beyond"),
        },
    )

    values = [finding.value for finding in DbusService(context).run()]

    assert values == ["/opt/within"]
    (failure,) = ledger.failures()
    assert (failure.check_id, failure.artifact) == (
        "dbus_service",
        "/etc/dbus-1/session-local.conf",
    )
    assert "more than 32 parts" in failure.error


def test_policy_root_past_the_part_limit_is_recorded_as_lost(tmp_path: Path) -> None:
    """A SELinux policy root of more parts than the scan follows is left unread."""
    policy = "a/" * 30 + "x"
    context = linux_context(
        tmp_path,
        {
            "etc/selinux/config": f"SELINUXTYPE={policy}\n",
            f"etc/selinux/{policy}/contexts/dbus_contexts": _ADDS_OPT_BUS,
            **_AGENT_IN_OPT_BUS,
        },
    )

    assert DbusService(context).run() == []
    (failure,) = ledger.failures()
    assert (failure.check_id, failure.artifact) == (
        "dbus_service",
        "/etc/selinux/config",
    )


def test_parts_of_a_link_target_count_toward_the_part_limit(tmp_path: Path) -> None:
    """A path that walks more parts through a link than the scan follows is recorded."""
    context = linked_context(
        tmp_path,
        {
            _SESSION_LOCAL: _bus_config(
                "<servicedir>/opt/near</servicedir>",
                "<servicedir>/opt/far</servicedir>",
            ),
            f"{_DIRECTORY_OF_31_PARTS}/org.example.Deep.service": _service(
                "Exec=/opt/deep"
            ),
            **_AGENT_IN_OPT_BUS,
        },
        {"/opt/near": "bus", "/opt/far": f"/{_DIRECTORY_OF_31_PARTS}"},
    )

    findings = DbusService(context).run()

    assert [(f.path, f.value) for f in findings] == [
        ("/opt/near/org.example.Agent.service", "/opt/agent")
    ]
    (failure,) = ledger.failures()
    assert (failure.check_id, failure.artifact) == (
        "dbus_service",
        "/etc/dbus-1/session-local.conf",
    )
    assert "more than 32 parts with its links followed" in failure.error


def test_stock_folder_past_the_part_limit_is_recorded_as_lost(tmp_path: Path) -> None:
    """A stock folder behind a link of many parts is left unread and recorded."""
    context = linked_context(
        tmp_path,
        {f"{_DIRECTORY_OF_31_PARTS}/a.conf": _ADDS_OPT_BUS, **_AGENT_IN_OPT_BUS},
        {"/etc/dbus-1/session.d": f"/{_DIRECTORY_OF_31_PARTS}"},
    )

    assert DbusService(context).run() == []
    (failure,) = ledger.failures()
    assert (failure.check_id, failure.artifact) == (
        "dbus_service",
        "/etc/dbus-1/session.d",
    )
    assert "more than 32 parts with its links followed" in failure.error


@pytest.mark.parametrize(
    ("files", "rows"),
    [
        pytest.param(
            {
                _SESSION_LOCAL: _bus_config(
                    f"<servicedir>/opt{'/.' * 2043}//bus</servicedir>"
                )
            },
            1,
            id="servicedir_one_byte_short",
        ),
        pytest.param(
            {
                _SESSION_LOCAL: _bus_config(
                    f"<servicedir>/opt{'/.' * 2044}/bus</servicedir>"
                )
            },
            0,
            id="servicedir_of_path_max_bytes",
        ),
        pytest.param(
            {
                _SESSION_LOCAL: _bus_config(
                    f"<servicedir>/opt{'/.' * 1945}/"
                    f"{_NAME_OF_100_TWO_BYTE_LETTERS}</servicedir>"
                ),
                **_AGENT_IN_THE_TWO_BYTE_FOLDER,
            },
            1,
            id="two_byte_servicedir_one_byte_short",
        ),
        pytest.param(
            {
                _SESSION_LOCAL: _bus_config(
                    f"<servicedir>/opt{'/.' * 1946}/"
                    f"{_NAME_OF_100_TWO_BYTE_LETTERS}</servicedir>"
                ),
                **_AGENT_IN_THE_TWO_BYTE_FOLDER,
            },
            0,
            id="two_byte_servicedir_one_byte_past",
        ),
        pytest.param(
            {
                _SESSION_LOCAL: _bus_config(
                    f"<include>/opt{'/.' * 2000}/a.conf</include>"
                ),
                "opt/a.conf": _ADDS_OPT_BUS,
            },
            1,
            id="include_within",
        ),
        pytest.param(
            {
                _SESSION_LOCAL: _bus_config(
                    f"<include>/opt{'/.' * 2100}/a.conf</include>"
                ),
                "opt/a.conf": _ADDS_OPT_BUS,
            },
            0,
            id="include_past",
        ),
        pytest.param(
            {
                "usr/share/dbus-1/session.conf": _INCLUDES_BELOW_THE_POLICY_ROOT,
                "etc/selinux/config": f"SELINUXTYPE={'./' * 2000}x\n",
                "etc/selinux/x/a.conf": _ADDS_OPT_BUS,
            },
            1,
            id="policy_type_within",
        ),
        pytest.param(
            {
                "usr/share/dbus-1/session.conf": _INCLUDES_BELOW_THE_POLICY_ROOT,
                "etc/selinux/config": f"SELINUXTYPE={'./' * 2100}x\n",
                "etc/selinux/x/a.conf": _ADDS_OPT_BUS,
            },
            0,
            id="policy_type_past",
        ),
    ],
)
def test_path_past_the_kernel_limit_names_nothing(
    tmp_path: Path, files: dict[str, str], rows: int
) -> None:
    """A path of PATH_MAX bytes or more adds nothing, and a shorter one is read."""
    context = linux_context(tmp_path, {**files, **_AGENT_IN_OPT_BUS})

    values = [finding.value for finding in DbusService(context).run()]

    assert values == ["/opt/agent"] * rows
    assert ledger.failures() == ()


def test_directory_named_in_another_letter_case_is_left_out(tmp_path: Path) -> None:
    """A spelling the host lacks adds nothing, so one directory gives one row."""
    spellings = ("/Opt/bus", "/OPT/BUS", "/opt/bus", "/opt/Bus")
    context = linux_context(
        tmp_path,
        {
            _SESSION_LOCAL: _bus_config(
                *(f"<servicedir>{name}</servicedir>" for name in spellings)
            ),
            **_AGENT_IN_OPT_BUS,
        },
    )

    findings = DbusService(context).run()

    assert [(f.path, f.value) for f in findings] == [
        ("/opt/bus/org.example.Agent.service", "/opt/agent")
    ]


def test_include_in_another_letter_case_adds_nothing(tmp_path: Path) -> None:
    """An include in a spelling the host lacks is skipped and records nothing."""
    spellings = (
        "/ETC/dbus-1/extra.conf",
        "/etc/DBUS-1/extra.conf",
        "/etc/dbus-1/Extra.conf",
    )
    context = linux_context(
        tmp_path,
        {
            _SESSION_LOCAL: _bus_config(
                *(f"<include>{name}</include>" for name in spellings)
            ),
            "etc/dbus-1/extra.conf": _ADDS_OPT_BUS,
            **_AGENT_IN_OPT_BUS,
        },
    )

    assert DbusService(context).run() == []
    assert ledger.failures() == ()


@pytest.mark.parametrize(
    "files",
    [
        pytest.param(
            {
                _SESSION_LOCAL: _bus_config("<servicedir>/opt/a%3Ab</servicedir>"),
                "opt/a%3Ab/org.example.Agent.service": _service("Exec=/opt/agent"),
            },
            id="servicedir_holding_percent_3a",
        ),
        pytest.param(
            {
                _SESSION_LOCAL: _bus_config("<servicedir>/opt/a%25b</servicedir>"),
                "opt/a%25b/org.example.Agent.service": _service("Exec=/opt/agent"),
            },
            id="servicedir_holding_percent_25",
        ),
        pytest.param(
            {
                _SESSION_LOCAL: _bus_config("<include>/opt/conf%3Ad/a.conf</include>"),
                "opt/conf%3Ad/a.conf": _ADDS_OPT_BUS,
                **_AGENT_IN_OPT_BUS,
            },
            id="include_holding_percent_3a",
        ),
    ],
)
def test_name_holding_a_percent_sequence_is_read_on_a_native_tree(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, files: dict[str, str]
) -> None:
    """A native tree stores a name holding %3A or %25 as the bus spells it."""
    monkeypatch.setattr(posix_filesystem, "on_windows", lambda: False)
    context = linux_context(tmp_path, files)

    values = [finding.value for finding in DbusService(context).run()]

    assert values == ["/opt/agent"]
    assert ledger.failures() == ()


def test_name_a_collector_escaped_counts_under_the_name_it_stands_for(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A collection that stores a:b as a%3Ab holds no directory spelled a%3Ab."""
    monkeypatch.setattr(posix_filesystem, "on_windows", lambda: True)
    context = linux_context(
        tmp_path,
        {
            _SESSION_LOCAL: _bus_config(
                "<servicedir>/opt/a%3Ab</servicedir>",
                "<servicedir>/opt/a:b</servicedir>",
            ),
            "opt/a%3Ab/org.example.Agent.service": _service("Exec=/opt/agent"),
        },
    )

    findings = DbusService(context).run()

    assert [(f.path, f.value) for f in findings] == [
        ("/opt/a:b/org.example.Agent.service", "/opt/agent")
    ]


def test_spelling_a_collector_stores_for_another_name_takes_no_place(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A path the image holds no directory under takes no place under the cap."""
    monkeypatch.setattr(posix_filesystem, "on_windows", lambda: True)
    monkeypatch.setattr(dbus_services, "_MAX_SERVICE_DIRECTORIES", 1)
    context = linux_context(
        tmp_path,
        {
            _SESSION_LOCAL: _bus_config(
                "<servicedir>/opt/a%3Ab</servicedir>",
                "<servicedir>/opt/a:b</servicedir>",
            ),
            "opt/a%3Ab/org.example.Agent.service": _service("Exec=/opt/agent"),
        },
    )

    findings = DbusService(context).run()

    assert [(f.path, f.value) for f in findings] == [
        ("/opt/a:b/org.example.Agent.service", "/opt/agent")
    ]
    assert ledger.failures() == ()


def test_servicedir_naming_a_fifo_takes_no_place_under_the_cap(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A FIFO the bodyfile records takes no place under the cap on directories."""
    monkeypatch.setattr(dbus_services, "_MAX_SERVICE_DIRECTORIES", 1)
    context = _recorded_context(
        tmp_path,
        {
            _SESSION_LOCAL: _bus_config(
                "<servicedir>/run/bus</servicedir>",
                "<servicedir>/opt/bus</servicedir>",
            ),
            **_AGENT_IN_OPT_BUS,
        },
        [body_line("/run", "drwxr-xr-x"), body_line("/run/bus", "prw-r--r--")],
    )

    values = [finding.value for finding in DbusService(context).run()]

    assert values == ["/opt/agent"]
    assert ledger.failures() == ()


def test_servicedir_naming_a_regular_file_takes_no_place_under_the_cap(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A regular file a servicedir names takes no place under the cap on directories."""
    monkeypatch.setattr(dbus_services, "_MAX_SERVICE_DIRECTORIES", 1)
    context = linux_context(
        tmp_path,
        {
            _SESSION_LOCAL: _bus_config(
                "<servicedir>/opt/notes.txt</servicedir>",
                "<servicedir>/opt/bus</servicedir>",
            ),
            "opt/notes.txt": "plain\n",
            **_AGENT_IN_OPT_BUS,
        },
    )

    values = [finding.value for finding in DbusService(context).run()]

    assert values == ["/opt/agent"]
    assert ledger.failures() == ()
