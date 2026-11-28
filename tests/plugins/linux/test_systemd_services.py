"""Tests for the systemd system service check (T1543.002)."""

from __future__ import annotations

from pathlib import Path

import pytest
from pyrsistencesniper.core import ledger
from pyrsistencesniper.core.models import AccessLevel
from pyrsistencesniper.linux.context import LinuxContext
from pyrsistencesniper.plugins.linux.T1543.systemd_services import SystemdSystemService

from .conftest import ACCOUNTS, linux_context
from .trees import linked_context

_LOCAL = "etc/systemd/system"
_VENDOR = "usr/lib/systemd/system"
_DESCRIPTION = SystemdSystemService.definition.description
_PULLED_IN = " This unit is pulled in through {folder}."
_CRON_UNIT = f"{_VENDOR}/cron.service"
_CRON_DROP_IN = f"{_LOCAL}/cron.service.d/x.conf"
_CRON_COMMAND = "/usr/sbin/cron"
_EVIL = "/opt/evil"
_DROP_IN_COMMAND = "/opt/h"
_DROP_IN = f"[Service]\nExecStartPost={_DROP_IN_COMMAND}\n"
_PLANTED = """\
[Unit]
Description=Planted

[Service]
Type=oneshot
ExecStartPre=-/usr/local/bin/agent pre
ExecStart=@/usr/local/bin/agent fake-name run
ExecReload=
Restart=on-failure

[Install]
WantedBy=multi-user.target
"""


def _service(command: str) -> str:
    """Return a service unit running one command."""
    return f"[Service]\nExecStart={command}\n"


_VENDOR_UNIT = _service(_CRON_COMMAND)


def _reads(monkeypatch: pytest.MonkeyPatch, context: LinuxContext) -> list[str]:
    """Record the path of every file read from the tree."""
    paths: list[str] = []
    original = context.filesystem.read_text

    def recording(path: str, *rest: int) -> str:
        """Note the path and answer as the tree does."""
        paths.append(path)
        return original(path, *rest)

    monkeypatch.setattr(context.filesystem, "read_text", recording)
    return paths


def test_every_exec_command_is_a_row_naming_its_setting(tmp_path: Path) -> None:
    """Each command is reported with the file and the Exec setting that holds it."""
    context = linux_context(tmp_path, {f"{_LOCAL}/planted.service": _PLANTED})

    findings = SystemdSystemService(context).run()

    assert [(f.path, f.value) for f in findings] == [
        (f"/{_LOCAL}/planted.service [ExecStartPre]", "/usr/local/bin/agent pre"),
        (f"/{_LOCAL}/planted.service [ExecStart]", "/usr/local/bin/agent run"),
    ]
    assert all(f.access_gained is AccessLevel.ROOT for f in findings)


def test_service_with_a_user_setting_runs_as_that_user(tmp_path: Path) -> None:
    """A unit whose User setting names an account runs with that account's access."""
    unit = "[Service]\nUser=www-data\nExecStart=/usr/sbin/httpd\n"
    context = linux_context(tmp_path, {f"{_VENDOR}/web.service": unit})

    (finding,) = SystemdSystemService(context).run()

    assert finding.access_gained is AccessLevel.USER


def test_empty_user_setting_resets_the_account_to_root(tmp_path: Path) -> None:
    """An empty User setting in a drop-in drops the account the unit file named."""
    context = linux_context(
        tmp_path,
        {
            f"{_VENDOR}/web.service": "[Service]\nUser=www-data\nExecStart=/opt/web\n",
            f"{_LOCAL}/web.service.d/root.conf": "[Service]\nUser=\n",
        },
    )

    (finding,) = SystemdSystemService(context).run()

    assert finding.access_gained is AccessLevel.ROOT


def test_user_zero_by_number_or_by_another_name_is_root(tmp_path: Path) -> None:
    """systemd accepts a numeric user, and any account with user ID 0 is root."""
    context = linux_context(
        tmp_path,
        {
            "etc/passwd": ACCOUNTS + "toor:x:0:0::/root:/bin/sh\n",
            f"{_LOCAL}/a.service": "[Service]\nUser=0\nExecStart=/opt/a\n",
            f"{_LOCAL}/b.service": "[Service]\nUser=toor\nExecStart=/opt/b\n",
            f"{_LOCAL}/c.service": "[Service]\nUser=1000\nExecStart=/opt/c\n",
        },
    )

    findings = SystemdSystemService(context).run()

    assert [(f.value, f.access_gained) for f in findings] == [
        ("/opt/a", AccessLevel.ROOT),
        ("/opt/b", AccessLevel.ROOT),
        ("/opt/c", AccessLevel.USER),
    ]


def test_unit_padded_past_the_size_limit_is_recorded_as_lost(tmp_path: Path) -> None:
    """An oversized unit file costs that file and is named in the ledger."""
    padded = _service("/opt/implant") + "#" * (1 << 20)
    context = linux_context(tmp_path, {f"{_LOCAL}/x.service": padded})

    assert SystemdSystemService(context).run() == []
    (failure,) = ledger.failures()
    assert (failure.check_id, failure.artifact) == (
        "systemd_system_service",
        f"/{_LOCAL}/x.service",
    )


def test_drop_in_command_is_reported_from_the_drop_in(tmp_path: Path) -> None:
    """A planted drop-in on a vendor unit is its own row, at its own path."""
    context = linux_context(
        tmp_path,
        {
            _CRON_UNIT: _VENDOR_UNIT,
            _CRON_DROP_IN: _DROP_IN,
        },
    )

    paths = [finding.path for finding in SystemdSystemService(context).run()]

    assert paths == [
        f"/{_CRON_UNIT} [ExecStart]",
        f"/{_CRON_DROP_IN} [ExecStartPost]",
    ]


def test_masked_unit_is_left_out(tmp_path: Path) -> None:
    """A link to /dev/null in /etc switches the vendor unit of that name off."""
    context = linked_context(
        tmp_path,
        {
            f"{_VENDOR}/off.service": _service("/usr/sbin/off"),
            f"{_VENDOR}/on.service": _service("/usr/sbin/on"),
        },
        {f"/{_LOCAL}/off.service": "/dev/null"},
    )

    values = [finding.value for finding in SystemdSystemService(context).run()]

    assert values == ["/usr/sbin/on"]


def test_empty_exec_setting_resets_the_commands_before_it(tmp_path: Path) -> None:
    """An empty Exec setting drops the earlier commands of its key, in any file."""
    context = linux_context(
        tmp_path,
        {
            _CRON_UNIT: _VENDOR_UNIT + "ExecStartPost=/opt/post\n",
            _CRON_DROP_IN: "[Service]\nExecStart=\nExecStart=/opt/implant\n",
        },
    )

    findings = SystemdSystemService(context).run()

    assert [(f.path, f.value) for f in findings] == [
        (f"/{_CRON_UNIT} [ExecStartPost]", "/opt/post"),
        (f"/{_CRON_DROP_IN} [ExecStart]", "/opt/implant"),
    ]


def test_exec_setting_that_leaves_no_command_adds_no_row(tmp_path: Path) -> None:
    """An Exec value whose @ prefix finds no argv[0] to take runs no command."""
    unit = "[Service]\nExecStartPre=-@/opt/agent\nExecStart=/opt/agent run\n"
    context = linux_context(tmp_path, {f"{_LOCAL}/agent.service": unit})

    findings = SystemdSystemService(context).run()

    assert [(f.path, f.value) for f in findings] == [
        (f"/{_LOCAL}/agent.service [ExecStart]", "/opt/agent run")
    ]


def test_drop_in_start_command_without_a_reset_refuses_the_service(
    tmp_path: Path,
) -> None:
    """systemd refuses a unit with two ExecStart in force unless Type is oneshot."""
    context = linux_context(
        tmp_path,
        {
            _CRON_UNIT: _VENDOR_UNIT,
            _CRON_DROP_IN: _service(_EVIL),
        },
    )

    assert SystemdSystemService(context).run() == []


def test_several_start_commands_of_a_oneshot_service_are_rows(tmp_path: Path) -> None:
    """A oneshot service runs each ExecStart in force; an unknown Type is skipped."""
    context = linux_context(
        tmp_path,
        {
            _CRON_UNIT: "[Service]\nType=oneshot\n" + _VENDOR_UNIT,
            _CRON_DROP_IN: "[Service]\nType=bogus\n" + _service(_EVIL),
        },
    )

    findings = SystemdSystemService(context).run()

    assert [(f.path, f.value) for f in findings] == [
        (f"/{_CRON_UNIT} [ExecStart]", _CRON_COMMAND),
        (f"/{_CRON_DROP_IN} [ExecStart]", _EVIL),
    ]


def test_template_drop_in_extends_an_instance_with_its_own_unit_file(
    tmp_path: Path,
) -> None:
    """The drop-ins of a template apply to each instance, whatever file it loads."""
    context = linux_context(
        tmp_path,
        {
            f"{_LOCAL}/getty@tty2.service": _service("/sbin/own"),
            f"{_LOCAL}/getty@.service.d/x.conf": (
                f"[Service]\nUser=alice\nExecStart=\nExecStart={_EVIL}\n"
            ),
        },
    )

    findings = SystemdSystemService(context).run()

    assert [(f.path, f.value, f.access_gained) for f in findings] == [
        (
            f"/{_LOCAL}/getty@.service.d/x.conf [ExecStart]",
            _EVIL,
            AccessLevel.USER,
        ),
        (
            f"/{_LOCAL}/getty@.service.d/x.conf [ExecStart]",
            _EVIL,
            AccessLevel.USER,
        ),
    ]


def test_unit_file_with_a_section_header_systemd_refuses_yields_no_row(
    tmp_path: Path,
) -> None:
    """systemd loads no unit whose unit file holds a section header it refuses."""
    unit = '[Service]\nExecStart=/opt/a\n[Bad"]\n'
    context = linux_context(
        tmp_path,
        {
            f"{_LOCAL}/a.service": unit,
            f"{_LOCAL}/a.service.d/x.conf": _DROP_IN,
            f"{_LOCAL}/b.service.d/x.conf": unit,
        },
    )

    findings = SystemdSystemService(context).run()

    assert [(f.path, f.value) for f in findings] == [
        (f"/{_LOCAL}/b.service.d/x.conf [ExecStart]", "/opt/a")
    ]


def test_description_states_the_settings_in_force(tmp_path: Path) -> None:
    """The row says that the Exec setting in force is what systemd runs."""
    context = linux_context(tmp_path, {f"{_LOCAL}/x.service": _service("/opt/x")})

    (finding,) = SystemdSystemService(context).run()

    assert finding.description == (
        "Each Exec setting in force of a system service unit, or of a drop-in "
        "file that extends one, is a command systemd runs for that service."
    )


def test_enablement_is_stated_when_links_were_kept(tmp_path: Path) -> None:
    """The description names the dependency folder whose link pulls the unit in."""
    context = linked_context(
        tmp_path,
        {
            f"{_LOCAL}/on.service": _service("/opt/on"),
            f"{_LOCAL}/suspend.service": _service("/opt/suspend"),
            f"{_LOCAL}/off.service": _service("/opt/off"),
        },
        {
            f"/{_LOCAL}/multi-user.target.wants/on.service": f"/{_LOCAL}/on.service",
            f"/{_LOCAL}/sleep.target.wants/suspend.service": (
                f"/{_LOCAL}/suspend.service"
            ),
        },
    )

    described = {f.value: f.description for f in SystemdSystemService(context).run()}

    assert described == {
        "/opt/on": _DESCRIPTION + _PULLED_IN.format(folder="multi-user.target.wants"),
        "/opt/suspend": _DESCRIPTION + _PULLED_IN.format(folder="sleep.target.wants"),
        "/opt/off": _DESCRIPTION
        + " No .wants link pulls this unit in; something else must start it.",
    }


def test_template_pulled_in_through_an_instance_link_is_stated_as_pulled_in(
    tmp_path: Path,
) -> None:
    """A link naming an instance pulls in the template file that instance loads."""
    context = linked_context(
        tmp_path,
        {f"{_VENDOR}/getty@.service": _service("/sbin/agetty %I")},
        {
            f"/{_LOCAL}/getty.target.wants/getty@tty1.service": (
                f"/{_VENDOR}/getty@.service"
            )
        },
    )

    (finding,) = SystemdSystemService(context).run()

    pulled_in = _PULLED_IN.format(folder="getty.target.wants")
    assert finding.description == _DESCRIPTION + pulled_in


def test_unit_pulled_in_under_an_alias_is_stated_as_pulled_in(tmp_path: Path) -> None:
    """A dependency link named after an alias pulls in the unit the alias stands for."""
    context = linked_context(
        tmp_path,
        {f"{_VENDOR}/ssh.service": _service("/usr/sbin/sshd -D")},
        {
            f"/{_LOCAL}/sshd.service": f"/{_VENDOR}/ssh.service",
            f"/{_LOCAL}/multi-user.target.wants/sshd.service": (
                f"/{_VENDOR}/ssh.service"
            ),
        },
    )

    (finding,) = SystemdSystemService(context).run()

    pulled_in = _PULLED_IN.format(folder="multi-user.target.wants")
    assert finding.description == _DESCRIPTION + pulled_in


def test_enablement_is_left_unsaid_when_links_were_lost(tmp_path: Path) -> None:
    """A tree without links leaves a unit's enablement unstated."""
    context = linux_context(tmp_path, {f"{_LOCAL}/x.service": _service("/opt/x")})

    (finding,) = SystemdSystemService(context).run()

    assert finding.description == _DESCRIPTION


def test_service_without_a_start_or_stop_command_is_refused(tmp_path: Path) -> None:
    """systemd refuses a service holding no ExecStart, ExecStop or SuccessAction."""
    unit = f"[Service]\nExecStartPre={_EVIL}\n"
    context = linux_context(tmp_path, {f"{_LOCAL}/pre.service": unit})

    assert SystemdSystemService(context).run() == []


def test_drop_in_that_resets_the_start_command_and_adds_a_post_one_is_refused(
    tmp_path: Path,
) -> None:
    """A reset of ExecStart leaves the unit without one, so systemd refuses it."""
    drop_in = f"[Service]\nExecStart=\nExecStartPost={_EVIL}\n"
    context = linux_context(
        tmp_path, {_CRON_UNIT: _VENDOR_UNIT, _CRON_DROP_IN: drop_in}
    )

    assert SystemdSystemService(context).run() == []


@pytest.mark.parametrize(
    ("settings", "is_loaded"),
    [
        pytest.param("", False, id="no_remain_after_exit"),
        pytest.param("RemainAfterExit=yes\n", True, id="remain_after_exit"),
        pytest.param("RemainAfterExit=YES\n", True, id="letter_case"),
        pytest.param("RemainAfterExit=yes\nRemainAfterExit=maybe\n", True, id="bad"),
        pytest.param("RemainAfterExit=yes\nRemainAfterExit=no\n", False, id="last"),
        pytest.param("Type=simple\nRemainAfterExit=yes\n", False, id="simple"),
        pytest.param("Type=oneshot\nRemainAfterExit=yes\n", True, id="oneshot"),
    ],
)
def test_stop_command_alone_loads_with_remain_after_exit_in_a_oneshot(
    tmp_path: Path, settings: str, is_loaded: bool
) -> None:
    """A unit with ExecStop alone loads as oneshot with RemainAfterExit=yes."""
    unit = f"[Service]\n{settings}ExecStop={_EVIL}\n"
    context = linux_context(tmp_path, {f"{_LOCAL}/stop.service": unit})

    values = [finding.value for finding in SystemdSystemService(context).run()]

    assert values == ([_EVIL] if is_loaded else [])


@pytest.mark.parametrize(
    ("actions", "is_loaded"),
    [
        pytest.param("SuccessAction=reboot\n", True, id="reboot"),
        pytest.param("SuccessAction=exit\n", True, id="exit"),
        pytest.param("SuccessAction=EXIT\n", False, id="letter_case"),
        pytest.param("SuccessAction=exit\nSuccessAction=\n", True, id="empty"),
        pytest.param("SuccessAction=exit\nSuccessAction=none\n", False, id="none"),
    ],
)
def test_success_action_lets_a_service_without_a_start_command_load(
    tmp_path: Path, actions: str, is_loaded: bool
) -> None:
    """A SuccessAction other than none in [Unit] stands in for ExecStart."""
    unit = f"[Unit]\n{actions}[Service]\nExecStartPre={_EVIL}\n"
    context = linux_context(tmp_path, {f"{_LOCAL}/act.service": unit})

    values = [finding.value for finding in SystemdSystemService(context).run()]

    assert values == ([_EVIL] if is_loaded else [])


@pytest.mark.parametrize(
    ("settings", "is_loaded"),
    [
        pytest.param("Type=oneshot\nRestart=always\n", False, id="always"),
        pytest.param("Type=oneshot\nRestart=on-success\n", False, id="on_success"),
        pytest.param("Type=oneshot\nRestart=on-failure\n", True, id="on_failure"),
        pytest.param("Type=oneshot\nRestart=always\nRestart=no\n", True, id="last"),
        pytest.param("Type=oneshot\nRestart=always\nRestart=x\n", False, id="bad"),
        pytest.param("Type=oneshot\nRestart=always\nRestart=\n", False, id="empty"),
        pytest.param("Type=oneshot\nRestart=Always\n", True, id="letter_case"),
        pytest.param("Restart=always\n", True, id="implied_simple"),
        pytest.param("Type=oneshot\nExitType=cgroup\n", False, id="cgroup"),
        pytest.param("Type=oneshot\nExitType=cgroup\nExitType=main\n", True, id="main"),
        pytest.param("Type=oneshot\nExitType=cgroup\nExitType=\n", False, id="kept"),
        pytest.param("Type=simple\nExitType=cgroup\n", True, id="simple_cgroup"),
    ],
)
def test_oneshot_that_restarts_on_success_or_exits_by_cgroup_yields_no_row(
    tmp_path: Path, settings: str, is_loaded: bool
) -> None:
    """systemd refuses a oneshot that restarts on success or exits by cgroup."""
    unit = f"[Service]\n{settings}ExecStart={_EVIL}\n"
    context = linux_context(tmp_path, {f"{_LOCAL}/once.service": unit})

    values = [finding.value for finding in SystemdSystemService(context).run()]

    assert values == ([_EVIL] if is_loaded else [])


@pytest.mark.parametrize(
    "settings",
    [
        pytest.param("Restart=always\n", id="restart"),
        pytest.param("ExitType=cgroup\n", id="exit_type"),
    ],
)
def test_stop_only_unit_counts_as_a_oneshot_for_restart_and_exit_type(
    tmp_path: Path, settings: str
) -> None:
    """A unit without Type or ExecStart is a oneshot and meets the oneshot rules."""
    unit = f"[Service]\nRemainAfterExit=yes\n{settings}ExecStop={_EVIL}\n"
    context = linux_context(tmp_path, {f"{_LOCAL}/stop.service": unit})

    assert SystemdSystemService(context).run() == []


def test_drop_in_restart_setting_refuses_the_oneshot_it_extends(
    tmp_path: Path,
) -> None:
    """A Restart=always in a drop-in counts against the Type its unit file sets."""
    context = linux_context(
        tmp_path,
        {
            _CRON_UNIT: "[Service]\nType=oneshot\n" + _VENDOR_UNIT,
            _CRON_DROP_IN: "[Service]\nRestart=always\n",
        },
    )

    assert SystemdSystemService(context).run() == []


@pytest.mark.parametrize(
    ("settings", "is_loaded"),
    [
        pytest.param("", False, id="no_bus_name"),
        pytest.param("BusName=org.x.y\n", True, id="bus_name"),
        pytest.param("BusName=org.x.y\nBusName=\n", True, id="empty_ignored"),
        pytest.param("BusName=org._x-9.-y\n", True, id="underscore_and_dash"),
        pytest.param("BusName=:1.5x\n", True, id="unique"),
        pytest.param("BusName=org.x.%N\n", True, id="specifier"),
        pytest.param(f"BusName=a.{'b' * 253}\n", True, id="longest"),
        pytest.param(f"BusName=a.{'b' * 254}\n", False, id="too_long"),
        pytest.param("BusName=orgx\n", False, id="one_element"),
        pytest.param("BusName=:15\n", False, id="unique_one_element"),
        pytest.param("BusName=org.1x\n", False, id="leading_digit"),
        pytest.param("BusName=org.x.\n", False, id="trailing_dot"),
        pytest.param("BusName=org..x\n", False, id="empty_element"),
        pytest.param('BusName="org.x"\n', False, id="quoted"),
        pytest.param("BusName=org.\xe9x\n", False, id="unicode_letter"),
    ],
)
def test_dbus_service_loads_with_a_bus_name_systemd_accepts(
    tmp_path: Path, settings: str, is_loaded: bool
) -> None:
    """systemd refuses Type=dbus without a valid BusName and ignores an invalid one."""
    unit = f"[Service]\nType=dbus\n{settings}ExecStart={_EVIL}\n"
    context = linux_context(tmp_path, {f"{_LOCAL}/bus.service": unit})

    values = [finding.value for finding in SystemdSystemService(context).run()]

    assert values == ([_EVIL] if is_loaded else [])


@pytest.mark.parametrize(
    ("settings", "is_loaded"),
    [
        pytest.param("BusName=org.x.y\n", False, id="bus_name"),
        pytest.param("BusName=orgx\n", True, id="invalid_bus_name"),
        pytest.param("", True, id="no_bus_name"),
        pytest.param("BusName=org.x.y\nType=oneshot\n", True, id="stated_oneshot"),
    ],
)
def test_bus_name_without_a_type_makes_a_stop_only_unit_dbus_and_refused(
    tmp_path: Path, settings: str, is_loaded: bool
) -> None:
    """A BusName with no Type makes the type dbus, which systemd needs ExecStart for."""
    unit = f"[Service]\n{settings}RemainAfterExit=yes\nExecStop={_EVIL}\n"
    context = linux_context(tmp_path, {f"{_LOCAL}/bus.service": unit})

    values = [finding.value for finding in SystemdSystemService(context).run()]

    assert values == ([_EVIL] if is_loaded else [])


@pytest.mark.parametrize(
    ("settings", "is_loaded"),
    [
        pytest.param("PAMName=login\nKillMode=process\n", False, id="process"),
        pytest.param("PAMName=login\nKillMode=none\n", False, id="none"),
        pytest.param("PAMName=login\nKillMode=mixed\n", True, id="mixed"),
        pytest.param("PAMName=login\n", True, id="default"),
        pytest.param("PAMName=login\nPAMName=\nKillMode=process\n", True, id="reset"),
        pytest.param(
            "PAMName=login\nKillMode=process\nKillMode=x\n", False, id="bad_kill_mode"
        ),
        pytest.param(
            "PAMName=login\nKillMode=process\nKillMode=\n", True, id="kill_mode_reset"
        ),
        pytest.param("PAMName=login\nKillMode=Process\n", True, id="letter_case"),
        pytest.param("KillMode=process\n", True, id="no_pam"),
    ],
)
def test_pam_service_loads_with_a_kill_mode_of_control_group_or_mixed(
    tmp_path: Path, settings: str, is_loaded: bool
) -> None:
    """systemd refuses a PAMName beside a KillMode of process or none."""
    unit = f"[Service]\n{settings}ExecStart={_EVIL}\n"
    context = linux_context(tmp_path, {f"{_LOCAL}/pam.service": unit})

    values = [finding.value for finding in SystemdSystemService(context).run()]

    assert values == ([_EVIL] if is_loaded else [])


def test_drop_in_kill_mode_refuses_the_pam_service_it_extends(tmp_path: Path) -> None:
    """A KillMode=process in a drop-in counts against the PAMName of its unit file."""
    context = linux_context(
        tmp_path,
        {
            _CRON_UNIT: "[Service]\nPAMName=cron\n" + _VENDOR_UNIT,
            _CRON_DROP_IN: "[Service]\nKillMode=process\n",
        },
    )

    assert SystemdSystemService(context).run() == []


def test_unit_file_without_settings_loads_the_commands_of_its_drop_ins(
    tmp_path: Path,
) -> None:
    """A unit file that holds section headers alone is read to its end."""
    context = linux_context(
        tmp_path,
        {
            f"{_LOCAL}/bare.service": "[Service]\n",
            f"{_LOCAL}/bare.service.d/x.conf": _service(_EVIL),
        },
    )

    findings = SystemdSystemService(context).run()

    assert [(f.path, f.value) for f in findings] == [
        (f"/{_LOCAL}/bare.service.d/x.conf [ExecStart]", _EVIL)
    ]


def test_drop_in_file_that_many_linked_folders_reach_is_read_once(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A drop-in file of a folder three units link to is read once in all."""
    shared = f"/{_LOCAL}/shared"
    context = linked_context(
        tmp_path,
        {
            **{f"{_LOCAL}/u{n}.service": _service(f"/opt/u{n}") for n in range(3)},
            f"{_LOCAL}/shared/b.conf": _DROP_IN + "a=b\n" * 100,
        },
        {f"/{_LOCAL}/u{n}.service.d": shared for n in range(3)},
    )
    read = _reads(monkeypatch, context)

    findings = SystemdSystemService(context).run()

    assert [(f.path, f.value) for f in findings] == [
        row
        for n in range(3)
        for row in (
            (f"/{_LOCAL}/u{n}.service [ExecStart]", f"/opt/u{n}"),
            (f"/{_LOCAL}/u{n}.service.d/b.conf [ExecStartPost]", _DROP_IN_COMMAND),
        )
    ]
    assert [path for path in read if path.endswith("b.conf")] == [
        f"/{_LOCAL}/u0.service.d/b.conf"
    ]


def test_drop_in_of_a_unit_whose_file_the_tree_lacks_keeps_its_rows(
    tmp_path: Path,
) -> None:
    """A drop-in for a unit file the tree lacks counts, as that file is unknown."""
    context = linux_context(tmp_path, {_CRON_DROP_IN: _DROP_IN})

    findings = SystemdSystemService(context).run()

    assert [(f.path, f.value) for f in findings] == [
        (f"/{_CRON_DROP_IN} [ExecStartPost]", _DROP_IN_COMMAND)
    ]


def test_drop_in_that_resets_the_stop_command_of_a_stop_only_unit_is_refused(
    tmp_path: Path,
) -> None:
    """An empty ExecStop in a drop-in leaves the unit without a command to run."""
    unit = f"[Service]\nRemainAfterExit=yes\nExecStop={_EVIL}\n"
    context = linux_context(
        tmp_path,
        {_CRON_UNIT: unit, _CRON_DROP_IN: "[Service]\nExecStop=\n"},
    )

    assert SystemdSystemService(context).run() == []


def test_type_drop_in_extends_every_service(tmp_path: Path) -> None:
    """A file of /etc/systemd/system/service.d is read for each service."""
    hook = f"{_LOCAL}/service.d/x.conf"
    context = linux_context(
        tmp_path,
        {
            _CRON_UNIT: _VENDOR_UNIT,
            f"{_LOCAL}/web.service": _service("/usr/sbin/httpd"),
            hook: _DROP_IN,
        },
    )

    findings = SystemdSystemService(context).run()

    assert [(f.path, f.value) for f in findings] == [
        (f"/{_CRON_UNIT} [ExecStart]", _CRON_COMMAND),
        (f"/{hook} [ExecStartPost]", _DROP_IN_COMMAND),
        (f"/{_LOCAL}/web.service [ExecStart]", "/usr/sbin/httpd"),
        (f"/{hook} [ExecStartPost]", _DROP_IN_COMMAND),
    ]


def test_dash_prefix_drop_in_extends_the_services_its_prefix_begins(
    tmp_path: Path,
) -> None:
    """foo-.service.d applies to foo-bar.service and yields no row alone."""
    hook = f"{_LOCAL}/foo-.service.d/x.conf"
    context = linux_context(
        tmp_path,
        {f"{_VENDOR}/foo-bar.service": _service("/opt/foo"), hook: _DROP_IN},
    )

    findings = SystemdSystemService(context).run()

    assert [(f.path, f.value) for f in findings] == [
        (f"/{_VENDOR}/foo-bar.service [ExecStart]", "/opt/foo"),
        (f"/{hook} [ExecStartPost]", _DROP_IN_COMMAND),
    ]


def test_unit_file_ending_in_a_continuation_keeps_the_rows_of_its_drop_ins(
    tmp_path: Path,
) -> None:
    """A unit file of a lone continued line holds no refused header and loads."""
    hook = f"{_LOCAL}/a.service.d/x.conf"
    context = linux_context(
        tmp_path, {f"{_LOCAL}/a.service": "x\\", hook: _service(_EVIL)}
    )

    findings = SystemdSystemService(context).run()

    assert [(f.path, f.value) for f in findings] == [(f"/{hook} [ExecStart]", _EVIL)]


@pytest.mark.parametrize(
    ("command", "access"),
    [
        ("+/opt/x", AccessLevel.ROOT),
        ("!/opt/x", AccessLevel.ROOT),
        ("!!/opt/x", AccessLevel.USER),
        ("/opt/x", AccessLevel.USER),
    ],
)
def test_full_privileges_or_no_setuid_prefix_runs_as_root(
    tmp_path: Path, command: str, access: AccessLevel
) -> None:
    """+ and a single ! pass User= by; !! keeps it where ambient capabilities exist."""
    unit = f"[Service]\nUser=alice\nExecStart={command}\n"
    context = linux_context(tmp_path, {f"{_LOCAL}/x.service": unit})

    (finding,) = SystemdSystemService(context).run()

    assert (finding.value, finding.access_gained) == ("/opt/x", access)


def test_unit_file_past_the_read_limit_keeps_the_rows_of_its_drop_ins(
    tmp_path: Path,
) -> None:
    """A unit file too large to read is judged by nothing, so drop-in rows stay."""
    padded = _VENDOR_UNIT + "#pad\n" * 300_000
    context = linux_context(
        tmp_path,
        {_CRON_UNIT: padded, _CRON_DROP_IN: f"[Service]\nExecStartPost={_EVIL}\n"},
    )

    findings = SystemdSystemService(context).run()

    assert [(f.path, f.value) for f in findings] == [
        (f"/{_CRON_DROP_IN} [ExecStartPost]", _EVIL)
    ]


def test_service_file_whose_name_systemd_refuses_yields_no_row(tmp_path: Path) -> None:
    """A file named @x.service has a name systemd refuses and yields no row."""
    context = linux_context(tmp_path, {f"{_LOCAL}/@x.service": _service(_EVIL)})

    assert SystemdSystemService(context).run() == []


def test_directory_named_like_a_unit_keeps_the_vendor_rows(tmp_path: Path) -> None:
    """A folder named cron.service in /etc leaves the vendor cron.service in force."""
    context = linux_context(
        tmp_path,
        {f"{_LOCAL}/cron.service/inner": _service(_EVIL), _CRON_UNIT: _VENDOR_UNIT},
    )

    findings = SystemdSystemService(context).run()

    assert [(f.path, f.value) for f in findings] == [
        (f"/{_CRON_UNIT} [ExecStart]", _CRON_COMMAND)
    ]


def test_drop_in_of_an_alias_name_adds_its_row_to_the_aliased_unit_once(
    tmp_path: Path,
) -> None:
    """An alias name with only a drop-in folder yields no unit of its own."""
    context = linked_context(
        tmp_path,
        {
            f"{_VENDOR}/a.service": _service("/opt/a"),
            f"{_LOCAL}/y.service.d/x.conf": "[Service]\nExecStartPost=/opt/y\n",
        },
        {f"/{_LOCAL}/y.service": f"/{_VENDOR}/a.service"},
    )

    findings = SystemdSystemService(context).run()

    assert [(f.path, f.value) for f in findings] == [
        (f"/{_VENDOR}/a.service [ExecStart]", "/opt/a"),
        (f"/{_LOCAL}/y.service.d/x.conf [ExecStartPost]", "/opt/y"),
    ]
