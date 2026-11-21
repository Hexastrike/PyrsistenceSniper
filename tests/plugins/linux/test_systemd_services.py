"""Tests for the systemd system service check (T1543.002)."""

from __future__ import annotations

from pathlib import Path

from pyrsistencesniper.core import ledger
from pyrsistencesniper.core.models import AccessLevel
from pyrsistencesniper.linux.context import build_context
from pyrsistencesniper.plugins.linux.T1543.systemd_services import SystemdSystemService

from ...posix.conftest import body_line, make_tree
from .conftest import ACCOUNTS, linux_context

_VENDOR_UNIT = "[Service]\nExecStart=/usr/sbin/cron\n"
_DROP_IN = "[Service]\nExecStartPost=/opt/h\n"
_PLANTED = """\
[Unit]
Description=Planted

[Service]
Type=oneshot
ExecStartPre=-/usr/local/bin/agent pre
ExecStart=@/usr/local/bin/agent fake-name run
ExecReload=
Restart=always

[Install]
WantedBy=multi-user.target
"""


def test_every_exec_setting_is_a_row_naming_its_setting(tmp_path: Path) -> None:
    """Each command is reported with the file and the Exec setting that holds it."""
    context = linux_context(tmp_path, {"etc/systemd/system/planted.service": _PLANTED})

    findings = SystemdSystemService(context).run()

    assert [(f.path, f.value) for f in findings] == [
        (
            "/etc/systemd/system/planted.service [ExecStartPre]",
            "/usr/local/bin/agent pre",
        ),
        ("/etc/systemd/system/planted.service [ExecStart]", "/usr/local/bin/agent run"),
    ]
    assert all(f.access_gained is AccessLevel.ROOT for f in findings)


def test_service_with_a_user_setting_runs_as_that_user(tmp_path: Path) -> None:
    """A unit that drops privileges is not reported as root access."""
    unit = "[Service]\nUser=www-data\nExecStart=/usr/sbin/httpd\n"
    context = linux_context(tmp_path, {"usr/lib/systemd/system/web.service": unit})

    (finding,) = SystemdSystemService(context).run()

    assert finding.access_gained is AccessLevel.USER


def test_user_zero_by_number_or_by_another_name_is_root(tmp_path: Path) -> None:
    """systemd accepts a numeric user, and any account with user ID 0 is root."""
    context = linux_context(
        tmp_path,
        {
            "etc/passwd": ACCOUNTS + "toor:x:0:0::/root:/bin/sh\n",
            "etc/systemd/system/a.service": "[Service]\nUser=0\nExecStart=/opt/a\n",
            "etc/systemd/system/b.service": "[Service]\nUser=toor\nExecStart=/opt/b\n",
            "etc/systemd/system/c.service": "[Service]\nUser=1000\nExecStart=/opt/c\n",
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
    padded = "[Service]\nExecStart=/opt/implant\n" + "#" * (1 << 20)
    context = linux_context(tmp_path, {"etc/systemd/system/x.service": padded})

    assert SystemdSystemService(context).run() == []
    (failure,) = ledger.failures()
    assert (failure.check_id, failure.artifact) == (
        "systemd_system_service",
        "/etc/systemd/system/x.service",
    )


def test_drop_in_command_is_reported_from_the_drop_in(tmp_path: Path) -> None:
    """A planted drop-in on a vendor unit is its own row, at its own path."""
    context = linux_context(
        tmp_path,
        {
            "usr/lib/systemd/system/cron.service": _VENDOR_UNIT,
            "etc/systemd/system/cron.service.d/x.conf": _DROP_IN,
        },
    )

    paths = [finding.path for finding in SystemdSystemService(context).run()]

    assert paths == [
        "/usr/lib/systemd/system/cron.service [ExecStart]",
        "/etc/systemd/system/cron.service.d/x.conf [ExecStartPost]",
    ]


def test_enablement_is_stated_when_links_were_kept(tmp_path: Path) -> None:
    """The description says whether a .wants link pulls the unit in at boot."""
    root = make_tree(
        tmp_path / "image",
        {
            "etc/passwd": ACCOUNTS,
            "etc/systemd/system/on.service": "[Service]\nExecStart=/opt/on\n",
            "etc/systemd/system/off.service": "[Service]\nExecStart=/opt/off\n",
        },
    )
    wants = "/etc/systemd/system/multi-user.target.wants"
    lines = [
        body_line("/etc/passwd").replace("|10|", f"|{len(ACCOUNTS)}|"),
        body_line("/etc/systemd/system", "drwxr-xr-x"),
        body_line(wants, "drwxr-xr-x"),
        body_line(
            f"{wants}/on.service", "lrwxrwxrwx", target="/etc/systemd/system/on.service"
        ),
    ]
    make_tree(tmp_path, {"bodyfile/bodyfile.txt": "\n".join(lines) + "\n"})

    findings = SystemdSystemService(build_context(root)).run()

    described = {f.value: f.description for f in findings}
    assert "pulled in at boot through multi-user.target.wants" in described["/opt/on"]
    assert "No .wants link pulls this unit in" in described["/opt/off"]


def test_enablement_is_left_unsaid_when_links_were_lost(tmp_path: Path) -> None:
    """A tree without links leaves a unit's enablement unstated."""
    context = linux_context(
        tmp_path, {"etc/systemd/system/x.service": "[Service]\nExecStart=/opt/x\n"}
    )

    (finding,) = SystemdSystemService(context).run()

    assert finding.description == SystemdSystemService.definition.description
