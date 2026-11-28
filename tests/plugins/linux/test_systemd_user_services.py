"""Tests for the systemd user service check (T1543.002)."""

from __future__ import annotations

from collections.abc import Iterator
from pathlib import Path

import pytest
from pyrsistencesniper.core import ledger
from pyrsistencesniper.core.models import AccessLevel, FileWriteTime
from pyrsistencesniper.linux import units
from pyrsistencesniper.linux.context import LinuxContext
from pyrsistencesniper.linux.systemd import Directive
from pyrsistencesniper.plugins.linux.T1543 import systemd_services
from pyrsistencesniper.plugins.linux.T1543.systemd_services import (
    ExecCommand,
    ServiceFile,
)
from pyrsistencesniper.plugins.linux.T1543.systemd_user_services import (
    SystemdUserService,
)

from .conftest import linux_context
from .trees import linked_context

_LOCAL = "etc/systemd/user"
_VENDOR = "usr/lib/systemd/user"
_OWN = "home/alice/.config/systemd/user"
_ROOT_OWN = "root/.config/systemd/user"
_DESCRIPTION = SystemdUserService.definition.description
_PULLED_IN = " This unit is pulled in through {folder}."
_NOT_PULLED_IN = " No .wants link pulls this unit in; something else must start it."
_HOMES = {"home/alice/.bashrc": "", "root/.bashrc": ""}
_PIPEWIRE = f"{_VENDOR}/pipewire.service"
_PIPEWIRE_COMMAND = "/usr/bin/pipewire"
_OWN_HOOK = f"{_OWN}/pipewire.service.d/hook.conf"
_HOOK_COMMAND = "/home/alice/.cache/hook"
_OWN_UNIT = f"{_OWN}/own.service"
_OWN_COMMAND = "/home/alice/.cache/own"
_ROOTED_UNIT = f"{_ROOT_OWN}/rooted.service"
_ROOTED_COMMAND = "/root/bin/rooted"
_ALICE_HOOK = "/home/alice/hook"
_ALICE_RUN = "/home/alice/run"
_SHARED_HOOK = f"{_LOCAL}/pipewire.service.d/x.conf"
_SHARED_HOOK_COMMAND = "/opt/x"
_ROOT_HOOK = f"{_ROOT_OWN}/pipewire.service.d/hook.conf"
_ROOT_HOOK_COMMAND = "/root/hook"
_EXTRA = "/opt/extra"
_EXTRA_DROP_IN = f"{_LOCAL}/pipewire.service.d/extra.conf"
_SYNCTHING = f"{_VENDOR}/syncthing.service"
_SYNCTHING_COMMAND = "/usr/bin/syncthing"
_DBUS = f"{_VENDOR}/dbus.service"
_DBUS_COMMAND = "/usr/bin/dbus-daemon"
_PLANTED = """\
[Unit]
Description=Planted
ExecStartPre=/opt/outside-the-service-section

[Service]
Type=oneshot
ExecCondition=/usr/bin/test -e /home/alice/.cache/go
ExecStartPre=-/home/alice/.cache/agent pre
ExecStart=@/home/alice/.cache/agent fake-name run
ExecStop=/home/alice/.cache/agent stop
ExecReload=
Restart=on-failure

[Install]
WantedBy=default.target
"""


def _service(command: str) -> str:
    """Return a service unit running one command."""
    return f"[Service]\nExecStart={command}\n"


def _hook(command: str) -> str:
    """Return a drop-in that adds one ExecStartPost command."""
    return f"[Service]\nExecStartPost={command}\n"


_HOOK = _hook(_HOOK_COMMAND)
_OWN_AND_ROOTED = {
    _OWN_UNIT: _service(_OWN_COMMAND),
    _ROOTED_UNIT: _service(_ROOTED_COMMAND),
}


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


def _walks(monkeypatch: pytest.MonkeyPatch) -> dict[str, int]:
    """Count the walks over the settings parsed from each file, by the path read."""
    walks: dict[str, int] = {}
    original = units.read_settings

    class Settings(list[Directive]):
        """The settings of one file, noting each walk over them."""

        def __init__(self, path: str, settings: list[Directive]) -> None:
            """Keep the settings and the path they were parsed from."""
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


def _command_walks(monkeypatch: pytest.MonkeyPatch) -> dict[str, int]:
    """Count the walks over the commands each file keeps, by the file's path."""
    walks: dict[str, int] = {}
    original = systemd_services.service_file

    class Commands(tuple[ExecCommand, ...]):
        """The commands one file keeps, noting each walk over them."""

        path: str

        def __iter__(self) -> Iterator[ExecCommand]:
            """Note the walk and go through the commands."""
            walks[self.path] = walks.get(self.path, 0) + 1
            return super().__iter__()

        def __reversed__(self) -> Iterator[ExecCommand]:
            """Note the walk and go through the commands from the last."""
            walks[self.path] = walks.get(self.path, 0) + 1
            return iter(tuple(super().__iter__())[::-1])

    def counted(settings: list[Directive]) -> ServiceFile:
        """Fold a file into commands that note each walk over them."""
        file = original(settings)
        commands = Commands(file.commands)
        commands.path = settings[0].path if settings else ""
        return file._replace(commands=commands)

    monkeypatch.setattr(systemd_services, "service_file", counted)
    return walks


def test_global_unit_is_reported_once_as_root(tmp_path: Path) -> None:
    """A unit below /etc or /usr is one row with root access for all accounts."""
    context = linux_context(
        tmp_path,
        {
            f"{_LOCAL}/agent.service": _service("/opt/agent"),
            _PIPEWIRE: _service(_PIPEWIRE_COMMAND),
            **_HOMES,
        },
    )

    findings = SystemdUserService(context).run()

    assert [(f.path, f.value, f.access_gained) for f in findings] == [
        (f"/{_LOCAL}/agent.service [ExecStart]", "/opt/agent", AccessLevel.ROOT),
        (f"/{_PIPEWIRE} [ExecStart]", _PIPEWIRE_COMMAND, AccessLevel.ROOT),
    ]


def test_account_unit_is_reported_with_the_access_of_its_account(
    tmp_path: Path,
) -> None:
    """A unit below a home directory runs as the account that home belongs to."""
    context = linux_context(
        tmp_path,
        {
            **_OWN_AND_ROOTED,
        },
    )

    findings = SystemdUserService(context).run()

    assert [(f.path, f.value, f.access_gained) for f in findings] == [
        (
            f"/{_ROOTED_UNIT} [ExecStart]",
            _ROOTED_COMMAND,
            AccessLevel.ROOT,
        ),
        (
            f"/{_OWN_UNIT} [ExecStart]",
            _OWN_COMMAND,
            AccessLevel.USER,
        ),
    ]


def test_drop_in_below_a_home_is_reported_from_the_drop_in_file(
    tmp_path: Path,
) -> None:
    """An account extending a global unit adds the commands of its own drop-in file."""
    context = linux_context(
        tmp_path, {_PIPEWIRE: _service(_PIPEWIRE_COMMAND), _OWN_HOOK: _HOOK}
    )

    findings = SystemdUserService(context).run()

    assert [(f.path, f.value, f.access_gained) for f in findings] == [
        (f"/{_PIPEWIRE} [ExecStart]", _PIPEWIRE_COMMAND, AccessLevel.ROOT),
        (f"/{_OWN_HOOK} [ExecStartPost]", _HOOK_COMMAND, AccessLevel.USER),
    ]
    assert findings[1].time_evidence == (FileWriteTime(path=f"/{_OWN_HOOK}"),)


def test_drop_in_below_etc_on_an_account_unit_is_reported_once(
    tmp_path: Path,
) -> None:
    """A drop-in below /etc is reported once, by the pass over the shared folders."""
    context = linux_context(
        tmp_path,
        {
            _OWN_UNIT: _service("/home/alice/bin/own"),
            f"{_LOCAL}/own.service.d/extra.conf": _hook(_EXTRA),
        },
    )

    findings = SystemdUserService(context).run()

    assert [(f.path, f.value, f.access_gained) for f in findings] == [
        (
            f"/{_LOCAL}/own.service.d/extra.conf [ExecStartPost]",
            _EXTRA,
            AccessLevel.ROOT,
        ),
        (
            f"/{_OWN_UNIT} [ExecStart]",
            "/home/alice/bin/own",
            AccessLevel.USER,
        ),
    ]


def test_every_exec_command_is_a_row_naming_its_setting(tmp_path: Path) -> None:
    """Each Exec command of [Service] is one row; other settings yield none."""
    context = linux_context(tmp_path, {f"{_OWN}/planted.service": _PLANTED})

    findings = SystemdUserService(context).run()

    unit = f"/{_OWN}/planted.service"
    assert [(f.path, f.value) for f in findings] == [
        (f"{unit} [ExecCondition]", "/usr/bin/test -e /home/alice/.cache/go"),
        (f"{unit} [ExecStartPre]", "/home/alice/.cache/agent pre"),
        (f"{unit} [ExecStart]", "/home/alice/.cache/agent run"),
        (f"{unit} [ExecStop]", "/home/alice/.cache/agent stop"),
    ]


def test_description_states_the_settings_in_force(tmp_path: Path) -> None:
    """The row says that the Exec setting in force is what the user manager runs."""
    context = linux_context(tmp_path, {_PIPEWIRE: _service(_PIPEWIRE_COMMAND)})

    (finding,) = SystemdUserService(context).run()

    assert finding.description == (
        "Each Exec setting in force of a user service unit, or of a drop-in "
        "file that extends one, is a command the user manager of an account runs."
    )


def test_masked_unit_is_left_out(tmp_path: Path) -> None:
    """A link to /dev/null in /etc switches the vendor unit of that name off."""
    context = linked_context(
        tmp_path,
        {
            f"{_VENDOR}/off.service": _service("/usr/bin/off"),
            f"{_VENDOR}/on.service": _service("/usr/bin/on"),
        },
        {f"/{_LOCAL}/off.service": "/dev/null"},
    )

    values = [finding.value for finding in SystemdUserService(context).run()]

    assert values == ["/usr/bin/on"]


def test_enabled_state_is_stated_when_links_were_kept(tmp_path: Path) -> None:
    """The description says whether a default.target.wants link pulls the unit in."""
    context = linked_context(
        tmp_path,
        {
            f"{_OWN}/on.service": _service("/opt/on"),
            f"{_OWN}/off.service": _service("/opt/off"),
        },
        {f"/{_OWN}/default.target.wants/on.service": f"/{_OWN}/on.service"},
    )

    described = {f.value: f.description for f in SystemdUserService(context).run()}

    assert described == {
        "/opt/on": _DESCRIPTION + _PULLED_IN.format(folder="default.target.wants"),
        "/opt/off": _DESCRIPTION + _NOT_PULLED_IN,
    }


def test_link_below_a_home_is_named_on_the_shared_unit_it_enables(
    tmp_path: Path,
) -> None:
    """A shared unit an account enabled names the home whose link pulls it in."""
    context = linked_context(
        tmp_path,
        {
            _SYNCTHING: _service(_SYNCTHING_COMMAND),
            _DBUS: _service(_DBUS_COMMAND),
            f"{_VENDOR}/idle.service": _service("/usr/bin/idle"),
        },
        {
            f"/{_OWN}/default.target.wants/syncthing.service": f"/{_SYNCTHING}",
            f"/{_VENDOR}/basic.target.wants/dbus.service": "../dbus.service",
        },
    )

    described = {f.value: f.description for f in SystemdUserService(context).run()}

    below_home = "default.target.wants below /home/alice"
    assert described == {
        _DBUS_COMMAND: (_DESCRIPTION + _PULLED_IN.format(folder="basic.target.wants")),
        "/usr/bin/idle": _DESCRIPTION + _NOT_PULLED_IN,
        _SYNCTHING_COMMAND: _DESCRIPTION + _PULLED_IN.format(folder=below_home),
    }


def test_link_to_an_own_unit_file_leaves_the_shared_unit_of_its_name_unlinked(
    tmp_path: Path,
) -> None:
    """An account that replaces a shared unit and enables it pulls its own file in."""
    context = linked_context(
        tmp_path,
        {
            _SYNCTHING: _service(_SYNCTHING_COMMAND),
            _DBUS: _service(_DBUS_COMMAND),
            f"{_OWN}/syncthing.service": _service("/home/alice/bin/syncthing"),
        },
        {
            f"/{_OWN}/default.target.wants/syncthing.service": (
                f"/{_OWN}/syncthing.service"
            ),
            f"/{_VENDOR}/basic.target.wants/dbus.service": "../dbus.service",
        },
    )

    described = {f.value: f.description for f in SystemdUserService(context).run()}

    assert described == {
        _DBUS_COMMAND: (_DESCRIPTION + _PULLED_IN.format(folder="basic.target.wants")),
        _SYNCTHING_COMMAND: _DESCRIPTION + _NOT_PULLED_IN,
        "/home/alice/bin/syncthing": (
            _DESCRIPTION + _PULLED_IN.format(folder="default.target.wants")
        ),
    }


def test_link_of_an_instance_enables_the_template_unit(tmp_path: Path) -> None:
    """Enabling an instance links its name to the template file, which is pulled in."""
    context = linked_context(
        tmp_path,
        {f"{_OWN}/agent@.service": _service("/home/alice/.cache/agent %i")},
        {f"/{_OWN}/default.target.wants/agent@one.service": f"/{_OWN}/agent@.service"},
    )

    (finding,) = SystemdUserService(context).run()

    assert finding.description == (
        _DESCRIPTION + _PULLED_IN.format(folder="default.target.wants")
    )


def test_lingering_account_is_noted_on_its_units(tmp_path: Path) -> None:
    """The linger file of an account adds the start-at-boot note to its units."""
    context = linux_context(
        tmp_path,
        {
            **_OWN_AND_ROOTED,
            "var/lib/systemd/linger/alice": "",
        },
    )

    described = {f.value: f.description for f in SystemdUserService(context).run()}

    assert described == {
        _ROOTED_COMMAND: _DESCRIPTION,
        _OWN_COMMAND: _DESCRIPTION
        + " Lingering is enabled for alice, so this user manager starts at boot "
        "without a login.",
    }


def test_unit_padded_past_the_size_limit_is_recorded_as_lost(tmp_path: Path) -> None:
    """An oversized unit file yields no finding and is named in the ledger."""
    padded = _service("/opt/implant") + "#" * (1 << 20)
    context = linux_context(tmp_path, {f"{_OWN}/big.service": padded})

    assert SystemdUserService(context).run() == []
    (failure,) = ledger.failures()
    assert (failure.check_id, failure.artifact) == (
        "systemd_user_service",
        f"/{_OWN}/big.service",
    )


def test_shared_folders_are_listed_once_when_no_account_keeps_units(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """An account whose own unit folders are empty adds no search of the shared ones."""
    context = linux_context(
        tmp_path, {_PIPEWIRE: _service(_PIPEWIRE_COMMAND), **_HOMES}
    )
    listed = _recorded(monkeypatch, context, "list_names")

    findings = SystemdUserService(context).run()

    assert [finding.value for finding in findings] == [_PIPEWIRE_COMMAND]
    assert listed.count(f"/{_VENDOR}") == 1


def test_shared_folders_are_listed_once_for_accounts_that_keep_units(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The pass of each account reuses the listing of the folders all managers read."""
    context = linux_context(
        tmp_path,
        {
            _PIPEWIRE: _service(_PIPEWIRE_COMMAND),
            **_OWN_AND_ROOTED,
        },
    )
    listed = _recorded(monkeypatch, context, "list_names")

    findings = SystemdUserService(context).run()

    assert [finding.value for finding in findings] == [
        _PIPEWIRE_COMMAND,
        _ROOTED_COMMAND,
        _OWN_COMMAND,
    ]
    assert listed.count(f"/{_VENDOR}") == 1


def test_drop_in_folders_are_found_in_the_listing_of_the_own_folders(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Shared units cost an account no probe; drop-in folders are found by listing."""
    context = linux_context(
        tmp_path,
        {
            _PIPEWIRE: _service(_PIPEWIRE_COMMAND),
            f"{_VENDOR}/wireplumber.service": _service("/usr/bin/wireplumber"),
            _OWN_HOOK: _HOOK,
        },
    )
    probed = _recorded(monkeypatch, context, "is_dir")

    values = [finding.value for finding in SystemdUserService(context).run()]

    assert values == [_PIPEWIRE_COMMAND, "/usr/bin/wireplumber", _HOOK_COMMAND]
    assert [path for path in probed if path.endswith(".d")] == []


def test_each_file_is_read_once_when_accounts_extend_a_shared_unit(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The shared pass and every account's pass share one read of each file."""
    context = linux_context(
        tmp_path,
        {
            _PIPEWIRE: _service(_PIPEWIRE_COMMAND),
            _SHARED_HOOK: _hook(_SHARED_HOOK_COMMAND),
            _OWN_HOOK: _hook(_ALICE_HOOK),
            _ROOT_HOOK: _hook(_ROOT_HOOK_COMMAND),
        },
    )
    read = _recorded(monkeypatch, context, "read_text")

    findings = SystemdUserService(context).run()

    assert [(f.value, f.access_gained) for f in findings] == [
        (_PIPEWIRE_COMMAND, AccessLevel.ROOT),
        (_SHARED_HOOK_COMMAND, AccessLevel.ROOT),
        (_ROOT_HOOK_COMMAND, AccessLevel.ROOT),
        (_ALICE_HOOK, AccessLevel.USER),
    ]
    assert sorted(path for path in read if "/systemd/" in path) == [
        f"/{_SHARED_HOOK}",
        f"/{_OWN_HOOK}",
        f"/{_ROOT_HOOK}",
        f"/{_PIPEWIRE}",
    ]


def test_shared_commands_are_walked_once_for_all_accounts_that_extend_a_unit(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """An account's pass walks the commands of its own files alone."""
    shared_drop_in = f"/{_SHARED_HOOK}"
    context = linux_context(
        tmp_path,
        {
            _PIPEWIRE: _service(_PIPEWIRE_COMMAND),
            shared_drop_in.removeprefix("/"): _hook(_SHARED_HOOK_COMMAND),
            _OWN_HOOK: _hook(_ALICE_HOOK),
            _ROOT_HOOK: _hook(_ROOT_HOOK_COMMAND),
        },
    )
    walks = _command_walks(monkeypatch)

    findings = SystemdUserService(context).run()

    assert [finding.value for finding in findings] == [
        _PIPEWIRE_COMMAND,
        _SHARED_HOOK_COMMAND,
        _ROOT_HOOK_COMMAND,
        _ALICE_HOOK,
    ]
    assert walks[f"/{_PIPEWIRE}"] == walks[shared_drop_in] == 1


def test_account_whose_files_name_no_shared_unit_adds_no_probe_of_them(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The pass of an account looks at the shared units its own files name alone."""
    shared = {f"{_VENDOR}/s{number}.service": _service("/bin/s") for number in range(3)}
    probes: list[int] = []
    for tree, own in (("bare", {}), ("homes", {f"{_OWN}/x": ""})):
        context = linux_context(tmp_path / tree, shared | own)
        probed = _recorded(monkeypatch, context, "link_target")
        SystemdUserService(context).run()
        probes.append(sum(path.startswith(f"/{_VENDOR}/") for path in probed))

    assert probes[0] == probes[1]


def test_drop_in_folders_are_found_without_a_scan_of_a_listing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A lookup of a drop-in folder tests a set, so no listing is searched."""
    context = linux_context(
        tmp_path,
        {
            _PIPEWIRE: _service(_PIPEWIRE_COMMAND),
            _SHARED_HOOK: _hook(_SHARED_HOOK_COMMAND),
            _OWN_HOOK: _hook(_ALICE_HOOK),
        },
    )
    looked_up: list[str] = []
    original = context.filesystem.list_names

    class Listing(list[str]):
        """A directory listing that notes each name looked up in it."""

        def __contains__(self, name: object) -> bool:
            """Note the name and answer as a list does."""
            looked_up.append(str(name))
            return super().__contains__(name)

    def listing(path: str) -> list[str]:
        """Answer as the tree does, in a listing that notes its lookups."""
        return Listing(original(path))

    monkeypatch.setattr(context.filesystem, "list_names", listing)

    values = [finding.value for finding in SystemdUserService(context).run()]

    assert values == [_PIPEWIRE_COMMAND, _SHARED_HOOK_COMMAND, _ALICE_HOOK]
    assert looked_up == []


def test_drop_in_below_a_home_for_a_template_extends_each_shared_instance(
    tmp_path: Path,
) -> None:
    """A drop-in an account keeps for a template counts for it and each instance."""
    hook = f"{_OWN}/agent@.service.d/hook.conf"
    context = linux_context(
        tmp_path,
        {
            f"{_VENDOR}/agent@one.service": _service("/usr/bin/agent one"),
            f"{_VENDOR}/agent@two.service": _service("/usr/bin/agent two"),
            hook: _HOOK,
        },
    )

    findings = SystemdUserService(context).run()

    assert [(f.path, f.value, f.access_gained) for f in findings] == [
        (
            f"/{_VENDOR}/agent@one.service [ExecStart]",
            "/usr/bin/agent one",
            AccessLevel.ROOT,
        ),
        (
            f"/{_VENDOR}/agent@two.service [ExecStart]",
            "/usr/bin/agent two",
            AccessLevel.ROOT,
        ),
        *[(f"/{hook} [ExecStartPost]", _HOOK_COMMAND, AccessLevel.USER)] * 3,
    ]


def test_account_that_masks_a_shared_unit_adds_no_row(tmp_path: Path) -> None:
    """A link to /dev/null below a home switches the shared unit off there."""
    context = linked_context(
        tmp_path,
        {_PIPEWIRE: _service(_PIPEWIRE_COMMAND)},
        {f"/{_OWN}/pipewire.service": "/dev/null"},
    )

    values = [finding.value for finding in SystemdUserService(context).run()]

    assert values == [_PIPEWIRE_COMMAND]


def test_drop_in_folder_below_a_home_without_a_drop_in_file_adds_no_row(
    tmp_path: Path,
) -> None:
    """A folder that holds no drop-in file systemd reads gives an account no row."""
    context = linux_context(
        tmp_path,
        {
            _PIPEWIRE: _service(_PIPEWIRE_COMMAND),
            f"{_OWN}/pipewire.service.d/.hidden.conf": _hook("/home/alice/hidden"),
        },
    )

    values = [finding.value for finding in SystemdUserService(context).run()]

    assert values == [_PIPEWIRE_COMMAND]


def test_unit_beside_an_alias_seen_through_a_folder_kept_whole_keeps_its_rows(
    tmp_path: Path,
) -> None:
    """A folder the tree keeps whole counts as kept, though the bodyfile links it."""
    context = linked_context(
        tmp_path,
        {f"{_VENDOR}/z.service": _service("/opt/real")},
        {
            "/etc/xdg/systemd/user": "../../systemd/user",
            f"/{_LOCAL}/a.service": f"/{_VENDOR}/z.service",
        },
    )
    (tmp_path / "image" / "etc/xdg/systemd/user").mkdir(parents=True)

    findings = SystemdUserService(context).run()

    assert [(f.path, f.value) for f in findings] == [
        (f"/{_VENDOR}/z.service [ExecStart]", "/opt/real")
    ]


def test_drop_in_file_that_many_shared_units_reach_is_walked_once(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A drop-in file of a folder three shared units link to has one walk in all."""
    shared = f"/{_VENDOR}/shared"
    context = linked_context(
        tmp_path,
        {
            **{f"{_VENDOR}/u{n}.service": _service(f"/usr/bin/u{n}") for n in range(3)},
            f"{_VENDOR}/shared/b.conf": _hook("/opt/more") + "a=b\n" * 100,
        },
        {f"/{_VENDOR}/u{n}.service.d": shared for n in range(3)},
    )
    walks = _walks(monkeypatch)

    findings = SystemdUserService(context).run()

    assert [(f.path, f.value) for f in findings] == [
        row
        for n in range(3)
        for row in (
            (f"/{_VENDOR}/u{n}.service [ExecStart]", f"/usr/bin/u{n}"),
            (f"/{_VENDOR}/u{n}.service.d/b.conf [ExecStartPost]", "/opt/more"),
        )
    ]
    assert {path: count for path, count in walks.items() if "b.conf" in path} == {
        f"/{_VENDOR}/u0.service.d/b.conf": 1
    }


def test_host_without_user_units_yields_no_findings(tmp_path: Path) -> None:
    """A host without user units yields no findings."""
    context = linux_context(tmp_path, _HOMES)

    assert SystemdUserService(context).run() == []


def test_empty_exec_setting_resets_the_commands_before_it(tmp_path: Path) -> None:
    """An empty Exec setting drops the earlier commands of its key, in any file."""
    context = linux_context(
        tmp_path,
        {
            _PIPEWIRE: (
                f"[Service]\nExecStart={_PIPEWIRE_COMMAND}\n"
                "ExecStartPost=/usr/bin/pw-up\n"
            ),
            f"{_LOCAL}/pipewire.service.d/wrap.conf": (
                "[Service]\nExecStart=\nExecStart=/opt/wrapper\n"
            ),
            _OWN_UNIT: (
                "[Service]\nExecStartPre=/home/alice/a\nExecStartPre=\n"
                f"ExecStartPre=/home/alice/b\nExecStart={_ALICE_RUN}\n"
            ),
        },
    )

    findings = SystemdUserService(context).run()

    assert [(f.path, f.value) for f in findings] == [
        (f"/{_PIPEWIRE} [ExecStartPost]", "/usr/bin/pw-up"),
        (f"/{_LOCAL}/pipewire.service.d/wrap.conf [ExecStart]", "/opt/wrapper"),
        (f"/{_OWN_UNIT} [ExecStartPre]", "/home/alice/b"),
        (f"/{_OWN_UNIT} [ExecStart]", _ALICE_RUN),
    ]


def test_shared_drop_in_that_empties_a_key_drops_that_command_of_an_own_unit(
    tmp_path: Path,
) -> None:
    """A drop-in below /etc that resets a key clears it in a unit below a home."""
    context = linux_context(
        tmp_path,
        {
            _OWN_UNIT: (
                f"[Service]\nExecStart={_ALICE_RUN}\nExecStartPost=/home/alice/up\n"
            ),
            f"{_LOCAL}/own.service.d/quiet.conf": "[Service]\nExecStartPost=\n",
        },
    )

    findings = SystemdUserService(context).run()

    assert [(f.path, f.value) for f in findings] == [
        (f"/{_OWN_UNIT} [ExecStart]", _ALICE_RUN)
    ]


def test_exec_setting_that_leaves_no_command_adds_no_row(tmp_path: Path) -> None:
    """An Exec value whose @ prefix finds no argv[0] to take runs no command."""
    unit = f"[Service]\nExecStartPre=-@/home/alice/agent\nExecStart={_ALICE_RUN}\n"
    context = linux_context(tmp_path, {f"{_OWN}/agent.service": unit})

    findings = SystemdUserService(context).run()

    assert [(f.path, f.value) for f in findings] == [
        (f"/{_OWN}/agent.service [ExecStart]", _ALICE_RUN)
    ]


def test_several_start_commands_refuse_a_service_that_is_not_oneshot(
    tmp_path: Path,
) -> None:
    """systemd refuses a unit with two ExecStart in force unless Type is oneshot."""
    context = linux_context(
        tmp_path,
        {
            _PIPEWIRE: _service(_PIPEWIRE_COMMAND),
            _EXTRA_DROP_IN: _service(_EXTRA),
        },
    )

    assert SystemdUserService(context).run() == []


def test_several_start_commands_of_a_oneshot_service_are_rows(tmp_path: Path) -> None:
    """A oneshot service runs each ExecStart in force, in every file."""
    context = linux_context(
        tmp_path,
        {
            _PIPEWIRE: "[Service]\nType=oneshot\n" + _service(_PIPEWIRE_COMMAND),
            _EXTRA_DROP_IN: _service(_EXTRA),
        },
    )

    findings = SystemdUserService(context).run()

    assert [(f.path, f.value) for f in findings] == [
        (f"/{_PIPEWIRE} [ExecStart]", _PIPEWIRE_COMMAND),
        (f"/{_EXTRA_DROP_IN} [ExecStart]", _EXTRA),
    ]


def test_service_without_a_start_or_stop_command_is_refused(tmp_path: Path) -> None:
    """systemd refuses a service holding no ExecStart, ExecStop or SuccessAction."""
    unit = f"[Service]\nExecStartPre={_OWN_COMMAND}\n"
    context = linux_context(tmp_path, {_OWN_UNIT: unit})

    assert SystemdUserService(context).run() == []


def test_drop_in_that_resets_the_start_command_and_adds_a_post_one_is_refused(
    tmp_path: Path,
) -> None:
    """A reset of ExecStart leaves the unit without one, so systemd refuses it."""
    drop_in = f"[Service]\nExecStart=\nExecStartPost={_EXTRA}\n"
    context = linux_context(
        tmp_path, {_PIPEWIRE: _service(_PIPEWIRE_COMMAND), _EXTRA_DROP_IN: drop_in}
    )

    assert SystemdUserService(context).run() == []


@pytest.mark.parametrize(
    ("settings", "is_loaded"),
    [
        pytest.param("", False, id="no_remain_after_exit"),
        pytest.param("RemainAfterExit=yes\n", True, id="remain_after_exit"),
        pytest.param("RemainAfterExit=on\nType=oneshot\n", True, id="oneshot"),
        pytest.param("RemainAfterExit=yes\nType=forking\n", False, id="forking"),
    ],
)
def test_stop_command_alone_loads_with_remain_after_exit_in_a_oneshot(
    tmp_path: Path, settings: str, is_loaded: bool
) -> None:
    """A unit with ExecStop alone loads as oneshot with RemainAfterExit=yes."""
    unit = f"[Service]\n{settings}ExecStop={_OWN_COMMAND}\n"
    context = linux_context(tmp_path, {_OWN_UNIT: unit})

    values = [finding.value for finding in SystemdUserService(context).run()]

    assert values == ([_OWN_COMMAND] if is_loaded else [])


@pytest.mark.parametrize(
    ("actions", "is_loaded"),
    [
        pytest.param("SuccessAction=exit\n", True, id="exit"),
        pytest.param("SuccessAction=exit-force\n", True, id="exit_force"),
        pytest.param("SuccessAction=reboot\n", False, id="system_action"),
        pytest.param("SuccessAction=exit\nSuccessAction=reboot\n", True, id="kept"),
    ],
)
def test_success_action_a_user_manager_accepts_stands_in_for_a_start_command(
    tmp_path: Path, actions: str, is_loaded: bool
) -> None:
    """A user manager takes exit and exit-force and ignores the system actions."""
    unit = f"[Unit]\n{actions}[Service]\nExecStartPre={_OWN_COMMAND}\n"
    context = linux_context(tmp_path, {_OWN_UNIT: unit})

    values = [finding.value for finding in SystemdUserService(context).run()]

    assert values == ([_OWN_COMMAND] if is_loaded else [])


@pytest.mark.parametrize(
    ("settings", "is_loaded"),
    [
        pytest.param("Type=oneshot\nRestart=always\n", False, id="always"),
        pytest.param("Type=oneshot\nRestart=on-success\n", False, id="on_success"),
        pytest.param("Type=oneshot\nRestart=on-failure\n", True, id="on_failure"),
        pytest.param("Restart=always\n", True, id="implied_simple"),
        pytest.param("Type=oneshot\nExitType=cgroup\n", False, id="cgroup"),
        pytest.param("Type=oneshot\nExitType=cgroup\nExitType=main\n", True, id="main"),
    ],
)
def test_oneshot_that_restarts_on_success_or_exits_by_cgroup_yields_no_row(
    tmp_path: Path, settings: str, is_loaded: bool
) -> None:
    """A user manager refuses a oneshot that restarts on success or exits by cgroup."""
    unit = f"[Service]\n{settings}ExecStart={_OWN_COMMAND}\n"
    context = linux_context(tmp_path, {_OWN_UNIT: unit})

    values = [finding.value for finding in SystemdUserService(context).run()]

    assert values == ([_OWN_COMMAND] if is_loaded else [])


def test_own_drop_in_restart_setting_refuses_a_shared_oneshot_for_that_account(
    tmp_path: Path,
) -> None:
    """A Restart=always below a home refuses a shared oneshot for that account alone."""
    context = linux_context(
        tmp_path,
        {
            _PIPEWIRE: "[Service]\nType=oneshot\n" + _service(_PIPEWIRE_COMMAND),
            _OWN_HOOK: _HOOK + "Restart=always\n",
        },
    )

    findings = SystemdUserService(context).run()

    assert [(f.value, f.access_gained) for f in findings] == [
        (_PIPEWIRE_COMMAND, AccessLevel.ROOT)
    ]


@pytest.mark.parametrize(
    ("settings", "is_loaded"),
    [
        pytest.param("Type=dbus\n", False, id="no_bus_name"),
        pytest.param("Type=dbus\nBusName=org.x.y\n", True, id="bus_name"),
        pytest.param("Type=dbus\nBusName=org.1x\n", False, id="invalid_bus_name"),
        pytest.param("Type=dbus\nBusName=org.x\nBusName=\n", True, id="empty"),
    ],
)
def test_dbus_service_loads_with_a_bus_name_systemd_accepts(
    tmp_path: Path, settings: str, is_loaded: bool
) -> None:
    """A user manager refuses Type=dbus without a BusName that is a valid name."""
    unit = f"[Service]\n{settings}ExecStart={_OWN_COMMAND}\n"
    context = linux_context(tmp_path, {_OWN_UNIT: unit})

    values = [finding.value for finding in SystemdUserService(context).run()]

    assert values == ([_OWN_COMMAND] if is_loaded else [])


@pytest.mark.parametrize(
    ("settings", "is_loaded"),
    [
        pytest.param("BusName=org.x.y\n", False, id="bus_name"),
        pytest.param("", True, id="no_bus_name"),
    ],
)
def test_bus_name_without_a_type_makes_a_stop_only_unit_dbus_and_refused(
    tmp_path: Path, settings: str, is_loaded: bool
) -> None:
    """A BusName with no Type makes the type dbus, which needs an ExecStart."""
    unit = f"[Service]\n{settings}RemainAfterExit=yes\nExecStop={_OWN_COMMAND}\n"
    context = linux_context(tmp_path, {_OWN_UNIT: unit})

    values = [finding.value for finding in SystemdUserService(context).run()]

    assert values == ([_OWN_COMMAND] if is_loaded else [])


@pytest.mark.parametrize(
    ("settings", "is_loaded"),
    [
        pytest.param("PAMName=login\nKillMode=process\n", False, id="process"),
        pytest.param("PAMName=login\nKillMode=mixed\n", True, id="mixed"),
        pytest.param("PAMName=login\n", True, id="default"),
        pytest.param("PAMName=login\nPAMName=\nKillMode=none\n", True, id="reset"),
    ],
)
def test_pam_service_loads_with_a_kill_mode_of_control_group_or_mixed(
    tmp_path: Path, settings: str, is_loaded: bool
) -> None:
    """A user manager refuses PAMName beside a KillMode of process or none."""
    unit = f"[Service]\n{settings}ExecStart={_OWN_COMMAND}\n"
    context = linux_context(tmp_path, {_OWN_UNIT: unit})

    values = [finding.value for finding in SystemdUserService(context).run()]

    assert values == ([_OWN_COMMAND] if is_loaded else [])


def test_own_drop_in_that_makes_a_shared_unit_refused_drops_the_account_rows(
    tmp_path: Path,
) -> None:
    """A second ExecStart below a home refuses the unit for that account alone."""
    context = linux_context(
        tmp_path,
        {_PIPEWIRE: _service(_PIPEWIRE_COMMAND), _OWN_HOOK: _service(_HOOK_COMMAND)},
    )

    findings = SystemdUserService(context).run()

    assert [(f.value, f.access_gained) for f in findings] == [
        (_PIPEWIRE_COMMAND, AccessLevel.ROOT)
    ]


def test_shared_unit_the_shared_files_leave_refused_yields_no_row(
    tmp_path: Path,
) -> None:
    """A shared unit without ExecStart that no account completes adds no row."""
    unit = f"[Service]\nExecStartPre={_PIPEWIRE_COMMAND}\n"
    context = linux_context(tmp_path, {_PIPEWIRE: unit, **_HOMES})

    assert SystemdUserService(context).run() == []


def test_shared_commands_of_a_unit_accounts_complete_are_reported_once(
    tmp_path: Path,
) -> None:
    """A shared unit that an account's ExecStart completes keeps its shared rows."""
    context = linux_context(
        tmp_path,
        {
            _PIPEWIRE: f"[Service]\nExecStartPre={_PIPEWIRE_COMMAND}\n",
            _OWN_HOOK: _service(_HOOK_COMMAND),
            _ROOT_HOOK: _service(_ROOT_HOOK_COMMAND),
        },
    )

    findings = SystemdUserService(context).run()

    assert [(f.path, f.value, f.access_gained) for f in findings] == [
        (f"/{_PIPEWIRE} [ExecStartPre]", _PIPEWIRE_COMMAND, AccessLevel.ROOT),
        (f"/{_ROOT_HOOK} [ExecStart]", _ROOT_HOOK_COMMAND, AccessLevel.ROOT),
        (f"/{_OWN_HOOK} [ExecStart]", _HOOK_COMMAND, AccessLevel.USER),
    ]


def test_home_at_the_root_folder_owns_only_its_unit_folders(tmp_path: Path) -> None:
    """For an account whose home is /, a shared unit's rows stay the shared rows."""
    own_hook = ".config/systemd/user/a.service.d/x.conf"
    context = linux_context(
        tmp_path,
        {
            "etc/passwd": "daemon:x:2:2::/:/usr/bin/nologin\n",
            f"{_VENDOR}/a.service": "[Service]\nExecStartPre=/opt/pre\n",
            ".config/systemd/user/x.service": _service("/opt/own"),
            own_hook: _service("/opt/start"),
        },
    )

    findings = SystemdUserService(context).run()

    assert [(f.path, f.value, f.access_gained) for f in findings] == [
        (f"/{_VENDOR}/a.service [ExecStartPre]", "/opt/pre", AccessLevel.ROOT),
        (f"/{own_hook} [ExecStart]", "/opt/start", AccessLevel.USER),
        ("/.config/systemd/user/x.service [ExecStart]", "/opt/own", AccessLevel.USER),
    ]


def test_unit_file_with_a_late_refused_header_yields_no_row(tmp_path: Path) -> None:
    """systemd refuses a shared or an own user unit whose file ends in a bad header."""
    refused = _service("/opt/u") + "[Bad\n"
    context = linux_context(
        tmp_path,
        {
            f"{_VENDOR}/a.service": refused,
            f"{_OWN}/a.service.d/x.conf": _HOOK,
            f"{_OWN}/b.service": refused,
        },
    )

    assert SystemdUserService(context).run() == []


def test_unit_file_past_the_read_limit_keeps_the_rows_of_its_drop_ins(
    tmp_path: Path,
) -> None:
    """A user unit file too large to read is judged by nothing; its drop-in stays."""
    padded = _service(_PIPEWIRE_COMMAND) + "#pad\n" * 300_000
    context = linux_context(tmp_path, {_PIPEWIRE: padded, _SHARED_HOOK: _hook(_EXTRA)})

    findings = SystemdUserService(context).run()

    assert [(f.path, f.value) for f in findings] == [
        (f"/{_SHARED_HOOK} [ExecStartPost]", _EXTRA)
    ]


def test_type_drop_in_below_a_home_extends_every_shared_unit_of_that_account(
    tmp_path: Path,
) -> None:
    """A home's service.d applies to each shared user service the account loads."""
    own_hook = f"{_OWN}/service.d/hook.conf"
    context = linux_context(
        tmp_path, {_PIPEWIRE: _service(_PIPEWIRE_COMMAND), own_hook: _HOOK}
    )

    findings = SystemdUserService(context).run()

    assert [(f.path, f.value, f.access_gained) for f in findings] == [
        (f"/{_PIPEWIRE} [ExecStart]", _PIPEWIRE_COMMAND, AccessLevel.ROOT),
        (f"/{own_hook} [ExecStartPost]", _HOOK_COMMAND, AccessLevel.USER),
    ]


@pytest.mark.parametrize("alias_folder", [_OWN, _LOCAL])
def test_drop_in_below_a_home_under_an_alias_name_extends_the_shared_unit(
    tmp_path: Path, alias_folder: str
) -> None:
    """A home's drop-in for an alias name applies to the shared unit it stands for."""
    own_hook = f"{_OWN}/y.service.d/x.conf"
    context = linked_context(
        tmp_path,
        {f"{_VENDOR}/a.service": _service("/opt/a"), own_hook: _hook("/opt/y")},
        {f"/{alias_folder}/y.service": f"/{_VENDOR}/a.service"},
    )

    findings = SystemdUserService(context).run()

    assert [(f.path, f.value, f.access_gained) for f in findings] == [
        (f"/{_VENDOR}/a.service [ExecStart]", "/opt/a", AccessLevel.ROOT),
        (f"/{own_hook} [ExecStartPost]", "/opt/y", AccessLevel.USER),
    ]
