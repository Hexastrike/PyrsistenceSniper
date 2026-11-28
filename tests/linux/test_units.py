"""Tests for linux/units.py: unit names, unit loading, user directories, state."""

from __future__ import annotations

import functools
from collections.abc import Callable
from pathlib import Path

import pytest
from pyrsistencesniper.linux import units
from pyrsistencesniper.linux.context import LinuxContext
from pyrsistencesniper.linux.systemd import SYSTEM_UNIT_DIRECTORIES, Directive
from pyrsistencesniper.linux.units import (
    GLOBAL_USER_UNIT_DIRECTORIES,
    AccountLinks,
    UnitHome,
    UnitLoader,
    enabled_state,
    instance_links,
    lies_below,
    lingering_note,
    links_below,
    manager_links,
    shaped_below,
    unit_homes,
    user_unit_directories,
)

from ..plugins.linux.conftest import ACCOUNTS, linux_context
from ..plugins.linux.trees import linked_context
from ..posix.conftest import body_line

_HOME = "/home/alice"
_CONFIG_BELOW_HOME = ".config/systemd/user"
_OWN = f"home/alice/{_CONFIG_BELOW_HOME}"
_ROOT_OWN = f"root/{_CONFIG_BELOW_HOME}"
_ROOT_FOLDER_OWN = f"/{_CONFIG_BELOW_HOME}"
_GLOBAL = "usr/lib/systemd/user"
_SHARED_CONFIG = "etc/systemd/user"
_XDG_CONFIG = "etc/xdg/systemd/user"
_SYSTEM = "etc/systemd/system"
_VENDOR = "usr/lib/systemd/system"
_DAILY = "[Timer]\nOnCalendar=daily\n"
_WEEKLY = "[Timer]\nOnCalendar=weekly\n"
_AT_BOOT = "[Timer]\nOnBootSec=1\n"
_PULLED_IN_THROUGH = " This unit is pulled in through {}."
_PULLED_IN_BY_DEFAULT = _PULLED_IN_THROUGH.format("default.target.wants")
_PULLED_IN_BY_TIMERS = _PULLED_IN_THROUGH.format("timers.target.wants")
_NOT_PULLED_IN = " No .wants link pulls this unit in; something else must start it."
_MANY_LINKS = 20


def _reader(context: LinuxContext) -> Callable[[str, int], str]:
    """Return a reader of the tree's text files that records failures under a check."""
    return functools.partial(context.read_text, check_id="systemd_test")


def _homes(context: LinuxContext) -> list[UnitHome]:
    """Return the accounts of a tree that keep units below their home."""
    return unit_homes(context.filesystem, context.user_homes, _reader(context))


def _shared(context: LinuxContext) -> UnitLoader:
    """Return the search over the unit directories every user manager reads."""
    return UnitLoader(
        context.filesystem, GLOBAL_USER_UNIT_DIRECTORIES, _reader(context)
    )


def _loader(context: LinuxContext) -> UnitLoader:
    """Return the loader over the unit directories of the system manager."""
    return UnitLoader(context.filesystem, SYSTEM_UNIT_DIRECTORIES, _reader(context))


def _manager(
    context: LinuxContext, account: str = "alice"
) -> tuple[UnitHome, UnitLoader, UnitLoader]:
    """Return an account's home, the search of its user manager and the shared one."""
    (home,) = (each for each in _homes(context) if each.account.name == account)
    shared = _shared(context)
    return home, shared.beside(user_unit_directories(home.account.home)), shared


def _account_links(context: LinuxContext, account: str = "alice") -> AccountLinks:
    """Return what the dependency links pull into the user manager of an account."""
    home, search, shared = _manager(context, account)
    links = manager_links(shared)
    return AccountLinks(home, search, links)


def _linked(context: LinuxContext) -> dict[str, list[str]]:
    """Return the shared services that the links below each home pull in."""
    shared = _shared(context)
    linked: dict[str, list[str]] = {}
    for home in _homes(context):
        search = shared.beside(user_unit_directories(home.account.home))
        for unit, folder in links_below(home, search):
            linked.setdefault(unit, []).append(folder)
    return linked


def _run(command: str) -> str:
    """Return a [Service] section that runs one command."""
    return f"[Service]\nExecStart={command}\n"


def _values(settings: list[Directive]) -> list[str]:
    """Return the values of the given settings, in their order."""
    return [setting.value for setting in settings]


def _commands(loader: UnitLoader, unit_file: str, name: str) -> list[str]:
    """Return the values a unit is loaded with, in the order they are applied."""
    sources = loader.sources(unit_file, name)
    return [value for values in loader.folded(sources, _values) for value in values]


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


def _looked_up(monkeypatch: pytest.MonkeyPatch, context: LinuxContext) -> list[str]:
    """Record every name looked up in a directory listing of the tree."""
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
    return looked_up


def test_user_manager_searches_the_account_configuration_first() -> None:
    """Own .config leads and three global directories precede own .local/share."""
    assert user_unit_directories(_HOME) == (
        "/home/alice/.config/systemd/user.control",
        "/home/alice/.config/systemd/user",
        "/etc/xdg/systemd/user",
        "/etc/systemd/user",
        "/run/systemd/user",
        "/home/alice/.local/share/systemd/user",
        "/usr/local/share/systemd/user",
        "/usr/share/systemd/user",
        "/usr/local/lib/systemd/user",
        "/usr/lib/systemd/user",
    )


def test_user_unit_in_a_separate_lib_folder_is_left_out(tmp_path: Path) -> None:
    """A user manager reads /usr/lib/systemd/user; a /lib folder apart is left out."""
    context = linux_context(
        tmp_path,
        {
            "lib/systemd/user/split.service": _run("/opt/split"),
            f"{_GLOBAL}/vendor.service": _run("/usr/bin/vendor"),
        },
    )

    assert _shared(context).unit_files(".service") == {
        "vendor.service": f"/{_GLOBAL}/vendor.service"
    }


def test_unit_named_by_drop_ins_alone_is_absent_once_the_user_folders_show_none(
    tmp_path: Path,
) -> None:
    """A unit known by drop-ins alone loads nothing once each user folder shows none."""
    context = linked_context(
        tmp_path,
        {
            f"{_GLOBAL}/gone.timer.d/x.conf": _AT_BOOT,
            "etc/keep": "",
            "run/keep": "",
        },
        {},
    )
    shared = _shared(context)

    assert shared.unit_files(".timer") == {"gone.timer": f"/{_GLOBAL}/gone.timer"}
    assert shared.loaded_from("gone.timer") is None


def test_home_given_with_a_trailing_slash_has_the_same_search_path() -> None:
    """A trailing slash on the home directory leaves the search path unchanged."""
    assert user_unit_directories("/root/") == user_unit_directories("/root")


def test_shared_search_path_is_the_user_search_path_without_the_home() -> None:
    """Every user manager reads the global directories in the order of its own path."""
    own = user_unit_directories(_HOME)

    shared = tuple(each for each in own if not each.startswith(f"{_HOME}/"))

    assert shared == GLOBAL_USER_UNIT_DIRECTORIES


def test_account_with_empty_unit_folders_is_left_out(tmp_path: Path) -> None:
    """Only an account that keeps something in its own unit folders is returned."""
    files = {f"{_OWN}/own.service": "", "root/.bashrc": ""}

    homes = _homes(linux_context(tmp_path, files))

    assert [home.account.name for home in homes] == ["alice"]


def test_units_of_an_account_are_the_names_its_own_folders_list(
    tmp_path: Path,
) -> None:
    """Each name of the own unit folders counts, a drop-in folder by its unit."""
    files = {
        f"{_OWN}/extended.service.d/hook.conf": "",
        f"{_OWN}/plain.timer.d": "",
        f"{_OWN}/own.service": "",
        "home/alice/.local/share/systemd/user/data.timer.d/x.conf": "",
    }

    (home,) = _homes(linux_context(tmp_path, files))

    assert home.units == {
        "extended.service",
        "plain.timer",
        "own.service",
        "data.timer",
    }
    assert home.links == {}


def test_links_of_an_account_are_those_below_its_home(tmp_path: Path) -> None:
    """The .wants folders of the own unit folders give an account's links."""
    context = linked_context(
        tmp_path,
        {
            f"{_GLOBAL}/syncthing.service": _run("/usr/bin/syncthing"),
            f"{_GLOBAL}/dbus.service": _run("/usr/bin/dbus-daemon"),
        },
        {
            f"/{_OWN}/default.target.wants/syncthing.service": (
                f"/{_GLOBAL}/syncthing.service"
            ),
            f"/{_GLOBAL}/basic.target.wants/dbus.service": "../dbus.service",
        },
    )

    (home,) = _homes(context)

    assert home.links == {"syncthing.service": "default.target.wants"}


def test_search_beside_another_reuses_the_listings_both_paths_share(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A shared directory is listed once, and the other path keeps its own order."""
    context = linux_context(
        tmp_path,
        {
            f"{_GLOBAL}/vendor.service": _run("/usr/bin/vendor"),
            f"{_GLOBAL}/shadowed.service": _run("/usr/bin/shadowed"),
            f"{_OWN}/shadowed.service": _run("/home/alice/bin/shadowed"),
            f"{_SHARED_CONFIG}/early.service": _run("/opt/early"),
            "home/alice/.local/share/systemd/user/early.service": _run(
                "/home/alice/bin/early"
            ),
        },
    )
    listed = _recorded(monkeypatch, context, "list_names")
    shared = _shared(context)

    own = shared.beside(user_unit_directories(_HOME))

    assert own.unit_files(".service") == {
        "early.service": f"/{_SHARED_CONFIG}/early.service",
        "shadowed.service": f"/{_OWN}/shadowed.service",
        "vendor.service": f"/{_GLOBAL}/vendor.service",
    }
    assert shared.unit_files(".service")["shadowed.service"] == (
        f"/{_GLOBAL}/shadowed.service"
    )
    assert listed.count(f"/{_GLOBAL}") == 1
    assert listed.count(f"/{_OWN}") == 1


def test_unit_is_loaded_from_the_file_of_its_own_name(tmp_path: Path) -> None:
    """A unit file named after the unit is what loads, for an instance as well."""
    context = linux_context(
        tmp_path,
        {
            f"{_VENDOR}/plain.service": _run("/opt/plain"),
            f"{_VENDOR}/beacon@.service": _run("/opt/template"),
            f"{_VENDOR}/beacon@x.service": _run("/opt/instance"),
        },
    )
    loader = _loader(context)

    assert loader.loaded_from("plain.service") == f"/{_VENDOR}/plain.service"
    assert loader.loaded_from("beacon@x.service") == f"/{_VENDOR}/beacon@x.service"


def test_instance_that_has_no_file_is_loaded_from_its_template(tmp_path: Path) -> None:
    """The template loads an instance named by a drop-in folder alone, or by nothing."""
    context = linux_context(
        tmp_path,
        {
            f"{_VENDOR}/beacon@.service": _run("/opt/template"),
            f"{_SYSTEM}/beacon@x.service.d/add.conf": _run("/opt/added"),
        },
    )
    loader = _loader(context)

    template = f"/{_VENDOR}/beacon@.service"
    assert loader.loaded_from("beacon@x.service") == template
    assert loader.loaded_from("beacon@y.service") == template


def test_link_to_dev_null_and_empty_file_both_mask_a_unit(tmp_path: Path) -> None:
    """A link to /dev/null, an empty unit file and a masked template all mask a unit."""
    context = linked_context(
        tmp_path,
        {
            f"{_SYSTEM}/empty.service": "",
            f"{_VENDOR}/empty.service": _run("/opt/vendor"),
            f"{_VENDOR}/linked.service": _run("/opt/vendor"),
            f"{_SYSTEM}/beacon@.service": "",
        },
        {f"/{_SYSTEM}/linked.service": "/dev/null"},
    )
    loader = _loader(context)

    names = ("empty.service", "linked.service", "beacon@x.service")
    assert [loader.loaded_from(name) for name in names] == ["", "", ""]


@pytest.mark.parametrize(
    "target",
    ["../../../dev/null", "/dev//null", f"/{_SYSTEM}/masked.service"],
    ids=["relative", "doubled-slash", "link-to-a-mask"],
)
def test_link_that_ends_at_dev_null_by_any_path_masks_its_unit(
    tmp_path: Path, target: str
) -> None:
    """A link reaching /dev/null through any path hides the vendor unit of its name."""
    context = linked_context(
        tmp_path,
        {f"{_VENDOR}/job.service": _run("/opt/vendor")},
        {f"/{_SYSTEM}/job.service": target, f"/{_SYSTEM}/masked.service": "/dev/null"},
    )
    loader = _loader(context)

    assert loader.unit_files(".service")["job.service"] == ""
    assert loader.loaded_from("job.service") == ""


def test_alias_of_an_empty_unit_file_masks_its_name(tmp_path: Path) -> None:
    """A name aliased to an empty unit file is masked, as the unit it names is."""
    context = linked_context(
        tmp_path, {f"{_SYSTEM}/x.timer": ""}, {f"/{_SYSTEM}/y.timer": "x.timer"}
    )
    loader = _loader(context)

    assert (loader.unit_file("y.timer"), loader.loaded_from("y.timer")) == ("", "")


def test_valid_alias_in_a_higher_folder_hides_the_file_of_its_name_below(
    tmp_path: Path,
) -> None:
    """A valid alias in /etc hides the vendor file of its name, a dead end as well."""
    context = linked_context(
        tmp_path,
        {
            f"{_SYSTEM}/x.service": _run("/opt/x"),
            f"{_VENDOR}/y.service": _run("/opt/vendor-y"),
            f"{_VENDOR}/b.service": _run("/opt/vendor-b"),
        },
        {f"/{_SYSTEM}/y.service": "x.service", f"/{_SYSTEM}/b.service": "a.service"},
    )
    loader = _loader(context)

    answers = [
        (loader.unit_named(name), loader.unit_file(name), loader.loaded_from(name))
        for name in ("y.service", "b.service")
    ]

    assert answers == [("x.service", None, None), ("b.service", None, None)]


def test_link_out_of_the_search_path_is_the_unit_file_of_its_own_name(
    tmp_path: Path,
) -> None:
    """A link leaving the search path is a unit file, wherever its chain ends."""
    context = linked_context(
        tmp_path,
        {f"{_VENDOR}/x.service": _run("/opt/vendor")},
        {
            f"/{_SYSTEM}/x.service": "/opt/x.service",
            "/opt/x.service": f"/{_VENDOR}/x.service",
        },
    )

    assert _loader(context).unit_file("x.service") == f"/{_SYSTEM}/x.service"


def test_link_to_a_folder_above_the_search_path_ends_the_lookup_of_its_name(
    tmp_path: Path,
) -> None:
    """A link climbing out of a unit folder is the unit's file, ahead of lower files."""
    context = linked_context(
        tmp_path,
        {f"{_VENDOR}/x.service": _run("/opt/vendor")},
        {f"/{_SYSTEM}/x.service": f"/{_VENDOR}/.."},
    )

    assert _loader(context).unit_file("x.service") == f"/{_SYSTEM}/x.service"


def test_instance_masked_by_a_relative_link_stays_masked_beside_its_template(
    tmp_path: Path,
) -> None:
    """The mask of an instance's own name wins over the template it would load."""
    context = linked_context(
        tmp_path,
        {f"{_VENDOR}/beacon@.service": _run("/opt/template")},
        {f"/{_SYSTEM}/beacon@x.service": "../../../dev/null"},
    )

    assert _loader(context).loaded_from("beacon@x.service") == ""


def test_unit_the_tree_holds_no_file_for_is_loaded_from_none(tmp_path: Path) -> None:
    """A whole filesystem shows a unit named by a drop-in folder alone to be absent."""
    context = linux_context(
        tmp_path,
        {"bin/sh": "", f"{_SYSTEM}/ghost.service.d/add.conf": _run("/opt/added")},
    )
    loader = _loader(context)

    assert loader.loaded_from("ghost.service") is None
    assert loader.loaded_from("unnamed.service") is None


def test_instance_the_tree_holds_no_file_for_is_loaded_from_none(
    tmp_path: Path,
) -> None:
    """A whole filesystem without the instance or its template leaves it absent."""
    context = linux_context(
        tmp_path,
        {"bin/sh": "", f"{_SYSTEM}/ghost@x.service.d/add.conf": _run("/opt/added")},
    )

    assert _loader(context).loaded_from("ghost@x.service") is None


@pytest.mark.parametrize(
    ("recorded", "loaded"),
    [
        ("run/systemd/notify", None),
        ("var/keep", f"/{_SYSTEM}/ghost.service"),
    ],
)
def test_bodyfile_shows_a_unit_to_be_absent_once_it_covers_every_directory(
    tmp_path: Path, recorded: str, loaded: str | None
) -> None:
    """A directory recorded as absent holds no unit file; one left open may hold it."""
    context = linked_context(
        tmp_path,
        {
            f"{_SYSTEM}/ghost.service.d/add.conf": _run("/opt/added"),
            f"{_VENDOR}/other.service": _run("/opt/other"),
            "usr/local/lib/keep": "",
            recorded: "",
        },
        {"/lib": "usr/lib"},
    )

    assert _loader(context).loaded_from("ghost.service") == loaded


def test_unit_file_the_bodyfile_records_without_its_content_still_loads(
    tmp_path: Path,
) -> None:
    """A whole filesystem whose bodyfile names a unit file it lacks loads that file."""
    context = linked_context(
        tmp_path, {"bin/sh": "", f"{_SYSTEM}/ghost.service": _run("/opt/ghost")}, {}
    )
    (tmp_path / "image" / _SYSTEM / "ghost.service").unlink()

    assert _loader(context).loaded_from("ghost.service") == f"/{_SYSTEM}/ghost.service"


def test_unit_whose_file_was_left_behind_keeps_the_path_it_would_have(
    tmp_path: Path,
) -> None:
    """A triage tree leaves open whether the unit file of a drop-in folder exists."""
    context = linux_context(
        tmp_path, {f"{_SYSTEM}/ghost.service.d/add.conf": _run("/opt/added")}
    )

    assert _loader(context).loaded_from("ghost.service") == f"/{_SYSTEM}/ghost.service"


def test_settings_follow_the_unit_file_in_the_order_of_drop_in_names(
    tmp_path: Path,
) -> None:
    """Drop-in files of every directory are read by name, after the unit file."""
    context = linux_context(
        tmp_path,
        {
            f"{_VENDOR}/job.service": _run("/opt/unit"),
            f"{_VENDOR}/job.service.d/10-a.conf": _run("/opt/ten"),
            f"{_SYSTEM}/job.service.d/20-b.conf": _run("/opt/twenty"),
            f"{_VENDOR}/job.service.d/9.conf": _run("/opt/nine"),
            f"{_SYSTEM}/job.service.d/B.conf": _run("/opt/upper"),
        },
    )
    loader = _loader(context)

    assert _commands(loader, f"/{_VENDOR}/job.service", "job.service") == [
        "/opt/unit",
        "/opt/ten",
        "/opt/twenty",
        "/opt/nine",
        "/opt/upper",
    ]


def test_drop_in_file_hides_its_namesake_of_a_later_directory(tmp_path: Path) -> None:
    """A file in /etc replaces the vendor drop-in of its name, even an empty one."""
    context = linux_context(
        tmp_path,
        {
            f"{_VENDOR}/job.service": _run("/opt/unit"),
            f"{_VENDOR}/job.service.d/a.conf": _run("/opt/vendor-a"),
            f"{_SYSTEM}/job.service.d/a.conf": "",
            f"{_VENDOR}/job.service.d/b.conf": _run("/opt/vendor-b"),
            f"{_SYSTEM}/job.service.d/b.conf": _run("/opt/local-b"),
        },
    )
    loader = _loader(context)

    assert _commands(loader, f"/{_VENDOR}/job.service", "job.service") == [
        "/opt/unit",
        "/opt/local-b",
    ]


def test_instance_is_loaded_with_the_drop_in_files_of_its_template(
    tmp_path: Path,
) -> None:
    """Both folders are read by file name; in one directory the instance wins a tie."""
    context = linux_context(
        tmp_path,
        {
            f"{_VENDOR}/beacon@x.service": _run("/opt/unit"),
            f"{_VENDOR}/beacon@.service.d/50-t.conf": _run("/opt/fifty"),
            f"{_SYSTEM}/beacon@x.service.d/10-i.conf": _run("/opt/ten"),
            f"{_SYSTEM}/beacon@.service.d/tie.conf": _run("/opt/tie-of-template"),
            f"{_SYSTEM}/beacon@x.service.d/tie.conf": _run("/opt/tie-of-instance"),
        },
    )
    loader = _loader(context)

    values = _commands(loader, f"/{_VENDOR}/beacon@x.service", "beacon@x.service")

    assert values == ["/opt/unit", "/opt/ten", "/opt/fifty", "/opt/tie-of-instance"]


def test_drop_in_folder_entries_systemd_passes_over_state_nothing(
    tmp_path: Path,
) -> None:
    """Hidden files and names with another ending are left out of a drop-in folder."""
    context = linux_context(
        tmp_path,
        {
            f"{_SYSTEM}/job.service": _run("/opt/unit"),
            f"{_SYSTEM}/job.service.d/.hidden.conf": _run("/opt/hidden"),
            f"{_SYSTEM}/job.service.d/old.conf.bak": _run("/opt/backup"),
            f"{_SYSTEM}/job.service.d/upper.CONF": _run("/opt/upper"),
            f"{_SYSTEM}/job.service.d/good.conf": _run("/opt/good"),
        },
    )
    loader = _loader(context)

    assert _commands(loader, f"/{_SYSTEM}/job.service", "job.service") == [
        "/opt/unit",
        "/opt/good",
    ]


def test_file_that_many_units_reach_is_read_once(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A template, and a folder two drop-in folders link to, are read once each."""
    shared = f"/{_SYSTEM}/shared"
    context = linked_context(
        tmp_path,
        {
            f"{_SYSTEM}/beacon@.service": _run("/opt/template"),
            f"{_SYSTEM}/shared/a.conf": _run("/opt/shared"),
        },
        {
            f"/{_SYSTEM}/beacon@x.service.d": shared,
            f"/{_SYSTEM}/beacon@y.service.d": shared,
        },
    )
    read = _recorded(monkeypatch, context, "read_text")
    listed = _recorded(monkeypatch, context, "list_names")
    loader = _loader(context)
    names = ("beacon@x.service", "beacon@y.service", "beacon@x.service")

    values = [_commands(loader, loader.loaded_from(name) or "", name) for name in names]

    assert values == [["/opt/template", "/opt/shared"]] * 3
    assert sorted(read) == [
        f"/{_SYSTEM}/beacon@.service",
        f"/{_SYSTEM}/beacon@x.service.d/a.conf",
    ]
    assert [path for path in listed if path.endswith(".d")] == [
        f"/{_SYSTEM}/beacon@x.service.d"
    ]


def test_settings_are_those_of_the_file_a_path_leads_to_in_the_tree(
    tmp_path: Path,
) -> None:
    """A folder the tree keeps whole is read as kept, though the bodyfile links it."""
    context = linked_context(
        tmp_path,
        {f"{_GLOBAL}/z.service": _run("/opt/real")},
        {
            f"/{_XDG_CONFIG}": "../../systemd/user",
            f"/{_SHARED_CONFIG}/a.service": f"/{_GLOBAL}/z.service",
        },
    )
    (tmp_path / "image" / _XDG_CONFIG).mkdir(parents=True)
    shared = _shared(context)

    units = shared.unit_files(".service")

    assert units == {
        "a.service": f"/{_XDG_CONFIG}/a.service",
        "z.service": f"/{_GLOBAL}/z.service",
    }
    assert [_commands(shared, units[name], name) for name in units] == [
        [],
        ["/opt/real"],
    ]


def test_fold_works_through_a_file_once_however_many_paths_lead_to_it(
    tmp_path: Path,
) -> None:
    """What a fold makes of a file two linked folders reach is worked out once."""
    shared = f"/{_SYSTEM}/shared"
    context = linked_context(
        tmp_path,
        {f"{_SYSTEM}/shared/a.conf": _run("/opt/shared")},
        {f"/{_SYSTEM}/x.service.d": shared, f"/{_SYSTEM}/y.service.d": shared},
    )
    loader = _loader(context)
    folds: list[int] = []

    def counted(settings: list[Directive]) -> int:
        """Note the fold and count the settings."""
        folds.append(len(settings))
        return len(settings)

    paths = [f"/{_SYSTEM}/{name}.service.d/a.conf" for name in ("x", "y", "x")]

    assert loader.folded(paths, counted) == [1, 1, 1]
    assert folds == [1]


def test_unit_a_name_stands_for_follows_its_valid_alias_links(tmp_path: Path) -> None:
    """An alias names its target, and an instance takes the aliases of its template."""
    context = linked_context(
        tmp_path,
        {f"{_SYSTEM}/x.timer": _DAILY, f"{_SYSTEM}/v@.timer": _DAILY},
        {
            f"/{_SYSTEM}/y.timer": "x.timer",
            f"/{_SYSTEM}/w@.timer": "v@.timer",
            f"/{_SYSTEM}/v@a.timer": "v@.timer",
        },
    )
    loader = _loader(context)
    names = {
        "y.timer": "x.timer",
        "x.timer": "x.timer",
        "absent.timer": "absent.timer",
        "w@.timer": "v@.timer",
        "w@3.timer": "v@3.timer",
        "w@4.timer": "v@4.timer",
        "v@3.timer": "v@3.timer",
        "v@a.timer": "v@a.timer",
    }

    assert {name: loader.unit_named(name) for name in names} == names


def test_alias_of_a_linked_unit_file_stands_for_the_unit_it_names(
    tmp_path: Path,
) -> None:
    """An alias whose target links on out of the search path names that target."""
    context = linked_context(
        tmp_path,
        {"opt/x.timer": _DAILY},
        {
            f"/{_SYSTEM}/x.timer": "/opt/x.timer",
            f"/{_SYSTEM}/y.timer": "x.timer",
            f"/{_SYSTEM}/timers.target.wants/y.timer": f"/{_SYSTEM}/x.timer",
        },
    )
    loader = _loader(context)

    links = manager_links(loader)

    assert (loader.unit_named("y.timer"), loader.unit_file("y.timer")) == (
        "x.timer",
        None,
    )
    assert links == {"y.timer": "timers.target.wants", "x.timer": "timers.target.wants"}
    assert enabled_state(f"/{_SYSTEM}/x.timer", links) == _PULLED_IN_BY_TIMERS


def test_alias_is_judged_by_its_own_target_ahead_of_the_links_past_it(
    tmp_path: Path,
) -> None:
    """An alias names its target, though a lower link of the target's name masks it."""
    context = linked_context(
        tmp_path,
        {f"{_SYSTEM}/u@.service": _run("/opt/u")},
        {
            f"/{_VENDOR}/t@.service": "u@.service",
            f"/{_VENDOR}/u@.service": "/dev/null",
        },
    )

    assert _loader(context).unit_named("t@2.service") == "u@2.service"


@pytest.mark.parametrize(
    ("name", "target"),
    [
        ("q@1.timer", "x.timer"),
        ("q.timer", "x@.timer"),
        ("q@.timer", "x@2.timer"),
        ("q@1.timer", "x@2.timer"),
        ("q.socket", "x.timer"),
    ],
    ids=[
        "instance-to-plain",
        "plain-to-template",
        "template-to-instance",
        "other-instance",
        "other-type",
    ],
)
def test_alias_link_systemd_refuses_leaves_the_name_standing_for_itself(
    tmp_path: Path, name: str, target: str
) -> None:
    """systemd passes over an alias to a name of another kind, type or instance."""
    context = linked_context(
        tmp_path,
        {
            f"{_SYSTEM}/x.timer": _DAILY,
            f"{_SYSTEM}/x@.timer": _DAILY,
            f"{_SYSTEM}/x@2.timer": _DAILY,
        },
        {f"/{_SYSTEM}/{name}": target},
    )

    assert _loader(context).unit_named(name) == name


def test_alias_link_systemd_refuses_gives_way_to_a_lower_file_of_its_name(
    tmp_path: Path,
) -> None:
    """A vendor file of a name loads once systemd passes over the alias in /etc."""
    context = linked_context(
        tmp_path,
        {
            f"{_SYSTEM}/x.timer": _DAILY,
            f"{_VENDOR}/q.socket": "[Socket]\nListenStream=/run/q.sock\n",
        },
        {f"/{_SYSTEM}/q.socket": "x.timer"},
    )
    loader = _loader(context)

    assert (loader.unit_named("q.socket"), loader.loaded_from("q.socket")) == (
        "q.socket",
        f"/{_VENDOR}/q.socket",
    )


def test_name_whose_instance_starts_with_a_dot_is_an_instance(tmp_path: Path) -> None:
    """A last dot apart from the first @ makes an instance, its alias as well."""
    context = linked_context(
        tmp_path,
        {f"{_SYSTEM}/x@.foo.timer": _DAILY},
        {f"/{_SYSTEM}/y@.foo.timer": "x@.foo.timer"},
    )
    loader = _loader(context)

    names = ("x@.foo.timer", "y@.foo.timer")
    assert [
        (loader.unit_named(name), loader.loaded_template(name)) for name in names
    ] == [
        ("x@.foo.timer", ""),
        ("x@.foo.timer", ""),
    ]


def test_instance_whose_name_aliases_another_template_loads_that_template(
    tmp_path: Path,
) -> None:
    """An instance alias loads the file its links lead to, its own template unread."""
    context = linked_context(
        tmp_path,
        {
            f"{_SYSTEM}/t@.service": _run("/opt/t-template"),
            f"{_VENDOR}/u@.service": _run("/opt/u-template"),
        },
        {f"/{_SYSTEM}/u@1.service": "t@.service"},
    )
    loader = _loader(context)

    assert (loader.unit_named("u@1.service"), loader.loaded_from("u@1.service")) == (
        "t@1.service",
        f"/{_SYSTEM}/t@.service",
    )


def test_instance_with_an_entry_of_its_own_keeps_its_name_beside_an_aliased_template(
    tmp_path: Path,
) -> None:
    """An instance's own file or mask is taken ahead of its template's alias."""
    context = linked_context(
        tmp_path,
        {f"{_SYSTEM}/v@.timer": _DAILY, f"{_SYSTEM}/w@a.timer": _DAILY},
        {f"/{_SYSTEM}/w@.timer": "v@.timer", f"/{_SYSTEM}/w@m.timer": "/dev/null"},
    )
    loader = _loader(context)

    names = ("w@a.timer", "w@m.timer", "w@b.timer")
    assert [loader.unit_named(name) for name in names] == [
        "w@a.timer",
        "w@m.timer",
        "v@b.timer",
    ]


def test_link_of_an_instance_aliased_to_a_template_pulls_in_that_template_alone(
    tmp_path: Path,
) -> None:
    """An instance link aliased to a template pulls in the template's file alone."""
    template = f"/{_VENDOR}/t@.timer"
    context = linked_context(
        tmp_path,
        {f"{_VENDOR}/t@.timer": _DAILY, f"{_VENDOR}/t@1.timer": _WEEKLY},
        {
            f"/{_SYSTEM}/u@1.timer": template,
            f"/{_SYSTEM}/timers.target.wants/u@1.timer": template,
        },
    )
    loader = _loader(context)

    links = manager_links(loader)

    assert loader.unit_named("u@1.timer") == "u@1.timer"
    assert links == {
        "u@1.timer": "timers.target.wants",
        "t@.timer": "timers.target.wants",
    }
    assert instance_links(loader, links or {}) == {
        "t@.timer": [("u@1.timer", "timers.target.wants")]
    }
    assert [
        enabled_state(f"/{_VENDOR}/{name}", links) for name in ("t@.timer", "t@1.timer")
    ] == [_PULLED_IN_BY_TIMERS, _NOT_PULLED_IN]


@pytest.mark.parametrize(
    ("files", "links", "name", "template"),
    [
        pytest.param(
            {
                f"{_VENDOR}/t@.service": _run("/opt/template"),
                f"{_VENDOR}/t@1.service": _run("/opt/one"),
            },
            {f"/{_SYSTEM}/v@.service": "t@.service"},
            "v@1.service",
            "t@.service",
            id="template-instance-with-a-file",
        ),
        pytest.param(
            {f"{_VENDOR}/v@.service": ""},
            {f"/{_SYSTEM}/u@2.service": "v@.service"},
            "u@2.service",
            "v@.service",
            id="masked-template",
        ),
        pytest.param(
            {"opt/keep": ""},
            {
                f"/{_SYSTEM}/v@.service": "/opt/gone@.service",
                f"/{_SYSTEM}/t@2.service": "v@.service",
            },
            "t@2.service",
            "v@.service",
            id="missing-template-file",
        ),
    ],
)
def test_instance_keeps_its_name_where_its_template_instance_loads_elsewhere(
    tmp_path: Path,
    files: dict[str, str],
    links: dict[str, str],
    name: str,
    template: str,
) -> None:
    """An instance takes its template's instance name only where that loads the same."""
    loader = _loader(linked_context(tmp_path, files, links))

    assert (loader.unit_named(name), loader.loaded_template(name)) == (name, template)


def test_name_whose_alias_reaches_a_missing_file_keeps_its_own_name(
    tmp_path: Path,
) -> None:
    """systemd fails to open a missing file before it renames the unit it loads."""
    context = linked_context(
        tmp_path,
        {"opt/keep": ""},
        {
            f"/{_SYSTEM}/c.service": "/opt/gone.service",
            f"/{_SYSTEM}/a.service": "c.service",
        },
    )

    assert _loader(context).unit_named("a.service") == "a.service"


def test_alias_is_followed_by_the_name_it_points_at(tmp_path: Path) -> None:
    """A link names a unit, which the first directory holding that name decides."""
    context = linked_context(
        tmp_path,
        {f"{_SYSTEM}/y.timer": _DAILY, f"{_VENDOR}/x.timer": _DAILY},
        {
            f"/{_SYSTEM}/z.timer": f"/{_VENDOR}/y.timer",
            f"/{_VENDOR}/y.timer": "x.timer",
            f"/{_SYSTEM}/chained.timer": "z.timer",
        },
    )
    loader = _loader(context)

    assert [loader.unit_named(name) for name in ("z.timer", "chained.timer")] == [
        "y.timer",
        "y.timer",
    ]


def test_alias_chain_ending_without_a_file_falls_back_on_a_template_or_the_name(
    tmp_path: Path,
) -> None:
    """An instance takes the target's template, then its own; other names stay."""
    context = linked_context(
        tmp_path,
        {f"{_SYSTEM}/v@.timer": _DAILY, f"{_SYSTEM}/s@.timer": _DAILY},
        {
            f"/{_SYSTEM}/r@2.timer": "v@2.timer",
            f"/{_SYSTEM}/s@2.timer": "u@2.timer",
            f"/{_SYSTEM}/t@2.timer": "n@2.timer",
            f"/{_SYSTEM}/gone.timer": "missing.timer",
            f"/{_SYSTEM}/loop-a.timer": "loop-b.timer",
            f"/{_SYSTEM}/loop-b.timer": "loop-a.timer",
        },
    )
    loader = _loader(context)
    names = {
        "r@2.timer": "v@2.timer",
        "s@2.timer": "s@2.timer",
        "t@2.timer": "t@2.timer",
        "gone.timer": "gone.timer",
        "loop-a.timer": "loop-a.timer",
    }

    assert {name: loader.unit_named(name) for name in names} == names


def test_name_is_worked_out_once_however_often_it_is_asked_for(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Asking for a name a second time reads nothing more of the tree."""
    context = linked_context(
        tmp_path, {f"{_SYSTEM}/x.timer": _DAILY}, {f"/{_SYSTEM}/y.timer": "x.timer"}
    )
    loader = _loader(context)
    looked_up = _recorded(monkeypatch, context, "link_target")

    first = loader.unit_named("y.timer")
    after_first = len(looked_up)
    second = loader.unit_named("y.timer")

    assert after_first > 0
    assert (first, second, len(looked_up)) == ("x.timer", "x.timer", after_first)


def test_listings_answer_lookups_through_sets(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Drop-in folders, unit files and instance links are found without a scan."""
    wants = f"/{_SYSTEM}/timers.target.wants"
    context = linked_context(
        tmp_path,
        {
            f"{_SYSTEM}/job@.timer": _DAILY,
            f"{_SYSTEM}/job@.timer.d/x.conf": _AT_BOOT,
            f"{_VENDOR}/other.timer": _DAILY,
        },
        {f"{wants}/job@a.timer": f"/{_SYSTEM}/job@.timer"},
    )
    looked_up = _looked_up(monkeypatch, context)
    loader = _loader(context)

    links = manager_links(loader)
    sources = loader.sources(f"/{_SYSTEM}/job@.timer", "job@a.timer")

    assert links == {
        "job@a.timer": "timers.target.wants",
        "job@.timer": "timers.target.wants",
    }
    assert sources == [f"/{_SYSTEM}/job@.timer", f"/{_SYSTEM}/job@.timer.d/x.conf"]
    assert looked_up == []


def test_manager_links_are_unknown_when_the_tree_kept_no_links(tmp_path: Path) -> None:
    """A tree without a single link gives no answer on what a manager pulls in."""
    context = linux_context(tmp_path, {f"{_GLOBAL}/job.timer": ""})

    assert manager_links(_shared(context)) is None


def test_link_of_an_instance_also_names_its_template(tmp_path: Path) -> None:
    """A link named after an instance pulls in the template file it points to."""
    wants = f"/{_GLOBAL}/timers.target.wants"
    context = linked_context(
        tmp_path,
        {f"{_GLOBAL}/job@.timer": _DAILY, f"{_GLOBAL}/plain.timer": _DAILY},
        {
            f"{wants}/job@a.timer": f"/{_GLOBAL}/job@.timer",
            f"{wants}/plain.timer": f"/{_GLOBAL}/plain.timer",
        },
    )

    assert manager_links(_shared(context)) == {
        "job@a.timer": "timers.target.wants",
        "job@.timer": "timers.target.wants",
        "plain.timer": "timers.target.wants",
    }


def test_link_of_an_instance_names_a_template_known_by_its_drop_ins_alone(
    tmp_path: Path,
) -> None:
    """A template whose file the tree left behind is what an instance link pulls in."""
    wants = f"/{_SYSTEM}/timers.target.wants"
    context = linked_context(
        tmp_path,
        {f"{_SYSTEM}/job@.timer.d/x.conf": _AT_BOOT},
        {f"{wants}/job@a.timer": f"/{_SYSTEM}/job@.timer"},
    )
    loader = _loader(context)

    assert manager_links(loader) == {
        "job@a.timer": "timers.target.wants",
        "job@.timer": "timers.target.wants",
    }
    assert loader.loaded_from("job@a.timer") == f"/{_SYSTEM}/job@.timer"


def test_link_of_an_instance_with_a_unit_file_of_its_own_leaves_the_template_out(
    tmp_path: Path,
) -> None:
    """An instance loaded from a file of its own name is all that its link pulls in."""
    wants = f"/{_GLOBAL}/timers.target.wants"
    context = linked_context(
        tmp_path,
        {f"{_GLOBAL}/job@.timer": _DAILY, f"{_SHARED_CONFIG}/job@a.timer": _DAILY},
        {f"{wants}/job@a.timer": f"/{_SHARED_CONFIG}/job@a.timer"},
    )

    assert manager_links(_shared(context)) == {"job@a.timer": "timers.target.wants"}


def test_link_of_an_instance_whose_name_is_an_alias_names_its_template(
    tmp_path: Path,
) -> None:
    """An alias link gives an instance no file of its own, so it loads the template."""
    wants = f"/{_SYSTEM}/timers.target.wants"
    template = f"/{_VENDOR}/job@.timer"
    context = linked_context(
        tmp_path,
        {f"{_VENDOR}/job@.timer": _DAILY},
        {f"/{_SYSTEM}/job@a.timer": template, f"{wants}/job@a.timer": template},
    )

    assert manager_links(_loader(context)) == {
        "job@a.timer": "timers.target.wants",
        "job@.timer": "timers.target.wants",
    }


def test_link_of_a_masked_instance_leaves_its_template_out(tmp_path: Path) -> None:
    """A masked instance loads nothing, so its link pulls the template in nowhere."""
    wants = f"/{_SYSTEM}/timers.target.wants"
    context = linked_context(
        tmp_path,
        {f"{_VENDOR}/job@.timer": _DAILY},
        {
            f"/{_SYSTEM}/job@a.timer": "../../../dev/null",
            f"{wants}/job@a.timer": f"/{_VENDOR}/job@.timer",
        },
    )

    assert manager_links(_loader(context)) == {"job@a.timer": "timers.target.wants"}


def test_template_link_pulls_in_the_instance_named_after_its_folder_unit(
    tmp_path: Path,
) -> None:
    """A template linked from timers.target.wants pulls in its instance 'timers'."""
    context = linked_context(
        tmp_path,
        {f"{_VENDOR}/u@.timer": _DAILY, f"{_VENDOR}/u@timers.timer": _WEEKLY},
        {f"/{_SYSTEM}/timers.target.wants/u@.timer": f"/{_VENDOR}/u@.timer"},
    )

    links = manager_links(_loader(context))

    assert links == {"u@timers.timer": "timers.target.wants"}
    assert [
        enabled_state(f"/{_VENDOR}/{name}", links)
        for name in ("u@timers.timer", "u@.timer")
    ] == [_PULLED_IN_BY_TIMERS, _NOT_PULLED_IN]


@pytest.mark.parametrize(
    ("folder", "links"),
    [
        (
            "timers.target.wants",
            {
                "u@timers.timer": "timers.target.wants",
                "u@.timer": "timers.target.wants",
            },
        ),
        (
            "a@b.target.wants",
            {"u@b.timer": "a@b.target.wants", "u@.timer": "a@b.target.wants"},
        ),
        ("a@.target.wants", {"u@.timer": "a@.target.wants"}),
    ],
    ids=["prefix-of-the-folder-unit", "instance-of-the-folder-unit", "template-folder"],
)
def test_template_link_fills_in_the_instance_or_prefix_of_its_folder_unit(
    tmp_path: Path, folder: str, links: dict[str, str]
) -> None:
    """A template link takes the instance or prefix of a non-template folder unit."""
    context = linked_context(
        tmp_path,
        {f"{_VENDOR}/u@.timer": _DAILY},
        {f"/{_SYSTEM}/{folder}/u@.timer": f"/{_VENDOR}/u@.timer"},
    )

    assert manager_links(_loader(context)) == links


def test_link_named_after_an_alias_pulls_in_the_unit_the_alias_stands_for(
    tmp_path: Path,
) -> None:
    """A .wants link named after an alias, or an alias of a template, counts for it."""
    wants = f"/{_SYSTEM}/timers.target.wants"
    context = linked_context(
        tmp_path,
        {f"{_SYSTEM}/x.timer": _DAILY, f"{_VENDOR}/v@.timer": _DAILY},
        {
            f"/{_SYSTEM}/y.timer": "x.timer",
            f"{wants}/y.timer": f"/{_SYSTEM}/x.timer",
            f"/{_SYSTEM}/w@.timer": f"/{_VENDOR}/v@.timer",
            f"{wants}/w@3.timer": f"/{_VENDOR}/v@.timer",
        },
    )

    links = manager_links(_loader(context))

    assert links == {
        "y.timer": "timers.target.wants",
        "x.timer": "timers.target.wants",
        "w@3.timer": "timers.target.wants",
        "v@3.timer": "timers.target.wants",
        "v@.timer": "timers.target.wants",
    }
    assert enabled_state(f"/{_SYSTEM}/x.timer", links) == _PULLED_IN_BY_TIMERS


def test_link_named_after_an_alias_systemd_refuses_counts_for_its_own_name(
    tmp_path: Path,
) -> None:
    """A link named after a refused alias pulls in its own name, its target left out."""
    context = linked_context(
        tmp_path,
        {f"{_SYSTEM}/x.timer": _DAILY},
        {
            f"/{_SYSTEM}/q.socket": "x.timer",
            f"/{_SYSTEM}/sockets.target.wants/q.socket": f"/{_SYSTEM}/x.timer",
        },
    )

    links = manager_links(_loader(context))

    assert links == {"q.socket": "sockets.target.wants"}
    assert enabled_state(f"/{_SYSTEM}/x.timer", links) == _NOT_PULLED_IN


def test_unit_several_links_pull_in_takes_the_folder_of_the_first(
    tmp_path: Path,
) -> None:
    """The first link in the folders' order names the folder, for every manager."""
    template = f"/{_GLOBAL}/agent@.service"
    context = linked_context(
        tmp_path,
        {
            f"{_GLOBAL}/agent@.service": _run("/usr/bin/agent %i"),
            f"{_GLOBAL}/x.service": _run("/usr/bin/x"),
            f"{_OWN}/own.service": _run("/home/alice/bin/own"),
        },
        {
            f"/{_GLOBAL}/default.target.wants/agent@one.service": template,
            f"/{_GLOBAL}/timers.target.wants/agent@two.service": template,
            f"/{_GLOBAL}/y.service": "x.service",
            f"/{_GLOBAL}/default.target.wants/y.service": "../y.service",
            f"/{_GLOBAL}/timers.target.wants/x.service": "../x.service",
        },
    )

    links = manager_links(_shared(context)) or {}

    assert (links["agent@.service"], links["x.service"]) == (
        "default.target.wants",
        "default.target.wants",
    )
    assert _account_links(context).state(template) == _PULLED_IN_BY_DEFAULT


def test_links_below_homes_name_each_home_that_links_a_unit(tmp_path: Path) -> None:
    """A unit two accounts enabled names both homes, in the order of the accounts."""
    own_wants = f"/{_OWN}/default.target.wants"
    root_wants = f"/{_ROOT_OWN}/default.target.wants"
    context = linked_context(
        tmp_path,
        {
            f"{_GLOBAL}/syncthing.service": _run("/usr/bin/syncthing"),
            f"{_GLOBAL}/dbus.service": _run("/usr/bin/dbus-daemon"),
        },
        {
            f"{own_wants}/syncthing.service": f"/{_GLOBAL}/syncthing.service",
            f"{own_wants}/dbus.service": f"/{_GLOBAL}/dbus.service",
            f"{root_wants}/syncthing.service": f"/{_GLOBAL}/syncthing.service",
        },
    )

    assert _linked(context) == {
        "dbus.service": ["default.target.wants below /home/alice"],
        "syncthing.service": [
            "default.target.wants below /root",
            "default.target.wants below /home/alice",
        ],
    }


def test_link_below_a_home_named_after_a_shared_alias_pulls_in_its_unit(
    tmp_path: Path,
) -> None:
    """A home's link named after an alias of a shared unit names that unit."""
    context = linked_context(
        tmp_path,
        {f"{_GLOBAL}/x.service": _run("/usr/bin/x")},
        {
            f"/{_GLOBAL}/y.service": "x.service",
            f"/{_OWN}/default.target.wants/y.service": f"/{_GLOBAL}/x.service",
        },
    )

    assert _linked(context) == {"x.service": ["default.target.wants below /home/alice"]}


def test_instance_links_below_a_home_name_it_once_at_the_template(
    tmp_path: Path,
) -> None:
    """Two instances an account enabled pull the shared template in for its home."""
    wants = f"/{_OWN}/default.target.wants"
    template = f"/{_GLOBAL}/agent@.service"
    context = linked_context(
        tmp_path,
        {f"{_GLOBAL}/agent@.service": _run("/usr/bin/agent %i")},
        {
            f"{wants}/agent@one.service": template,
            f"{wants}/agent@two.service": template,
        },
    )

    linked = _linked(context)

    assert linked == {
        "agent@one.service": ["default.target.wants below /home/alice"],
        "agent@.service": ["default.target.wants below /home/alice"],
        "agent@two.service": ["default.target.wants below /home/alice"],
    }
    assert enabled_state(template, None, linked["agent@.service"]) == (
        _PULLED_IN_THROUGH.format("default.target.wants below /home/alice")
    )


def test_link_to_a_unit_the_account_keeps_a_file_for_stays_with_the_account(
    tmp_path: Path,
) -> None:
    """An account that replaces a shared unit enables its own file, and that alone."""
    wants = f"/{_OWN}/default.target.wants"
    context = linked_context(
        tmp_path,
        {
            f"{_GLOBAL}/syncthing.service": _run("/usr/bin/syncthing"),
            f"{_OWN}/syncthing.service": _run("/home/alice/bin/syncthing"),
            f"{_GLOBAL}/agent@.service": _run("/usr/bin/agent %i"),
            f"{_OWN}/agent@one.service": _run("/home/alice/bin/agent"),
        },
        {
            f"{wants}/syncthing.service": f"/{_OWN}/syncthing.service",
            f"{wants}/agent@one.service": f"/{_OWN}/agent@one.service",
            f"{wants}/gone.service": f"/{_GLOBAL}/gone.service",
            f"{wants}/job.timer": f"/{_GLOBAL}/job.timer",
        },
    )

    assert _linked(context) == {}


def test_home_at_the_root_folder_keeps_its_units_in_its_own_unit_folders(
    tmp_path: Path,
) -> None:
    """An account whose home is / owns the units below /.config and /.local alone."""
    own_timer = f"{_ROOT_FOLDER_OWN}/own.timer"
    vendor_timer = f"/{_GLOBAL}/vendor.timer"
    context = linked_context(
        tmp_path,
        {
            "etc/passwd": ACCOUNTS + "daemon:x:2:2::/:/usr/bin/nologin\n",
            own_timer.lstrip("/"): _DAILY,
            vendor_timer.lstrip("/"): _WEEKLY,
        },
        {f"{_ROOT_FOLDER_OWN}/timers.target.wants/vendor.timer": vendor_timer},
    )
    home, search, _ = _manager(context, "daemon")

    below = [
        lies_below(home, search, search.sources(path, path.rpartition("/")[2]))
        for path in (own_timer, vendor_timer)
    ]

    assert list(links_below(home, search)) == [
        ("vendor.timer", "timers.target.wants below /")
    ]
    assert below == [True, False]


def test_instance_links_are_grouped_by_the_template_they_load(tmp_path: Path) -> None:
    """Instance links are kept by the template they load from; others are left out."""
    wants = f"/{_GLOBAL}/default.target.wants"
    context = linked_context(
        tmp_path,
        {
            f"{_GLOBAL}/agent@.service": _run("/usr/bin/agent %i"),
            f"{_GLOBAL}/agent@own.service": _run("/usr/bin/own"),
        },
        {
            f"{wants}/agent@one.service": f"/{_GLOBAL}/agent@.service",
            f"{wants}/agent@own.service": f"/{_GLOBAL}/agent@own.service",
        },
    )
    shared = _shared(context)

    grouped = instance_links(shared, manager_links(shared) or {})

    assert grouped == {
        "agent@.service": [("agent@one.service", "default.target.wants")]
    }


def test_account_links_name_own_and_shared_links_of_its_manager(
    tmp_path: Path,
) -> None:
    """An account's manager follows the links below its home and the shared ones."""
    context = linked_context(
        tmp_path,
        {
            f"{_GLOBAL}/vendor.service": _run("/usr/bin/vendor"),
            f"{_OWN}/vendor.service": _run("/home/alice/bin/vendor"),
            f"{_OWN}/own.service": _run("/home/alice/bin/own"),
            f"{_OWN}/idle.service": _run("/home/alice/bin/idle"),
        },
        {
            f"/{_GLOBAL}/default.target.wants/vendor.service": (
                f"/{_GLOBAL}/vendor.service"
            ),
            f"/{_OWN}/default.target.wants/own.service": f"/{_OWN}/own.service",
        },
    )
    account_links = _account_links(context)

    names = ("vendor.service", "own.service", "idle.service")
    assert [account_links.state(f"/{_OWN}/{name}") for name in names] == [
        _PULLED_IN_BY_DEFAULT,
        _PULLED_IN_BY_DEFAULT,
        _NOT_PULLED_IN,
    ]


def test_account_links_count_an_own_link_named_after_an_alias_for_its_unit(
    tmp_path: Path,
) -> None:
    """A link below a home named after the account's own alias pulls its unit in."""
    context = linked_context(
        tmp_path,
        {f"{_OWN}/x.service": _run("/home/alice/bin/x")},
        {
            f"/{_OWN}/y.service": "x.service",
            f"/{_OWN}/default.target.wants/y.service": f"/{_OWN}/x.service",
        },
    )

    account_links = _account_links(context)

    assert account_links.state(f"/{_OWN}/x.service") == _PULLED_IN_BY_DEFAULT


def test_account_unit_named_like_a_shared_alias_takes_the_shared_link_of_that_name(
    tmp_path: Path,
) -> None:
    """A shared link named after an alias pulls in an account's file of that name."""
    context = linked_context(
        tmp_path,
        {
            f"{_GLOBAL}/x.service": _run("/usr/bin/x"),
            f"{_OWN}/y.service": _run("/home/alice/bin/y"),
        },
        {
            f"/{_GLOBAL}/y.service": "x.service",
            f"/{_GLOBAL}/default.target.wants/y.service": "../x.service",
        },
    )

    account_links = _account_links(context)

    assert account_links.state(f"/{_OWN}/y.service") == _PULLED_IN_BY_DEFAULT
    assert enabled_state(f"/{_GLOBAL}/x.service", manager_links(_shared(context))) == (
        _PULLED_IN_BY_DEFAULT
    )


def test_account_files_shadowing_a_shared_alias_and_its_target_take_its_link_alone(
    tmp_path: Path,
) -> None:
    """The link of a shadowed shared alias pulls in the account's file alone."""
    context = linked_context(
        tmp_path,
        {
            f"{_GLOBAL}/a.timer": _DAILY,
            f"{_OWN}/c.timer": "[Timer]\nOnCalendar=hourly\n",
            f"{_OWN}/a.timer": _WEEKLY,
        },
        {
            f"/{_GLOBAL}/c.timer": "a.timer",
            f"/{_GLOBAL}/timers.target.wants/c.timer": "../a.timer",
        },
    )

    account_links = _account_links(context)

    names = ("a.timer", "c.timer")
    assert [account_links.state(f"/{_OWN}/{name}") for name in names] == [
        _NOT_PULLED_IN,
        _PULLED_IN_BY_TIMERS,
    ]
    assert enabled_state(f"/{_GLOBAL}/a.timer", manager_links(_shared(context))) == (
        _PULLED_IN_BY_TIMERS
    )


def test_account_alias_maps_a_shared_link_onto_the_unit_it_names(
    tmp_path: Path,
) -> None:
    """An account's own alias of a shared link's name pulls in its target for it."""
    context = linked_context(
        tmp_path,
        {
            f"{_GLOBAL}/x.service": _run("/usr/bin/x"),
            f"{_GLOBAL}/y.service": _run("/usr/bin/y"),
            f"{_OWN}/x.service.d/hook.conf": _run("/home/alice/bin/hook"),
        },
        {
            f"/{_OWN}/y.service": f"/{_GLOBAL}/x.service",
            f"/{_GLOBAL}/default.target.wants/y.service": "../y.service",
        },
    )

    account_links = _account_links(context)

    assert account_links.state(f"/{_GLOBAL}/x.service") == _PULLED_IN_BY_DEFAULT
    assert enabled_state(f"/{_GLOBAL}/x.service", manager_links(_shared(context))) == (
        _NOT_PULLED_IN
    )


def test_shared_link_into_an_account_folder_is_an_alias_for_that_account_alone(
    tmp_path: Path,
) -> None:
    """A shared link into a home's unit folder is an alias for that home's manager."""
    control_timer = "/home/alice/.config/systemd/user.control/x.timer"
    context = linked_context(
        tmp_path,
        {
            control_timer.lstrip("/"): _DAILY,
            f"{_ROOT_OWN}/own.timer": _DAILY,
        },
        {
            f"/{_GLOBAL}/y.timer": control_timer,
            f"/{_GLOBAL}/timers.target.wants/y.timer": f"/{_GLOBAL}/y.timer",
        },
    )

    states = [
        _account_links(context, account).state(control_timer)
        for account in ("alice", "root")
    ]

    assert states == [_PULLED_IN_BY_TIMERS, _NOT_PULLED_IN]


def test_shared_link_an_account_maps_anew_counts_where_it_comes_first(
    tmp_path: Path,
) -> None:
    """The first shared link pulling a unit in names the folder, mapped anew or kept."""
    context = linked_context(
        tmp_path,
        {f"{_GLOBAL}/x.service": _run("/usr/bin/x")},
        {
            f"/{_OWN}/b.service": f"/{_GLOBAL}/x.service",
            f"/{_GLOBAL}/default.target.wants/b.service": f"/{_GLOBAL}/x.service",
            f"/{_GLOBAL}/timers.target.wants/x.service": f"/{_GLOBAL}/x.service",
        },
    )

    account_links = _account_links(context)

    assert account_links.state(f"/{_GLOBAL}/x.service") == _PULLED_IN_BY_DEFAULT
    assert enabled_state(f"/{_GLOBAL}/x.service", manager_links(_shared(context))) == (
        _PULLED_IN_BY_TIMERS
    )


def test_shared_links_are_resolved_once_for_every_account(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A second account's manager lists no shared dependency folder again."""
    wants = f"/{_GLOBAL}/default.target.wants"
    context = linked_context(
        tmp_path,
        {
            f"{_GLOBAL}/vendor.service": _run("/usr/bin/vendor"),
            f"{_OWN}/own.service": _run("/home/alice/bin/own"),
            f"{_ROOT_OWN}/own.service": _run("/root/bin/own"),
        },
        {f"{wants}/vendor.service": f"/{_GLOBAL}/vendor.service"},
    )
    listed = _recorded(monkeypatch, context, "list_names")
    shared = _shared(context)
    links = manager_links(shared)
    listings: list[int] = []

    for home in _homes(context):
        search = shared.beside(user_unit_directories(home.account.home))
        AccountLinks(home, search, links)
        listings.append(listed.count(wants))

    first, second = listings
    assert second == first


def _counted_resolutions(monkeypatch: pytest.MonkeyPatch) -> list[str]:
    """Record the name of every resolution a unit loader works out from here on."""
    resolutions: list[str] = []
    fragment = UnitLoader._fragment

    def counted(loader: UnitLoader, name: str) -> object:
        """Note the name and resolve it as the loader does."""
        resolutions.append(name)
        return fragment(loader, name)

    monkeypatch.setattr(UnitLoader, "_fragment", counted)
    return resolutions


def _account_costs(
    monkeypatch: pytest.MonkeyPatch, context: LinuxContext, units_asked: list[str]
) -> tuple[list[list[str]], list[tuple[int, int]]]:
    """Return each account's states of some units, its resolutions and node visits."""
    shared = _shared(context)
    shared_links = manager_links(shared)
    shared.beside(GLOBAL_USER_UNIT_DIRECTORIES).link_index()
    resolutions = _counted_resolutions(monkeypatch)
    visits: list[int] = []
    first_below = units._ForestView._first_below

    def visited(view: units._ForestView, node: int) -> int | None:
        """Note the node and find its first link as the view does."""
        visits.append(node)
        return first_below(view, node)

    monkeypatch.setattr(units._ForestView, "_first_below", visited)
    states: list[list[str]] = []
    counts: list[tuple[int, int]] = []
    for home in _homes(context):
        resolutions.clear()
        visits.clear()
        search = shared.beside(user_unit_directories(home.account.home))
        account_links = AccountLinks(home, search, shared_links)
        states.append([account_links.state(unit) for unit in units_asked])
        counts.append((len(resolutions), len(visits)))
    return states, counts


def test_accounts_shadowing_a_name_many_shared_links_reach_resolve_it_once(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Shared links that reach one shadowed name cost each account one resolution."""
    files = {
        f"{_GLOBAL}/x.service": _run("/usr/bin/x"),
        f"{_OWN}/hub.service": _run("/home/alice/bin/hub"),
        f"{_ROOT_OWN}/hub.service": _run("/root/bin/hub"),
    }
    links = {f"/{_GLOBAL}/hub.service": "x.service"}
    for number in range(_MANY_LINKS):
        links[f"/{_GLOBAL}/s{number}.service"] = "hub.service"
        links[f"/{_GLOBAL}/default.target.wants/s{number}.service"] = "../x.service"
    links[f"/{_GLOBAL}/timers.target.wants/x.service"] = "../x.service"
    context = linked_context(tmp_path, files, links)

    states, counts = _account_costs(
        monkeypatch, context, [f"/{_GLOBAL}/hub.service", f"/{_GLOBAL}/x.service"]
    )

    assert states == [[_PULLED_IN_BY_DEFAULT, _PULLED_IN_BY_TIMERS]] * 2
    assert max(max(each) for each in counts) < _MANY_LINKS
    assert enabled_state(f"/{_GLOBAL}/x.service", manager_links(_shared(context))) == (
        _PULLED_IN_BY_DEFAULT
    )


@pytest.mark.parametrize(
    ("files", "links", "state"),
    [
        pytest.param(
            {
                f"{_GLOBAL}/hub@.service": _run("/usr/bin/hub"),
                f"{_OWN}/hub@1.service": _run("/home/alice/bin/hub"),
                f"{_ROOT_OWN}/hub@1.service": _run("/root/bin/hub"),
            },
            {},
            _PULLED_IN_BY_DEFAULT,
            id="template",
        ),
        pytest.param(
            {
                f"{_OWN}/hub@1.service": _run("/home/alice/bin/hub"),
                f"{_ROOT_OWN}/hub@1.service": _run("/root/bin/hub"),
            },
            {},
            _PULLED_IN_BY_DEFAULT,
            id="no_template",
        ),
        pytest.param(
            {f"{_GLOBAL}/hub@1.service": _run("/usr/bin/hub")},
            {
                f"/{_OWN}/hub@1.service": "gone@1.service",
                f"/{_ROOT_OWN}/hub@1.service": "gone@1.service",
            },
            _NOT_PULLED_IN,
            id="no_file",
        ),
    ],
)
def test_accounts_shadowing_an_instance_many_instance_aliases_reach_resolve_it_once(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    files: dict[str, str],
    links: dict[str, str],
    state: str,
) -> None:
    """Instance aliases of many templates reaching a shadowed instance cost little."""
    files = {**files, f"{_GLOBAL}/x.service": _run("/usr/bin/x")}
    links = dict(links)
    for number in range(_MANY_LINKS):
        links[f"/{_GLOBAL}/t{number}@1.service"] = "hub@1.service"
        links[f"/{_GLOBAL}/default.target.wants/t{number}@1.service"] = "../x.service"
    links[f"/{_GLOBAL}/timers.target.wants/x.service"] = "../x.service"
    context = linked_context(tmp_path, files, links)

    states, counts = _account_costs(
        monkeypatch, context, [f"/{_OWN}/hub@1.service", f"/{_GLOBAL}/x.service"]
    )

    assert states == [[state, _PULLED_IN_BY_TIMERS]] * 2
    assert max(max(each) for each in counts) < _MANY_LINKS


def test_accounts_shadowing_two_names_of_a_chain_visit_few_links(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Links reaching a shadowed name past another shadowed one cost little."""
    files = {f"{_GLOBAL}/x.service": _run("/usr/bin/x")}
    for own in (_OWN, _ROOT_OWN):
        files[f"{own}/mid@1.service"] = _run("/opt/mid")
        files[f"{own}/hub@1.service"] = _run("/opt/hub")
    links = {f"/{_GLOBAL}/mid@1.service": "hub@1.service"}
    for number in range(_MANY_LINKS):
        links[f"/{_GLOBAL}/t{number}@1.service"] = "mid@1.service"
        links[f"/{_GLOBAL}/default.target.wants/t{number}@1.service"] = "../x.service"
    context = linked_context(tmp_path, files, links)

    states, counts = _account_costs(
        monkeypatch, context, [f"/{_OWN}/hub@1.service", f"/{_OWN}/mid@1.service"]
    )

    assert states == [[_NOT_PULLED_IN, _PULLED_IN_BY_DEFAULT]] * 2
    assert max(max(each) for each in counts) < _MANY_LINKS


def test_accounts_shadowing_a_template_many_shared_templates_alias_resolve_it_once(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Shared templates aliasing one shadowed template cost each account little."""
    files = {
        f"{_GLOBAL}/hub@.service": _run("/usr/bin/hub"),
        f"{_OWN}/hub@.service": _run("/home/alice/bin/hub"),
        f"{_ROOT_OWN}/hub@.service": _run("/root/bin/hub"),
    }
    links: dict[str, str] = {}
    for number in range(_MANY_LINKS):
        links[f"/{_GLOBAL}/t{number}@.service"] = "hub@.service"
        links[f"/{_GLOBAL}/default.target.wants/t{number}@1.service"] = (
            f"../t{number}@.service"
        )
    context = linked_context(tmp_path, files, links)

    states, counts = _account_costs(
        monkeypatch, context, [f"/{_OWN}/hub@.service", f"/{_OWN}/hub@1.service"]
    )

    assert states == [[_PULLED_IN_BY_DEFAULT, _PULLED_IN_BY_DEFAULT]] * 2
    assert max(resolutions for resolutions, _ in counts) < _MANY_LINKS


def test_shadowed_instance_leading_nowhere_sends_each_link_to_its_own_template(
    tmp_path: Path,
) -> None:
    """Links whose walk an account ends without a file each load their own template."""
    links = {f"/{_OWN}/hub@1.service": "gone@1.service"}
    files = {f"{_GLOBAL}/hub@1.service": _run("/usr/bin/hub")}
    for number in range(2):
        files[f"{_GLOBAL}/t{number}@.service"] = _run(f"/usr/bin/t{number}")
        links[f"/{_GLOBAL}/t{number}@1.service"] = "hub@1.service"
        links[f"/{_GLOBAL}/default.target.wants/t{number}@1.service"] = (
            "../hub@1.service"
        )
    context = linked_context(tmp_path, files, links)

    account_links = _account_links(context)
    states = [
        account_links.state(f"/{_GLOBAL}/{name}")
        for name in ("t0@.service", "t1@.service", "hub@1.service")
    ]

    assert states == [_PULLED_IN_BY_DEFAULT, _PULLED_IN_BY_DEFAULT, _NOT_PULLED_IN]


def test_account_template_of_its_own_loads_where_a_shared_template_aliases_another(
    tmp_path: Path,
) -> None:
    """An account's a@.service takes the link a@1 the shared a@.service sends to b@."""
    context = linked_context(
        tmp_path,
        {
            f"{_GLOBAL}/b@.service": _run("/usr/bin/b"),
            f"{_OWN}/a@.service": _run("/home/alice/bin/a"),
            f"{_ROOT_OWN}/other.service": _run("/root/bin/other"),
        },
        {
            f"/{_GLOBAL}/a@.service": "b@.service",
            f"/{_GLOBAL}/default.target.wants/a@1.service": "../a@.service",
        },
    )
    names = ("a@.service", "b@.service")

    states = {
        account: [
            _account_links(context, account).state(f"/{_GLOBAL}/{name}")
            for name in names
        ]
        for account in ("alice", "root")
    }

    assert states == {
        "alice": [_PULLED_IN_BY_DEFAULT, _NOT_PULLED_IN],
        "root": [_NOT_PULLED_IN, _PULLED_IN_BY_DEFAULT],
    }


def test_link_loading_a_template_by_its_own_walk_comes_before_a_later_dead_end(
    tmp_path: Path,
) -> None:
    """An alias link reaching the template counts ahead of a later instance link."""
    context = linked_context(
        tmp_path,
        {
            f"{_GLOBAL}/t@.service": _run("/usr/bin/t"),
            f"{_OWN}/other.service": _run("/home/alice/bin/other"),
        },
        {
            f"/{_GLOBAL}/a@1.service": "t@.service",
            f"/{_GLOBAL}/basic.target.wants/a@1.service": "../t@.service",
            f"/{_GLOBAL}/default.target.wants/t@2.service": "../t@.service",
        },
    )

    state = _account_links(context).state(f"/{_GLOBAL}/t@.service")

    assert state == _PULLED_IN_THROUGH.format("basic.target.wants")


def test_shared_link_past_a_name_the_account_shadows_gives_way_to_the_next_one(
    tmp_path: Path,
) -> None:
    """An alias chain an account bends at one name leaves the next chain to count."""
    context = linked_context(
        tmp_path,
        {
            f"{_GLOBAL}/x.service": _run("/usr/bin/x"),
            f"{_OWN}/hub.service": _run("/home/alice/bin/hub"),
        },
        {
            f"/{_GLOBAL}/hub.service": "x.service",
            f"/{_GLOBAL}/side.service": "x.service",
            f"/{_GLOBAL}/s.service": "hub.service",
            f"/{_GLOBAL}/t.service": "side.service",
            f"/{_GLOBAL}/basic.target.wants/s.service": "../x.service",
            f"/{_GLOBAL}/default.target.wants/t.service": "../x.service",
            f"/{_GLOBAL}/timers.target.wants/x.service": "../x.service",
        },
    )

    account_links = _account_links(context)

    assert [
        account_links.state(f"/{_GLOBAL}/{name}")
        for name in ("hub.service", "x.service")
    ] == [
        _PULLED_IN_THROUGH.format("basic.target.wants"),
        _PULLED_IN_BY_DEFAULT,
    ]
    assert enabled_state(f"/{_GLOBAL}/x.service", manager_links(_shared(context))) == (
        _PULLED_IN_THROUGH.format("basic.target.wants")
    )


def test_account_links_count_an_instance_link_renamed_by_an_aliased_template(
    tmp_path: Path,
) -> None:
    """A shared instance link of an aliased template pulls in the target's instance."""
    context = linked_context(
        tmp_path,
        {
            f"{_GLOBAL}/v@.timer": _DAILY,
            f"{_GLOBAL}/t@own.timer": _WEEKLY,
            f"{_OWN}/w@.timer": _WEEKLY,
            f"{_ROOT_OWN}/other.timer": _WEEKLY,
        },
        {
            f"/{_GLOBAL}/w@.timer": "v@.timer",
            f"/{_GLOBAL}/timers.target.wants/w@3.timer": "../v@.timer",
            f"/{_GLOBAL}/default.target.wants/t@own.timer": "../t@own.timer",
        },
    )
    names = ("v@3.timer", "v@3.timer", "t@own.timer")

    states: dict[str, list[str]] = {}
    for account in ("alice", "root"):
        account_links = _account_links(context, account)
        states[account] = [account_links.state(f"/{_GLOBAL}/{name}") for name in names]

    assert states == {
        "alice": [_NOT_PULLED_IN, _NOT_PULLED_IN, _PULLED_IN_BY_DEFAULT],
        "root": [_PULLED_IN_BY_TIMERS, _PULLED_IN_BY_TIMERS, _PULLED_IN_BY_DEFAULT],
    }


@pytest.mark.parametrize(
    ("files", "links", "state"),
    [
        pytest.param(
            {f"{_OWN}/agent@.service": _run("/home/alice/bin/agent")},
            {
                f"/{_OWN}/default.target.wants/agent@one.service": (
                    f"/{_OWN}/agent@.service"
                )
            },
            _PULLED_IN_BY_DEFAULT,
            id="own-instance-link",
        ),
        pytest.param(
            {
                f"{_GLOBAL}/agent@.service": _run("/usr/bin/agent"),
                f"{_OWN}/agent@.service": _run("/home/alice/bin/agent"),
            },
            {
                f"/{_GLOBAL}/default.target.wants/agent@one.service": (
                    f"/{_GLOBAL}/agent@.service"
                )
            },
            _PULLED_IN_BY_DEFAULT,
            id="shared-instance-link",
        ),
        pytest.param(
            {
                f"{_GLOBAL}/agent@.service": _run("/usr/bin/agent"),
                f"{_OWN}/agent@.service": _run("/home/alice/bin/agent"),
                f"{_OWN}/agent@one.service": _run("/home/alice/bin/one"),
            },
            {
                f"/{_GLOBAL}/default.target.wants/agent@one.service": (
                    f"/{_GLOBAL}/agent@.service"
                )
            },
            _NOT_PULLED_IN,
            id="instance-the-account-replaces",
        ),
    ],
)
def test_account_links_count_an_instance_where_its_manager_loads_the_template(
    tmp_path: Path, files: dict[str, str], links: dict[str, str], state: str
) -> None:
    """A template is enabled for an account where an instance link loads it there."""
    account_links = _account_links(linked_context(tmp_path, files, links))

    assert account_links.state(f"/{_OWN}/agent@.service") == state


def test_account_links_are_unknown_where_the_tree_kept_no_links(tmp_path: Path) -> None:
    """An account's manager without any link kept leaves the state of a unit unsaid."""
    context = linux_context(tmp_path, {f"{_OWN}/own.service": _run("/opt/own")})

    account_links = _account_links(context)

    assert account_links.state(f"/{_OWN}/own.service") == ""


def test_enabled_state_is_empty_when_the_tree_kept_no_links() -> None:
    """Without recorded links the state of a unit is unknown and stays unsaid."""
    assert enabled_state("/etc/systemd/user/job.timer", None) == ""


@pytest.mark.parametrize(
    ("links", "state"),
    [
        (None, _PULLED_IN_THROUGH.format("timers.target.wants below /home/alice")),
        (
            {"other.timer": "timers.target.wants"},
            _PULLED_IN_THROUGH.format("timers.target.wants below /home/alice"),
        ),
        (
            {"job.timer": "basic.target.wants"},
            _PULLED_IN_THROUGH.format("basic.target.wants"),
        ),
    ],
)
def test_enabled_state_names_the_home_whose_link_pulls_a_shared_unit_in(
    links: dict[str, str] | None, state: str
) -> None:
    """A link of the search path is named alone; else those below homes are named."""
    below_homes = ["timers.target.wants below /home/alice"]

    assert enabled_state("/etc/systemd/user/job.timer", links, below_homes) == state


def test_enabled_state_of_a_unit_no_home_links_follows_the_shared_links() -> None:
    """A shared unit no home's link pulls in takes the state its shared links give."""
    assert enabled_state("/etc/systemd/user/job.timer", None, []) == ""
    assert (
        enabled_state("/etc/systemd/user/job.timer", {"x.timer": "y.wants"}, [])
        == _NOT_PULLED_IN
    )


def test_enabled_state_names_the_directory_that_links_the_unit() -> None:
    """A unit linked from a .wants directory is stated as pulled in through it."""
    state = enabled_state(
        "/etc/systemd/user/job.timer", {"job.timer": "timers.target.wants"}
    )

    assert state == _PULLED_IN_BY_TIMERS


def test_enabled_state_says_when_no_link_pulls_the_unit_in() -> None:
    """A unit that none of the kept links names is left for something else to start."""
    state = enabled_state(
        "/etc/systemd/user/job.timer", {"other.timer": "timers.target.wants"}
    )

    assert state == _NOT_PULLED_IN


def test_lingering_note_names_the_account_that_has_a_linger_file(
    tmp_path: Path,
) -> None:
    """An account with a linger file gets the note; one without gets nothing."""
    files = {"var/lib/systemd/linger/alice": ""}
    filesystem = linux_context(tmp_path, files).filesystem

    assert lingering_note(filesystem, "alice") == (
        " Lingering is enabled for alice, so this user manager starts at boot "
        "without a login."
    )
    assert lingering_note(filesystem, "root") == ""


@pytest.mark.parametrize(
    ("name", "below"),
    [
        ("own.service", True),
        ("extended.service", True),
        ("vendor.service", False),
        ("empty.service", False),
        ("hidden.service", False),
        ("ghost.service", False),
    ],
)
def test_unit_lies_below_a_home_by_its_file_or_a_drop_in_file(
    tmp_path: Path, name: str, below: bool
) -> None:
    """A unit counts for a home that holds its file or a drop-in file it reads."""
    files = {
        f"{_OWN}/own.service": _run("/home/alice/bin/own"),
        f"{_GLOBAL}/extended.service": _run("/usr/bin/extended"),
        f"{_OWN}/extended.service.d/hook.conf": _run("/home/alice/bin/hook"),
        f"{_GLOBAL}/vendor.service": _run("/usr/bin/vendor"),
        f"{_SHARED_CONFIG}/vendor.service.d/hook.conf": _run("/opt/hook"),
        f"{_GLOBAL}/empty.service": _run("/usr/bin/empty"),
        f"{_GLOBAL}/hidden.service": _run("/usr/bin/hidden"),
        f"{_OWN}/hidden.service.d/.hook.conf": _run("/home/alice/bin/hook"),
        f"{_OWN}/ghost.service.d/notes.txt": "",
    }
    context = linux_context(tmp_path, files)
    (tmp_path / "image" / _OWN / "empty.service.d").mkdir()
    home, search, _ = _manager(context)
    unit = search.loaded_from(name)

    assert unit is not None
    assert lies_below(home, search, search.sources(unit, name)) is below


def test_unit_lies_below_a_home_by_a_drop_in_file_of_its_template(
    tmp_path: Path,
) -> None:
    """The drop-in file an account keeps for a template counts for each instance."""
    files = {
        f"{_OWN}/beacon@.service.d/hook.conf": _run("/home/alice/bin/hook"),
        f"{_GLOBAL}/beacon@x.service": _run("/usr/bin/beacon"),
        f"{_GLOBAL}/other@x.service": _run("/usr/bin/other"),
    }
    home, search, _ = _manager(linux_context(tmp_path, files))

    names = ("beacon@x.service", "other@x.service")
    assert [
        lies_below(home, search, search.sources(f"/{_GLOBAL}/{name}", name))
        for name in names
    ] == [True, False]


def test_directory_named_like_a_unit_leaves_the_vendor_file_in_force(
    tmp_path: Path,
) -> None:
    """A folder under a unit's name in /etc holds no unit; the vendor file loads."""
    context = linux_context(
        tmp_path,
        {
            f"{_SYSTEM}/demo.service/inner": _run("/opt/inner"),
            f"{_VENDOR}/demo.service": _run("/opt/demo"),
        },
    )

    assert _loader(context).unit_file("demo.service") == f"/{_VENDOR}/demo.service"


def test_fifo_named_like_a_unit_leaves_the_vendor_file_in_force(
    tmp_path: Path,
) -> None:
    """A FIFO a bodyfile records under a unit's name holds no unit file."""
    bodyfile = tmp_path / "body.txt"
    lines = [
        body_line(f"/{_SYSTEM}", "drwxr-xr-x"),
        body_line(f"/{_SYSTEM}/demo.service", "prw-r--r--"),
    ]
    bodyfile.write_text("\n".join(lines) + "\n", encoding="utf-8", newline="\n")
    context = linux_context(
        tmp_path, {f"{_VENDOR}/demo.service": _run("/opt/demo")}, bodyfile
    )

    assert _loader(context).unit_file("demo.service") == f"/{_VENDOR}/demo.service"


def test_type_and_dash_prefix_drop_ins_are_read_for_a_unit(tmp_path: Path) -> None:
    """service.d and the foo-.service.d folders apply to foo-bar.service."""
    unit_file = f"/{_VENDOR}/foo-bar.service"
    context = linux_context(
        tmp_path,
        {
            unit_file.lstrip("/"): _run("/opt/foo"),
            f"{_SYSTEM}/service.d/a.conf": _run("/opt/a"),
            f"{_VENDOR}/foo-.service.d/b.conf": _run("/opt/b"),
            f"{_SYSTEM}/other.service.d/c.conf": _run("/opt/c"),
        },
    )
    loader = _loader(context)

    assert loader.sources(unit_file, "foo-bar.service") == [
        unit_file,
        f"/{_SYSTEM}/service.d/a.conf",
        f"/{_VENDOR}/foo-.service.d/b.conf",
    ]
    assert loader.unit_file("foo-.service") is None


def test_drop_ins_of_an_alias_name_are_read_for_the_unit_it_names(
    tmp_path: Path,
) -> None:
    """y.timer.d applies to x.timer when y.timer is a valid alias link of it."""
    unit_file = f"/{_SYSTEM}/x.timer"
    context = linked_context(
        tmp_path,
        {
            unit_file.lstrip("/"): _DAILY,
            f"{_SYSTEM}/y.timer.d/a.conf": _WEEKLY,
            f"{_SYSTEM}/z.timer.d/b.conf": _AT_BOOT,
        },
        {f"/{_SYSTEM}/y.timer": "x.timer"},
    )

    sources = _loader(context).sources(unit_file, "x.timer")

    assert sources == [unit_file, f"/{_SYSTEM}/y.timer.d/a.conf"]


def test_drop_ins_of_an_aliased_template_are_read_for_its_instance(
    tmp_path: Path,
) -> None:
    """y@.timer aliasing x@.timer lends its instance folder y@a.timer.d to x@a.timer."""
    unit_file = f"/{_SYSTEM}/x@.timer"
    context = linked_context(
        tmp_path,
        {
            unit_file.lstrip("/"): _DAILY,
            f"{_SYSTEM}/y@a.timer.d/a.conf": _WEEKLY,
            f"{_SYSTEM}/y@b.timer.d/b.conf": _AT_BOOT,
        },
        {f"/{_SYSTEM}/y@.timer": "x@.timer"},
    )

    sources = _loader(context).sources(unit_file, "x@a.timer")

    assert sources == [unit_file, f"/{_SYSTEM}/y@a.timer.d/a.conf"]


def test_drop_ins_of_an_alias_leading_to_no_file_stay_with_its_own_name(
    tmp_path: Path,
) -> None:
    """y.timer.d of an alias to an absent gone.timer is read for y.timer alone."""
    context = linked_context(
        tmp_path,
        {f"{_SYSTEM}/y.timer.d/a.conf": _WEEKLY},
        {f"/{_SYSTEM}/y.timer": "gone.timer"},
    )
    loader = _loader(context)

    assert [loader.sources("/f", name) for name in ("y.timer", "gone.timer")] == [
        ["/f", f"/{_SYSTEM}/y.timer.d/a.conf"],
        ["/f"],
    ]


def test_drop_ins_of_a_dash_prefix_of_an_aliased_template_are_read_for_its_instance(
    tmp_path: Path,
) -> None:
    """y-z@.timer aliasing x@.timer lends its folder y-@a.timer.d to x@a.timer."""
    unit_file = f"/{_SYSTEM}/x@.timer"
    context = linked_context(
        tmp_path,
        {unit_file.lstrip("/"): _DAILY, f"{_SYSTEM}/y-@a.timer.d/a.conf": _WEEKLY},
        {f"/{_SYSTEM}/y-z@.timer": "x@.timer"},
    )

    sources = _loader(context).sources(unit_file, "x@a.timer")

    assert sources == [unit_file, f"/{_SYSTEM}/y-@a.timer.d/a.conf"]


def test_accounts_beside_many_shared_aliases_judge_their_own_names_alone(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Shared aliases cost an account's drop-in lookup no resolution and no check."""
    files = {
        f"{_GLOBAL}/x.service": _run("/usr/bin/x"),
        f"{_OWN}/hub@1.service": _run("/home/alice/bin/hub"),
        f"{_ROOT_OWN}/hub@1.service": _run("/root/bin/hub"),
    }
    links: dict[str, str] = {}
    for number in range(_MANY_LINKS):
        links[f"/{_GLOBAL}/t{number}@1.service"] = "hub@1.service"
        links[f"/{_GLOBAL}/default.target.wants/t{number}@1.service"] = "../x.service"
    context = linked_context(tmp_path, files, links)
    shared = _shared(context)
    shared.sources(f"/{_GLOBAL}/x.service", "x.service")
    resolutions = _counted_resolutions(monkeypatch)
    checks: list[str] = []
    may_own_drop_ins = units._may_own_drop_ins

    def checked(alias: str, *shapes: frozenset[str]) -> bool:
        """Note the alias and check its folders as the loader does."""
        checks.append(alias)
        return may_own_drop_ins(alias, *shapes)

    monkeypatch.setattr(units, "_may_own_drop_ins", checked)
    found: list[bool] = []
    counts: list[tuple[int, int]] = []
    for home in _homes(context):
        resolutions.clear()
        checks.clear()
        search = shared.beside(user_unit_directories(home.account.home))
        unit_file = f"{home.account.home}/.config/systemd/user/hub@1.service"
        found.append(search.sources(unit_file, "hub@1.service") == [unit_file])
        counts.append((len(resolutions), len(checks)))

    assert found == [True, True]
    assert max(max(each) for each in counts) < _MANY_LINKS


def test_accounts_shadowing_the_unit_of_many_shared_aliases_resolve_it_once(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Shared aliases of a unit an account shadows cost a drop-in lookup little."""
    files = {
        f"{_GLOBAL}/hub.service": _run("/usr/bin/hub"),
        f"{_OWN}/hub.service": _run("/home/alice/bin/hub"),
        f"{_ROOT_OWN}/hub.service": _run("/root/bin/hub"),
    }
    links: dict[str, str] = {}
    for number in range(_MANY_LINKS):
        links[f"/{_GLOBAL}/a{number}.service"] = "hub.service"
        files[f"{_GLOBAL}/a{number}.service.d/x{number:02}.conf"] = _run("/opt/a")
    context = linked_context(tmp_path, files, links)
    shared = _shared(context)
    shared.sources(f"/{_GLOBAL}/hub.service", "hub.service")
    resolutions = _counted_resolutions(monkeypatch)
    drop_ins = [
        f"/{_GLOBAL}/a{number}.service.d/x{number:02}.conf"
        for number in range(_MANY_LINKS)
    ]
    sources: list[list[str]] = []
    counts: list[int] = []
    for home in _homes(context):
        resolutions.clear()
        search = shared.beside(user_unit_directories(home.account.home))
        sources.append(search.sources("/f", "other.service"))
        sources.append(search.sources("/f", "hub.service"))
        counts.append(len(resolutions))

    assert sources == [["/f"], ["/f", *drop_ins]] * 2
    assert max(counts) < _MANY_LINKS


def test_instance_alias_leading_nowhere_lends_its_drop_ins_through_its_template(
    tmp_path: Path,
) -> None:
    """a@1.service.d applies to t@1 where a@1 leads nowhere and a@ aliases t@."""
    drop_in = f"/{_GLOBAL}/a@1.service.d/a.conf"
    context = linked_context(
        tmp_path,
        {
            f"{_GLOBAL}/t@.service": _run("/usr/bin/t"),
            drop_in.lstrip("/"): _run("/opt/a"),
            f"{_OWN}/gone@1.service": _run("/home/alice/bin/gone"),
            f"{_ROOT_OWN}/other.service": _run("/root/bin/other"),
        },
        {
            f"/{_GLOBAL}/a@1.service": "gone@1.service",
            f"/{_GLOBAL}/a@.service": "t@.service",
        },
    )
    _, alice, shared = _manager(context)
    _, root, _ = _manager(context, "root")
    unit_file = f"/{_GLOBAL}/t@.service"

    assert [
        shared.sources(unit_file, "t@1.service"),
        root.sources(unit_file, "t@1.service"),
        alice.sources(unit_file, "t@1.service"),
        alice.sources(f"/{_OWN}/gone@1.service", "gone@1.service"),
    ] == [
        [unit_file, drop_in],
        [unit_file, drop_in],
        [unit_file],
        [f"/{_OWN}/gone@1.service", drop_in],
    ]


def test_instance_alias_an_account_leads_nowhere_lends_its_drop_ins_to_the_template(
    tmp_path: Path,
) -> None:
    """a@1.service.d follows a@1 to t@1 once an account's hub@1 leads nowhere."""
    drop_in = f"/{_GLOBAL}/a@1.service.d/a.conf"
    other_drop_in = f"/{_GLOBAL}/c@1.service.d/c.conf"
    context = linked_context(
        tmp_path,
        {
            f"{_GLOBAL}/t@.service": _run("/usr/bin/t"),
            f"{_GLOBAL}/hub@1.service": _run("/usr/bin/hub"),
            drop_in.lstrip("/"): _run("/opt/a"),
            other_drop_in.lstrip("/"): _run("/opt/c"),
            f"{_ROOT_OWN}/other.service": _run("/root/bin/other"),
        },
        {
            f"/{_GLOBAL}/a@1.service": "hub@1.service",
            f"/{_GLOBAL}/c@1.service": "hub@1.service",
            f"/{_GLOBAL}/a@.service": "t@.service",
            f"/{_OWN}/hub@1.service": "gone@1.service",
        },
    )
    _, alice, _ = _manager(context)
    _, root, _ = _manager(context, "root")
    unit_file = f"/{_GLOBAL}/t@.service"

    assert [
        alice.sources(unit_file, "t@1.service"),
        root.sources(unit_file, "t@1.service"),
        root.sources(f"/{_GLOBAL}/hub@1.service", "hub@1.service"),
    ] == [
        [unit_file, drop_in],
        [unit_file],
        [f"/{_GLOBAL}/hub@1.service", drop_in, other_drop_in],
    ]


def test_shared_alias_chain_an_account_shadows_twice_lends_no_drop_ins(
    tmp_path: Path,
) -> None:
    """z.service.d stays with z.service once an account owns both z and y."""
    drop_in = f"/{_GLOBAL}/z.service.d/a.conf"
    context = linked_context(
        tmp_path,
        {
            f"{_GLOBAL}/x.service": _run("/usr/bin/x"),
            drop_in.lstrip("/"): _run("/opt/z"),
            f"{_OWN}/y.service": _run("/home/alice/bin/y"),
            f"{_OWN}/z.service": _run("/home/alice/bin/z"),
            f"{_ROOT_OWN}/other.service": _run("/root/bin/other"),
        },
        {f"/{_GLOBAL}/z.service": "y.service", f"/{_GLOBAL}/y.service": "x.service"},
    )
    _, alice, _ = _manager(context)
    _, root, _ = _manager(context, "root")

    assert [
        alice.sources(f"/{_GLOBAL}/x.service", "x.service"),
        alice.sources(f"/{_OWN}/y.service", "y.service"),
        root.sources(f"/{_GLOBAL}/x.service", "x.service"),
    ] == [
        [f"/{_GLOBAL}/x.service"],
        [f"/{_OWN}/y.service"],
        [f"/{_GLOBAL}/x.service", drop_in],
    ]


def test_instance_aliases_of_a_template_an_account_owns_keep_their_drop_ins(
    tmp_path: Path,
) -> None:
    """a@1 and b@2 aliasing t@ lend their folders to t@1 and t@2 of an own t@."""
    context = linked_context(
        tmp_path,
        {
            f"{_GLOBAL}/t@.service": _run("/usr/bin/t"),
            f"{_GLOBAL}/a@1.service.d/a.conf": _run("/opt/a"),
            f"{_GLOBAL}/b@2.service.d/b.conf": _run("/opt/b"),
            f"{_OWN}/t@.service": _run("/home/alice/bin/t"),
        },
        {
            f"/{_GLOBAL}/a@1.service": "t@.service",
            f"/{_GLOBAL}/b@2.service": "t@.service",
        },
    )
    _, alice, _ = _manager(context)
    unit_file = f"/{_OWN}/t@.service"

    assert [
        alice.sources(unit_file, "t@1.service"),
        alice.sources(unit_file, "t@2.service"),
    ] == [
        [unit_file, f"/{_GLOBAL}/a@1.service.d/a.conf"],
        [unit_file, f"/{_GLOBAL}/b@2.service.d/b.conf"],
    ]


def test_shared_alias_past_a_name_an_account_shadows_lends_its_drop_ins_anew(
    tmp_path: Path,
) -> None:
    """z.service.d follows its alias past y.service to the file an account owns."""
    drop_in = f"/{_GLOBAL}/z.service.d/a.conf"
    context = linked_context(
        tmp_path,
        {
            f"{_GLOBAL}/x.service": _run("/usr/bin/x"),
            drop_in.lstrip("/"): _run("/opt/z"),
            f"{_OWN}/y.service": _run("/home/alice/bin/y"),
            f"{_ROOT_OWN}/other.service": _run("/root/bin/other"),
        },
        {f"/{_GLOBAL}/z.service": "y.service", f"/{_GLOBAL}/y.service": "x.service"},
    )
    _, alice, _ = _manager(context)
    _, root, _ = _manager(context, "root")

    assert [
        alice.sources(f"/{_GLOBAL}/x.service", "x.service"),
        alice.sources(f"/{_OWN}/y.service", "y.service"),
        root.sources(f"/{_GLOBAL}/x.service", "x.service"),
    ] == [
        [f"/{_GLOBAL}/x.service"],
        [f"/{_OWN}/y.service", drop_in],
        [f"/{_GLOBAL}/x.service", drop_in],
    ]


def test_own_drop_in_folder_of_a_shared_alias_applies_to_the_unit_it_names(
    tmp_path: Path,
) -> None:
    """An account's q.service.d applies to x.service, which a shared q.service names."""
    context = linked_context(
        tmp_path,
        {
            f"{_GLOBAL}/x.service": _run("/usr/bin/x"),
            f"{_OWN}/q.service.d/a.conf": _run("/home/alice/bin/q"),
        },
        {f"/{_GLOBAL}/q.service": "x.service"},
    )
    _, search, shared = _manager(context)

    assert search.sources(f"/{_GLOBAL}/x.service", "x.service") == [
        f"/{_GLOBAL}/x.service",
        f"/{_OWN}/q.service.d/a.conf",
    ]
    assert shared.sources(f"/{_GLOBAL}/x.service", "x.service") == [
        f"/{_GLOBAL}/x.service"
    ]


def test_shared_link_into_a_home_lends_its_drop_ins_to_that_account(
    tmp_path: Path,
) -> None:
    """A shared w.service leading into a home's folder is an alias for that home."""
    context = linked_context(
        tmp_path,
        {
            f"{_OWN}/x.service": _run("/home/alice/bin/x"),
            f"{_GLOBAL}/w.service.d/a.conf": _run("/opt/w"),
            f"{_ROOT_OWN}/x.service": _run("/root/bin/x"),
        },
        {f"/{_GLOBAL}/w.service": f"/{_OWN}/x.service"},
    )
    _, alice, _ = _manager(context)
    _, root, _ = _manager(context, "root")

    assert alice.sources(f"/{_OWN}/x.service", "x.service") == [
        f"/{_OWN}/x.service",
        f"/{_GLOBAL}/w.service.d/a.conf",
    ]
    assert root.sources(f"/{_ROOT_OWN}/x.service", "x.service") == [
        f"/{_ROOT_OWN}/x.service"
    ]


def test_instance_alias_of_a_template_lends_its_drop_ins_where_it_names_the_instance(
    tmp_path: Path,
) -> None:
    """u@1.service.d applies to t@1.service unless an account keeps a t@1 file."""
    drop_in = f"/{_GLOBAL}/u@1.service.d/a.conf"
    context = linked_context(
        tmp_path,
        {
            f"{_GLOBAL}/t@.service": _run("/usr/bin/t"),
            drop_in.lstrip("/"): _run("/opt/u"),
            f"{_OWN}/t@1.service": _run("/home/alice/bin/t"),
            f"{_ROOT_OWN}/other.service": _run("/root/bin/other"),
        },
        {f"/{_GLOBAL}/u@1.service": "t@.service"},
    )
    _, alice, _ = _manager(context)
    _, root, _ = _manager(context, "root")

    assert alice.sources(f"/{_OWN}/t@1.service", "t@1.service") == [
        f"/{_OWN}/t@1.service"
    ]
    assert root.sources(f"/{_GLOBAL}/t@.service", "t@1.service") == [
        f"/{_GLOBAL}/t@.service",
        drop_in,
    ]


def test_refused_section_header_is_reported_for_a_unit_file(tmp_path: Path) -> None:
    """A section header systemd refuses ends the file; a lone continued line passes."""
    context = linux_context(
        tmp_path,
        {
            f"{_SYSTEM}/a.service": _run("/opt/a") + "[Bad\n",
            f"{_SYSTEM}/b.service": "x\\",
        },
    )
    loader = _loader(context)

    assert loader.header_refused(f"/{_SYSTEM}/a.service")
    assert not loader.header_refused(f"/{_SYSTEM}/b.service")


def test_header_verdict_and_settings_of_a_unit_file_come_from_one_read(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Asking whether a header was refused, then for the settings, reads once."""
    unit_file = f"/{_SYSTEM}/a.service"
    context = linux_context(tmp_path, {unit_file.lstrip("/"): _run("/opt/a")})
    read = _recorded(monkeypatch, context, "read_text")
    loader = _loader(context)

    refused = loader.header_refused(unit_file)

    assert (refused, loader.folded([unit_file], _values)) == (False, [["/opt/a"]])
    assert read == [unit_file]


def test_units_a_home_shapes_by_type_or_dash_prefix_folders_are_named(
    tmp_path: Path,
) -> None:
    """A home's service.d shapes every service, its foo-.service.d those of foo-."""
    files = {
        f"{_OWN}/timer.d/a.conf": _AT_BOOT,
        f"{_OWN}/foo-.service.d/b.conf": _run("/opt/b"),
    }
    (home,) = _homes(linux_context(tmp_path, files))

    shaped = shaped_below(home, ["foo-bar.service", "bar.service", "x.timer"])

    assert shaped == {"foo-bar.service", "x.timer"}
