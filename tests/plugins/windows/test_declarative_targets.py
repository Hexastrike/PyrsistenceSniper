"""Every Windows check reads the registry keys it declares, and no other key."""

from __future__ import annotations

from pathlib import Path
from typing import TYPE_CHECKING

import pytest
from pyrsistencesniper.plugins.windows.base import WindowsPlugin
from pyrsistencesniper.windows.engine import HiveScope, RegistryTarget

from .conftest import (
    make_node,
    make_plugin,
    make_user_profiles,
    setup_keys,
    setup_usrclass_only,
    windows_checks,
)

if TYPE_CHECKING:
    from pyrsistencesniper.core.models import Finding

_CONTROLSET = "ControlSet001"
_DECOY_KEY = r"Decoy\Path\No\Check\Declares"
_SENTINEL = r"C:\sentinel\payload.exe"
_SENTINEL_NAME = "SentinelValue"
_SENTINEL_KEY = "SentinelKey"
_USERNAME = "sentinel"
_USER_CLASSES = r"software\classes"
_WOW64_KEY = "Wow6432Node"


def _checks(declarative: bool) -> list[tuple[str, type[WindowsPlugin]]]:
    """Return the checks that leave run() to the engine, or those that do not."""
    return sorted(
        (check_id, plugin)
        for check_id, plugin in windows_checks().items()
        if (plugin.run is WindowsPlugin.run) is declarative
    )


def _machine_key_path(target: RegistryTarget) -> str:
    """Return the key a machine target reads inside the hive its path names."""
    key_path = target.path.strip("\\").partition("\\")[2]
    return key_path.replace("{controlset}", _CONTROLSET)


def _after_user_classes(path: str) -> str | None:
    """Return what follows Software\\Classes in a per-user path, None outside it."""
    stripped = path.strip("\\")
    if stripped.lower() == _USER_CLASSES:
        return ""
    if stripped.lower().startswith(_USER_CLASSES + "\\"):
        return stripped[len(_USER_CLASSES) + 1 :]
    return None


def _user_key_path(target: RegistryTarget) -> str:
    """Return the key a per-user target reads: a class path lies in UsrClass.dat."""
    below_classes = _after_user_classes(target.path)
    return target.path if below_classes is None else below_classes


def _key_paths(target: RegistryTarget) -> list[str]:
    """Return every native-view key path the engine asks for on behalf of a target."""
    paths: list[str] = []
    if target.scope is not HiveScope.HKU:
        paths.append(_machine_key_path(target))
    if target.scope is not HiveScope.HKLM:
        paths.append(_user_key_path(target))
    return paths


def _redirected_key_paths(target: RegistryTarget) -> list[str]:
    """Return every 32-bit-view key path the engine asks for on behalf of a target."""
    paths: list[str] = []
    hive_name = target.path.strip("\\").partition("\\")[0]
    if target.scope is not HiveScope.HKU and hive_name.upper() == "SOFTWARE":
        key_path = _machine_key_path(target)
        if key_path.lower() == "classes" or key_path.lower().startswith("classes\\"):
            paths.append(f"{key_path[:7]}\\{_WOW64_KEY}{key_path[7:]}")
        else:
            paths.append(f"{_WOW64_KEY}\\{key_path}")
    below_classes = _after_user_classes(target.path)
    if target.scope is not HiveScope.HKLM and below_classes is not None:
        paths.append(f"{_WOW64_KEY}\\{below_classes}".rstrip("\\"))
    return paths


# A sections target reports the named values of subkeys, a recurse target the
# values of direct subkeys, and any other target the values of the key itself.
def _satisfying_node(target: RegistryTarget) -> object:
    """Build a key shaped so that the target selects at least one value from it."""
    if target.values == "*" or target.sections:
        names: tuple[str, ...] = (_SENTINEL_NAME,)
    elif isinstance(target.values, str):
        names = (target.values,)
    else:
        names = target.values
    holder = make_node(name=_SENTINEL_KEY, values=dict.fromkeys(names, _SENTINEL))
    if target.sections or target.recurse:
        return make_node(children={_SENTINEL_KEY: holder})
    return holder


def _run(
    cls: type[WindowsPlugin], tmp_path: Path, keys: dict[str, object]
) -> list[Finding]:
    """Run a check against a registry that answers only the given key paths."""
    plugin = make_plugin(cls, tmp_path, user_profiles=make_user_profiles(_USERNAME))
    setup_keys(plugin, keys)
    return plugin.run()


_DECLARATIVE = _checks(declarative=True)
_HANDWRITTEN = _checks(declarative=False)
_PER_USER_CLASS = [
    (check_id, cls)
    for check_id, cls in _DECLARATIVE
    if any(
        target.scope is not HiveScope.HKLM
        and _after_user_classes(target.path) is not None
        for target in cls.definition.targets
    )
]
_WOW64 = [
    (check_id, cls)
    for check_id, cls in _DECLARATIVE
    if any(
        target.include_wow64 and _redirected_key_paths(target)
        for target in cls.definition.targets
    )
]


def _ids(checks: list[tuple[str, type[WindowsPlugin]]]) -> list[str]:
    """Return the check ids of a sweep, which name its test cases."""
    return [check_id for check_id, _cls in checks]


# An empty sweep passes without running anything, and a check that inherits
# run() without declaring a target reads nothing and can never report.
def test_sweeps_cover_the_registered_checks() -> None:
    """Each sweep holds checks, and every declarative check declares a target."""
    idle = [check_id for check_id, cls in _DECLARATIVE if not cls.definition.targets]

    assert idle == []
    assert [bool(sweep) for sweep in (_DECLARATIVE, _HANDWRITTEN, _PER_USER_CLASS)] == [
        True,
        True,
        True,
    ]
    assert _ids(_WOW64) != []


@pytest.mark.parametrize(("check_id", "cls"), _DECLARATIVE, ids=_ids(_DECLARATIVE))
def test_each_declared_target_is_read_where_it_is_declared(
    check_id: str, cls: type[WindowsPlugin], tmp_path: Path
) -> None:
    """A registry answering only one target's key paths yields that target's values."""
    silent = [
        target.path
        for target in cls.definition.targets
        if not _run(
            cls, tmp_path, dict.fromkeys(_key_paths(target), _satisfying_node(target))
        )
    ]

    assert silent == []


@pytest.mark.parametrize(("check_id", "cls"), _DECLARATIVE, ids=_ids(_DECLARATIVE))
def test_declarative_check_reports_what_its_targets_select_and_nothing_else(
    check_id: str, cls: type[WindowsPlugin], tmp_path: Path
) -> None:
    """Every finding carries the sentinel a target selected and the check's own id."""
    keys = {
        key_path: _satisfying_node(target)
        for target in cls.definition.targets
        for key_path in _key_paths(target)
    }

    findings = _run(cls, tmp_path, keys)

    assert {finding.check_id for finding in findings} == {check_id}
    assert {finding.value for finding in findings} <= {
        _SENTINEL,
        _SENTINEL_NAME,
        *(
            name
            for target in cls.definition.targets
            if target.report_names and not isinstance(target.values, str)
            for name in target.values
        ),
        *(
            target.values
            for target in cls.definition.targets
            if target.report_names and isinstance(target.values, str)
        ),
    }


@pytest.mark.parametrize(("check_id", "cls"), _DECLARATIVE, ids=_ids(_DECLARATIVE))
def test_declarative_check_ignores_a_key_it_does_not_declare(
    check_id: str, cls: type[WindowsPlugin], tmp_path: Path
) -> None:
    """A registry answering only an undeclared key yields nothing, pinning the read."""
    keys = {_DECOY_KEY: _satisfying_node(cls.definition.targets[0])}

    assert _run(cls, tmp_path, keys) == []


@pytest.mark.parametrize(("check_id", "cls"), _HANDWRITTEN, ids=_ids(_HANDWRITTEN))
def test_handwritten_check_ignores_a_key_it_does_not_read(
    check_id: str, cls: type[WindowsPlugin], tmp_path: Path
) -> None:
    """A hand-written check yields nothing from a key it does not read."""
    child = make_node(name=_SENTINEL_KEY, values={_SENTINEL_NAME: _SENTINEL})
    node = make_node(
        values={_SENTINEL_NAME: _SENTINEL}, children={_SENTINEL_KEY: child}
    )

    assert _run(cls, tmp_path, {_DECOY_KEY: node}) == []


@pytest.mark.parametrize(
    ("check_id", "cls"), _PER_USER_CLASS, ids=_ids(_PER_USER_CLASS)
)
def test_per_user_class_target_is_read_from_usrclass(
    check_id: str, cls: type[WindowsPlugin], tmp_path: Path
) -> None:
    """A user's classes are read from UsrClass.dat and reported under that user."""
    class_targets = [
        target
        for target in cls.definition.targets
        if target.scope is not HiveScope.HKLM
        and _after_user_classes(target.path) is not None
    ]
    plugin = make_plugin(cls, tmp_path, user_profiles=make_user_profiles(_USERNAME))
    setup_usrclass_only(
        plugin,
        {_user_key_path(target): _satisfying_node(target) for target in class_targets},
    )

    findings = plugin.run()

    reported_below = tuple(
        "HKU\\" + _USERNAME + "\\" + target.path.strip("\\") for target in class_targets
    )
    assert findings != []
    assert [
        finding.path
        for finding in findings
        if not finding.path.startswith(reported_below)
    ] == []


@pytest.mark.parametrize(("check_id", "cls"), _WOW64, ids=_ids(_WOW64))
def test_wow64_target_is_read_from_its_redirected_key(
    check_id: str, cls: type[WindowsPlugin], tmp_path: Path
) -> None:
    """A target opting into the 32-bit view is read where redirection puts its key."""
    silent = [
        target.path
        for target in cls.definition.targets
        if target.include_wow64
        and _redirected_key_paths(target)
        and not _run(
            cls,
            tmp_path,
            dict.fromkeys(_redirected_key_paths(target), _satisfying_node(target)),
        )
    ]

    assert silent == []
