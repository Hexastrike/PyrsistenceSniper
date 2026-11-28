"""Every Windows check reads the registry keys it declares, and no other key."""

from __future__ import annotations

from pathlib import Path
from typing import TYPE_CHECKING

import pytest
from pyrsistencesniper.plugins.windows.base import WindowsPlugin
from pyrsistencesniper.windows.engine import HiveScope, RegistryTarget

from .conftest import (
    ACTIVE_CONTROLSET,
    make_node,
    make_plugin,
    make_user_profiles,
    setup_keys,
    setup_usrclass_only,
    windows_checks,
)

if TYPE_CHECKING:
    from pyrsistencesniper.core.models import Finding

_DECOY_KEY = r"Decoy\Path\No\Check\Declares"
_SENTINEL = r"C:\sentinel\payload.exe"
_SENTINEL_NAME = "SentinelValue"
_SENTINEL_KEY = "SentinelKey"
_USERNAME = "sentinel"
_USER_CLASSES = r"software\classes"


def _checks(declarative: bool) -> list[tuple[str, type[WindowsPlugin]]]:
    """Return the checks that inherit the engine's run(), or the hand-written ones."""
    return sorted(
        (check_id, plugin)
        for check_id, plugin in windows_checks().items()
        if (plugin.run is WindowsPlugin.run) is declarative
    )


def _value_names(target: RegistryTarget) -> tuple[str, ...]:
    """Return the value names a target declares as a tuple."""
    if isinstance(target.values, str):
        return (target.values,)
    return target.values


def _machine_key_path(target: RegistryTarget) -> str:
    """Return the key a machine target reads inside the hive its path names."""
    key_path = target.path.strip("\\").partition("\\")[2]
    return key_path.replace("{controlset}", ACTIVE_CONTROLSET)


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
        top_key, _, below_top = key_path.partition("\\")
        if top_key.lower() == "classes":
            paths.append(f"{top_key}\\Wow6432Node\\{below_top}".rstrip("\\"))
        else:
            paths.append(f"Wow6432Node\\{key_path}")
    below_classes = _after_user_classes(target.path)
    if target.scope is not HiveScope.HKLM and below_classes is not None:
        paths.append(f"Wow6432Node\\{below_classes}".rstrip("\\"))
    return paths


def _satisfying_node(target: RegistryTarget) -> object:
    """Build a key the target selects a sentinel from, nested when it reads subkeys."""
    if target.values == "*" or target.sections:
        names: tuple[str, ...] = (_SENTINEL_NAME,)
    else:
        names = _value_names(target)
    holder = make_node(name=_SENTINEL_KEY, values=dict.fromkeys(names, _SENTINEL))
    if target.sections or target.recurse:
        return make_node(children={_SENTINEL_KEY: holder})
    return holder


def _reportable_values(cls: type[WindowsPlugin]) -> set[str]:
    """Return the sentinels and the value names a check's targets report as values."""
    return {
        _SENTINEL,
        _SENTINEL_NAME,
        *(
            name
            for target in cls.definition.targets
            if target.report_names
            for name in _value_names(target)
        ),
    }


def _run(
    cls: type[WindowsPlugin], tmp_path: Path, keys: dict[str, object]
) -> list[Finding]:
    """Run a check against a registry that answers only the given key paths."""
    plugin = make_plugin(cls, tmp_path, user_profiles=make_user_profiles(_USERNAME))
    assert isinstance(plugin, WindowsPlugin)
    setup_keys(plugin, keys)
    return plugin.run()


def _is_user_class_target(target: RegistryTarget) -> bool:
    """Report whether a target reads a user's classes out of UsrClass.dat."""
    return (
        target.scope is not HiveScope.HKLM
        and _after_user_classes(target.path) is not None
    )


def _reads_wow64_view(target: RegistryTarget) -> bool:
    """Report whether a target is also read where 32-bit redirection puts its key."""
    return target.include_wow64 and bool(_redirected_key_paths(target))


_DECLARATIVE = _checks(declarative=True)
_HANDWRITTEN = _checks(declarative=False)
_PER_USER_CLASS = [
    (check_id, cls)
    for check_id, cls in _DECLARATIVE
    if any(_is_user_class_target(target) for target in cls.definition.targets)
]
_WOW64 = [
    (check_id, cls)
    for check_id, cls in _DECLARATIVE
    if any(_reads_wow64_view(target) for target in cls.definition.targets)
]


def _ids(checks: list[tuple[str, type[WindowsPlugin]]]) -> list[str]:
    """Return the check ids of a sweep, which name its test cases."""
    return [check_id for check_id, _cls in checks]


def test_sweeps_cover_the_registered_checks() -> None:
    """Each sweep holds checks, and every declarative check declares a target."""
    idle = [check_id for check_id, cls in _DECLARATIVE if not cls.definition.targets]
    sweeps = {
        "declarative": _DECLARATIVE,
        "handwritten": _HANDWRITTEN,
        "per_user_class": _PER_USER_CLASS,
        "wow64": _WOW64,
    }

    assert idle == []
    assert [name for name, sweep in sweeps.items() if not sweep] == []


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
    assert {finding.value for finding in findings} <= _reportable_values(cls)


@pytest.mark.parametrize(("check_id", "cls"), _DECLARATIVE, ids=_ids(_DECLARATIVE))
def test_declarative_check_ignores_an_undeclared_key(
    check_id: str, cls: type[WindowsPlugin], tmp_path: Path
) -> None:
    """A registry answering only an undeclared key yields nothing, pinning the read."""
    keys = {_DECOY_KEY: _satisfying_node(cls.definition.targets[0])}

    assert _run(cls, tmp_path, keys) == []


@pytest.mark.parametrize(("check_id", "cls"), _HANDWRITTEN, ids=_ids(_HANDWRITTEN))
def test_handwritten_check_ignores_a_decoy_key(
    check_id: str, cls: type[WindowsPlugin], tmp_path: Path
) -> None:
    """A hand-written check yields nothing from a decoy key holding sentinels."""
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
        target for target in cls.definition.targets if _is_user_class_target(target)
    ]
    plugin = make_plugin(cls, tmp_path, user_profiles=make_user_profiles(_USERNAME))
    assert isinstance(plugin, WindowsPlugin)
    setup_usrclass_only(
        plugin,
        {_user_key_path(target): _satisfying_node(target) for target in class_targets},
    )

    findings = plugin.run()

    reported_below = tuple(
        "\\".join(("HKU", _USERNAME, target.path.strip("\\")))
        for target in class_targets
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
        if _reads_wow64_view(target)
        and not _run(
            cls,
            tmp_path,
            dict.fromkeys(_redirected_key_paths(target), _satisfying_node(target)),
        )
    ]

    assert silent == []
