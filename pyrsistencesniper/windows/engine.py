"""Declarative check engine: read the registry targets a check declares."""

from __future__ import annotations

import enum
from collections.abc import Iterable, Iterator
from dataclasses import dataclass
from typing import NamedTuple

from pyrsistencesniper.core.models import AccessLevel
from pyrsistencesniper.windows.context import WindowsContext
from pyrsistencesniper.windows.registry import (
    HiveProtocol,
    RegistryNode,
    commands_below,
    registry_key_join,
    registry_value_strings,
)

_WOW64_KEY = "Wow6432Node"
_REDIRECTED_HIVE = "SOFTWARE"
_MACHINE_CLASSES_ROOT = "Classes"
_USER_CLASSES_ROOT = "Software\\Classes"
_CONTROL_SET_PLACEHOLDER = "{controlset}"
_ALL_VALUES = "*"
_DEFAULT_VALUE = "(Default)"


class HiveScope(enum.Enum):
    """Specifies whether a registry target uses HKLM, HKU, or both."""

    HKLM = "HKLM"
    HKU = "HKU"
    BOTH = "BOTH"


@dataclass(frozen=True, slots=True)
class RegistryTarget:
    """Describes a single registry path and value selector to scan."""

    # A machine path starts with its hive name; {controlset} names the active set
    path: str
    # Every value ("*"), one value name, or several
    values: str | tuple[str, ...] = _ALL_VALUES
    scope: HiveScope = HiveScope.BOTH
    # Read the values of each direct subkey of the path
    recurse: bool = False
    # Also read the 32-bit view of a SOFTWARE or per-user classes path
    include_wow64: bool = False
    # Read the commands of every section subkey, as RunOnceEx stores them
    sections: bool = False
    # Report each value's name, for a key whose value names are the entries
    report_names: bool = False


class RegistryHit(NamedTuple):
    """One value a target matched: where it is, what it holds, who can set it."""

    path: str
    value: str
    access: AccessLevel


@dataclass(frozen=True, slots=True)
class _KeyView:
    """One key to read from one hive, and the path it is reported under."""

    hive: HiveProtocol
    key_path: str
    canonical_path: str


def read_targets(
    targets: Iterable[RegistryTarget], context: WindowsContext
) -> Iterator[RegistryHit]:
    """Yield every value the targets select, from each hive they cover."""
    for target in targets:
        for view in (*_machine_views(target, context), *_user_views(target, context)):
            node = context.registry.open_key(view.hive, view.key_path)
            if node is None:
                continue
            access = (
                AccessLevel.SYSTEM
                if view.canonical_path.startswith("HKLM")
                else AccessLevel.USER
            )
            for path, value in _entries(target, node, view.canonical_path):
                yield RegistryHit(path, value, access)


def _machine_views(target: RegistryTarget, context: WindowsContext) -> list[_KeyView]:
    """Return the machine-hive views of a target, native view first."""
    if target.scope is HiveScope.HKU:
        return []
    hive_name, _, key_path = target.path.strip("\\").partition("\\")
    hive = context.machine_hive(hive_name)
    if hive is None:
        return []
    key_path = key_path.replace(_CONTROL_SET_PLACEHOLDER, context.active_controlset)
    key_paths = [key_path]
    if target.include_wow64 and hive_name.upper() == _REDIRECTED_HIVE:
        key_paths.append(
            _insert_after_prefix(key_path, _MACHINE_CLASSES_ROOT, _WOW64_KEY)
            or registry_key_join(_WOW64_KEY, key_path)
        )
    return [
        _KeyView(hive, view_path, registry_key_join(f"HKLM\\{hive_name}", view_path))
        for view_path in key_paths
    ]


# A path below Software\Classes is read from UsrClass.dat, where a user's
# classes live. In NTUSER.DAT that key is a link to it.
def _user_views(target: RegistryTarget, context: WindowsContext) -> Iterator[_KeyView]:
    """Yield the per-user views of a target, native view first."""
    if target.scope is HiveScope.HKLM:
        return
    key_paths = [target.path]
    if target.include_wow64:
        redirected = _insert_after_prefix(target.path, _USER_CLASSES_ROOT, _WOW64_KEY)
        if redirected is not None:
            key_paths.append(redirected)
    for user_profile in context.user_profiles:
        for view_path in key_paths:
            classes_path = _after_prefix(view_path, _USER_CLASSES_ROOT)
            hive_file = (
                user_profile.ntuser_path
                if classes_path is None
                else user_profile.usrclass_path
            )
            hive = None if hive_file is None else context.registry.open_hive(hive_file)
            if hive is not None:
                yield _KeyView(
                    hive,
                    view_path if classes_path is None else classes_path,
                    registry_key_join(f"HKU\\{user_profile.username}", view_path),
                )


def _insert_after_prefix(key_path: str, prefix: str, inserted: str) -> str | None:
    """Insert a key name after a leading prefix, keeping the caller's own spelling."""
    remainder = _after_prefix(key_path, prefix)
    if remainder is None:
        return None
    stripped = key_path.strip("\\")
    return registry_key_join(stripped[: len(prefix)], inserted, remainder)


def _after_prefix(key_path: str, prefix: str) -> str | None:
    """Return what follows a leading key prefix, or None when it is not present."""
    stripped = key_path.strip("\\")
    lowered = stripped.lower()
    prefix_lowered = prefix.lower()
    if lowered == prefix_lowered:
        return ""
    if lowered.startswith(prefix_lowered + "\\"):
        return stripped[len(prefix) + 1 :]
    return None


def _entries(
    target: RegistryTarget, node: RegistryNode, canonical_path: str
) -> Iterator[tuple[str, str]]:
    """Yield the reported path and text of every value a target selects in a key."""
    if target.sections:
        yield from commands_below(node, canonical_path)
        return
    if not target.recurse:
        for name, raw_value in _selected(node, target.values):
            is_default = not name or name == _DEFAULT_VALUE
            path = canonical_path if is_default else f"{canonical_path}\\{name}"
            yield from _reported(target, path, name, raw_value)
        return
    for child_name, child in node.children():
        for name, raw_value in _selected(child, target.values):
            path = f"{canonical_path}\\{child_name}\\{name or _DEFAULT_VALUE}"
            yield from _reported(target, path, name, raw_value)


def _selected(
    node: RegistryNode, values: str | tuple[str, ...]
) -> Iterator[tuple[str, object]]:
    """Yield the name and data of the values a selector names in one key."""
    if values == _ALL_VALUES:
        yield from node.values()
        return
    for name in (values,) if isinstance(values, str) else values:
        raw_value = node.get(name)
        if raw_value is not None:
            yield name, raw_value


def _reported(
    target: RegistryTarget, path: str, name: str, raw_value: object
) -> Iterator[tuple[str, str]]:
    """Yield what one value contributes: its name, or each string of its data."""
    if target.report_names:
        if name and name != _DEFAULT_VALUE:
            yield path, name
        return
    for text in registry_value_strings(raw_value):
        yield path, text
