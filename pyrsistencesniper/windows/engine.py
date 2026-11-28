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

_ALL_VALUES = "*"


class HiveScope(enum.Enum):
    """The hives a target is read from: the machine's, every user's, or both."""

    HKLM = "HKLM"
    HKU = "HKU"
    BOTH = "BOTH"


@dataclass(frozen=True, slots=True)
class RegistryTarget:
    """A registry key a check reads, the values it selects and the hives it covers."""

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
    """One string a target selects: where it is reported, the text, who can set it."""

    path: str
    value: str
    access: AccessLevel


@dataclass(frozen=True, slots=True)
class _KeyView:
    """One key to read from one hive, the path it is reported under, who can set it."""

    hive: HiveProtocol
    key_path: str
    canonical_path: str
    access: AccessLevel


def read_targets(
    targets: Iterable[RegistryTarget], context: WindowsContext
) -> Iterator[RegistryHit]:
    """Yield a hit for every string the targets select, from each hive they cover."""
    for target in targets:
        for view in _views(target, context):
            node = context.registry.open_key(view.hive, view.key_path)
            if node is None:
                continue
            for path, text in _entries(target, node, view.canonical_path):
                yield RegistryHit(path, text, view.access)


def _views(target: RegistryTarget, context: WindowsContext) -> Iterator[_KeyView]:
    """Yield the keys a target covers: the machine's first, then each user's."""
    if target.scope is not HiveScope.HKU:
        yield from _machine_views(target, context)
    if target.scope is not HiveScope.HKLM:
        yield from _user_views(target, context)


def _machine_views(
    target: RegistryTarget, context: WindowsContext
) -> Iterator[_KeyView]:
    """Yield the native view of a machine key, then its 32-bit view when asked for."""
    hive_name, _, key_path = target.path.partition("\\")
    hive = context.machine_hive(hive_name)
    if hive is None:
        return
    if "{controlset}" in key_path:
        key_path = key_path.replace("{controlset}", context.active_controlset)
    key_paths = [key_path]
    if target.include_wow64 and hive_name.upper() == "SOFTWARE":
        key_paths.append(_wow64_machine_key(key_path))
    for view_path in key_paths:
        yield _KeyView(
            hive,
            view_path,
            registry_key_join("HKLM", hive_name, view_path),
            AccessLevel.SYSTEM,
        )


def _wow64_machine_key(key_path: str) -> str:
    """Return the key WOW64 redirects a 32-bit program's SOFTWARE key to."""
    below_classes = _split_below(key_path, "Classes")
    if below_classes is None:
        return registry_key_join("Wow6432Node", key_path)
    classes_key, class_path = below_classes
    return registry_key_join(classes_key, "Wow6432Node", class_path)


def _user_views(target: RegistryTarget, context: WindowsContext) -> Iterator[_KeyView]:
    """Yield each user's views of a target, reading class paths from UsrClass.dat."""
    below_classes = _split_below(target.path, r"Software\Classes")
    if below_classes is None:
        user_hives = context.iter_user_hives()
        key_paths = [(target.path, target.path)]
    else:
        classes_key, class_path = below_classes
        user_hives = context.iter_usrclass_hives()
        key_paths = [(class_path, target.path)]
        if target.include_wow64:
            wow64_path = registry_key_join("Wow6432Node", class_path)
            key_paths.append((wow64_path, registry_key_join(classes_key, wow64_path)))
    for user_profile, hive in user_hives:
        for key_path, user_path in key_paths:
            yield _KeyView(
                hive,
                key_path,
                registry_key_join("HKU", user_profile.username, user_path),
                AccessLevel.USER,
            )


def _split_below(key_path: str, ancestor: str) -> tuple[str, str] | None:
    """Split a path into the ancestor key it starts with, as spelled, and the rest."""
    lowered = key_path.lower()
    ancestor_lowered = ancestor.lower()
    if lowered == ancestor_lowered:
        return key_path, ""
    if lowered.startswith(f"{ancestor_lowered}\\"):
        return key_path[: len(ancestor)], key_path[len(ancestor) + 1 :]
    return None


def _entries(
    target: RegistryTarget, node: RegistryNode, canonical_path: str
) -> Iterator[tuple[str, str]]:
    """Yield the reported path and text of each string a target selects from a key."""
    if target.sections:
        yield from commands_below(node, canonical_path)
        return
    if target.recurse:
        for child_name, child in node.children():
            yield from _key_entries(target, child, f"{canonical_path}\\{child_name}")
        return
    yield from _key_entries(target, node, canonical_path)


def _key_entries(
    target: RegistryTarget, node: RegistryNode, key_path: str
) -> Iterator[tuple[str, str]]:
    """Yield what the selected values of one key report, a default under the key."""
    for name, raw_value in _selected(node, target.values):
        path = registry_key_join(key_path, name)
        yield from _reported(target, path, name, raw_value)


def _selected(
    node: RegistryNode, values: str | tuple[str, ...]
) -> Iterator[tuple[str, object]]:
    """Yield the name and data of the selected values, the unnamed one named ""."""
    if values == _ALL_VALUES:
        yield from node.values()
        return
    for name in (values,) if isinstance(values, str) else values:
        raw_value = node.get(name)
        if raw_value is not None:
            yield ("" if name == "(Default)" else name), raw_value


def _reported(
    target: RegistryTarget, path: str, name: str, raw_value: object
) -> Iterator[tuple[str, str]]:
    """Yield what one value contributes: its name, or each string of its data."""
    if target.report_names:
        if name:
            yield path, name
        return
    for text in registry_value_strings(raw_value):
        yield path, text
