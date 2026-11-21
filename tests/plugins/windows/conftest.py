"""Builders shared by the Windows check tests."""

from __future__ import annotations

import functools
from collections.abc import Callable
from pathlib import Path, PureWindowsPath
from unittest.mock import MagicMock

from pyrsistencesniper.core.profile import DetectionProfile
from pyrsistencesniper.plugins import PLUGIN_REGISTRY, discover_plugins
from pyrsistencesniper.plugins.base import PersistencePlugin
from pyrsistencesniper.windows.context import WINDOWS, UserProfile, WindowsContext
from pyrsistencesniper.windows.filesystem import WindowsImage
from pyrsistencesniper.windows.registry import Registry, RegistryNode

_USER_HIVE_ROOT = Path("/img/Users")


# Parsing the shipped profile costs about 30 ms, and dozens of tests ask for it.
# A profile is immutable, so every test shares the one loaded here by calling
# shipped_profile().policy_for("<check id>").
@functools.cache
def shipped_profile() -> DetectionProfile:
    """Return the detection profile shipped for Windows, loaded once per run."""
    return DetectionProfile.load(WINDOWS.default_profile)


def make_node(
    name: str = "test",
    values: dict[str, object] | None = None,
    children: dict[str, RegistryNode] | None = None,
) -> RegistryNode:
    """Build a RegistryNode with the given values and children."""
    value_map: dict[str, tuple[str, object]] = {}
    for value_name, value_data in (values or {}).items():
        key = value_name.lower()
        if key == "(default)":
            key = ""
        value_map[key] = (value_name, value_data)
    # A subkey is named by the key it is listed under, as in a hive, so a test
    # cannot build a child whose own name disagrees with where it sits.
    child_map: dict[str, RegistryNode] = {}
    for child_name, child_node in (children or {}).items():
        child_node.name = child_name
        child_map[child_name.lower()] = child_node
    return RegistryNode(name, value_map, child_map)


def make_user_profiles(*usernames: str) -> list[UserProfile]:
    """Build profiles carrying both per-user hives, as discover_profiles sets them."""
    return [
        UserProfile(
            username=username,
            profile_path=_USER_HIVE_ROOT / username,
            ntuser_path=_USER_HIVE_ROOT / username / "NTUSER.DAT",
            usrclass_path=_USER_HIVE_ROOT / username / "UsrClass.dat",
        )
        for username in usernames or ("testuser",)
    ]


# The context is the real one, so a check under test runs the same hive, class
# root and service helpers it runs in a scan. Only the two calls that would
# touch a hive file are stand-ins a test wires: where a machine hive lies, and
# what the registry answers for a hive and a key.
def make_deps(
    tmp_path: Path,
    user_profiles: list[UserProfile] | None = None,
    standalone: bool = False,
) -> tuple[WindowsContext, Registry, WindowsImage]:
    """Create a WindowsContext over tmp_path whose registry reads a test wires."""
    registry = Registry()
    registry.open_hive = MagicMock(return_value=None)  # type: ignore[method-assign]
    registry.open_key = MagicMock(return_value=None)  # type: ignore[method-assign]
    filesystem = WindowsImage(image_root=tmp_path)
    context = WindowsContext(
        root=tmp_path,
        hives={},
        user_profiles=user_profiles or [],
        registry=registry,
        filesystem=filesystem,
        hostname_override="TESTHOST",
        standalone=standalone,
    )
    context.active_controlset = "ControlSet001"
    context.hive_path = MagicMock(  # type: ignore[method-assign]
        return_value=Path("/fake/hive")
    )
    return context, registry, filesystem


def make_plugin(
    cls: type,
    tmp_path: Path,
    *,
    user_profiles: list[UserProfile] | None = None,
    standalone: bool = False,
) -> object:
    """Instantiate a check over a context whose registry reads a test wires."""
    context, _registry, _filesystem = make_deps(
        tmp_path, user_profiles=user_profiles, standalone=standalone
    )
    return cls(context=context)


def _normalized(key_path: str) -> str:
    """Return a key path in the form wired paths are compared in."""
    return key_path.lower().strip("\\")


# A check may read a key directly, reach it from a parent it already holds, or
# read a parent and walk down. All three find a wired key, so a test states
# where the data lives and passes whichever route the check takes.
def key_lookup(keys: dict[str, object]) -> Callable[[object, str], object | None]:
    """Return a registry read that answers only these key paths and their kin."""
    wired = {_normalized(path): (path.strip("\\"), node) for path, node in keys.items()}

    def above_wired_keys(wanted: str) -> RegistryNode | None:
        """Build the key that holds wired keys below it, or None when none are."""
        depth = len(wanted.split("\\")) if wanted else 0
        children: dict[str, str] = {}
        for normalized, (spelled, _node) in wired.items():
            if not wanted or normalized.startswith(wanted + "\\"):
                name = spelled.split("\\")[depth]
                children.setdefault(name.lower(), name)
        if not children:
            return None
        prefix = f"{wanted}\\" if wanted else ""
        return RegistryNode(
            wanted.rpartition("\\")[2],
            {},
            read_children=lambda: {
                lowered: _named(lookup(None, prefix + lowered), name)
                for lowered, name in children.items()
            },
        )

    def lookup(_hive: object, key_path: str) -> object | None:
        """Answer a wired key, a key below one, or a key above some."""
        wanted = _normalized(key_path)
        if wanted in wired:
            return wired[wanted][1]
        parts = wanted.split("\\")
        for depth in range(len(parts) - 1, 0, -1):
            ancestor = wired.get("\\".join(parts[:depth]))
            if ancestor is not None:
                node = ancestor[1]
                for name in parts[depth:]:
                    node = node.child(name) if node is not None else None
                return node
        return above_wired_keys(wanted)

    return lookup


def _named(node: object, name: str) -> RegistryNode:
    """Return a wired node under the name its parent key lists it by."""
    assert isinstance(node, RegistryNode)
    node.name = name
    return node


def setup_keys(plugin: object, keys: dict[str, object]) -> None:
    """Answer only these key paths, so a plugin reading the wrong one gets None."""
    plugin.registry.open_hive.return_value = MagicMock()  # type: ignore[attr-defined]
    plugin.registry.open_key.side_effect = key_lookup(keys)  # type: ignore[attr-defined]


def setup_hklm(
    plugin: object,
    tree_node: object,
    *,
    hive_path: str = "/fake/SOFTWARE",
    key_path: str,
) -> None:
    """Wire one key of a machine hive stored at the given path."""
    plugin.context.hive_path.return_value = Path(hive_path)  # type: ignore[attr-defined]
    setup_keys(plugin, {key_path: tree_node})


def setup_usrclass_only(plugin: object, keys: dict[str, object]) -> None:
    """Answer these key paths out of UsrClass.dat, and nothing out of NTUSER.DAT."""
    lookup = key_lookup(keys)

    def _open_hive(hive_file: Path) -> str:
        """Name the hive file being opened, which the engine passes onward."""
        return Path(hive_file).name.lower()

    def _open_key(hive: str, key_path: str) -> object | None:
        """Answer wired key paths out of UsrClass.dat and nothing out of any other."""
        return lookup(hive, key_path) if hive == "usrclass.dat" else None

    plugin.registry.open_hive.side_effect = _open_hive  # type: ignore[attr-defined]
    plugin.registry.open_key.side_effect = _open_key  # type: ignore[attr-defined]


def setup_filesystem(
    plugin: object,
    files: dict[str, bytes | str],
) -> None:
    """Create the given files, keyed by path relative to the plugin's image_root."""
    root = plugin.filesystem.image_root  # type: ignore[attr-defined]
    for rel_path, content in files.items():
        target = root / PureWindowsPath(rel_path)
        target.parent.mkdir(parents=True, exist_ok=True)
        if isinstance(content, bytes):
            target.write_bytes(content)
        else:
            target.write_text(content)


def windows_checks() -> dict[str, type[PersistencePlugin]]:
    """Return the registered checks that read a Windows image."""
    discover_plugins("windows")
    return {
        check_id: plugin
        for check_id, plugin in PLUGIN_REGISTRY.items()
        if plugin.platform == "windows"
    }
