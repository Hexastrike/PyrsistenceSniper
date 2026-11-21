"""Enforcement tests for the package's import boundaries, read from its source."""

from __future__ import annotations

import ast
import functools
from pathlib import Path

import pytest

_PACKAGE = "pyrsistencesniper"
_PACKAGE_ROOT = Path(__file__).resolve().parent.parent / _PACKAGE

# What each top-level unit of the package may import besides itself. The core
# knows no operating system, each platform builds on the core (Linux also on
# the shared POSIX support), the checks build on their platform, detection ties
# platforms and checks together, and the CLI sits on top. The empty name is the
# package root, which holds the version alone and which any unit may import.
_MAY_IMPORT: dict[str, frozenset[str]] = {
    "": frozenset(),
    "__main__": frozenset({"cli"}),
    "cli": frozenset({"core", "detection", "output", "plugins", "ui"}),
    "core": frozenset(),
    "posix": frozenset({"core"}),
    "windows": frozenset({"core"}),
    "linux": frozenset({"core", "posix"}),
    "plugins": frozenset({"core", "posix", "windows", "linux"}),
    "detection": frozenset({"core", "plugins", "windows", "linux"}),
    "output": frozenset({"core"}),
    "ui": frozenset(),
}

# Packages holding one operating system's support, each with a check tree of
# the same name under plugins/.
_PLATFORMS = ("windows", "linux")
# Platforms that also build on the support shared by the POSIX systems.
_POSIX_PLATFORMS = ("linux",)

_PLATFORMS_MODULE = f"{_PACKAGE}.detection.platforms"


def _module_name(py_file: Path) -> str:
    """Return the dotted module name of a package source file."""
    parts = py_file.relative_to(_PACKAGE_ROOT).with_suffix("").parts
    if parts[-1] == "__init__":
        parts = parts[:-1]
    return ".".join((_PACKAGE, *parts))


def _is_module(name: str) -> bool:
    """Report whether a dotted name is a module or package of the source tree."""
    path = _PACKAGE_ROOT.joinpath(*name.split(".")[1:])
    return (
        path.with_name(f"{path.name}.py").is_file() or (path / "__init__.py").is_file()
    )


def _within(module: str, package: str) -> bool:
    """Report whether a module is the named package or lies below it."""
    return module == package or module.startswith(f"{package}.")


def _imports(py_file: Path) -> set[str]:
    """Return the package modules a source file imports, by absolute name."""
    # A file that does not parse raises here and fails the test that asked,
    # because an empty answer would pass the module as importing nothing.
    tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
    module = _module_name(py_file)
    package = module if py_file.name == "__init__.py" else module.rpartition(".")[0]
    imported: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            base = node.module or ""
            if node.level:
                anchor = package.split(".")
                anchor = anchor[: len(anchor) - node.level + 1]
                base = ".".join([*anchor, *([base] if base else [])])
            if not _within(base, _PACKAGE):
                continue
            imported.add(base)
            # "from package import name" imports a module when name is one.
            imported.update(
                f"{base}.{alias.name}"
                for alias in node.names
                if _is_module(f"{base}.{alias.name}")
            )
    return {name for name in imported if _within(name, _PACKAGE)}


@functools.cache
def _import_graph() -> dict[str, set[str]]:
    """Return what every module of the package imports from the package."""
    return {
        _module_name(py_file): _imports(py_file)
        for py_file in sorted(_PACKAGE_ROOT.rglob("*.py"))
    }


def _unit(module: str) -> str:
    """Return the top-level unit a module belongs to, empty for the package root."""
    return module.split(".")[1] if "." in module else ""


def _names_a_platform(module: str) -> bool:
    """Report whether a module belongs to one system's support or its checks."""
    if _unit(module) in (*_PLATFORMS, "posix"):
        return True
    return any(
        _within(module, f"{_PACKAGE}.plugins.{platform}") for platform in _PLATFORMS
    )


def test_scan_reads_the_package_and_resolves_its_imports() -> None:
    """Every rule below is only as good as the import graph it is checked on."""
    graph = _import_graph()

    assert {f"{_PACKAGE}.cli", f"{_PACKAGE}.core.models", f"{_PACKAGE}.plugins"} <= (
        set(graph)
    )
    assert graph[_PLATFORMS_MODULE] == {
        f"{_PACKAGE}.core.platform",
        f"{_PACKAGE}.linux.context",
        f"{_PACKAGE}.windows.context",
    }


def test_every_unit_of_the_package_has_a_rule() -> None:
    """A new top-level package cannot arrive without saying what it may import."""
    assert {_unit(module) for module in _import_graph()} == set(_MAY_IMPORT)


@pytest.mark.parametrize("unit", sorted(_MAY_IMPORT), ids=lambda unit: unit or "root")
def test_unit_imports_only_what_the_layering_allows(unit: str) -> None:
    """The core knows no system, a platform no other platform, the CLI no platform."""
    allowed = {unit, "", *_MAY_IMPORT[unit]}

    violations = sorted(
        f"{module} imports {target}"
        for module, targets in _import_graph().items()
        if _unit(module) == unit
        for target in targets
        if _unit(target) not in allowed
    )

    assert violations == []


def test_platforms_are_named_in_detection_platforms_and_nowhere_above() -> None:
    """The pipeline and the CLI learn of a system through detection/platforms.py."""
    violations = sorted(
        f"{module} imports {target}"
        for module, targets in _import_graph().items()
        if _unit(module) in {"detection", "cli", "__main__"}
        and module != _PLATFORMS_MODULE
        for target in targets
        if _names_a_platform(target)
    )

    assert violations == []


def test_plugin_modules_import_only_their_own_platform_and_folder() -> None:
    """A check builds on the core, its platform, its base and its own folder alone."""
    violations: list[str] = []
    for module, targets in _import_graph().items():
        parts = module.split(".")
        if _unit(module) != "plugins":
            continue
        # The framework shared by every system (the registry and the base
        # class) has no platform and may import the core alone.
        platform = parts[2] if len(parts) > 2 and parts[2] in _PLATFORMS else ""
        allowed_packages = [f"{_PACKAGE}.core"]
        allowed_modules = {_PACKAGE, f"{_PACKAGE}.plugins", f"{_PACKAGE}.plugins.base"}
        if platform:
            checks = f"{_PACKAGE}.plugins.{platform}"
            allowed_packages.append(f"{_PACKAGE}.{platform}")
            allowed_modules.update({checks, f"{checks}.base"})
            if platform in _POSIX_PLATFORMS:
                allowed_packages.append(f"{_PACKAGE}.posix")
            # Checks of one technique folder may share what they have in common.
            if len(parts) > 4:
                allowed_packages.append(".".join(parts[:4]))
        violations.extend(
            f"{module} imports {target}"
            for target in sorted(targets)
            if target not in allowed_modules
            and not any(_within(target, package) for package in allowed_packages)
        )

    assert violations == []


def test_windows_registry_reader_knows_neither_the_image_nor_the_scan() -> None:
    """windows/registry.py reads hives; mapping paths and scanning build on it."""
    above = (f"{_PACKAGE}.windows.context", f"{_PACKAGE}.windows.filesystem")

    violations = sorted(
        target
        for target in _import_graph()[f"{_PACKAGE}.windows.registry"]
        if any(_within(target, module) for module in above)
    )

    assert violations == []
