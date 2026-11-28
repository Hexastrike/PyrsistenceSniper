"""Tests for the check registry and for discovery that survives a broken module."""

from __future__ import annotations

import importlib
import logging
import sys
from collections import Counter
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from types import ModuleType
from unittest.mock import patch

import pytest
from pyrsistencesniper import plugins
from pyrsistencesniper.core import ledger
from pyrsistencesniper.core.models import CheckDefinition, Finding
from pyrsistencesniper.plugins import (
    PLUGIN_REGISTRY,
    discover_plugins,
    register_plugin,
)
from pyrsistencesniper.plugins import linux as linux_plugins
from pyrsistencesniper.plugins.base import PersistencePlugin

_PROBE_SOURCES: dict[str, str] = {
    "probe_broken_package/__init__.py": 'raise ImportError("no probe_dependency")',
    "probe_broken_package/probe_hidden_child.py": "",
    "probe_crashing_module.py": 'raise RuntimeError("probe module blew up")',
    "probe_crashing_package/__init__.py": 'raise RuntimeError("probe package blew up")',
    "probe_crashing_package/probe_hidden_child.py": "",
    "probe_healthy_module.py": "",
    "probe_healthy_package/__init__.py": "",
    "probe_healthy_package/probe_nested_module.py": "",
}

_LOST_PROBES = {
    "probe_broken_package": "ImportError: no probe_dependency",
    "probe_crashing_module": "RuntimeError: probe module blew up",
    "probe_crashing_package": "RuntimeError: probe package blew up",
}

_IMPORTED_PROBES = {
    "probe_healthy_module",
    "probe_healthy_package",
    "probe_healthy_package.probe_nested_module",
}


class _FirstCheck(PersistencePlugin):
    """Check that exists only to be registered under a shared id."""

    definition = CheckDefinition(
        id="shared", technique="Stub", mitre_id="T0000", description="A stub."
    )
    platform = "stub"

    def run(self) -> list[Finding]:
        """Return no findings."""
        return []


class _SecondCheck(_FirstCheck):
    """A different class claiming the id the first check holds."""


def _probe_modules() -> set[str]:
    """Return the full names of the probe modules that are imported right now."""
    return {name for name in sys.modules if ".probe_" in name}


def _lost_probes() -> dict[str, str]:
    """Return the probe modules discovery recorded as lost, each with its reason."""
    return {
        failure.check_id: failure.error
        for failure in ledger.failures()
        if ".probe_" in failure.check_id
    }


@contextmanager
def _grafted_probes(package: ModuleType, root: Path) -> Iterator[None]:
    """Graft a subtree of failing and healthy modules onto a real plugin package."""
    for relative_path, body in _PROBE_SOURCES.items():
        module_path = root / relative_path
        module_path.parent.mkdir(parents=True, exist_ok=True)
        module_path.write_text(f'"""Probe module."""\n\n{body}\n', encoding="utf-8")
    package.__path__.append(str(root))
    importlib.invalidate_caches()
    try:
        yield
    finally:
        package.__path__.remove(str(root))
        for name in _probe_modules():
            del sys.modules[name]
        importlib.invalidate_caches()


@pytest.mark.parametrize(
    ("package", "platform"),
    [(plugins, ""), (linux_plugins, "linux")],
    ids=["every platform", "one platform"],
)
def test_broken_module_costs_its_own_checks_and_is_recorded_with_its_cause(
    tmp_path: Path,
    caplog: pytest.LogCaptureFixture,
    package: ModuleType,
    platform: str,
) -> None:
    """A failing module or package is recorded once by name and its siblings load."""
    prefix = f"{package.__name__}."
    with (
        _grafted_probes(package, tmp_path),
        caplog.at_level(logging.WARNING, logger=ledger.__name__),
    ):
        discover_plugins(platform)

        assert _lost_probes() == {
            prefix + name: reason for name, reason in _LOST_PROBES.items()
        }
        assert _probe_modules() == {prefix + name for name in _IMPORTED_PROBES}
    assert sorted(caplog.messages) == [
        f"Check {prefix}{name} failed and produced no findings: {reason}"
        for name, reason in sorted(_LOST_PROBES.items())
    ]


def test_discovery_of_one_platform_imports_no_other_platforms_modules(
    tmp_path: Path,
) -> None:
    """Discovery for Linux leaves the modules beside the Linux package unimported."""
    with _grafted_probes(plugins, tmp_path):
        discover_plugins("linux")

        assert _probe_modules() == set()
        assert _lost_probes() == {}


def test_shipped_plugin_tree_registers_every_check_and_loses_none() -> None:
    """The shipped tree imports cleanly with the pinned check count per platform."""
    discover_plugins()

    assert ledger.failures() == ()
    assert Counter(check.platform for check in PLUGIN_REGISTRY.values()) == {
        "linux": 41,
        "windows": 125,
    }


def test_second_check_with_a_taken_id_is_refused() -> None:
    """Registering another class under a taken id raises and keeps the first class."""
    with patch.dict(PLUGIN_REGISTRY, {}, clear=True):
        register_plugin(_FirstCheck)

        with pytest.raises(ValueError, match="duplicate check id") as refusal:
            register_plugin(_SecondCheck)

        assert dict(PLUGIN_REGISTRY) == {"shared": _FirstCheck}
    assert str(refusal.value) == (
        f"duplicate check id 'shared': {__name__}._FirstCheck and "
        f"{__name__}._SecondCheck"
    )


def test_registering_the_same_check_twice_keeps_one_entry() -> None:
    """Registering the same class again returns it and keeps a single entry."""
    with patch.dict(PLUGIN_REGISTRY, {}, clear=True):
        assert register_plugin(_FirstCheck) is _FirstCheck
        assert register_plugin(_FirstCheck) is _FirstCheck

        assert dict(PLUGIN_REGISTRY) == {"shared": _FirstCheck}
