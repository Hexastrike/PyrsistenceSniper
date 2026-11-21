"""Plugin registry and auto-discovery for persistence detection plugins."""

from __future__ import annotations

import importlib
import logging
import pkgutil

from pyrsistencesniper.core import ledger
from pyrsistencesniper.plugins.base import PersistencePlugin

logger = logging.getLogger(__name__)


PLUGIN_REGISTRY: dict[str, type[PersistencePlugin]] = {}


def register_plugin(cls: type[PersistencePlugin]) -> type[PersistencePlugin]:
    """Class decorator that adds a plugin to the global plugin registry."""
    check_id = cls.definition.id
    existing = PLUGIN_REGISTRY.get(check_id)
    # Overwriting a duplicate id would drop the replaced check from scans.
    if existing is not None and existing is not cls:
        msg = (
            f"duplicate check id {check_id!r}: "
            f"{existing.__module__}.{existing.__qualname__} and "
            f"{cls.__module__}.{cls.__qualname__}"
        )
        raise ValueError(msg)
    PLUGIN_REGISTRY[check_id] = cls
    return cls


def _record_lost_module(modname: str, error: BaseException) -> None:
    """Record a plugin module that would not import as coverage the scan lost."""
    logger.warning("Failed to import plugin module %s", modname)
    logger.debug("Plugin import error details:", exc_info=True)
    ledger.record_check_failure(modname, error)


def discover_plugins(platform: str = "") -> None:
    """Import the plugin modules of one platform, or of all, so they register."""
    # A module that raises costs its own checks and nothing else. walk_packages
    # yields a package before importing it to descend, so the import below is
    # the first attempt and records the failure with its cause. The walk's own
    # retry of a failed package has nothing to add, and its handler exists
    # because without one the walk re-raises anything but an ImportError.
    package = importlib.import_module(f"{__name__}.{platform}") if platform else None
    paths = package.__path__ if package is not None else __path__
    prefix = f"{package.__name__}." if package is not None else f"{__name__}."
    for module in pkgutil.walk_packages(paths, prefix, onerror=lambda _name: None):
        try:
            importlib.import_module(module.name)
        except Exception as error:
            _record_lost_module(module.name, error)
