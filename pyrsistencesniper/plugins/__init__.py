"""Registry of the persistence checks, filled by importing their modules."""

from __future__ import annotations

import importlib
import logging
import pkgutil

from pyrsistencesniper.core import ledger
from pyrsistencesniper.plugins.base import PersistencePlugin

logger = logging.getLogger(__name__)

PLUGIN_REGISTRY: dict[str, type[PersistencePlugin]] = {}


def register_plugin(cls: type[PersistencePlugin]) -> type[PersistencePlugin]:
    """Register a check class under its id, refusing an id another class holds."""
    check_id = cls.definition.id
    existing = PLUGIN_REGISTRY.get(check_id)
    if existing is not None and existing is not cls:
        raise ValueError(
            f"duplicate check id {check_id!r}: "
            f"{existing.__module__}.{existing.__qualname__} and "
            f"{cls.__module__}.{cls.__qualname__}"
        )
    PLUGIN_REGISTRY[check_id] = cls
    return cls


def _skip_failed_package(_package_name: str) -> None:
    """Skip a package that failed to import; discovery recorded the failure."""


def discover_plugins(platform: str = "") -> None:
    """Import the check modules of one platform, or all, recording each that fails."""
    package_name = f"{__name__}.{platform}" if platform else __name__
    package = importlib.import_module(package_name)
    modules = pkgutil.walk_packages(
        package.__path__, f"{package_name}.", onerror=_skip_failed_package
    )
    for module in modules:
        try:
            importlib.import_module(module.name)
        except Exception as error:
            logger.debug("Plugin import error details:", exc_info=True)
            ledger.record_check_failure(module.name, error)
