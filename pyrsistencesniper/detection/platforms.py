"""The operating systems the scanner supports, and the choice between them."""

from __future__ import annotations

from pathlib import Path

from pyrsistencesniper.core.platform import Platform
from pyrsistencesniper.linux.context import LINUX
from pyrsistencesniper.windows.context import WINDOWS

PLATFORMS: tuple[Platform, ...] = (WINDOWS, LINUX)
_SUPPORTED_NAMES = ", ".join(platform.name for platform in PLATFORMS)


class UnknownPlatformError(ValueError):
    """Raised for a scan target or system name that matches no supported platform."""


def _platform_named(name: str) -> Platform:
    """Return the platform with the given name, refusing a name no platform has."""
    for platform in PLATFORMS:
        if platform.name == name:
            return platform
    raise UnknownPlatformError(
        f"Unsupported operating system: {name} (supported: {_SUPPORTED_NAMES})"
    )


def detect_platform(path: Path, forced: str = "") -> Platform:
    """Return the forced platform, or else the one whose layout the target holds."""
    if forced:
        return _platform_named(forced)
    for platform in PLATFORMS:
        if platform.detects(path):
            return platform
    raise UnknownPlatformError(
        f"Unknown operating system layout in '{path}'. Pass an image root "
        f"directory, or name the system with --os ({_SUPPORTED_NAMES})."
    )
