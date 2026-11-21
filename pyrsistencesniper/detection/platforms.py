"""The operating systems the scanner supports, and the choice between them."""

from __future__ import annotations

from pathlib import Path

from pyrsistencesniper.core.platform import Platform
from pyrsistencesniper.linux.context import LINUX
from pyrsistencesniper.windows.context import WINDOWS

PLATFORMS: tuple[Platform, ...] = (WINDOWS, LINUX)


class UnknownPlatformError(ValueError):
    """Raised when a scan target matches no supported operating system."""


def detect_platform(path: Path, forced: str = "") -> Platform:
    """Return the platform whose evidence a scan target holds."""
    for platform in PLATFORMS:
        if platform.name == forced or (not forced and platform.detects(path)):
            return platform
    names = ", ".join(platform.name for platform in PLATFORMS)
    if forced:
        raise UnknownPlatformError(
            f"Unsupported operating system: {forced} (supported: {names})"
        )
    # Guessing here would scan the target with the wrong checks and report the
    # silence as a clean result.
    raise UnknownPlatformError(
        f"Cannot tell which operating system '{path}' holds. Pass the directory "
        f"that contains the filesystem root, or name the system with --os ({names})."
    )
