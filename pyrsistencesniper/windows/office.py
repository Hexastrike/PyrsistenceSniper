"""Office registry locations shared by the checks that read Office settings."""

from __future__ import annotations

# Office 2010 and 2013, then 16.0 for every release since Office 2016
OFFICE_VERSIONS: tuple[str, ...] = ("14.0", "15.0", "16.0")

_OFFICE_KEY = r"Microsoft\Office"
_SOFTWARE_OFFICE_KEY = rf"Software\{_OFFICE_KEY}"

CLICK_TO_RUN_MACHINE = rf"{_OFFICE_KEY}\ClickToRun\REGISTRY\MACHINE"
MACHINE_OFFICE_ROOTS: tuple[str, ...] = (
    _OFFICE_KEY,
    rf"{CLICK_TO_RUN_MACHINE}\{_SOFTWARE_OFFICE_KEY}",
)
USER_OFFICE_ROOT = _SOFTWARE_OFFICE_KEY


def application_keys(office_root: str, application: str) -> list[str]:
    """Return an application's keys below an Office root, unversioned key first."""
    return [
        f"{office_root}\\{application}",
        *(f"{office_root}\\{version}\\{application}" for version in OFFICE_VERSIONS),
    ]
