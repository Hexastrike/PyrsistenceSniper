"""Office registry locations shared by the checks that read Office settings."""

from __future__ import annotations

# Office 2010, 2013 and 2016 onward, which still writes 16.0
OFFICE_VERSIONS: tuple[str, ...] = ("14.0", "15.0", "16.0")

# A Click-to-Run install mirrors the machine registry below this key of the
# SOFTWARE hive, and Office reads its machine settings through that mirror.
CLICK_TO_RUN_MACHINE: str = r"Microsoft\Office\ClickToRun\REGISTRY\MACHINE"

MACHINE_OFFICE_ROOTS: tuple[str, ...] = (
    r"Microsoft\Office",
    rf"{CLICK_TO_RUN_MACHINE}\Software\Microsoft\Office",
)
USER_OFFICE_ROOT: str = r"Software\Microsoft\Office"


def application_keys(office_root: str, application: str) -> list[str]:
    """Return an application's keys below an Office root, unversioned key first."""
    return [
        f"{office_root}\\{application}",
        *(f"{office_root}\\{version}\\{application}" for version in OFFICE_VERSIONS),
    ]
