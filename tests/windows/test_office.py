"""Tests for the Office registry roots and the application keys below them."""

from __future__ import annotations

from pyrsistencesniper.windows.office import (
    CLICK_TO_RUN_MACHINE,
    MACHINE_OFFICE_ROOTS,
    USER_OFFICE_ROOT,
    application_keys,
)


def test_machine_roots_are_the_office_key_and_its_click_to_run_mirror() -> None:
    """Machine settings sit below the Office key and its Click-to-Run copy of HKLM."""
    assert CLICK_TO_RUN_MACHINE == r"Microsoft\Office\ClickToRun\REGISTRY\MACHINE"
    assert MACHINE_OFFICE_ROOTS == (
        r"Microsoft\Office",
        r"Microsoft\Office\ClickToRun\REGISTRY\MACHINE\Software\Microsoft\Office",
    )


def test_user_root_sits_below_the_software_key_of_the_user_hive() -> None:
    """The per-user Office key is reached from the root of NTUSER.DAT."""
    assert USER_OFFICE_ROOT == r"Software\Microsoft\Office"


def test_application_keys_list_the_unversioned_key_then_each_version() -> None:
    """An application has its unversioned key, then one per Office version."""
    assert application_keys(USER_OFFICE_ROOT, "Word") == [
        r"Software\Microsoft\Office\Word",
        r"Software\Microsoft\Office\14.0\Word",
        r"Software\Microsoft\Office\15.0\Word",
        r"Software\Microsoft\Office\16.0\Word",
    ]
