"""Tests of the metadata Windows checks declare and of the shared check builders."""

from __future__ import annotations

import re
from pathlib import Path
from types import SimpleNamespace

from pyrsistencesniper.core.models import CheckDefinition
from pyrsistencesniper.windows.engine import RegistryTarget

from .conftest import setup_filesystem, windows_checks

_MITRE_ID = re.compile(r"T\d{4}(\.\d{3})?")
_MIN_DESCRIPTION_LENGTH = 11


def _metadata_problems(definition: CheckDefinition[RegistryTarget]) -> list[str]:
    """Return what is blank or malformed in the metadata of one check."""
    problems: list[str] = []
    if not definition.technique.strip():
        problems.append("technique is blank")
    if _MITRE_ID.fullmatch(definition.mitre_id) is None:
        problems.append(f"mitre_id {definition.mitre_id!r} is no technique id")
    if len(definition.description.strip()) < _MIN_DESCRIPTION_LENGTH:
        problems.append(f"description {definition.description!r} says too little")
    return problems


def test_every_check_declares_complete_metadata() -> None:
    """Every check declares a technique, a MITRE technique id and a description."""
    incomplete = {
        check_id: problems
        for check_id, plugin in windows_checks().items()
        if (problems := _metadata_problems(plugin.definition))
    }

    assert incomplete == {}


def test_blank_and_malformed_metadata_is_named() -> None:
    """A blank technique, a malformed MITRE id and a terse description are named."""
    definition: CheckDefinition[RegistryTarget] = CheckDefinition(
        id="incomplete", technique=" ", mitre_id="T15", description="Short"
    )

    assert _metadata_problems(definition) == [
        "technique is blank",
        "mitre_id 'T15' is no technique id",
        "description 'Short' says too little",
    ]


def test_setup_filesystem_writes_text_as_utf8_with_lf_and_bytes_unchanged(
    tmp_path: Path,
) -> None:
    """Text lands as UTF-8 with LF line ends on any host, and bytes land as given."""
    plugin = SimpleNamespace(filesystem=SimpleNamespace(image_root=tmp_path))

    setup_filesystem(
        plugin, {r"dir\file.txt": "line1\nsnow ☃\n", r"dir\raw.bin": b"\x00\r\n"}
    )

    assert (tmp_path / "dir" / "file.txt").read_bytes() == b"line1\nsnow \xe2\x98\x83\n"
    assert (tmp_path / "dir" / "raw.bin").read_bytes() == b"\x00\r\n"
