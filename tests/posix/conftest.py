"""Builders for collected POSIX trees and bodyfiles used across the suite."""

from __future__ import annotations

from pathlib import Path

from pyrsistencesniper.posix.bodyfile import Bodyfile

_RECORDED_TIME = 1_750_000_000


def make_tree(root: Path, files: dict[str, str]) -> Path:
    """Write files under a root, keyed by their path relative to it."""
    for relative, content in files.items():
        target = root / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content, encoding="utf-8", newline="\n")
    return root


def body_line(
    path: str,
    mode: str = "-rw-r--r--",
    *,
    target: str = "",
    modified: int = _RECORDED_TIME,
    changed: int = _RECORDED_TIME,
    born: int = _RECORDED_TIME,
) -> str:
    """Return one bodyfile line in the form UAC and find-based tools write."""
    name = f"{path} -> {target}" if target else path
    return f"0|{name}|7|{mode}|0|0|10|{modified}|{modified}|{changed}|{born}"


def make_bodyfile(directory: Path, lines: list[str]) -> Bodyfile:
    """Write bodyfile lines to disk and load them."""
    source = directory / "bodyfile.txt"
    source.write_text("\n".join(lines) + "\n", encoding="utf-8", newline="\n")
    return Bodyfile.load(source)
