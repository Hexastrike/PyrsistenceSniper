"""Builders shared by the Linux check tests."""

from __future__ import annotations

from pathlib import Path

from pyrsistencesniper.linux.context import LinuxContext, build_context

from ...posix.conftest import make_tree

ACCOUNTS = (
    "root:x:0:0:root:/root:/bin/bash\nalice:x:1000:1000:Alice:/home/alice:/bin/bash\n"
)


def linux_context(
    tmp_path: Path, files: dict[str, str], metadata_file: Path | None = None
) -> LinuxContext:
    """Build a context over an image folder of its own with two accounts and files."""
    root = make_tree(tmp_path / "image", {"etc/passwd": ACCOUNTS, **files})
    return build_context(root, hostname="LAB", metadata_file=metadata_file)
