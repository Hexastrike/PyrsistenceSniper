"""Builders shared by the Linux check tests."""

from __future__ import annotations

from pathlib import Path

from pyrsistencesniper.linux.context import LinuxContext, build_context

from ...posix.conftest import make_tree

ACCOUNTS = (
    "root:x:0:0:root:/root:/bin/bash\nalice:x:1000:1000:Alice:/home/alice:/bin/bash\n"
)


def linux_context(tmp_path: Path, files: dict[str, str]) -> LinuxContext:
    """Build a context over a tree with two accounts and the given files."""
    # The tree gets a folder of its own so that nothing beside it is discovered.
    root = make_tree(tmp_path / "image", {"etc/passwd": ACCOUNTS, **files})
    return build_context(root, hostname="LAB")
