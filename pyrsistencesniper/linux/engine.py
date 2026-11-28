"""Declarative check engine: read the file targets a check declares."""

from __future__ import annotations

from collections.abc import Iterable, Iterator
from dataclasses import dataclass
from typing import NamedTuple

from pyrsistencesniper.core.models import AccessLevel
from pyrsistencesniper.linux.context import LinuxContext
from pyrsistencesniper.posix.filesystem import PosixImage
from pyrsistencesniper.posix.passwd import Account


@dataclass(frozen=True, slots=True)
class FileTarget:
    """Image paths a check reads, files or folders, per_user ones under every home."""

    paths: tuple[str, ...]
    per_user: bool = False


class FileHit(NamedTuple):
    """One file a target matched: where it is, what it leads to, who it runs as."""

    path: str
    resolved: str
    access: AccessLevel


def access_for(account: Account | None) -> AccessLevel:
    """Return ROOT for a system path or the superuser's home, USER for other homes."""
    if account is None or account.is_superuser:
        return AccessLevel.ROOT
    return AccessLevel.USER


def read_targets(
    targets: Iterable[FileTarget], context: LinuxContext
) -> Iterator[FileHit]:
    """Yield every file the targets select, with the path each resolves to."""
    filesystem = context.filesystem
    for target in targets:
        for path, account in _target_paths(target, context):
            access = access_for(account)
            for entry in _files_at(filesystem, path):
                yield FileHit(entry, filesystem.resolve(entry), access)


def _target_paths(
    target: FileTarget, context: LinuxContext
) -> Iterator[tuple[str, Account | None]]:
    """Yield every image path a target covers, with the account it belongs to."""
    if not target.per_user:
        for path in target.paths:
            yield path, None
        return
    for account in context.user_homes:
        home = account.home.rstrip("/")
        for path in target.paths:
            yield f"{home}/{path}", account


def _files_at(filesystem: PosixImage, path: str) -> list[str]:
    """Return a file path itself, or a directory's entries other than subdirectories."""
    if filesystem.is_dir(path):
        entries = (f"{path}/{name}" for name in filesystem.list_names(path))
        return [entry for entry in entries if not filesystem.is_dir(entry)]
    return [path] if filesystem.is_file(path) else []
