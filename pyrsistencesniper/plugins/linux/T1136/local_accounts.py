"""Detection for accounts that hold the user ID of root."""

from __future__ import annotations

import functools
import re
from collections.abc import Iterator

from pyrsistencesniper.core.models import (
    AccessLevel,
    CheckDefinition,
    FileWriteTime,
    Finding,
)
from pyrsistencesniper.linux.accounts import (
    ACCOUNTS_FILE,
    MAX_ACCOUNT_BYTES,
    PasswdEntry,
    account_line,
    first_entries,
    passwd_accounts,
)
from pyrsistencesniper.plugins import register_plugin
from pyrsistencesniper.plugins.linux.base import LinuxPlugin

_IMAGE_ENCODING = "utf-8"
_RAW_BYTE_ERRORS = "surrogateescape"
_MUSL_LOADER = re.compile(r"ld-musl-[^/]+\.so\.1")
_FIELD_SEPARATOR = ":"
_PASSWD_FIELDS = 7
_SHELL_FIELD = _PASSWD_FIELDS - 1
_NAME_SEARCH_START = 1
_NAME_FIELD = 0
_USER_ID_FIELD = 2
_GROUP_ID_FIELD = 3
_ID_RANGE = 2**32
_DIGITS_THAT_FIX_32_BITS = 32


def _musl_id(field: str) -> int | None:
    """Return the ID musl reads from a field of ASCII digits, wrapped at 32 bits."""
    if field and not (field.isascii() and field.isdigit()):
        return None
    return int(field[-_DIGITS_THAT_FIX_32_BITS:] or "0") % _ID_RANGE


def _musl_entries(text: str) -> Iterator[PasswdEntry]:
    """Yield the fields and user ID of each passwd line musl's getpwent accepts."""
    lines = text.split("\n")
    # musl cuts the last character of every line, so an unterminated one loses it.
    lines[-1] = lines[-1][:-1]
    for line in lines:
        name_end = line.find(_FIELD_SEPARATOR, _NAME_SEARCH_START)
        if name_end < 0:
            continue
        rest = line[name_end + 1 :].split(_FIELD_SEPARATOR, _SHELL_FIELD - 1)
        fields = [line[:name_end], *rest]
        if len(fields) < _PASSWD_FIELDS:
            continue
        if "\0" in _FIELD_SEPARATOR.join(fields[:_SHELL_FIELD]):
            continue
        uid = _musl_id(fields[_USER_ID_FIELD])
        if uid is not None and _musl_id(fields[_GROUP_ID_FIELD]) is not None:
            yield fields, uid


@register_plugin
class AccountSuperuser(LinuxPlugin):
    """Detects accounts other than root that hold user ID 0."""

    definition = CheckDefinition(
        id="account_superuser",
        technique="Superuser Account",
        mitre_id="T1136.001",
        description=(
            "An account with user ID 0 is root under another name: whoever logs "
            "in to it, with its own password or key, holds every right root has."
        ),
    )

    @functools.cached_property
    def _musl(self) -> bool:
        """Report whether the image's programs use the musl loader."""
        names = self.filesystem.list_names("/lib")
        return any(_MUSL_LOADER.fullmatch(name) for name in names)

    def _accounts_text(self) -> str:
        """Return /etc/passwd with raw bytes kept apart, recording a failed read."""
        content = self._read_bytes(ACCOUNTS_FILE, MAX_ACCOUNT_BYTES)
        return content.decode(_IMAGE_ENCODING, _RAW_BYTE_ERRORS)

    def run(self) -> list[Finding]:
        """Report the passwd line of each account besides root that holds user ID 0."""
        text = self._accounts_text()
        entries = _musl_entries(text) if self._musl else passwd_accounts(text)
        return [
            self.make_finding(
                path=ACCOUNTS_FILE,
                value=account_line(fields)
                .encode(_IMAGE_ENCODING, _RAW_BYTE_ERRORS)
                .decode(_IMAGE_ENCODING, "backslashreplace"),
                access=AccessLevel.ROOT,
                command="",
                time_evidence=(FileWriteTime(path=ACCOUNTS_FILE),),
            )
            for fields, uid in first_entries(entries)
            if uid == 0 and fields[_NAME_FIELD] != "root"
        ]
