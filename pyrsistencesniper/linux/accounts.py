"""Account database lines as the account checks read and report them."""

from __future__ import annotations

import re
from collections.abc import Iterable, Iterator

ACCOUNTS_FILE = "/etc/passwd"
MAX_ACCOUNT_BYTES = 8 << 20
# The characters glibc's isspace() takes for blanks in the C locale
BLANKS = " \t\n\v\f\r"

_FIELD_SEPARATOR = ":"
_PASSWD_FIELDS = 7
_NAME_FIELD = 0
_PASSWORD_FIELD = 1
_USER_ID_FIELD = 2
_GROUP_ID_FIELD = 3
_NUMBER = re.compile(f"[{BLANKS}]*([+-]?)([0-9]+)")
_UINT32_MAX = 2**32 - 1
_ULLONG_MAX = 2**64 - 1
_MAX_ULLONG_DIGITS = len(str(_ULLONG_MAX))
_HASHLESS_PASSWORDS = frozenset({"", "x", "*", "!", "!!"})

PasswdEntry = tuple[list[str], int]


def database_lines(text: str) -> Iterator[str]:
    """Yield each line glibc parses, cut at its first NUL and leading blanks dropped."""
    for raw in text.split("\n"):
        line = raw.partition("\0")[0].lstrip(BLANKS)
        if line and not line.startswith("#"):
            yield line


def account_number(field: str) -> int | None:
    """Return a number field as glibc reads it, None where glibc refuses the line."""
    number = _NUMBER.fullmatch(field)
    if number is None:
        return None
    sign, digits = number.groups()
    significant = digits.lstrip("0") or "0"
    if len(significant) > _MAX_ULLONG_DIGITS:
        return None
    magnitude = int(significant)
    if magnitude > _ULLONG_MAX:
        return None
    value = -magnitude & _ULLONG_MAX if sign == "-" else magnitude
    return value if value <= _UINT32_MAX else None


def is_compat_name(name: str) -> bool:
    """Report whether a name starts with + or -, which glibc's lookups pass over."""
    return name.startswith(("+", "-"))


def passwd_accounts(text: str) -> Iterator[PasswdEntry]:
    """Yield fields and user ID of each passwd entry glibc's lookups can return."""
    for line in database_lines(text):
        fields = line.split(_FIELD_SEPARATOR, _PASSWD_FIELDS - 1)
        if len(fields) <= _GROUP_ID_FIELD or is_compat_name(fields[_NAME_FIELD]):
            continue
        uid = account_number(fields[_USER_ID_FIELD])
        if uid is None or account_number(fields[_GROUP_ID_FIELD]) is None:
            continue
        yield fields, uid


def first_entries(entries: Iterable[PasswdEntry]) -> Iterator[PasswdEntry]:
    """Yield the first entry of each account name, the one getpwnam returns."""
    seen: set[str] = set()
    for fields, uid in entries:
        if fields[_NAME_FIELD] not in seen:
            seen.add(fields[_NAME_FIELD])
            yield fields, uid


def account_line(fields: list[str]) -> str:
    """Return an /etc/passwd line for a report, with a password hash left out."""
    shown = list(fields)
    if shown[_PASSWORD_FIELD] not in _HASHLESS_PASSWORDS:
        shown[_PASSWORD_FIELD] = "<hash>"
    return _FIELD_SEPARATOR.join(shown)
