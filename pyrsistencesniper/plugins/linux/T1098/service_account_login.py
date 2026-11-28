"""Detection for service accounts that hold a usable password."""

from __future__ import annotations

import re
import string
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta

from pyrsistencesniper.core.models import (
    AccessLevel,
    CheckDefinition,
    FileWriteTime,
    Finding,
)
from pyrsistencesniper.linux.accounts import (
    ACCOUNTS_FILE,
    BLANKS,
    MAX_ACCOUNT_BYTES,
    account_line,
    account_number,
    database_lines,
    first_entries,
    passwd_accounts,
)
from pyrsistencesniper.plugins import register_plugin
from pyrsistencesniper.plugins.linux.base import LinuxPlugin

_SUPERUSER_ID = 0
_DES_HASH_CHARS = 13
_BIGCRYPT_SEGMENT_CHARS = 11
_MAX_BIGCRYPT_SEGMENTS = 16
_DES_ALPHABET = frozenset(f"./{string.digits}{string.ascii_letters}")
_DES_SEGMENT_LAST_CHARS = frozenset(".26AEIMQUYcgkosw")

_SHADOW_FILE = "/etc/shadow"
_ACCEPTED_AGING_SHAPES = frozenset(
    {(3, True), (4, False), (6, True), (7, True), (7, False)}
)
_WARNING_PERIOD_FIELD = 3
_CHANGE_AT_NEXT_LOGIN = 0
_EPOCH = datetime(1970, 1, 1, tzinfo=UTC)

_LOGIN_DEFS = "/etc/login.defs"
_MAX_LOGIN_DEFS_BYTES = 1 << 20
_DEFAULT_FIRST_REGULAR_ID = 1000
_DEF_LOAD_BUFFER_BYTES = 1024
_FGETS_PIECE_BYTES = _DEF_LOAD_BUFFER_BYTES - len(b"\0")
_C_BLANKS = BLANKS.encode("ascii")
_SETTING_BLANKS = b" \t"
_SETTING_GAP = re.compile(b"[" + re.escape(_SETTING_BLANKS) + b"]")
_DIGITS_OF_BASE = {
    16: b"0123456789abcdefABCDEF",
    8: b"01234567",
    10: b"0123456789",
}
_UNSIGNED_LONG_MAX = 2**64 - 1
_MAX_UNSIGNED_LONG_DIGITS = len(f"{_UNSIGNED_LONG_MAX:o}")
_USER_ID_MASK = 2**32 - 1


def _login_defs_lines(content: bytes) -> Iterator[bytes]:
    """Yield each line def_load reads with fgets into 1024 bytes, cut at a NUL."""
    for line in content.split(b"\n"):
        for start in range(0, len(line) + 1, _FGETS_PIECE_BYTES):
            yield line[start : start + _FGETS_PIECE_BYTES].partition(b"\0")[0]


def _unsigned_long(text: bytes) -> int | None:
    """Return a whole text as strtoul reads it in base 0, None where it refuses it."""
    number = text.lstrip(_C_BLANKS)
    sign = number[:1] if number.startswith((b"+", b"-")) else b""
    digits = number[len(sign) :]
    if digits.startswith((b"0x", b"0X")):
        base, digits = 16, digits[2:]
    else:
        base = 8 if digits.startswith(b"0") else 10
    if not digits or digits.lstrip(_DIGITS_OF_BASE[base]):
        return None
    significant = digits.lstrip(b"0") or b"0"
    if len(significant) > _MAX_UNSIGNED_LONG_DIGITS:
        return None
    magnitude = int(significant, base)
    if magnitude > _UNSIGNED_LONG_MAX:
        return None
    return -magnitude & _UNSIGNED_LONG_MAX if sign == b"-" else magnitude


def _first_regular_id(login_defs: bytes) -> int:
    """Return the UID_MIN useradd reads from login.defs: its last line's, else 1000."""
    stated = None
    for line in _login_defs_lines(login_defs):
        setting = line.rstrip(_C_BLANKS).lstrip(_SETTING_BLANKS)
        name, *value = _SETTING_GAP.split(setting, maxsplit=1)
        if name == b"UID_MIN" and value:
            stated = value[0].lstrip(_SETTING_BLANKS + b'"').partition(b'"')[0]
    first_regular = None if stated is None else _unsigned_long(stated)
    if first_regular is None:
        return _DEFAULT_FIRST_REGULAR_ID
    return first_regular & _USER_ID_MASK


def _shadow_entry(after_name: str) -> tuple[str, str] | None:
    """Return password and day count of the fields glibc accepts behind a name."""
    password, *aging = after_name.split(":")
    if len(aging) > _WARNING_PERIOD_FIELD:
        # glibc skips the blanks in front of the warning period.
        aging[_WARNING_PERIOD_FIELD] = aging[_WARNING_PERIOD_FIELD].lstrip(BLANKS)
    if (len(aging), bool(aging and aging[-1])) not in _ACCEPTED_AGING_SHAPES:
        return None
    if any(field and account_number(field) is None for field in aging):
        return None
    return password, aging[0]


def _shadow_entries(text: str, names: set[str]) -> dict[str, tuple[str, str]]:
    """Map each name asked for to password and day count of its first accepted line."""
    entries: dict[str, tuple[str, str]] = {}
    for line in database_lines(text):
        name, _separator, after_name = line.partition(":")
        if name in names and name not in entries:
            entry = _shadow_entry(after_name)
            if entry is not None:
                entries[name] = entry
    return entries


def _is_shadowed(name: str, password: str) -> bool:
    """Report whether pam_unix takes an account's password from /etc/shadow."""
    return password in ("x", f"##{name}")


def _without_hpux_aging(password: str) -> str:
    """Cut the HP-UX aging off a field, as pam_unix does from index 13 on."""
    for index in range(_DES_HASH_CHARS, len(password)):
        if password[index] not in _DES_ALPHABET:
            return password[:index]
    return password


def _takes_a_password(password: str) -> bool:
    """Report whether a password field can match what crypt makes of a password."""
    if not password:
        return True
    if password.startswith(("!", "*")):
        return False
    if password.startswith("$"):
        return True
    des_hash = _without_hpux_aging(password)
    segment_chars = len(des_hash) - _DES_HASH_CHARS
    return (
        _DES_ALPHABET.issuperset(des_hash)
        and segment_chars >= 0
        and segment_chars % _BIGCRYPT_SEGMENT_CHARS == 0
        and segment_chars // _BIGCRYPT_SEGMENT_CHARS < _MAX_BIGCRYPT_SEGMENTS
        and _DES_SEGMENT_LAST_CHARS.issuperset(
            des_hash[_DES_HASH_CHARS - 1 :: _BIGCRYPT_SEGMENT_CHARS]
        )
    )


def _changed_on(days: str) -> str:
    """Return the date the day count of a shadow entry records, or empty for none."""
    count = account_number(days)
    if count is None or count == _CHANGE_AT_NEXT_LOGIN:
        return ""
    try:
        return (_EPOCH + timedelta(days=count)).strftime("%Y-%m-%d")
    except OverflowError:
        return ""


@register_plugin
class ServiceAccountLogin(LinuxPlugin):
    """Detects service accounts whose password was set."""

    definition = CheckDefinition(
        id="service_account_login",
        technique="Service Account Password",
        mitre_id="T1098",
        description=(
            "This service account holds a usable password. Service accounts "
            "ship locked, so the password was set on this host and the account "
            "now accepts logins."
        ),
    )

    def run(self) -> list[Finding]:
        """Report each account above user ID 0 and below UID_MIN that has a password."""
        first_regular = _first_regular_id(
            self._read_bytes(_LOGIN_DEFS, _MAX_LOGIN_DEFS_BYTES)
        )
        shadow_text = self._read_text(_SHADOW_FILE, MAX_ACCOUNT_BYTES)
        service_accounts = [
            fields
            for fields, uid in first_entries(
                passwd_accounts(self._read_text(ACCOUNTS_FILE, MAX_ACCOUNT_BYTES))
            )
            if _SUPERUSER_ID < uid < first_regular
        ]
        handed_over = {
            name
            for name, password, *_rest in service_accounts
            if _is_shadowed(name, password)
        }
        shadow = _shadow_entries(shadow_text, handed_over)
        findings: list[Finding] = []
        for fields in service_accounts:
            name, password, *_rest = fields
            source, days = ACCOUNTS_FILE, ""
            if _is_shadowed(name, password):
                if name not in shadow:
                    continue
                source = _SHADOW_FILE
                password, days = shadow[name]
            if not _takes_a_password(password):
                continue
            description = self.definition.description
            if changed := _changed_on(days):
                description += (
                    f" The entry records its last password change on {changed}."
                )
            findings.append(
                self.make_finding(
                    path=f"{source} [{name}]",
                    value=account_line(fields),
                    access=AccessLevel.USER,
                    description=description,
                    command="",
                    time_evidence=(FileWriteTime(path=source),),
                )
            )
        return findings
