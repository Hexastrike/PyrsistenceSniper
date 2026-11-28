"""Linux artifact discovery and the context binding the tree, accounts and helpers."""

from __future__ import annotations

import functools
import logging
from collections.abc import Iterator
from pathlib import Path
from typing import NamedTuple

from pyrsistencesniper.core import ledger
from pyrsistencesniper.core.filesystem import safe_is_dir, safe_is_file, safe_iterdir
from pyrsistencesniper.core.models import (
    AccessLevel,
    Finding,
    SourceRecord,
    SourceStatus,
)
from pyrsistencesniper.core.platform import Platform, ScanContext
from pyrsistencesniper.core.timeline import timestamp
from pyrsistencesniper.linux.accounts import (
    ACCOUNTS_FILE,
    MAX_ACCOUNT_BYTES,
    first_entries,
    passwd_accounts,
)
from pyrsistencesniper.linux.gtfobins import download_gtfobins
from pyrsistencesniper.linux.resolver import LinuxResolver
from pyrsistencesniper.linux.timeline import LinuxEvidence
from pyrsistencesniper.posix.bodyfile import Bodyfile
from pyrsistencesniper.posix.filesystem import PosixImage
from pyrsistencesniper.posix.passwd import Account, is_user_id

logger = logging.getLogger(__name__)

_LINUX_MARKERS = (ACCOUNTS_FILE, "/etc/os-release", "/usr/lib/os-release")
_HOMES_DIRECTORY = "/home"
_SUPERUSER = "root"
_SUPERUSER_ID = 0
_BODYFILE_NAMES = frozenset({"bodyfile", "bodyfile.txt"})
_BODYFILE_SOURCE = "bodyfile"

_NAME_FIELD = 0
_HOME_FIELD = 5
_IMAGE_ENCODING = "utf-8"
_RAW_BYTE_ERRORS = "surrogateescape"

_MAX_HOSTNAME_FILE_BYTES = 4096


def _listed_accounts(text: str) -> Iterator[Account]:
    """Yield the entry getpwnam returns for each name, spelled as read_text does."""
    for fields, uid in first_entries(passwd_accounts(text)):
        name = fields[_NAME_FIELD]
        home = fields[_HOME_FIELD] if len(fields) > _HOME_FIELD else ""
        spelled = name.encode(_IMAGE_ENCODING, _RAW_BYTE_ERRORS).decode(
            _IMAGE_ENCODING, "backslashreplace"
        )
        yield Account(name=spelled, uid=uid, home=home)


class LinuxContext(ScanContext):
    """Bind the tree, accounts and helpers one Linux detection run reads from."""

    platform = "linux"

    def __init__(
        self,
        root: Path,
        filesystem: PosixImage,
        hostname_override: str = "",
    ) -> None:
        self.root = root
        self.filesystem = filesystem
        self._hostname_override = hostname_override
        self._resolver = LinuxResolver(filesystem)
        self._evidence = LinuxEvidence(filesystem)

    def read_text(self, image_path: str, limit: int, check_id: str) -> str:
        """Return a file's text or empty, recording a file that fails to read whole."""
        try:
            return self.filesystem.read_text(image_path, limit) or ""
        except (OSError, ValueError) as error:
            ledger.record_artifact_failure(check_id, image_path, error)
            return ""

    def read_bytes(self, image_path: str, limit: int, check_id: str) -> bytes:
        """Return a file's bytes or empty, recording a file that fails to read whole."""
        try:
            return self.filesystem.read_bytes(image_path, limit) or b""
        except (OSError, ValueError) as error:
            ledger.record_artifact_failure(check_id, image_path, error)
            return b""

    @functools.cached_property
    def hostname(self) -> str:
        """Return the hostname given, else the first entry /etc/hostname holds."""
        if self._hostname_override:
            return self._hostname_override
        text = self.read_text("/etc/hostname", _MAX_HOSTNAME_FILE_BYTES, "hostname")
        for line in text.splitlines():
            name = line.strip()
            if name and not name.startswith("#"):
                return name
        return ""

    @functools.cached_property
    def _passwd(self) -> tuple[str, SourceStatus, str]:
        """Return /etc/passwd, raw bytes kept, what became of reading it, the error."""
        try:
            content = self.filesystem.read_bytes(ACCOUNTS_FILE, MAX_ACCOUNT_BYTES)
        except (OSError, ValueError) as error:
            return "", SourceStatus.OPEN_FAILED, ledger.describe_failure(error)
        if content is None:
            return "", SourceStatus.NOT_COLLECTED, ""
        text = content.decode(_IMAGE_ENCODING, _RAW_BYTE_ERRORS)
        return text, SourceStatus.OPENED, ""

    @functools.cached_property
    def accounts(self) -> tuple[Account, ...]:
        """Return the listed accounts, then unlisted homes, /root as root's."""
        text, _status, _error = self._passwd
        accounts = list(_listed_accounts(text))
        listed_folders = {self._home_folder(account) for account in accounts}
        stand_ins = [
            Account(name=name, home=f"{_HOMES_DIRECTORY}/{name}")
            for name in self.filesystem.list_names(_HOMES_DIRECTORY)
        ]
        stand_ins.append(Account(name=_SUPERUSER, uid=_SUPERUSER_ID, home="/root"))
        accounts.extend(
            account
            for account in stand_ins
            if self._home_folder(account) not in listed_folders
            and self.filesystem.is_dir(account.home)
        )
        return tuple(accounts)

    def _home_folder(self, account: Account) -> str:
        """Return the folder an account's home leads to, links followed, / for none."""
        return self.filesystem.resolve(account.home or "/")

    @functools.cached_property
    def user_homes(self) -> tuple[Account, ...]:
        """Return one account per distinct home folder, preferring user ID 0."""
        homes: dict[str, Account] = {}
        for account in self.accounts:
            folder = self._home_folder(account)
            if folder in homes:
                if account.uid == _SUPERUSER_ID and homes[folder].uid != _SUPERUSER_ID:
                    homes[folder] = account
            elif self.filesystem.is_dir(folder):
                homes[folder] = account
        return tuple(homes.values())

    @functools.cached_property
    def user_ids(self) -> dict[str, int]:
        """Map each name to the user ID its first entry states, root to 0 by default."""
        user_ids: dict[str, int] = {}
        for account in self.accounts:
            if account.uid >= 0 and account.name:
                user_ids.setdefault(account.name, account.uid)
        user_ids.setdefault(_SUPERUSER, _SUPERUSER_ID)
        return user_ids

    def access_of(self, user: str) -> AccessLevel:
        """Return ROOT for a name or user ID that stands for user ID 0, else USER."""
        uid = int(user) if is_user_id(user) else self.user_ids.get(user)
        return AccessLevel.ROOT if uid == _SUPERUSER_ID else AccessLevel.USER

    def resolve(self, finding: Finding) -> Finding:
        """Return the finding with its resolution fields filled from the image."""
        return self._resolver.resolve(finding)

    def timestamp(self, finding: Finding) -> Finding:
        """Return the finding dated from the bodyfile."""
        return timestamp(finding, self._evidence)

    def inventory(self) -> tuple[SourceRecord, ...]:
        """Return what became of every evidence source this scan expected."""
        _text, accounts_status, accounts_error = self._passwd
        caveat = caveat_detail = ""
        if not self.filesystem.holds_programs:
            caveat = "Programs were not collected"
            caveat_detail = (
                "This is a triage collection without the system's programs. A "
                "target outside it is left unhashed, and only a bodyfile tells "
                "whether it exists."
            )
        records = [
            SourceRecord(
                name="accounts",
                path=ACCOUNTS_FILE,
                status=accounts_status,
                essential=True,
                error=accounts_error,
                loss=(
                    "The account list was not read, so only /root and the folders "
                    "in /home were walked as homes, and every account other than "
                    "root counts as a user."
                ),
            ),
            SourceRecord(
                name="filesystem",
                path=str(self.root),
                status=SourceStatus.OPENED,
                caveat=caveat,
                caveat_detail=caveat_detail,
            ),
        ]
        bodyfile = self.filesystem.bodyfile
        if bodyfile is not None:
            records.append(
                SourceRecord(
                    name=_BODYFILE_SOURCE,
                    path=str(bodyfile.source),
                    status=SourceStatus.OPENED,
                )
            )
        return tuple(records)


class _UnusedBodyfile(NamedTuple):
    """A bodyfile left unused, with the error that kept it closed or the warning."""

    source: Path
    reason: OSError | str

    def report(self) -> None:
        """Record a bodyfile that failed to open, or log why it is left unused."""
        if isinstance(self.reason, OSError):
            ledger.record_artifact_failure(_BODYFILE_SOURCE, self.source, self.reason)
        else:
            logger.warning(self.reason, self.source)


def _open_bodyfile(source: Path) -> Bodyfile | _UnusedBodyfile:
    """Return the parsed bodyfile, or why it is unused: unreadable or empty."""
    try:
        bodyfile = Bodyfile.load(source)
    except OSError as error:
        return _UnusedBodyfile(source, error)
    if not len(bodyfile):
        return _UnusedBodyfile(source, "No usable entries in bodyfile %s")
    return bodyfile


def _named_bodyfile(source: Path) -> Bodyfile | None:
    """Return the bodyfile given with --bodyfile, else report why it is unused."""
    opened = _open_bodyfile(source)
    if isinstance(opened, _UnusedBodyfile):
        opened.report()
        return None
    return opened


def _bodyfiles_beside(root: Path) -> Iterator[Path]:
    """Yield files named as a bodyfile in the root's parent and in folders beside it."""
    parent = root.parent
    # A drive root is its own parent, and the folders beside it are the image's.
    if parent == root:
        return
    siblings = sorted(
        entry for entry in safe_iterdir(parent) if entry != root and safe_is_dir(entry)
    )
    for folder in (parent, *siblings):
        for entry in sorted(safe_iterdir(folder)):
            if entry.name.lower() in _BODYFILE_NAMES and safe_is_file(entry):
                yield entry


def _own_bodyfile(root: Path) -> Bodyfile | None:
    """Return the tree's own bodyfile from beside it, else report why each is unused."""
    collected = PosixImage(root).size(ACCOUNTS_FILE)
    unused: list[_UnusedBodyfile] = []
    for source in _bodyfiles_beside(root):
        opened = _open_bodyfile(source)
        if isinstance(opened, _UnusedBodyfile):
            unused.append(opened)
            continue
        recorded = opened.lookup(ACCOUNTS_FILE)
        if recorded is not None and recorded.size == collected:
            return opened
        unused.append(
            _UnusedBodyfile(
                source,
                f"Ignoring bodyfile %s: its {ACCOUNTS_FILE} entry fails to match "
                "this tree. Pass it with --bodyfile to use it anyway.",
            )
        )
    for rejected in unused:
        rejected.report()
    return None


def build_context(
    path: Path, hostname: str = "", metadata_file: Path | None = None
) -> LinuxContext:
    """Build a LinuxContext over a tree and the bodyfile given or found beside it."""
    if not safe_is_dir(path):
        raise ValueError(f"{path} is no folder. Pass the root folder of a Linux tree.")
    bodyfile = (
        _own_bodyfile(path) if metadata_file is None else _named_bodyfile(metadata_file)
    )
    return LinuxContext(
        root=path,
        filesystem=PosixImage(path, bodyfile),
        hostname_override=hostname,
    )


def detects(path: Path) -> bool:
    """Report whether a scan target is a folder holding /etc/passwd or an os-release."""
    if not safe_is_dir(path):
        return False
    return any(safe_is_file(path / marker.lstrip("/")) for marker in _LINUX_MARKERS)


LINUX = Platform(
    name=LinuxContext.platform,
    default_profile=Path(__file__).with_name("profile.yaml"),
    detects=detects,
    build_context=build_context,
    metadata_option="bodyfile",
    change_basis=(
        "Set only from the modification time a bodyfile recorded for the file on "
        "the host when the evidence was taken. The times of the collected copies "
        "are left out because extraction and repacking replace them."
    ),
    change_artifacts=_BODYFILE_SOURCE,
    refresh_data=download_gtfobins,
)
