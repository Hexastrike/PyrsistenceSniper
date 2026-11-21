"""Linux artifact discovery and the context binding the tree, accounts and helpers."""

from __future__ import annotations

import functools
import logging
import stat
from pathlib import Path

from pyrsistencesniper.core import ledger
from pyrsistencesniper.core.filesystem import (
    io_path,
    safe_is_dir,
    safe_is_file,
    safe_iterdir,
)
from pyrsistencesniper.core.models import (
    AccessLevel,
    Finding,
    SourceRecord,
    SourceStatus,
)
from pyrsistencesniper.core.platform import Platform, ScanContext
from pyrsistencesniper.core.timeline import timestamp
from pyrsistencesniper.linux.gtfobins import download_gtfobins
from pyrsistencesniper.linux.resolver import LinuxResolver
from pyrsistencesniper.linux.timeline import LinuxEvidence
from pyrsistencesniper.posix.bodyfile import Bodyfile
from pyrsistencesniper.posix.filesystem import PosixImage
from pyrsistencesniper.posix.passwd import Account, parse_passwd

logger = logging.getLogger(__name__)

_ACCOUNTS_FILE = "/etc/passwd"
_HOSTNAME = "/etc/hostname"
_OS_MARKERS = ("etc/passwd", "etc/os-release", "usr/lib/os-release")
_HOME_PARENTS = ("/home",)
_ROOT_HOME = "/root"
_SUPERUSER = "root"
_BODYFILE_NAMES = frozenset({"bodyfile", "bodyfile.txt"})

# Account databases are small text files; a larger one is not what it claims.
_MAX_ACCOUNT_BYTES = 8 << 20
_MAX_HOSTNAME_BYTES = 4096

_ACCOUNTS_LOST = (
    "The account list was not read. Checks that walk each user's files "
    "produced nothing, so their findings are missing."
)
_NO_PROGRAMS = "Programs were not collected"
_NO_PROGRAMS_DETAIL = (
    "This is a triage collection without the system's programs. A target "
    "outside it could not be checked for existence, hashed or matched to a "
    "package, so those columns are blank."
)

_CHANGE_BASIS = (
    "Set only from the modification time a bodyfile recorded for the file on "
    "the host when the evidence was taken. The times of the collected copies "
    "are never used, because extraction and repacking replace them."
)
_CHANGE_ARTIFACTS = "bodyfile"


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

    # A file that is there and cannot be read whole is coverage the scan lost.
    # Taking it for empty would let padding past the size limit hide whatever
    # the file holds, with nothing in the report to say so.
    def read_text(self, image_path: str, limit: int, check_id: str = "") -> str:
        """Return a text file of the image, recording one that cannot be read."""
        try:
            return self.filesystem.read_text(image_path, limit) or ""
        except (OSError, ValueError) as error:
            ledger.record_artifact_failure(check_id, image_path, error)
            return ""

    @functools.cached_property
    def hostname(self) -> str:
        """Return the hostname, reading /etc/hostname if not overridden."""
        if self._hostname_override:
            return self._hostname_override
        for line in self.read_text(_HOSTNAME, _MAX_HOSTNAME_BYTES).splitlines():
            name = line.strip()
            if name and not name.startswith("#"):
                return name
        return ""

    @functools.cached_property
    def _passwd(self) -> tuple[str, SourceStatus, str]:
        """Return the account list's text and what became of reading it."""
        try:
            text = self.filesystem.read_text(_ACCOUNTS_FILE, _MAX_ACCOUNT_BYTES)
        except (OSError, ValueError) as error:
            return "", SourceStatus.OPEN_FAILED, ledger.describe_failure(error)
        if text is None:
            return "", SourceStatus.NOT_COLLECTED, ""
        return text, SourceStatus.OPENED, ""

    @functools.cached_property
    def accounts(self) -> tuple[Account, ...]:
        """Return the listed accounts, then home directories nothing lists."""
        # A home directory with no account entry belongs to a directory-service
        # user or to an account that was deleted; its startup files still exist.
        accounts = parse_passwd(self._passwd[0])
        known_homes = {account.home.rstrip("/") for account in accounts}
        candidates = [
            f"{parent}/{name}"
            for parent in _HOME_PARENTS
            for name in self.filesystem.list_names(parent)
        ]
        candidates.append(_ROOT_HOME)
        accounts.extend(
            Account(name=home.rpartition("/")[2], home=home)
            for home in candidates
            if home not in known_homes and self.filesystem.is_dir(home)
        )
        return tuple(accounts)

    @functools.cached_property
    def user_homes(self) -> tuple[Account, ...]:
        """Return one account per distinct home directory the tree holds."""
        seen: set[str] = set()
        homes: list[Account] = []
        for account in self.accounts:
            home = account.home.rstrip("/")
            if not home or home in seen or not self.filesystem.is_dir(home):
                continue
            seen.add(home)
            homes.append(account)
        return tuple(homes)

    # cron and systemd accept a number where they accept a name, and any
    # account holding user ID 0 is root whatever it is called.
    def access_of(self, user: str) -> AccessLevel:
        """Return the privilege a command runs with for a named or numbered user."""
        if user.isdigit():
            uid = int(user)
        else:
            uids = {account.name: account.uid for account in self.accounts}
            uid = uids.get(user, 0 if user == _SUPERUSER else -1)
        return AccessLevel.ROOT if uid == 0 else AccessLevel.USER

    def resolve(self, finding: Finding) -> Finding:
        """Return the finding with its resolution fields filled from the image."""
        return self._resolver.resolve(finding)

    def timestamp(self, finding: Finding) -> Finding:
        """Return the finding dated from the bodyfile."""
        return timestamp(finding, self._evidence)

    def inventory(self) -> tuple[SourceRecord, ...]:
        """Return what became of every evidence source this scan expected."""
        _text, accounts_status, accounts_error = self._passwd
        whole = self.filesystem.holds_programs
        records = [
            SourceRecord(
                name="accounts",
                path=_ACCOUNTS_FILE,
                status=accounts_status,
                essential=True,
                error=accounts_error,
                loss=_ACCOUNTS_LOST,
            ),
            SourceRecord(
                name="filesystem",
                path=str(self.root),
                status=SourceStatus.OPENED,
                caveat="" if whole else _NO_PROGRAMS,
                caveat_detail="" if whole else _NO_PROGRAMS_DETAIL,
            ),
        ]
        bodyfile = self.filesystem.bodyfile
        if bodyfile is not None:
            records.append(
                SourceRecord(
                    name="bodyfile",
                    path=str(bodyfile.source),
                    status=SourceStatus.OPENED,
                )
            )
        return tuple(records)


def _load_bodyfile(source: Path) -> Bodyfile | None:
    """Parse a bodyfile, treating an unreadable or empty one as absent."""
    try:
        bodyfile = Bodyfile.load(source)
    except OSError as error:
        ledger.record_artifact_failure("bodyfile", source, error)
        return None
    if not len(bodyfile):
        logger.warning("No usable entries in bodyfile %s", source)
        return None
    return bodyfile


def _bodyfile_beside(root: Path) -> Path | None:
    """Look for a bodyfile beside the image root, by its conventional names."""
    # Like an $MFT kept next to a Windows image, the bodyfile is found by its
    # file name, one level around the root, under any folder name.
    nearby = [root.parent, *(d for d in safe_iterdir(root.parent) if safe_is_dir(d))]
    for directory in nearby:
        if directory == root:
            continue
        for entry in sorted(safe_iterdir(directory)):
            if entry.name.lower() in _BODYFILE_NAMES and safe_is_file(entry):
                return entry
    return None


def _collected_size(root: Path, image_path: str) -> int | None:
    """Return the size of a regular file the tree stores at a plain path."""
    try:
        status = io_path(root.joinpath(*image_path.strip("/").split("/"))).lstat()
    except OSError:
        return None
    return status.st_size if stat.S_ISREG(status.st_mode) else None


def _own_bodyfile(root: Path) -> Bodyfile | None:
    """Return a bodyfile found beside the root, if it describes this very tree."""
    # A folder of several hosts keeps their bodyfiles side by side. Taking a
    # neighbour's would date and resolve every finding from the wrong machine,
    # so a discovered file must agree with the tree on the account list's size.
    source = _bodyfile_beside(root)
    bodyfile = _load_bodyfile(source) if source is not None else None
    if bodyfile is None:
        return None
    recorded = bodyfile.lookup(_ACCOUNTS_FILE)
    collected = _collected_size(root, _ACCOUNTS_FILE)
    if recorded is None or collected is None or recorded.size != collected:
        logger.warning(
            "Ignoring bodyfile %s: it does not describe this tree. "
            "Pass it with --bodyfile to use it anyway.",
            source,
        )
        return None
    return bodyfile


def build_context(
    path: Path, hostname: str = "", metadata_file: Path | None = None
) -> LinuxContext:
    """Build a LinuxContext from the directory holding a filesystem root."""
    bodyfile = (
        _own_bodyfile(path) if metadata_file is None else _load_bodyfile(metadata_file)
    )
    return LinuxContext(
        root=path,
        filesystem=PosixImage(path, bodyfile),
        hostname_override=hostname,
    )


def detects(path: Path) -> bool:
    """Report whether a scan target holds a Linux filesystem root."""
    if not safe_is_dir(path):
        return False
    return any(safe_is_file(path / marker) for marker in _OS_MARKERS)


LINUX = Platform(
    name=LinuxContext.platform,
    default_profile=Path(__file__).with_name("profile.yaml"),
    detects=detects,
    build_context=build_context,
    metadata_option="bodyfile",
    change_basis=_CHANGE_BASIS,
    change_artifacts=_CHANGE_ARTIFACTS,
    refresh_data=download_gtfobins,
)
