"""Windows artifact discovery and the context binding hives, files and helpers."""

from __future__ import annotations

import dataclasses
import functools
import logging
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING

from pyrsistencesniper.core.filesystem import safe_is_file
from pyrsistencesniper.core.models import (
    AccessLevel,
    Finding,
    SourceRecord,
    SourceStatus,
)
from pyrsistencesniper.core.platform import Platform, ScanContext
from pyrsistencesniper.core.timeline import timestamp
from pyrsistencesniper.windows.filesystem import WindowsImage
from pyrsistencesniper.windows.lolbins import download_lolbins
from pyrsistencesniper.windows.registry import (
    HIVE_NOT_READ,
    MACHINE_CLASS_ROOTS,
    HiveProtocol,
    Registry,
    RegistryNode,
    hive_key,
)

if TYPE_CHECKING:
    from pyrsistencesniper.windows.resolver import WindowsResolver
    from pyrsistencesniper.windows.signer import Signature
    from pyrsistencesniper.windows.timeline import WindowsEvidence

logger = logging.getLogger(__name__)

_DEFAULT_CONTROLSET = "ControlSet001"
_PROFILE_LIST_KEY = "Microsoft\\Windows NT\\CurrentVersion\\ProfileList"
_SERVICES_KEY = "Services"
_CONFIG_DIRECTORY = "Windows\\System32\\config"
_USERS_DIRECTORY = "Users"
_NTUSER = "NTUSER.DAT"
_USRCLASS = "UsrClass.dat"
_USRCLASS_DIRECTORY = "AppData\\Local\\Microsoft\\Windows"

# Hive names are upper case wherever this module keys or compares them.
_MACHINE_HIVES: tuple[str, ...] = (
    "AMCACHE.HVE",
    "DEFAULT",
    "SAM",
    "SECURITY",
    "SOFTWARE",
    "SYSTEM",
)
_USER_HIVES: frozenset[str] = frozenset({_NTUSER.upper(), _USRCLASS.upper()})

# SAM, SECURITY, DEFAULT and AMCACHE are absent from most collections by design,
# so only the two hives nearly every check reads count as lost coverage.
_ESSENTIAL_HIVES: frozenset[str] = frozenset({"SOFTWARE", "SYSTEM"})

_CHANGE_BASIS = (
    "Set only from evidence whose timestamp is carried inside the artifact and "
    "survives collection: $MFT records and event log records. Filesystem "
    "modified times are left out because a collection may carry copy times, "
    "and registry key write times because they date the whole key."
)
_CHANGE_ARTIFACTS = "$MFT or event log"


@dataclass(frozen=True, slots=True)
class UserProfile:
    """User profile location within a forensic image."""

    username: str
    profile_path: Path
    ntuser_path: Path | None = None
    usrclass_path: Path | None = None


@dataclass(frozen=True, slots=True)
class ClassRoot:
    """One place class registrations live: the machine's, or one user's own."""

    hive: HiveProtocol
    # The key the classes sit under inside that hive, empty at its root
    key_path: str
    # The path the same key is reported under
    canonical_path: str
    access: AccessLevel
    username: str = ""


class UnsupportedArtifactError(ValueError):
    """Raised when the scan target is a file other than a supported hive."""


def is_standalone_hive(target: Path) -> bool:
    """Report whether a scan target is a single hive file."""
    # Any other file is rejected, because scanning it would produce an empty
    # report that an analyst could mistake for a clean result.
    if not safe_is_file(target):
        return False
    supported = {*_MACHINE_HIVES, *_USER_HIVES}
    if target.name.upper() in supported:
        return True
    raise UnsupportedArtifactError(
        f"'{target.name}' is not a supported registry hive. "
        f"Pass an image root directory or one of: {', '.join(sorted(supported))}"
    )


def _first_file(image: WindowsImage, *windows_paths: str) -> Path | None:
    """Return the host path of the first of these image paths that is a file."""
    for windows_path in windows_paths:
        path = image.resolve(windows_path)
        if path is not None and safe_is_file(path):
            return path
    return None


def discover_hives(image: WindowsImage) -> dict[str, Path]:
    """Find the machine hives under Windows\\System32\\config, then at the root."""
    hives: dict[str, Path] = {}
    for name in _MACHINE_HIVES:
        path = _first_file(image, f"{_CONFIG_DIRECTORY}\\{name}", name)
        if path is not None:
            hives[name] = path
    return hives


# Profile directories are listed without the links among them. Default User and
# All Users are links onto other folders, on a mounted image often onto the
# analyst's own, and each real profile is listed under its own name anyway.
def discover_profiles(image: WindowsImage) -> list[UserProfile]:
    """Enumerate user profiles under Users, with NTUSER.DAT and UsrClass.dat."""
    users = image.resolve(_USERS_DIRECTORY)
    if users is None:
        return []
    profiles: list[UserProfile] = []
    for entry in image.directories(users):
        home = f"{_USERS_DIRECTORY}\\{entry.name}"
        profiles.append(
            UserProfile(
                username=entry.name,
                profile_path=entry,
                ntuser_path=_first_file(image, f"{home}\\{_NTUSER}"),
                usrclass_path=_first_file(
                    image,
                    f"{home}\\{_USRCLASS_DIRECTORY}\\{_USRCLASS}",
                    f"{home}\\{_USRCLASS}",
                ),
            )
        )
    return profiles


class WindowsContext(ScanContext):
    """Bind the hives, profiles and helpers one detection run reads from."""

    platform = "windows"

    def __init__(
        self,
        root: Path,
        hives: dict[str, Path],
        user_profiles: list[UserProfile],
        registry: Registry,
        filesystem: WindowsImage,
        hostname_override: str = "",
        standalone: bool = False,
        mft_path: Path | None = None,
    ) -> None:
        self.root = root
        self.user_profiles = user_profiles
        self.registry = registry
        self.filesystem = filesystem
        self._hives = {name.upper(): path for name, path in hives.items()}
        self._hostname_override = hostname_override
        self._standalone = standalone
        self._mft_path = mft_path

    @property
    def standalone(self) -> bool:
        """Report whether the whole scan target is a single hive file."""
        return self._standalone

    def hive_path(self, hive_name: str) -> Path | None:
        """Locate a machine hive by name, using the paths found during discovery."""
        return self._hives.get(hive_name.upper())

    def machine_hive(self, hive_name: str) -> HiveProtocol | None:
        """Open a machine hive by name, or return None when it is not there."""
        hive_path = self.hive_path(hive_name)
        return None if hive_path is None else self.registry.open_hive(hive_path)

    def machine_key(self, hive_name: str, key_path: str) -> RegistryNode | None:
        """Return a key of a machine hive, or None without the hive or the key."""
        hive = self.machine_hive(hive_name)
        return None if hive is None else self.registry.open_key(hive, key_path)

    @functools.cached_property
    def hostname(self) -> str:
        """Return the hostname, reading from the SYSTEM hive if not overridden."""
        if self._hostname_override:
            return self._hostname_override
        node = self.control_set_key("Control\\ComputerName\\ComputerName")
        value = node.get("ComputerName") if node else None
        return value if isinstance(value, str) and value else ""

    @functools.cached_property
    def active_controlset(self) -> str:
        """Return the active ControlSet name, defaulting to ControlSet001."""
        select_node = self.machine_key("SYSTEM", "Select")
        current = select_node.get("Current") if select_node else None
        if isinstance(current, int) and current > 0:
            return f"ControlSet{current:03d}"
        for fallback in ("ControlSet001", "ControlSet002"):
            node = self.machine_key(
                "SYSTEM", f"{fallback}\\Control\\ComputerName\\ComputerName"
            )
            if node and node.get("ComputerName"):
                return fallback
        return _DEFAULT_CONTROLSET

    def control_set_key(self, key_path: str) -> RegistryNode | None:
        """Return a key below the active control set of the SYSTEM hive."""
        return self.machine_key("SYSTEM", f"{self.active_controlset}\\{key_path}")

    def control_set_path(self, key_path: str) -> str:
        """Return the path a key below the active control set is reported under."""
        return f"HKLM\\SYSTEM\\{self.active_controlset}\\{key_path}"

    def services(self) -> Iterator[tuple[str, RegistryNode]]:
        """Yield the name and key of every service of the active control set."""
        services = self.control_set_key(_SERVICES_KEY)
        if services is not None:
            yield from services.children()

    def service_path(self, service_name: str) -> str:
        """Return the path one service's key is reported under."""
        return self.control_set_path(f"{_SERVICES_KEY}\\{service_name}")

    @functools.cached_property
    def profile_sids(self) -> dict[str, str]:
        """Map each casefolded profile directory name to its account SID."""
        # ProfileList keys by SID and stores the profile directory in
        # ProfileImagePath, the only link between the Users\<name> directory
        # an offline scan walks and the SID a live system logs under.
        # Resolved on demand so a scan that never needs it does not open SOFTWARE.
        node = self.machine_key("SOFTWARE", _PROFILE_LIST_KEY)
        if node is None:
            return {}
        sids: dict[str, str] = {}
        for sid, child in node.children():
            image_path = child.get("ProfileImagePath")
            if not isinstance(image_path, str) or not image_path.strip():
                continue
            directory = image_path.replace("/", "\\").rstrip("\\").rpartition("\\")[2]
            if directory:
                sids.setdefault(directory.casefold(), sid)
        return sids

    def iter_user_hives(self) -> Iterator[tuple[UserProfile, HiveProtocol]]:
        """Iterate over user profiles, yielding each with its opened NTUSER hive."""
        for user_profile in self.user_profiles:
            if user_profile.ntuser_path is not None:
                hive = self.registry.open_hive(user_profile.ntuser_path)
                if hive is not None:
                    yield user_profile, hive

    def iter_usrclass_hives(self) -> Iterator[tuple[UserProfile, HiveProtocol]]:
        """Iterate user profiles, yielding each with its opened UsrClass.dat hive."""
        for user_profile in self.user_profiles:
            if user_profile.usrclass_path is not None:
                hive = self.registry.open_hive(user_profile.usrclass_path)
                if hive is not None:
                    yield user_profile, hive

    # A user's classes live in UsrClass.dat alone. In NTUSER.DAT the key
    # Software\Classes is a link that points there.
    def class_roots(self) -> Iterator[ClassRoot]:
        """Yield the machine class root, then the class root of every user."""
        software = self.machine_hive("SOFTWARE")
        if software is not None:
            yield ClassRoot(
                software, "Classes", "HKLM\\SOFTWARE\\Classes", AccessLevel.SYSTEM
            )
        for user_profile, hive in self.iter_usrclass_hives():
            yield ClassRoot(
                hive,
                "",
                f"HKU\\{user_profile.username}\\Software\\Classes",
                AccessLevel.USER,
                user_profile.username,
            )

    def inproc_server(self, clsid: str) -> str:
        """Return the DLL a CLSID loads in-process, from either machine view."""
        software = self.machine_hive("SOFTWARE")
        if software is None:
            return ""
        return self.registry.inproc_server(
            clsid, [(software, class_root) for class_root in MACHINE_CLASS_ROOTS]
        )

    # Both stages are built on first use and imported there: resolution loads
    # the PE parser and the timeline the event log reader, which a scan of
    # another system, or one that asks for no timeline, should not pay for.
    @functools.cached_property
    def _resolver(self) -> WindowsResolver:
        """Return the stage that inspects the file behind a finding."""
        from pyrsistencesniper.windows.resolver import (  # noqa: PLC0415
            WindowsResolver,
        )

        return WindowsResolver(self.filesystem, has_files=not self._standalone)

    @functools.cached_property
    def _evidence(self) -> WindowsEvidence:
        """Return the $MFT and event log sources findings are dated from."""
        from pyrsistencesniper.windows.timeline import (  # noqa: PLC0415
            WindowsEvidence,
        )

        return WindowsEvidence(
            self.filesystem, self.profile_sids, self.active_controlset, self._mft_path
        )

    def resolve(self, finding: Finding) -> Finding:
        """Return the finding with its resolution fields filled from the image."""
        return self._resolver.resolve(finding)

    def signature(self, windows_path: str) -> Signature:
        """Return who verifiably signed a file of the image."""
        return self._resolver.signature(windows_path)

    def timestamp(self, finding: Finding) -> Finding:
        """Return the finding dated from the $MFT and the event logs."""
        return timestamp(finding, self._evidence)

    def path_key(self, path: str) -> str:
        """Return a path folded as Windows compares registry and file names."""
        return path.casefold()

    def inventory(self) -> tuple[SourceRecord, ...]:
        """Return what became of every hive this scan expected to read."""
        records = [
            self._hive_record(name, "", path)
            for name, path in sorted(self._hives.items())
        ]
        for user_profile in self.user_profiles:
            for hive_name, path in (
                (_NTUSER, user_profile.ntuser_path),
                (_USRCLASS, user_profile.usrclass_path),
            ):
                if path is not None:
                    records.append(
                        self._hive_record(hive_name, user_profile.username, path)
                    )
        if not self._standalone:
            records.extend(
                SourceRecord(
                    name=name,
                    status=SourceStatus.NOT_COLLECTED,
                    essential=name in _ESSENTIAL_HIVES,
                    loss=HIVE_NOT_READ,
                )
                for name in _MACHINE_HIVES
                if name not in self._hives
            )
        return tuple(records)

    def _hive_record(self, name: str, owner: str, path: Path) -> SourceRecord:
        """Name a recorded open attempt, or report a hive nothing asked for."""
        essential = name in _ESSENTIAL_HIVES
        attempt = self.registry.attempts.get(hive_key(path))
        if attempt is None:
            return SourceRecord(
                name=name,
                owner=owner,
                path=str(path),
                status=SourceStatus.NOT_READ,
                essential=essential,
                loss=HIVE_NOT_READ,
            )
        return dataclasses.replace(attempt, name=name, owner=owner, essential=essential)


def _standalone_context(
    hive_file: Path, hostname: str, mft_path: Path | None
) -> WindowsContext:
    """Build the context of a scan whose whole target is one hive file."""
    name = hive_file.name.upper()
    is_user_hive = name in _USER_HIVES
    # A lone user hive has no account to name, so its findings are reported
    # under the file's own name and never under an invented user.
    profile = UserProfile(
        username=hive_file.name,
        profile_path=hive_file.parent,
        ntuser_path=hive_file if name == _NTUSER.upper() else None,
        usrclass_path=hive_file if name == _USRCLASS.upper() else None,
    )
    return WindowsContext(
        root=hive_file.parent,
        hives={} if is_user_hive else {name: hive_file},
        user_profiles=[profile] if is_user_hive else [],
        registry=Registry(),
        filesystem=WindowsImage(hive_file.parent),
        hostname_override=hostname,
        standalone=True,
        mft_path=mft_path,
    )


def build_context(
    path: Path, hostname: str = "", metadata_file: Path | None = None
) -> WindowsContext:
    """Build a WindowsContext from a directory or standalone hive file."""
    if is_standalone_hive(path):
        return _standalone_context(path, hostname, metadata_file)
    image = WindowsImage(path)
    return WindowsContext(
        root=path,
        hives=discover_hives(image),
        user_profiles=discover_profiles(image),
        registry=Registry(),
        filesystem=image,
        hostname_override=hostname,
        mft_path=metadata_file,
    )


def detects(path: Path) -> bool:
    """Report whether a scan target holds Windows evidence."""
    if safe_is_file(path):
        return path.name.upper() in {*_MACHINE_HIVES, *_USER_HIVES}
    image = WindowsImage(path)
    if discover_hives(image):
        return True
    return any(
        profile.ntuser_path is not None or profile.usrclass_path is not None
        for profile in discover_profiles(image)
    )


WINDOWS = Platform(
    name=WindowsContext.platform,
    default_profile=Path(__file__).with_name("profile.yaml"),
    detects=detects,
    build_context=build_context,
    metadata_option="mft",
    change_basis=_CHANGE_BASIS,
    change_artifacts=_CHANGE_ARTIFACTS,
    refresh_data=download_lolbins,
)
