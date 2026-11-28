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
from pyrsistencesniper.windows.paths import expand_env_vars
from pyrsistencesniper.windows.registry import (
    HIVE_NOT_READ,
    MACHINE_CLASS_ROOTS,
    HiveProtocol,
    Registry,
    RegistryNode,
    hive_key,
    registry_key_join,
)

if TYPE_CHECKING:
    from pyrsistencesniper.windows.resolver import WindowsResolver
    from pyrsistencesniper.windows.signer import Signature
    from pyrsistencesniper.windows.timeline import WindowsEvidence

logger = logging.getLogger(__name__)

_SOFTWARE_HIVE = "SOFTWARE"
_SYSTEM_HIVE = "SYSTEM"
_MACHINE_HIVES: tuple[str, ...] = ("DEFAULT", "SAM", _SOFTWARE_HIVE, _SYSTEM_HIVE)
_NTUSER = "NTUSER.DAT"
_USRCLASS = "UsrClass.dat"
_USER_HIVES: frozenset[str] = frozenset({_NTUSER.upper(), _USRCLASS.upper()})
_STANDALONE_HIVES: frozenset[str] = frozenset({*_MACHINE_HIVES, *_USER_HIVES})

_CONFIG_DIRECTORY = "Windows\\System32\\config"
_USERS_DIRECTORY = "Users"
_SERVICE_PROFILES_DIRECTORY = "Windows\\ServiceProfiles"
_SERVICE_ACCOUNTS: frozenset[str] = frozenset({"localservice", "networkservice"})
_USRCLASS_DIRECTORY = "AppData\\Local\\Microsoft\\Windows"

_SELECT_KEY = "Select"
_CURRENT_VALUE = "Current"
_CONTROL_SET_FORMAT = "ControlSet{:03d}"
_FALLBACK_CONTROL_SETS: tuple[int, ...] = (1, 2)
_COMPUTER_NAME_KEY = "Control\\ComputerName\\ComputerName"
_COMPUTER_NAME_VALUE = "ComputerName"
_SERVICES_KEY = "Services"
_PROFILE_LIST_KEY = "Microsoft\\Windows NT\\CurrentVersion\\ProfileList"
_PROFILE_IMAGE_PATH_VALUE = "ProfileImagePath"
_PROFILE_BACKUP_SUFFIX = ".bak"
_USER_CLASSES_ROOT = "Software\\Classes"
_WOW64_KEY = "Wow6432Node"
_NATIVE_MACHINE_CLASSES, _WOW64_MACHINE_CLASSES = MACHINE_CLASS_ROOTS

_MACHINE_REPORT_ROOT = "HKLM"
_USERS_REPORT_ROOT = "HKU"
_SYSTEM_REPORT_KEY = f"{_MACHINE_REPORT_ROOT}\\{_SYSTEM_HIVE}"
_MACHINE_CLASSES_REPORT_KEY = (
    f"{_MACHINE_REPORT_ROOT}\\{_SOFTWARE_HIVE}\\{_NATIVE_MACHINE_CLASSES}"
)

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
    profiles_directory: str = _USERS_DIRECTORY

    @property
    def home(self) -> str:
        """Return the image path of the profile folder, such as Users\\alice."""
        return f"{self.profiles_directory}\\{self.username}"

    def expand_variables(self, value: str) -> str:
        """Expand a value's variables for this account, per-user ones in its home."""
        expanded = expand_env_vars(value, self.username)
        users_home = expand_env_vars("%USERPROFILE%", self.username)
        written_in_users = expand_env_vars(value).startswith(users_home)
        if written_in_users or not expanded.startswith(users_home):
            return expanded
        return self.home + expanded[len(users_home) :]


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

    def wow64_view(self) -> ClassRoot:
        """Return the view of this root that 32-bit programs read CLSID keys from."""
        return dataclasses.replace(
            self,
            key_path=registry_key_join(self.key_path, _WOW64_KEY),
            canonical_path=f"{self.canonical_path}\\{_WOW64_KEY}",
        )


class UnsupportedArtifactError(ValueError):
    """Raised when the scan target is a file other than a supported hive."""


def is_standalone_hive(target: Path) -> bool:
    """Report whether a scan target is a single file named as a supported hive."""
    return bool(safe_is_file(target)) and target.name.upper() in _STANDALONE_HIVES


def _profile_folder(image_path: object) -> str:
    """Return the casefolded name of the folder a ProfileImagePath value names."""
    if not isinstance(image_path, str) or not image_path.strip():
        return ""
    return image_path.replace("/", "\\").rstrip("\\").rpartition("\\")[2].casefold()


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


def _folders(image: WindowsImage, windows_path: str) -> list[Path]:
    """Return the subfolders of an image folder, links left out, none without it."""
    folder = image.resolve(windows_path)
    return [] if folder is None else image.directories(folder)


def _profile(image: WindowsImage, folder: Path, profiles_directory: str) -> UserProfile:
    """Return the profile a folder holds, named by the folder, with its hives."""
    profile = UserProfile(folder.name, folder, profiles_directory=profiles_directory)
    return dataclasses.replace(
        profile,
        ntuser_path=_first_file(image, f"{profile.home}\\{_NTUSER}"),
        usrclass_path=_first_file(
            image,
            f"{profile.home}\\{_USRCLASS_DIRECTORY}\\{_USRCLASS}",
            f"{profile.home}\\{_USRCLASS}",
        ),
    )


def discover_profiles(image: WindowsImage) -> list[UserProfile]:
    """Enumerate the folders under Users, links left out, then the service profiles."""
    return [
        *(
            _profile(image, folder, _USERS_DIRECTORY)
            for folder in _folders(image, _USERS_DIRECTORY)
        ),
        *(
            _profile(image, folder, _SERVICE_PROFILES_DIRECTORY)
            for folder in _folders(image, _SERVICE_PROFILES_DIRECTORY)
            if folder.name.casefold() in _SERVICE_ACCOUNTS
        ),
    ]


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
        self._requested_hives: set[str] = set()
        self._hostname_override = hostname_override
        self._standalone = standalone
        self._mft_path = mft_path

    @property
    def standalone(self) -> bool:
        """Report whether the whole scan target is a single hive file."""
        return self._standalone

    def hive_path(self, hive_name: str) -> Path | None:
        """Locate a machine hive by name, noting that a check asked for it."""
        name = hive_name.upper()
        self._requested_hives.add(name)
        return self._hives.get(name)

    def machine_hive(self, hive_name: str) -> HiveProtocol | None:
        """Open a machine hive by name, or return None for a hive the image lacks."""
        hive_path = self.hive_path(hive_name)
        return None if hive_path is None else self.registry.open_hive(hive_path)

    def machine_key(self, hive_name: str, key_path: str) -> RegistryNode | None:
        """Return a key of a machine hive, or None without the hive or the key."""
        return self._open_key(self.hive_path(hive_name), key_path)

    def _own_key(self, hive_name: str, key_path: str) -> RegistryNode | None:
        """Return a key the context reads for itself, which records no check request."""
        return self._open_key(self._hives.get(hive_name), key_path)

    def _open_key(self, hive_path: Path | None, key_path: str) -> RegistryNode | None:
        """Return a key of the hive at a path, or None without the hive or the key."""
        hive = None if hive_path is None else self.registry.open_hive(hive_path)
        return None if hive is None else self.registry.open_key(hive, key_path)

    @functools.cached_property
    def hostname(self) -> str:
        """Return the hostname override, else the ComputerName of the SYSTEM hive."""
        if self._hostname_override:
            return self._hostname_override
        node = self._own_key(
            _SYSTEM_HIVE, f"{self.active_controlset}\\{_COMPUTER_NAME_KEY}"
        )
        value = node.get(_COMPUTER_NAME_VALUE) if node else None
        return value if isinstance(value, str) and value else ""

    @functools.cached_property
    def active_controlset(self) -> str:
        """Return the active ControlSet name, defaulting to ControlSet001."""
        select_node = self._own_key(_SYSTEM_HIVE, _SELECT_KEY)
        current = select_node.get(_CURRENT_VALUE) if select_node else None
        if isinstance(current, int) and current > 0:
            return _CONTROL_SET_FORMAT.format(current)
        for number in _FALLBACK_CONTROL_SETS:
            control_set = _CONTROL_SET_FORMAT.format(number)
            node = self._own_key(_SYSTEM_HIVE, f"{control_set}\\{_COMPUTER_NAME_KEY}")
            if node and node.get(_COMPUTER_NAME_VALUE):
                return control_set
        return _CONTROL_SET_FORMAT.format(_FALLBACK_CONTROL_SETS[0])

    def control_set_key(self, key_path: str) -> RegistryNode | None:
        """Return a key below the active control set of the SYSTEM hive."""
        return self.machine_key(_SYSTEM_HIVE, f"{self.active_controlset}\\{key_path}")

    def control_set_path(self, key_path: str) -> str:
        """Return the path a key below the active control set is reported under."""
        return f"{_SYSTEM_REPORT_KEY}\\{self.active_controlset}\\{key_path}"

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
        """Map each casefolded profile folder name to the SID of its ProfileList key."""
        node = self._own_key(_SOFTWARE_HIVE, _PROFILE_LIST_KEY)
        if node is None:
            return {}
        live: dict[str, str] = {}
        backed_up: dict[str, str] = {}
        for key_name, child in node.children():
            folder = _profile_folder(child.get(_PROFILE_IMAGE_PATH_VALUE))
            if not folder:
                continue
            if key_name.casefold().endswith(_PROFILE_BACKUP_SUFFIX):
                sid = key_name[: -len(_PROFILE_BACKUP_SUFFIX)]
                backed_up.setdefault(folder, sid)
            else:
                live.setdefault(folder, key_name)
        return {**backed_up, **live}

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

    def class_roots(self) -> Iterator[ClassRoot]:
        """Yield the native class roots, the machine's and each user's UsrClass.dat."""
        software = self.machine_hive(_SOFTWARE_HIVE)
        if software is not None:
            yield ClassRoot(
                software,
                _NATIVE_MACHINE_CLASSES,
                _MACHINE_CLASSES_REPORT_KEY,
                AccessLevel.SYSTEM,
            )
        yield from self.user_class_roots()

    def user_class_roots(self) -> Iterator[ClassRoot]:
        """Yield the native class root of each user's UsrClass.dat."""
        for user_profile, hive in self.iter_usrclass_hives():
            yield ClassRoot(
                hive,
                "",
                f"{_USERS_REPORT_ROOT}\\{user_profile.username}\\{_USER_CLASSES_ROOT}",
                AccessLevel.USER,
                user_profile.username,
            )

    def view_inproc_server(self, view: ClassRoot, clsid: str, wow64: bool) -> str:
        """Return a CLSID's DLL in this view, else in the same-bitness machine view."""
        class_roots = [(view.hive, view.key_path)]
        software = self.machine_hive(_SOFTWARE_HIVE)
        if software is not None:
            machine_classes = (
                _WOW64_MACHINE_CLASSES if wow64 else _NATIVE_MACHINE_CLASSES
            )
            class_roots.append((software, machine_classes))
        return self.registry.inproc_server(clsid, class_roots)

    @functools.cached_property
    def _resolver(self) -> WindowsResolver:
        """Return the resolution stage, imported on first use for its PE parser."""
        from pyrsistencesniper.windows.resolver import (  # noqa: PLC0415
            WindowsResolver,
        )

        return WindowsResolver(self.filesystem, has_files=not self._standalone)

    @functools.cached_property
    def _evidence(self) -> WindowsEvidence:
        """Return the $MFT and event log sources, imported on first use."""
        from pyrsistencesniper.windows.timeline import (  # noqa: PLC0415
            WindowsEvidence,
        )

        return WindowsEvidence(self.filesystem, self.profile_sids, self._mft_path)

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
                    essential=name in self._requested_hives,
                    loss=HIVE_NOT_READ,
                )
                for name in _MACHINE_HIVES
                if name not in self._hives
            )
        return tuple(records)

    def _hive_record(self, name: str, owner: str, path: Path) -> SourceRecord:
        """Name a recorded open attempt, or report a hive nothing asked for."""
        essential = name in self._requested_hives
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
    """Build a one-hive scan's context; a user hive's profile takes the file's name."""
    name = hive_file.name.upper()
    is_user_hive = name in _USER_HIVES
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
    """Build a WindowsContext from a directory or a hive file, refusing other files."""
    if is_standalone_hive(path):
        return _standalone_context(path, hostname, metadata_file)
    if safe_is_file(path):
        supported = ", ".join(sorted(_STANDALONE_HIVES))
        raise UnsupportedArtifactError(
            f"'{path.name}' is not a supported registry hive. "
            f"Pass an image root directory or one of: {supported}"
        )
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
        return path.name.upper() in _STANDALONE_HIVES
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
