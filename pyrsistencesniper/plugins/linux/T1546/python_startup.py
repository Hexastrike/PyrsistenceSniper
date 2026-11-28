"""Detection for code Python runs at every interpreter start."""

from __future__ import annotations

import functools
import posixpath
import re
import struct
from typing import NamedTuple

from pyrsistencesniper.core import ledger
from pyrsistencesniper.core.models import (
    AccessLevel,
    CheckDefinition,
    FileWriteTime,
    Finding,
)
from pyrsistencesniper.linux.engine import access_for
from pyrsistencesniper.linux.files import MAX_LOOKUP_PARTS, Ending, expand, look_up
from pyrsistencesniper.plugins import register_plugin
from pyrsistencesniper.plugins.linux.base import LinuxPlugin
from pyrsistencesniper.posix.paths import PATH_MAX, byte_length

_LIBRARY_PARENTS = ("/usr/lib", "/usr/lib64", "/usr/local/lib", "/usr/local/lib64")
_USER_LIBRARY_PARENT = ".local/lib"
_LIBRARY_PATTERN = "python*"
_LIBRARY_NAME = re.compile(r"python([0-9])\.([0-9]{1,3})(t?)")
_CUSTOMIZE_MODULES = ("sitecustomize", "usercustomize")
_PYTHON_2 = 2

_INTERPRETER_TAGGED_SUFFIX = re.compile(
    r"\.cpython-(?P<version>[^.-]+)-(?P<platform>[^.]+)\.so"
)
_MULTIARCH_SUFFIX = re.compile(r"\.[a-z0-9_]+-linux-[a-z0-9_]+\.so")
_PLATFORM_STABLE_ABI_SUFFIX = re.compile(r"\.abi3-[^.]+\.so")
_PLATFORM_STABLE_ABI_SINCE = (3, 13)
_DEBUG_BUILDS_LOAD_STABLE_ABI_SINCE = (3, 8)
_OPTIMIZED_BYTECODE_DROPPED_SINCE = (3, 5)
_CACHED_BYTECODE = re.compile(
    r"(?P<stem>[^.]+)\.cpython-(?P<version>3[0-9]{1,3}t?)"
    r"(?P<suffix>(?:\.opt-[12])?\.pyc|\.pyo)"
)
_TAGGED_RANK = 1
_PLATFORM_STABLE_ABI_RANK = 3
_MULTIARCH_RANK = 4
_PLAIN_FORM_RANKS = {
    ".abi3.so": 2,
    ".so": 5,
    "module.so": 6,
    ".py": 7,
    ".pyc": 8,
    ".pyo": 8,
}

_ARCHIVE_END_SIGNATURE = b"PK\x05\x06"
_ARCHIVE_END = struct.Struct("<4s8xII2x")
_MAX_ARCHIVE_COMMENT_BYTES = 0xFFFF
_ARCHIVE_ENTRY_SIGNATURE = b"PK\x01\x02"
_ARCHIVE_ENTRY = struct.Struct("<4s4xH18xHHH12x")
_UTF8_NAME_FLAG = 0x800
_MAX_ARCHIVE_BYTES = 1 << 25

_HIDDEN_PATH_FILES_ALWAYS_SKIPPED_SINCE = (3, 13)
_WHOLE_PATH_FILE_READS_SINCE = (3, 12, 4)
_UNIVERSAL_NEWLINE = re.compile(r"\r\n?|\n")
_IMPORT_LINE_PREFIXES = ("import ", "import\t")
_MAX_PATH_FILE_BYTES = 1 << 20
_MAX_FOLDERS_PER_PATH_FILE = 1024

_BEYOND_LOOKUP = (
    f"its path has more than {MAX_LOOKUP_PARTS} parts to look up, "
    "and it was left unread"
)


class _Release(NamedTuple):
    """The Python release a library folder serves, as the folder's name spells it."""

    major: int
    minor: int
    free_threaded: bool

    @property
    def number(self) -> tuple[int, int]:
        """Return the major and minor number of the release."""
        return self.major, self.minor

    @property
    def tag(self) -> str:
        """Return the release as module tags and archive names spell it, as 313t."""
        flag = "t" if self.free_threaded else ""
        return f"{self.major}{self.minor}{flag}"

    def matches(self, tag_version: str) -> bool:
        """Report whether a module tag's version, such as 36dm, names the release."""
        return tag_version.rstrip("dm") == self.tag


class _Form(NamedTuple):
    """Where the import system tries a file form, and whether it surely loads it."""

    rank: int
    sure: bool


class _Place(NamedTuple):
    """A folder Python searches for a stem, and how its package landmarks decide it."""

    folder: str
    stem: str
    names: list[str]
    landmarks_sure: bool
    ends_search: bool


class _Seen(NamedTuple):
    """Real files read, folders keyed by release, archives by a .pyo search."""

    files: set[str]
    folders: set[tuple[str, _Release | None]]
    archives: set[tuple[str, bool]]


def _release(library: str) -> _Release | None:
    """Return the release a library folder serves, None where any release may use it."""
    named = _LIBRARY_NAME.fullmatch(library.rpartition("/")[2])
    if named is None:
        return None
    return _Release(int(named[1]), int(named[2]), bool(named[3]))


def _is_python_2(release: _Release | None) -> bool:
    """Report whether a release is one of Python 2."""
    return release is not None and release.major == _PYTHON_2


def _added_folder_release(release: _Release | None) -> _Release | None:
    """Return the release an added folder is searched as: a Python 2 site's or any."""
    return release if _is_python_2(release) else None


def _loads_stable_abi(release: _Release | None) -> bool:
    """Report whether a release loads stable ABI modules, as Python 3 GIL builds do."""
    return release is None or (release.major > _PYTHON_2 and not release.free_threaded)


def _may_load_platform_stable_abi(release: _Release | None) -> bool:
    """Report whether a release may be a Debian build of 3.13 or later with the GIL."""
    if not _loads_stable_abi(release):
        return False
    return release is None or release.number >= _PLATFORM_STABLE_ABI_SINCE


def _reads_path_files_whole(release: _Release | None) -> bool:
    """Report whether a release may be 3.12.4 or later, which reads .pth files whole."""
    return release is None or release.number >= _WHOLE_PATH_FILE_READS_SINCE[:2]


def _reads_path_files_by_line(release: _Release | None) -> bool:
    """Report whether a release may be older than 3.12.4, which reads .pth lines."""
    return release is None or release.number <= _WHOLE_PATH_FILE_READS_SINCE[:2]


def _skips_hidden_path_files(release: _Release | None) -> bool:
    """Report whether a release always skips .pth files named with a leading period."""
    return (
        release is not None
        and release.number >= _HIDDEN_PATH_FILES_ALWAYS_SKIPPED_SINCE
    )


def _whole_file_lines(text: str) -> list[str]:
    """Return a .pth file's lines as a reader of the whole file splits them."""
    return text.removeprefix("\N{BYTE ORDER MARK}").splitlines()


def _import_lines(text: str, release: _Release | None) -> list[str]:
    """Return the import lines of a .pth file, split as the site module splits them."""
    if _reads_path_files_whole(release):
        lines = _whole_file_lines(text)
    else:
        lines = _UNIVERSAL_NEWLINE.split(text)
    return [line for line in lines if line.startswith(_IMPORT_LINE_PREFIXES)]


def _path_lines(text: str, release: _Release | None) -> list[str]:
    """Return a .pth file's lines in each split the site module of a release may use."""
    lines: list[str] = []
    if _reads_path_files_whole(release):
        lines.extend(_whole_file_lines(text))
    if _reads_path_files_by_line(release):
        lines.extend(_UNIVERSAL_NEWLINE.split(text))
    return lines


def _standard_folders(release: _Release | None) -> tuple[str, ...]:
    """Return the folders below a standard library that a release also searches."""
    if _is_python_2(release):
        return ("plat-linux2", "lib-tk", "lib-old", "lib-dynload")
    return ("lib-dynload",)


def _standard_places(library: str, release: _Release | None) -> list[str]:
    """Return what a standard library puts on the search path, its archive first."""
    below = [f"{library}/{name}" for name in _standard_folders(release)]
    if release is None:
        return [library, *below]
    archive = f"{posixpath.dirname(library)}/python{release.tag}.zip"
    return [archive, library, *below]


def _tries_pyo_bytecode(release: _Release | None) -> bool:
    """Report whether a release is older than 3.5, which tries .pyo bytecode."""
    return release is not None and release.number < _OPTIMIZED_BYTECODE_DROPPED_SINCE


def _may_try_pyo_bytecode(release: _Release | None) -> bool:
    """Report whether a release may be older than 3.5, which tries .pyo bytecode."""
    return release is None or _tries_pyo_bytecode(release)


def _caches_bytecode_as(version: str, release: _Release | None) -> bool:
    """Report whether a release may read __pycache__ files of a tag such as 313t."""
    if release is None:
        return True
    if version.endswith("t") and not release.free_threaded:
        return False
    return version.removesuffix("t") == f"{release.major}{release.minor}"


def _caches_bytecode_suffix(suffix: str, release: _Release | None) -> bool:
    """Report whether a release may read __pycache__ files of a suffix such as .pyo."""
    if release is None:
        return True
    if _tries_pyo_bytecode(release):
        return suffix in (".pyc", ".pyo")
    return suffix != ".pyo"


def _plain_forms(release: _Release | None) -> tuple[str, ...]:
    """Return the untagged suffixes a release tries for a module or a package init."""
    if _is_python_2(release):
        forms: tuple[str, ...] = (".so", "module.so", ".py", ".pyc")
    elif _loads_stable_abi(release):
        forms = (".abi3.so", ".so", ".py", ".pyc")
    else:
        forms = (".so", ".py", ".pyc")
    return (*forms, ".pyo") if _may_try_pyo_bytecode(release) else forms


def _form(
    suffix: str, release: _Release | None, tagged_forms: dict[str, _Form]
) -> _Form | None:
    """Return where Python tries a module file suffix, and if it surely loads it."""
    if suffix in tagged_forms:
        return tagged_forms[suffix]
    if suffix in _plain_forms(release):
        sure = not _may_run_another_file(suffix, release)
        return _Form(_PLAIN_FORM_RANKS[suffix], sure=sure)
    if tagged_forms:
        return None
    return _doubtful_form(suffix, release)


def _may_run_another_file(suffix: str, release: _Release | None) -> bool:
    """Report whether a release may run another file in place of one of this suffix."""
    if suffix in (".pyc", ".pyo"):
        return _may_try_pyo_bytecode(release)
    return _is_python_2(release) and suffix == ".py"


def _doubtful_form(suffix: str, release: _Release | None) -> _Form | None:
    """Return the form of a tagged suffix whose interpreter the tree leaves open."""
    if _is_python_2(release):
        multiarch = _MULTIARCH_SUFFIX.fullmatch(suffix) is not None
        return _Form(_MULTIARCH_RANK, sure=False) if multiarch else None
    tag = _INTERPRETER_TAGGED_SUFFIX.fullmatch(suffix)
    if tag is not None:
        fits = release is None or release.matches(tag["version"])
        return _Form(_TAGGED_RANK, sure=False) if fits else None
    is_platform_stable_abi = _PLATFORM_STABLE_ABI_SUFFIX.fullmatch(suffix) is not None
    if is_platform_stable_abi and _may_load_platform_stable_abi(release):
        return _Form(_PLATFORM_STABLE_ABI_RANK, sure=False)
    return None


def _ranked_forms(
    stem: str,
    names: list[str],
    release: _Release | None,
    tagged_forms: dict[str, _Form],
) -> list[tuple[_Form, str]]:
    """Return the names that are file forms of a module, in the order Python tries."""
    candidates = (
        (_form(name[len(stem) :], release, tagged_forms), name)
        for name in names
        if name.startswith(stem)
    )
    return sorted((form, name) for form, name in candidates if form is not None)


def _tagged_forms(
    release: _Release, tag_by_suffix: dict[str, re.Match[str]]
) -> dict[str, _Form]:
    """Return the tagged forms lib-dynload shows, sure where it shows a lone build."""
    lone_build = len(tag_by_suffix) == 1
    rank = _MULTIARCH_RANK if _is_python_2(release) else _TAGGED_RANK
    forms = {suffix: _Form(rank, sure=lone_build) for suffix in tag_by_suffix}
    if _is_python_2(release):
        return forms
    if _may_load_platform_stable_abi(release):
        for tag in tag_by_suffix.values():
            stable_suffix = f".abi3-{tag['platform']}.so"
            forms[stable_suffix] = _Form(_PLATFORM_STABLE_ABI_RANK, sure=False)
    debug_build = any("d" in tag["version"] for tag in tag_by_suffix.values())
    if debug_build and release.number < _DEBUG_BUILDS_LOAD_STABLE_ABI_SINCE:
        forms[".abi3.so"] = _Form(_PLAIN_FORM_RANKS[".abi3.so"], sure=False)
    return forms


def _build_tag(suffix: str, release: _Release) -> re.Match[str] | None:
    """Return the build tag a lib-dynload suffix shows for a release, or None."""
    if _is_python_2(release):
        return _MULTIARCH_SUFFIX.fullmatch(suffix)
    tag = _INTERPRETER_TAGGED_SUFFIX.fullmatch(suffix)
    return tag if tag is not None and release.matches(tag["version"]) else None


def _archive_members(content: bytes) -> set[str]:
    """Return the member names zipimport reads from an archive, empty where refused."""
    tail_start = max(len(content) - _ARCHIVE_END.size - _MAX_ARCHIVE_COMMENT_BYTES, 0)
    end = content.rfind(_ARCHIVE_END_SIGNATURE, tail_start)
    if end < 0 or end + _ARCHIVE_END.size > len(content):
        return set()
    _, directory_size, directory_offset = _ARCHIVE_END.unpack_from(content, end)
    position = end - directory_size
    if position < directory_offset:
        return set()
    members: set[str] = set()
    while content.startswith(_ARCHIVE_ENTRY_SIGNATURE, position):
        if position + _ARCHIVE_ENTRY.size > len(content):
            return set()
        _, flags, name_size, extra_size, comment_size = _ARCHIVE_ENTRY.unpack_from(
            content, position
        )
        name_start = position + _ARCHIVE_ENTRY.size
        position = name_start + name_size + extra_size + comment_size
        if position > len(content):
            return set()
        name = content[name_start : name_start + name_size]
        encoding = "utf-8" if flags & _UTF8_NAME_FLAG else "cp437"
        try:
            members.add(name.decode(encoding))
        except UnicodeDecodeError:
            return set()
    return members


def _archive_imported(
    members: set[str], module: str, release: _Release | None
) -> list[str]:
    """Return the members zipimport may import as a module, past stale bytecode."""
    forms = (
        (".pyc", ".pyo", ".py") if _may_try_pyo_bytecode(release) else (".pyc", ".py")
    )
    found: list[str] = []
    for suffix in (*(f"/__init__{form}" for form in forms), *forms):
        member = f"{module}{suffix}"
        if member in members:
            found.append(member)
            if suffix.endswith(".py"):
                return found
    return found


@register_plugin
class PythonStartupHook(LinuxPlugin):
    """Detects the .pth lines and customize modules Python runs at startup."""

    definition = CheckDefinition(
        id="python_startup_hook",
        technique="Python Startup Hook",
        mitre_id="T1546.018",
        description=(
            "Python executes every import line of a .pth file in its package "
            "directories, and the sitecustomize and usercustomize modules, each "
            "time an interpreter starts."
        ),
    )

    def run(self) -> list[Finding]:
        """Report the startup code of every Python installation and account."""
        seen = _Seen(set(), set(), set())
        findings: list[Finding] = []
        for library in self._system_libraries:
            findings.extend(
                self._library_hooks(
                    library, AccessLevel.ROOT, ("site-packages", "dist-packages"), seen
                )
            )
        for account in self.context.user_homes:
            access = access_for(account)
            parent = f"{account.home.rstrip('/')}/{_USER_LIBRARY_PARENT}"
            for library in expand(self.filesystem, f"{parent}/{_LIBRARY_PATTERN}"):
                findings.extend(
                    self._library_hooks(library, access, ("site-packages",), seen)
                )
        return findings

    @functools.cached_property
    def _system_libraries(self) -> list[str]:
        """Return the library folders of the system's Python installations."""
        return [
            library
            for parent in _LIBRARY_PARENTS
            for library in expand(self.filesystem, f"{parent}/{_LIBRARY_PATTERN}")
        ]

    @functools.cached_property
    def _tagged_forms_by_release(self) -> dict[_Release, dict[str, _Form]]:
        """Map each release to the tagged forms its lib-dynload folders show."""
        builds_by_release: dict[_Release, dict[str, re.Match[str]]] = {}
        for library in self._system_libraries:
            release = _release(library)
            folder = f"{library}/lib-dynload"
            if release is None or not self._reaches(folder):
                continue
            for name in self.filesystem.list_names(folder):
                _, dot, rest = name.partition(".")
                suffix = f"{dot}{rest}"
                tag = _build_tag(suffix, release)
                if tag is not None:
                    builds_by_release.setdefault(release, {})[suffix] = tag
        return {
            release: _tagged_forms(release, tag_by_suffix)
            for release, tag_by_suffix in builds_by_release.items()
        }

    def _library_hooks(
        self,
        library: str,
        access: AccessLevel,
        site_folders: tuple[str, ...],
        seen: _Seen,
    ) -> list[Finding]:
        """Report the startup code of one library folder and the places beside it."""
        release = _release(library)
        findings: list[Finding] = []
        if self._may_be_standard_library(library):
            for place in _standard_places(library, release):
                if self._reaches(place):
                    findings.extend(
                        self._place_modules(
                            place, access, seen, release, folder_release=release
                        )
                    )
        for name in site_folders:
            site = f"{library}/{name}"
            findings.extend(self._site_hooks(site, access, seen, release))
        return findings

    def _may_be_standard_library(self, library: str) -> bool:
        """Report whether os.py or os.pyc may mark a folder as a standard library."""
        return any(
            self.filesystem.is_file(f"{library}/{landmark}") is not False
            for landmark in ("os.py", "os.pyc")
        )

    def _site_hooks(
        self,
        site: str,
        access: AccessLevel,
        seen: _Seen,
        release: _Release | None,
    ) -> list[Finding]:
        """Report the startup code of a site folder and of each place it adds."""
        if not self._reaches(site):
            return []
        findings: list[Finding] = []
        added: list[str] = []
        for file in self._path_files(site, release):
            real = self.filesystem.real_path(file)
            if real in seen.files or not self.filesystem.is_file(file):
                continue
            seen.files.add(real)
            content = self._read_bytes(file, _MAX_PATH_FILE_BYTES)
            text = content.decode("utf-8", "backslashreplace")
            findings.extend(
                self._hook(file, line.strip(), access)
                for line in _import_lines(text, release)
            )
            raw_text = content.decode("utf-8", "surrogateescape")
            added.extend(
                self._added_folders(site, file, _path_lines(raw_text, release))
            )
        findings.extend(self._modules(site, access, seen, release))
        added_release = _added_folder_release(release)
        for place in added:
            findings.extend(
                self._place_modules(
                    place, access, seen, release, folder_release=added_release
                )
            )
        return findings

    def _path_files(self, site: str, release: _Release | None) -> list[str]:
        """Return the .pth files a release reads from a site folder, in its order."""
        skips_hidden = _skips_hidden_path_files(release)
        files = [
            f"{site}/{name}"
            for name in self.filesystem.list_names(site)
            if name.endswith(".pth") and not (skips_hidden and name.startswith("."))
        ]
        return [file for file in files if self._reaches(file)]

    def _added_folders(self, site: str, file: str, lines: list[str]) -> list[str]:
        """Return the folders and archives a .pth file adds, normalized like site.py."""
        named = dict.fromkeys(
            posixpath.normpath(posixpath.join(site, line.rstrip()))
            for line in lines
            if line.strip() and not line.startswith(("#", *_IMPORT_LINE_PREFIXES))
        )
        places = [place for place in named if byte_length(place) < PATH_MAX]
        if len(places) > _MAX_FOLDERS_PER_PATH_FILE:
            ledger.record_artifact_failure(
                self.definition.id,
                file,
                f"more than {_MAX_FOLDERS_PER_PATH_FILE} folders were named by path "
                "lines, and the rest was left unread",
            )
            del places[_MAX_FOLDERS_PER_PATH_FILE:]
        too_deep = (
            f"a folder named by a path line has more than {MAX_LOOKUP_PARTS} parts "
            "to look up, and it was left unread"
        )
        return [
            place
            for place in places
            if self._reaches(place, named_by=file, reason=too_deep)
        ]

    def _place_modules(
        self,
        place: str,
        access: AccessLevel,
        seen: _Seen,
        release: _Release | None,
        *,
        folder_release: _Release | None,
    ) -> list[Finding]:
        """Report the customize modules a release imports from an archive or folder."""
        if self.filesystem.is_file(place):
            return self._archive_modules(place, access, seen, release)
        return self._modules(place, access, seen, folder_release)

    def _modules(
        self,
        folder: str,
        access: AccessLevel,
        seen: _Seen,
        release: _Release | None,
    ) -> list[Finding]:
        """Report the customize modules a release imports from a folder, read once."""
        searched = (self.filesystem.real_path(folder), release)
        if searched in seen.folders:
            return []
        seen.folders.add(searched)
        names = self.filesystem.list_names(folder)
        findings: list[Finding] = []
        for module in _CUSTOMIZE_MODULES:
            for file in self._imported(folder, names, module, release):
                real = self.filesystem.real_path(file)
                if real not in seen.files:
                    seen.files.add(real)
                    findings.append(self._hook(file, real, access))
        return findings

    def _archive_modules(
        self,
        archive: str,
        access: AccessLevel,
        seen: _Seen,
        release: _Release | None,
    ) -> list[Finding]:
        """Report the customize modules a release's zipimport takes from an archive."""
        real = self.filesystem.real_path(archive)
        searched = (real, _may_try_pyo_bytecode(release))
        if searched in seen.archives:
            return []
        seen.archives.add(searched)
        members = _archive_members(self._read_bytes(archive, _MAX_ARCHIVE_BYTES))
        findings: list[Finding] = []
        for module in _CUSTOMIZE_MODULES:
            for member in _archive_imported(members, module, release):
                value = f"{real}/{member}"
                if value not in seen.files:
                    seen.files.add(value)
                    findings.append(self._hook(archive, value, access))
        return findings

    def _imported(
        self, folder: str, names: list[str], module: str, release: _Release | None
    ) -> list[str]:
        """Return the files Python may import as one module, its package first."""
        tagged_forms = (
            {} if release is None else self._tagged_forms_by_release.get(release, {})
        )
        found: list[str] = []
        for place in self._search_places(folder, names, module, release):
            files, surely_loads = self._place_imports(place, release, tagged_forms)
            found.extend(files)
            if place.ends_search or (surely_loads and place.landmarks_sure):
                return found
        return found

    def _place_imports(
        self, place: _Place, release: _Release | None, tagged_forms: dict[str, _Form]
    ) -> tuple[list[str], bool]:
        """Return the files Python may import from a place, and if one surely loads."""
        found: list[str] = []
        ranked = _ranked_forms(place.stem, place.names, release, tagged_forms)
        for form, name in ranked:
            path = f"{place.folder}/{name}"
            if not self._is_file(path):
                continue
            found.append(path)
            if name == f"{place.stem}.py" and not _is_python_2(release):
                found.extend(self._cached_bytecode(place, release))
            if form.sure:
                return found, True
        return found, False

    def _cached_bytecode(self, place: _Place, release: _Release | None) -> list[str]:
        """Return the __pycache__ files a release may run in place of a source file."""
        cache = f"{place.folder}/__pycache__"
        if "__pycache__" not in place.names or not self._reaches(cache):
            return []
        cached: list[str] = []
        for name in self.filesystem.list_names(cache):
            tagged = _CACHED_BYTECODE.fullmatch(name)
            if tagged is None or tagged["stem"] != place.stem:
                continue
            readable = _caches_bytecode_as(tagged["version"], release)
            if readable and _caches_bytecode_suffix(tagged["suffix"], release):
                path = f"{cache}/{name}"
                if self._is_file(path):
                    cached.append(path)
        return cached

    def _search_places(
        self, folder: str, names: list[str], module: str, release: _Release | None
    ) -> list[_Place]:
        """Return where Python looks for a module, its deepest package folder first."""
        python_2 = _is_python_2(release)
        places = [_Place(folder, module, names, landmarks_sure=True, ends_search=False)]
        while places[-1].stem in places[-1].names:
            package = f"{places[-1].folder}/{places[-1].stem}"
            if not self._reaches(package) or self.filesystem.is_dir(package) is False:
                break
            listed = self.filesystem.list_names(package)
            landmark = self._package_landmark(package, listed, release)
            if landmark is False:
                break
            sure = places[-1].landmarks_sure and landmark is True
            places.append(
                _Place(
                    package,
                    "__init__",
                    listed,
                    landmarks_sure=sure,
                    ends_search=sure and python_2,
                )
            )
            if not python_2:
                break
        return places[::-1]

    def _package_landmark(
        self, package: str, names: list[str], release: _Release | None
    ) -> bool | None:
        """Report whether a release takes a folder as a package, None where unknown."""
        if not _is_python_2(release):
            return True
        source = "__init__.py" in names and self._exists(f"{package}/__init__.py")
        if source is not False:
            return source
        bytecode = (
            self._exists(f"{package}/{name}")
            for name in ("__init__.pyc", "__init__.pyo")
            if name in names
        )
        return None if any(found is not False for found in bytecode) else False

    def _exists(self, path: str) -> bool | None:
        """Report whether a listed entry exists, a link by its target, None if open."""
        ending = self._lookup_ending(path)
        if ending is Ending.UNKNOWN:
            return None
        if ending is not Ending.REACHED:
            return False
        if not self.filesystem.link_target(path):
            return True
        regular = self.filesystem.is_file(path)
        recorded = self.filesystem.metadata(path) is not None
        if regular or recorded or self.filesystem.is_dir(path):
            return True
        return regular

    def _is_file(self, path: str) -> bool:
        """Report whether a path's lookup reaches a regular file, recording a cut."""
        return self._reaches(path) and self.filesystem.is_file(path) is True

    def _reaches(
        self, path: str, *, named_by: str = "", reason: str = _BEYOND_LOOKUP
    ) -> bool:
        """Report whether the lookup of a path reaches its end, recording a cut one."""
        return self._lookup_ending(path, named_by, reason) is Ending.REACHED

    def _lookup_ending(
        self, path: str, named_by: str = "", reason: str = _BEYOND_LOOKUP
    ) -> Ending:
        """Return how the lookup of a path ends, recording a cut one."""
        ending = look_up(self.filesystem, path).ending
        if ending is Ending.CUT:
            ledger.record_artifact_failure(self.definition.id, named_by or path, reason)
        return ending

    def _hook(self, file: str, value: str, access: AccessLevel) -> Finding:
        """Create the row of an import line or a module, resolved as its file."""
        return self.make_finding(
            path=file,
            value=value,
            access=access,
            command="",
            resolve_target=file,
            time_evidence=(FileWriteTime(path=file),),
        )
