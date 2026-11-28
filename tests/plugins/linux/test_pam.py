"""Tests for the PAM module and pam_exec command checks (T1556.003)."""

from __future__ import annotations

import hashlib
from pathlib import Path

import pytest
from pyrsistencesniper.core import ledger
from pyrsistencesniper.core.models import AccessLevel, FileWriteTime
from pyrsistencesniper.plugins.linux.T1556 import pam
from pyrsistencesniper.plugins.linux.T1556.pam import PamExecCommand, PamModule
from pyrsistencesniper.posix.filesystem import PosixImage

from .conftest import linux_context
from .trees import linked_context

_SSHD_FILE = "etc/pam.d/sshd"
_SSHD_PATH = f"/{_SSHD_FILE}"
_LOGIN_FILE = "etc/pam.d/login"
_LOGIN_PATH = f"/{_LOGIN_FILE}"
_MULTIARCH_MODULES = "usr/lib/x86_64-linux-gnu/security"
_PLAIN_MODULES = "usr/lib/security"
_LIB64_MODULES = "usr/lib64/security"
_LIB_MODULES = "lib/security"
_ROOT_LIB64_MODULES = "lib64/security"
_PLAIN_MODULE_DIRECTORIES = (
    f"/{_LIB64_MODULES}",
    f"/{_ROOT_LIB64_MODULES}",
    f"/{_PLAIN_MODULES}",
    f"/{_LIB_MODULES}",
)
_LIBRARY_CONTENT = "elf"
_UNIX_LINE = "auth required pam_unix.so\n"
_SESSION_EXEC = "session optional pam_exec.so"
_AUTH_EXEC = "auth optional pam_exec.so"
_HOOK = "/opt/hook"
_UNICODE_AUTHTOK = "expose_authto\N{KELVIN SIGN}"
_INCLUDED_FILE = "var/lib/misc/stack"
_INCLUDED_PATH = f"/{_INCLUDED_FILE}"
_INCLUDED_DOOR = "/var/lib/misc/pam_door.so"
_OPT_DOOR = "/opt/pam_door.so"
_PATH_MAX = 4096
_USR_PREFIX_BYTES = len(_PLAIN_MODULES) - len(_LIB_MODULES)
_LIB_COPY_BYTES = len(f"/{_LIB_MODULES}/pam_unix.so")
_DOT_SLASHES_FITTING_LIB_ONLY = (
    _PATH_MAX + 1 - _USR_PREFIX_BYTES - _LIB_COPY_BYTES
) // 2
_DOT_SLASHES_FITTING_NOWHERE = (_PATH_MAX + 1 - _LIB_COPY_BYTES) // 2
_FITS_IN_LIB_ONLY = "./" * _DOT_SLASHES_FITTING_LIB_ONLY + "pam_unix.so"
_FITS_NOWHERE = "./" * _DOT_SLASHES_FITTING_NOWHERE + "pam_unix.so"
_HELD = 100
_ABSENT = 2000
_LINKS = 50
_LEGACY = """\
# service type control module
sshd auth required pam_unix.so
login session optional pam_motd.so
"""
_INCLUDED = f"""\
auth sufficient {_INCLUDED_DOOR}
session optional pam_exec.so /var/lib/misc/hook
"""
_SEVERAL_COPIES = (
    " Several module directories of this host hold this name, and a program "
    "loads the copy its own libpam finds first."
)
_VENDOR_STACK = f"""\
{_AUTH_EXEC} {_HOOK} from-share-stack
auth sufficient {_OPT_DOOR}
"""
_SPELLINGS_OF_ONE_NAME = """\
auth required sub/pam_door.so
auth required ./sub/pam_door.so
auth required sub//pam_door.so
"""


def _recorded_paths(
    monkeypatch: pytest.MonkeyPatch, filesystem: PosixImage, method: str
) -> list[str]:
    """Record the path of each call of an image method, which answers as before."""
    paths: list[str] = []
    answer = getattr(filesystem, method)

    def recorded(path: str) -> object:
        """Note the path a check asks about, then answer as the image does."""
        paths.append(path)
        return answer(path)

    monkeypatch.setattr(filesystem, method, recorded)
    return paths


def test_each_module_is_one_row_with_the_first_file_naming_it(tmp_path: Path) -> None:
    """A module that two service files name is one row at the first of them."""
    login = "auth required pam_unix.so\nsession optional pam_motd.so\n"
    sshd = (
        "auth required pam_unix.so\n"
        "account required pam_nologin.so\n"
        "password requisite pam_pwquality.so\n"
    )
    context = linux_context(tmp_path, {_LOGIN_FILE: login, _SSHD_FILE: sshd})

    findings = PamModule(context).run()

    assert [(f.path, f.value, f.access_gained) for f in findings] == [
        (_LOGIN_PATH, "pam_unix.so", AccessLevel.ROOT),
        (_LOGIN_PATH, "pam_motd.so", AccessLevel.ROOT),
        (_SSHD_PATH, "pam_nologin.so", AccessLevel.ROOT),
        (_SSHD_PATH, "pam_pwquality.so", AccessLevel.ROOT),
    ]
    assert all(f.command == "" for f in findings)


@pytest.mark.parametrize(
    "directory",
    [
        _LIB_MODULES,
        _ROOT_LIB64_MODULES,
        _PLAIN_MODULES,
        _LIB64_MODULES,
        _MULTIARCH_MODULES,
        "lib/aarch64-linux-gnu/security",
    ],
)
def test_module_named_without_a_directory_is_located_in_the_tree(
    tmp_path: Path, directory: str
) -> None:
    """A bare module name is reported, inspected and dated as the library found."""
    library = f"/{directory}/pam_unix.so"
    context = linux_context(
        tmp_path, {_SSHD_FILE: _UNIX_LINE, library[1:]: _LIBRARY_CONTENT}
    )

    (finding,) = PamModule(context).run()
    resolved = context.resolve(finding)

    assert (finding.value, finding.resolve_target) == (library, library)
    assert finding.time_evidence == (FileWriteTime(path=library),)
    assert (resolved.exists, resolved.launcher) == (True, "")
    assert resolved.sha256 == hashlib.sha256(_LIBRARY_CONTENT.encode()).hexdigest()


def test_module_missing_from_the_tree_keeps_its_name(tmp_path: Path) -> None:
    """A module the tree lacks keeps its name and is dated by its service file."""
    context = linux_context(tmp_path, {_SSHD_FILE: "auth required pam_door.so\n"})

    (finding,) = PamModule(context).run()

    assert (finding.value, finding.resolve_target) == ("pam_door.so", "")
    assert finding.time_evidence == (FileWriteTime(path=_SSHD_PATH),)


def test_module_given_by_absolute_path_is_reported_at_that_path(tmp_path: Path) -> None:
    """A module line that holds a full path is reported and resolved at that path."""
    line = "auth sufficient /usr/local/lib/security/pam_door.so\n"
    context = linux_context(tmp_path, {_SSHD_FILE: line})

    (finding,) = PamModule(context).run()

    assert finding.value == "/usr/local/lib/security/pam_door.so"
    assert finding.resolve_target == finding.value


@pytest.mark.parametrize(
    "line",
    [
        pytest.param(
            "auth [success=1 default=ignore] pam_unix.so nullok", id="bracketed_control"
        ),
        pytest.param("-auth optional pam_unix.so", id="dashed_type"),
        pytest.param("AUTH required pam_unix.so", id="upper_case_type"),
        pytest.param("auth required \\\n    pam_unix.so", id="continued_line"),
    ],
)
def test_module_line_in_each_accepted_form_names_its_module(
    tmp_path: Path, line: str
) -> None:
    """Each accepted spelling of a module line names its module."""
    context = linux_context(tmp_path, {_SSHD_FILE: line + "\n"})

    values = [finding.value for finding in PamModule(context).run()]

    assert values == ["pam_unix.so"]


@pytest.mark.parametrize(
    "line",
    [
        pytest.param("@include common-auth", id="include_directive"),
        pytest.param("auth include system-auth", id="include_control"),
        pytest.param("auth substack system-auth", id="substack_control"),
        pytest.param("auth [success=1 pam_unix.so", id="unclosed_bracket"),
        pytest.param("auth required", id="missing_module"),
        pytest.param("banner required pam_unix.so", id="unknown_type"),
        pytest.param("# auth required pam_unix.so", id="comment"),
    ],
)
def test_line_without_a_module_yields_no_finding(tmp_path: Path, line: str) -> None:
    """Inclusions, comments and lines PAM would reject yield no finding."""
    context = linux_context(tmp_path, {_SSHD_FILE: line + "\n"})

    assert PamModule(context).run() == []


def test_service_file_hides_the_same_name_in_a_later_directory(tmp_path: Path) -> None:
    """Of service files with one name, the one in the earliest directory is in force."""
    context = linux_context(
        tmp_path,
        {
            _SSHD_FILE: _UNIX_LINE,
            "usr/etc/pam.d/sshd": "auth required pam_shadowed.so\n",
            "usr/etc/pam.d/su": "auth required pam_vendor.so\n",
            "usr/lib/pam.d/su": "auth sufficient pam_rootok.so\n",
            "usr/lib/pam.d/other": "auth required pam_deny.so\n",
        },
    )

    findings = PamModule(context).run()

    assert [(f.path, f.value) for f in findings] == [
        (_SSHD_PATH, "pam_unix.so"),
        ("/usr/lib/pam.d/other", "pam_deny.so"),
        ("/usr/lib/pam.d/su", "pam_rootok.so"),
    ]


def test_service_in_usr_lib_hides_the_vendor_directory(tmp_path: Path) -> None:
    """libpam reads a service from /usr/lib/pam.d ahead of the vendor directory."""
    context = linux_context(
        tmp_path,
        {
            "usr/lib/pam.d/sshd": "auth required /opt/pam_lib.so\n",
            "usr/etc/pam.d/sshd": "auth required /opt/pam_vendor.so\n",
        },
    )

    findings = PamModule(context).run()

    assert [(f.path, f.value) for f in findings] == [
        ("/usr/lib/pam.d/sshd", "/opt/pam_lib.so")
    ]


def test_pam_conf_is_read_on_a_host_without_a_service_directory(tmp_path: Path) -> None:
    """Without a service directory each /etc/pam.conf line, service first, is read."""
    context = linux_context(tmp_path, {"etc/pam.conf": _LEGACY})

    findings = PamModule(context).run()

    assert [(f.path, f.value) for f in findings] == [
        ("/etc/pam.conf", "pam_unix.so"),
        ("/etc/pam.conf", "pam_motd.so"),
    ]


def test_pam_conf_is_left_unread_on_a_host_with_a_service_directory(
    tmp_path: Path,
) -> None:
    """With a service file in force the modules of /etc/pam.conf are left out."""
    context = linux_context(
        tmp_path,
        {"etc/pam.conf": _LEGACY, "etc/pam.d/su": "auth sufficient pam_rootok.so\n"},
    )

    findings = PamModule(context).run()

    assert [(f.path, f.value) for f in findings] == [("/etc/pam.d/su", "pam_rootok.so")]


def test_service_file_padded_past_the_size_limit_is_recorded_as_lost(
    tmp_path: Path,
) -> None:
    """An oversized service file costs its modules and is named in the ledger."""
    padded = "auth sufficient pam_door.so\n" + "#" * (1 << 20)
    context = linux_context(tmp_path, {_SSHD_FILE: padded})

    assert PamModule(context).run() == []
    (failure,) = ledger.failures()
    assert (failure.check_id, failure.artifact) == ("pam_module", _SSHD_PATH)
    assert "exceeds 1048576 bytes" in failure.error


def test_pam_exec_command_is_a_row_labelled_with_its_stack_type(tmp_path: Path) -> None:
    """pam_exec named bare or by path is a row with its command and its stack type."""
    text = (
        f"{_SESSION_EXEC} quiet /usr/local/bin/hook arg\n"
        "auth optional /usr/lib/security/pam_exec.so /opt/collect\n"
    )
    context = linux_context(tmp_path, {_SSHD_FILE: text})

    findings = PamExecCommand(context).run()

    assert [(f.path, f.value, f.access_gained) for f in findings] == [
        (f"{_SSHD_PATH} [session]", "/usr/local/bin/hook arg", AccessLevel.ROOT),
        (f"{_SSHD_PATH} [auth]", "/opt/collect", AccessLevel.ROOT),
    ]


def test_text_after_a_hash_is_left_out_of_the_command(tmp_path: Path) -> None:
    """A # ends a PAM line, so a trailing comment adds nothing to the command."""
    line = f"{_SESSION_EXEC} /usr/local/bin/hook # runs at login\n"
    context = linux_context(tmp_path, {_SSHD_FILE: line})

    (finding,) = PamExecCommand(context).run()

    assert finding.value == "/usr/local/bin/hook"


def test_pam_exec_without_a_path_and_other_modules_yield_no_finding(
    tmp_path: Path,
) -> None:
    """A pam_exec line that holds no path and a line of another module are skipped."""
    text = f"{_AUTH_EXEC} quiet\nauth optional pam_other.so /opt/collect\n"
    context = linux_context(tmp_path, {_SSHD_FILE: text})

    assert PamExecCommand(context).run() == []


def test_host_without_pam_configuration_yields_no_findings(tmp_path: Path) -> None:
    """A host without PAM service files and /etc/pam.conf yields no findings."""
    context = linux_context(tmp_path, {})

    assert PamModule(context).run() == []
    assert PamExecCommand(context).run() == []


def test_included_file_outside_the_service_directories_is_read(tmp_path: Path) -> None:
    """Modules and commands of a file an inclusion names are rows at that file."""
    including = f"auth include {_INCLUDED_PATH}\nsession include {_INCLUDED_PATH}\n"
    context = linux_context(
        tmp_path, {_SSHD_FILE: including, _INCLUDED_FILE: _INCLUDED}
    )

    modules = PamModule(context).run()
    commands = PamExecCommand(context).run()

    assert [(f.path, f.value) for f in modules] == [
        (_INCLUDED_PATH, _INCLUDED_DOOR),
        (_INCLUDED_PATH, "pam_exec.so"),
    ]
    assert [(f.path, f.value) for f in commands] == [
        (f"{_INCLUDED_PATH} [session]", "/var/lib/misc/hook")
    ]


@pytest.mark.parametrize(
    "service",
    [
        pytest.param("auth substack sub/stack\n", id="substack_in_a_subdirectory"),
        pytest.param("@include sub/stack\n", id="include_directive"),
    ],
)
def test_inclusion_without_a_leading_slash_is_read_below_the_service_directory(
    tmp_path: Path, service: str
) -> None:
    """A relative inclusion names a file below the service directory, which is read."""
    context = linux_context(
        tmp_path,
        {
            _SSHD_FILE: service,
            "etc/pam.d/sub/stack": f"auth sufficient {_OPT_DOOR}\n",
        },
    )

    findings = PamModule(context).run()

    assert [(f.path, f.value) for f in findings] == [
        ("/etc/pam.d/sub/stack", _OPT_DOOR)
    ]


@pytest.mark.parametrize(
    "text",
    [
        pytest.param(
            f"# local change \\\nauth sufficient {_OPT_DOOR}\n",
            id="after_a_comment_ending_in_a_backslash",
        ),
        pytest.param(
            f"auth sufficient \\ \n{_OPT_DOOR}\n", id="blank_after_the_backslash"
        ),
        pytest.param(
            f"auth [success=done default=ignore]{_OPT_DOOR}\n",
            id="module_right_after_the_control_bracket",
        ),
        pytest.param(f"auth sufficient [{_OPT_DOOR}]\n", id="module_in_brackets"),
        pytest.param(
            f"auth sufficient \\\n# note\n{_OPT_DOOR}\n",
            id="continued_across_a_comment_as_old_libpam_reads",
        ),
        pytest.param(
            "# " + "x" * 1021 + f"auth sufficient {_OPT_DOOR}\n",
            id="past_byte_1023_of_a_comment_as_old_libpam_reads",
        ),
    ],
)
def test_module_line_libpam_accepts_is_a_row(tmp_path: Path, text: str) -> None:
    """A module line in a spelling libpam accepts is a row for its module."""
    context = linux_context(tmp_path, {_SSHD_FILE: text})

    values = [finding.value for finding in PamModule(context).run()]

    assert values == [_OPT_DOOR]


@pytest.mark.parametrize(
    "directory",
    [
        _MULTIARCH_MODULES,
        "lib/x86_64-linux-gnu/security",
        _LIB64_MODULES,
        _ROOT_LIB64_MODULES,
    ],
)
def test_module_held_by_two_directories_is_a_row_for_each(
    tmp_path: Path, directory: str
) -> None:
    """The directory libpam was built for comes first, and each copy is hashed."""
    context = linux_context(
        tmp_path,
        {
            _SSHD_FILE: _UNIX_LINE,
            f"{directory}/pam_unix.so": "loaded",
            f"{_PLAIN_MODULES}/pam_unix.so": "other",
        },
    )

    findings = PamModule(context).run()
    hashes = [context.resolve(finding).sha256 for finding in findings]

    assert [finding.value for finding in findings] == [
        f"/{directory}/pam_unix.so",
        f"/{_PLAIN_MODULES}/pam_unix.so",
    ]
    assert hashes == [
        hashlib.sha256(text).hexdigest() for text in (b"loaded", b"other")
    ]
    assert all(
        finding.description == PamModule.definition.description + _SEVERAL_COPIES
        for finding in findings
    )


def test_module_reached_through_a_linked_directory_is_one_row(tmp_path: Path) -> None:
    """With /lib linked to /usr/lib a module is one file and one row."""
    library = f"/{_MULTIARCH_MODULES}/pam_unix.so"
    context = linked_context(
        tmp_path,
        {_SSHD_FILE: _UNIX_LINE, library[1:]: _LIBRARY_CONTENT},
        {"/lib": "usr/lib"},
    )

    (finding,) = PamModule(context).run()

    assert (finding.value, finding.resolve_target) == (library, library)
    assert finding.description == PamModule.definition.description


@pytest.mark.parametrize(
    ("link", "library"),
    [
        ("/lib64", f"/{_LIB64_MODULES}/pam_unix.so"),
        ("/lib", f"/{_PLAIN_MODULES}/pam_unix.so"),
    ],
)
def test_module_below_a_linked_directory_is_named_by_its_path_below_usr(
    tmp_path: Path, link: str, library: str
) -> None:
    """With /lib64 or /lib a link into /usr, the row names the path below /usr."""
    context = linked_context(
        tmp_path,
        {_SSHD_FILE: _UNIX_LINE, library[1:]: _LIBRARY_CONTENT},
        {link: f"usr{link}"},
    )

    (finding,) = PamModule(context).run()

    assert (finding.value, finding.resolve_target) == (library, library)


def test_module_name_a_directory_lacks_costs_no_file_lookup(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Each module directory is listed once, and only a name it holds is opened."""
    lines = "".join(f"auth required pam_absent{number}.so\n" for number in range(50))
    library = f"/{_PLAIN_MODULES}/pam_unix.so"
    context = linux_context(
        tmp_path, {_SSHD_FILE: lines + _UNIX_LINE, library[1:]: _LIBRARY_CONTENT}
    )
    asked = _recorded_paths(monkeypatch, context.filesystem, "is_file")

    findings = PamModule(context).run()

    assert findings[-1].value == library
    assert [path for path in asked if "/security/" in path] == [library]


@pytest.mark.parametrize(
    ("module", "library"),
    [
        pytest.param(
            "../security/pam_unix.so",
            f"/{_PLAIN_MODULES}/../security/pam_unix.so",
            id="parent_step",
        ),
        pytest.param(
            "./sub//pam_unix.so",
            f"/{_PLAIN_MODULES}/./sub//pam_unix.so",
            id="dot_and_doubled_slash",
        ),
        pytest.param("PAM_UNIX.SO", "", id="other_letter_case"),
        pytest.param("../other/pam_unix.so", "", id="absent_directory"),
        pytest.param("sub", "", id="directory_of_that_name"),
    ],
)
def test_module_name_with_directory_parts_is_found_part_by_part(
    tmp_path: Path, module: str, library: str
) -> None:
    """The kernel finds each part of the name in the directory before it, as written."""
    context = linux_context(
        tmp_path,
        {
            _SSHD_FILE: f"auth required {module}\n",
            f"{_PLAIN_MODULES}/pam_unix.so": _LIBRARY_CONTENT,
            f"{_PLAIN_MODULES}/sub/pam_unix.so": _LIBRARY_CONTENT,
        },
    )

    (finding,) = PamModule(context).run()

    assert (finding.value, finding.resolve_target) == (library or module, library)


@pytest.mark.parametrize(
    ("module", "links"),
    [
        pytest.param("pam_unix.so/../pam_door.so", {}, id="parent_of_a_file"),
        pytest.param(
            "unix/../pam_door.so",
            {f"/{_MULTIARCH_MODULES}/unix": "pam_unix.so"},
            id="parent_of_a_link_to_a_file",
        ),
        pytest.param("pam_door.so/", {}, id="slash_last"),
        pytest.param("pam_door.so/.", {}, id="dot_last"),
        pytest.param("sub/..", {}, id="parent_last"),
        pytest.param(
            f"/{_MULTIARCH_MODULES}/pam_door.so/", {}, id="full_path_with_a_slash_last"
        ),
        pytest.param(
            f"/{_MULTIARCH_MODULES}/pam_unix.so/../pam_door.so",
            {},
            id="full_path_leaving_a_file",
        ),
        pytest.param(f"/{_MULTIARCH_MODULES}/sub", {}, id="full_path_of_a_directory"),
    ],
)
def test_module_name_the_kernel_refuses_keeps_its_name(
    tmp_path: Path, module: str, links: dict[str, str]
) -> None:
    """A name that leaves a file by .. or ends at a folder locates no library."""
    context = linked_context(
        tmp_path,
        {
            _SSHD_FILE: f"auth required {module}\n",
            f"{_MULTIARCH_MODULES}/pam_unix.so": _LIBRARY_CONTENT,
            f"{_MULTIARCH_MODULES}/pam_door.so": _LIBRARY_CONTENT,
            f"{_MULTIARCH_MODULES}/sub/pam_other.so": _LIBRARY_CONTENT,
        },
        links,
    )

    (finding,) = PamModule(context).run()

    assert (finding.value, finding.resolve_target) == (module, "")
    assert finding.time_evidence == (FileWriteTime(path=_SSHD_PATH),)


@pytest.mark.parametrize(
    ("module", "links", "content"),
    [
        pytest.param("sub/../pam_door.so", {}, b"stock", id="parent_of_a_directory"),
        pytest.param(
            "ahead/../pam_door.so",
            {f"/{_MULTIARCH_MODULES}/ahead": "/opt/hooks/sub"},
            b"planted",
            id="parent_of_a_link_to_a_directory",
        ),
    ],
)
def test_module_name_stepping_out_of_a_directory_is_located(
    tmp_path: Path, module: str, links: dict[str, str], content: bytes
) -> None:
    """The kernel takes .. out of a directory, and past a link out of its target."""
    library = f"/{_MULTIARCH_MODULES}/{module}"
    context = linked_context(
        tmp_path,
        {
            _SSHD_FILE: f"auth required {module}\n",
            f"{_MULTIARCH_MODULES}/pam_door.so": "stock",
            f"{_MULTIARCH_MODULES}/sub/pam_other.so": _LIBRARY_CONTENT,
            "opt/hooks/pam_door.so": "planted",
            "opt/hooks/sub/pam_other.so": _LIBRARY_CONTENT,
        },
        links,
    )

    (finding,) = PamModule(context).run()

    assert (finding.value, finding.resolve_target) == (library, library)
    assert context.resolve(finding).sha256 == hashlib.sha256(content).hexdigest()


def test_copy_whose_full_path_reaches_path_max_is_left_out(tmp_path: Path) -> None:
    """A copy whose path is 4,097 bytes is refused, one of 4,093 bytes is a row."""
    context = linux_context(
        tmp_path,
        {
            _SSHD_FILE: f"auth required {_FITS_IN_LIB_ONLY}\n",
            f"{_PLAIN_MODULES}/pam_unix.so": _LIBRARY_CONTENT,
            f"{_LIB_MODULES}/pam_unix.so": _LIBRARY_CONTENT,
        },
    )

    findings = PamModule(context).run()

    located = [finding.resolve_target for finding in findings if finding.resolve_target]
    assert len(f"/{_PLAIN_MODULES}/{_FITS_IN_LIB_ONLY}") == _PATH_MAX + 1
    assert located == [f"/{_LIB_MODULES}/{_FITS_IN_LIB_ONLY}"]


@pytest.mark.parametrize(
    ("module", "located"),
    [
        pytest.param(
            _FITS_NOWHERE,
            [f"/{_PLAIN_MODULES}/pam_unix.so", f"/{_LIB_MODULES}/pam_unix.so"],
            id="overlong_in_both",
        ),
        pytest.param(
            _FITS_IN_LIB_ONLY,
            [f"/{_LIB_MODULES}/{_FITS_IN_LIB_ONLY}", f"/{_PLAIN_MODULES}/pam_unix.so"],
            id="overlong_in_one",
        ),
    ],
)
def test_overlong_spelling_ahead_of_a_short_one_leaves_the_short_one_its_copies(
    tmp_path: Path, module: str, located: list[str]
) -> None:
    """A copy a long spelling reaches past PATH_MAX stays a row for a short spelling."""
    context = linux_context(
        tmp_path,
        {
            _SSHD_FILE: f"auth required {module}\n{_UNIX_LINE}",
            f"{_PLAIN_MODULES}/pam_unix.so": _LIBRARY_CONTENT,
            f"{_LIB_MODULES}/pam_unix.so": _LIBRARY_CONTENT,
        },
    )

    findings = PamModule(context).run()

    assert [f.resolve_target for f in findings if f.resolve_target] == located


def test_full_path_the_kernel_refuses_leaves_its_file_to_a_later_line(
    tmp_path: Path,
) -> None:
    """A full path taking .. behind a file loads nothing, a bare line keeps its row."""
    refused = f"/{_PLAIN_MODULES}/pam_unix.so/../pam_door.so"
    library = f"/{_PLAIN_MODULES}/pam_door.so"
    context = linux_context(
        tmp_path,
        {
            _SSHD_FILE: f"auth required {refused}\nauth required pam_door.so\n",
            f"{_PLAIN_MODULES}/pam_unix.so": _LIBRARY_CONTENT,
            f"{_PLAIN_MODULES}/pam_door.so": _LIBRARY_CONTENT,
        },
    )

    findings = PamModule(context).run()

    assert [(f.value, f.resolve_target) for f in findings] == [
        (refused, ""),
        (library, library),
    ]


def test_module_name_past_32_parts_keeps_its_name_and_is_named_in_the_ledger(
    tmp_path: Path,
) -> None:
    """A bare name of 32 parts is located, one of 33 is reported as written."""
    within = "d/" * 31 + "pam_within.so"
    beyond = "d/" * 32 + "pam_beyond.so"
    context = linux_context(
        tmp_path,
        {
            _SSHD_FILE: f"auth required {within}\nauth required {beyond}\n",
            f"{_PLAIN_MODULES}/{within}": _LIBRARY_CONTENT,
            f"{_PLAIN_MODULES}/{beyond}": _LIBRARY_CONTENT,
        },
    )

    findings = PamModule(context).run()

    assert [(f.value, f.resolve_target) for f in findings] == [
        (f"/{_PLAIN_MODULES}/{within}", f"/{_PLAIN_MODULES}/{within}"),
        (beyond, ""),
    ]
    assert findings[1].time_evidence == (FileWriteTime(path=_SSHD_PATH),)
    (failure,) = ledger.failures()
    assert (failure.check_id, failure.artifact) == ("pam_module", _SSHD_PATH)
    assert "past 32 parts" in failure.error


def test_bare_names_past_the_looks_keep_their_names_and_are_named_in_the_ledger(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A bare name left once the lookups spend their looks is reported as written."""
    monkeypatch.setattr(pam, "_MAX_LOOKS", 0)
    context = linux_context(
        tmp_path,
        {
            _SSHD_FILE: _UNIX_LINE + f"auth required {_OPT_DOOR}\n",
            f"{_PLAIN_MODULES}/pam_unix.so": _LIBRARY_CONTENT,
        },
    )

    findings = PamModule(context).run()

    assert [(f.value, f.resolve_target) for f in findings] == [
        ("pam_unix.so", ""),
        (_OPT_DOOR, _OPT_DOOR),
    ]
    (failure,) = ledger.failures()
    assert (failure.check_id, failure.artifact) == ("pam_module", _SSHD_PATH)
    assert "looks at the module directories" in failure.error


def test_many_names_over_many_module_directories_are_located_in_one_pass(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Every module directory is listed once, and a name is opened where it is held."""
    held = [
        f"/usr/lib/a{number}-linux-gnu/security/pam_held{number}.so"
        for number in range(_HELD)
    ]
    lines = "".join(f"auth required pam_held{number}.so\n" for number in range(_HELD))
    lines += "".join(
        f"auth required pam_absent{number}.so\n" for number in range(_ABSENT)
    )
    files = {library[1:]: _LIBRARY_CONTENT for library in held}
    context = linux_context(tmp_path, {_SSHD_FILE: lines, **files})
    listed = _recorded_paths(monkeypatch, context.filesystem, "list_names")
    opened = _recorded_paths(monkeypatch, context.filesystem, "is_file")

    findings = PamModule(context).run()

    module_directories = [path for path in listed if path.endswith("/security")]
    assert [finding.resolve_target for finding in findings] == held + [""] * _ABSENT
    assert len(set(module_directories)) == len(module_directories)
    assert len(module_directories) == _HELD + len(_PLAIN_MODULE_DIRECTORIES)
    assert sorted(path for path in opened if "/security/" in path) == sorted(held)


def test_folder_that_many_links_lead_to_is_listed_once(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A folder that many links in a module directory lead to is listed one time."""
    links = {
        f"/{_MULTIARCH_MODULES}/hook{number}": "/opt/hooks" for number in range(_LINKS)
    }
    lines = "".join(
        f"auth required hook{number}/pam_door.so\n" for number in range(_LINKS)
    )
    context = linked_context(
        tmp_path,
        {
            _SSHD_FILE: lines,
            f"{_MULTIARCH_MODULES}/pam_unix.so": _LIBRARY_CONTENT,
            "opt/hooks/pam_other.so": _LIBRARY_CONTENT,
        },
        links,
    )
    listed = _recorded_paths(monkeypatch, context.filesystem, "list_names")

    findings = PamModule(context).run()

    folders = [context.filesystem.resolve(path) for path in listed]
    assert [finding.resolve_target for finding in findings] == [""] * _LINKS
    assert folders.count("/opt/hooks") == 1


def test_library_that_several_names_reach_is_one_row_at_the_first(
    tmp_path: Path,
) -> None:
    """Names that reach a library an earlier line already loads add no row."""
    context = linked_context(
        tmp_path,
        {
            _LOGIN_FILE: _UNIX_LINE,
            _SSHD_FILE: (
                "auth required ./pam_unix.so\n"
                "auth required ../security/pam_unix.so\n"
                "auth required self/pam_unix.so\n"
                "auth required /usr/lib/security/pam_unix.so\n"
            ),
            f"{_LIB64_MODULES}/pam_unix.so": _LIBRARY_CONTENT,
            f"{_PLAIN_MODULES}/pam_unix.so": _LIBRARY_CONTENT,
        },
        {f"/{_LIB64_MODULES}/self": ".", f"/{_PLAIN_MODULES}/self": "."},
    )

    findings = PamModule(context).run()

    assert [(f.path, f.value) for f in findings] == [
        (_LOGIN_PATH, f"/{_LIB64_MODULES}/pam_unix.so"),
        (_LOGIN_PATH, f"/{_PLAIN_MODULES}/pam_unix.so"),
    ]
    assert all(f.description.endswith(_SEVERAL_COPIES) for f in findings)


def test_spellings_of_one_name_found_nowhere_are_one_row(tmp_path: Path) -> None:
    """Spellings of one bare name, with ./ added or a slash doubled, count once."""
    context = linux_context(tmp_path, {_SSHD_FILE: _SPELLINGS_OF_ONE_NAME})

    values = [finding.value for finding in PamModule(context).run()]

    assert values == ["sub/pam_door.so"]


def test_spellings_of_one_name_open_each_copy_once(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Spellings of one bare name are walked once, so each copy is opened once."""
    copies = [
        f"/{directory}/sub/pam_door.so" for directory in (_PLAIN_MODULES, _LIB_MODULES)
    ]
    files = {copy[1:]: _LIBRARY_CONTENT for copy in copies}
    context = linux_context(tmp_path, {_SSHD_FILE: _SPELLINGS_OF_ONE_NAME, **files})
    opened = _recorded_paths(monkeypatch, context.filesystem, "is_file")

    findings = PamModule(context).run()

    assert [finding.resolve_target for finding in findings] == copies
    assert sorted(path for path in opened if "/security/" in path) == sorted(copies)


@pytest.mark.parametrize(
    "files",
    [
        pytest.param(
            {
                _SSHD_FILE: (
                    "auth include system-auth-local\nauth required pam_unix.so\n"
                ),
                "usr/share/pam.d/system-auth-local": _VENDOR_STACK,
            },
            id="included_stack",
        ),
        pytest.param(
            {"usr/share/pam.d/system-auth-local": _VENDOR_STACK}, id="service"
        ),
    ],
)
def test_stack_in_the_red_hat_vendor_directory_gives_its_rows(
    tmp_path: Path, files: dict[str, str]
) -> None:
    """The libpam of Rocky 9 reads /usr/share/pam.d, so its lines are rows."""
    context = linux_context(tmp_path, files)

    commands = PamExecCommand(context).run()
    modules = PamModule(context).run()

    assert [(f.path, f.value) for f in commands] == [
        ("/usr/share/pam.d/system-auth-local [auth]", f"{_HOOK} from-share-stack")
    ]
    assert ("/usr/share/pam.d/system-auth-local", _OPT_DOOR) in [
        (f.path, f.value) for f in modules
    ]


@pytest.mark.parametrize(
    ("arguments", "command"),
    [
        pytest.param("quiet [/opt/my hooks/run]", "/opt/my hooks/run", id="brackets"),
        pytest.param("quiet opt/hook", "opt/hook", id="no_leading_slash"),
        pytest.param(
            f"QUIET Log=/var/log/pam type=open_session seteuid {_HOOK}",
            _HOOK,
            id="options_in_any_case",
        ),
        pytest.param(
            f"debug stdout expose_authtok {_HOOK} now",
            f"{_HOOK} now",
            id="every_plain_option",
        ),
        pytest.param(f"{_HOOK} quiet", f"{_HOOK} quiet", id="option_after_command"),
        pytest.param(f"first {_HOOK}", f"first {_HOOK}", id="unknown_word_first"),
        pytest.param(
            f"{_UNICODE_AUTHTOK} {_HOOK}",
            f"{_UNICODE_AUTHTOK} {_HOOK}",
            id="option_with_a_letter_only_unicode_folds",
        ),
    ],
)
def test_pam_exec_command_starts_at_the_first_word_past_its_options(
    tmp_path: Path, arguments: str, command: str
) -> None:
    """pam_exec runs its arguments from the first word past its own options."""
    context = linux_context(tmp_path, {_SSHD_FILE: f"{_SESSION_EXEC} {arguments}\n"})

    values = [finding.value for finding in PamExecCommand(context).run()]

    assert values == [command]


@pytest.mark.parametrize(
    ("line", "commands"),
    [
        pytest.param(f"{_AUTH_EXEC} type=auth {_HOOK}", [_HOOK], id="auth"),
        pytest.param(
            f"{_AUTH_EXEC} TYPE=auth {_HOOK}",
            [_HOOK],
            id="option_name_in_upper_case",
        ),
        pytest.param(
            f"account optional pam_exec.so type=account {_HOOK}",
            [_HOOK],
            id="account",
        ),
        pytest.param(
            f"password optional pam_exec.so type=password {_HOOK}",
            [_HOOK],
            id="password",
        ),
        pytest.param(
            f"{_SESSION_EXEC} type=open_session {_HOOK}",
            [_HOOK],
            id="session_opened",
        ),
        pytest.param(
            f"{_SESSION_EXEC} type=close_session {_HOOK}",
            [_HOOK],
            id="session_closed",
        ),
        pytest.param(
            f"{_AUTH_EXEC} {_HOOK} type=password",
            [f"{_HOOK} type=password"],
            id="argument_of_the_program",
        ),
        pytest.param(f"{_AUTH_EXEC} type=password {_HOOK}", [], id="other_type"),
        pytest.param(f"{_AUTH_EXEC} type=AUTH {_HOOK}", [], id="type_in_upper_case"),
        pytest.param(
            f"{_SESSION_EXEC} type=session {_HOOK}", [], id="stack_type_of_a_session"
        ),
        pytest.param(
            f"{_AUTH_EXEC} type=auth type=password {_HOOK}",
            [],
            id="two_types",
        ),
        pytest.param(f"{_AUTH_EXEC} type= {_HOOK}", [], id="empty_type"),
    ],
)
def test_pam_exec_runs_its_command_for_the_type_its_type_option_names(
    tmp_path: Path, line: str, commands: list[str]
) -> None:
    """A type= option ahead of the program keeps pam_exec to the PAM type it names."""
    context = linux_context(tmp_path, {_SSHD_FILE: line + "\n"})

    values = [finding.value for finding in PamExecCommand(context).run()]

    assert values == commands


@pytest.mark.parametrize(
    ("arguments", "commands"),
    [
        pytest.param(
            f"debug quiet_log {_HOOK}",
            [_HOOK, f"quiet_log {_HOOK}"],
            id="before_the_program",
        ),
        pytest.param("quiet quiet_log", ["quiet_log"], id="alone"),
        pytest.param(f"{_HOOK} quiet_log", [f"{_HOOK} quiet_log"], id="after_it"),
    ],
)
def test_quiet_log_is_the_program_of_pam_exec_before_linux_pam_1_5_2(
    tmp_path: Path, arguments: str, commands: list[str]
) -> None:
    """An older pam_exec runs quiet_log as its program, so each reading is a row."""
    context = linux_context(tmp_path, {_SSHD_FILE: f"{_SESSION_EXEC} {arguments}\n"})

    values = [finding.value for finding in PamExecCommand(context).run()]

    assert values == commands


@pytest.mark.parametrize("arguments", [f"[] {_HOOK}", f"quiet [] {_HOOK}"])
def test_empty_program_word_of_pam_exec_runs_nothing(
    tmp_path: Path, arguments: str
) -> None:
    """pam_exec takes an empty first word for its program, and execve runs nothing."""
    context = linux_context(tmp_path, {_SSHD_FILE: f"{_SESSION_EXEC} {arguments}\n"})

    assert PamExecCommand(context).run() == []


@pytest.mark.parametrize(
    ("arguments", "value", "command"),
    [
        pytest.param(
            f"{_HOOK} [x] [] [y]", f"{_HOOK} x  y", f"{_HOOK} x '' y", id="between"
        ),
        pytest.param(f"{_HOOK} [] arg", f"{_HOOK}  arg", f"{_HOOK} '' arg", id="one"),
    ],
)
def test_empty_word_of_a_pam_exec_command_is_passed_on(
    tmp_path: Path, arguments: str, value: str, command: str
) -> None:
    """libpam hands pam_exec an empty pair of brackets as an empty argument."""
    context = linux_context(tmp_path, {_SSHD_FILE: f"{_SESSION_EXEC} {arguments}\n"})

    (finding,) = PamExecCommand(context).run()

    assert (finding.value, finding.command) == (value, command)


def test_module_behind_an_empty_control_is_a_row(tmp_path: Path) -> None:
    """libpam loads the module of a line whose control is an empty pair of brackets."""
    text = f"auth [] {_OPT_DOOR}\nsession [] pam_exec.so {_HOOK}\n"
    context = linux_context(tmp_path, {_SSHD_FILE: text})

    modules = [finding.value for finding in PamModule(context).run()]
    commands = PamExecCommand(context).run()

    assert modules == [_OPT_DOOR, "pam_exec.so"]
    assert [(f.path, f.value) for f in commands] == [(f"{_SSHD_PATH} [session]", _HOOK)]


def test_inclusion_with_an_empty_type_is_read_for_auth(tmp_path: Path) -> None:
    """An inclusion whose type is an empty pair of brackets reads its file for auth."""
    context = linux_context(
        tmp_path,
        {
            _SSHD_FILE: f"[] include {_INCLUDED_PATH}\n",
            _INCLUDED_FILE: _INCLUDED,
        },
    )

    findings = PamModule(context).run()

    assert [(f.path, f.value) for f in findings] == [(_INCLUDED_PATH, _INCLUDED_DOOR)]


def test_pam_exec_program_with_a_blank_in_its_path_is_resolved_whole(
    tmp_path: Path,
) -> None:
    """A bracketed program path that holds a blank is inspected as one file."""
    line = f"{_SESSION_EXEC} [/opt/my hooks/run] now\n"
    context = linux_context(
        tmp_path, {_SSHD_FILE: line, "opt/my hooks/run": "#!/bin/sh\n"}
    )

    (finding,) = PamExecCommand(context).run()
    resolved = context.resolve(finding)

    assert finding.value == "/opt/my hooks/run now"
    assert resolved.sha256 == hashlib.sha256(b"#!/bin/sh\n").hexdigest()
