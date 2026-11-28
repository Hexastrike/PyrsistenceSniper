"""Tests for the Python startup hook check (T1546.018)."""

from __future__ import annotations

import hashlib
import io
import zipfile
from pathlib import Path

import pytest
from pyrsistencesniper.core import ledger
from pyrsistencesniper.core.models import AccessLevel
from pyrsistencesniper.linux.context import LinuxContext, build_context
from pyrsistencesniper.linux.files import MAX_LOOKUP_PARTS
from pyrsistencesniper.plugins.linux.T1546 import python_startup
from pyrsistencesniper.plugins.linux.T1546.python_startup import PythonStartupHook
from pyrsistencesniper.posix.paths import PATH_MAX

from ...posix.conftest import body_line, make_tree
from .conftest import ACCOUNTS, linux_context
from .trees import linked_context

_IMPORT_LINE = "import agent\n"
_BYTE_ORDER_MARK = "\N{BYTE ORDER MARK}"
_FORM_FEED_IN_A_COMMENT = "# note\fimport agent\n"
_SHARED_SITE = "usr/lib/python3/dist-packages"
_SITE_311 = "usr/lib/python3.11/site-packages"
_SITE_312 = "usr/lib/python3.12/site-packages"
_SITE_313 = "usr/lib/python3.13/site-packages"
_SITE_314 = "usr/lib/python3.14/site-packages"
_SITE_27 = "usr/lib64/python2.7/site-packages"
_SITE_34 = "usr/lib/python3.4/site-packages"
_USER_SITE_312 = "home/alice/.local/lib/python3.12/site-packages"
_USER_SITE_314 = "home/alice/.local/lib/python3.14/site-packages"
_USER_SITE_37 = "home/alice/.local/lib/python3.7/site-packages"
_USER_SITE_36 = "home/alice/.local/lib/python3.6/site-packages"
_USER_SITE_27 = "home/alice/.local/lib/python2.7/site-packages"
_FREE_THREADED_SITE = "home/alice/.local/lib/python3.13t/site-packages"
_TAGGED_312 = "usercustomize.cpython-312-x86_64-linux-gnu.so"
_TAGGED_36 = "usercustomize.cpython-36m-x86_64-linux-gnu.so"
_TAGGED_36_DEBUG = "usercustomize.cpython-36dm-x86_64-linux-gnu.so"
_PLATFORM_FORM = "usercustomize.abi3-x86_64-linux-gnu.so"
_DYNLOAD_314 = "usr/lib/python3.14/lib-dynload/_ssl.cpython-314-x86_64-linux-gnu.so"
_MULTIARCH_MODULE = "usercustomize.x86_64-linux-gnu.so"
_BUILDS_314 = ("314-x86_64-linux-gnu", "314d-x86_64-linux-gnu")
_BUILDS_37 = ("37m-x86_64-linux-gnu", "37dm-x86_64-linux-gnu")
_LOCAL_LIBRARY = "usr/local/lib/python3.12"
_ADDED_FOLDER = "opt/added"
_ADDED_ARCHIVE = "opt/agent.zip"
_WITH_PROGRAMS = {"bin/sh": ""}


def _recorded(
    monkeypatch: pytest.MonkeyPatch, context: LinuxContext, method: str
) -> list[str]:
    """Record the path of every call to one method of the tree."""
    paths: list[str] = []
    original = getattr(context.filesystem, method)

    def recording(path: str) -> object:
        """Note the path and answer as the tree does."""
        paths.append(path)
        return original(path)

    monkeypatch.setattr(context.filesystem, method, recording)
    return paths


def _archive(*members: str) -> bytes:
    """Return a zip archive holding an import line under each member name."""
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        for member in members:
            archive.writestr(member, _IMPORT_LINE)
    return buffer.getvalue()


def _directory(
    name: bytes, *, flags: int = 0, extra_size: int = 0, directory_offset: int = 0
) -> bytes:
    """Return a central directory of one entry and its end record, built by hand."""
    entry = python_startup._ARCHIVE_ENTRY.pack(
        python_startup._ARCHIVE_ENTRY_SIGNATURE, flags, len(name), extra_size, 0
    )
    directory = entry + name
    end = python_startup._ARCHIVE_END.pack(
        python_startup._ARCHIVE_END_SIGNATURE, len(directory), directory_offset
    )
    return directory + end


def _context_with_bytes(
    tmp_path: Path, files: dict[str, str], raw_files: dict[str, bytes]
) -> LinuxContext:
    """Build a context over a tree holding text files and files of raw bytes."""
    root = make_tree(tmp_path / "image", {"etc/passwd": ACCOUNTS, **files})
    for relative, content in raw_files.items():
        target = root / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(content)
    return build_context(root, hostname="LAB")


def _ascii_path(length: int) -> str:
    """Return an absolute ASCII path of the given length, made of 200-letter names."""
    name = "a" * 200
    path = "/opt"
    while length - len(path) > len(name) + 1:
        path = f"{path}/{name}"
    return f"{path}/" + "a" * (length - len(path) - 1)


def test_import_lines_of_a_path_file_are_rows(tmp_path: Path) -> None:
    """A .pth line that starts with import is a row; every other line yields nothing."""
    lines = (
        "# extra search paths\n"
        "/opt/vendor/lib\n"
        'import os; os.system("/opt/agent/run")\n'
        'import\tsys; sys.path.insert(0, "/opt/agent")\n'
        "importlib_metadata\n"
    )
    context = linux_context(tmp_path, {f"{_SHARED_SITE}/agent.pth": lines})

    findings = PythonStartupHook(context).run()

    assert [(f.path, f.value) for f in findings] == [
        (
            f"/{_SHARED_SITE}/agent.pth",
            'import os; os.system("/opt/agent/run")',
        ),
        (
            f"/{_SHARED_SITE}/agent.pth",
            'import\tsys; sys.path.insert(0, "/opt/agent")',
        ),
    ]
    assert all(f.command == "" and f.resolve_target == f.path for f in findings)


def test_customize_modules_are_rows_naming_their_file(tmp_path: Path) -> None:
    """sitecustomize.py and usercustomize.py are rows; other modules yield nothing."""
    context = linux_context(
        tmp_path,
        {
            f"{_SHARED_SITE}/sitecustomize.py": _IMPORT_LINE,
            f"{_SHARED_SITE}/usercustomize.py": _IMPORT_LINE,
            f"{_SHARED_SITE}/six.py": _IMPORT_LINE,
            f"{_SHARED_SITE}/requests/__init__.py": _IMPORT_LINE,
        },
    )

    findings = PythonStartupHook(context).run()

    assert [(f.path, f.value, f.resolve_target) for f in findings] == [
        (f"/{_SHARED_SITE}/sitecustomize.py",) * 3,
        (f"/{_SHARED_SITE}/usercustomize.py",) * 3,
    ]
    assert all(f.command == "" for f in findings)


def test_every_package_directory_of_an_installation_is_read(tmp_path: Path) -> None:
    """The library folder and its site-packages and dist-packages are read, as root."""
    context = linux_context(
        tmp_path,
        {
            f"{_SHARED_SITE}/debian.pth": _IMPORT_LINE,
            "usr/lib/python3.12/sitecustomize.py": _IMPORT_LINE,
            f"{_SITE_312}/vendor.pth": _IMPORT_LINE,
            "usr/lib64/python3.9/site-packages/redhat.pth": _IMPORT_LINE,
            f"{_LOCAL_LIBRARY}/dist-packages/local.pth": _IMPORT_LINE,
        },
    )

    findings = PythonStartupHook(context).run()

    assert [f.path for f in findings] == [
        f"/{_SHARED_SITE}/debian.pth",
        "/usr/lib/python3.12/sitecustomize.py",
        f"/{_SITE_312}/vendor.pth",
        "/usr/lib64/python3.9/site-packages/redhat.pth",
        f"/{_LOCAL_LIBRARY}/dist-packages/local.pth",
    ]
    assert all(f.access_gained is AccessLevel.ROOT for f in findings)


def test_startup_code_below_a_home_runs_as_that_account(tmp_path: Path) -> None:
    """An account's own package directory is read, and its code runs as that account."""
    packages = ".local/lib/python3.12/site-packages"
    context = linux_context(
        tmp_path,
        {
            f"root/{packages}/usercustomize.py": _IMPORT_LINE,
            f"home/alice/{packages}/agent.pth": _IMPORT_LINE,
        },
    )

    findings = PythonStartupHook(context).run()

    assert [(f.path, f.access_gained) for f in findings] == [
        (f"/root/{packages}/usercustomize.py", AccessLevel.ROOT),
        (f"/home/alice/{packages}/agent.pth", AccessLevel.USER),
    ]


def test_library_folder_of_an_account_adds_its_site_packages_alone(
    tmp_path: Path,
) -> None:
    """An account's library folder adds its site-packages alone to the search."""
    library = "home/alice/.local/lib/python3.12"
    context = linux_context(
        tmp_path,
        {
            **_WITH_PROGRAMS,
            f"{library}/sitecustomize.py": _IMPORT_LINE,
            f"{library}/lib-dynload/sitecustomize.py": _IMPORT_LINE,
            f"{library}/dist-packages/agent.pth": _IMPORT_LINE,
            f"{library}/site-packages/agent.pth": _IMPORT_LINE,
        },
    )

    paths = [finding.path for finding in PythonStartupHook(context).run()]

    assert paths == [f"/{library}/site-packages/agent.pth"]


def test_file_reached_under_two_paths_is_reported_once(tmp_path: Path) -> None:
    """A file reached again through a linked library folder counts once."""
    context = linked_context(
        tmp_path,
        {f"{_SITE_312}/agent.pth": _IMPORT_LINE},
        {"/usr/lib64/python3.12": "/usr/lib/python3.12"},
    )

    paths = [finding.path for finding in PythonStartupHook(context).run()]

    assert paths == [f"/{_SITE_312}/agent.pth"]


def test_resolution_inspects_the_file_that_holds_the_code(tmp_path: Path) -> None:
    """A row runs no command of its own, so resolution hashes the file it names."""
    context = linux_context(tmp_path, {f"{_SHARED_SITE}/agent.pth": _IMPORT_LINE})

    (finding,) = PythonStartupHook(context).run()
    resolved = context.resolve(finding)

    assert (resolved.exists, resolved.launcher) == (True, "")
    assert resolved.sha256 == hashlib.sha256(_IMPORT_LINE.encode()).hexdigest()


def test_path_file_past_the_size_limit_is_recorded_as_lost(tmp_path: Path) -> None:
    """A .pth file padded past the limit yields no row and is named in the ledger."""
    padded = _IMPORT_LINE + "#" * (1 << 20)
    context = linux_context(tmp_path, {f"{_SHARED_SITE}/agent.pth": padded})

    assert PythonStartupHook(context).run() == []
    (failure,) = ledger.failures()
    assert (failure.check_id, failure.artifact) == (
        "python_startup_hook",
        f"/{_SHARED_SITE}/agent.pth",
    )
    assert "exceeds 1048576 bytes" in failure.error


def test_host_without_python_yields_no_findings(tmp_path: Path) -> None:
    """A host without a Python installation yields no findings."""
    assert PythonStartupHook(linux_context(tmp_path, {})).run() == []


@pytest.mark.parametrize(
    ("site", "values"),
    [
        pytest.param(_SHARED_SITE, ["import agent"], id="folder_of_every_version"),
        pytest.param(_SITE_313, ["import agent"], id="python_3_13"),
        pytest.param(_SITE_312, ["import agent"], id="python_3_12"),
        pytest.param(_SITE_311, [], id="python_3_11"),
        pytest.param(_SITE_27, [], id="python_2_7"),
    ],
)
def test_byte_order_mark_is_skipped_from_python_3_12_4_on(
    tmp_path: Path, site: str, values: list[str]
) -> None:
    """Python 3.12.4 and later skip a byte order mark, which an older one keeps."""
    files = {f"{site}/agent.pth": _BYTE_ORDER_MARK + _IMPORT_LINE}
    context = linux_context(tmp_path, files)

    assert [finding.value for finding in PythonStartupHook(context).run()] == values


@pytest.mark.parametrize(
    ("site", "text", "values"),
    [
        pytest.param(
            _SHARED_SITE,
            _FORM_FEED_IN_A_COMMENT,
            ["import agent"],
            id="form_feed_in_the_folder_of_every_version",
        ),
        pytest.param(
            _SITE_312,
            _FORM_FEED_IN_A_COMMENT,
            ["import agent"],
            id="form_feed_of_python_3_12",
        ),
        pytest.param(
            _SITE_311,
            _FORM_FEED_IN_A_COMMENT,
            [],
            id="form_feed_of_python_3_11",
        ),
        pytest.param(
            _SITE_27,
            _FORM_FEED_IN_A_COMMENT,
            [],
            id="form_feed_of_python_2_7",
        ),
        pytest.param(
            _SITE_311,
            "# note\rimport agent\n",
            ["import agent"],
            id="carriage_return_of_python_3_11",
        ),
    ],
)
def test_line_of_a_path_file_ends_where_its_release_splits_it(
    tmp_path: Path, site: str, text: str, values: list[str]
) -> None:
    """A form feed ends a .pth line from 3.12.4 on; a carriage return always does."""
    context = linux_context(tmp_path, {f"{site}/agent.pth": text})

    assert [finding.value for finding in PythonStartupHook(context).run()] == values


@pytest.mark.parametrize(
    ("site", "values"),
    [
        pytest.param(_SHARED_SITE, ["import agent"], id="folder_of_every_version"),
        pytest.param(_SITE_313, [], id="python_3_13"),
        pytest.param(_SITE_312, ["import agent"], id="python_3_12"),
        pytest.param(_SITE_27, ["import agent"], id="python_2_7"),
    ],
)
def test_path_file_named_with_a_leading_period_is_skipped_from_python_3_13_on(
    tmp_path: Path, site: str, values: list[str]
) -> None:
    """Python 3.13 skips a .pth file named with a leading period; 3.12 may read it."""
    context = linux_context(tmp_path, {f"{site}/.agent.pth": _IMPORT_LINE})

    assert [finding.value for finding in PythonStartupHook(context).run()] == values


def test_package_folder_is_a_row_naming_the_file_python_runs(tmp_path: Path) -> None:
    """A customize module kept as a package folder is a row for its __init__ file."""
    context = linux_context(
        tmp_path, {f"{_USER_SITE_312}/usercustomize/__init__.py": _IMPORT_LINE}
    )

    findings = PythonStartupHook(context).run()

    assert [(f.path, f.value, f.access_gained) for f in findings] == [
        (
            f"/{_USER_SITE_312}/usercustomize/__init__.py",
            f"/{_USER_SITE_312}/usercustomize/__init__.py",
            AccessLevel.USER,
        )
    ]


@pytest.mark.parametrize(
    ("names", "imported"),
    [
        pytest.param(
            ("usercustomize/__init__.py", "usercustomize.py"),
            "usercustomize/__init__.py",
            id="package_before_module_file",
        ),
        pytest.param(
            ("usercustomize/__init__.pyc", "usercustomize.py"),
            "usercustomize/__init__.pyc",
            id="package_of_bytecode_before_module_file",
        ),
        pytest.param(
            ("usercustomize/notes.txt", "usercustomize.py"),
            "usercustomize.py",
            id="module_file_beside_a_plain_folder",
        ),
        pytest.param(
            (_TAGGED_312, "usercustomize.abi3.so"),
            _TAGGED_312,
            id="tagged_extension_first",
        ),
        pytest.param(
            ("usercustomize.abi3.so", _PLATFORM_FORM),
            "usercustomize.abi3.so",
            id="stable_abi_before_its_platform_form",
        ),
        pytest.param(
            (_PLATFORM_FORM, "usercustomize.so"),
            "usercustomize.so",
            id="platform_form_left_out_below_3_13",
        ),
        pytest.param(
            (_PLATFORM_FORM, "usercustomize.py"),
            "usercustomize.py",
            id="platform_form_left_out_before_source",
        ),
        pytest.param(
            ("usercustomize.so", "usercustomize.py"),
            "usercustomize.so",
            id="extension_before_source",
        ),
        pytest.param(
            ("usercustomize.py", "usercustomize.pyc"),
            "usercustomize.py",
            id="source_before_bytecode",
        ),
        pytest.param(
            ("usercustomize.py/notes.txt", "usercustomize.pyc"),
            "usercustomize.pyc",
            id="bytecode_beside_a_folder_named_like_source",
        ),
        pytest.param(("usercustomize.pyc",), "usercustomize.pyc", id="bytecode_alone"),
    ],
)
def test_customize_module_is_the_form_the_import_system_takes_first(
    tmp_path: Path, names: tuple[str, ...], imported: str
) -> None:
    """Of the forms of a module in one folder the row names the one Python imports."""
    files = {f"{_USER_SITE_312}/{name}": _IMPORT_LINE for name in names}
    dynload = "usr/lib/python3.12/lib-dynload/_ssl.cpython-312-x86_64-linux-gnu.so"
    context = linux_context(tmp_path, {**files, dynload: ""})

    paths = [finding.path for finding in PythonStartupHook(context).run()]

    assert paths == [f"/{_USER_SITE_312}/{imported}"]


@pytest.mark.parametrize(
    ("names", "imported"),
    [
        pytest.param(
            ("usercustomizemodule.so", "usercustomize.py"),
            "usercustomizemodule.so",
            id="module_suffix_before_source",
        ),
        pytest.param(
            ("usercustomize.so", "usercustomizemodule.so"),
            "usercustomize.so",
            id="extension_before_module_suffix",
        ),
        pytest.param(
            ("usercustomize.abi3.so", "usercustomize.py"),
            "usercustomize.py",
            id="stable_abi_passed_over",
        ),
        pytest.param(
            (_TAGGED_312, "usercustomize.py"),
            "usercustomize.py",
            id="tagged_extension_passed_over",
        ),
        pytest.param(
            ("usercustomize/__init__.so", "usercustomize.py"),
            "usercustomize.py",
            id="package_of_an_extension_passed_over",
        ),
        pytest.param(
            (
                "usercustomize/__init__.py",
                "usercustomize/__init__.so",
                "usercustomize.py",
            ),
            "usercustomize/__init__.so",
            id="extension_of_a_package_before_its_source",
        ),
        pytest.param(
            (
                "usercustomize/__init__.py",
                "usercustomize/__init__module.so",
                "usercustomize.py",
            ),
            "usercustomize/__init__module.so",
            id="module_suffix_of_a_package_before_its_source",
        ),
        pytest.param(
            (
                "usercustomize/__init__.py/notes.txt",
                "usercustomize/__init__.so",
                "usercustomize.py",
            ),
            "usercustomize/__init__.so",
            id="package_marked_by_a_folder_named_like_its_source",
        ),
        pytest.param(
            (
                "usercustomize/__init__.py",
                "usercustomize/__init__/__init__.py",
                "usercustomize.py",
            ),
            "usercustomize/__init__/__init__.py",
            id="nested_init_package_before_the_init_files",
        ),
        pytest.param(
            ("usercustomize/__init__.py", "usercustomize/__init__/notes.txt"),
            "usercustomize/__init__.py",
            id="nested_init_folder_without_a_landmark_passed_over",
        ),
        pytest.param(
            ("usercustomize/__init__/__init__.py", "usercustomize.py"),
            "usercustomize.py",
            id="nested_init_package_in_a_folder_without_a_landmark",
        ),
        pytest.param(
            (_MULTIARCH_MODULE, "usercustomize.so", "usercustomize.py"),
            _MULTIARCH_MODULE,
            id="multiarch_extension_lib_dynload_shows_first",
        ),
        pytest.param(
            ("usercustomize.aarch64-linux-gnu.so", "usercustomize.py"),
            "usercustomize.py",
            id="multiarch_extension_of_another_platform_passed_over",
        ),
    ],
)
def test_customize_module_of_python_2_is_the_form_it_takes_first(
    tmp_path: Path, names: tuple[str, ...], imported: str
) -> None:
    """Python 2 tries .so, module.so, .py, .pyc and .pyo, a package by __init__.py."""
    files = {f"{_USER_SITE_27}/{name}": _IMPORT_LINE for name in names}
    dynload = "usr/lib/python2.7/lib-dynload/_ssl.x86_64-linux-gnu.so"
    context = linux_context(tmp_path, {**files, dynload: ""})

    paths = [finding.path for finding in PythonStartupHook(context).run()]

    assert paths == [f"/{_USER_SITE_27}/{imported}"]


@pytest.mark.parametrize(
    ("names", "imported"),
    [
        pytest.param(
            ("usercustomize.py", "usercustomize.pyc"),
            ["usercustomize.py", "usercustomize.pyc"],
            id="bytecode_beside_its_source",
        ),
        pytest.param(
            ("usercustomize/__init__.py", "usercustomize/__init__.pyc"),
            ["usercustomize/__init__.py", "usercustomize/__init__.pyc"],
            id="bytecode_beside_the_source_of_a_package",
        ),
        pytest.param(
            ("usercustomize/__init__.py/notes.txt", "usercustomize.py"),
            [],
            id="package_without_an_init_file_ends_the_search",
        ),
        pytest.param(
            (_MULTIARCH_MODULE, "usercustomize.py"),
            [_MULTIARCH_MODULE, "usercustomize.py"],
            id="multiarch_extension_without_lib_dynload_in_doubt",
        ),
        pytest.param(
            ("usercustomize.py", "usercustomize.pyo"),
            ["usercustomize.py", "usercustomize.pyo"],
            id="optimized_bytecode_beside_its_source",
        ),
        pytest.param(
            ("usercustomize/__init__.pyc", "usercustomize.py"),
            ["usercustomize/__init__.pyc", "usercustomize.py"],
            id="package_of_bytecode_in_doubt",
        ),
        pytest.param(
            ("usercustomize/__init__.pyo", "usercustomize/__init__.so"),
            ["usercustomize/__init__.so"],
            id="package_of_optimized_bytecode_in_doubt",
        ),
    ],
)
def test_python_2_rows_name_every_file_it_may_run(
    tmp_path: Path, names: tuple[str, ...], imported: list[str]
) -> None:
    """Python 2 may run the bytecode beside a source, and a package ends its search."""
    files = {f"{_USER_SITE_27}/{name}": _IMPORT_LINE for name in names}
    context = linux_context(tmp_path, files)

    paths = [finding.path for finding in PythonStartupHook(context).run()]

    assert paths == [f"/{_USER_SITE_27}/{name}" for name in imported]


@pytest.mark.parametrize(
    ("site", "names", "imported"),
    [
        pytest.param(
            _SITE_27, ("usercustomize.pyo",), ["usercustomize.pyo"], id="python_2_7"
        ),
        pytest.param(
            _SITE_34, ("usercustomize.pyo",), ["usercustomize.pyo"], id="python_3_4"
        ),
        pytest.param(
            _SITE_34,
            ("usercustomize.pyc", "usercustomize.pyo"),
            ["usercustomize.pyc", "usercustomize.pyo"],
            id="both_bytecodes_of_python_3_4",
        ),
        pytest.param(
            _SHARED_SITE,
            ("usercustomize.pyc", "usercustomize.pyo"),
            ["usercustomize.pyc", "usercustomize.pyo"],
            id="both_bytecodes_of_every_version",
        ),
        pytest.param(_SITE_312, ("usercustomize.pyo",), [], id="python_3_12"),
    ],
)
def test_optimized_bytecode_in_a_folder_is_a_row_for_releases_before_3_5(
    tmp_path: Path, site: str, names: tuple[str, ...], imported: list[str]
) -> None:
    """Python 2 and 3 before 3.5 load a lone .pyo under -O, which 3.5 passes over."""
    files = {f"{site}/{name}": _IMPORT_LINE for name in names}
    context = linux_context(tmp_path, files)

    paths = [finding.path for finding in PythonStartupHook(context).run()]

    assert paths == [f"/{site}/{name}" for name in imported]


def test_folder_two_releases_reach_is_searched_with_the_forms_of_each(
    tmp_path: Path,
) -> None:
    """A site folder 3.12 and 3.4 reach through a link yields the .pyo 3.4 loads."""
    context = linked_context(
        tmp_path,
        {
            f"{_SITE_312}/usercustomize.pyo": _IMPORT_LINE,
            "usr/lib/python3.4/README.txt": "",
        },
        {f"/{_SITE_34}": f"/{_SITE_312}"},
    )

    paths = [finding.path for finding in PythonStartupHook(context).run()]

    assert paths == [f"/{_SITE_34}/usercustomize.pyo"]


def test_folder_two_releases_reach_yields_the_cached_bytecode_of_each(
    tmp_path: Path,
) -> None:
    """A site folder 3.12 and 3.13 reach through a link yields the .pyc 3.13 caches."""
    context = linked_context(
        tmp_path,
        {
            f"{_SITE_312}/usercustomize.py": _IMPORT_LINE,
            f"{_SITE_312}/__pycache__/usercustomize.cpython-313.pyc": _IMPORT_LINE,
        },
        {f"/{_SITE_313}": f"/{_SITE_312}"},
    )

    paths = [finding.path for finding in PythonStartupHook(context).run()]

    assert paths == [
        f"/{_SITE_312}/usercustomize.py",
        f"/{_SITE_313}/__pycache__/usercustomize.cpython-313.pyc",
    ]


@pytest.mark.parametrize(
    ("files", "imported"),
    [
        pytest.param({}, ["usercustomize/__init__.so", "usercustomize.py"], id="open"),
        pytest.param(_WITH_PROGRAMS, ["usercustomize.py"], id="absent"),
        pytest.param(
            {"nowhere/notes.txt": ""}, ["usercustomize.py"], id="absent_from_a_listing"
        ),
    ],
)
def test_python_2_landmark_behind_a_dangling_link_is_in_doubt_where_the_tree_is_open(
    tmp_path: Path, files: dict[str, str], imported: list[str]
) -> None:
    """A landmark link to a file the tree leaves open keeps the module file a row."""
    package = f"/{_USER_SITE_27}/usercustomize"
    context = linked_context(
        tmp_path,
        {
            **files,
            f"{_USER_SITE_27}/usercustomize/__init__.so": "junk",
            f"{_USER_SITE_27}/usercustomize.py": _IMPORT_LINE,
        },
        {f"{package}/__init__.py": "/nowhere/hook.py"},
    )

    paths = [finding.path for finding in PythonStartupHook(context).run()]

    assert paths == [f"/{_USER_SITE_27}/{name}" for name in imported]


@pytest.mark.parametrize(
    ("target", "held"),
    [
        pytest.param("/opt/hook.py", "opt/hook.py", id="file"),
        pytest.param("/opt/hooks", "opt/hooks/notes.txt", id="folder"),
    ],
)
def test_python_2_landmark_linked_to_an_entry_marks_a_package(
    tmp_path: Path, target: str, held: str
) -> None:
    """A landmark link to a file or folder of the tree marks its folder a package."""
    package = f"/{_USER_SITE_27}/usercustomize"
    context = linked_context(
        tmp_path,
        {
            held: "",
            f"{_USER_SITE_27}/usercustomize/__init__.so": "junk",
            f"{_USER_SITE_27}/usercustomize.py": _IMPORT_LINE,
        },
        {f"{package}/__init__.py": target},
    )

    paths = [finding.path for finding in PythonStartupHook(context).run()]

    assert paths == [f"/{_USER_SITE_27}/usercustomize/__init__.so"]


def test_python_2_landmark_of_another_file_type_marks_a_package(tmp_path: Path) -> None:
    """Python 2 takes a folder as a package by an __init__.py of any file type."""
    bodyfile = tmp_path / "body.txt"
    fifo = body_line(f"/{_USER_SITE_27}/usercustomize/__init__.py", "prw-r--r--")
    bodyfile.write_text(f"{fifo}\n", encoding="utf-8", newline="\n")
    context = linux_context(
        tmp_path,
        {
            f"{_USER_SITE_27}/usercustomize/__init__.so": "junk",
            f"{_USER_SITE_27}/usercustomize.py": _IMPORT_LINE,
        },
        metadata_file=bodyfile,
    )

    paths = [finding.path for finding in PythonStartupHook(context).run()]

    assert paths == [f"/{_USER_SITE_27}/usercustomize/__init__.so"]


def test_python_2_landmark_the_tree_holds_as_another_type_marks_a_package(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """An __init__.py the tree holds as a fifo marks a package without a bodyfile."""
    landmark = f"/{_USER_SITE_27}/usercustomize/__init__.py"
    context = linux_context(
        tmp_path,
        {
            landmark[1:]: "",
            f"{_USER_SITE_27}/usercustomize/__init__.so": "junk",
            f"{_USER_SITE_27}/usercustomize.py": _IMPORT_LINE,
        },
    )
    is_file, is_dir = context.filesystem.is_file, context.filesystem.is_dir

    def fifo_is_file(path: str) -> bool | None:
        """Answer as the tree does, the landmark as no regular file."""
        return False if path == landmark else is_file(path)

    def fifo_is_dir(path: str) -> bool | None:
        """Answer as the tree does, the landmark as no directory."""
        return False if path == landmark else is_dir(path)

    monkeypatch.setattr(context.filesystem, "is_file", fifo_is_file)
    monkeypatch.setattr(context.filesystem, "is_dir", fifo_is_dir)

    paths = [finding.path for finding in PythonStartupHook(context).run()]

    assert paths == [f"/{_USER_SITE_27}/usercustomize/__init__.so"]


def test_python_2_init_folder_linked_into_itself_is_cut_short_and_recorded(
    tmp_path: Path,
) -> None:
    """A nested __init__ link into its own package ends at the parts a lookup walks."""
    package = f"/{_USER_SITE_27}/usercustomize"
    context = linked_context(
        tmp_path,
        {f"{_USER_SITE_27}/usercustomize/__init__.py": _IMPORT_LINE},
        {f"{package}/__init__": package},
    )

    findings = PythonStartupHook(context).run()

    assert [finding.value for finding in findings] == [f"{package}/__init__.py"]
    assert {failure.error for failure in ledger.failures()} == {
        python_startup._BEYOND_LOOKUP
    }


@pytest.mark.parametrize(
    "names",
    [
        pytest.param(
            ("usercustomize.cpython-311-x86_64-linux-gnu.so",), id="other_version"
        ),
        pytest.param(
            ("usercustomize.cpython-314-aarch64-linux-gnu.so",), id="other_platform"
        ),
        pytest.param(
            ("usercustomize.abi3-aarch64-linux-gnu.so",), id="stable_abi_of_another"
        ),
        pytest.param(
            ("usercustomize/__init__.cpython-311-x86_64-linux-gnu.so",),
            id="package_of_another_version",
        ),
    ],
)
def test_module_tagged_for_another_interpreter_leaves_the_source_a_row(
    tmp_path: Path, names: tuple[str, ...]
) -> None:
    """Python passes over an extension module tagged for another interpreter."""
    files = {f"{_USER_SITE_314}/{name}": _IMPORT_LINE for name in names}
    files[f"{_USER_SITE_314}/usercustomize.py"] = _IMPORT_LINE
    leftover = "usr/lib/python3.14/lib-dynload/_old.cpython-311-x86_64-linux-gnu.so"
    context = linux_context(tmp_path, {**files, _DYNLOAD_314: "", leftover: ""})

    paths = [finding.path for finding in PythonStartupHook(context).run()]

    assert paths == [f"/{_USER_SITE_314}/usercustomize.py"]


@pytest.mark.parametrize(
    ("folder", "tagged"),
    [
        pytest.param(
            _SHARED_SITE, "sitecustomize.cpython-311-x86_64-linux-gnu.so", id="shared"
        ),
        pytest.param(
            _SITE_314,
            "sitecustomize.cpython-314-aarch64-linux-gnu.so",
            id="interpreter_tag_unknown",
        ),
        pytest.param(
            _SITE_314,
            "sitecustomize.abi3-aarch64-linux-gnu.so",
            id="stable_abi_platform_unknown",
        ),
    ],
)
def test_tagged_module_in_doubt_is_reported_with_the_form_behind_it(
    tmp_path: Path, folder: str, tagged: str
) -> None:
    """A tag the tree names no interpreter for leaves the source file a row as well."""
    context = linux_context(
        tmp_path,
        {
            f"{folder}/{tagged}": _IMPORT_LINE,
            f"{folder}/sitecustomize.py": _IMPORT_LINE,
        },
    )

    paths = [finding.path for finding in PythonStartupHook(context).run()]

    assert paths == [f"/{folder}/{tagged}", f"/{folder}/sitecustomize.py"]


@pytest.mark.parametrize(
    ("folder", "builds", "tag"),
    [
        pytest.param(
            "python3.14",
            _BUILDS_314,
            "314d-x86_64-linux-gnu",
            id="debug_build_beside_the_release_build",
        ),
        pytest.param(
            "python3.14",
            _BUILDS_314,
            "314-x86_64-linux-gnu",
            id="release_build_beside_a_debug_build",
        ),
        pytest.param(
            "python3.7",
            _BUILDS_37,
            "37dm-x86_64-linux-gnu",
            id="debug_build_of_python_3_7",
        ),
        pytest.param(
            "python3.12",
            ("312-x86_64-linux-gnu", "312-i386-linux-gnu"),
            "312-i386-linux-gnu",
            id="build_of_a_second_platform",
        ),
    ],
)
def test_tag_of_one_of_several_builds_leaves_the_source_a_row(
    tmp_path: Path, folder: str, builds: tuple[str, ...], tag: str
) -> None:
    """Where lib-dynload shows several builds of a release, each tag stays in doubt."""
    site = f"home/alice/.local/lib/{folder}/site-packages"
    module = f"usercustomize.cpython-{tag}.so"
    files = {
        f"usr/lib/{folder}/lib-dynload/_ssl.cpython-{build}.so": "" for build in builds
    }
    files[f"{site}/{module}"] = "junk"
    files[f"{site}/usercustomize.py"] = _IMPORT_LINE
    context = linux_context(tmp_path, files)

    paths = [finding.path for finding in PythonStartupHook(context).run()]

    assert paths == [f"/{site}/{module}", f"/{site}/usercustomize.py"]


@pytest.mark.parametrize(
    "stable",
    [
        pytest.param("usercustomize.abi3.so", id="stable_abi"),
        pytest.param(_PLATFORM_FORM, id="stable_abi_of_the_platform"),
    ],
)
@pytest.mark.parametrize(
    "dynload",
    [
        pytest.param(
            {
                "usr/lib/python3.13t/lib-dynload/"
                "_ssl.cpython-313t-x86_64-linux-gnu.so": ""
            },
            id="build_shown",
        ),
        pytest.param({}, id="build_unknown"),
    ],
)
def test_free_threaded_build_passes_over_stable_abi_modules(
    tmp_path: Path, stable: str, dynload: dict[str, str]
) -> None:
    """A free-threaded build loads no stable ABI module, so the source is the row."""
    files = {
        f"{_FREE_THREADED_SITE}/{stable}": "junk",
        f"{_FREE_THREADED_SITE}/usercustomize.py": _IMPORT_LINE,
    }
    context = linux_context(tmp_path, {**files, **dynload})

    paths = [finding.path for finding in PythonStartupHook(context).run()]

    assert paths == [f"/{_FREE_THREADED_SITE}/usercustomize.py"]


@pytest.mark.parametrize(
    "name",
    [
        pytest.param("usercustomize.other.so", id="extension_with_an_unknown_tag"),
        pytest.param("usercustomize.txt", id="other_suffix"),
        pytest.param("usercustomize_old.py", id="longer_module_name"),
        pytest.param("usercustomize/notes.txt", id="folder_holding_no_module"),
        pytest.param(
            "__pycache__/usercustomize.cpython-312.pyc", id="bytecode_in_the_cache"
        ),
    ],
)
def test_file_python_imports_under_no_customize_name_yields_nothing(
    tmp_path: Path, name: str
) -> None:
    """A file the import system passes over for the two module names yields no row."""
    context = linux_context(tmp_path, {f"{_USER_SITE_312}/{name}": _IMPORT_LINE})

    assert PythonStartupHook(context).run() == []


@pytest.mark.parametrize(
    ("site", "cached", "imported"),
    [
        pytest.param(
            _SITE_312,
            ("usercustomize.cpython-312.pyc",),
            ["usercustomize.py", "__pycache__/usercustomize.cpython-312.pyc"],
            id="bytecode_of_the_release",
        ),
        pytest.param(
            _SITE_312,
            (
                "usercustomize.cpython-312.opt-1.pyc",
                "usercustomize.cpython-312.opt-2.pyc",
            ),
            [
                "usercustomize.py",
                "__pycache__/usercustomize.cpython-312.opt-1.pyc",
                "__pycache__/usercustomize.cpython-312.opt-2.pyc",
            ],
            id="optimized_bytecode_of_the_release",
        ),
        pytest.param(
            _SITE_312,
            (
                "usercustomize.cpython-311.pyc",
                "usercustomize.cpython-312t.pyc",
                "usercustomize.cpython-312.opt-3.pyc",
                "sitecustomize.cpython-312.pyc",
            ),
            ["usercustomize.py"],
            id="bytecode_of_another_release_or_module",
        ),
        pytest.param(
            _SITE_312,
            ("usercustomize.cpython-312.pyc/notes.txt",),
            ["usercustomize.py"],
            id="folder_named_as_bytecode",
        ),
        pytest.param(
            _FREE_THREADED_SITE,
            ("usercustomize.cpython-313.pyc", "usercustomize.cpython-313t.pyc"),
            [
                "usercustomize.py",
                "__pycache__/usercustomize.cpython-313.pyc",
                "__pycache__/usercustomize.cpython-313t.pyc",
            ],
            id="free_threaded_build",
        ),
        pytest.param(
            _SHARED_SITE,
            ("usercustomize.cpython-36.pyc", "usercustomize.cpython-314t.pyc"),
            [
                "usercustomize.py",
                "__pycache__/usercustomize.cpython-314t.pyc",
                "__pycache__/usercustomize.cpython-36.pyc",
            ],
            id="any_release_of_a_shared_site",
        ),
        pytest.param(
            _SHARED_SITE,
            ("usercustomize.cpython-34.pyo", "usercustomize.cpython-312.opt-1.pyc"),
            [
                "usercustomize.py",
                "__pycache__/usercustomize.cpython-312.opt-1.pyc",
                "__pycache__/usercustomize.cpython-34.pyo",
            ],
            id="every_optimized_form_of_a_shared_site",
        ),
        pytest.param(
            _SITE_34,
            ("usercustomize.cpython-34.pyo",),
            ["usercustomize.py", "__pycache__/usercustomize.cpython-34.pyo"],
            id="pyo_bytecode_before_3_5",
        ),
        pytest.param(
            _SITE_34,
            ("usercustomize.cpython-34.opt-1.pyc",),
            ["usercustomize.py"],
            id="opt_bytecode_before_3_5_passed_over",
        ),
        pytest.param(
            _SITE_312,
            ("usercustomize.cpython-312.pyo",),
            ["usercustomize.py"],
            id="pyo_bytecode_from_3_5_passed_over",
        ),
    ],
)
def test_cached_bytecode_of_a_source_is_a_row_beside_it(
    tmp_path: Path, site: str, cached: tuple[str, ...], imported: list[str]
) -> None:
    """A release may run the __pycache__ bytecode of a source file in its place."""
    files = {f"{site}/__pycache__/{name}": "junk" for name in cached}
    files[f"{site}/usercustomize.py"] = _IMPORT_LINE
    context = linux_context(tmp_path, files)

    paths = [finding.path for finding in PythonStartupHook(context).run()]

    assert paths == [f"/{site}/{name}" for name in imported]


def test_cached_bytecode_of_a_package_init_is_a_row_beside_it(tmp_path: Path) -> None:
    """A package's __init__.py brings its __pycache__ bytecode as a row."""
    package = f"{_SITE_314}/usercustomize"
    context = linux_context(
        tmp_path,
        {
            f"{package}/__init__.py": _IMPORT_LINE,
            f"{package}/__pycache__/__init__.cpython-314.pyc": "junk",
            f"{package}/__pycache__/usercustomize.cpython-314.pyc": "junk",
        },
    )

    paths = [finding.path for finding in PythonStartupHook(context).run()]

    assert paths == [
        f"/{package}/__init__.py",
        f"/{package}/__pycache__/__init__.cpython-314.pyc",
    ]


def test_cached_bytecode_of_python_2_source_yields_nothing(tmp_path: Path) -> None:
    """Python 2 reads no __pycache__ folder, so its source is the row alone."""
    context = linux_context(
        tmp_path,
        {
            f"{_USER_SITE_27}/usercustomize.py": _IMPORT_LINE,
            f"{_USER_SITE_27}/__pycache__/usercustomize.cpython-312.pyc": "junk",
        },
    )

    paths = [finding.path for finding in PythonStartupHook(context).run()]

    assert paths == [f"/{_USER_SITE_27}/usercustomize.py"]


def test_cached_bytecode_folder_of_another_type_yields_nothing(tmp_path: Path) -> None:
    """A __pycache__ entry the tree holds as a file brings no row beside the source."""
    context = linux_context(
        tmp_path,
        {
            f"{_SITE_312}/usercustomize.py": _IMPORT_LINE,
            f"{_SITE_312}/__pycache__": "junk",
        },
    )

    paths = [finding.path for finding in PythonStartupHook(context).run()]

    assert paths == [f"/{_SITE_312}/usercustomize.py"]


@pytest.mark.parametrize(
    "folder",
    [
        pytest.param("usr/lib/python3.12/lib-dynload", id="extension_folder"),
        pytest.param(
            "usr/lib64/python2.7/lib-dynload", id="extension_folder_of_python_2"
        ),
        pytest.param(
            "usr/lib64/python2.7/plat-linux2", id="platform_folder_of_python_2"
        ),
        pytest.param("usr/lib64/python2.7/lib-tk", id="tk_folder_of_python_2"),
        pytest.param("usr/lib64/python2.7/lib-old", id="old_folder_of_python_2"),
    ],
)
def test_customize_module_in_a_standard_folder_is_a_row(
    tmp_path: Path, folder: str
) -> None:
    """Python searches its lib-dynload folder, and Python 2 three more standard ones."""
    context = linux_context(tmp_path, {f"{folder}/sitecustomize.py": _IMPORT_LINE})

    paths = [finding.path for finding in PythonStartupHook(context).run()]

    assert paths == [f"/{folder}/sitecustomize.py"]


def test_platform_folder_below_a_python_3_library_yields_nothing(
    tmp_path: Path,
) -> None:
    """Python 3 leaves plat-linux2 off its search path, so its module yields no row."""
    context = linux_context(
        tmp_path, {"usr/lib/python3.12/plat-linux2/sitecustomize.py": _IMPORT_LINE}
    )

    assert PythonStartupHook(context).run() == []


@pytest.mark.parametrize(
    ("files", "imported"),
    [
        pytest.param(_WITH_PROGRAMS, [], id="full_image_without_os_py"),
        pytest.param(
            {**_WITH_PROGRAMS, f"{_LOCAL_LIBRARY}/os.py": ""},
            [f"/{_LOCAL_LIBRARY}/sitecustomize.py"],
            id="full_image_with_os_py",
        ),
        pytest.param(
            {**_WITH_PROGRAMS, f"{_LOCAL_LIBRARY}/os.pyc": ""},
            [f"/{_LOCAL_LIBRARY}/sitecustomize.py"],
            id="full_image_with_os_pyc",
        ),
        pytest.param(
            {},
            [f"/{_LOCAL_LIBRARY}/sitecustomize.py"],
            id="collection_without_programs",
        ),
    ],
)
def test_library_folder_is_searched_where_a_landmark_may_mark_a_standard_library(
    tmp_path: Path, files: dict[str, str], imported: list[str]
) -> None:
    """A library folder is on the search path where os.py or os.pyc may mark it."""
    module = {f"{_LOCAL_LIBRARY}/sitecustomize.py": _IMPORT_LINE}
    context = linux_context(tmp_path, {**module, **files})

    paths = [finding.path for finding in PythonStartupHook(context).run()]

    assert paths == imported


def test_customize_module_in_a_folder_a_path_line_adds_is_a_row(tmp_path: Path) -> None:
    """A path line of a .pth file adds a folder Python searches for both modules."""
    context = linux_context(
        tmp_path,
        {
            f"{_USER_SITE_312}/agent.pth": (
                "# /opt/commented\n"
                "agent\n"
                "/opt/absolute\n"
                "../../shared\n"
                "/opt/trailing \t\n"
                "  /opt/indented\n"
            ),
            f"{_USER_SITE_312}/agent/usercustomize.py": _IMPORT_LINE,
            "opt/absolute/sitecustomize.py": _IMPORT_LINE,
            "home/alice/.local/lib/shared/usercustomize.py": _IMPORT_LINE,
            "opt/trailing/usercustomize.py": _IMPORT_LINE,
            "opt/commented/usercustomize.py": _IMPORT_LINE,
            "opt/indented/usercustomize.py": _IMPORT_LINE,
        },
    )

    findings = PythonStartupHook(context).run()

    assert [(f.path, f.access_gained) for f in findings] == [
        (f"/{_USER_SITE_312}/agent/usercustomize.py", AccessLevel.USER),
        ("/opt/absolute/sitecustomize.py", AccessLevel.USER),
        ("/home/alice/.local/lib/shared/usercustomize.py", AccessLevel.USER),
        ("/opt/trailing/usercustomize.py", AccessLevel.USER),
    ]


def test_folder_added_by_several_path_lines_is_searched_once(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Path lines that reach one folder in several ways add it to the search once."""
    spellings = "/opt/agent\n/opt/agent/\n/opt/x/../agent\n/opt/link\n"
    context = linked_context(
        tmp_path,
        {
            f"{_SHARED_SITE}/agent.pth": spellings,
            "opt/agent/sitecustomize.py": _IMPORT_LINE,
        },
        {"/opt/link": "/opt/agent"},
    )
    listed = _recorded(monkeypatch, context, "list_names")

    paths = [finding.path for finding in PythonStartupHook(context).run()]

    assert paths == ["/opt/agent/sitecustomize.py"]
    assert [path for path in listed if path.startswith("/opt")] == ["/opt/agent"]


def test_module_file_linked_into_two_folders_is_reported_once(tmp_path: Path) -> None:
    """One module file two folders hold a link to counts once, under the first path."""
    context = linked_context(
        tmp_path,
        {"opt/shared/hook.py": _IMPORT_LINE},
        {
            f"/{_SHARED_SITE}/sitecustomize.py": "/opt/shared/hook.py",
            f"/{_SITE_312}/sitecustomize.py": "/opt/shared/hook.py",
        },
    )

    findings = PythonStartupHook(context).run()

    assert [(f.path, f.value) for f in findings] == [
        (f"/{_SHARED_SITE}/sitecustomize.py", "/opt/shared/hook.py")
    ]


def test_path_file_outside_a_site_folder_is_left_unread(tmp_path: Path) -> None:
    """Python reads .pth files in its site folders alone, the added ones excluded."""
    context = linux_context(
        tmp_path,
        {
            "usr/lib/python3.12/library.pth": _IMPORT_LINE,
            f"{_SHARED_SITE}/agent.pth": "/opt/agent\n",
            "opt/agent/inner.pth": _IMPORT_LINE,
            "opt/agent/sitecustomize.py": _IMPORT_LINE,
        },
    )

    paths = [finding.path for finding in PythonStartupHook(context).run()]

    assert paths == ["/opt/agent/sitecustomize.py"]


def test_folder_named_like_a_path_file_yields_nothing(tmp_path: Path) -> None:
    """A folder whose name ends in .pth holds no lines for Python to read."""
    context = linux_context(
        tmp_path, {f"{_SHARED_SITE}/vendor.pth/notes.txt": _IMPORT_LINE}
    )

    assert PythonStartupHook(context).run() == []


def test_module_reached_under_two_paths_is_reported_once(tmp_path: Path) -> None:
    """A customize module reached again through a linked library folder counts once."""
    context = linked_context(
        tmp_path,
        {
            "usr/lib/python3.12/os.py": "",
            "usr/lib/python3.12/sitecustomize.py": _IMPORT_LINE,
        },
        {"/usr/lib64/python3.12": "/usr/lib/python3.12"},
    )

    paths = [finding.path for finding in PythonStartupHook(context).run()]

    assert paths == ["/usr/lib/python3.12/sitecustomize.py"]


def test_added_folders_past_the_cap_are_recorded_as_lost(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The folders one .pth file adds are capped, and the cut is recorded."""
    monkeypatch.setattr(python_startup, "_MAX_FOLDERS_PER_PATH_FILE", 2)
    files = {f"opt/{name}/sitecustomize.py": _IMPORT_LINE for name in "abc"}
    files[f"{_SHARED_SITE}/agent.pth"] = "/opt/a\n/opt/b\n/opt/c\n"
    context = linux_context(tmp_path, files)

    paths = [finding.path for finding in PythonStartupHook(context).run()]

    assert paths == ["/opt/a/sitecustomize.py", "/opt/b/sitecustomize.py"]
    (failure,) = ledger.failures()
    assert (failure.check_id, failure.artifact) == (
        "python_startup_hook",
        f"/{_SHARED_SITE}/agent.pth",
    )
    assert "left unread" in failure.error


def test_spellings_of_one_folder_count_once_under_the_cap(tmp_path: Path) -> None:
    """site.py adds a folder once by its normalized path, whatever its spelling."""
    lines = (
        "".join(
            f"/opt/x{n}/../agent\n"
            for n in range(python_startup._MAX_FOLDERS_PER_PATH_FILE + 1)
        )
        + "/opt/second\n"
    )
    context = linux_context(
        tmp_path,
        {
            f"{_SHARED_SITE}/agent.pth": lines,
            "opt/agent/sitecustomize.py": _IMPORT_LINE,
            "opt/second/usercustomize.py": _IMPORT_LINE,
        },
    )

    paths = [finding.path for finding in PythonStartupHook(context).run()]

    assert paths == ["/opt/agent/sitecustomize.py", "/opt/second/usercustomize.py"]
    assert ledger.failures() == ()


def test_added_folder_past_the_parts_a_lookup_walks_is_recorded_as_lost(
    tmp_path: Path,
) -> None:
    """A folder deeper than a lookup walks is left unread, and the cut is recorded."""
    deep = "opt/" + "d/" * MAX_LOOKUP_PARTS + "b"
    context = linux_context(
        tmp_path,
        {
            f"{_SHARED_SITE}/agent.pth": f"/opt/a\n/{deep}\n/opt/c\n",
            **{f"opt/{name}/sitecustomize.py": _IMPORT_LINE for name in "ac"},
            f"{deep}/sitecustomize.py": _IMPORT_LINE,
        },
    )

    paths = [finding.path for finding in PythonStartupHook(context).run()]

    assert paths == ["/opt/a/sitecustomize.py", "/opt/c/sitecustomize.py"]
    (failure,) = ledger.failures()
    assert (failure.artifact, failure.error) == (
        f"/{_SHARED_SITE}/agent.pth",
        f"a folder named by a path line has more than {MAX_LOOKUP_PARTS} parts to "
        "look up, and it was left unread",
    )


def test_path_line_longer_than_the_kernel_takes_is_looked_up_nowhere(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A path line past the length limit of a path names nothing in any tree."""
    long_path = _ascii_path(PATH_MAX)
    context = linux_context(
        tmp_path,
        {
            f"{_SHARED_SITE}/agent.pth": f"{long_path}\n/opt/agent\n",
            "opt/agent/sitecustomize.py": _IMPORT_LINE,
        },
    )
    listed = _recorded(monkeypatch, context, "list_names")

    paths = [finding.path for finding in PythonStartupHook(context).run()]

    assert paths == ["/opt/agent/sitecustomize.py"]
    assert long_path not in listed


@pytest.mark.parametrize(
    ("folder", "looked_up"),
    [
        pytest.param(_ascii_path(PATH_MAX - 1), True, id="4095_bytes"),
        pytest.param(_ascii_path(PATH_MAX), False, id="4096_bytes"),
        pytest.param(
            "/opt/" + "/".join(["é" * 100] * 21),
            False,
            id="2125_characters_in_4225_bytes",
        ),
    ],
)
def test_path_line_counts_against_the_kernel_limit_by_its_bytes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, folder: str, looked_up: bool
) -> None:
    """The kernel takes a path of up to 4095 bytes, and é takes two of them."""
    context = linked_context(
        tmp_path,
        {f"{_SHARED_SITE}/agent.pth": f"{folder}\n"},
        {f"{folder}/sitecustomize.py": "/opt/hook.py"},
    )
    listed = _recorded(monkeypatch, context, "list_names")

    PythonStartupHook(context).run()

    assert (folder in listed) is looked_up


@pytest.mark.parametrize(
    ("standard", "names", "imported"),
    [
        pytest.param(
            "usr/lib64/python3.6/lib-dynload/_ssl.cpython-36m-x86_64-linux-gnu.so",
            (_TAGGED_36, "usercustomize.py"),
            [_TAGGED_36],
            id="tag_of_the_interpreter_before_source",
        ),
        pytest.param(
            "",
            (_TAGGED_36, "usercustomize.py"),
            [_TAGGED_36, "usercustomize.py"],
            id="tag_in_doubt_without_the_standard_library",
        ),
        pytest.param(
            "usr/lib64/python3.6/lib-dynload/_ssl.cpython-36dm-x86_64-linux-gnu.so",
            (_TAGGED_36_DEBUG, "usercustomize.py"),
            [_TAGGED_36_DEBUG],
            id="tag_of_a_debug_build",
        ),
    ],
)
def test_module_tagged_with_the_abi_flags_of_its_interpreter_is_a_row(
    tmp_path: Path, standard: str, names: tuple[str, ...], imported: list[str]
) -> None:
    """The tag of Python 3.6 carries the flag m, and the folder name leaves it out."""
    files = {f"{_USER_SITE_36}/{name}": _IMPORT_LINE for name in names}
    context = linux_context(tmp_path, {**files, **({standard: ""} if standard else {})})

    paths = [finding.path for finding in PythonStartupHook(context).run()]

    assert paths == [f"/{_USER_SITE_36}/{name}" for name in imported]


def test_platform_form_of_python_3_13_on_is_reported_in_doubt(tmp_path: Path) -> None:
    """Debian and Ubuntu build a Python from 3.13 on that loads the platform form."""
    names = (_PLATFORM_FORM, "usercustomize.so")
    files = {f"{_USER_SITE_314}/{name}": "x" for name in names}
    context = linux_context(tmp_path, {**files, _DYNLOAD_314: ""})

    paths = [finding.path for finding in PythonStartupHook(context).run()]

    assert paths == [
        f"/{_USER_SITE_314}/{_PLATFORM_FORM}",
        f"/{_USER_SITE_314}/usercustomize.so",
    ]


def test_platform_form_of_a_version_below_3_13_is_passed_over(tmp_path: Path) -> None:
    """Python 3.12 passes over the platform form, also where its tag is unknown."""
    files = {
        f"{_USER_SITE_312}/{name}": "x" for name in (_PLATFORM_FORM, "usercustomize.py")
    }
    context = linux_context(tmp_path, files)

    paths = [finding.path for finding in PythonStartupHook(context).run()]

    assert paths == [f"/{_USER_SITE_312}/usercustomize.py"]


def test_path_lines_of_one_account_leave_another_its_folders(tmp_path: Path) -> None:
    """The path lines of one account take nothing from what another account adds."""
    context = linux_context(
        tmp_path,
        {
            "etc/passwd": ACCOUNTS + "bob:x:1001:1001:Bob:/home/bob:/bin/bash\n",
            f"{_USER_SITE_312}/a.pth": "".join(
                f"/nowhere/{n}\n"
                for n in range(python_startup._MAX_FOLDERS_PER_PATH_FILE)
            ),
            "home/bob/.local/lib/python3.12/site-packages/b.pth": "/home/bob/agent\n",
            "home/bob/agent/usercustomize.py": _IMPORT_LINE,
        },
    )

    paths = [finding.path for finding in PythonStartupHook(context).run()]

    assert paths == ["/home/bob/agent/usercustomize.py"]
    assert ledger.failures() == ()


def test_path_line_through_a_link_into_itself_is_cut_short_and_recorded(
    tmp_path: Path,
) -> None:
    """A lookup walks a bounded number of parts, so a link into itself ends it soon."""
    context = linked_context(
        tmp_path,
        {
            f"{_SHARED_SITE}/agent.pth": "/opt/l\n/opt/agent\n",
            "opt/agent/sitecustomize.py": _IMPORT_LINE,
        },
        {"/opt/l": "/opt/" + "l/" * MAX_LOOKUP_PARTS + "x"},
    )

    paths = [finding.path for finding in PythonStartupHook(context).run()]

    assert paths == ["/opt/agent/sitecustomize.py"]
    (failure,) = ledger.failures()
    assert (failure.artifact, failure.error) == (
        f"/{_SHARED_SITE}/agent.pth",
        f"a folder named by a path line has more than {MAX_LOOKUP_PARTS} parts to "
        "look up, and it was left unread",
    )


@pytest.mark.parametrize(
    ("files", "link", "imported"),
    [
        pytest.param(
            {"usr/lib/python3/keep.py": ""}, f"/{_SHARED_SITE}", [], id="site_folder"
        ),
        pytest.param(
            {f"{_SHARED_SITE}/usercustomize.py": _IMPORT_LINE},
            f"/{_SHARED_SITE}/agent.pth",
            [f"/{_SHARED_SITE}/usercustomize.py"],
            id="path_file",
        ),
        pytest.param(
            {f"{_SHARED_SITE}/usercustomize.py": _IMPORT_LINE},
            f"/{_SHARED_SITE}/sitecustomize.py",
            [f"/{_SHARED_SITE}/usercustomize.py"],
            id="module_file",
        ),
        pytest.param(
            {f"{_SHARED_SITE}/sitecustomize.py": _IMPORT_LINE},
            f"/{_SHARED_SITE}/sitecustomize",
            [f"/{_SHARED_SITE}/sitecustomize.py"],
            id="package_folder",
        ),
        pytest.param(
            {
                "usr/lib/python3.12/os.py": "",
                f"{_SITE_312}/{_TAGGED_312}": "x",
            },
            "/usr/lib/python3.12/lib-dynload",
            [f"/{_SITE_312}/{_TAGGED_312}"],
            id="standard_library",
        ),
    ],
)
def test_link_into_itself_where_python_looks_is_cut_short_and_recorded(
    tmp_path: Path, files: dict[str, str], link: str, imported: list[str]
) -> None:
    """A place a link into itself takes is left unread, and the cut is recorded."""
    context = linked_context(tmp_path, files, {link: link})

    paths = [finding.path for finding in PythonStartupHook(context).run()]

    assert paths == imported
    (failure,) = ledger.failures()
    assert (failure.artifact, failure.error) == (link, python_startup._BEYOND_LOOKUP)


@pytest.mark.parametrize(
    ("builds", "imported"),
    [
        pytest.param(
            _BUILDS_37,
            ["usercustomize.abi3.so", "usercustomize.py"],
            id="debug_build_shown",
        ),
        pytest.param(
            _BUILDS_37[:1], ["usercustomize.abi3.so"], id="release_build_alone"
        ),
    ],
)
def test_stable_abi_beside_a_debug_build_before_3_8_is_in_doubt(
    tmp_path: Path, builds: tuple[str, ...], imported: list[str]
) -> None:
    """A debug build before 3.8 passes over .abi3.so, so the source is a row as well."""
    files = {
        f"usr/lib/python3.7/lib-dynload/_ssl.cpython-{build}.so": "" for build in builds
    }
    files[f"{_USER_SITE_37}/usercustomize.abi3.so"] = "junk"
    files[f"{_USER_SITE_37}/usercustomize.py"] = _IMPORT_LINE
    context = linux_context(tmp_path, files)

    paths = [finding.path for finding in PythonStartupHook(context).run()]

    assert paths == [f"/{_USER_SITE_37}/{name}" for name in imported]


@pytest.mark.parametrize(
    ("site", "folders"),
    [
        pytest.param(
            _SITE_312,
            ["/opt/agent", f"/{_SITE_312}/{_BYTE_ORDER_MARK}/opt/agent"],
            id="python_3_12",
        ),
        pytest.param(
            _SHARED_SITE,
            ["/opt/agent", f"/{_SHARED_SITE}/{_BYTE_ORDER_MARK}/opt/agent"],
            id="folder_of_every_version",
        ),
        pytest.param(_SITE_313, ["/opt/agent"], id="python_3_13"),
        pytest.param(
            _SITE_311, [f"/{_SITE_311}/{_BYTE_ORDER_MARK}/opt/agent"], id="python_3_11"
        ),
    ],
)
def test_path_line_after_a_byte_order_mark_adds_the_folder_of_each_reading(
    tmp_path: Path, site: str, folders: list[str]
) -> None:
    """Python skips the mark from 3.12.4 on, and an older one keeps it in the path."""
    context = linux_context(
        tmp_path,
        {
            f"{site}/agent.pth": f"{_BYTE_ORDER_MARK}/opt/agent\n",
            "opt/agent/sitecustomize.py": _IMPORT_LINE,
            f"{site}/{_BYTE_ORDER_MARK}/opt/agent/sitecustomize.py": _IMPORT_LINE,
        },
    )

    paths = [finding.path for finding in PythonStartupHook(context).run()]

    assert paths == [f"{folder}/sitecustomize.py" for folder in folders]


@pytest.mark.parametrize(
    "site",
    [
        pytest.param(_SITE_312, id="python_3_12"),
        pytest.param(_SHARED_SITE, id="folder_of_every_version"),
    ],
)
def test_path_line_holding_a_line_separator_adds_the_whole_line_as_well(
    tmp_path: Path, site: str
) -> None:
    """A release before 3.12.4 ends a .pth line at a newline, past a U+2028 in it."""
    folder = "opt/a\N{LINE SEPARATOR}b"
    context = linux_context(
        tmp_path,
        {
            f"{site}/agent.pth": f"/{folder}\n",
            f"{folder}/sitecustomize.py": _IMPORT_LINE,
        },
    )

    paths = [finding.path for finding in PythonStartupHook(context).run()]

    assert paths == [f"/{folder}/sitecustomize.py"]


@pytest.mark.parametrize(
    ("names", "imported"),
    [
        pytest.param(
            ("usercustomizemodule.so", "usercustomize.py"),
            ["usercustomizemodule.so"],
            id="module_suffix_before_source",
        ),
        pytest.param(
            ("usercustomize.abi3.so", "usercustomize.py"),
            ["usercustomize.py"],
            id="stable_abi_passed_over",
        ),
    ],
)
def test_folder_a_python_2_path_file_adds_is_searched_with_python_2_forms(
    tmp_path: Path, names: tuple[str, ...], imported: list[str]
) -> None:
    """A folder a Python 2 .pth file adds is searched with the forms Python 2 tries."""
    files = {f"{_ADDED_FOLDER}/{name}": "junk" for name in names}
    files[f"{_USER_SITE_27}/agent.pth"] = f"/{_ADDED_FOLDER}\n"
    context = linux_context(tmp_path, files)

    paths = [finding.path for finding in PythonStartupHook(context).run()]

    assert paths == [f"/{_ADDED_FOLDER}/{name}" for name in imported]


def test_folder_added_by_python_2_and_3_path_files_is_searched_with_both_forms(
    tmp_path: Path,
) -> None:
    """A folder that .pth files of Python 2 and 3 add yields what each one imports."""
    context = linux_context(
        tmp_path,
        {
            f"{_USER_SITE_27}/agent.pth": f"/{_ADDED_FOLDER}\n",
            f"{_USER_SITE_312}/agent.pth": f"/{_ADDED_FOLDER}\n",
            f"{_ADDED_FOLDER}/usercustomizemodule.so": "junk",
            f"{_ADDED_FOLDER}/usercustomize.py": _IMPORT_LINE,
        },
    )

    paths = [finding.path for finding in PythonStartupHook(context).run()]

    assert paths == [
        f"/{_ADDED_FOLDER}/usercustomizemodule.so",
        f"/{_ADDED_FOLDER}/usercustomize.py",
    ]


def test_path_line_names_a_folder_by_its_raw_bytes(tmp_path: Path) -> None:
    """A byte outside UTF-8 in a path line names the folder spelled by that byte."""
    folder = "/opt/raw\udcff"
    root = make_tree(tmp_path / "image", {"etc/passwd": ACCOUNTS})
    path_file = root / _SITE_27 / "agent.pth"
    path_file.parent.mkdir(parents=True)
    path_file.write_bytes(b"import agent\xff\n/opt/raw\xff\n")
    lines = [
        body_line("/opt", "drwxr-xr-x"),
        body_line(folder, "drwxr-xr-x"),
        body_line(f"{folder}/usercustomize.py"),
    ]
    body = tmp_path / "body.txt"
    body.write_bytes(
        "".join(f"{line}\n" for line in lines).encode("utf-8", "surrogateescape")
    )
    context = build_context(root, hostname="LAB", metadata_file=body)

    findings = PythonStartupHook(context).run()

    assert [(f.path, f.value) for f in findings] == [
        (f"/{_SITE_27}/agent.pth", "import agent\\xff"),
        (f"{folder}/usercustomize.py", f"{folder}/usercustomize.py"),
    ]


@pytest.mark.parametrize(
    ("library", "archive"),
    [
        pytest.param("usr/lib/python3.12", "usr/lib/python312.zip", id="python_3_12"),
        pytest.param("usr/lib64/python2.7", "usr/lib64/python27.zip", id="python_2_7"),
        pytest.param(
            "usr/lib/python3.13t", "usr/lib/python313t.zip", id="free_threaded"
        ),
    ],
)
def test_archive_beside_a_standard_library_is_searched(
    tmp_path: Path, library: str, archive: str
) -> None:
    """The zip archive a release names beside its standard library is searched."""
    context = _context_with_bytes(
        tmp_path,
        {**_WITH_PROGRAMS, f"{library}/os.py": ""},
        {archive: _archive("sitecustomize.py")},
    )

    findings = PythonStartupHook(context).run()

    assert [(f.path, f.value, f.resolve_target) for f in findings] == [
        (f"/{archive}", f"/{archive}/sitecustomize.py", f"/{archive}")
    ]


@pytest.mark.parametrize(
    ("members", "imported"),
    [
        pytest.param(("usercustomize.py",), ["usercustomize.py"], id="source"),
        pytest.param(
            ("usercustomize/__init__.py", "usercustomize.py"),
            ["usercustomize/__init__.py"],
            id="package_before_module",
        ),
        pytest.param(
            ("usercustomize/__init__.pyc", "usercustomize/__init__.py"),
            ["usercustomize/__init__.pyc", "usercustomize/__init__.py"],
            id="bytecode_of_a_package_in_doubt",
        ),
        pytest.param(
            ("usercustomize.pyc", "usercustomize.py"),
            ["usercustomize.pyc", "usercustomize.py"],
            id="bytecode_in_doubt",
        ),
        pytest.param(
            ("usercustomize.pyc",), ["usercustomize.pyc"], id="bytecode_alone"
        ),
        pytest.param(
            ("usercustomize.so", "lib/usercustomize.py"), [], id="form_zipimport_skips"
        ),
    ],
)
def test_archive_a_path_line_names_yields_the_members_zipimport_takes(
    tmp_path: Path, members: tuple[str, ...], imported: list[str]
) -> None:
    """zipimport tries a package before a module, bytecode first, past stale ones."""
    context = _context_with_bytes(
        tmp_path,
        {f"{_SHARED_SITE}/agent.pth": f"/{_ADDED_ARCHIVE}\n"},
        {_ADDED_ARCHIVE: _archive(*members)},
    )

    findings = PythonStartupHook(context).run()

    assert [(f.path, f.value) for f in findings] == [
        (f"/{_ADDED_ARCHIVE}", f"/{_ADDED_ARCHIVE}/{member}") for member in imported
    ]


@pytest.mark.parametrize(
    ("site", "members", "imported"),
    [
        pytest.param(
            _SITE_27, ("usercustomize.pyo",), ["usercustomize.pyo"], id="python_2"
        ),
        pytest.param(
            _SITE_27,
            ("usercustomize/__init__.pyo",),
            ["usercustomize/__init__.pyo"],
            id="package_of_python_2",
        ),
        pytest.param(
            _SITE_27,
            ("usercustomize.pyo", "usercustomize.pyc", "usercustomize.py"),
            ["usercustomize.pyc", "usercustomize.pyo", "usercustomize.py"],
            id="both_bytecodes_of_python_2_in_doubt",
        ),
        pytest.param(
            _SITE_34,
            ("usercustomize.pyo",),
            ["usercustomize.pyo"],
            id="python_3_before_3_5",
        ),
        pytest.param(
            _SHARED_SITE,
            ("usercustomize.pyo",),
            ["usercustomize.pyo"],
            id="shared_site_of_any_python_3",
        ),
        pytest.param(_SITE_312, ("usercustomize.pyo",), [], id="python_3_12"),
    ],
)
def test_archive_yields_the_optimized_bytecode_releases_before_3_5_take(
    tmp_path: Path, site: str, members: tuple[str, ...], imported: list[str]
) -> None:
    """zipimport of Python 2 and of 3 before 3.5 also tries .pyo after .pyc."""
    context = _context_with_bytes(
        tmp_path,
        {f"{site}/agent.pth": f"/{_ADDED_ARCHIVE}\n"},
        {_ADDED_ARCHIVE: _archive(*members)},
    )

    findings = PythonStartupHook(context).run()

    assert [f.value for f in findings] == [
        f"/{_ADDED_ARCHIVE}/{member}" for member in imported
    ]


def test_archive_named_by_python_2_and_3_yields_each_member_once(
    tmp_path: Path,
) -> None:
    """An archive both releases search yields the .pyo of Python 2 and one source."""
    context = _context_with_bytes(
        tmp_path,
        {
            f"{_SITE_312}/agent.pth": f"/{_ADDED_ARCHIVE}\n",
            f"{_SITE_27}/agent.pth": f"/{_ADDED_ARCHIVE}\n",
        },
        {_ADDED_ARCHIVE: _archive("usercustomize.pyo", "usercustomize.py")},
    )

    findings = PythonStartupHook(context).run()

    assert [f.value for f in findings] == [
        f"/{_ADDED_ARCHIVE}/usercustomize.py",
        f"/{_ADDED_ARCHIVE}/usercustomize.pyo",
    ]


@pytest.mark.parametrize(
    "other_site",
    [
        pytest.param(_SHARED_SITE, id="searched_with_and_without_pyo"),
        pytest.param(_SITE_311, id="searched_once"),
    ],
)
def test_archive_named_twice_yields_its_module_once(
    tmp_path: Path, other_site: str
) -> None:
    """An archive two .pth files name yields its module once."""
    context = _context_with_bytes(
        tmp_path,
        {
            f"{other_site}/agent.pth": f"/{_ADDED_ARCHIVE}\n",
            f"{_SITE_312}/agent.pth": f"/{_ADDED_ARCHIVE}\n",
        },
        {_ADDED_ARCHIVE: _archive("usercustomize.py")},
    )

    paths = [finding.path for finding in PythonStartupHook(context).run()]

    assert paths == [f"/{_ADDED_ARCHIVE}"]


def test_archive_past_the_size_limit_is_recorded_as_lost(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """An archive past the size limit yields no row and is named in the ledger."""
    content = _archive("usercustomize.py")
    monkeypatch.setattr(python_startup, "_MAX_ARCHIVE_BYTES", len(content) - 1)
    context = _context_with_bytes(
        tmp_path,
        {f"{_SHARED_SITE}/agent.pth": f"/{_ADDED_ARCHIVE}\n"},
        {_ADDED_ARCHIVE: content},
    )

    assert PythonStartupHook(context).run() == []
    (failure,) = ledger.failures()
    assert failure.artifact == f"/{_ADDED_ARCHIVE}"
    assert f"exceeds {len(content) - 1} bytes" in failure.error


@pytest.mark.parametrize(
    ("content", "members"),
    [
        pytest.param(b"import agent\n", set(), id="no_end_record"),
        pytest.param(
            python_startup._ARCHIVE_END_SIGNATURE + b"\0" * 4,
            set(),
            id="end_record_cut_short",
        ),
        pytest.param(
            b"#!/bin/sh\n" + _archive("usercustomize.py"),
            {"usercustomize.py"},
            id="bytes_before_the_archive",
        ),
        pytest.param(
            _directory(b"usercustomize.py", directory_offset=1),
            set(),
            id="directory_before_its_offset",
        ),
        pytest.param(
            _directory(b"usercustomize.py", extra_size=1000),
            set(),
            id="entry_past_the_end",
        ),
        pytest.param(
            python_startup._ARCHIVE_ENTRY_SIGNATURE
            + python_startup._ARCHIVE_END.pack(
                python_startup._ARCHIVE_END_SIGNATURE, 4, 0
            ),
            set(),
            id="entry_cut_short",
        ),
        pytest.param(
            _directory(b"\xff.py", flags=python_startup._UTF8_NAME_FLAG),
            set(),
            id="name_flagged_utf8_outside_it",
        ),
        pytest.param(
            _directory(b"\x82.py"),
            {"\N{LATIN SMALL LETTER E WITH ACUTE}.py"},
            id="name_in_code_page_437",
        ),
    ],
)
def test_archive_members_are_read_as_zipimport_reads_them(
    content: bytes, members: set[str]
) -> None:
    """An archive zipimport refuses holds no member; a legacy name is code page 437."""
    assert python_startup._archive_members(content) == members
