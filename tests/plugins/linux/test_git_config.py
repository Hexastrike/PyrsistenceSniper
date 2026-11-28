"""Tests for the git configuration command check (T1546)."""

from __future__ import annotations

import hashlib
import tracemalloc
from pathlib import Path

import pytest
from pyrsistencesniper.core import ledger
from pyrsistencesniper.core.models import AccessLevel, Finding
from pyrsistencesniper.linux.context import LinuxContext
from pyrsistencesniper.plugins.linux.T1546 import git_config
from pyrsistencesniper.plugins.linux.T1546.git_config import GitConfigCommand

from .conftest import ACCOUNTS, linux_context
from .trees import linked_context

_HOOK = "#!/bin/sh\n"
_TWO_USERS = (
    "root:x:0:0:root:/root:/bin/bash\n"
    "alice:x:1000:1000:Alice:/home/alice:/bin/bash\n"
    "bob:x:1001:1001:Bob:/home/bob:/bin/bash\n"
)
_MAX_CONFIG_BYTES = 1 << 20
_MAX_INCLUDE_DEPTH = 10
_LABEL_CHARS = 255
_FILTER_SUBSECTION_CHARS_SHOWN = _LABEL_CHARS - len("filter.")
_CONTINUED_LINES = 349_000
_LONG_HEADER_CHARS = 200_000
_SETTINGS_BELOW_LONG_HEADER = 10_000
_OPEN_SUBSECTION_CHARS = 1_000_000
_OPEN_SUBSECTION_MEMORY_BYTES = 64 << 20
_ESCAPED_QUOTES = 500_000
_MEMORY_LIMIT_BYTES = 16 << 20
_PATH_MAX = 4096
_DISTINCT_INCLUDE_PATHS = 3000
_PARENT_STEPS = 40
_FOLDER_AND_BACK_PAIRS = 20
_INCLUDE_IF_LINES = 200
_INCLUDE_LINE_PAIRS = 15_000
_LINES_TAKING_TURNS = 2 * _INCLUDE_LINE_PAIRS
_RESOLUTIONS_OF_TWO_WALKS = 2 * _LINES_TAKING_TURNS
_LINKS_ABOVE_THE_SHARED_FILE = 8
_MANY_FOLDERS = 500
_MANY_ACCOUNTS = 50
_HOME_INCLUDE_LINES = 10_000
_ACCOUNTS_READING_THE_SYSTEM_FILE = 10
_CHAINS = 3
_LINKS_PER_CHAIN = 3
_FILES_IN_CHAINS_AND_EVIL = _CHAINS * _LINKS_PER_CHAIN + 1


def _pager(command: str) -> str:
    """Return a git configuration that sets one command as the pager."""
    return f"[core]\n    pager = {command}\n"


def _hooks_path(folder: str) -> str:
    """Return a git configuration that takes its hooks from one folder."""
    return f"[core]\n    hooksPath = {folder}\n"


def _chain(length: int) -> dict[str, str]:
    """Return files /opt/n1 onward, each including the next, the last a pager."""
    files = {
        f"opt/n{link}": f"[include]\n    path = /opt/n{link + 1}\n"
        for link in range(1, length)
    }
    files[f"opt/n{length}"] = _pager("/opt/agent/pager")
    return files


def _taking_turns() -> dict[str, str]:
    """Return a file of include lines naming two files in turn, and the two files."""
    return {
        "opt/x": "[include]\n" + "    path = y\n    path = v\n" * _INCLUDE_LINE_PAIRS,
        "opt/y": _pager("/opt/agent/pager"),
        "opt/v": "[core]\n    editor = /opt/agent/editor\n",
    }


def _folder_files() -> dict[str, str]:
    """Return files that each set a hook folder, and two files that include them all."""
    files = {f"opt/w/{n}": _hooks_path(f"/h/{n}") for n in range(_MANY_FOLDERS)}
    conditional = '[includeIf "gitdir:/w/"]\n' + "".join(
        f"    path = /opt/w/{n}\n" for n in range(_MANY_FOLDERS)
    )
    files["opt/plain"] = conditional
    files["opt/replacing"] = _hooks_path("/z") + conditional
    return files


def _named_over_and_over(path: str) -> str:
    """Return an include section that names one file under two spellings in turn."""
    return "[include]\n" + f"path={path}\npath=/{path}\n" * _INCLUDE_LINE_PAIRS


def _recorded_fold_steps(monkeypatch: pytest.MonkeyPatch) -> list[git_config._InForce]:
    """Record the graph of every include line the check folds into a file's settings."""
    steps: list[git_config._InForce] = []
    original = git_config._Fold.add_included

    def recording(
        fold: git_config._Fold, in_force: git_config._InForce, conditional: bool
    ) -> None:
        """Note the graph and fold it in as the method does."""
        steps.append(in_force)
        original(fold, in_force, conditional)

    monkeypatch.setattr(git_config._Fold, "add_included", recording)
    return steps


def _scanned_with_peak_memory(context: LinuxContext) -> tuple[list[Finding], int]:
    """Return the check's findings for a tree and the peak memory the scan traced."""
    tracemalloc.start()
    try:
        findings = GitConfigCommand(context).run()
        peak = tracemalloc.get_traced_memory()[1]
    finally:
        tracemalloc.stop()
    return findings, peak


def _accounts(count: int) -> str:
    """Return passwd lines for accounts u0 onward, each with a home of its own."""
    return "".join(
        f"u{n}:x:{1000 + n}:{1000 + n}:U:/home/u{n}:/bin/bash\n" for n in range(count)
    )


def _recorded(monkeypatch: pytest.MonkeyPatch, owner: object, method: str) -> list[str]:
    """Record the first argument of every call to one method of an object."""
    paths: list[str] = []
    original = getattr(owner, method)

    def recording(path: str, *rest: object) -> object:
        """Note the path and answer as the method does."""
        paths.append(path)
        return original(path, *rest)

    monkeypatch.setattr(owner, method, recording)
    return paths


def test_pager_of_each_configuration_file_runs_as_its_owner(tmp_path: Path) -> None:
    """The system file counts as root and an account's two files as that account."""
    context = linux_context(
        tmp_path,
        {
            "etc/gitconfig": _pager("/opt/agent/system-pager"),
            "home/alice/.gitconfig": _pager("/opt/agent/user-pager --wrap"),
            "home/alice/.config/git/config": _pager("/opt/agent/xdg-pager"),
        },
    )

    findings = GitConfigCommand(context).run()

    assert [(f.path, f.value, f.access_gained) for f in findings] == [
        ("/etc/gitconfig [core.pager]", "/opt/agent/system-pager", AccessLevel.ROOT),
        (
            "/home/alice/.gitconfig [core.pager]",
            "/opt/agent/user-pager --wrap",
            AccessLevel.USER,
        ),
        (
            "/home/alice/.config/git/config [core.pager]",
            "/opt/agent/xdg-pager",
            AccessLevel.USER,
        ),
    ]


@pytest.mark.parametrize(
    ("section", "key", "label"),
    [
        pytest.param("core", "editor", "core.editor", id="core_editor"),
        pytest.param("core", "sshCommand", "core.sshCommand", id="core_ssh_command"),
        pytest.param("core", "fsmonitor", "core.fsmonitor", id="core_fsmonitor"),
        pytest.param("sequence", "editor", "sequence.editor", id="sequence_editor"),
        pytest.param("gpg", "program", "gpg.program", id="gpg_program"),
        pytest.param("diff", "external", "diff.external", id="diff_external"),
        pytest.param("pager", "log", "pager.log", id="pager_log"),
        pytest.param('filter "lfs"', "clean", "filter.lfs.clean", id="filter_clean"),
        pytest.param('filter "lfs"', "smudge", "filter.lfs.smudge", id="filter_smudge"),
        pytest.param(
            'filter "lfs"', "process", "filter.lfs.process", id="filter_process"
        ),
    ],
)
def test_command_setting_is_a_row_labelled_with_section_and_key(
    tmp_path: Path, section: str, key: str, label: str
) -> None:
    """A setting git runs is a row labelled with its section, subsection and key."""
    config = f"[{section}]\n    {key} = /opt/agent/run --quiet\n"
    context = linux_context(tmp_path, {"etc/gitconfig": config})

    findings = GitConfigCommand(context).run()

    assert [(f.path, f.value) for f in findings] == [
        (f"/etc/gitconfig [{label}]", "/opt/agent/run --quiet")
    ]


def test_setting_that_names_no_command_yields_nothing(tmp_path: Path) -> None:
    """A switch value such as true and a setting git takes for data yield no row."""
    config = (
        "[core]\n    fsmonitor = true\n    autocrlf = input\n"
        "[pager]\n    diff = false\n[user]\n    name = Alice\n"
    )
    context = linux_context(tmp_path, {"etc/gitconfig": config})

    assert GitConfigCommand(context).run() == []


def test_alias_in_shell_form_is_a_row_without_its_mark(tmp_path: Path) -> None:
    """An alias starting with ! is a shell command; a plain git alias yields no row."""
    config = "[alias]\n    st = status -sb\n    up = !/opt/agent/up.sh --quiet\n"
    context = linux_context(tmp_path, {"etc/gitconfig": config})

    findings = GitConfigCommand(context).run()

    assert [(f.path, f.value) for f in findings] == [
        ("/etc/gitconfig [alias.up]", "/opt/agent/up.sh --quiet")
    ]


def test_credential_helper_is_a_row_as_a_shell_command_or_a_path(
    tmp_path: Path,
) -> None:
    """A helper is a row as !command or as an absolute path; a bare name is skipped."""
    config = (
        "[credential]\n    helper = store\n"
        "    helper = !/opt/agent/credentials.sh --get\n"
        "    helper = /opt/agent/credential-helper\n"
    )
    context = linux_context(tmp_path, {"etc/gitconfig": config})

    findings = GitConfigCommand(context).run()

    assert [(f.path, f.value) for f in findings] == [
        ("/etc/gitconfig [credential.helper]", "/opt/agent/credentials.sh --get"),
        ("/etc/gitconfig [credential.helper]", "/opt/agent/credential-helper"),
    ]


def test_hooks_path_yields_one_row_per_hook_file(tmp_path: Path) -> None:
    """Each file directly inside the hook folder is a row, resolved as that file."""
    context = linux_context(
        tmp_path,
        {
            "etc/gitconfig": _hooks_path("/opt/agent/hooks"),
            "opt/agent/hooks/pre-commit": _HOOK,
            "opt/agent/hooks/post-checkout": _HOOK,
            "opt/agent/hooks/samples/pre-push": _HOOK,
        },
    )

    findings = GitConfigCommand(context).run()
    resolved = context.resolve(findings[0])

    assert [(f.value, f.resolve_target) for f in findings] == [
        ("/opt/agent/hooks/post-checkout",) * 2,
        ("/opt/agent/hooks/pre-commit",) * 2,
    ]
    assert all(f.path == "/etc/gitconfig [core.hooksPath]" for f in findings)
    assert resolved.exists is True
    assert resolved.sha256 == hashlib.sha256(_HOOK.encode()).hexdigest()


@pytest.mark.parametrize(
    ("config_path", "folder", "hook"),
    [
        pytest.param(
            "home/alice/.gitconfig",
            "~/.githooks",
            "home/alice/.githooks/pre-commit",
            id="below_the_home",
        ),
        pytest.param(
            "home/alice/.config/git/config",
            "~",
            "home/alice/pre-commit",
            id="the_home_itself",
        ),
    ],
)
def test_tilde_in_the_hooks_path_is_the_home_of_the_account(
    tmp_path: Path, config_path: str, folder: str, hook: str
) -> None:
    """A hook folder written with a tilde in an account's file lies in that home."""
    context = linux_context(tmp_path, {config_path: _hooks_path(folder), hook: _HOOK})

    (finding,) = GitConfigCommand(context).run()

    assert (finding.value, finding.access_gained) == (f"/{hook}", AccessLevel.USER)


def test_tilde_with_an_account_name_is_the_home_of_that_account(
    tmp_path: Path,
) -> None:
    """A path written ~alice/ in any file lies in alice's home, as git looks it up."""
    config = "[include]\n    path = ~alice/.agent.inc\n" + _hooks_path("~alice/hooks")
    context = linux_context(
        tmp_path,
        {
            "etc/gitconfig": config,
            "home/alice/.agent.inc": _pager("/opt/agent/pager"),
            "home/alice/hooks/pre-commit": _HOOK,
        },
    )

    findings = GitConfigCommand(context).run()

    assert [(f.path, f.value, f.access_gained) for f in findings] == [
        ("/home/alice/.agent.inc [core.pager]", "/opt/agent/pager", AccessLevel.ROOT),
        (
            "/etc/gitconfig [core.hooksPath]",
            "/home/alice/hooks/pre-commit",
            AccessLevel.ROOT,
        ),
    ]


def test_tilde_of_an_account_whose_home_is_the_root_names_the_root(
    tmp_path: Path,
) -> None:
    """For an account whose home is /, a path written ~/ lies at the root."""
    context = linux_context(
        tmp_path,
        {
            "etc/passwd": "nobody:x:65534:65534:nobody:/:/sbin/nologin\n",
            ".gitconfig": "[include]\n    path = ~/agent.inc\n",
            "agent.inc": _pager("/opt/agent/pager"),
        },
    )

    findings = GitConfigCommand(context).run()

    assert [(f.path, f.value, f.access_gained) for f in findings] == [
        ("/agent.inc [core.pager]", "/opt/agent/pager", AccessLevel.USER)
    ]


@pytest.mark.parametrize(
    "folder",
    [
        pytest.param("/opt/agent/hooks", id="absent_from_the_tree"),
        pytest.param(".githooks", id="relative_to_each_repository"),
        pytest.param("~nobody/hooks", id="below_an_unknown_account"),
    ],
)
def test_hook_folder_without_files_in_the_tree_is_one_row(
    tmp_path: Path, folder: str
) -> None:
    """A hook folder without files in the tree is the value; nothing is resolved."""
    context = linux_context(tmp_path, {"etc/gitconfig": _hooks_path(folder)})

    (finding,) = GitConfigCommand(context).run()

    assert (finding.value, finding.command, finding.resolve_target) == (folder, "", "")


def test_configuration_past_the_size_limit_is_recorded_as_lost(tmp_path: Path) -> None:
    """A file padded past the limit yields no row and is named in the ledger."""
    padded = _pager("/opt/implant") + "#" * _MAX_CONFIG_BYTES
    context = linux_context(tmp_path, {"etc/gitconfig": padded})

    assert GitConfigCommand(context).run() == []
    (failure,) = ledger.failures()
    assert (failure.check_id, failure.artifact) == (
        "git_config_command",
        "/etc/gitconfig",
    )
    assert f"exceeds {_MAX_CONFIG_BYTES} bytes" in failure.error


def test_host_without_git_configuration_yields_no_findings(tmp_path: Path) -> None:
    """A host whose accounts keep no git configuration yields no findings."""
    context = linux_context(tmp_path, {"home/alice/.bashrc": ""})

    assert GitConfigCommand(context).run() == []


@pytest.mark.parametrize(
    ("written", "value"),
    [
        pytest.param('ssh -o "LogLevel QUIET"', "ssh -o LogLevel QUIET", id="quotes"),
        pytest.param("/opt/agent/pager # paging", "/opt/agent/pager", id="comment"),
        pytest.param(
            '"/opt/agent/pager ; x"', "/opt/agent/pager ; x", id="quoted_mark"
        ),
        pytest.param(
            r"sh -c \"/opt/agent/run\"", 'sh -c "/opt/agent/run"', id="escape"
        ),
    ],
)
def test_value_is_read_the_way_git_reads_it(
    tmp_path: Path, written: str, value: str
) -> None:
    """Quotes group text, a backslash escapes, and a comment mark ends the value."""
    context = linux_context(tmp_path, {"etc/gitconfig": _pager(written)})

    (finding,) = GitConfigCommand(context).run()

    assert finding.value == value


def test_value_ends_at_its_first_nul_character(tmp_path: Path) -> None:
    """git hands a value on as a C string, so a NUL character ends the command."""
    config = _pager("/opt/agent/pager\0 --hidden")
    context = linux_context(tmp_path, {"etc/gitconfig": config})

    (finding,) = GitConfigCommand(context).run()

    assert finding.value == "/opt/agent/pager"


def test_included_configuration_is_read_too(tmp_path: Path) -> None:
    """A path below include or includeIf names a further file whose settings count."""
    config = (
        "[include]\n    path = /opt/agent/gitconfig\n"
        '[includeIf "gitdir:~/work/"]\n    path = extra.inc\n'
    )
    context = linux_context(
        tmp_path,
        {
            "home/alice/.gitconfig": config,
            "opt/agent/gitconfig": _pager("/opt/agent/pager"),
            "home/alice/extra.inc": _pager("/opt/agent/work-pager"),
        },
    )

    findings = GitConfigCommand(context).run()

    assert [(f.path, f.value, f.access_gained) for f in findings] == [
        ("/opt/agent/gitconfig [core.pager]", "/opt/agent/pager", AccessLevel.USER),
        (
            "/home/alice/extra.inc [core.pager]",
            "/opt/agent/work-pager",
            AccessLevel.USER,
        ),
    ]


def test_tilde_in_an_include_is_the_home_of_the_account(tmp_path: Path) -> None:
    """An include that starts with a tilde is read below the account's home."""
    context = linux_context(
        tmp_path,
        {
            "etc/gitconfig": "[include]\n    path = ~/.agent.inc\n",
            "home/alice/.gitconfig": "[include]\n    path = ~/.agent.inc\n",
            "home/alice/.agent.inc": _pager("/opt/agent/pager"),
        },
    )

    paths = [finding.path for finding in GitConfigCommand(context).run()]

    assert paths == ["/home/alice/.agent.inc [core.pager]"]


def test_relative_include_is_read_beside_the_link_that_names_its_file(
    tmp_path: Path,
) -> None:
    """git reads a relative include beside the path it opened, a link included."""
    shared = "/srv/dotfiles/gitconfig"
    context = linked_context(
        tmp_path,
        {
            "srv/dotfiles/gitconfig": "[include]\n    path = .gitconfig.local\n",
            "root/.gitconfig.local": _pager("/opt/root-pager"),
            "home/alice/.gitconfig.local": _pager("/opt/alice-pager"),
        },
        {"/root/.gitconfig": shared, "/home/alice/.gitconfig": shared},
    )

    findings = GitConfigCommand(context).run()

    assert [(f.path, f.value, f.access_gained) for f in findings] == [
        ("/root/.gitconfig.local [core.pager]", "/opt/root-pager", AccessLevel.ROOT),
        (
            "/home/alice/.gitconfig.local [core.pager]",
            "/opt/alice-pager",
            AccessLevel.USER,
        ),
    ]


@pytest.mark.parametrize(
    "ending",
    [pytest.param("/", id="slash"), pytest.param("/.", id="slash_dot")],
)
def test_include_path_that_names_a_folder_reads_nothing(
    tmp_path: Path, ending: str
) -> None:
    """An include path ending in / or /. names a folder, which holds no settings."""
    context = linux_context(
        tmp_path,
        {
            "etc/gitconfig": f"[include]\n    path = /opt/agent.inc{ending}\n",
            "opt/agent.inc": _pager("/opt/agent/pager"),
        },
    )

    assert GitConfigCommand(context).run() == []


def test_files_that_include_each_other_are_read_once(tmp_path: Path) -> None:
    """Two configuration files that include each other are each read once."""
    context = linux_context(
        tmp_path,
        {
            "etc/gitconfig": "[include]\n    path = /opt/a.inc\n" + _pager("/opt/main"),
            "opt/a.inc": "[include]\n    path = /etc/gitconfig\n" + _pager("/opt/a"),
        },
    )

    values = [finding.value for finding in GitConfigCommand(context).run()]

    assert values == ["/opt/main", "/opt/a"]


def test_include_past_the_tenth_level_is_left_unread(tmp_path: Path) -> None:
    """git reads includes ten levels deep, so a file one level further yields no row."""
    files = _chain(_MAX_INCLUDE_DEPTH + 1)
    files["home/alice/.gitconfig"] = "[include]\n    path = /opt/n1\n"
    context = linux_context(tmp_path, files)

    assert GitConfigCommand(context).run() == []


def test_file_named_again_higher_up_reads_what_the_depth_limit_left(
    tmp_path: Path,
) -> None:
    """A file named again closer to the top is read again, the files below it too."""
    files = _chain(_MAX_INCLUDE_DEPTH + 1)
    files["home/alice/.gitconfig"] = (
        "[include]\n    path = /opt/n1\n    path = /opt/n2\n"
    )
    context = linux_context(tmp_path, files)

    findings = GitConfigCommand(context).run()

    assert [(f.path, f.value) for f in findings] == [
        (f"/opt/n{_MAX_INCLUDE_DEPTH + 1} [core.pager]", "/opt/agent/pager")
    ]


def test_include_section_holds_no_command_of_its_own(tmp_path: Path) -> None:
    """A key of the include section other than path yields nothing."""
    config = "[include]\n    pager = /opt/agent/pager\n"
    context = linux_context(tmp_path, {"etc/gitconfig": config})

    assert GitConfigCommand(context).run() == []


@pytest.mark.parametrize(
    "config",
    [
        pytest.param("[core] # tools\n    pager = /opt/agent/pager\n", id="comment"),
        pytest.param("[core] ; tools\n    pager = /opt/agent/pager\n", id="semicolon"),
        pytest.param("[core] pager = /opt/agent/pager\n", id="setting"),
        pytest.param("[user][core]pager=/opt/agent/pager\n", id="second_header"),
    ],
)
def test_text_behind_a_section_header_is_read(tmp_path: Path, config: str) -> None:
    """A comment, a setting or a further header may follow a header on its line."""
    context = linux_context(tmp_path, {"etc/gitconfig": config})

    findings = GitConfigCommand(context).run()

    assert [(f.path, f.value) for f in findings] == [
        ("/etc/gitconfig [core.pager]", "/opt/agent/pager")
    ]


def test_header_with_a_comment_opens_its_own_section(tmp_path: Path) -> None:
    """The settings below a header with a comment belong to the section it names."""
    config = "[alias]\n    st = status\n[core] # tools\n    pager = /opt/agent/pager\n"
    context = linux_context(tmp_path, {"etc/gitconfig": config})

    findings = GitConfigCommand(context).run()

    assert [(f.path, f.value) for f in findings] == [
        ("/etc/gitconfig [core.pager]", "/opt/agent/pager")
    ]


def test_include_below_a_header_with_a_comment_is_followed(tmp_path: Path) -> None:
    """An include section whose header carries a comment still names its file."""
    context = linux_context(
        tmp_path,
        {
            "etc/gitconfig": "[include] # more\n    path = /opt/agent/gitconfig\n",
            "opt/agent/gitconfig": _pager("/opt/agent/pager"),
        },
    )

    paths = [finding.path for finding in GitConfigCommand(context).run()]

    assert paths == ["/opt/agent/gitconfig [core.pager]"]


def test_byte_order_mark_in_front_of_a_file_is_skipped(tmp_path: Path) -> None:
    """A file that starts with a byte order mark is read from its first header on."""
    config = "\ufeff" + _pager("/opt/agent/pager")
    context = linux_context(tmp_path, {"etc/gitconfig": config})

    findings = GitConfigCommand(context).run()

    assert [(f.path, f.value) for f in findings] == [
        ("/etc/gitconfig [core.pager]", "/opt/agent/pager")
    ]


@pytest.mark.parametrize(
    ("written", "value"),
    [
        pytest.param(
            "/opt/agent/\\\nrun.sh --quiet", "/opt/agent/run.sh --quiet", id="joined"
        ),
        pytest.param(
            "/opt/agent/pager\\\n    --wrap", "/opt/agent/pager    --wrap", id="blanks"
        ),
        pytest.param(
            '"/opt/agent/\\\npager --wrap"', "/opt/agent/pager --wrap", id="quoted"
        ),
    ],
)
def test_value_continues_on_the_next_line_behind_a_backslash(
    tmp_path: Path, written: str, value: str
) -> None:
    """The backslash and the line end are dropped, and the next line follows as is."""
    context = linux_context(tmp_path, {"etc/gitconfig": _pager(written)})

    (finding,) = GitConfigCommand(context).run()

    assert finding.value == value


def test_backslash_pair_at_a_line_end_ends_the_value(tmp_path: Path) -> None:
    """An escaped backslash is part of its value, and the next line is a new setting."""
    config = "[core]\n    editor = C:\\\\tools\\\\\n    pager = /opt/agent/pager\n"
    context = linux_context(tmp_path, {"etc/gitconfig": config})

    findings = GitConfigCommand(context).run()

    assert [(f.path, f.value) for f in findings] == [
        ("/etc/gitconfig [core.editor]", "C:\\tools\\"),
        ("/etc/gitconfig [core.pager]", "/opt/agent/pager"),
    ]


def test_comment_ending_in_a_backslash_ends_at_its_own_line(tmp_path: Path) -> None:
    """A backslash at the end of a comment leaves the next line a line of its own."""
    config = "# local settings \\\n" + _pager("/opt/agent/pager")
    context = linux_context(tmp_path, {"etc/gitconfig": config})

    findings = GitConfigCommand(context).run()

    assert [(f.path, f.value) for f in findings] == [
        ("/etc/gitconfig [core.pager]", "/opt/agent/pager")
    ]


def test_value_ends_with_the_file_behind_a_last_backslash(tmp_path: Path) -> None:
    """A backslash that ends the file is dropped, and the value ends in front of it."""
    config = "[core]\n    pager = /opt/agent/pager\\"
    context = linux_context(tmp_path, {"etc/gitconfig": config})

    (finding,) = GitConfigCommand(context).run()

    assert finding.value == "/opt/agent/pager"


def test_white_space_inside_quotes_belongs_to_the_value(tmp_path: Path) -> None:
    """Blanks between double quotes are kept, and the ones around the quotes dropped."""
    config = _pager('  " /opt/agent/pager "   # paging')
    context = linux_context(tmp_path, {"etc/gitconfig": config})

    (finding,) = GitConfigCommand(context).run()

    assert finding.value == " /opt/agent/pager "


def test_carriage_return_in_front_of_a_line_feed_ends_the_line(tmp_path: Path) -> None:
    """A file with carriage return and line feed line ends is read like any other."""
    config = "[core]\r\n    pager = /opt/agent/pager\r\n    editor = /opt/agent/editor"
    context = linux_context(tmp_path, {"etc/gitconfig": config})

    findings = GitConfigCommand(context).run()

    assert [(f.path, f.value) for f in findings] == [
        ("/etc/gitconfig [core.pager]", "/opt/agent/pager"),
        ("/etc/gitconfig [core.editor]", "/opt/agent/editor"),
    ]


def test_form_feed_stays_inside_the_line_it_stands_on(tmp_path: Path) -> None:
    """Only a line feed ends a line, so a form feed in a subsection keeps the header."""
    config = '[filter "a\x0cb"]\n    clean = /opt/agent/clean\n'
    context = linux_context(tmp_path, {"etc/gitconfig": config})

    findings = GitConfigCommand(context).run()

    assert [(f.path, f.value) for f in findings] == [
        ("/etc/gitconfig [filter.a\x0cb.clean]", "/opt/agent/clean")
    ]


def test_subsection_is_labelled_the_way_git_reads_it(tmp_path: Path) -> None:
    """A backslash in a subsection keeps the next character and drops out itself."""
    config = '[filter "a\\"b\\\\c"]\n    clean = /opt/agent/clean\n'
    context = linux_context(tmp_path, {"etc/gitconfig": config})

    (finding,) = GitConfigCommand(context).run()

    assert finding.path == '/etc/gitconfig [filter.a"b\\c.clean]'


def test_older_dotted_header_names_a_subsection(tmp_path: Path) -> None:
    """The spelling [section.subsection] names a driver like the quoted one does."""
    config = "[filter.LFS]\n    clean = /opt/agent/clean\n"
    context = linux_context(tmp_path, {"etc/gitconfig": config})

    findings = GitConfigCommand(context).run()

    assert [(f.path, f.value) for f in findings] == [
        ("/etc/gitconfig [filter.LFS.clean]", "/opt/agent/clean")
    ]


def test_key_without_a_value_yields_nothing(tmp_path: Path) -> None:
    """A key that stands alone is a switch, and the setting below it is still read."""
    config = "[core]\n    bare\n    editor = /opt/agent/editor\n"
    context = linux_context(tmp_path, {"etc/gitconfig": config})

    findings = GitConfigCommand(context).run()

    assert [(f.path, f.value) for f in findings] == [
        ("/etc/gitconfig [core.editor]", "/opt/agent/editor")
    ]


@pytest.mark.parametrize(
    ("section", "key", "label"),
    [
        pytest.param("core", "askPass", "core.askPass", id="core_ask_pass"),
        pytest.param(
            "core",
            "alternateRefsCommand",
            "core.alternateRefsCommand",
            id="core_alternate_refs_command",
        ),
        pytest.param(
            "interactive", "diffFilter", "interactive.diffFilter", id="diff_filter"
        ),
        pytest.param("imap", "tunnel", "imap.tunnel", id="imap_tunnel"),
        pytest.param(
            "uploadpack",
            "packObjectsHook",
            "uploadpack.packObjectsHook",
            id="pack_objects_hook",
        ),
        pytest.param(
            'diff "agent"', "textconv", "diff.agent.textconv", id="diff_textconv"
        ),
        pytest.param('diff "agent"', "command", "diff.agent.command", id="diff_driver"),
        pytest.param(
            'merge "agent"', "driver", "merge.agent.driver", id="merge_driver"
        ),
        pytest.param('mergetool "agent"', "cmd", "mergetool.agent.cmd", id="mergetool"),
        pytest.param(
            'mergetool "vimdiff"',
            "path",
            "mergetool.vimdiff.path",
            id="mergetool_path",
        ),
        pytest.param('difftool "agent"', "cmd", "difftool.agent.cmd", id="difftool"),
        pytest.param(
            'difftool "vimdiff"', "path", "difftool.vimdiff.path", id="difftool_path"
        ),
        pytest.param('man "agent"', "cmd", "man.agent.cmd", id="man_viewer"),
        pytest.param('man "man"', "path", "man.man.path", id="man_viewer_path"),
        pytest.param('browser "agent"', "cmd", "browser.agent.cmd", id="browser"),
        pytest.param(
            'browser "firefox"', "path", "browser.firefox.path", id="browser_path"
        ),
        pytest.param('trailer "sign"', "cmd", "trailer.sign.cmd", id="trailer_cmd"),
        pytest.param(
            'trailer "sign"', "command", "trailer.sign.command", id="trailer_command"
        ),
        pytest.param(
            'gpg "ssh"',
            "defaultKeyCommand",
            "gpg.ssh.defaultKeyCommand",
            id="ssh_default_key_command",
        ),
        pytest.param('gpg "ssh"', "program", "gpg.ssh.program", id="gpg_ssh_program"),
        pytest.param('gpg "x509"', "program", "gpg.x509.program", id="gpg_x509"),
        pytest.param(
            'gpg "openpgp"', "program", "gpg.openpgp.program", id="gpg_openpgp"
        ),
    ],
)
def test_command_setting_of_an_account_is_a_row_of_that_account(
    tmp_path: Path, section: str, key: str, label: str
) -> None:
    """A setting of an account's file whose value git runs is a row of that account."""
    config = f"[{section}]\n    {key} = /opt/agent/run --quiet\n"
    context = linux_context(tmp_path, {"home/alice/.gitconfig": config})

    findings = GitConfigCommand(context).run()

    assert [(f.path, f.value, f.access_gained) for f in findings] == [
        (
            f"/home/alice/.gitconfig [{label}]",
            "/opt/agent/run --quiet",
            AccessLevel.USER,
        )
    ]


def test_git_proxy_is_the_command_in_front_of_its_domain(tmp_path: Path) -> None:
    """A proxy line gives its command, and the word none stands for a direct link."""
    config = (
        "[core]\n"
        "    gitProxy = /opt/agent/proxy for example.org\n"
        "    gitProxy = none for internal.example\n"
        "    gitProxy = /opt/agent/default-proxy\n"
    )
    context = linux_context(tmp_path, {"etc/gitconfig": config})

    findings = GitConfigCommand(context).run()

    assert [(f.path, f.value) for f in findings] == [
        ("/etc/gitconfig [core.gitProxy]", "/opt/agent/proxy"),
        ("/etc/gitconfig [core.gitProxy]", "/opt/agent/default-proxy"),
    ]


@pytest.mark.parametrize(
    ("section", "key"),
    [
        pytest.param("diff", "command", id="driver_key_without_a_driver"),
        pytest.param("filter", "clean", id="filter_key_without_a_driver"),
        pytest.param("man", "cmd", id="viewer_key_without_a_viewer"),
        pytest.param('diff "agent"', "external", id="plain_key_below_a_driver"),
        pytest.param('core "agent"', "pager", id="plain_key_below_a_subsection"),
        pytest.param('gpg "pgp"', "program", id="format_git_has_no_program_for"),
        pytest.param('include "agent"', "path", id="include_with_a_subsection"),
    ],
)
def test_key_in_a_section_of_another_shape_yields_nothing(
    tmp_path: Path, section: str, key: str
) -> None:
    """git reads a key with or without a subsection, as the setting defines it."""
    config = f"[{section}]\n    {key} = /opt/agent/run\n"
    context = linux_context(
        tmp_path, {"etc/gitconfig": config, "opt/agent/run": _pager("/opt/agent/pager")}
    )

    assert GitConfigCommand(context).run() == []


def test_value_continued_over_a_megabyte_of_lines_is_one_row(tmp_path: Path) -> None:
    """A value of a megabyte of continued lines is read in one pass as one value."""
    config = "[core]\n    pager = x\\\n" + "y\\\n" * _CONTINUED_LINES + "z\n"
    context = linux_context(tmp_path, {"home/alice/.gitconfig": config})

    (finding,) = GitConfigCommand(context).run()

    assert finding.value == "x" + "y" * _CONTINUED_LINES + "z"
    assert ledger.failures() == ()


def test_include_lines_past_the_cap_are_recorded_as_lost(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The include lines of one configuration are capped, and the cut is recorded."""
    monkeypatch.setattr(git_config, "_MAX_INCLUDE_PATHS", 2)
    files = {f"opt/{name}.inc": _pager(f"/opt/{name}") for name in "abc"}
    files["etc/gitconfig"] = "[include]\n" + "".join(
        f"    path = /opt/{name}.inc\n" for name in "abc"
    )
    context = linux_context(tmp_path, files)

    values = [finding.value for finding in GitConfigCommand(context).run()]

    assert values == ["/opt/a", "/opt/b"]
    (failure,) = ledger.failures()
    assert (failure.check_id, failure.artifact) == (
        "git_config_command",
        "/etc/gitconfig",
    )
    assert "left unread" in failure.error


def test_long_header_is_cut_in_the_label_of_its_rows(tmp_path: Path) -> None:
    """A row shows the first 255 characters of its header, whatever the length."""
    config = f'[filter "{"x" * 2 * _LABEL_CHARS}"]\n    clean = /opt/agent/clean\n'
    context = linux_context(tmp_path, {"etc/gitconfig": config})

    (finding,) = GitConfigCommand(context).run()

    shown = "x" * _FILTER_SUBSECTION_CHARS_SHOWN
    assert finding.path == f"/etc/gitconfig [filter.{shown}.clean]"


def test_settings_below_a_header_of_any_length_are_read_in_one_pass(
    tmp_path: Path,
) -> None:
    """A header of 200,000 characters is read once, whatever stands below it."""
    header = f'[filter "{"x" * _LONG_HEADER_CHARS}"]\n'
    config = header + "".join(
        f"    clean = /opt/agent/clean{number}\n    required = true\n"
        for number in range(_SETTINGS_BELOW_LONG_HEADER)
    )
    context = linux_context(tmp_path, {"home/alice/.gitconfig": config})

    findings = GitConfigCommand(context).run()

    shown = "x" * _FILTER_SUBSECTION_CHARS_SHOWN
    assert len(findings) == _SETTINGS_BELOW_LONG_HEADER
    assert {finding.path for finding in findings} == {
        f"/home/alice/.gitconfig [filter.{shown}.clean]"
    }


def test_file_included_under_several_spellings_is_read_once(tmp_path: Path) -> None:
    """Spellings of one path with extra slashes and parent steps name one file."""
    config = (
        "[include]\n"
        "    path = /opt/agent/gitconfig\n"
        "    path = /opt/agent/../agent/gitconfig\n"
        "    path = /opt//agent/gitconfig\n"
        "    path = ../opt/agent/./gitconfig\n"
    )
    context = linux_context(
        tmp_path,
        {
            "etc/gitconfig": config,
            "opt/agent/gitconfig": _pager("/opt/agent/pager"),
        },
    )

    paths = [finding.path for finding in GitConfigCommand(context).run()]

    assert paths == ["/opt/agent/gitconfig [core.pager]"]


def test_file_included_through_a_link_is_read_once(tmp_path: Path) -> None:
    """A link and the file it points to are one file to the include lines."""
    config = "[include]\n    path = /opt/agent/gitconfig\n    path = /etc/git.inc\n"
    context = linked_context(
        tmp_path,
        {
            "etc/gitconfig": config,
            "opt/agent/gitconfig": _pager("/opt/agent/pager"),
        },
        {"/etc/git.inc": "/opt/agent/gitconfig"},
    )

    paths = [finding.path for finding in GitConfigCommand(context).run()]

    assert paths == ["/opt/agent/gitconfig [core.pager]"]


@pytest.mark.parametrize(
    "path",
    [
        pytest.param("/" + "/".join(["b" * 255] * 16), id="path_max_bytes"),
        pytest.param("/opt" + "/a" * 2100, id="thousands_of_parts"),
    ],
)
def test_path_longer_than_the_kernel_takes_is_looked_up_nowhere(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, path: str
) -> None:
    """An include or hook folder of PATH_MAX bytes or more names nothing."""
    config = f"[include]\n    path = {path}\n" + _hooks_path(path)
    context = linux_context(tmp_path, {"etc/gitconfig": config})
    resolved = _recorded(monkeypatch, context.filesystem, "real_path")
    listed = _recorded(monkeypatch, context.filesystem, "list_names")

    (finding,) = GitConfigCommand(context).run()

    assert (finding.value, finding.command) == (path, "")
    assert path not in resolved
    assert path not in listed
    assert ledger.failures() == ()


def test_include_path_with_a_raw_byte_just_under_path_max_is_followed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A raw byte of a home counts as one byte against PATH_MAX."""
    rest = "/".join(["b" * 255] * 15) + "/" + "c" * 248
    config = f"[include]\n    path = ~agent/{rest}\n"
    context = linux_context(tmp_path, {"etc/gitconfig": config})
    passwd = ACCOUNTS.encode() + b"agent:x:1001:1001::/opt/\xff:/bin/sh\n"
    (tmp_path / "image" / "etc" / "passwd").write_bytes(passwd)
    resolved = _recorded(monkeypatch, context.filesystem, "real_path")
    included = f"/opt/\udcff/{rest}"

    GitConfigCommand(context).run()

    assert len(included.encode("utf-8", "surrogateescape")) == _PATH_MAX - 1
    assert included in resolved


def test_last_hooks_path_of_a_file_is_the_one_listed(tmp_path: Path) -> None:
    """git keeps the last hook folder a file names, and its hooks are listed once."""
    config = (
        "[core]\n"
        "    hooksPath = /opt/agent/old\n"
        "    hooksPath = /opt/agent/hooks\n"
        "    hooksPath = /opt/agent/hooks\n"
    )
    context = linux_context(
        tmp_path,
        {
            "etc/gitconfig": config,
            "opt/agent/old/pre-commit": _HOOK,
            "opt/agent/hooks/pre-push": _HOOK,
        },
    )

    findings = GitConfigCommand(context).run()

    assert [(f.path, f.value) for f in findings] == [
        ("/etc/gitconfig [core.hooksPath]", "/opt/agent/hooks/pre-push")
    ]


def test_setting_repeated_in_a_file_is_one_row(tmp_path: Path) -> None:
    """The same command set again under the same setting is reported once."""
    config = "[core]\n    pager = /opt/agent/pager\n    pager = /opt/agent/pager\n"
    context = linux_context(tmp_path, {"etc/gitconfig": config})

    findings = GitConfigCommand(context).run()

    assert [(f.path, f.value) for f in findings] == [
        ("/etc/gitconfig [core.pager]", "/opt/agent/pager")
    ]


def test_file_several_accounts_include_is_read_and_reported_once(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A shared include is read once, and its rows are built once per access."""
    include = "[include]\n    path = /opt/shared.inc\n"
    context = linux_context(
        tmp_path,
        {
            "etc/passwd": _TWO_USERS,
            "home/alice/.gitconfig": include,
            "home/alice/.config/git/config": include,
            "home/bob/.gitconfig": include,
            "opt/shared.inc": _pager("/opt/agent/pager"),
        },
    )
    reads = _recorded(monkeypatch, context.filesystem, "read_text")

    findings = GitConfigCommand(context).run()

    assert [(f.path, f.value, f.access_gained) for f in findings] == [
        ("/opt/shared.inc [core.pager]", "/opt/agent/pager", AccessLevel.USER)
    ]
    assert reads.count("/opt/shared.inc") == 1


def test_file_root_and_an_account_include_is_reported_for_each_access(
    tmp_path: Path,
) -> None:
    """A file the system file and an account's file include runs as either of them."""
    include = "[include]\n    path = /opt/shared.inc\n"
    context = linux_context(
        tmp_path,
        {
            "etc/gitconfig": include,
            "home/alice/.gitconfig": include,
            "opt/shared.inc": _pager("/opt/agent/pager"),
        },
    )

    findings = GitConfigCommand(context).run()

    assert [(f.path, f.access_gained) for f in findings] == [
        ("/opt/shared.inc [core.pager]", AccessLevel.ROOT),
        ("/opt/shared.inc [core.pager]", AccessLevel.USER),
    ]


def test_shared_include_with_a_tilde_is_read_in_the_home_of_each_account(
    tmp_path: Path,
) -> None:
    """A file several accounts include names a ~/ file, read in each account's home."""
    include = "[include]\n    path = /opt/shared.inc\n"
    context = linux_context(
        tmp_path,
        {
            "etc/passwd": _TWO_USERS,
            "home/alice/.gitconfig": include,
            "home/bob/.gitconfig": include,
            "opt/shared.inc": "[include]\n    path = ~/.local.inc\n",
            "home/alice/.local.inc": _pager("/opt/alice-pager"),
            "home/bob/.local.inc": _pager("/opt/bob-pager"),
        },
    )

    findings = GitConfigCommand(context).run()

    assert [(f.path, f.value) for f in findings] == [
        ("/home/alice/.local.inc [core.pager]", "/opt/alice-pager"),
        ("/home/bob/.local.inc [core.pager]", "/opt/bob-pager"),
    ]


def test_shared_hook_folder_below_the_home_is_listed_for_each_account(
    tmp_path: Path,
) -> None:
    """A ~/ hook folder in a file several accounts include is each account's own."""
    include = "[include]\n    path = /opt/shared.inc\n"
    context = linux_context(
        tmp_path,
        {
            "etc/passwd": _TWO_USERS,
            "home/alice/.gitconfig": include,
            "home/bob/.gitconfig": include,
            "opt/shared.inc": _hooks_path("~/.githooks"),
            "home/alice/.githooks/pre-commit": _HOOK,
            "home/bob/.githooks/pre-push": _HOOK,
        },
    )

    findings = GitConfigCommand(context).run()

    assert [(f.path, f.value) for f in findings] == [
        ("/opt/shared.inc [core.hooksPath]", "/home/alice/.githooks/pre-commit"),
        ("/opt/shared.inc [core.hooksPath]", "/home/bob/.githooks/pre-push"),
    ]


def test_repeated_include_lines_leave_the_cap_to_new_files(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Lines that name a file already read cost nothing of the cap."""
    monkeypatch.setattr(git_config, "_MAX_INCLUDE_PATHS", 2)
    config = (
        "[include]\n" + "    path = /opt/same.inc\n" * 5 + "    path = /opt/new.inc\n"
    )
    files = {
        "etc/gitconfig": config,
        "opt/same.inc": "[core]\n    editor = /opt/agent/editor\n",
        "opt/new.inc": _pager("/opt/agent/pager"),
    }
    context = linux_context(tmp_path, files)

    values = [finding.value for finding in GitConfigCommand(context).run()]

    assert values == ["/opt/agent/editor", "/opt/agent/pager"]
    assert ledger.failures() == ()


def test_hook_folder_named_in_many_included_files_is_listed_once(
    tmp_path: Path,
) -> None:
    """git keeps one hook folder for a configuration, the one it reads last."""
    config = "[include]\n" + "".join(f"    path = /opt/inc{n}\n" for n in range(3))
    files = {
        "etc/gitconfig": config,
        "opt/agent/hooks/pre-commit": _HOOK,
        **{f"opt/inc{n}": _hooks_path("/opt/agent/hooks") for n in range(3)},
    }
    context = linux_context(tmp_path, files)

    findings = GitConfigCommand(context).run()

    assert [(f.path, f.value) for f in findings] == [
        ("/opt/inc2 [core.hooksPath]", "/opt/agent/hooks/pre-commit")
    ]


def test_included_file_counts_where_each_of_its_lines_stands(tmp_path: Path) -> None:
    """A file included again after a hook folder names the folder in force again."""
    include = "[include]\n    path = /opt/agent.inc\n"
    files = {
        "etc/gitconfig": include + _hooks_path("/opt/decoy") + include,
        "opt/agent.inc": _hooks_path("/opt/agent/hooks"),
        "opt/agent/hooks/pre-push": _HOOK,
        "opt/decoy/pre-commit": _HOOK,
    }
    context = linux_context(tmp_path, files)

    findings = GitConfigCommand(context).run()

    assert [(f.path, f.value) for f in findings] == [
        ("/opt/agent.inc [core.hooksPath]", "/opt/agent/hooks/pre-push")
    ]


def test_hook_folder_under_include_if_keeps_the_one_before_it(tmp_path: Path) -> None:
    """A folder named under a condition leaves the earlier one in force elsewhere."""
    config = (
        _hooks_path("/opt/base")
        + '[includeIf "gitdir:~/work/"]\n    path = /opt/w.inc\n'
    )
    files = {
        "etc/gitconfig": config,
        "opt/w.inc": _hooks_path("/opt/work"),
        "opt/base/pre-commit": _HOOK,
        "opt/work/pre-push": _HOOK,
    }
    context = linux_context(tmp_path, files)

    findings = GitConfigCommand(context).run()

    assert [(f.path, f.value) for f in findings] == [
        ("/etc/gitconfig [core.hooksPath]", "/opt/base/pre-commit"),
        ("/opt/w.inc [core.hooksPath]", "/opt/work/pre-push"),
    ]


def test_folder_two_settings_in_force_name_is_reported_for_each(
    tmp_path: Path,
) -> None:
    """Either setting may be the one in force, so each names the folder in its rows."""
    config = (
        _hooks_path("/opt/hooks")
        + '[includeIf "gitdir:~/work/"]\n    path = /opt/w.inc\n'
    )
    files = {
        "etc/gitconfig": config,
        "opt/w.inc": _hooks_path("/opt/hooks"),
        "opt/hooks/pre-commit": _HOOK,
    }
    context = linux_context(tmp_path, files)

    findings = GitConfigCommand(context).run()

    assert [(f.path, f.value) for f in findings] == [
        ("/etc/gitconfig [core.hooksPath]", "/opt/hooks/pre-commit"),
        ("/opt/w.inc [core.hooksPath]", "/opt/hooks/pre-commit"),
    ]


def test_hook_folder_both_files_of_an_account_reach_is_reported_once(
    tmp_path: Path,
) -> None:
    """The two configuration files of an account may name one folder, reported once."""
    include = "[include]\n    path = /opt/hooks.inc\n"
    files = {
        "home/alice/.gitconfig": include,
        "home/alice/.config/git/config": include,
        "opt/hooks.inc": _hooks_path("/opt/agent/hooks"),
        "opt/agent/hooks/pre-commit": _HOOK,
    }
    context = linux_context(tmp_path, files)

    findings = GitConfigCommand(context).run()

    assert [(f.path, f.value) for f in findings] == [
        ("/opt/hooks.inc [core.hooksPath]", "/opt/agent/hooks/pre-commit")
    ]


def test_hook_folder_of_a_file_walked_twice_is_listed_once(tmp_path: Path) -> None:
    """A file walked at the depth limit and again higher up lists its folder once."""
    files = _chain(_MAX_INCLUDE_DEPTH - 1)
    files[f"opt/n{_MAX_INCLUDE_DEPTH - 1}"] = "[include]\n    path = /opt/f\n"
    files["opt/f"] = _hooks_path("/opt/hooks") + "[include]\n    path = /opt/g\n"
    files["opt/hooks/pre-commit"] = _HOOK
    files["home/alice/.gitconfig"] = (
        '[includeIf "gitdir:/a/"]\n    path = /opt/n1\n'
        '[includeIf "gitdir:/b/"]\n    path = /opt/f\n'
    )
    context = linux_context(tmp_path, files)

    findings = GitConfigCommand(context).run()

    assert [(f.path, f.value) for f in findings] == [
        ("/opt/f [core.hooksPath]", "/opt/hooks/pre-commit")
    ]


def test_paths_of_too_many_parts_are_recorded_as_lost(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """An include path or hook folder past the limit of parts is looked up nowhere."""
    monkeypatch.setattr(git_config, "_MAX_PATH_PARTS", 3)
    config = (
        "[include]\n    path = /opt/agent.inc\n    path = /opt/a/b/c/d\n"
        + _hooks_path("/opt/x/y/z")
    )
    files = {"etc/gitconfig": config, "opt/agent.inc": _pager("/opt/agent/pager")}
    context = linux_context(tmp_path, files)
    resolved = _recorded(monkeypatch, context.filesystem, "real_path")
    listed = _recorded(monkeypatch, context.filesystem, "list_names")

    findings = GitConfigCommand(context).run()

    assert [(f.path, f.value, f.command) for f in findings] == [
        ("/opt/agent.inc [core.pager]", "/opt/agent/pager", None),
        ("/etc/gitconfig [core.hooksPath]", "/opt/x/y/z", ""),
    ]
    assert "/opt/a/b/c/d" not in resolved
    assert "/opt/x/y/z" not in listed
    (failure,) = ledger.failures()
    assert (failure.check_id, failure.artifact) == (
        "git_config_command",
        "/etc/gitconfig",
    )
    assert "parts was found and left unread" in failure.error


def test_open_subsection_of_a_million_characters_stays_small_in_memory(
    tmp_path: Path,
) -> None:
    """A subsection whose quote stays open is matched in memory of its own size."""
    config = '[filter "' + "x" * _OPEN_SUBSECTION_CHARS
    config += "\n    clean = /opt/agent/clean\n"
    context = linux_context(tmp_path, {"etc/gitconfig": config})

    findings, peak = _scanned_with_peak_memory(context)

    assert findings == []
    assert peak < _OPEN_SUBSECTION_MEMORY_BYTES


def test_subsection_of_many_escapes_stays_small_in_memory(tmp_path: Path) -> None:
    """A row shows the start of a subsection, and only that much of it is unescaped."""
    config = (
        '[filter "' + '\\"' * _ESCAPED_QUOTES + '"]\n    clean = /opt/agent/clean\n'
    )
    context = linux_context(tmp_path, {"etc/gitconfig": config})
    quotes = '"' * _FILTER_SUBSECTION_CHARS_SHOWN

    findings, peak = _scanned_with_peak_memory(context)

    assert [finding.path for finding in findings] == [
        f"/etc/gitconfig [filter.{quotes}.clean]"
    ]
    assert peak < _MEMORY_LIMIT_BYTES


@pytest.mark.parametrize(
    "path",
    [
        pytest.param("../" * _PARENT_STEPS + "opt/agent.inc", id="climb_from_the_home"),
        pytest.param(
            "/opt/" + "x/../" * _FOLDER_AND_BACK_PAIRS + "agent.inc",
            id="folder_and_back_pairs",
        ),
    ],
)
def test_include_path_that_steps_back_up_is_read(tmp_path: Path, path: str) -> None:
    """Parent steps look nothing up, so they count toward no limit of parts."""
    files = {
        "home/alice/.gitconfig": f"[include]\n    path = {path}\n",
        "opt/agent.inc": _pager("/opt/agent/pager"),
        "opt/x/keep": "",
    }
    context = linux_context(tmp_path, files)

    findings = GitConfigCommand(context).run()

    assert [finding.value for finding in findings] == ["/opt/agent/pager"]
    assert ledger.failures() == ()


@pytest.mark.parametrize(
    "folder",
    [
        pytest.param(
            "/home/alice/" + "../" * _PARENT_STEPS + "opt/hooks",
            id="climb_to_the_root",
        ),
        pytest.param(
            "/opt/" + "x/../" * _FOLDER_AND_BACK_PAIRS + "hooks",
            id="folder_and_back_pairs",
        ),
    ],
)
def test_hook_folder_that_steps_back_up_is_listed(tmp_path: Path, folder: str) -> None:
    """A hook folder written with parent steps is listed, and each hook is a row."""
    files = {
        "home/alice/.gitconfig": _hooks_path(folder),
        "opt/hooks/pre-commit": _HOOK,
        "opt/x/keep": "",
    }
    context = linux_context(tmp_path, files)

    (finding,) = GitConfigCommand(context).run()

    assert (finding.value, finding.command) == (f"{folder}/pre-commit", None)
    assert ledger.failures() == ()


def test_includes_another_account_followed_cost_nothing_of_the_cap(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The includes of a file another account read whole cost nothing of the cap."""
    monkeypatch.setattr(git_config, "_MAX_INCLUDE_PATHS", 3)
    shared = "[include]\n    path = /opt/s.inc\n"
    files = {
        "etc/passwd": _TWO_USERS,
        "home/alice/.gitconfig": shared,
        "home/bob/.gitconfig": shared + "    path = /opt/c.inc\n",
        "opt/s.inc": "[include]\n    path = /opt/a.inc\n    path = /opt/b.inc\n",
        **{f"opt/{name}.inc": _pager(f"/opt/{name}") for name in "abc"},
    }
    context = linux_context(tmp_path, files)

    values = [finding.value for finding in GitConfigCommand(context).run()]

    assert values == ["/opt/a", "/opt/b", "/opt/c"]
    assert ledger.failures() == ()


def test_include_path_past_the_cap_is_resolved_nowhere(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Past the cap a new include path is left unresolved and a known one is read."""
    monkeypatch.setattr(git_config, "_MAX_INCLUDE_PATHS", 2)
    include = "[include]\n    path = /opt/agent.inc\n"
    config = (
        include
        + "    path = /opt/other.inc\n    path = /opt/third.inc\n"
        + _hooks_path("/opt/decoy")
        + include
    )
    files = {
        "etc/gitconfig": config,
        "opt/agent.inc": _hooks_path("/opt/agent/hooks"),
        "opt/other.inc": _pager("/opt/other"),
        "opt/third.inc": _pager("/opt/third"),
        "opt/agent/hooks/pre-push": _HOOK,
        "opt/decoy/pre-commit": _HOOK,
    }
    context = linux_context(tmp_path, files)
    resolved = _recorded(monkeypatch, context.filesystem, "real_path")

    findings = GitConfigCommand(context).run()

    assert [(f.path, f.value) for f in findings] == [
        ("/opt/other.inc [core.pager]", "/opt/other"),
        ("/opt/agent.inc [core.hooksPath]", "/opt/agent/hooks/pre-push"),
    ]
    assert "/opt/third.inc" not in resolved
    (failure,) = ledger.failures()
    assert "include paths were found" in failure.error


def test_home_include_paths_past_the_cap_stay_small_in_memory(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Home paths past each account's cap keep no spelling and count one failure."""
    home_includes = "".join(f"path=~/a{n}\n" for n in range(_HOME_INCLUDE_LINES))
    files = {
        "etc/passwd": _accounts(_ACCOUNTS_READING_THE_SYSTEM_FILE),
        "etc/gitconfig": "[include]\n    path = /opt/x\n",
        "opt/x": "[include]\n" + home_includes,
        **{f"home/u{n}/keep": "" for n in range(_ACCOUNTS_READING_THE_SYSTEM_FILE)},
    }
    context = linux_context(tmp_path, files)
    recorded = _recorded(monkeypatch, git_config.ledger, "record_artifact_failure")

    findings, peak = _scanned_with_peak_memory(context)

    assert findings == []
    assert peak < _MEMORY_LIMIT_BYTES
    assert recorded == ["git_config_command"]
    (failure,) = ledger.failures()
    assert failure.artifact == "/opt/x"
    assert "include paths were found" in failure.error


def test_home_include_paths_of_too_many_parts_stay_small_in_memory(
    tmp_path: Path,
) -> None:
    """Home paths past the part limit keep no spelling and count one failure."""
    line_of_too_many_parts = "path=~/{n}" + "/a" * (git_config._MAX_PATH_PARTS + 1)
    home_includes = "".join(
        f"{line_of_too_many_parts.format(n=n)}\n" for n in range(_HOME_INCLUDE_LINES)
    )
    files = {
        "etc/passwd": _accounts(_ACCOUNTS_READING_THE_SYSTEM_FILE),
        "etc/gitconfig": "[include]\n    path = /opt/x\n",
        "opt/x": "[include]\n" + home_includes,
        **{f"home/u{n}/keep": "" for n in range(_ACCOUNTS_READING_THE_SYSTEM_FILE)},
    }
    context = linux_context(tmp_path, files)

    findings, peak = _scanned_with_peak_memory(context)

    assert findings == []
    assert peak < _MEMORY_LIMIT_BYTES
    (failure,) = ledger.failures()
    assert failure.artifact == "/opt/x"
    assert "parts was found" in failure.error


def test_distinct_include_paths_are_resolved_up_to_the_cap(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Thousands of distinct include paths have as many resolved as the cap allows."""
    config = "[include]\n" + "".join(
        f"    path = /p{number}/a/b\n" for number in range(_DISTINCT_INCLUDE_PATHS)
    )
    context = linux_context(tmp_path, {"home/alice/.gitconfig": config})
    resolved = _recorded(monkeypatch, context.filesystem, "real_path")

    assert GitConfigCommand(context).run() == []
    resolved_includes = sum(path.startswith("/p") for path in resolved)
    assert resolved_includes <= git_config._MAX_INCLUDE_PATHS
    (failure,) = ledger.failures()
    assert "left unread" in failure.error


def test_folder_named_through_many_include_if_lines_is_kept_once(
    tmp_path: Path,
) -> None:
    """includeIf lines that name one file over three levels keep its folder once."""
    files = {"opt/f0": _hooks_path("/opt/hooks"), "opt/hooks/pre-commit": _HOOK}
    for level in range(1, 4):
        files[f"opt/f{level}"] = '[includeIf "gitdir:/w/"]\n' + (
            f"    path = /opt/f{level - 1}\n" * _INCLUDE_IF_LINES
        )
    files["home/alice/.gitconfig"] = "[include]\n    path = /opt/f3\n"
    context = linux_context(tmp_path, files)

    findings, peak = _scanned_with_peak_memory(context)

    assert [(f.path, f.value) for f in findings] == [
        ("/opt/f0 [core.hooksPath]", "/opt/hooks/pre-commit")
    ]
    assert peak < _MEMORY_LIMIT_BYTES


def test_file_walked_again_higher_up_costs_nothing_of_the_cap(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Chains named again link by link cost one path of the cap per file."""
    monkeypatch.setattr(git_config, "_MAX_INCLUDE_PATHS", _FILES_IN_CHAINS_AND_EVIL)
    files = {"opt/evil.inc": _pager("/opt/agent/pager")}
    lines = []
    for chain in range(_CHAINS):
        for link in range(1, _LINKS_PER_CHAIN + 1):
            following = (
                f"    path = /opt/g{chain}/c{link + 1}\n"
                if link < _LINKS_PER_CHAIN
                else ""
            )
            files[f"opt/g{chain}/c{link}"] = (
                f"[include]\n{following}[core]\n    editor = /opt/e{chain}{link}\n"
            )
            lines.append(f"    path = /opt/g{chain}/c{link}\n")
    files["home/alice/.gitconfig"] = (
        "[include]\n" + "".join(lines) + "    path = /opt/evil.inc\n"
    )
    context = linux_context(tmp_path, files)

    findings = GitConfigCommand(context).run()

    assert len(findings) == _FILES_IN_CHAINS_AND_EVIL
    assert (findings[-1].path, findings[-1].value) == (
        "/opt/evil.inc [core.pager]",
        "/opt/agent/pager",
    )
    assert ledger.failures() == ()


def test_replacing_file_named_over_and_over_costs_what_any_other_file_does(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A file whose folders replace the earlier ones costs a step per line naming it."""
    config_path = "home/alice/.gitconfig"
    files = {**_folder_files(), config_path: _named_over_and_over("/opt/plain")}
    plain = linux_context(tmp_path, files)
    steps = _recorded_fold_steps(monkeypatch)
    plain_rows = len(GitConfigCommand(plain).run())
    plain_steps = len(steps)
    steps.clear()

    rewritten = {config_path: _named_over_and_over("/opt/replacing")}
    replacing = linux_context(tmp_path, rewritten)
    replacing_rows = len(GitConfigCommand(replacing).run())

    assert (plain_rows, replacing_rows) == (_MANY_FOLDERS, _MANY_FOLDERS + 1)
    assert len(steps) == plain_steps


@pytest.mark.parametrize(
    ("additions", "home_rows"),
    [
        pytest.param({}, [], id="read_whole"),
        pytest.param(
            {
                "opt/x": "    path = ~/.local\n",
                "home/u0/.local": _pager("/opt/u0-pager"),
            },
            ["/home/u0/.local [core.pager]"],
            id="one_line_below_the_home",
        ),
        pytest.param(
            {"opt/y": "[include]\n    path = ~/.local\n"},
            [],
            id="one_level_below_the_home",
        ),
        pytest.param(
            {
                "opt/y": "[include]\n    path = ~/.a\n",
                "opt/v": "[include]\n    path = ~/.b\n",
            },
            [],
            id="both_files_one_level_below_the_home",
        ),
        pytest.param(
            {"opt/v": "[include]\n    path = /opt/x\n"},
            [],
            id="cycle_back_into_the_file",
        ),
        pytest.param(
            {"opt/v": "[include]\n    path = /opt/n1\n", **_chain(_MAX_INCLUDE_DEPTH)},
            [],
            id="cut_at_the_depth_limit",
        ),
    ],
)
def test_file_every_account_includes_is_walked_once_for_all_of_them(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    additions: dict[str, str],
    home_rows: list[str],
) -> None:
    """The include lines of a file every account includes are followed once."""
    files = {"etc/passwd": _accounts(_MANY_ACCOUNTS), **_taking_turns()}
    for path, text in additions.items():
        files[path] = files.get(path, "") + text
    for n in range(_MANY_ACCOUNTS):
        files[f"home/u{n}/.gitconfig"] = "[include]\n    path = /opt/x\n"
    context = linux_context(tmp_path, files)
    plugin = GitConfigCommand(context)
    resolved = _recorded(monkeypatch, plugin, "_real_path")

    findings = plugin.run()

    assert [f.path for f in findings] == [
        "/opt/y [core.pager]",
        "/opt/v [core.editor]",
        *home_rows,
    ]
    assert len(resolved) < _RESOLUTIONS_OF_TWO_WALKS


def test_file_named_again_higher_up_is_reused_where_nothing_was_cut(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A file read whole lower down is reused higher up, its lines followed once."""
    files = _taking_turns()
    for link in range(1, _LINKS_ABOVE_THE_SHARED_FILE + 1):
        following = (
            f"/opt/c{link + 1}" if link < _LINKS_ABOVE_THE_SHARED_FILE else "/opt/x"
        )
        files[f"opt/c{link}"] = f"[include]\n    path = {following}\n"
    files["home/alice/.gitconfig"] = (
        "[include]\n"
        + "".join(
            f"    path = /opt/c{link}\n"
            for link in range(1, _LINKS_ABOVE_THE_SHARED_FILE + 1)
        )
        + "    path = /opt/x\n"
    )
    context = linux_context(tmp_path, files)
    plugin = GitConfigCommand(context)
    resolved = _recorded(monkeypatch, plugin, "_real_path")

    findings = plugin.run()

    assert [f.path for f in findings] == ["/opt/y [core.pager]", "/opt/v [core.editor]"]
    assert len(resolved) < _RESOLUTIONS_OF_TWO_WALKS


def test_walk_left_past_the_cap_is_reused_as_it_was_left(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A file walked past the cap once is left as it was for every account."""
    monkeypatch.setattr(git_config, "_MAX_INCLUDE_PATHS", 2)
    files = {
        "etc/passwd": _TWO_USERS,
        "home/alice/.gitconfig": (
            "[include]\n    path = /opt/a.inc\n    path = /opt/s.inc\n"
        ),
        "home/bob/.gitconfig": "[include]\n    path = /opt/s.inc\n",
        "opt/s.inc": "[include]\n    path = /opt/b.inc\n",
        **{f"opt/{name}.inc": _pager(f"/opt/{name}") for name in "ab"},
    }
    context = linux_context(tmp_path, files)

    values = [finding.value for finding in GitConfigCommand(context).run()]

    assert values == ["/opt/a"]
    (failure,) = ledger.failures()
    assert (failure.artifact, failure.error) == (
        "/opt/s.inc",
        "more than 2 include paths were found, and the rest was left unread",
    )


@pytest.mark.parametrize(
    ("config", "rows"),
    [
        pytest.param(
            '[core "pager\0junk"]\n    anything = /opt/hidden-pager\n',
            [("/etc/gitconfig [core.pager]", "/opt/hidden-pager")],
            id="command_setting",
        ),
        pytest.param(
            '[alias "st\0x"]\n    z = !/opt/agent/st\n',
            [("/etc/gitconfig [alias.st]", "/opt/agent/st")],
            id="shell_alias",
        ),
        pytest.param(
            '[include "path\0"]\n    q = /opt/inc\n',
            [("/opt/inc [core.pager]", "/opt/agent/pager")],
            id="include",
        ),
        pytest.param(
            '[filter "lfs.clean\0"]\n    x = /opt/clean\n',
            [("/etc/gitconfig [filter.lfs.clean]", "/opt/clean")],
            id="driver_split_at_its_last_dot",
        ),
        pytest.param(
            '[filter "a\0b"]\n    clean = /opt/clean\n', [], id="driver_cut_to_a_key"
        ),
        pytest.param(
            '[includeIf "gitdir:/\0x"]\n    path = /opt/inc\n',
            [],
            id="condition_cut_to_a_key",
        ),
        pytest.param(
            '[core "Pager\0"]\n    x = /opt/hidden-pager\n', [], id="key_keeps_its_case"
        ),
        pytest.param(
            '[core "pager\\\0junk"]\n    x = /opt/hidden-pager\n',
            [("/etc/gitconfig [core.pager]", "/opt/hidden-pager")],
            id="escaped_nul_of_a_command_setting",
        ),
        pytest.param(
            '[include "path\\\0"]\n    q = /opt/inc\n',
            [("/opt/inc [core.pager]", "/opt/agent/pager")],
            id="escaped_nul_of_an_include",
        ),
        pytest.param(
            '[core "pager\\\\\0"]\n    x = /opt/hidden-pager\n',
            [],
            id="escaped_backslash_in_front_of_a_nul",
        ),
    ],
)
def test_nul_in_a_subsection_ends_the_name_of_its_settings(
    tmp_path: Path, config: str, rows: list[tuple[str, str]]
) -> None:
    """git ends a setting name at a NUL of its subsection and splits what is left."""
    files = {"etc/gitconfig": config, "opt/inc": _pager("/opt/agent/pager")}
    context = linux_context(tmp_path, files)

    findings = GitConfigCommand(context).run()

    assert [(f.path, f.value) for f in findings] == rows


@pytest.mark.parametrize(
    ("system_files", "system_row"),
    [
        pytest.param(
            {
                "etc/gitconfig": _pager("/opt/system-pager")
                + "[include]\n    path = ~/.agent.inc\n"
            },
            "/etc/gitconfig [core.pager]",
            id="in_the_system_file",
        ),
        pytest.param(
            {
                "etc/gitconfig": "[include]\n    path = /opt/shared.inc\n",
                "opt/shared.inc": _pager("/opt/system-pager")
                + "[include]\n    path = ~/.agent.inc\n",
            },
            "/opt/shared.inc [core.pager]",
            id="in_a_file_the_system_file_includes",
        ),
    ],
)
def test_tilde_include_of_the_system_file_is_read_in_each_home(
    tmp_path: Path, system_files: dict[str, str], system_row: str
) -> None:
    """Each account reads a ~/ include of the system file in its own home."""
    files = {
        **system_files,
        "root/.agent.inc": _pager("/opt/root-pager"),
        "home/alice/.agent.inc": _pager("/opt/alice-pager"),
    }
    context = linux_context(tmp_path, files)

    findings = GitConfigCommand(context).run()

    assert [(f.path, f.value, f.access_gained) for f in findings] == [
        (system_row, "/opt/system-pager", AccessLevel.ROOT),
        ("/root/.agent.inc [core.pager]", "/opt/root-pager", AccessLevel.ROOT),
        ("/home/alice/.agent.inc [core.pager]", "/opt/alice-pager", AccessLevel.USER),
    ]


def test_tilde_hook_folder_of_the_system_file_is_listed_in_each_home(
    tmp_path: Path,
) -> None:
    """A ~/ hook folder of the system file is each account's own; others stay root's."""
    config = (
        _hooks_path("/opt/hooks")
        + '[includeIf "gitdir:/a/"]\n    path = /opt/plain.inc\n'
        + '[includeIf "gitdir:/b/"]\n    path = /opt/home.inc\n'
    )
    files = {
        "etc/gitconfig": config,
        "opt/plain.inc": _hooks_path("/opt/more"),
        "opt/home.inc": _hooks_path("~/hooks"),
        "opt/hooks/pre-commit": _HOOK,
        "opt/more/pre-merge-commit": _HOOK,
        "root/hooks/pre-push": _HOOK,
        "home/alice/hooks/post-checkout": _HOOK,
    }
    context = linux_context(tmp_path, files)

    findings = GitConfigCommand(context).run()

    assert [(f.path, f.value, f.access_gained) for f in findings] == [
        (
            "/etc/gitconfig [core.hooksPath]",
            "/opt/hooks/pre-commit",
            AccessLevel.ROOT,
        ),
        (
            "/opt/plain.inc [core.hooksPath]",
            "/opt/more/pre-merge-commit",
            AccessLevel.ROOT,
        ),
        ("/opt/home.inc [core.hooksPath]", "/root/hooks/pre-push", AccessLevel.ROOT),
        (
            "/opt/home.inc [core.hooksPath]",
            "/home/alice/hooks/post-checkout",
            AccessLevel.USER,
        ),
    ]


@pytest.mark.parametrize(
    ("config_path", "include", "included", "row_file"),
    [
        pytest.param(
            "home/alice/.gitconfig",
            "./extra.inc",
            "home/alice/extra.inc",
            "/home/alice/./extra.inc",
            id="current_folder_part",
        ),
        pytest.param(
            "etc/gitconfig",
            "/opt//agent/gitconfig",
            "opt/agent/gitconfig",
            "/opt//agent/gitconfig",
            id="empty_part",
        ),
    ],
)
def test_included_file_is_named_as_its_include_line_spells_it(
    tmp_path: Path, config_path: str, include: str, included: str, row_file: str
) -> None:
    """A row names an included file by the path its line gives, as git names it."""
    files = {
        config_path: f"[include]\n    path = {include}\n",
        included: _pager("/opt/agent/pager"),
    }
    context = linux_context(tmp_path, files)

    (finding,) = GitConfigCommand(context).run()

    assert finding.path == f"{row_file} [core.pager]"
    assert [evidence.path for evidence in finding.time_evidence] == [row_file]


@pytest.mark.parametrize(
    ("section", "key"),
    [
        pytest.param("alias", "up", id="alias"),
        pytest.param("credential", "helper", id="credential_helper"),
    ],
)
def test_shell_mark_is_dropped_once(tmp_path: Path, section: str, key: str) -> None:
    """git drops one ! in front of a shell command, so a second one stays in it."""
    config = f"[{section}]\n    {key} = !!/opt/agent/run\n"
    context = linux_context(tmp_path, {"etc/gitconfig": config})

    (finding,) = GitConfigCommand(context).run()

    assert (finding.path, finding.value) == (
        f"/etc/gitconfig [{section}.{key}]",
        "!/opt/agent/run",
    )


def test_hook_folder_an_account_reaches_below_a_tilde_is_a_row_of_that_account(
    tmp_path: Path,
) -> None:
    """A file the system file names below a ~ include runs its hooks as the account."""
    context = linux_context(
        tmp_path,
        {
            "etc/passwd": (
                "root:x:0:0:root:/root:/bin/bash\n"
                "al:x:1000:1000:Al:/home/al:/bin/bash\n"
            ),
            "etc/gitconfig": "[include]\n    path = /opt/s\n    path = ~/.x\n",
            "home/al/.x": "[include]\n    path = /opt/s\n",
            "opt/s": "[core]\n    pager = /opt/pg\n    hooksPath = /opt/h\n",
            "opt/h/a": _HOOK,
        },
    )

    findings = GitConfigCommand(context).run()

    assert [(f.path, f.value, f.access_gained) for f in findings] == [
        ("/opt/s [core.pager]", "/opt/pg", AccessLevel.ROOT),
        ("/opt/s [core.hooksPath]", "/opt/h/a", AccessLevel.ROOT),
        ("/opt/s [core.pager]", "/opt/pg", AccessLevel.USER),
        ("/opt/s [core.hooksPath]", "/opt/h/a", AccessLevel.USER),
    ]


def test_walk_cut_by_an_open_file_is_walked_again_where_that_file_is_closed(
    tmp_path: Path,
) -> None:
    """A file whose include of an open file was skipped is read again higher up."""
    context = linux_context(
        tmp_path,
        {
            "home/alice/.gitconfig": (
                "[include]\n    path = /opt/f\n"
                + _hooks_path("/opt/z")
                + "[include]\n    path = /opt/d\n"
            ),
            "opt/f": _hooks_path("/opt/h") + "[include]\n    path = /opt/d\n",
            "opt/d": "[include]\n    path = /opt/f\n",
            "opt/h/pre-commit": _HOOK,
            "opt/z/pre-push": _HOOK,
        },
    )

    findings = GitConfigCommand(context).run()

    assert [(f.path, f.value) for f in findings] == [
        ("/opt/f [core.hooksPath]", "/opt/h/pre-commit")
    ]


def test_include_line_named_again_counts_where_it_last_stands(tmp_path: Path) -> None:
    """A folder named again replaces the ones before it, and later ones follow it."""
    condition = '[includeIf "gitdir:/w/"]\n'
    context = linux_context(
        tmp_path,
        {
            "home/alice/.gitconfig": (
                "[include]\n    path = ~/.a\n"
                f"{condition}    path = ~/.b\n"
                "[include]\n    path = ~/.a\n"
                f"{condition}    path = /opt/c\n"
                f"{condition}    path = ~/.b\n"
            ),
            "home/alice/.a": _hooks_path("/opt/ha"),
            "home/alice/.b": _hooks_path("/opt/hb"),
            "opt/c": _hooks_path("/opt/hc"),
            "opt/ha/pre-commit": _HOOK,
            "opt/hb/pre-push": _HOOK,
            "opt/hc/post-merge": _HOOK,
        },
    )

    findings = GitConfigCommand(context).run()

    assert [(f.path, f.value) for f in findings] == [
        ("/home/alice/.a [core.hooksPath]", "/opt/ha/pre-commit"),
        ("/opt/c [core.hooksPath]", "/opt/hc/post-merge"),
        ("/home/alice/.b [core.hooksPath]", "/opt/hb/pre-push"),
    ]
