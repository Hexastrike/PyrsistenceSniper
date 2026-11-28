"""Tests for the shell startup file checks (T1546.004): system and user files."""

from __future__ import annotations

import hashlib
from pathlib import Path

from pyrsistencesniper.core.models import AccessLevel
from pyrsistencesniper.plugins.linux.T1546.shell_startup import (
    ShellStartupSystem,
    ShellStartupUser,
)

from .conftest import linux_context

_STARTUP = "export PATH\n/opt/implant &\n"
_COMPILED = "compiled form of the startup file\n"


def test_system_files_and_profile_d_files_are_each_a_row(tmp_path: Path) -> None:
    """A listed file and each file directly inside /etc/profile.d is a row, as root."""
    context = linux_context(
        tmp_path,
        {
            "etc/profile": _STARTUP,
            "etc/profile.d/planted.sh": _STARTUP,
            "etc/bash.bashrc": _STARTUP,
        },
    )

    findings = ShellStartupSystem(context).run()

    assert [(f.path, f.value, f.resolve_target) for f in findings] == [
        ("/etc/profile",) * 3,
        ("/etc/profile.d/planted.sh",) * 3,
        ("/etc/bash.bashrc",) * 3,
    ]
    assert all(f.access_gained is AccessLevel.ROOT for f in findings)


def test_system_files_of_the_other_shells_are_rows(tmp_path: Path) -> None:
    """The system files of zsh, csh, ksh and fish are each one row."""
    context = linux_context(
        tmp_path,
        {
            "etc/zsh/zshenv": _STARTUP,
            "etc/csh.cshrc": _STARTUP,
            "etc/ksh.kshrc": _STARTUP,
            "etc/fish/conf.d/planted.fish": _STARTUP,
        },
    )

    paths = [finding.path for finding in ShellStartupSystem(context).run()]

    assert paths == [
        "/etc/zsh/zshenv",
        "/etc/csh.cshrc",
        "/etc/ksh.kshrc",
        "/etc/fish/conf.d/planted.fish",
    ]


def test_subfolder_of_a_startup_directory_is_skipped(tmp_path: Path) -> None:
    """A listed directory is read one level deep; a file in a subfolder is skipped."""
    context = linux_context(
        tmp_path,
        {
            "etc/profile.d/planted.sh": _STARTUP,
            "etc/profile.d/disabled/old.sh": _STARTUP,
        },
    )

    paths = [finding.path for finding in ShellStartupSystem(context).run()]

    assert paths == ["/etc/profile.d/planted.sh"]


def test_logout_file_row_says_a_shell_reads_it_at_logout(tmp_path: Path) -> None:
    """The row of a system logout file says that a shell reads it at logout."""
    context = linux_context(
        tmp_path,
        {
            "etc/bash.bash_logout": _STARTUP,
            "etc/zsh/zlogout": _STARTUP,
            "etc/zsh/zlogout.zwc": _COMPILED,
            "etc/csh.logout": _STARTUP,
        },
    )

    findings = ShellStartupSystem(context).run()

    assert [f.path for f in findings] == [
        "/etc/bash.bash_logout",
        "/etc/zsh/zlogout",
        "/etc/zsh/zlogout.zwc",
        "/etc/csh.logout",
    ]
    assert all("logs out" in f.description for f in findings)


def test_user_files_run_as_the_account_that_owns_them(tmp_path: Path) -> None:
    """Root's startup file runs as root, and a user's files run as that user."""
    context = linux_context(
        tmp_path,
        {
            "root/.bashrc": _STARTUP,
            "home/alice/.bashrc": _STARTUP,
            "home/alice/.profile": _STARTUP,
        },
    )

    findings = ShellStartupUser(context).run()

    assert [(f.path, f.value, f.access_gained) for f in findings] == [
        ("/root/.bashrc", "/root/.bashrc", AccessLevel.ROOT),
        ("/home/alice/.profile", "/home/alice/.profile", AccessLevel.USER),
        ("/home/alice/.bashrc", "/home/alice/.bashrc", AccessLevel.USER),
    ]


def test_user_files_of_the_other_shells_are_rows(tmp_path: Path) -> None:
    """A user's zsh, csh, ksh and fish files are each one row."""
    context = linux_context(
        tmp_path,
        {
            "home/alice/.zshrc": _STARTUP,
            "home/alice/.cshrc": _STARTUP,
            "home/alice/.kshrc": _STARTUP,
            "home/alice/.config/fish/config.fish": _STARTUP,
            "home/alice/.config/fish/conf.d/planted.fish": _STARTUP,
        },
    )

    paths = [finding.path for finding in ShellStartupUser(context).run()]

    assert paths == [
        "/home/alice/.zshrc",
        "/home/alice/.cshrc",
        "/home/alice/.kshrc",
        "/home/alice/.config/fish/config.fish",
        "/home/alice/.config/fish/conf.d/planted.fish",
    ]


def test_compiled_zsh_startup_file_is_a_row_beside_the_file(tmp_path: Path) -> None:
    """zsh runs a newer .zwc copy of a startup file, so the copy is a row as well."""
    context = linux_context(
        tmp_path,
        {
            "etc/zshenv.zwc": _COMPILED,
            "etc/zsh/zshrc.zwc": _COMPILED,
            "home/alice/.zshrc": _STARTUP,
            "home/alice/.zshrc.zwc": _COMPILED,
            "home/alice/.zlogout.zwc": _COMPILED,
        },
    )

    system = ShellStartupSystem(context).run()
    user = ShellStartupUser(context).run()

    assert [(f.path, f.access_gained) for f in system] == [
        ("/etc/zshenv.zwc", AccessLevel.ROOT),
        ("/etc/zsh/zshrc.zwc", AccessLevel.ROOT),
    ]
    assert [(f.path, f.access_gained) for f in user] == [
        ("/home/alice/.zshrc", AccessLevel.USER),
        ("/home/alice/.zshrc.zwc", AccessLevel.USER),
        ("/home/alice/.zlogout.zwc", AccessLevel.USER),
    ]


def test_bash_completion_files_of_an_account_are_rows(tmp_path: Path) -> None:
    """The two files bash-completion sources for an account are each one row."""
    context = linux_context(
        tmp_path,
        {
            "root/.bash_completion": _STARTUP,
            "home/alice/.bash_completion": _STARTUP,
            "home/alice/.config/bash_completion": _STARTUP,
        },
    )

    findings = ShellStartupUser(context).run()

    assert [(f.path, f.access_gained) for f in findings] == [
        ("/root/.bash_completion", AccessLevel.ROOT),
        ("/home/alice/.bash_completion", AccessLevel.USER),
        ("/home/alice/.config/bash_completion", AccessLevel.USER),
    ]


def test_fish_vendor_snippet_folders_are_read(tmp_path: Path) -> None:
    """A snippet in a vendor folder of fish is a row, for the host or one account."""
    context = linux_context(
        tmp_path,
        {
            "usr/share/fish/vendor_conf.d/planted.fish": _STARTUP,
            "usr/local/share/fish/vendor_conf.d/planted.fish": _STARTUP,
            "home/alice/.local/share/fish/vendor_conf.d/planted.fish": _STARTUP,
        },
    )

    system = ShellStartupSystem(context).run()
    user = ShellStartupUser(context).run()

    assert [(f.path, f.access_gained) for f in system] == [
        ("/usr/local/share/fish/vendor_conf.d/planted.fish", AccessLevel.ROOT),
        ("/usr/share/fish/vendor_conf.d/planted.fish", AccessLevel.ROOT),
    ]
    assert [(f.path, f.access_gained) for f in user] == [
        (
            "/home/alice/.local/share/fish/vendor_conf.d/planted.fish",
            AccessLevel.USER,
        ),
    ]


def test_file_outside_the_lists_yields_nothing(tmp_path: Path) -> None:
    """A file no shell reads at startup, such as .vimrc, yields no finding."""
    context = linux_context(
        tmp_path,
        {"home/alice/.vimrc": "set nocompatible\n", "etc/environment": "LANG=C\n"},
    )

    assert ShellStartupSystem(context).run() == []
    assert ShellStartupUser(context).run() == []


def test_startup_file_is_what_resolution_inspects(tmp_path: Path) -> None:
    """The finding names the file as resolve target, so resolution hashes that file."""
    context = linux_context(tmp_path, {"home/alice/.bashrc": _STARTUP})

    (finding,) = ShellStartupUser(context).run()
    resolved = context.resolve(finding)

    assert finding.resolve_target == "/home/alice/.bashrc"
    assert resolved.exists is True
    assert resolved.sha256 == hashlib.sha256(_STARTUP.encode()).hexdigest()


def test_host_without_startup_files_yields_no_findings(tmp_path: Path) -> None:
    """A host without shell startup files yields no findings."""
    context = linux_context(tmp_path, {})

    assert ShellStartupSystem(context).run() == []
    assert ShellStartupUser(context).run() == []
