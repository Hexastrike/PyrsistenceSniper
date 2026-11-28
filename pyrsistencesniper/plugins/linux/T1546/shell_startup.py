"""Detection for shell startup files."""

from __future__ import annotations

from pyrsistencesniper.core.models import CheckDefinition
from pyrsistencesniper.linux.engine import FileTarget
from pyrsistencesniper.plugins import register_plugin
from pyrsistencesniper.plugins.linux.base import LinuxPlugin

_ZSH_STARTUP_FILES = ("zshenv", "zprofile", "zshrc", "zlogin", "zlogout")
_ZSH_SOURCE_AND_COMPILED_SUFFIXES = ("", ".zwc")


@register_plugin
class ShellStartupSystem(LinuxPlugin):
    """Detects the startup files every account's shell reads."""

    definition = CheckDefinition(
        id="shell_startup_system",
        technique="System Shell Startup File",
        mitre_id="T1546.004",
        description=(
            "A shell reads this file when any account logs in, logs out or opens a "
            "shell, so every command in it runs as that account, root included."
        ),
        targets=(
            FileTarget(
                paths=(
                    "/etc/profile",
                    "/etc/profile.d",
                    "/etc/bash.bashrc",
                    "/etc/bashrc",
                    "/etc/bash.bash_logout",
                    "/etc/bash_completion.d",
                    *(
                        f"{folder}/{name}{suffix}"
                        for folder in ("/etc", "/etc/zsh")
                        for name in _ZSH_STARTUP_FILES
                        for suffix in _ZSH_SOURCE_AND_COMPILED_SUFFIXES
                    ),
                    "/etc/csh.cshrc",
                    "/etc/csh.login",
                    "/etc/csh.logout",
                    "/etc/ksh.kshrc",
                    "/etc/fish/config.fish",
                    "/etc/fish/conf.d",
                    "/usr/local/share/fish/vendor_conf.d",
                    "/usr/share/fish/vendor_conf.d",
                ),
            ),
        ),
    )


@register_plugin
class ShellStartupUser(LinuxPlugin):
    """Detects the startup files one account's shell reads."""

    definition = CheckDefinition(
        id="shell_startup_user",
        technique="User Shell Startup File",
        mitre_id="T1546.004",
        description=(
            "The account's shell reads this file at login, at logout or whenever "
            "a shell opens, so every command in it runs as that account."
        ),
        targets=(
            FileTarget(
                paths=(
                    ".profile",
                    ".bash_profile",
                    ".bash_login",
                    ".bashrc",
                    ".bash_logout",
                    ".bash_completion",
                    ".config/bash_completion",
                    *(
                        f".{name}{suffix}"
                        for name in _ZSH_STARTUP_FILES
                        for suffix in _ZSH_SOURCE_AND_COMPILED_SUFFIXES
                    ),
                    ".cshrc",
                    ".tcshrc",
                    ".login",
                    ".logout",
                    ".kshrc",
                    ".config/fish/config.fish",
                    ".config/fish/conf.d",
                    ".local/share/fish/vendor_conf.d",
                ),
                per_user=True,
            ),
        ),
    )
