"""Tests for the dynamic linker preload checks (T1574.006)."""

from __future__ import annotations

import hashlib
from pathlib import Path

import pytest
from pyrsistencesniper.core import ledger
from pyrsistencesniper.core.models import AccessLevel
from pyrsistencesniper.linux.context import LinuxContext
from pyrsistencesniper.plugins.linux.T1574 import dynamic_linker
from pyrsistencesniper.plugins.linux.T1574.dynamic_linker import (
    LdPreloadVariable,
    LdSoPreload,
)

from .conftest import linux_context
from .trees import linked_context

_ENVIRONMENT = "etc/environment"
_SERVICE_UNIT = "etc/systemd/system/x.service"
_SSH_USER_ENVIRONMENT = "home/alice/.ssh/environment"
_PAM_SSHD = "etc/pam.d/sshd"
_PAM_LOGIN = "etc/pam.d/login"
_SSHD_CONFIG = "etc/ssh/sshd_config"
_USER_FILE = "home/alice/.pam_environment"
_DEFAULT_CRON = "etc/default/cron"
_DEFAULT_HOOK = "etc/default/hook"
_DEFAULT_HOP = "etc/default/hop"
_DEFAULT_LOCALE = "etc/default/locale"
_SYSTEM_MANAGER = "etc/systemd/system.conf"
_PAM_ENV_CONF = "etc/security/pam_env.conf"
_LD_SO_PRELOAD = "etc/ld.so.preload"
_ENVIRONMENT_DROP_IN = "etc/environment.d/50-hook.conf"
_DEBIAN_ENVIRONMENT_LINK = "usr/lib/environment.d/99-environment.conf"
_CRON_SERVICE = "usr/lib/systemd/system/cron.service"

_UNIT = """\
[Service]
Environment=LD_PRELOAD=/x.so
ExecStart=/usr/bin/x
"""
_PLAIN_SERVICE = "[Service]\nExecStart=/opt/x\n"
_HOOK = "/usr/local/lib/libhook.so"
_MANAGER = f"""\
[Manager]
DefaultEnvironment=LD_PRELOAD={_HOOK}
"""
_MANAGER_PRELOADING_X = "[Manager]\nDefaultEnvironment=LD_PRELOAD=/x.so\n"
_CRON_UNIT = """\
[Service]
EnvironmentFile=-/etc/default/cron
ExecStart=/usr/sbin/cron -f
"""
_NAMED_BY_UNIT = (
    "{file} names this file in EnvironmentFile=, so the dynamic linker loads "
    "the named library into every program its unit starts."
)
_UNIT_PATTERN_PAST_SHARED_BOUNDS = (
    "names an EnvironmentFile= pattern left unread past the bounds all units "
    "share: 1024 patterns, 16 of them with wildcards, and 4096 folders and "
    "names looked at"
)
_PAM_ENV_FILE_PAST_SHARED_BOUND = (
    "holds a pam_env line naming a file left unread past the 16 files all "
    "pam_env lines may name together"
)
_PERMITTED = "PermitUserEnvironment yes\n"
_SSH_ENVIRONMENT = "LD_PRELOAD=/a.so\nLD_AUDIT=/b.so\n"
_PRELOAD = ["LD_PRELOAD=/a.so"]
_AUDIT = ["LD_AUDIT=/b.so"]
_BOTH = [*_PRELOAD, *_AUDIT]


def _record_listings(
    context: LinuxContext, monkeypatch: pytest.MonkeyPatch
) -> list[str]:
    """Return the list of directories the image lists from now on, kept up to date."""
    listed: list[str] = []
    list_names = context.filesystem.list_names

    def recorded(path: str) -> list[str]:
        """Note the directory a check lists, then list it as the image does."""
        listed.append(path)
        return list_names(path)

    monkeypatch.setattr(context.filesystem, "list_names", recorded)
    return listed


def test_preload_file_lists_one_library_per_row(tmp_path: Path) -> None:
    """Libraries separated by blanks, colons and line ends are one row each."""
    context = linux_context(
        tmp_path,
        {_LD_SO_PRELOAD: "/usr/lib/a.so /usr/lib/b.so:/usr/lib/c.so\n/usr/lib/d.so\n"},
    )

    findings = LdSoPreload(context).run()

    assert [(f.path, f.value, f.resolve_target) for f in findings] == [
        (f"/{_LD_SO_PRELOAD}", "/usr/lib/a.so", "/usr/lib/a.so"),
        (f"/{_LD_SO_PRELOAD}", "/usr/lib/b.so", "/usr/lib/b.so"),
        (f"/{_LD_SO_PRELOAD}", "/usr/lib/c.so", "/usr/lib/c.so"),
        (f"/{_LD_SO_PRELOAD}", "/usr/lib/d.so", "/usr/lib/d.so"),
    ]
    assert all(f.access_gained is AccessLevel.ROOT for f in findings)
    assert all(f.command == "" for f in findings)


@pytest.mark.parametrize(
    ("text", "libraries"),
    [
        pytest.param(
            "# loaded into every program\n/usr/lib/a.so # /usr/lib/b.so\n",
            ["/usr/lib/a.so", "#", "/usr/lib/b.so"],
            id="second_comment_past_the_bytes_left",
        ),
        pytest.param("#x\n/a.so #c\n", ["/a.so", "c"], id="comment_cut_short"),
        pytest.param(
            "/a.so # c1\n/b.so # c2\n/c.so # c3\n",
            ["/a.so", "/b.so", "/c.so", "#", "c3"],
            id="third_comment_left_in_place",
        ),
        pytest.param("x#\n/a#b\xe9\n", ["x", "/a", "\\xa9"], id="bytes_counted"),
    ],
)
def test_preload_file_comments_are_blanked_the_way_ld_so_blanks_them(
    tmp_path: Path, text: str, libraries: list[str]
) -> None:
    """ld.so blanks a comment within the bytes left past the comments before it."""
    context = linux_context(tmp_path, {_LD_SO_PRELOAD: text})

    values = [finding.value for finding in LdSoPreload(context).run()]

    assert values == libraries


@pytest.mark.parametrize(
    ("text", "libraries"),
    [
        pytest.param("/a.so\x00/b.so\n", ["/a.so"], id="list_ends_at_a_nul"),
        pytest.param(
            "/a.so\x00junk /b.so", ["/a.so", "/b.so"], id="last_name_read_apart"
        ),
        pytest.param(
            "/x.so /a.so\x00/b.so", ["/x.so", "/a.so"], id="last_name_ends_at_a_nul"
        ),
        pytest.param("/a.so", ["/a.so"], id="one_name_without_a_separator"),
        pytest.param("", [], id="empty_file"),
    ],
)
def test_preload_file_names_end_at_a_nul_byte(
    tmp_path: Path, text: str, libraries: list[str]
) -> None:
    """ld.so reads the list and a last name without a separator up to a NUL each."""
    context = linux_context(tmp_path, {_LD_SO_PRELOAD: text})

    values = [finding.value for finding in LdSoPreload(context).run()]

    assert values == libraries


def test_preload_file_padded_past_the_size_limit_is_recorded_as_lost(
    tmp_path: Path,
) -> None:
    """An oversized preload file yields no row and is named in the ledger."""
    padded = "/usr/lib/a.so\n" + "#" * (1 << 20)
    context = linux_context(tmp_path, {_LD_SO_PRELOAD: padded})

    assert LdSoPreload(context).run() == []
    (failure,) = ledger.failures()
    assert (failure.check_id, failure.artifact) == (
        "ld_so_preload",
        f"/{_LD_SO_PRELOAD}",
    )


@pytest.mark.parametrize(
    ("text", "libraries"),
    [
        pytest.param("/a.so\t/b.so\n", ["/a.so", "/b.so"], id="tab"),
        pytest.param("/a.so\r\n", ["/a.so\r"], id="carriage_return_kept"),
        pytest.param("/lib/a\xa0b.so\n", ["/lib/a\xa0b.so"], id="no_break_space_kept"),
        pytest.param(
            "# note\r/a.so\n/b.so\n", ["/b.so"], id="comment_up_to_the_line_feed"
        ),
    ],
)
def test_preload_file_is_split_where_ld_so_splits_it(
    tmp_path: Path, text: str, libraries: list[str]
) -> None:
    """ld.so splits the list at blanks, tabs, line feeds and colons alone."""
    context = linux_context(tmp_path, {_LD_SO_PRELOAD: text})

    values = [finding.value for finding in LdSoPreload(context).run()]

    assert values == libraries


@pytest.mark.parametrize(
    ("path", "text"),
    [
        (_ENVIRONMENT, "LD_PRELOAD=/x.so\n"),
        (_ENVIRONMENT_DROP_IN, "LD_PRELOAD=/x.so\n"),
        ("usr/lib/environment.d/50-hook.conf", "LD_PRELOAD=/x.so\n"),
        (_SYSTEM_MANAGER, _MANAGER_PRELOADING_X),
        ("etc/systemd/system.conf.d/hook.conf", _MANAGER_PRELOADING_X),
        ("etc/systemd/user.conf", _MANAGER_PRELOADING_X),
        ("etc/systemd/user.conf.d/hook.conf", _MANAGER_PRELOADING_X),
    ],
)
def test_assignment_in_a_system_wide_file_is_a_row_as_root(
    tmp_path: Path, path: str, text: str
) -> None:
    """A system-wide settings file that sets the variable is a row for its library."""
    context = linux_context(tmp_path, {path: text})

    (finding,) = LdPreloadVariable(context).run()

    assert (finding.path, finding.value) == (f"/{path}", "LD_PRELOAD=/x.so")
    assert (finding.resolve_target, finding.command) == ("/x.so", "")
    assert finding.access_gained is AccessLevel.ROOT


def test_quoted_list_is_one_row_per_library(tmp_path: Path) -> None:
    """An exported, quoted value that lists two libraries yields a row for each."""
    context = linux_context(tmp_path, {_ENVIRONMENT: 'export LD_AUDIT="/a.so:/b.so"\n'})

    findings = LdPreloadVariable(context).run()

    assert [(f.value, f.resolve_target) for f in findings] == [
        ("LD_AUDIT=/a.so", "/a.so"),
        ("LD_AUDIT=/b.so", "/b.so"),
    ]


def test_pam_env_form_sets_the_variable(tmp_path: Path) -> None:
    """The DEFAULT= and OVERRIDE= forms of pam_env.conf set the variable as well."""
    context = linux_context(
        tmp_path, {_PAM_ENV_CONF: "LD_PRELOAD DEFAULT=/x.so\nLD_AUDIT OVERRIDE=/y.so\n"}
    )

    findings = LdPreloadVariable(context).run()

    assert [(f.path, f.value) for f in findings] == [
        (f"/{_PAM_ENV_CONF}", "LD_PRELOAD=/x.so"),
        (f"/{_PAM_ENV_CONF}", "LD_AUDIT=/y.so"),
    ]


def test_per_user_environment_file_takes_the_access_of_its_account(
    tmp_path: Path,
) -> None:
    """A file below a home directory is a row with the access of its account."""
    context = linux_context(
        tmp_path,
        {
            _PAM_LOGIN: "session required pam_env.so user_readenv=1\n",
            _SSHD_CONFIG: "PermitUserEnvironment yes\n",
            "root/.pam_environment": "LD_PRELOAD DEFAULT=/root/r.so\n",
            _SSH_USER_ENVIRONMENT: "LD_PRELOAD=/home/alice/a.so\n",
            "home/alice/.config/environment.d/hook.conf": "LD_AUDIT=/opt/b.so\n",
        },
    )

    findings = LdPreloadVariable(context).run()

    assert [(f.path, f.access_gained) for f in findings] == [
        ("/home/alice/.config/environment.d/hook.conf", AccessLevel.USER),
        ("/root/.pam_environment", AccessLevel.ROOT),
        (f"/{_SSH_USER_ENVIRONMENT}", AccessLevel.USER),
    ]


def test_unit_environment_setting_is_labelled_in_the_path(tmp_path: Path) -> None:
    """A service unit or drop-in that sets the variable is labelled [Environment]."""
    context = linux_context(
        tmp_path,
        {
            _SERVICE_UNIT: _UNIT,
            "etc/systemd/system/cron.service.d/hook.conf": (
                '[Service]\nEnvironment="LD_AUDIT=/opt/hook.so" "LANG=C"\n'
            ),
        },
    )

    findings = LdPreloadVariable(context).run()

    assert [(f.path, f.value, f.access_gained) for f in findings] == [
        (
            "/etc/systemd/system/cron.service.d/hook.conf [Environment]",
            "LD_AUDIT=/opt/hook.so",
            AccessLevel.ROOT,
        ),
        (
            "/etc/systemd/system/x.service [Environment]",
            "LD_PRELOAD=/x.so",
            AccessLevel.ROOT,
        ),
    ]


def test_masked_unit_is_left_out(tmp_path: Path) -> None:
    """A unit masked by a link to /dev/null yields no finding."""
    context = linked_context(
        tmp_path,
        {"usr/lib/systemd/system/x.service": _UNIT},
        {f"/{_SERVICE_UNIT}": "/dev/null"},
    )

    assert LdPreloadVariable(context).run() == []


def test_library_named_without_a_directory_has_no_resolve_target(
    tmp_path: Path,
) -> None:
    """A bare library name is reported as written, with an empty resolve target."""
    context = linux_context(tmp_path, {_ENVIRONMENT: "LD_PRELOAD=libhook.so\n"})

    (finding,) = LdPreloadVariable(context).run()

    assert (finding.value, finding.resolve_target) == ("LD_PRELOAD=libhook.so", "")


def test_preloaded_library_is_the_file_resolution_inspects(tmp_path: Path) -> None:
    """Resolution hashes the library the variable names and finds no launcher."""
    context = linux_context(
        tmp_path,
        {
            _ENVIRONMENT: f"LD_PRELOAD={_HOOK}\n",
            _HOOK[1:]: "elf",
        },
    )

    (finding,) = LdPreloadVariable(context).run()
    resolved = context.resolve(finding)

    assert (resolved.exists, resolved.launcher) == (True, "")
    assert resolved.sha256 == hashlib.sha256(b"elf").hexdigest()


def test_other_variables_and_commented_lines_yield_no_finding(tmp_path: Path) -> None:
    """Other variables, other unit settings and commented lines yield no finding."""
    context = linux_context(
        tmp_path,
        {
            _ENVIRONMENT: (
                "PATH=/usr/local/bin:/usr/bin\nLD_LIBRARY_PATH=/opt/lib\n"
                "OLD_LD_PRELOAD=/usr/lib/old.so\n# LD_PRELOAD=/x.so\nLD_PRELOAD=\n"
            ),
            _SERVICE_UNIT: (
                "[Service]\nEnvironment=LANG=C\nUnsetEnvironment=LD_PRELOAD=/x.so\n"
            ),
        },
    )

    assert LdPreloadVariable(context).run() == []


def test_file_reached_through_a_link_is_reported_once(tmp_path: Path) -> None:
    """Debian links an environment.d file to /etc/environment, which counts once."""
    context = linked_context(
        tmp_path,
        {_ENVIRONMENT: "LD_PRELOAD=/x.so\n"},
        {f"/{_DEBIAN_ENVIRONMENT_LINK}": "../../../etc/environment"},
    )

    paths = [finding.path for finding in LdPreloadVariable(context).run()]

    assert paths == [f"/{_ENVIRONMENT}"]


def test_settings_file_padded_past_the_size_limit_is_recorded_as_lost(
    tmp_path: Path,
) -> None:
    """An oversized environment file costs its settings and is named in the ledger."""
    padded = "LD_PRELOAD=/x.so\n" + "#" * (1 << 20)
    context = linux_context(tmp_path, {_ENVIRONMENT: padded})

    assert LdPreloadVariable(context).run() == []
    (failure,) = ledger.failures()
    assert (failure.check_id, failure.artifact) == (
        "ld_preload_variable",
        f"/{_ENVIRONMENT}",
    )
    assert "exceeds 1048576 bytes" in failure.error


def test_host_without_linker_settings_yields_no_findings(tmp_path: Path) -> None:
    """A host without a preload file and a preload variable yields no findings."""
    context = linux_context(tmp_path, {})

    assert LdSoPreload(context).run() == []
    assert LdPreloadVariable(context).run() == []


@pytest.mark.parametrize(
    ("path", "text", "libraries"),
    [
        pytest.param(
            _ENVIRONMENT,
            "LD_PRELOAD DEFAULT= OVERRIDE=/y.so",
            ["/y.so"],
            id="override",
        ),
        pytest.param(
            _ENVIRONMENT,
            "LD_PRELOAD DEFAULT=/x.so OVERRIDE=/y.so",
            ["/y.so"],
            id="both",
        ),
        pytest.param(
            _ENVIRONMENT, "LD_PRELOAD=/a.so /b.so", ["/a.so", "/b.so"], id="blank"
        ),
        pytest.param(
            _ENVIRONMENT, "LD_PRELOAD=/a.so # loader", ["/a.so"], id="comment"
        ),
        pytest.param(_ENVIRONMENT, "LD_PRELOAD = /a.so", [], id="blank_before_equals"),
        pytest.param(
            _ENVIRONMENT,
            'LD_PRELOAD="/a.so" ',
            ['/a.so"'],
            id="quote_before_a_blank_kept",
        ),
        pytest.param(
            _ENVIRONMENT,
            "LD_PRELOAD='/a.so\"",
            ["/a.so"],
            id="quotes_of_either_kind_cut",
        ),
        pytest.param(
            _ENVIRONMENT,
            "LD_PRELOAD=/a.so'",
            ["/a.so'"],
            id="closing_quote_alone_kept",
        ),
        pytest.param(
            _ENVIRONMENT,
            "LD_PRELOAD DEFAULT='/a.so'",
            ["'/a.so'"],
            id="single_quotes_of_the_conf_syntax_kept",
        ),
        pytest.param(
            _ENVIRONMENT,
            "export\tLD_PRELOAD=/a.so",
            [],
            id="export_before_a_tab",
        ),
        pytest.param(
            _SYSTEM_MANAGER,
            '[Manager]\nDefaultEnvironment=LANG=C "LD_PRELOAD=/a.so /b.so"',
            ["/a.so", "/b.so"],
            id="manager_setting",
        ),
        pytest.param(
            _SYSTEM_MANAGER,
            "[Manager]\nDefaultEnvironment=LD_PRELOAD=/a.so 'x",
            ["/a.so"],
            id="quote",
        ),
    ],
)
def test_assignment_is_read_in_the_form_its_file_uses(
    tmp_path: Path, path: str, text: str, libraries: list[str]
) -> None:
    """Each file format states the variable its own way, and every library counts."""
    context = linux_context(tmp_path, {path: text + "\n"})

    findings = LdPreloadVariable(context).run()

    assert [finding.value.partition("=")[2] for finding in findings] == libraries


@pytest.mark.parametrize(
    ("text", "libraries"),
    [
        pytest.param(
            "LD_PRELOAD DEFAULT=/c.so # note", [], id="blank_before_a_comment"
        ),
        pytest.param("LD_PRELOAD DEFAULT=/d.so# note", ["/d.so"], id="comment_at_once"),
        pytest.param("LD_PRELOAD DEFAULT=/u.so  ", [], id="trailing_blanks"),
        pytest.param(
            "LD_PRELOAD DEFAULT=/q.so junk\nLD_AUDIT DEFAULT=/b.so",
            ["/b.so"],
            id="bogus_word_then_a_good_line",
        ),
        pytest.param(
            'LD_PRELOAD DEFAULT="/s.so OVERRIDE=/t.so', [], id="unterminated_quote"
        ),
        pytest.param('LD_PRELOAD DEFAULT="/t"x', [], id="text_after_the_quote"),
        pytest.param(
            'LD_PRELOAD OVERRIDE="/a.so /b.so"\tDEFAULT=/c.so',
            ["/a.so", "/b.so"],
            id="quoted_value_then_an_option",
        ),
    ],
)
def test_pam_env_conf_line_sets_what_pam_env_parses(
    tmp_path: Path, text: str, libraries: list[str]
) -> None:
    """A conf line sets its values only when pam_env parses the whole line."""
    context = linux_context(tmp_path, {_PAM_ENV_CONF: text + "\n"})

    findings = LdPreloadVariable(context).run()

    assert [finding.resolve_target for finding in findings] == libraries


@pytest.mark.parametrize(
    ("text", "libraries"),
    [
        pytest.param(
            "LD_PRELOAD DEFAULT=/a.so DEFAULT=/b.so", ["/b.so"], id="last_default"
        ),
        pytest.param(
            "LD_PRELOAD OVERRIDE=/a.so OVERRIDE=/b.so", ["/b.so"], id="last_override"
        ),
        pytest.param(
            "LD_PRELOAD DEFAULT=/a.so DEFAULT=", ["/a.so"], id="empty_run_kept_out"
        ),
        pytest.param(
            'LD_PRELOAD DEFAULT=/a.so DEFAULT=""', [], id="empty_quotes_set_empty"
        ),
        pytest.param(
            'LD_PRELOAD DEFAULT="/a.so" DEFAULT=',
            [],
            id="empty_run_after_quotes_sets_empty",
        ),
        pytest.param(
            'LD_PRELOAD DEFAULT=/a.so OVERRIDE=""', ["/a.so"], id="empty_override"
        ),
        pytest.param(
            "LD_PRELOAD DEFAULT=/a.so OVERRIDE=${HOOK}",
            ["/a.so", "${HOOK}"],
            id="override_of_a_variable",
        ),
        pytest.param(
            "LD_PRELOAD DEFAULT=/a.so OVERRIDE=@{HOME}/b.so",
            ["/a.so", "@{HOME}/b.so"],
            id="override_of_an_item",
        ),
        pytest.param(
            "LD_PRELOAD OVERRIDE=\\ DEFAULT=/a.so",
            ["/a.so"],
            id="override_of_a_lone_backslash",
        ),
        pytest.param(
            "LD_PRELOAD DEFAULT=\\ OVERRIDE=${HOOK}",
            ["${HOOK}"],
            id="default_of_a_lone_backslash",
        ),
    ],
)
def test_pam_env_conf_line_sets_the_override_or_else_the_default(
    tmp_path: Path, text: str, libraries: list[str]
) -> None:
    """pam_env keeps the last run of each option and sets a non-empty OVERRIDE."""
    context = linux_context(tmp_path, {_PAM_ENV_CONF: text + "\n"})

    findings = LdPreloadVariable(context).run()

    assert [finding.value.partition("=")[2] for finding in findings] == libraries


def test_pam_env_line_ends_at_a_nul_byte(tmp_path: Path) -> None:
    """pam_env reads a line up to its NUL byte and goes on with the next line."""
    text = "LD_PRELOAD=/a.so\x00junk\nLD_AUDIT=/b.so\n"
    context = linux_context(tmp_path, {_ENVIRONMENT: text})

    values = [finding.value for finding in LdPreloadVariable(context).run()]

    assert values == ["LD_PRELOAD=/a.so", "LD_AUDIT=/b.so"]


@pytest.mark.parametrize(
    ("path", "text"),
    [
        pytest.param(
            _ENVIRONMENT,
            f"DefaultEnvironment=LD_PRELOAD={_HOOK}\n",
            id="manager_setting_in_a_pam_env_file",
        ),
        pytest.param(
            _SYSTEM_MANAGER,
            f"[Manager]\nLD_PRELOAD={_HOOK}\n",
            id="assignment_in_a_manager_file",
        ),
        pytest.param(
            _SYSTEM_MANAGER,
            f"[Manager]\nLD_PRELOAD DEFAULT={_HOOK}\n",
            id="pam_env_line_in_a_manager_file",
        ),
        pytest.param(
            _SYSTEM_MANAGER,
            f"DefaultEnvironment=LD_PRELOAD={_HOOK}\n",
            id="manager_setting_outside_a_section",
        ),
        pytest.param(
            _SYSTEM_MANAGER,
            f"[Service]\nDefaultEnvironment=LD_PRELOAD={_HOOK}\n",
            id="manager_setting_in_another_section",
        ),
    ],
)
def test_setting_in_a_syntax_its_program_ignores_yields_no_finding(
    tmp_path: Path, path: str, text: str
) -> None:
    """pam_env and the systemd manager each take their own syntax and section."""
    context = linux_context(tmp_path, {path: text})

    assert LdPreloadVariable(context).run() == []


def test_unit_assignment_in_quotes_names_every_library(tmp_path: Path) -> None:
    """A quoted assignment of a unit may list several libraries, one row each."""
    unit = '[Service]\nEnvironment=LANG=C "LD_PRELOAD=/a.so /b.so"\nExecStart=/opt/x\n'
    context = linux_context(tmp_path, {_SERVICE_UNIT: unit})

    values = [finding.value for finding in LdPreloadVariable(context).run()]

    assert values == ["LD_PRELOAD=/a.so", "LD_PRELOAD=/b.so"]


@pytest.mark.parametrize(
    "path",
    [
        "run/systemd/system.conf",
        "usr/local/lib/systemd/system.conf",
        "usr/lib/systemd/system.conf",
        "run/systemd/system.conf.d/10-hook.conf",
        "usr/local/lib/systemd/system.conf.d/10-hook.conf",
        "usr/lib/systemd/system.conf.d/10-hook.conf",
        "run/systemd/user.conf.d/10-hook.conf",
        "usr/local/lib/systemd/user.conf.d/10-hook.conf",
        "usr/lib/systemd/user.conf.d/10-hook.conf",
    ],
)
def test_manager_setting_below_run_and_usr_is_a_row(tmp_path: Path, path: str) -> None:
    """systemd reads manager settings from /run and both /usr trees as well."""
    context = linux_context(tmp_path, {path: _MANAGER})

    findings = LdPreloadVariable(context).run()

    assert [(f.path, f.value, f.access_gained) for f in findings] == [
        (f"/{path}", f"LD_PRELOAD={_HOOK}", AccessLevel.ROOT)
    ]


@pytest.mark.parametrize(
    "path",
    [
        "run/systemd/user.conf",
        "usr/local/lib/systemd/user.conf",
        "usr/lib/systemd/user.conf",
    ],
)
def test_user_manager_file_below_run_and_usr_yields_no_finding(
    tmp_path: Path, path: str
) -> None:
    """The user manager reads its main file from a home and /etc alone."""
    context = linux_context(tmp_path, {path: _MANAGER})

    assert LdPreloadVariable(context).run() == []


def test_user_manager_drop_in_of_a_home_is_a_row_with_its_access(
    tmp_path: Path,
) -> None:
    """The user manager of a home reads the drop-ins of its user.conf.d folder."""
    context = linux_context(
        tmp_path,
        {
            "home/alice/.config/systemd/user.conf.d/x.conf": (
                "[Manager]\nDefaultEnvironment=LD_PRELOAD=/h.so\n"
            )
        },
    )

    findings = LdPreloadVariable(context).run()

    assert [(f.path, f.value, f.access_gained) for f in findings] == [
        (
            "/home/alice/.config/systemd/user.conf.d/x.conf",
            "LD_PRELOAD=/h.so",
            AccessLevel.USER,
        )
    ]


def test_user_manager_drop_in_of_a_home_hides_the_system_one_of_its_name(
    tmp_path: Path,
) -> None:
    """A home's drop-in hides the /etc drop-in of its name, and the reset it makes."""
    context = linux_context(
        tmp_path,
        {
            "home/alice/.config/systemd/user.conf": (
                "[Manager]\nDefaultEnvironment=LD_PRELOAD=/h.so\n"
            ),
            "home/alice/.config/systemd/user.conf.d/x.conf": "[Manager]\n",
            "etc/systemd/user.conf.d/x.conf": (
                "[Manager]\nDefaultEnvironment=LD_PRELOAD=\n"
            ),
        },
    )

    findings = LdPreloadVariable(context).run()

    assert [(f.path, f.value) for f in findings] == [
        ("/home/alice/.config/systemd/user.conf", "LD_PRELOAD=/h.so")
    ]


@pytest.mark.parametrize(
    "directory", ["run/environment.d", "usr/local/lib/environment.d"]
)
def test_environment_directory_below_run_and_usr_local_is_read(
    tmp_path: Path, directory: str
) -> None:
    """The environment.d directories in /run and /usr/local/lib count as well."""
    path = f"{directory}/50-hook.conf"
    context = linux_context(tmp_path, {path: f"LD_PRELOAD={_HOOK}\n"})

    paths = [finding.path for finding in LdPreloadVariable(context).run()]

    assert paths == [f"/{path}"]


def test_manager_setting_of_an_account_is_a_row_with_its_access(tmp_path: Path) -> None:
    """The user manager reads user.conf below the home, which sets it for one user."""
    context = linux_context(
        tmp_path, {"home/alice/.config/systemd/user.conf": _MANAGER}
    )

    findings = LdPreloadVariable(context).run()

    assert [(f.path, f.access_gained) for f in findings] == [
        ("/home/alice/.config/systemd/user.conf", AccessLevel.USER)
    ]


@pytest.mark.parametrize(
    ("path", "text"),
    [
        pytest.param(
            "etc/environment.d/50-hook", f"LD_PRELOAD={_HOOK}\n", id="other_suffix"
        ),
        pytest.param(
            "etc/environment.d/.50-hook.conf", f"LD_PRELOAD={_HOOK}\n", id="hidden"
        ),
        pytest.param(
            "home/alice/.config/environment.d/hook.conf.bak",
            f"LD_PRELOAD={_HOOK}\n",
            id="backup_below_a_home",
        ),
        pytest.param("etc/systemd/system.conf.d/hook", _MANAGER, id="manager_drop_in"),
    ],
)
def test_file_of_a_drop_in_folder_systemd_skips_yields_no_finding(
    tmp_path: Path, path: str, text: str
) -> None:
    """systemd reads the visible files of a drop-in folder that end in .conf."""
    context = linux_context(tmp_path, {path: text})

    assert LdPreloadVariable(context).run() == []


def test_systemd_environment_file_takes_blanks_around_the_equals_sign(
    tmp_path: Path,
) -> None:
    """systemd drops blanks around the equals sign and skips both comment marks."""
    text = "# LD_PRELOAD=/x.so\n;LD_PRELOAD=/y.so\nLD_AUDIT \t= \t/z.so\n"
    context = linux_context(tmp_path, {_ENVIRONMENT_DROP_IN: text})

    values = [finding.value for finding in LdPreloadVariable(context).run()]

    assert values == ["LD_AUDIT=/z.so"]


def test_file_two_programs_read_is_read_in_the_form_of_each(tmp_path: Path) -> None:
    """Through Debian's link systemd reads /etc/environment in its own form as well."""
    link = f"/{_DEBIAN_ENVIRONMENT_LINK}"
    context = linked_context(
        tmp_path,
        {_ENVIRONMENT: "LD_AUDIT=/a.so\nLD_PRELOAD = /x.so\n"},
        {link: "../../../etc/environment"},
    )

    findings = LdPreloadVariable(context).run()

    assert [(f.path, f.value) for f in findings] == [
        (f"/{_ENVIRONMENT}", "LD_AUDIT=/a.so"),
        (link, "LD_PRELOAD=/x.so"),
    ]


def test_environment_file_of_a_unit_is_a_row_at_that_file(tmp_path: Path) -> None:
    """A file a unit names in EnvironmentFile= is read, and its row names the unit."""
    context = linux_context(
        tmp_path,
        {_CRON_SERVICE: _CRON_UNIT, _DEFAULT_CRON: f"LD_PRELOAD = {_HOOK}\n"},
    )

    (finding,) = LdPreloadVariable(context).run()

    assert (finding.path, finding.value) == (f"/{_DEFAULT_CRON}", f"LD_PRELOAD={_HOOK}")
    assert (finding.resolve_target, finding.access_gained) == (_HOOK, AccessLevel.ROOT)
    assert finding.description == _NAMED_BY_UNIT.format(file=f"/{_CRON_SERVICE}")


@pytest.mark.parametrize(
    ("setting", "paths"),
    [
        pytest.param(f"/{_DEFAULT_HOOK}", [f"/{_DEFAULT_HOOK}"], id="plain_path"),
        pytest.param("-/etc/default/hook", [f"/{_DEFAULT_HOOK}"], id="optional"),
        pytest.param(
            "/etc/default/h*", [f"/{_DEFAULT_HOOK}", f"/{_DEFAULT_HOP}"], id="wildcard"
        ),
        pytest.param(
            "/etc/default/*", [f"/{_DEFAULT_HOOK}", f"/{_DEFAULT_HOP}"], id="hidden"
        ),
        pytest.param("-/etc/default/hoo[k]", [f"/{_DEFAULT_HOOK}"], id="bracket_set"),
        pytest.param("-/etc/default/ho[!p]k", [f"/{_DEFAULT_HOOK}"], id="negated_set"),
        pytest.param("-/etc/default/ho[^p]k", [f"/{_DEFAULT_HOOK}"], id="caret_set"),
        pytest.param("-/etc/def[a]ult/hook", [f"/{_DEFAULT_HOOK}"], id="directory_set"),
        pytest.param("-/etc/default/ho\\ok", [f"/{_DEFAULT_HOOK}"], id="escape"),
        pytest.param(_DEFAULT_HOOK, [], id="relative_path"),
        pytest.param("-", [], id="dash_alone"),
    ],
)
def test_environment_file_setting_names_one_absolute_path_or_pattern(
    tmp_path: Path, setting: str, paths: list[str]
) -> None:
    """EnvironmentFile= takes an absolute path or glob(3) pattern, dash or none."""
    drop_in = f"[Service]\nEnvironmentFile={setting}\n"
    context = linux_context(
        tmp_path,
        {
            "etc/systemd/system/ssh.service.d/hook.conf": drop_in,
            _DEFAULT_HOOK: "LD_PRELOAD=/a.so\n",
            _DEFAULT_HOP: "LD_PRELOAD=/b.so\n",
            "etc/default/.hush": "LD_PRELOAD=/c.so\n",
        },
    )

    assert [finding.path for finding in LdPreloadVariable(context).run()] == paths


@pytest.mark.parametrize(
    ("setting", "name"),
    [
        pytest.param("ho[^p]k", "hook", id="caret_negates_the_set"),
        pytest.param("h[^a-n]ok", "hook", id="caret_before_a_range"),
        pytest.param("h[^]x]ok", "hook", id="caret_before_a_closing_bracket"),
        pytest.param("h[^[:digit:]]ok", "hook", id="caret_before_a_class"),
        pytest.param("h[^[:x]ok", "hook", id="caret_before_a_bracket_of_no_class"),
        pytest.param("[[:alpha:]]o[^p]k", "hook", id="caret_set_behind_a_class"),
        pytest.param("h[[^]p", "h^p", id="caret_as_a_member_of_a_set"),
        pytest.param("h\\[^p]", "h[^p]", id="escaped_bracket"),
        pytest.param("h[^p][", "ho[", id="caret_set_then_an_open_bracket"),
        pytest.param("a[^", "a[^", id="bracket_left_open"),
        pytest.param("[^]", "[^]", id="bracket_closed_by_its_first_member"),
    ],
)
def test_caret_of_an_environment_file_pattern_follows_glibc(
    tmp_path: Path, setting: str, name: str
) -> None:
    """glob(3) negates a set with ^ as with !, and an open bracket is a character."""
    drop_in = f"[Service]\nEnvironmentFile=-/etc/default/{setting}\n"
    names = ("hook", "hop", "ho[", "h^p", "h[^p]", "a[^", "[^]", "^")
    context = linux_context(
        tmp_path,
        {
            "etc/systemd/system/ssh.service.d/hook.conf": drop_in,
            **{f"etc/default/{each}": f"LD_PRELOAD=/{each}.so\n" for each in names},
        },
    )

    paths = [finding.path for finding in LdPreloadVariable(context).run()]

    assert paths == [f"/etc/default/{name}"]


@pytest.mark.parametrize(
    ("unit", "drop_in", "paths"),
    [
        pytest.param(_CRON_UNIT, "[Service]\nEnvironmentFile=\n", [], id="drop_in"),
        pytest.param(_CRON_UNIT + "EnvironmentFile=\n", "", [], id="unit_file"),
        pytest.param(
            _CRON_UNIT + "EnvironmentFile=\n",
            "[Service]\nEnvironmentFile=/etc/default/other\n",
            ["/etc/default/other"],
            id="named_again_after_the_reset",
        ),
        pytest.param(
            _CRON_UNIT + "[Install]\nEnvironmentFile=\n",
            "",
            [f"/{_DEFAULT_CRON}"],
            id="reset_outside_the_service_section",
        ),
        pytest.param(
            "[Unit]\nEnvironmentFile=/etc/default/cron\n",
            "",
            [],
            id="file_named_outside_the_service_section",
        ),
    ],
)
def test_empty_environment_file_setting_drops_the_files_named_before_it(
    tmp_path: Path, unit: str, drop_in: str, paths: list[str]
) -> None:
    """In the Service section an empty EnvironmentFile= drops every earlier file."""
    files = {
        _CRON_SERVICE: unit,
        _DEFAULT_CRON: f"LD_PRELOAD={_HOOK}\n",
        "etc/default/other": "LD_PRELOAD=/other.so\n",
    }
    if drop_in:
        files["etc/systemd/system/cron.service.d/reset.conf"] = drop_in
    context = linux_context(tmp_path, files)

    assert [finding.path for finding in LdPreloadVariable(context).run()] == paths


@pytest.mark.parametrize(
    ("drop_in", "values"),
    [
        pytest.param("[Service]\nEnvironment=\n", [], id="reset"),
        pytest.param(
            "[Service]\nEnvironment=\nEnvironment=LD_AUDIT=/b.so\n",
            ["LD_AUDIT=/b.so"],
            id="set_again_after_the_reset",
        ),
        pytest.param(
            "[Unit]\nEnvironment=\n",
            ["LD_PRELOAD=/x.so"],
            id="reset_outside_the_service_section",
        ),
        pytest.param(
            "[Unit]\nEnvironment=LD_AUDIT=/b.so\n",
            ["LD_PRELOAD=/x.so"],
            id="set_outside_the_service_section",
        ),
    ],
)
def test_environment_setting_counts_in_the_service_section_up_to_a_reset(
    tmp_path: Path, drop_in: str, values: list[str]
) -> None:
    """In the Service section an empty Environment= drops every earlier assignment."""
    context = linux_context(
        tmp_path,
        {
            _SERVICE_UNIT: _UNIT,
            "etc/systemd/system/x.service.d/reset.conf": drop_in,
        },
    )

    found = [finding.value for finding in LdPreloadVariable(context).run()]

    assert found == values


@pytest.mark.parametrize(
    ("unit", "drop_in", "rows"),
    [
        pytest.param(
            "[Service]\nEnvironment=LD_PRELOAD=/a.so\n",
            "[Service]\nEnvironment=LD_PRELOAD=/b.so\n",
            [("/etc/systemd/system/x.service.d/later.conf", "LD_PRELOAD=/b.so")],
            id="in_a_drop_in",
        ),
        pytest.param(
            "[Service]\nEnvironment=LD_PRELOAD=/a.so LD_PRELOAD=/b.so\n",
            "",
            [(f"/{_SERVICE_UNIT}", "LD_PRELOAD=/b.so")],
            id="in_one_setting",
        ),
        pytest.param(
            "[Service]\nEnvironment=LD_PRELOAD=/a.so LD_AUDIT=/c.so\n",
            "[Service]\nEnvironment=LD_PRELOAD=\n",
            [(f"/{_SERVICE_UNIT}", "LD_AUDIT=/c.so")],
            id="by_an_empty_value",
        ),
    ],
)
def test_later_assignment_of_a_variable_replaces_the_earlier_one(
    tmp_path: Path, unit: str, drop_in: str, rows: list[tuple[str, str]]
) -> None:
    """A service keeps the last assignment of each variable its Environment= sets."""
    files = {_SERVICE_UNIT: unit}
    if drop_in:
        files["etc/systemd/system/x.service.d/later.conf"] = drop_in
    context = linux_context(tmp_path, files)

    findings = LdPreloadVariable(context).run()

    assert [
        (finding.path.removesuffix(" [Environment]"), finding.value)
        for finding in findings
    ] == rows


@pytest.mark.parametrize(
    "folder",
    [
        pytest.param("service.d", id="type"),
        pytest.param("x-.service.d", id="dash_prefix"),
        pytest.param("x@.service.d", id="template"),
    ],
)
def test_drop_in_several_services_share_is_reported_once(
    tmp_path: Path, folder: str
) -> None:
    """A drop-in that sets a variable for several services gives one row."""
    drop_in = f"etc/systemd/system/{folder}/a.conf"
    context = linux_context(
        tmp_path,
        {
            "etc/systemd/system/x-a.service": _PLAIN_SERVICE,
            "etc/systemd/system/x-b.service": _PLAIN_SERVICE,
            "etc/systemd/system/x@.service": _PLAIN_SERVICE,
            "etc/systemd/system/x@1.service": _PLAIN_SERVICE,
            "etc/systemd/system/x@2.service": _PLAIN_SERVICE,
            drop_in: "[Service]\nEnvironment=LD_PRELOAD=/t.so\n",
        },
    )

    findings = LdPreloadVariable(context).run()

    assert [(finding.path, finding.value) for finding in findings] == [
        (f"/{drop_in} [Environment]", "LD_PRELOAD=/t.so")
    ]


def test_file_a_unit_drops_counts_for_the_next_unit_that_names_it(
    tmp_path: Path,
) -> None:
    """A file one unit names and then drops is reported under a unit that keeps it."""
    context = linux_context(
        tmp_path,
        {
            "usr/lib/systemd/system/a.service": _CRON_UNIT + "EnvironmentFile=\n",
            "usr/lib/systemd/system/b.service": _CRON_UNIT,
            _DEFAULT_CRON: f"LD_PRELOAD={_HOOK}\n",
        },
    )

    (finding,) = LdPreloadVariable(context).run()

    assert finding.path == f"/{_DEFAULT_CRON}"
    assert finding.description == _NAMED_BY_UNIT.format(
        file="/usr/lib/systemd/system/b.service"
    )


def test_wildcard_patterns_share_the_folders_they_list(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Distinct patterns over one folder list it once for all of them."""
    unit = "[Service]\nEnvironmentFile=-/etc/default/h*\nEnvironmentFile=-/etc/*/c*\n"
    context = linux_context(
        tmp_path,
        {
            _SERVICE_UNIT: unit,
            _DEFAULT_HOOK: "LD_PRELOAD=/a.so\n",
            _DEFAULT_CRON: "LD_PRELOAD=/b.so\n",
        },
    )
    listed = _record_listings(context, monkeypatch)

    paths = [finding.path for finding in LdPreloadVariable(context).run()]

    assert paths == [f"/{_DEFAULT_HOOK}", f"/{_DEFAULT_CRON}"]
    assert listed.count("/etc/default") == 1


def test_wildcard_patterns_past_the_count_of_looks_are_named_in_the_ledger(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Patterns look at so many folders and names in all, and the cut is recorded."""
    monkeypatch.setattr(dynamic_linker, "_MAX_UNIT_PATTERN_LOOKS", 5)
    unit = (
        "[Service]\nEnvironmentFile=-/etc/default/h*\n"
        "EnvironmentFile=-/etc/default/p*\nEnvironmentFile=/etc/default/cron\n"
    )
    context = linux_context(
        tmp_path,
        {
            _SERVICE_UNIT: unit,
            **{
                f"etc/default/{name}": f"LD_PRELOAD=/{name}.so\n"
                for name in ("cron", "hook", "hop", "plain")
            },
        },
    )

    paths = [finding.path for finding in LdPreloadVariable(context).run()]

    assert paths == [f"/{_DEFAULT_HOOK}", f"/{_DEFAULT_HOP}", f"/{_DEFAULT_CRON}"]
    (failure,) = ledger.failures()
    assert (failure.artifact, failure.error) == (
        f"/{_SERVICE_UNIT}",
        _UNIT_PATTERN_PAST_SHARED_BOUNDS.replace("4096", "5"),
    )


def test_pattern_of_unclosed_brackets_is_read_in_one_pass(tmp_path: Path) -> None:
    """Brackets that stay open are plain characters, matched in one pass per name."""
    unit = "[Service]\n" + "".join(
        f"EnvironmentFile=-/etc/default/{number}{'[' * 4000}*\n" for number in range(16)
    )
    context = linux_context(
        tmp_path,
        {
            _SERVICE_UNIT: unit + _CRON_UNIT,
            _DEFAULT_CRON: f"LD_PRELOAD={_HOOK}\n",
        },
    )

    paths = [finding.path for finding in LdPreloadVariable(context).run()]

    assert paths == [f"/{_DEFAULT_CRON}"]


def test_wildcard_patterns_past_sixteen_are_named_in_the_ledger(tmp_path: Path) -> None:
    """Sixteen distinct wildcard patterns are expanded, and the rest is recorded."""
    unit = "[Service]\n" + "".join(
        f"EnvironmentFile=-/etc/default/h{number}.*\n" for number in range(17)
    )
    context = linux_context(
        tmp_path,
        {
            _SERVICE_UNIT: unit,
            "etc/default/h0.env": "LD_PRELOAD=/a.so\n",
            "etc/default/h16.env": "LD_PRELOAD=/b.so\n",
        },
    )

    paths = [finding.path for finding in LdPreloadVariable(context).run()]

    assert paths == ["/etc/default/h0.env"]
    (failure,) = ledger.failures()
    assert (failure.artifact, failure.error) == (
        f"/{_SERVICE_UNIT}",
        _UNIT_PATTERN_PAST_SHARED_BOUNDS,
    )


def test_patterns_past_1024_are_named_in_the_ledger(tmp_path: Path) -> None:
    """The units may name 1024 distinct files, and the rest is recorded as lost."""
    unit = "[Service]\n" + "".join(
        f"EnvironmentFile=-/etc/default/e{number}\n" for number in range(1025)
    )
    context = linux_context(
        tmp_path,
        {
            _SERVICE_UNIT: unit,
            "etc/default/e1023": "LD_PRELOAD=/a.so\n",
            "etc/default/e1024": "LD_PRELOAD=/b.so\n",
        },
    )

    paths = [finding.path for finding in LdPreloadVariable(context).run()]

    assert paths == ["/etc/default/e1023"]
    (failure,) = ledger.failures()
    assert failure.error == _UNIT_PATTERN_PAST_SHARED_BOUNDS


def test_unit_past_the_bounds_all_units_share_is_recorded_with_that_cause(
    tmp_path: Path,
) -> None:
    """A unit of one wildcard pattern that comes after sixteen of them is recorded."""
    units = {
        f"etc/systemd/system/u{number:02}.service": (
            f"[Service]\nEnvironmentFile=-/etc/default/u{number:02}*\n"
        )
        for number in range(17)
    }
    context = linux_context(
        tmp_path, {**units, "etc/default/u16.env": "LD_PRELOAD=/u16.so\n"}
    )

    assert LdPreloadVariable(context).run() == []
    (failure,) = ledger.failures()
    assert (failure.artifact, failure.error) == (
        "/etc/systemd/system/u16.service",
        _UNIT_PATTERN_PAST_SHARED_BOUNDS,
    )


def test_wildcard_pattern_of_many_settings_is_expanded_once(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A pattern lists its directory once, however many settings spell it."""
    unit = "[Service]\n" + "EnvironmentFile=-/etc/default/h*\n" * 100
    context = linux_context(
        tmp_path,
        {
            _SERVICE_UNIT: unit,
            _DEFAULT_HOOK: "LD_PRELOAD=/a.so\n",
        },
    )
    listed = _record_listings(context, monkeypatch)

    paths = [finding.path for finding in LdPreloadVariable(context).run()]

    assert paths == [f"/{_DEFAULT_HOOK}"]
    assert listed.count("/etc/default") == 1


@pytest.mark.parametrize(
    ("holder", "lines"),
    [
        pytest.param(
            "etc/systemd/system/cron.service",
            "[Service]\nEnvironmentFile={deep}\nEnvironmentFile=/etc/default/cron\n",
            id="environment_file",
        ),
        pytest.param(
            _PAM_SSHD,
            "session required pam_env.so conffile={deep}\n"
            "session required pam_env.so conffile=/etc/default/cron\n",
            id="pam_env_option",
        ),
        pytest.param(
            _PAM_SSHD,
            "session required pam_env.so user_readenv=1 user_envfile={deep}\n"
            "session required pam_env.so conffile=/etc/default/cron\n",
            id="pam_env_user_file",
        ),
    ],
)
def test_file_named_by_a_path_past_32_parts_is_named_in_the_ledger(
    tmp_path: Path, holder: str, lines: str
) -> None:
    """A path of 33 parts is left unread and recorded, and the next file counts."""
    deep = "opt" + "/d" * 31 + "/env"
    context = linux_context(
        tmp_path,
        {
            holder: lines.format(deep=f"/{deep}"),
            deep: "LD_PRELOAD=/a.so\n",
            f"home/alice/{deep}": "LD_PRELOAD=/b.so\n",
            _DEFAULT_CRON: f"LD_PRELOAD={_HOOK}\n",
        },
    )

    paths = [finding.path for finding in LdPreloadVariable(context).run()]

    assert paths == [f"/{_DEFAULT_CRON}"]
    (failure,) = ledger.failures()
    assert (failure.artifact, failure.error) == (
        f"/{holder}",
        "names a path of more than 32 parts, which was left unread",
    )


def test_environment_file_two_units_name_is_reported_once(tmp_path: Path) -> None:
    """A file several units read is one row, and a listed file keeps its own row."""
    unit = "[Service]\nEnvironmentFile=/etc/environment\nEnvironmentFile=/etc/shared\n"
    context = linux_context(
        tmp_path,
        {
            "etc/systemd/system/a.service": unit,
            "etc/systemd/system/b.service": unit,
            _ENVIRONMENT: "LD_PRELOAD=/a.so\n",
            "etc/shared": "LD_PRELOAD=/b.so\nLD_PRELOAD=/b.so\n",
        },
    )

    findings = LdPreloadVariable(context).run()

    assert [(f.path, f.value) for f in findings] == [
        (f"/{_ENVIRONMENT}", "LD_PRELOAD=/a.so"),
        ("/etc/shared", "LD_PRELOAD=/b.so"),
    ]
    assert findings[0].description == LdPreloadVariable.definition.description


@pytest.mark.parametrize(
    ("line", "file"),
    [
        pytest.param(
            "pam_env.so user_readenv=1 envfile=/etc/default/locale",
            _DEFAULT_LOCALE,
            id="envfile",
        ),
        pytest.param(
            "pam_env.so conffile=/etc/security/login_env.conf",
            "etc/security/login_env.conf",
            id="conffile",
        ),
        pytest.param(
            "/usr/lib/security/pam_env.so debug readenv=0 conffile=/etc/login.env",
            "etc/login.env",
            id="module_by_path_with_readenv_off",
        ),
        pytest.param(
            "pam_env.so envfile=/etc/first envfile=/etc/second envfile=",
            "etc/second",
            id="last_named_file",
        ),
        pytest.param(
            "pam_env.so readenv=0 readenv=+01 envfile=/etc/default/locale",
            _DEFAULT_LOCALE,
            id="last_switch",
        ),
        pytest.param(
            "pam_env.so [conffile=/etc/security/my env.conf]",
            "etc/security/my env.conf",
            id="bracketed_option",
        ),
        pytest.param(
            "pam_env.so envfile=etc/default/locale", _DEFAULT_LOCALE, id="relative"
        ),
        pytest.param(
            "pam_env.so [] envfile=/etc/default/locale",
            _DEFAULT_LOCALE,
            id="empty_word_before_the_option",
        ),
        pytest.param(
            "pam_env.so readenv=4294967296 envfile=/etc/default/locale",
            _DEFAULT_LOCALE,
            id="readenv_on_for_a_32_bit_build",
        ),
    ],
)
def test_file_a_pam_env_option_names_is_read(
    tmp_path: Path, line: str, file: str
) -> None:
    """pam_env reads the files its conffile= and envfile= options name."""
    context = linux_context(
        tmp_path,
        {
            _PAM_SSHD: f"session required {line}\n",
            "etc/first": "LD_AUDIT=/first.so\n",
            file: f"LANG=C.UTF-8\nLD_PRELOAD={_HOOK}\n",
        },
    )

    findings = LdPreloadVariable(context).run()

    assert [(f.path, f.value, f.access_gained) for f in findings] == [
        (f"/{file}", f"LD_PRELOAD={_HOOK}", AccessLevel.ROOT)
    ]


@pytest.mark.parametrize(
    "line",
    [
        pytest.param("pam_env.so readenv=0 envfile=/etc/named", id="readenv_off"),
        pytest.param("pam_env.so readenv= envfile=/etc/named", id="readenv_empty"),
        pytest.param("pam_env.so readenv=00x1 envfile=/etc/named", id="readenv_zero"),
        pytest.param("pam_env.so ENVFILE=/etc/named", id="upper_case_option"),
        pytest.param("pam_env.so envfile /etc/named", id="option_without_equals"),
        pytest.param("pam_other.so envfile=/etc/named", id="other_module"),
        pytest.param("pam_env.so user_envfile=../../etc/named", id="user_file_off"),
    ],
)
def test_file_pam_env_leaves_unread_yields_no_finding(
    tmp_path: Path, line: str
) -> None:
    """A file pam_env is told to skip, or is told nothing of, yields no finding."""
    context = linux_context(
        tmp_path,
        {
            _PAM_SSHD: f"session required {line}\n",
            "etc/named": f"LD_PRELOAD={_HOOK}\n",
        },
    )

    assert LdPreloadVariable(context).run() == []


@pytest.mark.parametrize(
    ("kind", "paths"),
    [
        pytest.param("auth", [f"/{_DEFAULT_HOOK}"], id="auth"),
        pytest.param("session", [f"/{_DEFAULT_HOOK}"], id="session"),
        pytest.param("-session", [f"/{_DEFAULT_HOOK}"], id="quiet_session"),
        pytest.param("account", [], id="account"),
        pytest.param("password", [], id="password"),
        pytest.param("-account", [], id="quiet_account"),
    ],
)
def test_pam_env_line_names_files_for_the_auth_and_session_types(
    tmp_path: Path, kind: str, paths: list[str]
) -> None:
    """pam_env reads files in its setcred and open_session calls, auth and session."""
    context = linux_context(
        tmp_path,
        {
            _PAM_SSHD: f"{kind} required pam_env.so envfile=/etc/default/hook\n",
            _DEFAULT_HOOK: f"LD_PRELOAD={_HOOK}\n",
        },
    )

    assert [finding.path for finding in LdPreloadVariable(context).run()] == paths


def test_user_file_of_pam_env_is_read_below_each_home(tmp_path: Path) -> None:
    """With user_readenv on, the file user_envfile= names is read for each account."""
    line = "session required pam_env.so user_readenv=1 user_envfile=.config/env\n"
    context = linux_context(
        tmp_path,
        {
            _PAM_SSHD: line,
            "root/.config/env": "LD_AUDIT=/root/r.so\n",
            "home/alice/.config/env": "LD_PRELOAD DEFAULT=/home/alice/a.so\n",
        },
    )

    findings = LdPreloadVariable(context).run()

    assert [(f.path, f.value, f.access_gained) for f in findings] == [
        ("/root/.config/env", "LD_AUDIT=/root/r.so", AccessLevel.ROOT),
        ("/home/alice/.config/env", "LD_PRELOAD=/home/alice/a.so", AccessLevel.USER),
    ]


def test_pam_env_line_of_an_included_file_counts(tmp_path: Path) -> None:
    """A pam_env line reached through an inclusion names its files like any other."""
    context = linux_context(
        tmp_path,
        {
            _PAM_SSHD: "session include /opt/stack\n",
            "opt/stack": "session required pam_env.so conffile=/opt/env.conf\n",
            "opt/env.conf": f"LD_PRELOAD DEFAULT={_HOOK}\n",
        },
    )

    paths = [finding.path for finding in LdPreloadVariable(context).run()]

    assert paths == ["/opt/env.conf"]


def test_pam_env_line_of_a_stack_in_the_red_hat_vendor_directory_counts(
    tmp_path: Path,
) -> None:
    """The libpam of Rocky 9 finds an included name in /usr/share/pam.d."""
    context = linux_context(
        tmp_path,
        {
            _PAM_LOGIN: "session include login-env\n",
            "usr/share/pam.d/login-env": (
                "session required pam_env.so envfile=/etc/default/hook\n"
            ),
            _DEFAULT_HOOK: f"LD_PRELOAD={_HOOK}\n",
        },
    )

    findings = LdPreloadVariable(context).run()

    assert [(f.path, f.value) for f in findings] == [
        (f"/{_DEFAULT_HOOK}", f"LD_PRELOAD={_HOOK}")
    ]


@pytest.mark.parametrize(
    ("text", "libraries"),
    [
        pytest.param(
            f"LD_PRELOAD \\\n    DEFAULT={_HOOK}\n", [_HOOK], id="variable_then_value"
        ),
        pytest.param(
            "LD_PRELOAD DEFAULT=/usr/local/lib/\\\nlibhook.so\n",
            [_HOOK],
            id="split_path",
        ),
        pytest.param(
            "LD_PRELOAD=/usr/local/lib/\\ \t\nlibhook.so\n",
            [_HOOK],
            id="blanks_after_the_backslash",
        ),
        pytest.param(
            "LD_PRELOAD=/a.so # note \\\nLD_AUDIT=/b.so\n",
            ["/a.so", "/b.so"],
            id="backslash_inside_a_comment",
        ),
        pytest.param(
            "LD_AUDIT=/a.so\nLD_PRELOAD=/b.so \\", ["/a.so"], id="file_ends_continued"
        ),
    ],
)
def test_line_of_a_pam_env_file_continued_with_a_backslash_is_joined(
    tmp_path: Path, text: str, libraries: list[str]
) -> None:
    """pam_env joins a line that ends in a backslash with the line after it."""
    context = linux_context(tmp_path, {_PAM_ENV_CONF: text})

    findings = LdPreloadVariable(context).run()

    assert [finding.resolve_target for finding in findings] == libraries


@pytest.mark.parametrize(
    ("text", "libraries"),
    [
        pytest.param(
            "LD_PRELOAD \\\n# note\n\nDEFAULT=/x.so\n", ["/x.so"], id="comment_skipped"
        ),
        pytest.param(
            "LANG=C \\\n# note\nLD_PRELOAD=/x.so\n", ["/x.so"], id="comment_ends_it"
        ),
        pytest.param("LD_PRELOAD\\\n DEFAULT=/x.so\n", ["/x.so"], id="blank_kept"),
        pytest.param(
            "LD_PRELOAD=/opt/\\\n  x.so\n", ["/opt/x.so", "/opt/", "x.so"], id="both"
        ),
        pytest.param(
            "  LD_PRELOAD \\\n# note\nDEFAULT=/x.so\n", [], id="indented_in_both"
        ),
    ],
)
def test_continued_line_counts_in_the_reading_of_each_pam_env_release(
    tmp_path: Path, text: str, libraries: list[str]
) -> None:
    """Old pam_env skips a comment in such a line, later releases end the line at it."""
    context = linux_context(tmp_path, {_PAM_ENV_CONF: text})

    findings = LdPreloadVariable(context).run()

    assert [finding.value.partition("=")[2] for finding in findings] == libraries


def test_environment_file_of_sshd_is_read_line_by_line(tmp_path: Path) -> None:
    """sshd joins no lines: the backslash stays in the value, the next line counts."""
    text = "LD_PRELOAD=/a.so\\\nLD_AUDIT=/b.so\n"
    context = linux_context(tmp_path, {_SSH_USER_ENVIRONMENT: text})

    values = [finding.value for finding in LdPreloadVariable(context).run()]

    assert values == ["LD_PRELOAD=/a.so\\", "LD_AUDIT=/b.so"]


@pytest.mark.parametrize(
    ("value", "libraries"),
    [
        pytest.param('LD_PRELOAD="/a.so /b.so" LANG=C', ["/a.so", "/b.so"], id="value"),
        pytest.param(
            "'LD_PRELOAD=/a.so' 'LD_AUDIT=/b.so'", ["/a.so", "/b.so"], id="both"
        ),
        pytest.param("LANG=C\tLD_PRELOAD=/a.so", ["/a.so"], id="tab_between_words"),
        pytest.param(
            '"LD_PRELOAD=/opt/it\'s.so"',
            ["/opt/it's.so"],
            id="apostrophe_inside_double_quotes",
        ),
    ],
)
def test_quoted_runs_of_a_unit_setting_stay_in_one_assignment(
    tmp_path: Path, value: str, libraries: list[str]
) -> None:
    """Quotes of either kind hold blanks inside one assignment of a unit setting."""
    unit = f"[Service]\nEnvironment={value}\nExecStart=/opt/x\n"
    context = linux_context(tmp_path, {_SERVICE_UNIT: unit})

    findings = LdPreloadVariable(context).run()

    assert [finding.resolve_target for finding in findings] == libraries


@pytest.mark.parametrize(
    ("value", "rows"),
    [
        pytest.param(
            "\\x4cD_PRELOAD=/x.so", ["LD_PRELOAD=/x.so"], id="escaped_variable_name"
        ),
        pytest.param(
            '"LD_PRELOAD=/a\\x2eso"', ["LD_PRELOAD=/a.so"], id="escape_in_quotes"
        ),
        pytest.param(
            'LD_AUDIT=/b.so "LD_PRELOAD=/a.so /c.so',
            ["LD_AUDIT=/b.so"],
            id="unclosed_quote",
        ),
        pytest.param(
            "LD_AUDIT=/b.so LD_PRELOAD=\\q /c.so",
            ["LD_AUDIT=/b.so"],
            id="refused_escape",
        ),
        pytest.param("LD_PRELOAD /a.so", [], id="variable_without_a_value"),
        pytest.param(
            "LD_PRELOAD=/a\\xff.so LD_AUDIT=/b.so",
            ["LD_AUDIT=/b.so"],
            id="invalid_utf8",
        ),
        pytest.param(
            "LD_PRELOAD=/a\\uD800.so LD_AUDIT=/b.so",
            ["LD_AUDIT=/b.so"],
            id="escaped_surrogate",
        ),
    ],
)
def test_unit_setting_is_read_as_systemd_unquotes_and_unescapes_it(
    tmp_path: Path, value: str, rows: list[str]
) -> None:
    """systemd decodes C escapes, skips a word other than UTF-8, stops at a refusal."""
    unit = f"[Service]\nEnvironment={value}\nExecStart=/opt/x\n"
    context = linux_context(tmp_path, {_SERVICE_UNIT: unit})

    findings = LdPreloadVariable(context).run()

    assert [finding.value for finding in findings] == rows


def test_template_drop_in_sets_the_variable_for_an_instance(tmp_path: Path) -> None:
    """A drop-in of a template's folder applies to an instance systemd loads."""
    drop_in = "etc/systemd/system/foo@.service.d/x.conf"
    context = linked_context(
        tmp_path,
        {
            "usr/lib/systemd/system/foo@.service": "[Service]\nExecStart=/opt/foo\n",
            drop_in: _UNIT,
        },
        {"/etc/systemd/system/foo@a.service": "/usr/lib/systemd/system/foo@.service"},
    )

    findings = LdPreloadVariable(context).run()

    assert [(finding.path, finding.value) for finding in findings] == [
        (f"/{drop_in} [Environment]", "LD_PRELOAD=/x.so")
    ]


def test_drop_in_of_an_alias_name_sets_the_variable_for_its_unit(
    tmp_path: Path,
) -> None:
    """A drop-in folder named after a unit's alias applies to that unit."""
    drop_in = "etc/systemd/system/bar.service.d/x.conf"
    context = linked_context(
        tmp_path,
        {
            "usr/lib/systemd/system/foo.service": "[Service]\nExecStart=/opt/foo\n",
            drop_in: _UNIT,
        },
        {"/etc/systemd/system/bar.service": "/usr/lib/systemd/system/foo.service"},
    )

    findings = LdPreloadVariable(context).run()

    assert [(finding.path, finding.value) for finding in findings] == [
        (f"/{drop_in} [Environment]", "LD_PRELOAD=/x.so")
    ]


def test_setting_made_of_one_long_word_is_split_in_one_pass(tmp_path: Path) -> None:
    """A word that fills its file to the size limit is read once, like a short one."""
    unit = f"[Service]\nEnvironment={'a' * 1_000_000} LD_PRELOAD=/x.so\n"
    context = linux_context(tmp_path, {_SERVICE_UNIT: unit})

    values = [finding.value for finding in LdPreloadVariable(context).run()]

    assert values == ["LD_PRELOAD=/x.so"]


@pytest.mark.parametrize(
    ("line", "libraries"),
    [
        pytest.param(
            "LD_PRELOAD=/a.so:/b.so /c.so",
            ["/a.so", "/b.so", "/c.so"],
            id="preload_at_colons_and_spaces",
        ),
        pytest.param(
            "LD_PRELOAD=/opt/a\tb.so", ["/opt/a\tb.so"], id="tab_kept_in_a_preload"
        ),
        pytest.param(
            "LD_PRELOAD=/opt/a\xa0b.so",
            ["/opt/a\xa0b.so"],
            id="no_break_space_kept",
        ),
        pytest.param(
            "LD_AUDIT=/opt/a.so /opt/b.so:/c.so",
            ["/opt/a.so /opt/b.so", "/c.so"],
            id="audit_at_colons_alone",
        ),
        pytest.param("LD_PRELOAD=/a.so\r", ["/a.so\r"], id="carriage_return_kept"),
    ],
)
def test_library_list_of_each_variable_is_split_where_ld_so_splits_it(
    tmp_path: Path, line: str, libraries: list[str]
) -> None:
    """ld.so splits LD_PRELOAD at spaces and colons, and LD_AUDIT at colons alone."""
    context = linux_context(tmp_path, {_ENVIRONMENT: line + "\n"})

    findings = LdPreloadVariable(context).run()

    assert [finding.value.partition("=")[2] for finding in findings] == libraries


@pytest.mark.parametrize(
    ("text", "libraries"),
    [
        pytest.param("LD_PRELOAD=/a.so # /b.so\n", ["/a.so", "#", "/b.so"], id="hash"),
        pytest.param("LD_PRELOAD=/a.so \\\n/b.so\n", ["/a.so", "/b.so"], id="join"),
        pytest.param("LD_PRELOAD=\\\n/a.so\n", ["/a.so"], id="join_first"),
        pytest.param("export LD_PRELOAD=/a.so\n", [], id="export"),
        pytest.param("LD_PRELOAD='/a.so /b.so'\n", ["/a.so", "/b.so"], id="single"),
        pytest.param(
            'LD_PRELOAD="/opt/"lib.so\n', ["/opt/lib.so"], id="quote_then_plain"
        ),
        pytest.param('LD_PRELOAD="/opt" "/lib.so"\n', ["/opt/lib.so"], id="two_quotes"),
        pytest.param(
            'LD_PRELOAD="/a\\$.so:/b\\x.so"\n', ["/a$.so", "/b\\x.so"], id="escapes"
        ),
        pytest.param(
            "LD_PRELOAD=/opt/my\\ lib.so\n", ["/opt/my", "lib.so"], id="blank"
        ),
        pytest.param('LD_PRELOAD="/a.so\n/b.so"\n', ["/a.so\n/b.so"], id="quoted_end"),
        pytest.param("LD_AUDIT=/a.so\rLD_PRELOAD=/b.so\n", ["/a.so", "/b.so"], id="cr"),
        pytest.param("# note \\\nLD_PRELOAD=/a.so\n", ["/a.so"], id="comment_join"),
        pytest.param(";LD_PRELOAD=/a.so\n", [], id="semicolon"),
        pytest.param("LD_PRELOAD\n=/a.so\n", [], id="key_cut"),
        pytest.param("LD_PRELOAD=\nLD_AUDIT=/a.so\n", ["/a.so"], id="empty_value"),
        pytest.param("LD_PRELOAD=/a.so\\", ["/a.so"], id="backslash_at_the_end"),
        pytest.param("LD_PRELOAD='/a.so", ["/a.so"], id="open_single"),
        pytest.param('LD_PRELOAD="/a.so\\', ["/a.so"], id="open_double"),
        pytest.param(
            "LD_AUDIT=/a.so\nLD_PRELOAD=/b.so\x00\nLD_AUDIT=/c.so\n",
            ["/a.so", "/b.so"],
            id="text_before_a_nul_byte",
        ),
    ],
)
def test_systemd_environment_file_is_lexed_the_way_systemd_lexes_it(
    tmp_path: Path, text: str, libraries: list[str]
) -> None:
    """Comments, quotes, escapes and line ends of a systemd file follow its lexer."""
    context = linux_context(tmp_path, {_ENVIRONMENT_DROP_IN: text})

    findings = LdPreloadVariable(context).run()

    assert [finding.value.partition("=")[2] for finding in findings] == libraries


def test_line_opening_with_an_equals_sign_leaves_the_next_line_standing(
    tmp_path: Path,
) -> None:
    """systemd takes a leading = into the key, so its quote opens no value."""
    text = f"='open\nLD_PRELOAD={_HOOK}\n"
    context = linux_context(tmp_path, {_ENVIRONMENT_DROP_IN: text})

    findings = LdPreloadVariable(context).run()

    assert [finding.value for finding in findings] == [f"LD_PRELOAD={_HOOK}"]


@pytest.mark.parametrize("mark", ["#", ";"])
def test_commented_manager_setting_yields_no_finding(tmp_path: Path, mark: str) -> None:
    """A manager setting behind either comment mark of systemd sets nothing."""
    setting = f"[Manager]\n{mark}DefaultEnvironment=LD_PRELOAD={_HOOK}\n"
    context = linux_context(tmp_path, {_SYSTEM_MANAGER: setting})

    assert LdPreloadVariable(context).run() == []


def test_line_of_a_pam_env_file_ends_at_a_line_feed_alone(tmp_path: Path) -> None:
    """A carriage return before the line feed keeps a backslash from joining lines."""
    text = "LD_PRELOAD \\\r\n    DEFAULT=/x.so\n"
    context = linux_context(tmp_path, {_PAM_ENV_CONF: text})

    assert LdPreloadVariable(context).run() == []


@pytest.mark.parametrize(
    ("line", "paths"),
    [
        pytest.param("", [], id="no_pam_env_line"),
        pytest.param("pam_env.so", [], id="user_readenv_off"),
        pytest.param(
            "pam_env.so user_readenv=1", [f"/{_USER_FILE}"], id="user_readenv_on"
        ),
        pytest.param(
            "pam_env.so user_readenv=1 user_envfile=.env", [], id="other_file"
        ),
        pytest.param(
            "pam_env.so user_readenv=1 user_envfile=", [f"/{_USER_FILE}"], id="empty"
        ),
    ],
)
def test_pam_environment_below_a_home_is_read_where_pam_env_reads_it(
    tmp_path: Path, line: str, paths: list[str]
) -> None:
    """pam_env reads .pam_environment below a home only where user_readenv is on."""
    context = linux_context(
        tmp_path,
        {
            _PAM_LOGIN: f"session required {line}\n" if line else "",
            _USER_FILE: f"LD_PRELOAD={_HOOK}\n",
        },
    )

    assert [finding.path for finding in LdPreloadVariable(context).run()] == paths


@pytest.mark.parametrize(
    ("config", "values"),
    [
        pytest.param(_PERMITTED, _BOTH, id="yes"),
        pytest.param("X11Forwarding no\n", [], id="keyword_absent"),
        pytest.param(f"PermitUserEnvironment no\n{_PERMITTED}", [], id="first_value"),
        pytest.param("PermitUserEnvironment YES\n", _BOTH, id="yes_in_capitals"),
        pytest.param(
            "PermitUserEnvironment LANG,LD_AUDIT\n", _AUDIT, id="pattern_list"
        ),
        pytest.param("PermitUserEnvironment LD_*,!LD_AUDIT\n", _PRELOAD, id="negated"),
        pytest.param("PermitUserEnvironment L?_PR*D\n", _PRELOAD, id="wildcards"),
        pytest.param("PermitUserEnvironment *_*O*\n", _PRELOAD, id="many_stars"),
        pytest.param(f"Match all\n  {_PERMITTED}", _BOTH, id="match_all"),
        pytest.param(f"Match User alice\n  {_PERMITTED}", [], id="match_block"),
        pytest.param(f"Host alice\n  {_PERMITTED}", [], id="host_block"),
        pytest.param(
            f"{_PERMITTED}Match User bob\n  PermitUserEnvironment no\n",
            [],
            id="later_match_block",
        ),
        pytest.param(
            "Include /etc/ssh/sshd_config.d/50-env.conf\n", _BOTH, id="included_file"
        ),
    ],
)
def test_environment_file_of_sshd_gives_the_variables_its_configuration_permits(
    tmp_path: Path, config: str, values: list[str]
) -> None:
    """sshd takes the variables its configuration permits from the file of a home."""
    context = linux_context(
        tmp_path,
        {
            _SSHD_CONFIG: config,
            "etc/ssh/sshd_config.d/50-env.conf": _PERMITTED,
            _SSH_USER_ENVIRONMENT: _SSH_ENVIRONMENT,
        },
    )

    findings = LdPreloadVariable(context).run()

    assert [(f.path, f.value, f.access_gained) for f in findings] == [
        (f"/{_SSH_USER_ENVIRONMENT}", value, AccessLevel.USER) for value in values
    ]


@pytest.mark.parametrize(("length", "values"), [(1022, _PRELOAD), (1023, [])])
def test_sshd_pattern_list_ends_at_a_pattern_too_long_for_sshd(
    tmp_path: Path, length: int, values: list[str]
) -> None:
    """A pattern of 1023 characters ends sshd's list with no variable taken."""
    config = f"PermitUserEnvironment LD_PRELOAD,{'x' * length}\n"
    context = linux_context(
        tmp_path,
        {
            _SSHD_CONFIG: config,
            _SSH_USER_ENVIRONMENT: _SSH_ENVIRONMENT,
        },
    )

    assert [finding.value for finding in LdPreloadVariable(context).run()] == values


@pytest.mark.parametrize(
    ("files", "values"),
    [
        pytest.param({"bin/sh": "elf"}, [], id="absent_from_a_full_tree"),
        pytest.param({}, _BOTH, id="unknown_to_a_collection"),
    ],
)
def test_environment_file_of_sshd_without_its_configuration(
    tmp_path: Path, files: dict[str, str], values: list[str]
) -> None:
    """sshd exits without sshd_config, and one a tree leaves unknown may permit it."""
    context = linux_context(
        tmp_path, {**files, _SSH_USER_ENVIRONMENT: _SSH_ENVIRONMENT}
    )

    assert [finding.value for finding in LdPreloadVariable(context).run()] == values


def test_sshd_configuration_read_in_part_leaves_the_file_in_use(tmp_path: Path) -> None:
    """An sshd_config past the size limit may permit the file, which is then read."""
    padded = "PermitUserEnvironment no\n" + "#" * (1 << 20)
    context = linux_context(
        tmp_path,
        {
            _SSHD_CONFIG: padded,
            _SSH_USER_ENVIRONMENT: _SSH_ENVIRONMENT,
        },
    )

    values = [finding.value for finding in LdPreloadVariable(context).run()]

    assert values == _BOTH
    (failure,) = ledger.failures()
    assert (failure.check_id, failure.artifact) == (
        "ld_preload_variable",
        f"/{_SSHD_CONFIG}",
    )


def test_sshd_configuration_read_in_part_counts_whoever_read_it_first(
    tmp_path: Path,
) -> None:
    """A PAM file that includes sshd_config leaves its partial read in force."""
    padded = _PERMITTED + "#" * (1 << 20)
    context = linux_context(
        tmp_path,
        {
            _SSHD_CONFIG: padded,
            "etc/pam.d/zz-unused": "@include /etc/ssh/sshd_config\n",
            _SSH_USER_ENVIRONMENT: _SSH_ENVIRONMENT,
        },
    )

    values = [finding.value for finding in LdPreloadVariable(context).run()]

    assert values == _BOTH
    (failure,) = ledger.failures()
    assert failure.artifact == f"/{_SSHD_CONFIG}"


def test_one_long_block_line_is_read_once_for_all_values_below_it(
    tmp_path: Path,
) -> None:
    """Values below one Match line share the block, which is read a single time."""
    config = "Match all #" + "x" * 250_000 + "\n" + _PERMITTED * 10_000
    context = linux_context(
        tmp_path,
        {
            _SSHD_CONFIG: config,
            _SSH_USER_ENVIRONMENT: _SSH_ENVIRONMENT,
        },
    )

    values = [finding.value for finding in LdPreloadVariable(context).run()]

    assert values == _BOTH


def test_pam_env_files_past_sixteen_names_are_named_in_the_ledger(
    tmp_path: Path,
) -> None:
    """Sixteen distinct pam_env file names are read below each home, the rest is cut."""
    lines = "".join(
        f"session required pam_env.so user_readenv=1 user_envfile=.e{number}\n"
        for number in range(16)
    )
    lines += "session required pam_env.so envfile=/etc/default/cut\n"
    context = linux_context(
        tmp_path,
        {
            _PAM_LOGIN: lines,
            "home/alice/.e0": "LD_PRELOAD=/a.so\n",
            "home/alice/.e15": "LD_PRELOAD=/b.so\n",
            "etc/default/cut": "LD_PRELOAD=/c.so\n",
        },
    )

    paths = [finding.path for finding in LdPreloadVariable(context).run()]

    assert paths == ["/home/alice/.e0", "/home/alice/.e15"]
    (failure,) = ledger.failures()
    assert (failure.artifact, failure.error) == (
        f"/{_PAM_LOGIN}",
        _PAM_ENV_FILE_PAST_SHARED_BOUND,
    )


def test_pam_file_past_the_bound_all_pam_env_lines_share_is_recorded_for_it(
    tmp_path: Path,
) -> None:
    """A PAM file naming a pam_env file past sixteen in another PAM file is recorded."""
    lines = "".join(
        f"session required pam_env.so envfile=/etc/default/e{number}\n"
        for number in range(16)
    )
    context = linux_context(
        tmp_path,
        {
            "etc/pam.d/a": lines,
            "etc/pam.d/b": "session required pam_env.so envfile=/etc/default/cut\n",
            "etc/default/cut": "LD_PRELOAD=/c.so\n",
        },
    )

    assert LdPreloadVariable(context).run() == []
    (failure,) = ledger.failures()
    assert (failure.artifact, failure.error) == (
        "/etc/pam.d/b",
        _PAM_ENV_FILE_PAST_SHARED_BOUND,
    )


def test_file_named_by_many_pam_env_lines_counts_once(tmp_path: Path) -> None:
    """A name that several pam_env lines repeat is one file, read once per home."""
    lines = "session required pam_env.so user_readenv=1\n"
    context = linux_context(
        tmp_path,
        {
            _PAM_LOGIN: lines,
            _PAM_SSHD: lines + lines.replace("=1", "=1 debug"),
            _USER_FILE: f"LD_PRELOAD={_HOOK}\n",
        },
    )

    paths = [finding.path for finding in LdPreloadVariable(context).run()]

    assert paths == [f"/{_USER_FILE}"]
    assert ledger.failures() == ()


def test_fixed_file_a_pam_env_option_names_as_well_is_read_once(
    tmp_path: Path,
) -> None:
    """An option that names /etc/environment adds no second reading of the file."""
    line = "session required pam_env.so conffile=/etc/environment\n"
    context = linux_context(
        tmp_path,
        {_PAM_SSHD: line, _ENVIRONMENT: "LD_PRELOAD=/x.so\n"},
    )

    findings = LdPreloadVariable(context).run()

    assert [(f.path, f.value) for f in findings] == [
        (f"/{_ENVIRONMENT}", "LD_PRELOAD=/x.so")
    ]


def test_environment_file_of_sshd_keeps_the_rest_of_its_line_in_the_value(
    tmp_path: Path,
) -> None:
    """sshd keeps a hash in the value, skips export and comments, and cuts at a NUL."""
    text = (
        "LD_PRELOAD=/a.so # /b.so\nexport LD_AUDIT=/c.so\n  LD_AUDIT=/d.so\n"
        "#LD_PRELOAD=/e.so\nLD_PRELOAD=/f.so\x00/g.so\nLD_PRELOAD = /h.so\n"
    )
    context = linux_context(
        tmp_path, {_SSHD_CONFIG: _PERMITTED, _SSH_USER_ENVIRONMENT: text}
    )

    values = [finding.value for finding in LdPreloadVariable(context).run()]

    assert values == [
        "LD_PRELOAD=/a.so",
        "LD_PRELOAD=#",
        "LD_PRELOAD=/b.so",
        "LD_AUDIT=/d.so",
        "LD_PRELOAD=/f.so",
    ]


@pytest.mark.parametrize(
    ("files", "rows"),
    [
        pytest.param(
            {
                _SYSTEM_MANAGER: (
                    "[Manager]\nDefaultEnvironment=LD_PRELOAD=/a.so LD_PRELOAD=/b.so\n"
                )
            },
            [(f"/{_SYSTEM_MANAGER}", "LD_PRELOAD=/b.so")],
            id="in_one_setting",
        ),
        pytest.param(
            {
                _SYSTEM_MANAGER: "[Manager]\nDefaultEnvironment=LD_PRELOAD=/a.so\n",
                "etc/systemd/system.conf.d/x.conf": (
                    "[Manager]\nDefaultEnvironment=LD_PRELOAD=/b.so\n"
                ),
            },
            [("/etc/systemd/system.conf.d/x.conf", "LD_PRELOAD=/b.so")],
            id="in_a_drop_in",
        ),
        pytest.param(
            {
                _SYSTEM_MANAGER: "[Manager]\nDefaultEnvironment=LD_PRELOAD=/a.so\n",
                "etc/systemd/system.conf.d/x.conf": "[Manager]\nDefaultEnvironment=\n",
            },
            [],
            id="by_an_empty_value",
        ),
        pytest.param(
            {
                _SYSTEM_MANAGER: "[Manager]\nDefaultEnvironment=LD_PRELOAD=/a.so\n",
                "etc/systemd/system.conf.d/x.conf": "[Manager]\nManagerEnvironment=\n",
            },
            [(f"/{_SYSTEM_MANAGER}", "LD_PRELOAD=/a.so")],
            id="reset_of_the_other_key",
        ),
    ],
)
def test_later_manager_assignment_of_a_variable_replaces_the_earlier_one(
    tmp_path: Path, files: dict[str, str], rows: list[tuple[str, str]]
) -> None:
    """The manager keeps the last assignment of each variable per environment key."""
    context = linux_context(tmp_path, files)

    findings = LdPreloadVariable(context).run()

    assert [(finding.path, finding.value) for finding in findings] == rows


def test_manager_reads_the_main_file_it_finds_first(tmp_path: Path) -> None:
    """Of the main files below /etc, /run and /usr, the manager reads the first."""
    context = linux_context(
        tmp_path,
        {
            _SYSTEM_MANAGER: "[Manager]\nDefaultEnvironment=LD_AUDIT=/e.so\n",
            "usr/lib/systemd/system.conf": (
                "[Manager]\nDefaultEnvironment=LD_PRELOAD=/u.so\n"
            ),
        },
    )

    findings = LdPreloadVariable(context).run()

    assert [(finding.path, finding.value) for finding in findings] == [
        (f"/{_SYSTEM_MANAGER}", "LD_AUDIT=/e.so")
    ]


def test_manager_drop_ins_count_in_the_order_of_their_names(tmp_path: Path) -> None:
    """Drop-ins sort by name across folders, and /etc hides a vendor file's name."""
    context = linux_context(
        tmp_path,
        {
            "usr/lib/systemd/system.conf.d/10-a.conf": (
                "[Manager]\nDefaultEnvironment=LD_PRELOAD=/a.so LD_AUDIT=/c.so\n"
            ),
            "etc/systemd/system.conf.d/20-b.conf": (
                "[Manager]\nDefaultEnvironment=LD_PRELOAD=/b.so\n"
            ),
            "usr/lib/systemd/system.conf.d/30-c.conf": (
                "[Manager]\nDefaultEnvironment=LD_AUDIT=/vendor.so\n"
            ),
            "etc/systemd/system.conf.d/30-c.conf": "[Manager]\n",
        },
    )

    findings = LdPreloadVariable(context).run()

    assert [(finding.path, finding.value) for finding in findings] == [
        ("/etc/systemd/system.conf.d/20-b.conf", "LD_PRELOAD=/b.so"),
        ("/usr/lib/systemd/system.conf.d/10-a.conf", "LD_AUDIT=/c.so"),
    ]


def test_user_manager_reads_the_file_of_a_home_ahead_of_the_system_one(
    tmp_path: Path,
) -> None:
    """A home's user.conf replaces /etc/systemd/user.conf, and drop-ins reset it."""
    context = linux_context(
        tmp_path,
        {
            "home/alice/.config/systemd/user.conf": (
                "[Manager]\nDefaultEnvironment=LD_PRELOAD=/h.so\n"
            ),
            "etc/systemd/user.conf": "[Manager]\nDefaultEnvironment=LD_AUDIT=/e.so\n",
            "etc/systemd/user.conf.d/x.conf": (
                "[Manager]\nDefaultEnvironment=LD_PRELOAD=\n"
            ),
        },
    )

    findings = LdPreloadVariable(context).run()

    assert [(f.path, f.value, f.access_gained) for f in findings] == [
        ("/etc/systemd/user.conf", "LD_AUDIT=/e.so", AccessLevel.ROOT)
    ]


@pytest.mark.parametrize(
    ("unset", "drop_in", "values"),
    [
        pytest.param("LD_PRELOAD", "", [], id="name"),
        pytest.param("LD_PRELOAD=/a.so", "", [], id="assignment"),
        pytest.param(
            "LD_PRELOAD=/other.so", "", ["LD_PRELOAD=/a.so"], id="other_assignment"
        ),
        pytest.param(
            "LD_PRELOAD",
            "[Service]\nUnsetEnvironment=\n",
            ["LD_PRELOAD=/a.so"],
            id="reset_in_a_drop_in",
        ),
        pytest.param(
            'LD_PRELOAD "LD_AUDIT',
            "",
            [],
            id="words_before_a_refused_one",
        ),
    ],
)
def test_unset_environment_removes_the_assignment_it_names(
    tmp_path: Path, unset: str, drop_in: str, values: list[str]
) -> None:
    """UnsetEnvironment= drops a variable by name or by its exact assignment."""
    unit = (
        "[Service]\nEnvironment=LD_PRELOAD=/a.so\n"
        f"UnsetEnvironment={unset}\nExecStart=/opt/x\n"
    )
    files = {_SERVICE_UNIT: unit}
    if drop_in:
        files["etc/systemd/system/x.service.d/reset.conf"] = drop_in
    context = linux_context(tmp_path, files)

    found = [finding.value for finding in LdPreloadVariable(context).run()]

    assert found == values
