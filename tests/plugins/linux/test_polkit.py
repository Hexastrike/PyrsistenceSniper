"""Tests for the polkit rule file check (T1548)."""

from __future__ import annotations

import hashlib
from pathlib import Path, PurePosixPath

from pyrsistencesniper.core.models import AccessLevel
from pyrsistencesniper.plugins.linux.T1548.polkit import PolkitRule

from .conftest import linux_context
from .trees import linked_context

_RULE = "polkit.addRule(function(action, subject) { return polkit.Result.YES; });\n"
_PKLA = "[Planted]\nIdentity=unix-user:alice\nAction=*\nResultAny=yes\n"
_ADMINS = "[Configuration]\nAdminIdentities=unix-user:alice\n"
_PLANTED_RULES = "/etc/polkit-1/rules.d/49-planted.rules"
_DEFAULT_RULES = "/usr/share/polkit-1/rules.d/50-default.rules"
_PLANTED_PKLA = "/etc/polkit-1/localauthority/50-local.d/planted.pkla"


def test_rules_files_of_each_rules_directory_are_rows(tmp_path: Path) -> None:
    """A .rules file is reported as itself with root access, in /etc and /usr/share."""
    context = linux_context(
        tmp_path,
        {_PLANTED_RULES.lstrip("/"): _RULE, _DEFAULT_RULES.lstrip("/"): _RULE},
    )

    findings = PolkitRule(context).run()

    assert [(f.path, f.value, f.resolve_target) for f in findings] == [
        (_PLANTED_RULES,) * 3,
        (_DEFAULT_RULES,) * 3,
    ]
    assert all(f.access_gained is AccessLevel.ROOT for f in findings)


def test_pkla_file_one_folder_below_a_local_authority_is_a_row(tmp_path: Path) -> None:
    """A .pkla file one folder below either local authority root is one row."""
    vendor = "/var/lib/polkit-1/localauthority/10-vendor.d/vendor.pkla"
    context = linux_context(
        tmp_path, {_PLANTED_PKLA.lstrip("/"): _PKLA, vendor.lstrip("/"): _PKLA}
    )

    paths = [finding.path for finding in PolkitRule(context).run()]

    assert paths == [_PLANTED_PKLA, vendor]


def test_pkla_file_in_a_linked_store_folder_is_a_row(tmp_path: Path) -> None:
    """polkit follows a store folder that is a link, so its .pkla file is a row."""
    store = "/srv/store"
    link = "/etc/polkit-1/localauthority/60-link.d"
    context = linked_context(
        tmp_path, {f"{store}/planted.pkla".lstrip("/"): _PKLA}, {link: store}
    )

    (finding,) = PolkitRule(context).run()

    assert (finding.path, finding.value) == (
        f"{link}/planted.pkla",
        f"{store}/planted.pkla",
    )


def test_pkla_file_in_a_hidden_store_folder_is_a_row(tmp_path: Path) -> None:
    """polkit reads every folder of a local authority root, a leading dot included."""
    hidden = "/etc/polkit-1/localauthority/.hidden.d/planted.pkla"
    context = linux_context(tmp_path, {hidden.lstrip("/"): _PKLA})

    paths = [finding.path for finding in PolkitRule(context).run()]

    assert paths == [hidden]


def test_conf_files_of_the_admin_identity_folder_are_rows(tmp_path: Path) -> None:
    """A .conf file in localauthority.conf.d names the administrators and is a row."""
    planted = "/etc/polkit-1/localauthority.conf.d/60-planted.conf"
    context = linux_context(tmp_path, {planted.lstrip("/"): _ADMINS})

    paths = [finding.path for finding in PolkitRule(context).run()]

    assert paths == [planted]


def test_hidden_conf_file_of_the_admin_identity_folder_is_a_row(tmp_path: Path) -> None:
    """polkit reads each .conf name in localauthority.conf.d, a leading dot included."""
    hidden = "/etc/polkit-1/localauthority.conf.d/.planted.conf"
    context = linux_context(tmp_path, {hidden.lstrip("/"): _ADMINS})

    paths = [finding.path for finding in PolkitRule(context).run()]

    assert paths == [hidden]


def test_files_with_another_suffix_are_skipped(tmp_path: Path) -> None:
    """polkit reads .rules, .pkla and .conf names, so other files yield no finding."""
    context = linux_context(
        tmp_path,
        {
            "etc/polkit-1/rules.d/49-planted.rules.bak": _RULE,
            "etc/polkit-1/rules.d/README": "Rules in this folder are read by polkit.\n",
            "etc/polkit-1/localauthority/50-local.d/notes.txt": _PKLA,
        },
    )

    assert PolkitRule(context).run() == []


def test_linked_rule_file_is_reported_once(tmp_path: Path) -> None:
    """A rule file linked into /etc is one row, and resolution hashes its target."""
    target = "/usr/share/polkit-1/rules.d/49-planted.rules"
    context = linked_context(
        tmp_path, {target.lstrip("/"): _RULE}, {_PLANTED_RULES: target}
    )

    (finding,) = PolkitRule(context).run()
    resolved = context.resolve(finding)

    assert finding.path == _PLANTED_RULES
    assert (finding.value, finding.resolve_target) == (target, target)
    assert resolved.exists is True
    assert resolved.sha256 == hashlib.sha256(_RULE.encode()).hexdigest()


def test_host_without_polkit_files_yields_no_findings(tmp_path: Path) -> None:
    """A host without polkit rule files yields no findings."""
    assert PolkitRule(linux_context(tmp_path, {})).run() == []


def test_pkla_file_directly_in_a_local_authority_root_is_skipped(
    tmp_path: Path,
) -> None:
    """polkit reads .pkla files from the folders of the root, one level down."""
    context = linux_context(
        tmp_path,
        {
            "etc/polkit-1/localauthority/direct.pkla": _PKLA,
            _PLANTED_PKLA.lstrip("/"): _PKLA,
        },
    )

    paths = [finding.path for finding in PolkitRule(context).run()]

    assert paths == [_PLANTED_PKLA]


def test_link_under_a_name_polkit_passes_over_leaves_its_target_reported(
    tmp_path: Path,
) -> None:
    """polkit goes by the name, so a rule file stays a row beside a link to it."""
    planted = PurePosixPath(_PLANTED_RULES)
    context = linked_context(
        tmp_path,
        {_PLANTED_RULES.lstrip("/"): _RULE, _DEFAULT_RULES.lstrip("/"): _RULE},
        {
            str(planted.with_name("00")): planted.name,
            str(planted.with_name("README")): _DEFAULT_RULES,
        },
    )

    paths = [finding.path for finding in PolkitRule(context).run()]

    assert paths == [_PLANTED_RULES, _DEFAULT_RULES]


def test_pkla_file_with_a_link_beside_it_is_a_row(tmp_path: Path) -> None:
    """A link of another name in a local authority folder leaves the .pkla file in."""
    planted = PurePosixPath(_PLANTED_PKLA)
    context = linked_context(
        tmp_path,
        {_PLANTED_PKLA.lstrip("/"): _PKLA},
        {str(planted.with_name("00")): planted.name},
    )

    paths = [finding.path for finding in PolkitRule(context).run()]

    assert paths == [_PLANTED_PKLA]


def test_file_with_the_suffix_of_another_folder_is_skipped(tmp_path: Path) -> None:
    """Each folder has its own suffix, so a name another folder reads is left out."""
    context = linux_context(
        tmp_path,
        {
            "etc/polkit-1/rules.d/10-admins.conf": _ADMINS,
            "etc/polkit-1/rules.d/20-planted.pkla": _PKLA,
            "etc/polkit-1/localauthority/50-local.d/30-planted.rules": _RULE,
            "etc/polkit-1/localauthority/50-local.d/40-admins.conf": _ADMINS,
            "etc/polkit-1/localauthority.conf.d/50-planted.pkla": _PKLA,
            "etc/polkit-1/localauthority.conf.d/60-planted.rules": _RULE,
        },
    )

    assert PolkitRule(context).run() == []
