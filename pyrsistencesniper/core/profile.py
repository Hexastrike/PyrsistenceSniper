"""Detection profiles: global and per-check allow and block rules read from YAML."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml
from yaml.composer import ComposerError

from pyrsistencesniper.core.filesystem import io_path
from pyrsistencesniper.core.models import (
    MATCH_TO_SEVERITY,
    FilterRule,
    Finding,
    MatchResult,
    Severity,
)

_PROFILE_KEYS = frozenset({"allow", "block", "checks"})
_CHECK_KEYS = frozenset({"enabled", "allow", "block"})
_CONDITION_KEYS = frozenset({"signer", "hash", "value_matches", "path_matches"})
_RULE_KEYS = frozenset({"reason", *_CONDITION_KEYS})

_SHA256_HEX = re.compile(r"[0-9a-fA-F]{64}")


class ProfileError(ValueError):
    """Raised for a profile file that is missing, unreadable or breaks the schema."""


@dataclass(frozen=True, slots=True)
class CheckPolicy:
    """Whether one check runs, and the allow and block rules that rate its findings."""

    enabled: bool = True
    allow: tuple[FilterRule, ...] = ()
    block: tuple[FilterRule, ...] = ()

    def classify(self, finding: Finding) -> Severity:
        """Assign a severity by matching the finding against block then allow rules."""
        if any(rule.match_result(finding) is MatchResult.FULL for rule in self.block):
            return Severity.HIGH

        best_match = MatchResult.NONE
        for rule in self.allow:
            match = rule.match_result(finding)
            if match is MatchResult.FULL:
                return MATCH_TO_SEVERITY[match]
            if match is MatchResult.PARTIAL:
                best_match = match

        return MATCH_TO_SEVERITY[best_match]


@dataclass(frozen=True, slots=True)
class DetectionProfile:
    """Global allow and block rules, and a policy for each check the profile names."""

    allow: tuple[FilterRule, ...] = ()
    block: tuple[FilterRule, ...] = ()
    checks: dict[str, CheckPolicy] = field(default_factory=dict)

    @classmethod
    def load(cls, path: Path) -> DetectionProfile:
        """Load and validate a profile file, raising ProfileError at its first fault."""
        document = _read_yaml(path)
        try:
            sections = _mapping_of_known_keys(document, "profile", _PROFILE_KEYS)
            return cls(
                allow=_rules(sections.get("allow"), "allow"),
                block=_rules(sections.get("block"), "block"),
                checks=_checks(sections.get("checks")),
            )
        # Converting an int key of over 4300 digits to text raises ValueError.
        except ValueError as error:
            raise ProfileError(f"Detection profile {path}: {error}") from None

    def policy_for(self, check_id: str) -> CheckPolicy:
        """Return a check's policy, its own rules appended to the global ones."""
        own_policy = self.checks.get(check_id)
        if own_policy is None:
            return CheckPolicy(allow=self.allow, block=self.block)
        return CheckPolicy(
            enabled=own_policy.enabled,
            allow=(*self.allow, *own_policy.allow),
            block=(*self.block, *own_policy.block),
        )


def _read_yaml(path: Path) -> object:
    """Parse a profile as YAML in UTF-8 or UTF-16, refusing one that fails to load."""
    try:
        with io_path(path).open("rb") as profile_file:
            document = yaml.load(profile_file, Loader=_UniqueKeyLoader)  # noqa: S506
    except FileNotFoundError:
        raise ProfileError(f"Detection profile not found: {path}") from None
    except Exception as error:
        raise ProfileError(f"Detection profile {path} is unreadable: {error}") from None
    return {} if document is None else document


class _UniqueKeyLoader(yaml.SafeLoader):
    """A safe YAML loader that refuses a document whose mappings repeat a key."""

    def get_single_node(self) -> yaml.Node | None:
        """Compose the stream's document, refusing it when a mapping repeats a key."""
        document = super().get_single_node()
        if document is None:
            return None
        pending = [document]
        visited: set[yaml.Node] = set()
        while pending:
            node = pending.pop()
            if node in visited:
                continue
            visited.add(node)
            if isinstance(node, yaml.MappingNode):
                _refuse_repeated_key(node)
                pending.extend(child for pair in node.value for child in pair)
            elif isinstance(node, yaml.SequenceNode):
                pending.extend(node.value)
        return document


def _refuse_repeated_key(mapping: yaml.MappingNode) -> None:
    """Raise a ComposerError where a mapping states a key for the second time."""
    stated: set[tuple[str, str]] = set()
    for key, _ in mapping.value:
        if not isinstance(key, yaml.ScalarNode):
            continue
        identity = (key.tag, key.value)
        if identity in stated:
            raise ComposerError(
                "while composing a mapping",
                mapping.start_mark,
                f"found duplicate key {key.value!r}",
                key.start_mark,
            )
        stated.add(identity)


def _mapping(raw: object, where: str) -> dict[Any, Any]:
    """Return the mapping at one place, refusing a value of another type."""
    if not isinstance(raw, dict):
        raise ProfileError(f"{where} must be a mapping, got {type(raw).__name__}")
    return raw


def _mapping_of_known_keys(
    raw: object, where: str, known_keys: frozenset[str]
) -> dict[str, object]:
    """Return the mapping at one place, refusing another type or an unknown key."""
    mapping = _mapping(raw, where)
    unknown = sorted(str(key) for key in mapping if key not in known_keys)
    if unknown:
        raise ProfileError(
            f"{where} has unknown key(s) {', '.join(unknown)}; "
            f"known keys are {', '.join(sorted(known_keys))}"
        )
    return mapping


def _checks(raw: object) -> dict[str, CheckPolicy]:
    """Convert the per-check section into a policy per check id."""
    if raw is None:
        return {}
    policies: dict[str, CheckPolicy] = {}
    for check_id, raw_section in _mapping(raw, "checks").items():
        where = f"checks.{check_id}"
        section = _mapping_of_known_keys(raw_section, where, _CHECK_KEYS)
        enabled = section.get("enabled", True)
        if not isinstance(enabled, bool):
            raise ProfileError(f"{where}.enabled must be true or false")
        policies[str(check_id)] = CheckPolicy(
            enabled=enabled,
            allow=_rules(section.get("allow"), f"{where}.allow"),
            block=_rules(section.get("block"), f"{where}.block"),
        )
    return policies


def _rules(raw: object, where: str) -> tuple[FilterRule, ...]:
    """Convert a rule list into validated FilterRule instances."""
    if raw is None:
        return ()
    if not isinstance(raw, list):
        raise ProfileError(f"{where} must be a list, got {type(raw).__name__}")
    return tuple(
        _rule(raw_rule, f"{where}[{index}]") for index, raw_rule in enumerate(raw)
    )


def _rule(raw: object, where: str) -> FilterRule:
    """Build one rule, refusing one without a condition or with a malformed hash."""
    fields = _text_fields(_mapping_of_known_keys(raw, where, _RULE_KEYS), where)
    if fields.keys().isdisjoint(_CONDITION_KEYS):
        raise ProfileError(f"{where} needs one of {', '.join(sorted(_CONDITION_KEYS))}")
    digest = fields.get("hash", "")
    if digest and not _SHA256_HEX.fullmatch(digest):
        raise ProfileError(f"{where}.hash must be the 64 hex digits of a SHA-256")
    return FilterRule(
        reason=fields.get("reason", ""),
        signer=fields.get("signer", ""),
        hash=digest,
        value_matches=_pattern(fields, "value_matches", where),
        path_matches=_pattern(fields, "path_matches", where),
    )


def _text_fields(fields: dict[str, object], where: str) -> dict[str, str]:
    """Return a rule's fields as text, refusing a blank value or one of another type."""
    texts: dict[str, str] = {}
    for key, field_value in fields.items():
        if field_value is not None and not isinstance(field_value, str):
            kind = type(field_value).__name__
            raise ProfileError(f"{where}.{key} must be text, got {kind}")
        if not isinstance(field_value, str) or not field_value.strip():
            raise ProfileError(f"{where}.{key} is blank")
        texts[key] = field_value
    return texts


def _pattern(fields: dict[str, str], key: str, where: str) -> re.Pattern[str] | None:
    """Compile a rule's regular expression, or return None when it states none."""
    source = fields.get(key)
    if source is None:
        return None
    try:
        return re.compile(source, re.IGNORECASE)
    except (re.error, ValueError, OverflowError, RecursionError) as error:
        raise ProfileError(f"{where}.{key} is an invalid regex: {error}") from None
