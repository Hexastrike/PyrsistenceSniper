"""YAML-driven detection profiles with global and per-check allow/block rules."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path

import yaml

from pyrsistencesniper.core.models import (
    MATCH_TO_SEVERITY,
    FilterRule,
    Finding,
    MatchResult,
    Severity,
)

_PROFILE_KEYS = frozenset({"allow", "block", "checks"})
_CHECK_KEYS = frozenset({"enabled", "allow", "block"})
_TEXT_KEYS = ("reason", "signer", "hash")
_PATTERN_KEYS = ("value_matches", "path_matches")
_RULE_KEYS = frozenset({*_TEXT_KEYS, *_PATTERN_KEYS})


# A profile is a detection: its block rules raise findings and its allow rules
# hide them. One that cannot be applied exactly as written is refused whole,
# because a rule that is dropped or widened in silence changes the result of a
# scan without anyone having decided it.
class ProfileError(ValueError):
    """Raised when a detection profile cannot be applied exactly as written."""


@dataclass(frozen=True, slots=True)
class CheckPolicy:
    """Allow and block rules that decide one check's severities."""

    enabled: bool = True
    allow: tuple[FilterRule, ...] = ()
    block: tuple[FilterRule, ...] = ()

    def classify(self, finding: Finding) -> Severity:
        """Assign a severity by matching the finding against block then allow rules."""
        if any(rule.match_result(finding) is MatchResult.FULL for rule in self.block):
            return Severity.HIGH

        best = MatchResult.NONE
        for rule in self.allow:
            result = rule.match_result(finding)
            if result is MatchResult.FULL:
                return MATCH_TO_SEVERITY[MatchResult.FULL]
            if result is MatchResult.PARTIAL:
                best = MatchResult.PARTIAL

        return MATCH_TO_SEVERITY[best]


@dataclass(frozen=True, slots=True)
class DetectionProfile:
    """A parsed profile: global rules plus per-check overrides."""

    allow: tuple[FilterRule, ...] = ()
    block: tuple[FilterRule, ...] = ()
    checks: dict[str, CheckPolicy] = field(default_factory=dict)

    @classmethod
    def load(cls, path: Path) -> DetectionProfile:
        """Parse a YAML profile file, raising ProfileError when it is not usable."""
        raw = _read_yaml(path)
        try:
            data = _mapping(raw, "profile", _PROFILE_KEYS)
            return cls(
                allow=_rules(data.get("allow"), "allow"),
                block=_rules(data.get("block"), "block"),
                checks=_checks(data.get("checks")),
            )
        except ProfileError as error:
            raise ProfileError(f"Detection profile {path}: {error}") from None

    def policy_for(self, check_id: str) -> CheckPolicy:
        """Return the merged policy (global and check-specific rules) for a check."""
        override = self.checks.get(check_id)
        if override is None:
            return CheckPolicy(allow=self.allow, block=self.block)
        return CheckPolicy(
            enabled=override.enabled,
            allow=(*self.allow, *override.allow),
            block=(*self.block, *override.block),
        )


def _read_yaml(path: Path) -> object:
    """Read a YAML profile, treating a file with no content as an empty mapping."""
    try:
        with path.open("r", encoding="utf-8") as profile_file:
            data = yaml.safe_load(profile_file)
    except FileNotFoundError:
        raise ProfileError(f"Detection profile not found: {path}") from None
    except (yaml.YAMLError, OSError) as error:
        raise ProfileError(f"Detection profile {path} is unreadable: {error}") from None
    return {} if data is None else data


def _mapping(raw: object, where: str, allowed: frozenset[str]) -> dict[str, object]:
    """Return a mapping whose keys are all known, or say where it is not one."""
    if not isinstance(raw, dict):
        raise ProfileError(f"{where} must be a mapping, got {type(raw).__name__}")
    unknown = sorted(str(key) for key in raw if key not in allowed)
    if unknown:
        raise ProfileError(
            f"{where} has unknown key(s) {', '.join(unknown)}; "
            f"known keys are {', '.join(sorted(allowed))}"
        )
    return raw


def _checks(raw: object) -> dict[str, CheckPolicy]:
    """Convert the per-check section into a policy per check id."""
    if raw is None:
        return {}
    if not isinstance(raw, dict):
        raise ProfileError(f"checks must be a mapping, got {type(raw).__name__}")
    checks: dict[str, CheckPolicy] = {}
    for check_id, check_data in raw.items():
        where = f"checks.{check_id}"
        policy = _mapping(check_data, where, _CHECK_KEYS)
        enabled = policy.get("enabled", True)
        if not isinstance(enabled, bool):
            raise ProfileError(f"{where}.enabled must be true or false")
        checks[str(check_id)] = CheckPolicy(
            enabled=enabled,
            allow=_rules(policy.get("allow"), f"{where}.allow"),
            block=_rules(policy.get("block"), f"{where}.block"),
        )
    return checks


def _rules(raw: object, where: str) -> tuple[FilterRule, ...]:
    """Convert a rule list into validated FilterRule instances."""
    if raw is None:
        return ()
    if not isinstance(raw, list):
        raise ProfileError(f"{where} must be a list, got {type(raw).__name__}")
    return tuple(_rule(item, f"{where}[{index}]") for index, item in enumerate(raw))


def _rule(raw: object, where: str) -> FilterRule:
    """Build one rule from a mapping whose fields must all be non-empty text."""
    item = _mapping(raw, where, _RULE_KEYS)
    for key, value in item.items():
        if isinstance(value, (int, float)):
            raise ProfileError(
                f"{where}.{key} must be text; quote a value YAML reads as a number"
            )
        # An empty condition would widen the rule to its other fields.
        if not isinstance(value, str) or not value.strip():
            raise ProfileError(f"{where}.{key} must be text that is not empty")
    text = {key: str(item.get(key, "")) for key in _TEXT_KEYS}
    return FilterRule(
        reason=text["reason"],
        signer=text["signer"],
        hash=text["hash"],
        value_matches=_pattern(item, "value_matches", where),
        path_matches=_pattern(item, "path_matches", where),
    )


def _pattern(item: dict[str, object], key: str, where: str) -> re.Pattern[str] | None:
    """Compile a rule's regular expression, or return None when it states none."""
    source = item.get(key)
    if not source:
        return None
    try:
        return re.compile(str(source), re.IGNORECASE)
    except re.error as error:
        raise ProfileError(f"{where}.{key} is not a valid regex: {error}") from None
