"""Detection pipeline: discover, execute, resolve, classify, and enrich findings."""

from __future__ import annotations

import dataclasses
import logging
from collections.abc import Callable

from pyrsistencesniper.core import ledger
from pyrsistencesniper.core.models import Finding, Severity
from pyrsistencesniper.core.platform import ScanContext
from pyrsistencesniper.core.profile import DetectionProfile
from pyrsistencesniper.plugins import (
    PLUGIN_REGISTRY,
    discover_plugins,
)
from pyrsistencesniper.plugins.base import PersistencePlugin

logger = logging.getLogger(__name__)

# Called with the stage name, the item being worked on and the item count.
ProgressCallback = Callable[[str, int, int], None]


def _technique_matches(plugin_cls: type[PersistencePlugin], tokens: set[str]) -> bool:
    """Match a check id or MITRE id; a bare T1547 also selects its sub-techniques."""
    definition = plugin_cls.definition
    if definition.id in tokens or definition.mitre_id in tokens:
        return True
    parent_technique = definition.mitre_id.split(".", 1)[0]
    return parent_technique in tokens


def _select_plugins(
    platform: str,
    profile: DetectionProfile,
    technique_filter: tuple[str, ...],
) -> list[type[PersistencePlugin]]:
    """Discover plugins and filter by platform, profile and technique selection."""
    discover_plugins(platform)
    tokens = set(technique_filter)

    return [
        plugin_cls
        for plugin_cls in PLUGIN_REGISTRY.values()
        if plugin_cls.platform == platform
        and profile.policy_for(plugin_cls.definition.id).enabled
        and (not tokens or _technique_matches(plugin_cls, tokens))
    ]


def _execute_plugins(
    plugins: list[type[PersistencePlugin]],
    context: ScanContext,
    progress: ProgressCallback | None,
) -> list[Finding]:
    """Execute each plugin and collect raw findings, isolating failures."""
    findings: list[Finding] = []
    total = len(plugins)

    for index, plugin_cls in enumerate(plugins):
        if progress is not None:
            progress("Running checks", index + 1, total)
        try:
            plugin = plugin_cls(context=context)
            findings.extend(plugin.run())
        # RecursionError and MemoryError are caught with the rest on purpose: a
        # file built to exhaust one check costs that check and the scan goes on.
        except Exception as exc:
            logger.warning(
                "Check %s failed and produced no findings: %s: %s",
                plugin_cls.definition.id,
                type(exc).__name__,
                exc,
            )
            logger.debug("Check error details:", exc_info=True)
            ledger.record_check_failure(plugin_cls.definition.id, exc)

    return findings


def _deduplicate(findings: list[Finding], context: ScanContext) -> list[Finding]:
    """Drop repeats within one check; the same value from two checks is signal."""
    seen: set[tuple[str, str, str]] = set()
    unique: list[Finding] = []
    for finding in findings:
        identity = (finding.check_id, context.path_key(finding.path), finding.value)
        if identity in seen:
            continue
        seen.add(identity)
        unique.append(finding)
    return unique


# A stage that fails on one finding keeps that finding as it was: losing the
# detail a stage adds must never cost the report the finding itself.
def _apply_stage(
    findings: list[Finding],
    stage: str,
    operation: Callable[[Finding], Finding],
    progress: ProgressCallback | None,
) -> list[Finding]:
    """Run one per-finding stage, keeping a finding the stage could not process."""
    total = len(findings)
    processed: list[Finding] = []
    for index, finding in enumerate(findings):
        if progress is not None:
            progress(stage, index + 1, total)
        try:
            processed.append(operation(finding))
        except Exception as exc:
            logger.warning(
                "%s failed for a %s finding: %s: %s",
                stage,
                finding.check_id,
                type(exc).__name__,
                exc,
            )
            logger.debug("%s error details:", stage, exc_info=True)
            ledger.record_artifact_failure(
                finding.check_id,
                finding.path,
                f"{stage} failed: {ledger.describe_failure(exc)}",
            )
            processed.append(finding)
    return processed


def _classify(findings: list[Finding], profile: DetectionProfile) -> list[Finding]:
    """Return every finding with the severity the profile assigns it."""
    return [
        dataclasses.replace(
            finding, severity=profile.policy_for(finding.check_id).classify(finding)
        )
        for finding in findings
    ]


def run_pipeline(
    context: ScanContext,
    *,
    profile: DetectionProfile,
    technique_filter: tuple[str, ...] = (),
    min_severity: Severity = Severity.MEDIUM,
    timeline: bool = True,
    progress: ProgressCallback | None = None,
) -> list[Finding]:
    """Run the full detection pipeline and return resolved, classified findings."""
    plugins = _select_plugins(context.platform, profile, technique_filter)
    if not plugins:
        return []

    raw = _execute_plugins(plugins, context, progress)
    resolved = _apply_stage(
        _deduplicate(raw, context), "Resolving findings", context.resolve, progress
    )
    reported = [
        finding
        for finding in _classify(resolved, profile)
        if finding.severity.rank >= min_severity.rank
    ]
    if timeline:
        reported = _apply_stage(
            reported, "Resolving timestamps", context.timestamp, progress
        )
    return reported
