"""The scan pipeline that runs the checks and resolves, grades and dates findings."""

from __future__ import annotations

import dataclasses
import logging
from collections.abc import Callable

from pyrsistencesniper.core import ledger
from pyrsistencesniper.core.models import AccessLevel, Finding, Severity
from pyrsistencesniper.core.platform import ScanContext
from pyrsistencesniper.core.profile import DetectionProfile
from pyrsistencesniper.plugins import PLUGIN_REGISTRY, discover_plugins
from pyrsistencesniper.plugins.base import PersistencePlugin

logger = logging.getLogger(__name__)

ProgressCallback = Callable[[str, int, int], None]


def _matches_filter(
    plugin_cls: type[PersistencePlugin], technique_filter: tuple[str, ...]
) -> bool:
    """Report whether a filter token is the check id, the MITRE id or its technique."""
    definition = plugin_cls.definition
    technique = definition.mitre_id.partition(".")[0]
    return any(
        token in (definition.id, definition.mitre_id, technique)
        for token in technique_filter
    )


def _select_plugins(
    platform: str,
    profile: DetectionProfile,
    technique_filter: tuple[str, ...],
) -> list[type[PersistencePlugin]]:
    """Import the platform's checks and return the enabled ones the filter selects."""
    discover_plugins(platform)
    return [
        plugin_cls
        for plugin_cls in PLUGIN_REGISTRY.values()
        if plugin_cls.platform == platform
        and profile.policy_for(plugin_cls.definition.id).enabled
        and (not technique_filter or _matches_filter(plugin_cls, technique_filter))
    ]


def _execute_plugins(
    plugins: list[type[PersistencePlugin]],
    context: ScanContext,
    progress: ProgressCallback | None,
) -> list[Finding]:
    """Run the checks and collect their findings, recording each check that raises."""
    findings: list[Finding] = []
    for position, plugin_cls in enumerate(plugins, start=1):
        if progress is not None:
            progress("Running checks", position, len(plugins))
        try:
            findings.extend(plugin_cls(context).run())
        except Exception as exc:
            logger.debug("Check error details:", exc_info=True)
            ledger.record_check_failure(plugin_cls.definition.id, exc)
    return findings


def _deduplicate(findings: list[Finding], context: ScanContext) -> list[Finding]:
    """Keep the first finding a check reports for each path, value and access."""
    first_reported: dict[tuple[str, str, str, AccessLevel], Finding] = {}
    for finding in findings:
        identity = (
            finding.check_id,
            context.path_key(finding.path),
            finding.value,
            finding.access_gained,
        )
        first_reported.setdefault(identity, finding)
    return list(first_reported.values())


def _apply_stage(
    findings: list[Finding],
    label: str,
    stage: Callable[[Finding], Finding],
    progress: ProgressCallback | None,
) -> list[Finding]:
    """Apply a stage to each finding, keeping the original of a finding it fails on."""
    processed: list[Finding] = []
    for position, finding in enumerate(findings, start=1):
        if progress is not None:
            progress(label, position, len(findings))
        try:
            processed.append(stage(finding))
        except Exception as exc:
            full_reason = f"{label} failed: {type(exc).__name__}: {exc}"
            ledger.record_artifact_failure(finding.check_id, finding.path, full_reason)
            logger.debug("%s error details:", label, exc_info=True)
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
    """Run the selected checks and return the graded findings min_severity keeps."""
    plugins = _select_plugins(context.platform, profile, technique_filter)
    findings = _deduplicate(_execute_plugins(plugins, context, progress), context)
    resolved = _apply_stage(findings, "Resolving findings", context.resolve, progress)
    reported = [
        finding
        for finding in _classify(resolved, profile)
        if finding.severity.rank >= min_severity.rank
    ]
    if timeline:
        return _apply_stage(
            reported, "Resolving timestamps", context.timestamp, progress
        )
    return reported
