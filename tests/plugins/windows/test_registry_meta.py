"""Tests of the metadata every registered Windows check declares."""

from __future__ import annotations

import re

from .conftest import windows_checks

_MITRE_ID = re.compile(r"T\d{4}(\.\d{3})?")
_SHORTEST_DESCRIPTION = 11


def test_every_check_declares_complete_metadata() -> None:
    """A blank or malformed field would reach a report as an unexplained row."""
    incomplete: dict[str, list[str]] = {}
    for check_id, plugin in windows_checks().items():
        definition = plugin.definition
        problems = [
            problem
            for problem, present in (
                ("technique is blank", not definition.technique.strip()),
                (
                    f"mitre_id {definition.mitre_id!r} is no technique id",
                    _MITRE_ID.fullmatch(definition.mitre_id) is None,
                ),
                (
                    f"description {definition.description!r} says too little",
                    len(definition.description.strip()) < _SHORTEST_DESCRIPTION,
                ),
            )
            if present
        ]
        if problems:
            incomplete[check_id] = problems

    assert incomplete == {}
