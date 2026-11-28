"""Tests for the seam between the pipeline and one operating system's support."""

from __future__ import annotations

from pyrsistencesniper.core.models import Finding, SourceRecord
from pyrsistencesniper.core.platform import ScanContext


class _MinimalContext(ScanContext):
    """A context that supplies the abstract members and keeps every default."""

    hostname = "HOST"

    def inventory(self) -> tuple[SourceRecord, ...]:
        """Report no sources."""
        return ()

    def resolve(self, finding: Finding) -> Finding:
        """Hand the finding on as it arrived."""
        return finding

    def timestamp(self, finding: Finding) -> Finding:
        """Hand the finding on as it arrived."""
        return finding


def test_a_platform_supplies_hostname_inventory_and_both_stages() -> None:
    """The seam leaves the host name, the inventory and both stages to each platform."""
    assert ScanContext.__abstractmethods__ == {
        "hostname",
        "inventory",
        "resolve",
        "timestamp",
    }


def test_the_default_path_key_is_the_path_as_spelled() -> None:
    """Two paths that differ in case alone stay two artifacts by default."""
    context = _MinimalContext()
    path = "/etc/Cron.d/job"

    assert context.path_key(path) == path
