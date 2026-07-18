"""AttackLens — AI-powered external attack surface analyzer."""

__version__ = "0.1.0"

from attacklens.core import scan_domain
from attacklens.report.models import ScanReport, Finding, Severity

__all__ = ["scan_domain", "ScanReport", "Finding", "Severity", "__version__"]
