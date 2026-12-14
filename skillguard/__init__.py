"""SkillGuard: static security scanner for AI agent Skills."""

__version__ = "0.2.0"

from .scanner import Finding, ScanResult, SkillReport, scan_path  # noqa: E402

__all__ = ["Finding", "ScanResult", "SkillReport", "scan_path", "__version__"]
