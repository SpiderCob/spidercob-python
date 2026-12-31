"""
spidercob — Python SDK for the Spidercob DLP API.

Quick start::

    from spidercob import Client

    client = Client(api_key="your-api-key")
    result = client.scan("My AWS key is AKIAIOSFODNN7EXAMPLE")

    print(result.highest_severity)       # CRITICAL
    print(result.critical[0].type)       # aws_access_key
    print(result.ai_insight)             # CISO-grade analysis
    print(result.compliance_alerts)      # ["PCI-DSS", "SOC2"]

Full docs: https://github.com/SpiderCob/spidercob-python
"""

from spidercob._client import (
    Client,
    ScanResult,
    Finding,
    CodeScanResult,
    CodeFinding,
    RepoScanResult,
    RepoFileResult,
    SpidercobError,
    AuthenticationError,
    RateLimitError,
    InvalidResponseError,
    scan_deps,
    scan_deps_text,
)
from spidercob._models import classify_dlp_intent, classify_code_risk

__version__ = "0.5.0"
__all__ = [
    "Client",
    "ScanResult",
    "Finding",
    "CodeScanResult",
    "CodeFinding",
    "RepoScanResult",
    "RepoFileResult",
    "SpidercobError",
    "AuthenticationError",
    "RateLimitError",
    "InvalidResponseError",
    "scan_deps",
    "scan_deps_text",
    "classify_dlp_intent",
    "classify_code_risk",
    "__version__",
]
