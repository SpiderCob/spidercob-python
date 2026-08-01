"""Spidercob API client."""
from __future__ import annotations

import os
import time
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional
from urllib.error import HTTPError
from urllib.request import Request, urlopen
import json


BASE_URL = "https://spidercob.com"


@dataclass
class Finding:
    type: str
    description: str
    value: str
    severity: str
    position: str
    context: str = ""
    remediation: str = ""
    context_score: float = 0.0

    @classmethod
    def _from_dict(cls, d: Dict[str, Any]) -> "Finding":
        return cls(
            type=d.get("type", ""),
            description=d.get("description", ""),
            value=d.get("value", ""),
            severity=d.get("severity", ""),
            position=d.get("position", ""),
            context=d.get("context", ""),
            remediation=d.get("remediation", ""),
            context_score=d.get("context_score", 0.0),
        )


@dataclass
class ScanResult:
    id: int
    status: str
    risk_level: Optional[str]
    verdict: Optional[str]
    threat_score: int
    findings: List[Finding]
    scan_duration_ms: int
    ai_insight: Optional[str]
    compliance_alerts: List[str]
    remediations: List[str]
    created_at: str

    @property
    def has_findings(self) -> bool:
        return len(self.findings) > 0

    @property
    def critical(self) -> List[Finding]:
        return [f for f in self.findings if f.severity.upper() == "CRITICAL"]

    @property
    def high(self) -> List[Finding]:
        return [f for f in self.findings if f.severity.upper() == "HIGH"]

    @property
    def medium(self) -> List[Finding]:
        return [f for f in self.findings if f.severity.upper() == "MEDIUM"]

    @property
    def low(self) -> List[Finding]:
        return [f for f in self.findings if f.severity.upper() == "LOW"]

    @property
    def highest_severity(self) -> Optional[str]:
        for sev in ("CRITICAL", "HIGH", "MEDIUM", "LOW"):
            if any(f.severity.upper() == sev for f in self.findings):
                return sev
        return None

    def to_dict(self) -> Dict[str, Any]:
        result: Dict[str, Any] = {}
        for sev in ("CRITICAL", "HIGH", "MEDIUM", "LOW"):
            items = [f for f in self.findings if f.severity.upper() == sev]
            if items:
                result[sev] = [
                    {
                        "type": f.type,
                        "description": f.description,
                        "value": f.value,
                        "position": f.position,
                        "remediation": f.remediation,
                    }
                    for f in items
                ]
        return result

    @classmethod
    def _from_dict(cls, d: Dict[str, Any]) -> "ScanResult":
        findings = [Finding._from_dict(f) for f in (d.get("findings") or [])]
        return cls(
            id=d.get("id", 0),
            status=d.get("status", ""),
            risk_level=d.get("risk_level"),
            verdict=d.get("verdict"),
            threat_score=d.get("threat_score", 0),
            findings=findings,
            scan_duration_ms=d.get("scan_duration_ms") or d.get("duration", 0),
            ai_insight=d.get("aiInsight"),
            compliance_alerts=d.get("compliance_alerts", []),
            remediations=d.get("remediations", []),
            created_at=d.get("created_at", ""),
        )


class SpidercobError(Exception):
    def __init__(self, message: str, status_code: Optional[int] = None):
        super().__init__(message)
        self.status_code = status_code


class AuthenticationError(SpidercobError):
    pass


class RateLimitError(SpidercobError):
    pass


class Client:
    """
    Spidercob API client.

    Parameters
    ----------
    api_key:
        Your Spidercob API key. Falls back to the ``SPIDERCOB_API_KEY``
        environment variable if not provided.
    base_url:
        Override the default API base URL. Useful for self-hosted deployments.
    timeout:
        Request timeout in seconds (default: 30).

    Examples
    --------
    >>> from spidercob import Client
    >>> client = Client(api_key="your-api-key")
    >>> result = client.scan("My AWS key is AKIAIOSFODNN7EXAMPLE")
    >>> print(result.highest_severity)
    CRITICAL
    """

    def __init__(
        self,
        api_key: Optional[str] = None,
        base_url: str = BASE_URL,
        timeout: int = 30,
    ) -> None:
        self.api_key = api_key or os.environ.get("SPIDERCOB_API_KEY")
        if not self.api_key:
            raise AuthenticationError(
                "No API key provided. Pass api_key= or set the SPIDERCOB_API_KEY environment variable. "
                "Get your key at https://spidercob.com/settings"
            )
        self.base_url = base_url.rstrip("/")
        self.timeout = timeout

    def _request(self, method: str, path: str, body: Optional[Dict] = None) -> Dict:
        url = f"{self.base_url}{path}"
        data = json.dumps(body).encode() if body else None
        req = Request(
            url,
            data=data,
            method=method,
            headers={
                "X-API-Key": self.api_key,
                "Content-Type": "application/json",
                "Accept": "application/json",
                "User-Agent": "spidercob-python/0.1.1",
            },
        )
        try:
            with urlopen(req, timeout=self.timeout) as resp:
                return json.loads(resp.read().decode())
        except HTTPError as exc:
            body_text = exc.read().decode(errors="replace")
            if exc.code == 401:
                raise AuthenticationError("Invalid API key. Check your key at https://spidercob.com/settings") from exc
            if exc.code == 429:
                raise RateLimitError("Rate limit exceeded. Slow down requests or upgrade your plan.") from exc
            try:
                detail = json.loads(body_text).get("detail", body_text)
            except Exception:
                detail = body_text
            raise SpidercobError(f"API error {exc.code}: {detail}", status_code=exc.code) from exc

    def scan(
        self,
        text: str,
        source: str = "SDK",
    ) -> ScanResult:
        """
        Scan text for PII, secrets, and sensitive data.

        Parameters
        ----------
        text:
            The content to scan — plain text, source code, log output, etc.
        source:
            Label for the scan source shown in the Spidercob dashboard.

        Returns
        -------
        ScanResult
            Findings grouped by severity with AI analysis and compliance alerts.

        Examples
        --------
        >>> result = client.scan("postgresql://admin:s3cr3t@prod-db:5432/mydb")
        >>> result.highest_severity
        'CRITICAL'
        >>> result.critical[0].type
        'db_connection_string'
        """
        payload = {"content": text, "source": source}
        data = self._request("POST", "/api/scans/", payload)
        return ScanResult._from_dict(data)

    def scan_file(self, path: str, source: str = "SDK") -> ScanResult:
        """
        Scan a file for PII, secrets, and sensitive data.

        Parameters
        ----------
        path:
            Path to the file to scan.
        source:
            Label for the scan source shown in the Spidercob dashboard.
        """
        with open(path, encoding="utf-8", errors="replace") as fh:
            text = fh.read()
        return self.scan(text, source=source or path)

    def get_scan(self, scan_id: int) -> ScanResult:
        """Retrieve a previously run scan by ID."""
        data = self._request("GET", f"/api/scans/{scan_id}")
        return ScanResult._from_dict(data)

    def list_scans(self, limit: int = 20) -> List[ScanResult]:
        """List recent scans from your account."""
        data = self._request("GET", f"/api/scans/?limit={limit}")
        if isinstance(data, list):
            return [ScanResult._from_dict(d) for d in data]
        return []

    def scan_deps(self, path: str):
        """
        Scan a dependency manifest file for known CVEs using OSV.dev.

        Wraps the ``osv-scan`` library (``pip install osv-scan``).
        No API key required — queries OSV.dev directly.

        Supported: requirements.txt, package.json, package-lock.json,
        go.mod, Cargo.toml, pom.xml

        Parameters
        ----------
        path:
            Path to the manifest file.

        Returns
        -------
        osv_scan.ScanResult

        Raises
        ------
        ImportError
            If ``osv-scan`` is not installed.

        Examples
        --------
        >>> result = client.scan_deps("requirements.txt")
        >>> result.highest_severity
        'CRITICAL'
        >>> result.critical[0].package
        'django'
        >>> result.critical[0].fix_versions
        ['3.2.20']
        """
        try:
            import osv_scan
        except ImportError as exc:
            raise ImportError(
                "osv-scan is required for scan_deps(). "
                "Install it with: pip install osv-scan"
            ) from exc
        return osv_scan.scan(path)

    def scan_deps_text(self, content: str, ecosystem: str, source: str = "<text>"):
        """
        Scan dependency content directly for known CVEs using OSV.dev.

        Parameters
        ----------
        content:
            Raw manifest content as a string.
        ecosystem:
            One of: ``"PyPI"``, ``"npm"``, ``"Go"``, ``"crates.io"``, ``"Maven"``
        source:
            Label shown in results (default: ``"<text>"``).

        Raises
        ------
        ImportError
            If ``osv-scan`` is not installed.

        Examples
        --------
        >>> result = client.scan_deps_text(
        ...     "requests==2.27.0\\ndjango==3.2.1",
        ...     ecosystem="PyPI",
        ... )
        """
        try:
            import osv_scan
        except ImportError as exc:
            raise ImportError(
                "osv-scan is required for scan_deps_text(). "
                "Install it with: pip install osv-scan"
            ) from exc
        return osv_scan.scan_text(content, ecosystem=ecosystem, source=source)
