"""Spidercob API client."""
from __future__ import annotations

import io
import json
import os
import time
import uuid
import zipfile
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional
from urllib.error import HTTPError
from urllib.request import Request, urlopen


BASE_URL = "https://spidercob.com"

# Directories skipped when scan_repo() zips a folder itself — none of these
# are source a caller actually wants scanned, and skipping them keeps well
# under the server's 100-file / 25MB caps on real projects.
_REPO_EXCLUDE_DIRS = {
    ".git", "node_modules", "__pycache__", ".venv", "venv", "env",
    "dist", "build", ".tox", ".mypy_cache", ".pytest_cache", ".next",
    "vendor", "target",
}


def _zip_directory(dir_path: str) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        for root, dirs, files in os.walk(dir_path):
            dirs[:] = [d for d in dirs if d not in _REPO_EXCLUDE_DIRS]
            for fn in files:
                full_path = os.path.join(root, fn)
                zf.write(full_path, arcname=os.path.relpath(full_path, dir_path))
    return buf.getvalue()


def _require_object(value: Any, name: str) -> Dict[str, Any]:
    if not isinstance(value, dict):
        raise InvalidResponseError(f"{name} must be a JSON object")
    return value


def _require_string(data: Dict[str, Any], field_name: str) -> str:
    value = data.get(field_name)
    if not isinstance(value, str) or not value.strip():
        raise InvalidResponseError(f"'{field_name}' must be a non-empty string")
    return value


def _require_list(value: Any, name: str) -> List[Any]:
    if not isinstance(value, list):
        raise InvalidResponseError(f"{name} must be a JSON array")
    return value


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
        _require_object(d, "Finding")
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
        _require_object(d, "Scan response")
        status = _require_string(d, "status")
        verdict = _require_string(d, "verdict")
        findings = [Finding._from_dict(f) for f in _require_list(d.get("findings"), "'findings'")]
        return cls(
            id=d.get("id", 0),
            status=status,
            risk_level=d.get("risk_level"),
            verdict=verdict,
            threat_score=d.get("threat_score", 0),
            findings=findings,
            scan_duration_ms=d.get("scan_duration_ms") or d.get("duration", 0),
            ai_insight=d.get("aiInsight"),
            compliance_alerts=d.get("compliance_alerts", []),
            remediations=d.get("remediations", []),
            created_at=d.get("created_at", ""),
        )


@dataclass
class CodeFinding:
    """One finding from ``Client.scan_code_file()`` — a different shape from
    ``Finding`` (used by ``scan()``/``scan_file()``): code findings carry an
    AI risk verdict and, for static-analysis findings, a source line number
    and the underlying Semgrep rule ID, rather than a matched value/position.
    """
    category: str  # "SECRET" or "VULNERABILITY"
    type: str
    description: str
    severity: str  # CRITICAL/HIGH/MEDIUM/LOW for secrets; HIGH/Unreachable for vulnerabilities
    ai_risk: str
    ai_confidence: float
    action: str  # BLOCK / ALLOW / REVIEW
    remediation: str = ""
    line: Optional[int] = None
    check_id: Optional[str] = None

    @classmethod
    def _from_dict(cls, d: Dict[str, Any]) -> "CodeFinding":
        _require_object(d, "Code finding")
        return cls(
            category=d.get("category", ""),
            type=d.get("type", ""),
            description=d.get("description", ""),
            severity=d.get("severity", ""),
            ai_risk=d.get("ai_risk", ""),
            ai_confidence=d.get("ai_confidence", 0.0),
            action=d.get("action", ""),
            remediation=d.get("remediation", ""),
            line=d.get("line"),
            check_id=d.get("check_id"),
        )


@dataclass
class CodeScanResult:
    id: int
    verdict: str
    risk_level: Optional[str]
    threat_score: int
    summary: str
    report: str
    findings: List[CodeFinding]
    scan_type: str
    source: str
    created_at: str
    scan_duration_ms: int

    @property
    def has_findings(self) -> bool:
        return len(self.findings) > 0

    @property
    def vulnerabilities(self) -> List[CodeFinding]:
        """Findings from real static analysis (Semgrep — AST/dataflow, not
        regex), as opposed to secret detection."""
        return [f for f in self.findings if f.category == "VULNERABILITY"]

    @property
    def secrets(self) -> List[CodeFinding]:
        return [f for f in self.findings if f.category == "SECRET"]

    @property
    def blocking(self) -> List[CodeFinding]:
        """Findings the AI risk classifier marked BLOCK — real, reachable
        issues, as opposed to test fixtures or dead code."""
        return [f for f in self.findings if f.action == "BLOCK"]

    @classmethod
    def _from_dict(cls, d: Dict[str, Any]) -> "CodeScanResult":
        _require_object(d, "Code scan response")
        verdict = _require_string(d, "verdict")
        findings = [CodeFinding._from_dict(f) for f in _require_list(d.get("findings"), "'findings'")]
        return cls(
            id=d.get("id", 0),
            verdict=verdict,
            risk_level=d.get("risk_level"),
            threat_score=d.get("threat_score", 0),
            summary=d.get("summary", ""),
            report=d.get("report", ""),
            findings=findings,
            scan_type=d.get("scan_type", ""),
            source=d.get("source", ""),
            created_at=d.get("created_at", ""),
            scan_duration_ms=d.get("scan_duration_ms", 0),
        )


@dataclass
class RepoFileResult:
    """Scan outcome for one file within a scan_repo() job."""
    label: str  # file path relative to the repo/zip root
    status: str  # "completed" or "failed"
    findings_count: int
    findings: List[CodeFinding]
    error: Optional[str] = None

    @classmethod
    def _from_dict(cls, d: Dict[str, Any]) -> "RepoFileResult":
        _require_object(d, "Repo file result")
        findings = d.get("findings")
        return cls(
            label=d.get("label", ""),
            status=d.get("status", ""),
            findings_count=d.get("findings_count", 0),
            findings=[] if findings is None else [
                CodeFinding._from_dict(f) for f in _require_list(findings, "'findings'")
            ],
            error=d.get("error"),
        )


@dataclass
class RepoScanResult:
    """
    Result of ``Client.scan_repo()`` — a background job scanning every
    supported file in a zip/directory. ``status`` is one of PENDING,
    RUNNING, COMPLETED, PARTIAL (some files failed), or FAILED.
    """
    batch_id: str
    status: str
    total_items: int
    completed: int
    failed: int
    results: List[RepoFileResult]
    created_at: Optional[str] = None
    completed_at: Optional[str] = None

    @property
    def is_done(self) -> bool:
        return self.status in ("COMPLETED", "PARTIAL", "FAILED")

    @property
    def all_findings(self) -> List[CodeFinding]:
        return [f for r in self.results for f in r.findings]

    @property
    def vulnerabilities(self) -> List[CodeFinding]:
        return [f for f in self.all_findings if f.category == "VULNERABILITY"]

    @property
    def secrets(self) -> List[CodeFinding]:
        return [f for f in self.all_findings if f.category == "SECRET"]

    @property
    def blocking(self) -> List[CodeFinding]:
        """Findings the AI risk classifier marked BLOCK, across every file."""
        return [f for f in self.all_findings if f.action == "BLOCK"]

    @classmethod
    def _from_dict(cls, d: Dict[str, Any]) -> "RepoScanResult":
        _require_object(d, "Repo scan response")
        batch_id = _require_string(d, "batch_id")
        status = _require_string(d, "status")
        results = d.get("results")
        return cls(
            batch_id=batch_id,
            status=status,
            total_items=d.get("total_items", 0),
            completed=d.get("completed", 0),
            failed=d.get("failed", 0),
            results=[] if results is None else [
                RepoFileResult._from_dict(r) for r in _require_list(results, "'results'")
            ],
            created_at=d.get("created_at"),
            completed_at=d.get("completed_at"),
        )


class SpidercobError(Exception):
    def __init__(self, message: str, status_code: Optional[int] = None):
        super().__init__(message)
        self.status_code = status_code


class AuthenticationError(SpidercobError):
    pass


class RateLimitError(SpidercobError):
    pass


class InvalidResponseError(SpidercobError):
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

    def _send(self, req: Request) -> Any:
        """Send a prepared Request and translate transport-level errors into
        the SDK's own exception types. Shared by the JSON (_request) and
        multipart file-upload (_request_multipart) paths."""
        try:
            with urlopen(req, timeout=self.timeout) as resp:
                body = resp.read()
                try:
                    return json.loads(body.decode())
                except ValueError as exc:
                    raise InvalidResponseError("API response is not valid JSON") from exc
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

    def _request(self, method: str, path: str, body: Optional[Dict] = None) -> Any:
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
        return self._send(req)

    def _request_multipart(self, method: str, path: str, field_name: str, filename: str, content: bytes) -> Any:
        """Send a single file as multipart/form-data — no external HTTP
        library involved (this SDK has zero dependencies by design), just a
        hand-built body with a random boundary, same approach curl/browsers
        use under the hood."""
        boundary = f"SpidercobBoundary{uuid.uuid4().hex}"
        parts = [
            f"--{boundary}\r\n".encode(),
            f'Content-Disposition: form-data; name="{field_name}"; filename="{filename}"\r\n'.encode(),
            b"Content-Type: application/octet-stream\r\n\r\n",
            content,
            f"\r\n--{boundary}--\r\n".encode(),
        ]
        data = b"".join(parts)

        url = f"{self.base_url}{path}"
        req = Request(
            url,
            data=data,
            method=method,
            headers={
                "X-API-Key": self.api_key,
                "Content-Type": f"multipart/form-data; boundary={boundary}",
                "Accept": "application/json",
                "User-Agent": "spidercob-python/0.5.0",
            },
        )
        return self._send(req)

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
        return [ScanResult._from_dict(d) for d in _require_list(data, "Scan list response")]

    def scan_code_file(self, path: str, source: str = "SDK") -> CodeScanResult:
        """
        Scan a single source file for both secrets and real vulnerabilities
        (SQL injection, SSRF, command injection, etc. — via Semgrep AST/
        dataflow analysis, not lexical regex) using the Spidercob API's
        static analysis engine.

        This is a different endpoint from ``scan()``/``scan_file()``, which
        only look for secrets/PII in arbitrary text — vulnerability-logic
        detection is scoped to actual source files.

        Supported extensions: .py .js .ts .java .c .cpp .h .go .rb .php
        (Semgrep rule coverage — actual vulnerability detection, as opposed
        to secrets-only — currently applies to .py/.js/.ts/.java/.go/.php;
        .c/.cpp/.h/.rb are accepted but only scanned for secrets today.)

        Parameters
        ----------
        path:
            Path to the source file to scan.
        source:
            Label for the scan source shown in the Spidercob dashboard.

        Returns
        -------
        CodeScanResult
            Findings split by category (``.secrets`` / ``.vulnerabilities``),
            each carrying an AI risk verdict, action (BLOCK/ALLOW/REVIEW),
            and specific remediation text.

        Examples
        --------
        >>> result = client.scan_code_file("app.py")
        >>> result.risk_level
        'MEDIUM'
        >>> result.vulnerabilities[0].type
        'SQL Injection'
        >>> result.vulnerabilities[0].action
        'BLOCK'
        """
        with open(path, "rb") as fh:
            content = fh.read()
        filename = os.path.basename(path)
        data = self._request_multipart("POST", "/api/security/scan", "file", filename, content)
        return CodeScanResult._from_dict(data)

    def scan_repo(
        self,
        path: str,
        poll: bool = True,
        poll_interval: float = 2.0,
        poll_timeout: float = 600.0,
    ) -> RepoScanResult:
        """
        Scan an entire repo or folder — secrets AND real vulnerability
        detection (Semgrep AST/dataflow, not lexical regex) across every
        supported file inside it, not just one file at a time.

        Parameters
        ----------
        path:
            A directory, or a path to an existing ``.zip``. A directory is
            zipped in-memory automatically, skipping ``.git``,
            ``node_modules``, ``__pycache__``, ``venv``, and other common
            noise directories that would just burn the file cap on
            nothing worth scanning.
        poll:
            This always runs as a background job server-side (each file
            costs several seconds of Semgrep rule-loading). By default
            (``True``) this method blocks and polls until the job
            finishes. Pass ``False`` to get the job back immediately in
            whatever state it's in (``PENDING``) and poll yourself with
            ``get_repo_scan(batch_id)``.
        poll_interval:
            Seconds between polls when ``poll=True``.
        poll_timeout:
            Give up waiting after this many seconds and return whatever
            state the job is in (it keeps running server-side regardless
            — this only affects how long this call blocks).

        Returns
        -------
        RepoScanResult
            Findings across every file, with ``.vulnerabilities`` /
            ``.secrets`` / ``.blocking`` convenience properties.

        Notes
        -----
        Capped server-side at 100 files / 25MB compressed. Supported
        extensions: .py .js .jsx .mjs .ts .tsx .java .go .php .c .cpp .h
        .rb (vulnerability detection specifically covers
        .py/.js/.ts/.java/.go/.php — the rest get secrets-only, same as
        ``scan_code_file()``).

        Examples
        --------
        >>> result = client.scan_repo("./my-project")
        >>> result.status
        'COMPLETED'
        >>> for v in result.vulnerabilities:
        ...     print(v.type, v.action)
        """
        if os.path.isdir(path):
            zip_bytes = _zip_directory(path)
            filename = os.path.basename(os.path.normpath(path)) + ".zip"
        elif path.lower().endswith(".zip"):
            with open(path, "rb") as fh:
                zip_bytes = fh.read()
            filename = os.path.basename(path)
        else:
            raise ValueError("scan_repo() expects a directory path or a .zip file path")

        data = self._request_multipart("POST", "/api/scans/bulk/repo", "file", filename, zip_bytes)
        data = _require_object(data, "Repo scan submission response")
        batch_id = _require_string(data, "batch_id")

        if not poll:
            return RepoScanResult._from_dict({"status": "PENDING", **data})

        start = time.monotonic()
        while True:
            result = self.get_repo_scan(batch_id)
            if result.is_done or (time.monotonic() - start) > poll_timeout:
                return result
            time.sleep(poll_interval)

    def get_repo_scan(self, batch_id: str) -> RepoScanResult:
        """Poll a scan_repo() job by ID for status and results."""
        data = self._request("GET", f"/api/scans/bulk/{batch_id}")
        return RepoScanResult._from_dict(data)

    @staticmethod
    def scan_deps(path: str):
        """Scan a dependency manifest without a Spidercob API key."""
        return scan_deps(path)

    @staticmethod
    def scan_deps_text(content: str, ecosystem: str, source: str = "<text>"):
        """Scan dependency text without a Spidercob API key."""
        return scan_deps_text(content, ecosystem=ecosystem, source=source)


def scan_deps(path: str):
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
    >>> result = scan_deps("requirements.txt")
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

def scan_deps_text(content: str, ecosystem: str, source: str = "<text>"):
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
    >>> result = scan_deps_text(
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
