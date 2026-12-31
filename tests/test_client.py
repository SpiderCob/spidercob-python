import io
import json
from unittest.mock import Mock

import pytest

from spidercob import AuthenticationError, Client, InvalidResponseError, scan_deps, scan_deps_text
from spidercob import _client


CLEAN_SCAN = {"status": "completed", "verdict": "ALLOW", "findings": []}


@pytest.fixture
def client():
    return Client(api_key="fixture")


@pytest.fixture
def responses(monkeypatch):
    transport = Mock()
    monkeypatch.setattr(_client, "urlopen", transport)

    def enqueue(*payloads):
        transport.side_effect = [
            io.BytesIO(payload if isinstance(payload, bytes) else json.dumps(payload).encode())
            for payload in payloads
        ]
        return transport

    return enqueue


@pytest.mark.parametrize(
    ("payload", "error"),
    [
        ({}, "status"),
        ([], "JSON object"),
        (b"{", "valid JSON"),
        (b"\xff", "valid JSON"),
        ({"verdict": "ALLOW", "findings": []}, "status"),
        ({**CLEAN_SCAN, "status": ""}, "status"),
        ({**CLEAN_SCAN, "status": False}, "status"),
        ({"status": "completed", "findings": []}, "verdict"),
        ({**CLEAN_SCAN, "verdict": " "}, "verdict"),
        ({**CLEAN_SCAN, "verdict": None}, "verdict"),
        ({"status": "completed", "verdict": "ALLOW"}, "findings"),
        ({**CLEAN_SCAN, "findings": None}, "findings"),
        ({**CLEAN_SCAN, "findings": {}}, "findings"),
        ({**CLEAN_SCAN, "findings": [None]}, "Finding"),
    ],
)
def test_scan_rejects_invalid_response(client, responses, payload, error):
    responses(payload)
    with pytest.raises(InvalidResponseError, match=error):
        client.scan("hello")


def test_scan_accepts_clean_result(client, responses):
    responses(CLEAN_SCAN)
    result = client.scan("hello")
    assert result.status == "completed"
    assert result.verdict == "ALLOW"
    assert not result.has_findings


def test_scan_preserves_findings(client, responses):
    responses({**CLEAN_SCAN, "verdict": "BLOCK", "findings": [{"severity": "CRITICAL"}]})
    result = client.scan("hello")
    assert result.has_findings
    assert result.highest_severity == "CRITICAL"
    assert result.critical == result.findings


def test_scan_file_delegates_to_scan(client, monkeypatch, tmp_path):
    path = tmp_path / "example.txt"
    path.write_text("hello", encoding="utf-8")
    scan = Mock()
    monkeypatch.setattr(client, "scan", scan)
    assert client.scan_file(str(path), source="test") is scan.return_value
    scan.assert_called_once_with("hello", source="test")


def test_get_and_list_scans(client, responses):
    responses(CLEAN_SCAN, [], [CLEAN_SCAN], {}, [{}], [None])
    assert client.get_scan(1).verdict == "ALLOW"
    assert client.list_scans() == []
    assert not client.list_scans()[0].has_findings
    for error in ("JSON array", "status", "JSON object"):
        with pytest.raises(InvalidResponseError, match=error):
            client.list_scans()


@pytest.mark.parametrize(
    ("payload", "error"),
    [
        ([], "JSON object"),
        ({"findings": []}, "verdict"),
        ({"verdict": "", "findings": []}, "verdict"),
        ({"verdict": "ALLOW"}, "findings"),
        ({"verdict": "ALLOW", "findings": {}}, "findings"),
        ({"verdict": "ALLOW", "findings": [1]}, "Code finding"),
    ],
)
def test_code_scan_rejects_invalid_response(client, responses, tmp_path, payload, error):
    path = tmp_path / "example.py"
    path.write_text("pass", encoding="utf-8")
    responses(payload)
    with pytest.raises(InvalidResponseError, match=error):
        client.scan_code_file(str(path))


def test_code_scan_accepts_clean_and_finding_results(client, responses, tmp_path):
    path = tmp_path / "example.py"
    path.write_text("pass", encoding="utf-8")
    responses(
        {"verdict": "ALLOW", "findings": []},
        {"verdict": "BLOCK", "findings": [{"severity": "HIGH", "action": "BLOCK"}]},
    )
    assert not client.scan_code_file(str(path)).has_findings
    assert client.scan_code_file(str(path)).blocking[0].severity == "HIGH"


@pytest.mark.parametrize(
    ("payload", "error"),
    [
        ([], "JSON object"),
        ({"status": "PENDING"}, "batch_id"),
        ({"batch_id": "", "status": "PENDING"}, "batch_id"),
        ({"batch_id": "job"}, "status"),
        ({"batch_id": "job", "status": 0}, "status"),
        ({"batch_id": "job", "status": "COMPLETED", "results": {}}, "results"),
        ({"batch_id": "job", "status": "COMPLETED", "results": [None]}, "Repo file result"),
        ({"batch_id": "job", "status": "COMPLETED", "results": [{"findings": {}}]}, "findings"),
    ],
)
def test_repo_scan_rejects_invalid_result(client, responses, payload, error):
    responses(payload)
    with pytest.raises(InvalidResponseError, match=error):
        client.get_repo_scan("job")


@pytest.mark.parametrize("payload", [[], {}, {"batch_id": None}])
def test_repo_scan_validates_submission_before_polling(client, responses, tmp_path, payload):
    transport = responses(payload)
    with pytest.raises(InvalidResponseError):
        client.scan_repo(str(tmp_path))
    assert transport.call_count == 1


def test_repo_scan_defaults_batch_only_submission_to_pending(client, responses, tmp_path):
    transport = responses({"batch_id": "batch-123"})
    result = client.scan_repo(str(tmp_path), poll=False)
    assert result.batch_id == "batch-123"
    assert result.status == "PENDING"
    assert result.results == []
    assert transport.call_count == 1


def test_repo_scan_accepts_pending_and_completed_results(client, responses, tmp_path):
    responses(
        {"batch_id": "job", "status": "PENDING", "results": None},
        {"batch_id": "job"},
        {
            "batch_id": "job",
            "status": "COMPLETED",
            "results": [{"findings": [{"severity": "HIGH", "action": "BLOCK"}]}],
        },
    )
    pending = client.scan_repo(str(tmp_path), poll=False)
    assert pending.results == []
    assert not pending.is_done
    completed = client.scan_repo(str(tmp_path))
    assert completed.is_done
    assert completed.blocking[0].severity == "HIGH"


@pytest.mark.parametrize("access", ["function", "class", "instance"])
def test_dependency_helpers(monkeypatch, tmp_path, access):
    pytest.importorskip("osv_scan")
    monkeypatch.delenv("SPIDERCOB_API_KEY", raising=False)
    if access == "function":
        scan_file, scan_text = scan_deps, scan_deps_text
    else:
        sdk = Client if access == "class" else Client(api_key="fixture")
        scan_file, scan_text = sdk.scan_deps, sdk.scan_deps_text

    path = tmp_path / "requirements.txt"
    with pytest.raises(FileNotFoundError):
        scan_file(str(path))
    path.write_text("# intentionally empty", encoding="utf-8")
    for result in (scan_file(str(path)), scan_text(path.read_text(), "PyPI", source="inline")):
        assert result.packages_scanned == 0
        assert not result.has_findings
    assert scan_text("", "PyPI").source == "<text>"
    assert scan_text("", "PyPI", source="inline").source == "inline"
    with pytest.raises(ValueError, match="Unknown ecosystem"):
        scan_text("", "")


def test_hosted_client_still_requires_key(monkeypatch):
    monkeypatch.delenv("SPIDERCOB_API_KEY", raising=False)
    with pytest.raises(AuthenticationError, match="No API key provided"):
        Client()
