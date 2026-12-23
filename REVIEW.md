# SpiderCob Code Review Template

Shared baseline for `REVIEW.md` across SpiderCob repositories and for reviewing bot-authored PRs before merge.

## 1. Correctness and Scope
- Verify the change solves the stated problem without unrelated edits, dead code, or debug artifacts.
- Check edge cases, error handling, nil/None handling, timeouts, and concurrency safety.
- Confirm backwards compatibility for public APIs, CLI flags, config schemas, and GitHub Action inputs/outputs.

## 2. Security and Secrets (SpiderCob Standard)
- No hardcoded secrets, tokens, API keys, credentials, or real PII in code, tests, or fixtures.
- Validate untrusted inputs, file paths, shell arguments, and regexes (check for ReDoS on pattern scanners).
- Review new or updated dependencies for necessity, version pinning, and known vulnerabilities.
- Check permissions, least privilege (especially GitHub Actions `permissions:`), and safe defaults.

## 3. Tests and Verification
- New behavior and bug fixes have targeted unit/integration tests covering both happy paths and failure cases.
- Existing test suites, linters, type checks, and builds pass without skipped or weakened assertions.
- Check for false-positive or false-negative regressions on DLP/CVE/security scanning rules.

## 4. Maintainability and Documentation
- Keep functions small, clear, and consistent with repo conventions.
- Update README, setup docs, config examples, or changelogs when user-facing behavior changes.

## 5. Repo-Specific Checks
- **Local verification:** From the repo root in a virtual environment, run `python -m pip install -e ".[dev]"` and `python -m pytest -q` (configured test path: `tests/`). Run `python -c "from spidercob import Client; Client(api_key='dummy')"` for an offline import smoke check. For packaging changes, run `python -m pip wheel --no-deps --wheel-dir dist .` to exercise the Hatchling build. No repository GitHub Actions workflow, lint command, or type-check command is configured.
- **Package and public API:** Keep Python 3.9 support and the dependency-free base install. Check that the wheel includes `src/spidercob` as the importable `spidercob` package, that `pyproject.toml` and `spidercob.__version__` agree on version changes, and that public exports in `src/spidercob/__init__.py` remain compatible. Keep SetFit/Hugging Face and `osv_scan` optional and lazily imported; test missing extras, and use mocks for the OSV.dev calls from `scan_deps` and `scan_deps_text`.
- **HTTP transport:** In `src/spidercob/_client.py`, keep both JSON and multipart requests on the stdlib `urllib` transport. Verify explicit API key precedence over `SPIDERCOB_API_KEY`, the `X-API-Key` header, configured timeout, upload framing and filename handling, and shared HTTP error mapping (401 → `AuthenticationError`, 429 → `RateLimitError`, other HTTP errors → `SpidercobError` with its status code). Mock `spidercob._client.urlopen` with synthetic responses; never send real keys, files, or PII from unit tests or expose them in logs.
- **Scan semantics:** `scan`/`scan_file` send text for DLP; `scan_code_file` and `scan_repo` upload bytes for server-side analysis. Preserve response dataclass fields, defaults for absent findings, and category/action filters (`blocking` means action `BLOCK`). For repo scans, check directory exclusions and relative ZIP paths, prevent unintended file disclosure, and account for the documented server cap of 100 files / 25 MB compressed. Test immediate return with `poll=False`, terminal states `COMPLETED`/`PARTIAL`/`FAILED`, and the polling deadline returning the latest state without cancelling the server job.
- **Local ML safety:** In `src/spidercob/_models.py`, keep Hugging Face revisions pinned to commit SHAs and load only after checking both the remote file listing and the local snapshot. Apply local file checks to `SPIDERCOB_DLP_MODEL_PATH` and `SPIDERCOB_CODE_MODEL_PATH` overrides too. Reject pickle-capable artifacts, keep `trust_remote_code=False` and `use_safetensors=True`, and preserve heuristic fallback when SetFit is absent, model files cannot be verified, or the classification head is untrained. Preserve the `label`/`confidence`/`source` result contract; follow `tests/test_models.py` and mock Hub/SetFit rather than downloading weights.
