"""
Local ML inference helpers — optional, only loaded when sentence-transformers / setfit
are available. Falls back gracefully when those packages are absent.
"""
from __future__ import annotations

import os
from typing import Optional

_HF_DLP_MODEL = "Sumeetgpt/dlp-intent-classifier"
_HF_CODE_MODEL = "Sumeetgpt/code-risk-classifier"

_dlp_model = None
_code_model = None
_setfit_available: Optional[bool] = None


def _check_setfit() -> bool:
    global _setfit_available
    if _setfit_available is None:
        try:
            import setfit  # noqa: F401
            _setfit_available = True
        except ImportError:
            _setfit_available = False
    return _setfit_available


def _load_dlp_model():
    """Load DLP intent classifier (Sumeetgpt/dlp-intent-classifier)."""
    global _dlp_model
    if _dlp_model is not None:
        return _dlp_model
    if not _check_setfit():
        return None
    from setfit import SetFitModel

    local_path = os.environ.get(
        "SPIDERCOB_DLP_MODEL_PATH",
        os.path.join(os.path.dirname(__file__), "models", "dlp-intent-classifier"),
    )
    src = local_path if os.path.isdir(local_path) else _HF_DLP_MODEL
    _dlp_model = SetFitModel.from_pretrained(src)
    return _dlp_model


def _load_code_model():
    """Load code risk classifier (Sumeetgpt/code-risk-classifier)."""
    global _code_model
    if _code_model is not None:
        return _code_model
    if not _check_setfit():
        return None
    from setfit import SetFitModel

    local_path = os.environ.get(
        "SPIDERCOB_CODE_MODEL_PATH",
        os.path.join(os.path.dirname(__file__), "models", "code-risk-classifier"),
    )
    src = local_path if os.path.isdir(local_path) else _HF_CODE_MODEL
    _code_model = SetFitModel.from_pretrained(src)
    return _code_model


def classify_dlp_intent(text: str) -> dict:
    """
    Classify whether *text* contains real sensitive data or a false positive.

    Returns a dict with keys:
      - ``label``: one of REAL_DATA | TEST_DATA | DOCUMENTATION | NOISE
      - ``confidence``: float 0-1
      - ``source``: "local_model" or "heuristic"

    Falls back to a keyword heuristic when SetFit is not installed.
    """
    model = _load_dlp_model()
    if model is not None:
        import torch

        with torch.no_grad():
            probs = model.predict_proba([text])[0]
        labels = ["REAL_DATA", "TEST_DATA", "DOCUMENTATION", "NOISE"]
        idx = int(probs.argmax())
        return {
            "label": labels[idx],
            "confidence": float(probs[idx]),
            "source": "local_model",
        }

    # Heuristic fallback
    lower = text.lower()
    if any(kw in lower for kw in ("test", "example", "placeholder", "mock", "fake", "sample")):
        return {"label": "TEST_DATA", "confidence": 0.7, "source": "heuristic"}
    if any(kw in lower for kw in ("doc", "readme", "tutorial", "description")):
        return {"label": "DOCUMENTATION", "confidence": 0.6, "source": "heuristic"}
    return {"label": "REAL_DATA", "confidence": 0.6, "source": "heuristic"}


def classify_code_risk(snippet: str) -> dict:
    """
    Classify the security risk of a code *snippet*.

    Returns a dict with keys:
      - ``label``: one of REAL_SECRET | VULNERABLE_LOGIC | TEST_MOCK | SAFE_CODE
      - ``confidence``: float 0-1
      - ``source``: "local_model" or "heuristic"
    """
    model = _load_code_model()
    if model is not None:
        import torch

        with torch.no_grad():
            probs = model.predict_proba([snippet])[0]
        labels = ["REAL_SECRET", "VULNERABLE_LOGIC", "TEST_MOCK", "SAFE_CODE"]
        idx = int(probs.argmax())
        return {
            "label": labels[idx],
            "confidence": float(probs[idx]),
            "source": "local_model",
        }

    # Heuristic fallback
    lower = snippet.lower()
    if any(kw in lower for kw in ("test", "mock", "fake", "example", "placeholder", "todo")):
        return {"label": "TEST_MOCK", "confidence": 0.7, "source": "heuristic"}
    if any(kw in lower for kw in ("password", "secret", "api_key", "token", "private_key")):
        return {"label": "REAL_SECRET", "confidence": 0.6, "source": "heuristic"}
    return {"label": "SAFE_CODE", "confidence": 0.6, "source": "heuristic"}
