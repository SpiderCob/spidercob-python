"""
Local ML inference helpers — optional, only loaded when sentence-transformers / setfit
are available. Falls back gracefully when those packages are absent.
"""
from __future__ import annotations

import os
import warnings
from functools import lru_cache
from pathlib import Path
from typing import Optional

_HF_DLP_MODEL = "Sumeetgpt/dlp-intent-classifier"
_HF_DLP_REVISION = "ce863d7370b40fccf5c902c13a7d4e3629340bf3"
_HF_CODE_MODEL = "Sumeetgpt/code-risk-classifier"
_HF_CODE_REVISION = "3342981030f5a60aff8a1cfea967d0a6448089d4"
_PICKLE_EXTENSIONS = {".pkl", ".pickle", ".joblib", ".pt", ".bin"}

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


def _local_model_files(directory):
    for path in directory.iterdir():
        if path.is_dir():
            if path.is_symlink():
                raise OSError(f"Cannot inspect symlinked model directory: {path}")
            yield from _local_model_files(path)
        else:
            yield path


def _find_pickle(files):
    for filename in files:
        if Path(filename).suffix.lower() in _PICKLE_EXTENSIONS:
            return filename
    return None


@lru_cache(maxsize=2)
def _hf_model_files(repo_id, revision):
    from huggingface_hub import HfApi

    return HfApi().list_repo_files(repo_id, revision=revision)


def _load_model(path_env, repo_id, revision):
    if not _check_setfit():
        return None

    from setfit import SetFitModel

    local_path = os.environ.get(path_env)
    if local_path is None:
        local_path = Path(__file__).parent / "models" / repo_id.split("/")[-1]
    kwargs = {"trust_remote_code": False, "use_safetensors": True}
    is_local = os.path.isdir(local_path)
    source = local_path if is_local else repo_id
    try:
        pickle_file = None
        if not is_local:
            pickle_file = _find_pickle(_hf_model_files(repo_id, revision))
            if pickle_file is None:
                from huggingface_hub import snapshot_download

                # SetFit forwards revision to the head loader, but not to the encoder.
                local_path = snapshot_download(repo_id, revision=revision)
                kwargs["revision"] = revision
        if pickle_file is None:
            pickle_file = _find_pickle(_local_model_files(Path(local_path)))
    except Exception as exc:
        warnings.warn(
            f"Could not verify model files for {source}: {exc}. Falling back to heuristics.",
            RuntimeWarning,
            stacklevel=2,
        )
        return None

    if pickle_file is not None:
        warnings.warn(
            f"Skipping model {source}: unsafe pickle deserialization is disabled "
            f"({pickle_file}). Falling back to heuristics.",
            RuntimeWarning,
            stacklevel=2,
        )
        return None

    model = SetFitModel.from_pretrained(str(local_path), **kwargs)
    if not model.has_differentiable_head:
        from sklearn.exceptions import NotFittedError
        from sklearn.utils.validation import check_is_fitted

        try:
            check_is_fitted(model.model_head)
        except NotFittedError:
            warnings.warn(
                f"Skipping model {source}: no trained classification head. Falling back to heuristics.",
                RuntimeWarning,
                stacklevel=2,
            )
            return None
    return model


def _load_dlp_model():
    """Load DLP intent classifier (Sumeetgpt/dlp-intent-classifier)."""
    global _dlp_model
    if _dlp_model is None:
        _dlp_model = _load_model("SPIDERCOB_DLP_MODEL_PATH", _HF_DLP_MODEL, _HF_DLP_REVISION)
    return _dlp_model


def _load_code_model():
    """Load code risk classifier (Sumeetgpt/code-risk-classifier)."""
    global _code_model
    if _code_model is None:
        _code_model = _load_model("SPIDERCOB_CODE_MODEL_PATH", _HF_CODE_MODEL, _HF_CODE_REVISION)
    return _code_model


def classify_dlp_intent(text: str) -> dict:
    """
    Classify whether *text* contains real sensitive data or a false positive.

    Returns a dict with keys:
      - ``label``: one of REAL_DATA | TEST_DATA | DOCUMENTATION | NOISE
      - ``confidence``: float 0-1
      - ``source``: "local_model" or "heuristic"

    Falls back to a keyword heuristic when no safe trained model is available.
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
