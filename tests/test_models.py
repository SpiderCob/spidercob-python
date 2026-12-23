import re
import sys
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from spidercob import _models


@pytest.fixture(params=["dlp", "code"])
def classifier(request, monkeypatch):
    name = request.param
    env = f"SPIDERCOB_{name.upper()}_MODEL_PATH"
    monkeypatch.delenv(env, raising=False)
    monkeypatch.setattr(_models, f"_{name}_model", None)
    if name == "dlp":
        return (
            env, _models._HF_DLP_MODEL, _models._HF_DLP_REVISION,
            _models._load_dlp_model, _models.classify_dlp_intent,
        )
    return (
        env, _models._HF_CODE_MODEL, _models._HF_CODE_REVISION,
        _models._load_code_model, _models.classify_code_risk,
    )


@pytest.fixture
def ml(monkeypatch, tmp_path):
    monkeypatch.setattr(_models, "_setfit_available", None)
    _models._hf_model_files.cache_clear()
    load = Mock()
    load.return_value.has_differentiable_head = True
    monkeypatch.setitem(sys.modules, "setfit", SimpleNamespace(
        SetFitModel=SimpleNamespace(from_pretrained=load),
    ))
    list_files = Mock(return_value=["model.safetensors"])
    download = Mock(return_value=str(tmp_path))
    monkeypatch.setitem(sys.modules, "huggingface_hub", SimpleNamespace(
        HfApi=Mock(return_value=SimpleNamespace(list_repo_files=list_files)),
        snapshot_download=download,
    ))
    yield load, list_files, download
    _models._hf_model_files.cache_clear()


def test_revision_is_commit_sha(classifier):
    _, _, revision, _, _ = classifier
    assert re.fullmatch(r"[0-9a-f]{40}", revision)


@pytest.mark.parametrize("filename", [
    "model_head.pkl", "head.PICKLE", "head.joblib", "weights.pt", "weights.bin",
])
@pytest.mark.parametrize("local", [True, False])
def test_pickle_files_are_not_loaded(classifier, ml, local, filename, monkeypatch, tmp_path):
    env, repo, revision, load, classify = classifier
    from_pretrained, list_files, download = ml
    nested = tmp_path / "nested"
    if local:
        monkeypatch.setenv(env, str(tmp_path))
        nested.mkdir()
        (nested / filename).touch()
    else:
        list_files.return_value = [f"nested/{filename}"]

    with pytest.warns(RuntimeWarning, match="unsafe pickle deserialization is disabled"):
        assert load() is None
    with pytest.warns(RuntimeWarning, match="unsafe pickle deserialization is disabled"):
        assert classify("test example")["source"] == "heuristic"
    from_pretrained.assert_not_called()
    download.assert_not_called()
    if local:
        list_files.assert_not_called()
    else:
        list_files.assert_called_once_with(repo, revision=revision)


def test_safe_hf_model_loads_from_the_pinned_snapshot(classifier, ml, tmp_path):
    _, repo, revision, load, _ = classifier
    from_pretrained, list_files, download = ml
    (tmp_path / "model.safetensors").touch()

    assert load() is load() is from_pretrained.return_value
    list_files.assert_called_once_with(repo, revision=revision)
    download.assert_called_once_with(repo, revision=revision)
    from_pretrained.assert_called_once_with(
        str(tmp_path), revision=revision, trust_remote_code=False, use_safetensors=True,
    )


def test_safe_local_model_loads_without_a_revision(classifier, ml, monkeypatch, tmp_path):
    env, _, _, load, _ = classifier
    from_pretrained, list_files, download = ml
    monkeypatch.setenv(env, str(tmp_path))
    (tmp_path / "model.safetensors").touch()

    assert load() is from_pretrained.return_value
    from_pretrained.assert_called_once_with(
        str(tmp_path), trust_remote_code=False, use_safetensors=True,
    )
    list_files.assert_not_called()
    download.assert_not_called()


def test_empty_remote_listing_does_not_bypass_snapshot_inspection(classifier, ml, tmp_path):
    _, _, _, load, _ = classifier
    from_pretrained, list_files, _ = ml
    list_files.return_value = []
    (tmp_path / "model_head.pkl").touch()

    with pytest.warns(RuntimeWarning, match="unsafe pickle deserialization is disabled"):
        assert load() is None
    from_pretrained.assert_not_called()


def test_listing_failure_falls_back_without_loading(classifier, ml):
    _, _, _, _, classify = classifier
    from_pretrained, list_files, download = ml
    list_files.side_effect = OSError("cannot list model files")

    with pytest.warns(RuntimeWarning, match="Could not verify model files"):
        assert classify("test example")["source"] == "heuristic"
    from_pretrained.assert_not_called()
    download.assert_not_called()


@pytest.mark.parametrize("stage", ["list", "download"])
def test_hub_connection_failure_falls_back_without_loading(classifier, ml, stage):
    _, _, _, _, classify = classifier
    from_pretrained, list_files, download = ml
    failing_call = list_files if stage == "list" else download

    class ConnectError(Exception):
        pass

    failing_call.side_effect = ConnectError("connection failed")

    with pytest.warns(RuntimeWarning, match="Could not verify model files.*connection failed"):
        assert classify("test example")["source"] == "heuristic"
    failing_call.assert_called_once()
    from_pretrained.assert_not_called()


def test_untrained_setfit_head_falls_back(classifier, ml, monkeypatch, tmp_path):
    env, _, _, _, classify = classifier
    from_pretrained, _, _ = ml
    monkeypatch.setenv(env, str(tmp_path))
    (tmp_path / "model.safetensors").touch()
    from_pretrained.return_value.has_differentiable_head = False

    class NotFittedError(ValueError):
        pass

    check_is_fitted = Mock(side_effect=NotFittedError)
    monkeypatch.setitem(sys.modules, "sklearn.exceptions", SimpleNamespace(NotFittedError=NotFittedError))
    monkeypatch.setitem(sys.modules, "sklearn.utils.validation", SimpleNamespace(check_is_fitted=check_is_fitted))

    with pytest.warns(RuntimeWarning, match="no trained classification head"):
        assert classify("test example")["source"] == "heuristic"
    check_is_fitted.assert_called_once_with(from_pretrained.return_value.model_head)


@pytest.mark.parametrize("text,labels", [
    ("test example", ("TEST_DATA", "TEST_MOCK")),
    ("readme", ("DOCUMENTATION", "SAFE_CODE")),
    ("password", ("REAL_DATA", "REAL_SECRET")),
    ("", ("REAL_DATA", "SAFE_CODE")),
])
def test_heuristics_when_setfit_is_unavailable(monkeypatch, text, labels):
    monkeypatch.setattr(_models, "_setfit_available", None)
    monkeypatch.setattr(_models, "_dlp_model", None)
    monkeypatch.setattr(_models, "_code_model", None)
    monkeypatch.setitem(sys.modules, "setfit", None)
    for classify, label in zip(
        (_models.classify_dlp_intent, _models.classify_code_risk), labels,
    ):
        result = classify(text)
        assert result["source"] == "heuristic"
        assert result["label"] == label
