"""Fix5 regression tests for ml-engine & scripts findings #6, #10, #21, #22, #25, #26."""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path

import numpy as np
import pytest

TEST_DIR = Path(__file__).resolve().parent
ML_ENGINE_DIR = TEST_DIR.parent
REPO_ROOT = ML_ENGINE_DIR.parent
for p in (str(ML_ENGINE_DIR), str(REPO_ROOT)):
    if p not in sys.path:
        sys.path.insert(0, p)

from models.evaluate import CANONICAL_CLASSES as EVAL_CANONICAL_CLASSES  # noqa: E402
from models.evaluate import evaluate_classifier  # noqa: E402
from models.train_rf import CANONICAL_CLASSES, benchmark_candidate_models  # noqa: E402

from scripts import build_defense_dataset_v2 as bdd2  # noqa: E402
from scripts import build_phase_e_augmentation as bpe  # noqa: E402
from scripts import curate_and_deduplicate_dataset as cdd  # noqa: E402


def test_fix5_06_unknown_canonical_classes_dropped_not_mapped_to_ssrf() -> None:
    """#6: XXE_INJECTION and GRAPHQL_RECURSION_DOS are excluded cleanly instead of falling back to SSRF."""
    assert "XXE_INJECTION" not in bdd2.CANONICAL_CLASS_MAP
    assert "GRAPHQL_RECURSION_DOS" not in bdd2.CANONICAL_CLASS_MAP


def test_fix5_10_label_to_int_consistency_across_builders_and_trainers() -> None:
    """#10: LABEL_TO_INT in dataset builders must match CLASS_TO_INT in train_defense_v2 exactly."""
    tdv2_path = ML_ENGINE_DIR / "models" / "train_defense_v2.py"
    spec = importlib.util.spec_from_file_location("train_defense_v2_check", tdv2_path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)

    expected = dict(mod.CLASS_TO_INT)
    assert bdd2.LABEL_TO_INT == expected
    assert bpe.ATTACK_TYPE_TO_LABEL == expected


def test_fix5_21_evaluate_classifier_supports_int_labels_and_v2_6class_default() -> None:
    """#21: evaluate_classifier handles integer y_test without crashing and defaults to 6 v2 classes."""
    class _DummyModel:
        def predict(self, X: np.ndarray) -> np.ndarray:
            return np.arange(len(X)) % 6

    assert len(EVAL_CANONICAL_CLASSES) == 6
    assert "COMMAND_INJECTION" in EVAL_CANONICAL_CLASSES

    X = np.zeros((12, 4))
    y = np.arange(12) % 6
    metrics = evaluate_classifier(_DummyModel(), X, y)
    assert set(EVAL_CANONICAL_CLASSES) <= set(metrics["classification_report"].keys())
    assert metrics["accuracy"] == pytest.approx(1.0)


def test_fix5_22_generate_multi_protocol_samples_is_deterministic() -> None:
    """#22: Two runs with the same seed produce identical sample sequences."""
    r1 = cdd.generate_multi_protocol_samples(cdd.CanonicalDeduplicator(), seed=42)
    r2 = cdd.generate_multi_protocol_samples(cdd.CanonicalDeduplicator(), seed=42)
    assert [(x.method, x.path, x.query_params, x.body, x.label) for x in r1] == [
        (x.method, x.path, x.query_params, x.body, x.label) for x in r2
    ]


def test_fix5_25_build_defense_dataset_raises_on_empty_or_tiny_inputs(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """#25: Missing/empty or 1-row inputs raise descriptive ValueError instead of KeyError."""
    (tmp_path / "data").mkdir()
    monkeypatch.setattr(bdd2, "REPO_ROOT", tmp_path)
    with pytest.raises(ValueError, match="no valid training rows"):
        bdd2.main()

    defense_dir = tmp_path / "data" / "processed" / "defense"
    defense_dir.mkdir(parents=True)
    (defense_dir / "train.csv").write_text(
        "method,path,query_params,body,headers,attack_type\nGET,/api/books,q=hi,,,BENIGN\n",
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="insufficient samples"):
        bdd2.main()


def test_fix5_26_train_rf_rejects_unknown_label_loudly() -> None:
    """#26: Unknown labels raise ValueError rather than silently collapsing to BENIGN (0)."""
    X = np.zeros((2, 4))
    y_train = np.array([CANONICAL_CLASSES[0], "BOGUS_UNKNOWN_CLASS"])
    y_test = np.array([CANONICAL_CLASSES[0], CANONICAL_CLASSES[1]])
    with pytest.raises(ValueError, match="Unknown label"):
        benchmark_candidate_models(X, y_train, X, y_test)
    with pytest.raises(ValueError, match="Unknown integer label"):
        benchmark_candidate_models(X, np.array([0, 99]), X, np.array([0, 1]))


def test_fix5_26b_benchmark_accepts_v2_integer_labels() -> None:
    """#26 follow-up: v2 6-class integer labels (0..5) work in train_rf.benchmark_candidate_models & train_defense_v2."""
    rng = np.random.default_rng(42)
    X_rows = []
    y_rows = []
    for cls_idx in range(6):
        pts = rng.normal(loc=cls_idx * 4.0, scale=0.4, size=(20, 6))
        X_rows.append(pts)
        y_rows.extend([cls_idx] * 20)
    X = np.vstack(X_rows)
    y = np.array(y_rows, dtype=int)
    perm = rng.permutation(len(y))
    X_tr, y_tr = X[perm[:90]], y[perm[:90]]
    X_te, y_te = X[perm[90:]], y[perm[90:]]

    rf_res = benchmark_candidate_models(X_tr, y_tr, X_te, y_te)
    assert len(rf_res) >= 5
    rf_only = next(r for r in rf_res if "Random Forest" in r["model_name"])
    assert rf_only["f1_macro"] > 0.85

    tdv2_path = ML_ENGINE_DIR / "models" / "train_defense_v2.py"
    spec = importlib.util.spec_from_file_location("train_defense_v2_bench", tdv2_path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    v2_res = mod.benchmark_candidate_models(X_tr, y_tr, X_te, y_te)
    assert len(v2_res) == 5
    assert v2_res["RandomForest"]["f1_macro"] > 0.85
