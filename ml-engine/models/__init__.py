"""ML Engine Models Module.

Provides model training, multi-model candidate benchmarking, validation,
and serialization for WAF Machine Learning classification and anomaly detection.
"""

from .train_defense_v2 import (
    compute_file_sha256,
    extract_features_and_labels,
    train_calibrated_isolation_forest_v2,
    train_champion_xgboost,
)
from .train_rf import (
    benchmark_candidate_models,
    export_champion_artifacts,
    load_combined_dataset,
    train_champion_random_forest,
)

__all__ = [
    "benchmark_candidate_models",
    "compute_file_sha256",
    "export_champion_artifacts",
    "extract_features_and_labels",
    "load_combined_dataset",
    "train_calibrated_isolation_forest_v2",
    "train_champion_random_forest",
    "train_champion_xgboost",
]
