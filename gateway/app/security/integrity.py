"""Shared SHA-256 artifact integrity verification for ML & Anomaly models (SEC-PBL6-005)."""

from __future__ import annotations

import hashlib
import json
import logging
from pathlib import Path
from typing import Any


def verify_model_artifact_integrity(
    artifact_path: Path,
    *,
    stem_aliases: tuple[str, ...] = (),
    allow_unverified: bool = False,
    logger: logging.Logger,
) -> tuple[bool, dict[str, Any]]:
    """Verify artifact SHA-256 digest against colocated metadata JSON.

    Returns ``(ok, metadata_dict)``. Fails closed when ``allow_unverified=False``
    and no valid matching ``sha256_hash`` is found.
    """
    stem = artifact_path.stem
    meta_candidates: list[Path] = [
        artifact_path.with_name(f"{stem}_metadata.json"),
        artifact_path.parent / f"{stem}_metadata.json",
        artifact_path.parent / "artifacts" / f"{stem}_metadata.json",
    ]
    for alias in stem_aliases:
        if stem == alias:
            meta_candidates.extend([
                artifact_path.with_name(f"{alias}_metadata.json"),
                artifact_path.parent / "artifacts" / f"{alias}_metadata.json",
            ])

    verified = False
    meta_info: dict[str, Any] = {}
    for meta_candidate in meta_candidates:
        if meta_candidate.exists() and meta_candidate.is_file():
            try:
                meta_info = json.loads(meta_candidate.read_text(encoding="utf-8"))
                expected_hash = meta_info.get("sha256_hash")
                if expected_hash:
                    actual_hash = hashlib.sha256(artifact_path.read_bytes()).hexdigest()
                    if actual_hash != expected_hash:
                        logger.critical(
                            f"Cryptographic hash mismatch for {artifact_path}! Expected {expected_hash}, got {actual_hash}. "
                            "Aborting model load to prevent CWE-502 untrusted deserialization."
                        )
                        return False, {}
                    logger.info(f"Model cryptographic integrity verified (SHA-256: {actual_hash[:12]}...).")
                    verified = True
                    break
            except Exception as ex:
                logger.warning(f"Error checking cryptographic hash against {meta_candidate}: {ex}")

    if not verified and not allow_unverified:
        logger.critical(
            f"SEC-PBL6-005 Fail-Closed: Missing or invalid metadata/hash for {artifact_path}. "
            "Refusing to load unverified model artifact."
        )
        return False, {}

    return True, meta_info

