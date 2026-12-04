"""Unit tests enforcing fail-closed markdown replacements for thesis builders."""

from __future__ import annotations

import importlib.util
from pathlib import Path

import pytest

ROOT_DIR = Path(__file__).resolve().parents[2]
CH5_PATH = ROOT_DIR / "docs" / "reports" / "_archive" / "CHUONG_5_KET_LUAN_HUONG_PHAT_TRIEN.md"


def _load_builder(rel_path: str, mod_name: str):
    spec = importlib.util.spec_from_file_location(mod_name, ROOT_DIR / rel_path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


@pytest.mark.parametrize(
    ("rel_path", "mod_name"),
    [
        ("scripts/docs_gen/build_pbl6_report_docx.py", "builder_docx_orig"),
        ("scripts/docs_gen/build_pbl6_report_docx_chuanhoa.py", "builder_docx_chuanhoa"),
    ],
)
def test_apply_replacements_checked_fails_on_noop_and_corrupted_ch5(rel_path: str, mod_name: str) -> None:
    """Verify generators fail closed when a replacement target is missing or stale text survives."""
    mod = _load_builder(rel_path, mod_name)

    with pytest.raises(AssertionError, match="Replace rule no-op"):
        mod._apply_replacements_checked("sample `1.465 ms`", [("1.465 ms without backtick", "2.471 ms")], section="UnitTest")

    with pytest.raises(AssertionError, match="Forbidden stale literal survived"):
        mod._apply_replacements_checked("sample A 1.465 ms", [("sample A", "sample B")], section="UnitTest", required_absent=("1.465",))

    metrics = mod.load_all_metrics()
    raw_ch5 = CH5_PATH.read_text(encoding="utf-8")
    rendered_ch5 = mod.prepare_chapter5_markdown(raw_ch5, metrics)
    assert "1.465" not in rendered_ch5
    assert f"P95 `{metrics['abl']['modes']['hybrid']['p95_latency_ms']:.3f} ms`" in rendered_ch5

    corrupted_ch5 = raw_ch5.replace("P95 `1.465 ms`", "P95 1.465 ms")
    with pytest.raises(AssertionError, match="Chapter 5"):
        mod.prepare_chapter5_markdown(corrupted_ch5, metrics)
