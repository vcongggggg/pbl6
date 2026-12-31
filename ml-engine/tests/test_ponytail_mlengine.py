"""Regression tests for the PBL6 ponytail audit fixes (main @ 409d42c), ML-ENGINE area.

Fix groups covered here:
- #1  ReDoS in the 27-D inline regexes (bounded rewrites + latency + parity).
- #11 Notebooks on the removed 26-D API / missing SSRF class (generator + .ipynb).
- #12 NaN float -> "nan" tokens / dropped numeric scalars in the extractor.
- #13 Canonicalizer header casing + redundant unquote (decode depth).
- #19 Dockerfile must COPY features/ (health_server.py imports it).
"""

import ast
import json
import re
import subprocess
import sys
import time
from pathlib import Path

import numpy as np
import pytest

TEST_DIR = Path(__file__).resolve().parent
ML_ENGINE_DIR = TEST_DIR.parent
REPO_ROOT = ML_ENGINE_DIR.parent
if str(ML_ENGINE_DIR) not in sys.path:
    sys.path.insert(0, str(ML_ENGINE_DIR))

from features.canonicalizer import canonicalize_http_request  # noqa: E402
from features.extractor import (  # noqa: E402
    CANONICAL_FEATURE_NAMES_V2,
    _serialize_structured_body,
    calc_sql_comment_and_func_score,
    extract_27_from_http,
    extract_batch_27_vectors,
    resolve_payload_text,
)
from features.keywords import count_sqli_patterns, count_xss_patterns  # noqa: E402

# -----------------------------------------------------------------------------
# #1 — ReDoS: latency on pathological inputs
# -----------------------------------------------------------------------------

def _best_ms(fn, text, warmup=1, reps=5):
    """Best-of-N wall time in ms (warmup first; best-of-N removes scheduling noise)."""
    for _ in range(warmup):
        fn(text)
    best = float("inf")
    for _ in range(reps):
        t0 = time.perf_counter()
        fn(text)
        best = min(best, (time.perf_counter() - t0) * 1000.0)
    return best


def test_redos_latency_block_comment():
    assert _best_ms(count_sqli_patterns, "/* " * 5000) < 15.0
    assert _best_ms(calc_sql_comment_and_func_score, "/* " * 5000) < 15.0


def test_redos_latency_union_select():
    assert _best_ms(count_sqli_patterns, "union " * 2500) < 15.0


def test_redos_latency_img_tag():
    assert _best_ms(count_xss_patterns, "<img " * 3000) < 15.0


def test_redos_latency_other_open_tags():
    # Same bound class as <img>: unclosed <script>/<svg>/<iframe> repeats.
    assert _best_ms(count_xss_patterns, "<script " * 3000) < 15.0
    assert _best_ms(count_xss_patterns, "<svg " * 3000) < 15.0
    assert _best_ms(count_xss_patterns, "<iframe " * 3000) < 15.0


# -----------------------------------------------------------------------------
# #1 — ReDoS: feature parity on representative payloads
# Ground truth = vectors/counts measured from the UNMODIFIED code at 409d42c
# (see /tmp/ponytail_ground_truth_old.json captured before the fix).
# -----------------------------------------------------------------------------
#
# payload -> (sqli, xss, sql_special, {27-D feature: value})
_PARITY_CASES = [
    (
        "/* comment */ union select 1,2,3",
        2, 0, 1.0,
        {"sql_keyword_count": 2.0, "sqli_regex_matches": 2.0,
         "sql_comment_and_func_score": 1.0, "length": 46.0},
    ),
    (
        "admin' UNION SELECT 1,username,password FROM users--",
        2, 0, 1.0,
        {"sql_keyword_count": 3.0, "sqli_regex_matches": 2.0,
         "sql_comment_and_func_score": 1.0},
    ),
    (
        "' OR 1=1 --",
        2, 0, 1.0,
        {"sqli_regex_matches": 2.0, "sql_comment_and_func_score": 1.0},
    ),
    (
        "<img src=x onerror=alert(1)>",
        0, 1, 0.0,
        {"xss_keyword_count": 2.0, "xss_regex_matches": 1.0},
    ),
    (
        "<script>alert(document.cookie)</script>",
        0, 1, 0.0,
        {"xss_keyword_count": 4.0, "xss_regex_matches": 1.0},
    ),
    (
        "<svg onload=alert(1)>",
        0, 1, 0.0,
        {"xss_keyword_count": 2.0, "xss_regex_matches": 1.0},
    ),
    (
        "<iframe src=javascript:alert(1)>",
        0, 2, 0.0,
        {"xss_keyword_count": 3.0, "xss_regex_matches": 2.0},
    ),
    (
        "Hello world, this is a normal search query for books about cats",
        0, 0, 0.0,
        {"sql_keyword_count": 0.0, "xss_keyword_count": 0.0,
         "sqli_regex_matches": 0.0, "xss_regex_matches": 0.0},
    ),
    (
        "<p>Welcome to our bookstore sale page</p>",
        0, 0, 0.0,
        {"xss_regex_matches": 0.0},
    ),
    (
        # Long <script> body (> 512 chars): the bounded </script> alternative
        # no longer spans it, but the open-tag alternative still fires once.
        "<script>" + "var a=1;" * 300 + "alert(1)</script>",
        0, 1, 0.0,
        {"xss_regex_matches": 1.0},
    ),
]


def test_redos_feature_parity():
    for payload, sqli, xss, special, features in _PARITY_CASES:
        assert count_sqli_patterns(payload) == sqli, payload
        assert count_xss_patterns(payload) == xss, payload
        assert calc_sql_comment_and_func_score(payload) == special, payload
        vec = extract_27_from_http(path="/api/search", query_params={"q": payload})
        assert vec.shape == (27,)
        by_name = dict(zip(CANONICAL_FEATURE_NAMES_V2, (float(v) for v in vec)))
        for name, expected in features.items():
            assert by_name[name] == expected, (payload, name, by_name[name], expected)


def test_redos_bounded_tradeoff_documented():
    # Deliberate caps (see keywords.py): a UNION...SELECT gap > 128 chars and
    # a /* */ span > 128 chars no longer match that one alternative. Pin the
    # behaviour so a future "fix" does not silently re-open the ReDoS hole.
    assert count_sqli_patterns("union " + "x " * 200 + "select") == 0
    assert count_sqli_patterns("/* " + "x" * 200 + " */") == 0
    assert count_sqli_patterns("union " + "x " * 10 + "select") == 1
    assert count_sqli_patterns("/* comment */") == 1


# -----------------------------------------------------------------------------
# #12 — NaN floats / numeric scalars in the extractor
# -----------------------------------------------------------------------------

def test_nan_query_param_produces_no_nan_token():
    text = resolve_payload_text(query_params={"q": float("nan")})
    assert "nan" not in text.lower()
    assert text == "q="

    text = resolve_payload_text(query_params={"a": 1, "b": float("nan"), "c": "x"})
    assert "nan" not in text.lower()
    assert text == "a=1&b=&c=x"


def test_nan_in_dict_request_produces_no_nan_token():
    text = resolve_payload_text({"path": "/api/search", "query_params": {"q": float("nan")}})
    assert "nan" not in text.lower()
    text = resolve_payload_text({"path": "/api/search", "body": {"n": float("nan")}})
    assert "nan" not in text.lower()


def test_numeric_scalar_query_and_body_keep_digits():
    assert resolve_payload_text(query_params=12345) == "12345"
    assert resolve_payload_text(query_params=0) == "0"
    assert resolve_payload_text(body=98765) == "98765"
    assert resolve_payload_text(body=0) == "0"
    assert resolve_payload_text({"query_params": 42}) == "42"
    assert resolve_payload_text({"body": 3.14}) == "3.14"
    # A bare NaN scalar collapses to "" (no "nan" token), not to a crash.
    assert resolve_payload_text(query_params=float("nan")) == ""
    assert resolve_payload_text(body=float("inf")) == ""


def test_nan_structured_body_serializes_without_nan_token():
    out = _serialize_structured_body({"a": float("nan"), "b": [1, float("inf")], "c": 7})
    assert "nan" not in out.lower()
    assert "infinity" not in out.lower()
    assert json.loads(out) == {"a": None, "b": [1, None], "c": 7}
    text = resolve_payload_text(body={"n": float("nan")})
    assert "nan" not in text.lower()


def test_nan_csv_row_like_record_extracts_27_vector():
    # pd.read_csv() yields NaN floats for empty query_params/body cells.
    vec = extract_27_from_http(
        {"path": "/api/search", "query_params": float("nan"), "body": float("nan")}
    )
    assert vec.shape == (27,)
    assert np.all(np.isfinite(vec))
    batch = extract_batch_27_vectors(
        [{"path": "/api/search", "query_params": {"q": float("nan")}}]
    )
    assert batch.shape == (1, 27)


# -----------------------------------------------------------------------------
# #12 (canonicalizer half) + #13 (headers + decode depth)
# -----------------------------------------------------------------------------

def test_canonicalizer_nan_query_param():
    out = canonicalize_http_request(query_params={"q": float("nan")})
    assert "nan" not in out.lower()
    out = canonicalize_http_request(body={"n": float("nan")})
    assert "nan" not in out.lower()


def test_canonicalizer_header_casing():
    for headers in (
        {"USER-AGENT": "curl/8.0"},
        {"user-Agent": "curl/8.0"},
        {"User-Agent": "curl/8.0"},
        {"user-agent": "curl/8.0"},
    ):
        out = canonicalize_http_request(path="/x", headers=headers)
        assert "user-agent:curl/8.0" in out, headers
    out = canonicalize_http_request(path="/x", headers={"COOKIE": "sess=abc", "REFERER": "http://a/"})
    assert "cookie:sess=abc" in out
    assert "referer:http://a/" in out


def test_canonicalizer_decode_depth_consistent():
    # Triple-encoded "<" decodes fully in 3 rounds (as path/body always did).
    out = canonicalize_http_request(query_params="q=%25253Cscript%253E")
    assert "<script>" in out
    # Quadruple-encoded "<" must NOT fully decode: query values now get the
    # same 3 rounds as path/body (the old code gave them 4 via the extra
    # pre-unquote in canonicalize_http_request).
    out = canonicalize_http_request(query_params="q=%2525253Cscript%2525253E")
    assert "<script>" not in out
    assert "%3Cscript%3E" in out
    # Same depth through the path component (control: unchanged behaviour).
    out = canonicalize_http_request(path="/%2525253Cscript%2525253E")
    assert "<script>" not in out
    assert "%3Cscript%3E" in out


# -----------------------------------------------------------------------------
# #11 — Notebooks on the 27-D API with the 6-class taxonomy
# -----------------------------------------------------------------------------

def _notebook_sources(filename):
    nb = json.loads((TEST_DIR.parent / "notebooks" / filename).read_text(encoding="utf-8"))
    return ["".join(cell["source"]) for cell in nb["cells"] if cell["cell_type"] == "code"]


def test_notebooks_use_27d_api_and_6_classes():
    gen = (TEST_DIR.parent / "notebooks" / "generate_notebooks.py").read_text(encoding="utf-8")
    assert "extract_batch_26_vectors" not in gen
    assert "extract_26_from_http" not in gen
    assert "extract_batch_27_vectors" in gen
    assert "extract_27_from_http" in gen

    expected_classes = ['BENIGN', 'COMMAND_INJECTION', 'PATH_TRAVERSAL',
                        'SQL_INJECTION', 'XSS', 'SSRF']
    for filename, api_name in (
        ("01_model_training_and_comparison.ipynb", "extract_batch_27_vectors"),
        ("02_model_evaluation_and_testing.ipynb", "extract_27_from_http"),
    ):
        sources = _notebook_sources(filename)
        joined = "\n".join(sources)
        assert "extract_batch_26_vectors" not in joined, filename
        assert "extract_26_from_http" not in joined, filename
        assert api_name in joined, filename
        assert "'SSRF'" in joined, filename
        # Every code cell still parses.
        for src in sources:
            compile(src, filename, "exec")
        # The CANONICAL_CLASSES assignment in the notebook is the 6-class list.
        match = re.search(r"CANONICAL_CLASSES\s*=\s*(\[[^\]]*\])", joined, re.DOTALL)
        assert match, filename
        assert ast.literal_eval(match.group(1)) == expected_classes, filename


def test_notebook_extractor_imports_execute():
    # The exact import lines the notebooks run must resolve and return 27-D.
    for filename in (
        "01_model_training_and_comparison.ipynb",
        "02_model_evaluation_and_testing.ipynb",
    ):
        sources = _notebook_sources(filename)
        ns: dict = {}
        ran = False
        for src in sources:
            for line in src.splitlines():
                if line.startswith("from features.extractor import"):
                    exec(line, ns)  # noqa: S102 — test-only, notebook's own line
                    ran = True
        assert ran, filename
        if "extract_batch_27_vectors" in ns:
            assert ns["extract_batch_27_vectors"](
                [{"path": "/api/search", "query_params": {"q": "hello"}}]
            ).shape == (1, 27)
        if "extract_27_from_http" in ns:
            assert len(ns["extract_27_from_http"](
                path="/api/search", query_params={"q": "hello"})) == 27
        # nb1 imports CANONICAL_FEATURE_NAMES_V2 as-is; nb2 aliases it to
        # CANONICAL_FEATURE_NAMES.
        feature_names = ns.get("CANONICAL_FEATURE_NAMES_V2",
                               ns.get("CANONICAL_FEATURE_NAMES"))
        assert feature_names is not None, filename
        assert len(feature_names) == 27
        assert feature_names[-1] == "ssrf_regex_matches"


# -----------------------------------------------------------------------------
# #19 — Dockerfile ships the features package health_server.py imports
# -----------------------------------------------------------------------------

def test_dockerfile_copies_features_package():
    dockerfile = (ML_ENGINE_DIR / "Dockerfile").read_text(encoding="utf-8")
    assert "COPY features ./features" in dockerfile
    assert "COPY health_server.py" in dockerfile
    # health_server.py imports features.extractor — prove the COPY alone
    # satisfies it by building a scratch dir with ONLY the copied files.
    import shutil
    import tempfile

    with tempfile.TemporaryDirectory() as tmp:
        tmp_path = Path(tmp)
        shutil.copytree(ML_ENGINE_DIR / "features", tmp_path / "features")
        probe = (
            "import sys; sys.path.insert(0, r'%s'); "
            "from features.extractor import CANONICAL_FEATURE_NAMES_V2, extract_27_from_http; "
            "assert len(CANONICAL_FEATURE_NAMES_V2) == 27; "
            "assert len(extract_27_from_http(path='/health', query_params={'q': 'ok'})) == 27; "
            "print('docker-layout import OK')" % tmp_path
        )
        env = {"PATH": "/usr/bin:/bin", "PYTHONPATH": ""}
        proc = subprocess.run(
            [sys.executable, "-c", probe],
            capture_output=True, text=True, env=env, timeout=60,
        )
        assert proc.returncode == 0, proc.stderr
        assert "docker-layout import OK" in proc.stdout


def test_audit_19_extractor_single_pass_parity():
    """#19: FeatureExtractorPipeline.extract_canonical_features_v2 and extract_27_from_http stay bit-identical."""
    from features.canonicalizer import canonicalize_payload, canonicalize_payload_with_depth, get_encoding_layer_depth
    from features.extractor import FeatureExtractorPipeline

    pipeline = FeatureExtractorPipeline()
    samples = [
        ("/api/search", "q=clean book title", None),
        ("/api/v1/vulnerable/admin/ping/", None, '{"host": "127.0.0.1; cat /etc/passwd | grep root"}'),
        ("/api/v1/vulnerable/books/search/", "q=%2527%2520OR%25201%253D1--&x=&lt;script&gt;", None),
        ("/graphql", "query={ping}", '{"variables":{"a":"$(whoami)"}}'),
        ("/", None, None),
    ]
    for path, qp, body in samples:
        v_http = extract_27_from_http(path=path, query_params=qp, body=body)
        v_pipe = pipeline.extract_canonical_features_v2(path=path, query_params=qp, body=body).to_numpy(dtype=np.float32)
        assert float(np.max(np.abs(v_http - v_pipe))) == 0.0

    for raw in ("plain text", "%27%20UNION%20SELECT", "%25252Fetc%25252Fpasswd", "&lt;svg onload=alert(1)&gt;", ""):
        canon, depth = canonicalize_payload_with_depth(raw)
        assert canon == canonicalize_payload(raw)
        assert depth == get_encoding_layer_depth(raw)


def test_extract_27_golden_values_indices_21_to_25():
    """#19: Golden-value checks for 27-D vector indices 21..25 against hand-calculated expected values."""
    # Index 21: param_value_entropy_ratio = min(1.0, max_entropy(values) / 8.0)
    # In resolve_payload_text(path="/p", query_params="a=aaaa"), canonical text is "/p a=aaaa" -> value "aaaa" (entropy=0.0)
    vec_low_ent = extract_27_from_http(path="/p", query_params="a=aaaa")
    assert vec_low_ent[21] == pytest.approx(0.0, abs=1e-6)
    # 8 distinct chars in value "abcdefgh" -> Shannon entropy = log2(8) = 3.0 -> 3.0 / 8.0 = 0.375
    vec_ent = extract_27_from_http(path="/p", query_params="k=abcdefgh")
    assert vec_ent[21] == pytest.approx(0.375, abs=1e-6)

    # Index 22: numeric_anomaly_flag (1.0 on 1=1 or 'a'='a', 0.0 on clean numeric id)
    vec_num_true = extract_27_from_http(path="/items", query_params="id=1=1")
    vec_num_false = extract_27_from_http(path="/items", query_params="id=42")
    assert vec_num_true[22] == 1.0
    assert vec_num_false[22] == 0.0

    # Index 23: natural_text_ratio = len([a-zA-Z ]) / max(1, len(text))
    # query_params="ab12" -> canonical text is "/ ab12" (6 chars: '/', ' ', 'a', 'b', '1', '2') -> 3 alpha/space / 6 = 0.5
    vec_nat = extract_27_from_http(path="/", query_params="ab12")
    assert vec_nat[23] == pytest.approx(3.0 / 6.0, abs=1e-6)

    # Index 24: safe_structured_ratio = len([a-zA-Z0-9_=&./:-]) / max(1, len(text))
    # query_params="a=1;'" -> text is "/ a=1;'" (7 chars); safe chars '/', 'a', '=', '1' = 4 -> 4/7
    vec_safe = extract_27_from_http(path="/", query_params="a=1;'")
    assert vec_safe[24] == pytest.approx(4.0 / 7.0, abs=1e-6)

    # Index 25: protocol_complexity_score = min(20.0, count('{','[','<','&','='))
    # body='{"a":[1<2]}' & query="x=1&y=2": text '/ x=1&y=2 {"a":[1<2]}' has 1 '{', 1 '[', 1 '<', 1 '&', 2 '=' = 6.0
    vec_proto = extract_27_from_http(path="/", query_params="x=1&y=2", body='{"a":[1<2]}')
    assert vec_proto[25] == pytest.approx(6.0, abs=1e-6)
