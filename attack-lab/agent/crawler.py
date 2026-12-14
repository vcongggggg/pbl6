# -*- coding: utf-8 -*-
"""Web crawler đa trang cho Red Team: đi theo link cùng host, thu thập
form/link/route JS rồi dựng bề mặt tấn công (ReconReport) để synthesizer
sinh case — bổ sung cho OpenAPI recon khi spec bị ẩn hoặc thiếu endpoint.

Giới hạn an toàn: chỉ cùng host (mặc định), tối đa max_pages trang và
max_depth độ sâu, bỏ qua file tĩnh. Tái dùng _HTMLSurfaceParser và bộ
đánh giá indicator của APIReconAgent nên endpoint ra cùng định dạng với
discover_from_html() (single-page) và OpenAPI recon.
"""
from __future__ import annotations

import logging
import re
from collections import deque
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any
from urllib.parse import parse_qs, urljoin, urlparse

import httpx

from .recon import (
    APIReconAgent,
    EndpointProfile,
    ParameterSpec,
    ReconReport,
    RequestBodyField,
    RequestBodySpec,
    VulnerabilityIndicator,
    _HTMLSurfaceParser,
)
from .tools import AuthSession

logger = logging.getLogger("attack_lab.crawler")

_STATIC_EXTS = (".css", ".png", ".jpg", ".jpeg", ".svg", ".ico", ".woff", ".woff2", ".pdf", ".zip", ".mp4", ".mp3")
_API_ROUTE_RE = re.compile(r"""["'](/api/[a-zA-Z0-9_./{}?=&%-]{2,100})["']""")
# Giới hạn tải (khớp recon.py): tối đa 300 KB text/response, tối đa 6 JS bundle.
_MAX_FETCH_BYTES = 300_000
_MAX_JS_BUNDLES = 6
# Host chết: bỏ qua BFS sau 3 lần lỗi transport liên tiếp.
_MAX_CONSECUTIVE_TRANSPORT_ERRORS = 3


@dataclass
class CrawlStats:
    """Thống kê một lần crawl."""

    pages_visited: int = 0
    pages_queued: int = 0
    links_found: int = 0
    js_bundles_fetched: int = 0
    endpoints_found: int = 0
    errors: list[str] = field(default_factory=list)


def _read_capped_text(resp: httpx.Response) -> str:
    """Đọc tối đa _MAX_FETCH_BYTES từ response đang stream rồi dừng.

    iter_bytes() trên stream đang mở chỉ tải đúng số chunk cần thiết —
    chunk chưa đọc sẽ không bao giờ tải về (khác resp.text là decode toàn
    bộ body trước rồi mới cắt). Charset lấy từ header Content-Type, không
    dùng resp.charset_encoding (nó có thể đọc toàn bộ body để đoán encoding).
    """
    chunks: list[bytes] = []
    remaining = _MAX_FETCH_BYTES
    # next() tường minh thay cho for: dừng đúng lúc đủ byte, không kéo
    # thêm 1 chunk thừa sau khi đã đủ (for sẽ pull chunk kế rồi mới break).
    stream = iter(resp.iter_bytes(65536))
    while remaining > 0:
        try:
            chunk = next(stream)
        except StopIteration:
            break
        take = chunk[:remaining]
        chunks.append(take)
        remaining -= len(take)
    raw = b"".join(chunks)
    ctype = resp.headers.get("content-type", "")
    match = re.search(r"charset=([^\s;\"']+)", ctype, re.IGNORECASE)
    encoding = match.group(1) if match else "utf-8"
    return raw.decode(encoding, errors="replace")


class Crawler:
    """BFS spider cùng host: fetch HTML -> parse form/link/JS -> ReconReport."""

    def __init__(
        self,
        base_url: str,
        client: httpx.Client | None = None,
        auth: AuthSession | None = None,
        max_pages: int = 20,
        max_depth: int = 2,
        timeout: float = 5.0,
        same_host_only: bool = True,
        fetch_text: Callable[[str], str | None] | None = None,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self.base_netloc = urlparse(self.base_url).netloc.lower()
        self._client = client
        self._fetch_text_override = fetch_text
        self._owns_client = client is None and fetch_text is None
        self.auth = auth
        self.max_pages = max(1, int(max_pages))
        self.max_depth = max(0, int(max_depth))
        self.timeout = timeout
        self.same_host_only = same_host_only
        self.stats = CrawlStats()
        self._recon = APIReconAgent(target_base_url=self.base_url)
        # Lỗi transport của lần fetch gần nhất (để fast-fail khi host chết).
        self._last_transport_error = False

    def _fetch_via_override(self, url: str) -> str | None:
        assert self._fetch_text_override is not None
        out = self._fetch_text_override(url)
        owner = getattr(self._fetch_text_override, "__self__", None)
        self._last_transport_error = bool(getattr(owner, "_last_transport_error", False))
        return out

    def _headers(self) -> dict[str, str]:
        headers: dict[str, str] = {"User-Agent": "PBL6-AttackLab-Crawler/1.0"}
        if self.auth is not None:
            headers.update(self.auth.auth_headers())
        return headers

    def _fetch_text(self, url: str) -> str | None:
        if self._fetch_text_override is not None:
            return self._fetch_via_override(url)
        try:
            with self._client.stream("GET", url, headers=self._headers(), timeout=self.timeout, follow_redirects=True) as resp:
                self._last_transport_error = False
                if resp.status_code != 200:
                    return None
                ctype = resp.headers.get("content-type", "")
                text = _read_capped_text(resp)
            if "text/html" not in ctype and "<html" not in text[:500].lower():
                return None
            return text
        except httpx.TransportError as exc:
            self._last_transport_error = True
            self.stats.errors.append(f"{url}: {exc}")
            return None
        except httpx.StreamError as exc:
            # Lỗi giữa chừng khi đang đọc stream (kết nối rớt): coi như
            # lỗi transport để fast-fail host chết như trước.
            self._last_transport_error = True
            self.stats.errors.append(f"{url}: {exc}")
            return None
        except Exception as exc:
            self._last_transport_error = False
            self.stats.errors.append(f"{url}: {exc}")
            return None

    def _fetch_any_text(self, url: str) -> str | None:
        if self._fetch_text_override is not None:
            return self._fetch_via_override(url)
        try:
            with self._client.stream("GET", url, headers=self._headers(), timeout=self.timeout, follow_redirects=True) as resp:
                self._last_transport_error = False
                if resp.status_code != 200:
                    return None
                return _read_capped_text(resp)
        except httpx.TransportError as exc:
            self._last_transport_error = True
            self.stats.errors.append(f"{url}: {exc}")
            return None
        except httpx.StreamError as exc:
            self._last_transport_error = True
            self.stats.errors.append(f"{url}: {exc}")
            return None
        except Exception as exc:
            self._last_transport_error = False
            self.stats.errors.append(f"{url}: {exc}")
            return None

    @staticmethod
    def _normalize_page_url(raw: str, base: str) -> str | None:
        """Chuẩn hóa URL trang để queue: bỏ fragment + query, chỉ cùng host."""
        parsed = urlparse(urljoin(base + "/", raw))
        if parsed.scheme not in ("http", "https"):
            return None
        path = parsed.path or "/"
        if any(path.lower().endswith(ext) for ext in _STATIC_EXTS):
            return None
        if path.lower().endswith(".js"):
            return None
        return f"{parsed.scheme}://{parsed.netloc}{path}"

    def crawl(self, start_paths: list[str] | None = None) -> ReconReport:
        """Chạy BFS từ trang chủ (hoặc start_paths) và trả ReconReport."""
        if self._client is None and self._fetch_text_override is None:
            self._client = httpx.Client(timeout=self.timeout)
        try:
            return self._crawl_inner(start_paths or ["/"])
        finally:
            if self._owns_client and self._client is not None:
                self._client.close()
                self._client = None

    def _empty_report(self) -> ReconReport:
        """ReconReport rỗng (host chết / không lấy được bề mặt nào)."""
        return ReconReport(
            target_url=self.base_url,
            spec_source=f"crawl:{self.base_url}",
            scanned_at=datetime.now(timezone.utc).isoformat(),
            openapi_version="html-crawl",
            api_title="Crawled Web Surface",
            api_version="1.0.0",
            summary={
                "total_paths": 0,
                "total_endpoints": 0,
                "vulnerability_breakdown": {},
                "category_breakdown": {},
                "endpoints_requiring_auth": 0,
                "endpoints_with_body": 0,
                "pages_visited": self.stats.pages_visited,
                "max_depth": self.max_depth,
            },
            endpoints=[],
        )

    def _crawl_inner(self, start_paths: list[str]) -> ReconReport:
        assert self._client is not None or self._fetch_text_override is not None
        candidates: dict[tuple[str, str], dict[str, Any]] = {}

        def _register(
            method: str, raw_path: str, param_names: list[str], source: str, base: str | None = None
        ) -> None:
            parsed = urlparse(urljoin(base or (self.base_url + "/"), raw_path))
            if parsed.netloc and parsed.netloc.lower() != self.base_netloc:
                return
            path = parsed.path or "/"
            if not path.startswith("/") or any(path.lower().endswith(ext) for ext in _STATIC_EXTS):
                return
            m = method.upper()
            entry = candidates.setdefault((m, path), {"params": [], "sources": set()})
            entry["sources"].add(source)
            for name in param_names:
                if name and name not in entry["params"]:
                    entry["params"].append(name)

        def _register_hidden(
            method: str, raw_path: str, hidden: dict[str, str], base: str | None = None
        ) -> None:
            parsed = urlparse(urljoin(base or (self.base_url + "/"), raw_path))
            if parsed.netloc and parsed.netloc.lower() != self.base_netloc:
                return
            path = parsed.path or "/"
            entry = candidates.setdefault((method.upper(), path), {"params": [], "sources": set()})
            entry.setdefault("hidden", {}).update(hidden)

        def _register_api_routes(text: str, source: str) -> None:
            for match in _API_ROUTE_RE.findall(text):
                parsed = urlparse(match)
                js_params = list(parse_qs(parsed.query, keep_blank_values=True).keys()) or ["q"]
                _register("GET", parsed.path or match, js_params, source)

        # robots.txt + sitemap.xml trước (như discover_from_html).
        robots_body = self._fetch_any_text(f"{self.base_url}/robots.txt") or ""
        robots_dead = self._last_transport_error
        sitemap_body = self._fetch_any_text(f"{self.base_url}/sitemap.xml") or ""
        # Fast-fail: host chết (cả 2 đều lỗi transport) thì dừng ngay, khỏi
        # chờ hết timeout cho từng trang trong BFS.
        if robots_dead and self._last_transport_error:
            logger.info("Crawl dừng sớm: host không phản hồi (%s)", self.base_url)
            return self._empty_report()
        for line in robots_body.splitlines():
            low = line.strip()
            if low.lower().startswith(("disallow:", "allow:")):
                rpath = low.split(":", 1)[1].strip()
                if rpath.startswith("/") and "*" not in rpath:
                    _register("GET", rpath, ["q"], "robots_txt")
        if sitemap_body:
            for loc_url in re.findall(r"<loc>\s*([^<]+?)\s*</loc>", sitemap_body, re.IGNORECASE)[:25]:
                parsed_loc = urlparse(loc_url.strip())
                if not parsed_loc.netloc or parsed_loc.netloc.lower() == self.base_netloc:
                    loc_params = list(parse_qs(parsed_loc.query, keep_blank_values=True).keys()) or ["q"]
                    _register("GET", parsed_loc.path or "/", loc_params, "sitemap_xml")

        queue: deque[tuple[str, int]] = deque()
        seen_pages: set[str] = set()
        for sp in start_paths:
            norm = self._normalize_page_url(sp, self.base_url)
            if norm and norm not in seen_pages:
                seen_pages.add(norm)
                queue.append((norm, 0))
        self.stats.pages_queued = len(queue)

        js_seen: set[str] = set()
        consecutive_transport_errors = 0
        fetch_count = 0
        max_fetches = max(self.max_pages * 3, self.max_pages + 5)
        while queue and self.stats.pages_visited < self.max_pages and fetch_count < max_fetches:
            page_url, depth = queue.popleft()
            fetch_count += 1
            html = self._fetch_text(page_url)
            if html is None:
                if self._last_transport_error:
                    consecutive_transport_errors += 1
                    if consecutive_transport_errors >= _MAX_CONSECUTIVE_TRANSPORT_ERRORS:
                        logger.info(
                            "Crawl dừng sớm: host không phản hồi sau %d lỗi transport liên tiếp (%s)",
                            consecutive_transport_errors,
                            self.base_url,
                        )
                        break
                continue
            consecutive_transport_errors = 0
            self.stats.pages_visited += 1
            parser = _HTMLSurfaceParser()
            parser.feed(html)

            for form in parser.forms:
                if form["inputs"]:
                    _register(form["method"], form["action"], form["inputs"], "html_form", base=page_url)
                    # Giữ hidden field (gồm csrfmiddlewaretoken) theo endpoint:
                    # synthesizer/runner dùng làm extra_fields khởi điểm thay
                    # vì vứt bỏ rồi phải fetch lại trang form.
                    if form.get("hidden"):
                        _register_hidden(form["method"], form["action"], form["hidden"], base=page_url)
            for href in parser.links:
                self.stats.links_found += 1
                parsed = urlparse(urljoin(page_url, href))
                q_params = list(parse_qs(parsed.query, keep_blank_values=True).keys())
                if q_params:
                    _register("GET", parsed.path or "/", q_params, "html_link")
                # Queue trang cùng host để đi tiếp (chỉ khi còn độ sâu).
                if depth < self.max_depth:
                    norm = self._normalize_page_url(href, page_url)
                    if norm and norm not in seen_pages:
                        if self.same_host_only and urlparse(norm).netloc.lower() != self.base_netloc:
                            continue
                        seen_pages.add(norm)
                        queue.append((norm, depth + 1))
            _register_api_routes(html, "inline_js")
            for src in parser.script_srcs:
                if self.stats.js_bundles_fetched >= _MAX_JS_BUNDLES:
                    break
                abs_js = urljoin(page_url, src)
                if urlparse(abs_js).netloc.lower() != self.base_netloc or abs_js in js_seen:
                    continue
                js_seen.add(abs_js)
                js_txt = self._fetch_any_text(abs_js)
                if js_txt:
                    self.stats.js_bundles_fetched += 1
                    _register_api_routes(js_txt, "js_bundle")
            for chunk in parser.inline_scripts:
                _register_api_routes(chunk, "inline_js")

        endpoints: list[EndpointProfile] = []
        category_counts: dict[str, int] = {}
        vuln_counts: dict[str, int] = {}
        for (method, path), meta in sorted(candidates.items()):
            param_names: list[str] = meta["params"]
            parameters: list[ParameterSpec] = []
            req_body: RequestBodySpec | None = None
            if method in ("POST", "PUT", "PATCH"):
                req_body = RequestBodySpec(
                    content_type="application/x-www-form-urlencoded",
                    required=bool(param_names),
                    fields=[RequestBodyField(name=p, field_type="string", required=True) for p in param_names],
                )
            else:
                parameters = [ParameterSpec(name=p, location="query", param_type="string") for p in param_names]
            indicators = self._recon._evaluate_vulnerability_indicators(
                path=path,
                method=method,
                summary=f"Discovered via {', '.join(sorted(meta['sources']))}",
                description="",
                parameters=parameters,
                request_body=req_body,
            )
            if not indicators and param_names:
                indicators = [
                    VulnerabilityIndicator("SQL_INJECTION", "MEDIUM", "Discovered input surface.", [param_names[0]]),
                    VulnerabilityIndicator("XSS", "MEDIUM", "Discovered input surface.", [param_names[0]]),
                ]
            primary_category = self._recon._determine_primary_category(indicators, path, method)
            endpoints.append(
                EndpointProfile(
                    path=path,
                    method=method,
                    summary=f"Crawled ({', '.join(sorted(meta['sources']))})",
                    parameters=parameters,
                    request_body=req_body,
                    potential_vulnerabilities=indicators,
                    primary_category=primary_category,
                    hidden_fields=dict(meta.get("hidden") or {}),
                )
            )
            category_counts[primary_category] = category_counts.get(primary_category, 0) + 1
            for ind in indicators:
                vuln_counts[ind.vuln_type] = vuln_counts.get(ind.vuln_type, 0) + 1

        self.stats.endpoints_found = len(endpoints)
        self.stats.pages_queued = len(seen_pages)
        return ReconReport(
            target_url=self.base_url,
            spec_source=f"crawl:{self.base_url}",
            scanned_at=datetime.now(timezone.utc).isoformat(),
            openapi_version="html-crawl",
            api_title="Crawled Web Surface",
            api_version="1.0.0",
            summary={
                "total_paths": len({ep.path for ep in endpoints}),
                "total_endpoints": len(endpoints),
                "vulnerability_breakdown": vuln_counts,
                "category_breakdown": category_counts,
                "endpoints_requiring_auth": 0,
                "endpoints_with_body": sum(1 for ep in endpoints if ep.request_body is not None),
                "pages_visited": self.stats.pages_visited,
                "max_depth": self.max_depth,
            },
            endpoints=endpoints,
        )


def merge_endpoint_dicts(base: list[dict[str, Any]], extra: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Gộp 2 danh sách endpoint dict (dedupe theo method+path, giữ bản base)."""
    seen = {(str(e.get("method", "")).upper(), str(e.get("path", ""))) for e in base}
    merged = list(base)
    for e in extra:
        key = (str(e.get("method", "")).upper(), str(e.get("path", "")))
        if key not in seen:
            seen.add(key)
            merged.append(e)
    return merged
