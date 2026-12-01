# -*- coding: utf-8 -*-
"""Kiểm thử crawler đa trang: BFS cùng host, form/link/JS, robots/sitemap,
giới hạn depth/pages, auth header, merge endpoints.
"""
import sys
from pathlib import Path

import httpx

ATTACK_LAB_DIR = Path(__file__).resolve().parents[1]
if str(ATTACK_LAB_DIR) not in sys.path:
    sys.path.insert(0, str(ATTACK_LAB_DIR))

from agent.crawler import Crawler, merge_endpoint_dicts  # noqa: E402
from agent.tools import AuthSession  # noqa: E402

BASE = "http://127.0.0.1:8000"

HOME_HTML = """
<html><body>
  <a href="/books/?q=x">Search</a>
  <a href="/about/">About</a>
  <a href="https://external.example/evil/?x=1">External</a>
  <form action="/login/" method="post">
    <input name="username" /><input name="password" type="password" />
  </form>
  <script src="/static/app.js"></script>
</body></html>
"""

ABOUT_HTML = """
<html><body>
  <a href="/about/team/?id=2">Team</a>
  <a href="/books/?q=y">Search again</a>
</body></html>
"""

TEAM_HTML = "<html><body>Team page</body></html>"

APP_JS = 'fetch("/api/books/search?q=test"); const u = "/api/orders/5";'

ROBOTS = "User-agent: *\nDisallow: /private/\n"
SITEMAP = '<?xml version="1.0"?><urlset><url><loc>http://127.0.0.1:8000/sitemap-page/?p=1</loc></url></urlset>'


def _handler_factory(seen_auth: list | None = None):
    def handler(request: httpx.Request) -> httpx.Response:
        if seen_auth is not None:
            seen_auth.append(request.headers.get("Authorization", ""))
        path = request.url.path
        if path == "/":
            return httpx.Response(200, text=HOME_HTML, headers={"content-type": "text/html"})
        if path == "/about/":
            return httpx.Response(200, text=ABOUT_HTML, headers={"content-type": "text/html"})
        if path == "/about/team/":
            return httpx.Response(200, text=TEAM_HTML, headers={"content-type": "text/html"})
        if path == "/static/app.js":
            return httpx.Response(200, text=APP_JS, headers={"content-type": "application/javascript"})
        if path == "/robots.txt":
            return httpx.Response(200, text=ROBOTS, headers={"content-type": "text/plain"})
        if path == "/sitemap.xml":
            return httpx.Response(200, text=SITEMAP, headers={"content-type": "application/xml"})
        return httpx.Response(404, text="not found")
    return handler


def _crawler(**kwargs):
    client = httpx.Client(transport=httpx.MockTransport(_handler_factory()), timeout=5.0)
    kwargs.setdefault("base_url", BASE)
    kwargs.setdefault("client", client)
    return Crawler(**kwargs)


def _endpoints(report):
    return {(e["method"], e["path"]) for e in report.to_dict()["endpoints"]}


def test_crawl_discovers_multi_page_surface():
    report = _crawler(max_pages=20, max_depth=2).crawl()
    eps = _endpoints(report)
    assert ("GET", "/books/") in eps
    assert ("POST", "/login/") in eps
    assert ("GET", "/api/books/search") in eps
    assert ("GET", "/api/orders/5") in eps
    assert ("GET", "/private/") in eps  # robots.txt
    assert ("GET", "/sitemap-page/") in eps  # sitemap.xml
    assert ("GET", "/about/team/") in eps  # depth 2, có query param
    assert not any("external.example" in p for _, p in eps)
    assert report.summary["pages_visited"] >= 3


def test_crawl_respects_max_depth_zero():
    report = _crawler(max_pages=20, max_depth=0).crawl()
    eps = _endpoints(report)
    assert ("GET", "/books/") in eps  # link có query ở trang chủ vẫn thu thập
    assert ("POST", "/login/") in eps
    assert ("GET", "/about/team/") not in eps
    assert report.summary["pages_visited"] == 1


def test_crawl_respects_max_pages_one():
    crawler = _crawler(max_pages=1, max_depth=5)
    report = crawler.crawl()
    assert crawler.stats.pages_visited == 1
    assert ("GET", "/about/team/") not in _endpoints(report)


def test_crawl_sends_auth_token():
    seen_auth: list[str] = []
    client = httpx.Client(transport=httpx.MockTransport(_handler_factory(seen_auth)), timeout=5.0)
    session = AuthSession(base_url=BASE, token="crawl-tok")
    Crawler(base_url=BASE, client=client, auth=session, max_pages=2, max_depth=0).crawl()
    assert seen_auth and all(a == "Bearer crawl-tok" for a in seen_auth)


def test_crawl_form_produces_indicators():
    report = _crawler(max_pages=5, max_depth=0).crawl()
    login = [e for e in report.to_dict()["endpoints"] if e["path"] == "/login/"][0]
    vulns = {v["vuln_type"] for v in login["potential_vulnerabilities"]}
    assert "AUTH_BYPASS" in vulns
    assert "BRUTE_FORCE" in vulns


def test_merge_endpoint_dicts_dedupes():
    base = [{"method": "GET", "path": "/a"}, {"method": "POST", "path": "/b"}]
    extra = [{"method": "get", "path": "/a"}, {"method": "GET", "path": "/c"}]
    merged = merge_endpoint_dicts(base, extra)
    assert [(e["method"], e["path"]) for e in merged] == [
        ("GET", "/a"),
        ("POST", "/b"),
        ("GET", "/c"),
    ]
