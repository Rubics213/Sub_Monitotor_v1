#!/usr/bin/env python3
"""Probe newly mined JS API endpoints (one safe GET per unique route).

Reads ``results/js_endpoints_new.txt`` (``bundle_url|/relative/path`` lines
produced by the JS deep-analysis step), resolves each path against the bundle's
own origin, keeps only in-scope hosts, and sends one GET per unique URL with
the program's required headers. No parameter values are supplied or mutated,
no redirects are followed, and the request rate is capped. Results are written
as ``URL [status] [content-type] [length] [marker]``.

Only responses that look like a real route are recorded in the confirmed file:
  - 2xx with JSON/XML/GraphQL/OpenAPI content or non-HTML non-empty body
  - 401/403/405 (route exists but requires auth / rejects GET)
HTML 2xx catch-all/SPA fallbacks are written to the audit file only.
"""
from __future__ import annotations

import argparse
import os
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

from passive_discovery import (
    STATIC_EXT_RE,
    eligible_host,
    load_excluded,
    load_lines,
    load_suffixes,
)

SKIP_PATH_RE = re.compile(r"[{}\s<>\"'`$\\]|\.\.(?:/|$)|^//")
INTERESTING_STATUSES = {401, 403, 405}
ROUTE_MARKERS = (
    ("graphql", "graphql"),
    ("swagger", "swagger"),
    ("openapi", "openapi"),
)


def origin_of(url: str) -> str:
    try:
        p = urllib.parse.urlsplit(url)
        port = p.port
    except ValueError:
        return ""
    if p.scheme not in ("http", "https") or not p.hostname:
        return ""
    netloc = p.hostname.lower()
    if port and not ((p.scheme == "http" and port == 80) or (p.scheme == "https" and port == 443)):
        netloc = f"{netloc}:{port}"
    return f"{p.scheme}://{netloc}"


def resolve_probe_url(
    js_url: str, endpoint: str, suffixes: list[str], excluded: list[str]
) -> str | None:
    endpoint = endpoint.strip()
    if not endpoint.startswith("/") or len(endpoint) > 250:
        return None
    if SKIP_PATH_RE.search(endpoint):
        return None
    if STATIC_EXT_RE.search(endpoint.split("?", 1)[0]):
        return None
    origin = origin_of(js_url)
    if not origin:
        return None
    host = (urllib.parse.urlsplit(origin).hostname or "").lower()
    if not eligible_host(host, suffixes, excluded):
        return None
    try:
        full = urllib.parse.urljoin(origin + "/", endpoint)
        p = urllib.parse.urlsplit(full)
    except ValueError:
        return None
    if p.scheme not in ("http", "https"):
        return None
    fhost = (p.hostname or "").lower()
    if fhost != host or not eligible_host(fhost, suffixes, excluded):
        return None
    # Drop any fragment; keep path and query keys as mined.
    return urllib.parse.urlunsplit((p.scheme, p.netloc, p.path or "/", p.query, ""))


def short_ctype(ctype: str) -> str:
    ctype = (ctype or "").split(";", 1)[0].strip().lower()
    if not ctype:
        return "unknown"
    return ctype[:40]


def classify_response(status: int, ctype: str, body: bytes) -> str | None:
    """Return a marker for reportable responses, or None for noise."""
    ct = short_ctype(ctype)
    text_head = ""
    try:
        text_head = body[:20000].decode("utf-8", "ignore").lower()
    except Exception:
        text_head = ""
    is_html = "html" in ct or text_head.lstrip().startswith(("<!doctype html", "<html"))
    is_jsonish = ("json" in ct or "xml" in ct or text_head.lstrip().startswith(("{", "[")))
    marker = "json" if is_jsonish else ("html" if is_html else "text")
    for needle, name in ROUTE_MARKERS:
        if needle in text_head or needle in ct:
            marker = name
            break
    if 200 <= status < 300:
        if is_html:
            return None
        if body.strip():
            return marker
        return None
    if status in INTERESTING_STATUSES:
        return marker
    return None


def http_get(url: str, headers: dict[str, str], timeout: float) -> tuple[int, str, bytes]:
    req = urllib.request.Request(url, headers=headers, method="GET")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            body = resp.read(65536)
            return resp.status, resp.headers.get("Content-Type", ""), body
    except urllib.error.HTTPError as exc:
        try:
            body = exc.read(8192)
        except Exception:
            body = b""
        return exc.code, (exc.headers.get("Content-Type", "") if exc.headers else ""), body


def selftest() -> int:
    suffixes = ["citymesh.com"]
    excluded = ["static.citymesh.com"]
    failures = []

    def check(name, cond, detail=""):
        if not cond:
            failures.append(f"{name}: {detail}")

    u = resolve_probe_url("https://app.citymesh.com/assets/main.js", "/api/v1/users?x=1", suffixes, excluded)
    check("resolve basic", u == "https://app.citymesh.com/api/v1/users?x=1", repr(u))
    check("resolve out of scope", resolve_probe_url("https://evil.test/a.js", "/api/x", suffixes, excluded) is None)
    check("resolve excluded host", resolve_probe_url("https://static.citymesh.com/a.js", "/api/x", suffixes, excluded) is None)
    check("resolve traversal", resolve_probe_url("https://app.citymesh.com/a.js", "/../admin", suffixes, excluded) is None)
    check("resolve template", resolve_probe_url("https://app.citymesh.com/a.js", "/api/${id}", suffixes, excluded) is None)
    check("resolve static", resolve_probe_url("https://app.citymesh.com/a.js", "/img/logo.png", suffixes, excluded) is None)
    check("resolve same host", resolve_probe_url("https://app.citymesh.com/a.js", "/api/x", suffixes, excluded) == "https://app.citymesh.com/api/x")

    check("classify json 200", classify_response(200, "application/json", b'{"ok":true}') == "json")
    check("classify json no ctype", classify_response(200, "", b'[{"id":1}]') == "json")
    check("classify graphql", classify_response(200, "application/json", b'{"errors":[{"message":"graphql"}]}') == "graphql")
    check("classify empty 200", classify_response(200, "application/json", b"") is None)
    check("classify html 200", classify_response(200, "text/html", b"<html><body>app</body></html>") is None)
    check("classify 403", classify_response(403, "text/html", b"forbidden") == "html")
    check("classify 404", classify_response(404, "application/json", b"{}") is None)
    check("classify 500", classify_response(500, "text/plain", b"err") is None)
    check("classify text 200", classify_response(200, "text/plain", b"ok") == "text")

    if failures:
        print("probe_js_routes selftest FAILED")
        for f in failures:
            print("  " + f)
        return 1
    print(f"probe_js_routes selftest OK ({16 - len(failures)} checks)")
    return 0


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--endpoints", default="results/js_endpoints_new.txt")
    ap.add_argument("--targets", default="targets.txt")
    ap.add_argument("--excluded", default="excluded.txt")
    ap.add_argument("--out-confirmed", default="results/js_routes_current.txt")
    ap.add_argument("--out-all", default="results/js_routes_probed_all.txt")
    ap.add_argument("--pending", default="results/js_endpoints_pending.txt")
    ap.add_argument("--max-probes", type=int, default=80)
    ap.add_argument("--delay", type=float, default=0.2)
    ap.add_argument("--timeout", type=float, default=8.0)
    ap.add_argument("--selftest", action="store_true")
    args = ap.parse_args(argv)

    if args.selftest:
        return selftest()

    suffixes = load_suffixes(args.targets)
    excluded = load_excluded(args.excluded)
    if not suffixes:
        print("probe_js_routes: no target suffixes loaded", file=sys.stderr)
        return 1

    os.makedirs(os.path.dirname(args.out_confirmed) or ".", exist_ok=True)
    os.makedirs(os.path.dirname(args.out_all) or ".", exist_ok=True)
    os.makedirs(os.path.dirname(args.pending) or ".", exist_ok=True)

    # Pending first (oldest unprobed endpoints) then this run's new endpoints.
    raw_lines = load_lines(args.pending) + load_lines(args.endpoints)
    urls: list[str] = []
    url_to_raw: dict[str, str] = {}
    for line in raw_lines:
        if "|" not in line:
            continue
        js_url, endpoint = line.split("|", 1)
        url = resolve_probe_url(js_url, endpoint, suffixes, excluded)
        if url and url not in url_to_raw:
            url_to_raw[url] = line.strip()
            urls.append(url)
    if len(urls) > args.max_probes:
        print(
            f"probe_js_routes: {len(urls)} candidate/probed URL(s) "
            f"(including pending), cap {args.max_probes}"
        )
        chosen_urls = urls[:args.max_probes]
        remaining_urls = urls[args.max_probes:]
    else:
        chosen_urls = urls
        remaining_urls = []
    with open(args.pending, "w", encoding="utf-8") as fh:
        fh.write("".join(url_to_raw[u] + "\n" for u in sorted(remaining_urls)))
    urls = chosen_urls

    headers = {
        "User-Agent": os.environ.get("INTIGRITI_UA", "Intigriti-VDP-SubdomainMonitor/1.0"),
        "X-Intigriti-Username": os.environ.get("INTIGRITI_H", ""),
        "Accept": "application/json,text/html;q=0.9,*/*;q=0.8",
    }
    confirmed = set()
    all_lines = set()
    probed = 0
    for url in urls:
        try:
            status, ctype, body = http_get(url, headers, args.timeout)
        except Exception as exc:
            print(f"probe_js_routes: {url} error: {type(exc).__name__}", file=sys.stderr)
            time.sleep(args.delay)
            continue
        probed += 1
        ct = short_ctype(ctype)
        summary = f"{url} [{status}] [{ct}] [{len(body)}b]"
        all_lines.add(summary)
        marker = classify_response(status, ctype, body)
        if marker:
            line = f"{summary} [{marker}]"
            confirmed.add(line)
            print(f"probe_js_routes: CONFIRMED {line}")
        time.sleep(args.delay)

    with open(args.out_confirmed, "w", encoding="utf-8") as fh:
        fh.write("".join(l + "\n" for l in sorted(confirmed)))
    with open(args.out_all, "w", encoding="utf-8") as fh:
        fh.write("".join(l + "\n" for l in sorted(all_lines)))
    print(
        f"probe_js_routes: {len(urls)} candidate URL(s), probed {probed}, "
        f"confirmed {len(confirmed)} route(s)"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
