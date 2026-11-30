#!/usr/bin/env python3
"""Reflection scanner (canary only, no payloads).

Safety-first XSS triage stage:

  1. Take a list of in-scope URLs with query strings.
  2. Replace every query value with a random ALPHANUMERIC canary.
  3. Send ONE GET per URL and look for the canary in the body or Location.
  4. Record where it landed plus a short context snippet for manual review.

It deliberately does NOT send `<`, `"`, `'`, `javascript:` or any executable
payload. A reflection is a *lead*, not a finding: whether it is exploitable
depends on the surrounding context, which a human must inspect.

Rate limit: one request per --delay seconds (default 1.5s ≈ 0.67 rps, far
below the program's 20 rps cap). Redirects are not followed.

Usage
  reflect_scan.py --urls urls.txt                 # scan up to 100 URLs
  reflect_scan.py --urls urls.txt --identify-param # extra pass on hits
  reflect_scan.py --selftest

Output
  reflect/hits.jsonl    one JSON object per reflected URL
  reflect/summary.txt   human-readable hit list

Exit codes
  0  ran (see summary)
  1  no usable input / all requests failed
  2  selftest failure
"""
from __future__ import annotations

import argparse
import json
import os
import random
import re
import string
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

INTIGRITI_UA = "Intigriti-VDP-ReflectScan/1.0"
TARGETS_FILE = "targets.txt"
OUT_DIR = "reflect"
MAX_URLS = 500
HARD_MIN_DELAY = 0.2  # 5 rps ceiling, even if the user asks for less
MAX_BODY = 2 * 1024 * 1024

ASSET_RE = re.compile(
    r"\.(?:js|mjs|css|png|jpe?g|gif|svg|ico|woff2?|ttf|eot|map|mp4|webp|pdf|zip|gz)$",
    re.I,
)


def log(msg: str) -> None:
    print(msg, flush=True)


def canary() -> str:
    # Alphanumeric only: survives most normalisation and is not executable.
    return "zc" + "".join(random.choices(string.ascii_lowercase + string.digits, k=8))


def load_suffixes(path: str) -> list[str]:
    out = []
    with open(path, encoding="utf-8") as fh:
        for line in fh:
            line = line.strip().lower()
            if line and not line.startswith("#"):
                out.append(line.lstrip("*."))
    return out


def in_scope(url: str, suffixes: list[str]) -> bool:
    host = (urllib.parse.urlsplit(url).hostname or "").lower()
    return any(host == s or host.endswith("." + s) for s in suffixes)


def load_urls(path: str, suffixes: list[str]) -> list[str]:
    seen, out = set(), []
    with open(path, encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            if "://" not in line:
                continue
            parts = urllib.parse.urlsplit(line)
            if not parts.query or ASSET_RE.search(parts.path):
                continue
            if not in_scope(line, suffixes):
                continue
            key = urllib.parse.urlunsplit((parts.scheme, parts.netloc, parts.path, parts.query, ""))
            if key in seen:
                continue
            seen.add(key)
            out.append(key)
    return out


def with_canary(url: str, value: str, only_param: str | None = None) -> str:
    parts = urllib.parse.urlsplit(url)
    pairs = urllib.parse.parse_qsl(parts.query, keep_blank_values=True)
    new_pairs = []
    for name, old in pairs:
        if only_param is None or name == only_param:
            new_pairs.append((name, value))
        else:
            new_pairs.append((name, old))
    return urllib.parse.urlunsplit(
        (parts.scheme, parts.netloc, parts.path, urllib.parse.urlencode(new_pairs), "")
    )


def fetch(url: str, timeout: float = 20.0) -> tuple[int, dict, bytes]:
    req = urllib.request.Request(url, method="GET")
    req.add_header("User-Agent", INTIGRITI_UA)
    handle = os.environ.get("INTIGRITI_USERNAME", "").strip()
    if handle:
        req.add_header("X-Intigriti-Username", handle)

    class NoRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, *args, **kwargs):  # noqa: D401
            return None

    opener = urllib.request.build_opener(NoRedirect)
    try:
        with opener.open(req, timeout=timeout) as resp:
            return resp.status, dict(resp.headers), resp.read(MAX_BODY)
    except urllib.error.HTTPError as exc:
        return exc.code, dict(exc.headers or {}), exc.read(MAX_BODY) or b""
    except (urllib.error.URLError, TimeoutError, OSError):
        return 0, {}, b""


def snippet(text: str, needle: str, width: int = 120) -> str:
    idx = text.find(needle)
    if idx < 0:
        return ""
    start = max(0, idx - width)
    end = min(len(text), idx + len(needle) + width)
    return " ".join(text[start:end].split())


def scan(url: str, marker: str) -> dict | None:
    target = with_canary(url, marker)
    status, headers, body = fetch(target)
    if status == 0:
        return None

    location = headers.get("Location", "")
    text = body.decode("utf-8", "replace")
    where = []
    if marker in text:
        where.append("body")
    if marker in location:
        where.append("location")
    if not where:
        return None

    params = [name for name, _ in urllib.parse.parse_qsl(urllib.parse.urlsplit(url).query)]
    return {
        "url": url,
        "requested": target,
        "status": status,
        "content_type": headers.get("Content-Type", "").split(";")[0].strip(),
        "reflected_in": where,
        "params": params,
        "snippet": snippet(text, marker) if "body" in where else location,
    }


def identify(url: str, marker: str, max_params: int = 5) -> list[str]:
    """Second pass on a reflected URL: which parameter reflects? Capped."""
    params = [name for name, _ in urllib.parse.parse_qsl(urllib.parse.urlsplit(url).query)]
    hits = []
    for name in params[:max_params]:
        target = with_canary(url, marker, only_param=name)
        status, headers, body = fetch(target)
        text = body.decode("utf-8", "replace")
        if marker in text or marker in headers.get("Location", ""):
            hits.append(name)
        time.sleep(HARD_MIN_DELAY)
    return hits


def selftest() -> int:
    assert with_canary("https://x/y?a=1&b=2", "zz") == "https://x/y?a=zz&b=zz"
    assert with_canary("https://x/y?a=1&b=2", "zz", only_param="b") == "https://x/y?a=1&b=zz"
    assert with_canary("https://x/y?a=1", "zz", only_param="nope") == "https://x/y?a=1"
    s = snippet("aaa " + "M" * 5 + " bbb", "MMMMM")
    assert "MMMMM" in s
    assert canary().isalnum()
    log("selftest OK")
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--urls", default="results/bbot_urls.txt")
    ap.add_argument("--max-urls", type=int, default=100)
    ap.add_argument("--delay", type=float, default=1.5)
    ap.add_argument("--identify-param", action="store_true")
    ap.add_argument("--selftest", action="store_true")
    args = ap.parse_args()

    if args.selftest:
        return selftest()

    if not os.path.exists(args.urls):
        log(f"::error::url list not found: {args.urls}")
        return 1
    suffixes = load_suffixes(TARGETS_FILE) if os.path.exists(TARGETS_FILE) else []
    urls = load_urls(args.urls, suffixes)[: min(args.max_urls, MAX_URLS)]
    if not urls:
        log(f"no in-scope parameterised URLs in {args.urls}")
        return 1

    delay = max(args.delay, HARD_MIN_DELAY)
    marker = canary()
    os.makedirs(OUT_DIR, exist_ok=True)
    hits_path = os.path.join(OUT_DIR, "hits.jsonl")
    summary_path = os.path.join(OUT_DIR, "summary.txt")

    log(f"scanning {len(urls)} URL(s), canary={marker}, delay={delay}s")
    hits = []
    for i, url in enumerate(urls):
        if i:
            time.sleep(delay)
        hit = scan(url, marker)
        if not hit:
            continue
        if args.identify_param:
            hit["reflecting_params"] = identify(url, marker)
        hits.append(hit)
        log(f"  REFLECT {hit['status']} [{','.join(hit['reflected_in'])}] {url}")

    with open(hits_path, "w", encoding="utf-8") as fh:
        for hit in hits:
            fh.write(json.dumps(hit) + "\n")

    with open(summary_path, "w", encoding="utf-8") as fh:
        fh.write(f"canary={marker} scanned={len(urls)} hits={len(hits)}\n")
        for hit in hits:
            fh.write(f"{hit['status']} [{','.join(hit['reflected_in'])}] {hit['url']}\n")
            if hit.get("reflecting_params"):
                fh.write(f"    params: {', '.join(hit['reflecting_params'])}\n")
            fh.write(f"    context: {hit['snippet'][:300]}\n")

    log(f"{len(hits)} reflection(s) written to {hits_path}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
