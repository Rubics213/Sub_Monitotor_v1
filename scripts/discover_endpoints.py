#!/usr/bin/env python3
"""Discover monitorable API URLs in Citymesh-operated frontends.

Pipeline (all read-only, ~1 req/s):

  1. Pick unscanned live hosts from results/previous_alive.txt (fallback:
     results/in_scope.txt), skipping mail/ns/vpn/relay infrastructure.
  2. Fetch the page and up to N same-host JS bundles.
  3. Extract absolute and relative URL candidates from the text.
  4. Keep only hosts under a program scope suffix (targets.txt) and only
     API-ish URLs (query strings, /api, /summary, /graphql, /v1, ...).
  5. Probe each candidate once. Accept only 2xx + parseable JSON.
  6. Append accepted endpoints to monitor/endpoints.json (or print them with
     --suggest-only).

This is discovery, not exploitation: one GET per candidate, no parameters are
mutated, and nothing is scanned beyond the seed page + its own scripts.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone

ENDPOINTS_FILE = "monitor/endpoints.json"
SCAN_STATE = "monitor/scan_state.json"
CANDIDATES_LOG = "monitor/candidates.txt"
TARGETS_FILE = "targets.txt"

INTIGRITI_UA = "Intigriti-VDP-EndpointDiscovery/1.0"
SLEEP = 1.0
MAX_SEEDS = 12
MAX_JS_PER_HOST = 3
MAX_PROBES = 10
MAX_BODY = 3 * 1024 * 1024

SKIP_HOST_RE = re.compile(
    r"(^|\.)(ns\d*|mx\d*|smtp|mail|lmail|imap|pop3|relay|vpn|sip|pbx|"
    r"autodiscover|dkim|syslog|monitoring|speedtest|status|stats|"
    r"webmail|owa|putty|backup|clamav)\.", re.I)
ASSET_RE = re.compile(r"\.(?:js|mjs|css|png|jpe?g|gif|svg|ico|woff2?|ttf|eot|map|"
                      r"mp4|webp|pdf|zip|gz|txt|xml|json)(?:\?|$)", re.I)
API_PATH_RE = re.compile(r"/(?:api|summary|graphql|rest|v\d+|query|data|feed|"
                         r"status|health|devices?|metrics|report)(?:/|$|\?)", re.I)
ABS_URL_RE = re.compile(r"https?://[^\s\"'<>\\^`]+")
REL_URL_RE = re.compile(r"[\"'](/[^\"'\s<>]{2,300})[\"']")
SCRIPT_RE = re.compile(r"<script[^>]+src=(?:\"([^\"]+)\"|'([^']+)'|([^\s>]+))", re.I)


def log(msg: str) -> None:
    print(msg, flush=True)


def load_suffixes(path: str) -> list[str]:
    out = []
    with open(path, encoding="utf-8") as fh:
        for line in fh:
            line = line.strip().lower()
            if line and not line.startswith("#"):
                out.append(line.lstrip("*."))
    return out


def in_scope(url: str, suffixes: list[str]) -> bool:
    host = urllib.parse.urlsplit(url).hostname or ""
    return any(host == s or host.endswith("." + s) for s in suffixes)


def load_seeds(path: str, suffixes: list[str], scanned: set[str]) -> list[str]:
    seeds: list[str] = []
    if os.path.exists(path):
        with open(path, encoding="utf-8") as fh:
            for line in fh:
                m = re.match(r"(https?://[^\s\[]+)", line.strip())
                if not m:
                    continue
                base = m.group(1)
                host = urllib.parse.urlsplit(base).hostname or ""
                if SKIP_HOST_RE.search(host + "."):
                    continue
                if not in_scope(base, suffixes):
                    continue
                if host in scanned or base in seeds:
                    continue
                seeds.append(base)
    return seeds


def load_scanned() -> set[str]:
    if not os.path.exists(SCAN_STATE):
        return set()
    try:
        with open(SCAN_STATE, encoding="utf-8") as fh:
            return set(json.load(fh).get("scanned", []))
    except (json.JSONDecodeError, OSError):
        return set()


def fetch(url: str, timeout: float = 15.0) -> tuple[int, str, bytes]:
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
            return resp.status, resp.headers.get("Content-Type", ""), resp.read(MAX_BODY)
    except urllib.error.HTTPError as exc:
        return exc.code, "", b""
    except (urllib.error.URLError, TimeoutError, OSError):
        return 0, "", b""


def extract(text: str, origin: str, suffixes: list[str]) -> set[str]:
    found: set[str] = set()
    for raw in ABS_URL_RE.findall(text):
        found.add(raw)
    for raw in REL_URL_RE.findall(text):
        found.add(urllib.parse.urljoin(origin, raw))
    clean: set[str] = set()
    for url in found:
        url = url.rstrip(".,;:)]}'\"")
        if any(tok in url for tok in ("${", "%s", "{", "}", "<", ">", " ")):
            continue
        if ASSET_RE.search(url):
            continue
        parts = urllib.parse.urlsplit(url)
        if parts.scheme not in ("http", "https"):
            continue
        if not in_scope(url, suffixes):
            continue
        has_query = "=" in parts.query
        if not (has_query or API_PATH_RE.search(parts.path)):
            continue
        if not parts.path and not parts.query:
            continue
        clean.add(urllib.parse.urlunsplit((parts.scheme, parts.netloc, parts.path, parts.query, "")))
    return clean


def endpoint_id(url: str) -> str:
    p = urllib.parse.urlsplit(url)
    slug = (p.hostname or "endpoint") + p.path
    slug = re.sub(r"[^a-z0-9]+", "-", slug.lower()).strip("-")
    return slug[:80]


def endpoint_key(url: str) -> str:
    """Dedupe on host+path so query-string variants of one endpoint don't stack."""
    p = urllib.parse.urlsplit(url)
    return f"{(p.hostname or '').lower()}{p.path.rstrip('/')}"


def load_endpoints() -> dict:
    if not os.path.exists(ENDPOINTS_FILE):
        return {"endpoints": []}
    with open(ENDPOINTS_FILE, encoding="utf-8") as fh:
        data = json.load(fh)
    if isinstance(data, list):
        data = {"endpoints": data}
    return data


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--seeds", default="results/previous_alive.txt")
    ap.add_argument("--max-seeds", type=int, default=MAX_SEEDS)
    ap.add_argument("--suggest-only", action="store_true",
                    help="print candidates, do not modify endpoints.json")
    args = ap.parse_args()

    suffixes = load_suffixes(TARGETS_FILE)
    scanned = load_scanned()
    seeds = load_seeds(args.seeds, suffixes, scanned)[: args.max_seeds]
    if not seeds:
        log("no unscanned seeds available")
        return 0

    store = load_endpoints()
    known_urls = {e.get("url") for e in store["endpoints"]}
    known_keys = {endpoint_key(e.get("url", "")) for e in store["endpoints"]}
    known_ids = {e.get("id") for e in store["endpoints"]}

    candidates: set[str] = set()
    log(f"scanning {len(seeds)} seed host(s)")
    for i, seed in enumerate(seeds):
        if i:
            time.sleep(SLEEP)
        status, ctype, body = fetch(seed)
        log(f"  seed {seed} -> HTTP {status} ({len(body)} bytes)")
        scanned.add(urllib.parse.urlsplit(seed).hostname or seed)
        if status == 0 or b"<html" not in body[:2048].lower() and b"<script" not in body[:4096].lower():
            continue
        text = body.decode("utf-8", "replace")
        candidates |= extract(text, seed, suffixes)

        js_urls = []
        for groups in SCRIPT_RE.findall(text):
            src = next((g for g in groups if g), "")
            if not src:
                continue
            js = urllib.parse.urljoin(seed, src)
            if in_scope(js, suffixes) and urllib.parse.urlsplit(js).hostname == urllib.parse.urlsplit(seed).hostname:
                js_urls.append(js)
        for js in js_urls[:MAX_JS_PER_HOST]:
            time.sleep(SLEEP)
            js_status, _, js_body = fetch(js)
            log(f"    js {js} -> HTTP {js_status} ({len(js_body)} bytes)")
            if js_status == 200 and js_body:
                candidates |= extract(js_body.decode("utf-8", "replace"), seed, suffixes)

    new = sorted(c for c in candidates
                 if c not in known_urls and endpoint_key(c) not in known_keys)
    log(f"{len(candidates)} candidate(s), {len(new)} new")

    accepted, rejected = [], []
    for url in new[:MAX_PROBES]:
        time.sleep(SLEEP)
        status, ctype, body = fetch(url)
        is_json = False
        try:
            json.loads(body)
            is_json = True
        except (json.JSONDecodeError, UnicodeDecodeError):
            pass
        if 200 <= status < 300 and is_json:
            accepted.append({"id": endpoint_id(url), "url": url, "enabled": True,
                             "source": "auto", "added": datetime.now(timezone.utc).date().isoformat()})
        else:
            rejected.append(f"{url}  [HTTP {status}, json={is_json}, {ctype.split(';')[0]}]")
        log(f"  probe {url} -> HTTP {status} json={is_json}")

    with open(CANDIDATES_LOG, "w", encoding="utf-8") as fh:
        for entry in accepted:
            fh.write(f"ACCEPT {entry['url']}\n")
        for line in rejected:
            fh.write(f"REJECT {line}\n")

    with open(SCAN_STATE, "w", encoding="utf-8") as fh:
        json.dump({"updated": datetime.now(timezone.utc).isoformat(timespec="seconds"),
                   "scanned": sorted(scanned)}, fh, indent=2)
        fh.write("\n")

    if not accepted:
        log("no new endpoints accepted")
        return 0

    for entry in accepted:
        if entry["id"] in known_ids:
            entry["id"] = f"{entry['id']}-{len(known_ids) + 1}"
        known_ids.add(entry["id"])

    if args.suggest_only:
        log("suggest-only: would add")
        for entry in accepted:
            log(f"  + {entry['id']} {entry['url']}")
        return 0

    store["endpoints"].extend(accepted)
    with open(ENDPOINTS_FILE, "w", encoding="utf-8") as fh:
        json.dump(store, fh, indent=2)
        fh.write("\n")

    log(f"added {len(accepted)} endpoint(s) to {ENDPOINTS_FILE}")
    for entry in accepted:
        log(f"  + {entry['id']} {entry['url']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
