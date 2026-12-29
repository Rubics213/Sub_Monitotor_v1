#!/usr/bin/env python3
"""Host drift fingerprinting for Citymesh live hosts.

For each current live host, build a compact fingerprint:
  title | inferred tech | selected stable response headers | normalized body hash | TLS cert hash

Compare against the previous snapshot map (results/host_drift_previous.txt) and
write human-readable field changes to results/host_drift_changes.txt. The first
run (empty/missing previous snapshot) seeds the baseline without alerting.

Volatile headers (Date, Set-Cookie, cf-ray, request IDs, cache ages, etc.) are
excluded, and the body is whitespace/token-normalized before hashing so normal
nonce/timestamp churn does not trigger drift alerts. Requests use the program's
required headers and a conservative shared rate limiter.
"""
from __future__ import annotations

import argparse
import hashlib
import html
import os
import re
import socket
import ssl
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor

from passive_discovery import (
    eligible_host,
    host_from_entry,
    load_excluded,
    load_lines,
    load_suffixes,
)

VOLATILE_HEADERS = {
    "date", "set-cookie", "cf-ray", "age", "expires", "last-modified", "etag",
    "server-timing", "x-request-id", "x-correlation-id", "x-amz-cf-id",
    "x-amz-request-id", "x-cache", "x-cache-hits", "cf-cache-status",
    "x-served-by", "x-timer", "x-varnish", "via", "report-to", "nel",
    "strict-transport-security",  # stable presence but directive values can churn; keep out
}

KEEP_HEADERS = {
    "server", "content-type", "x-powered-by", "x-generator", "x-aspnet-version",
    "x-aspnetmvc-version", "x-drupal-cache", "x-drupal-dynamic-cache",
    "x-shopify-stage", "x-frame-options", "x-content-type-options",
    "referrer-policy", "content-security-policy", "x-xss-protection",
    "access-control-allow-origin", "x-robots-tag", "permissions-policy",
}

TITLE_RE = re.compile(r"<title[^>]*>(.*?)</title>", re.I | re.S)
UUID_RE = re.compile(r"\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b", re.I)
HEX_RE = re.compile(r"\b[0-9a-f]{16,}\b", re.I)
BLOB_RE = re.compile(r"[A-Za-z0-9+/=_-]{40,}")
WS_RE = re.compile(r"\s+")

OUT_FIELDS = ("title", "tech", "headers", "body", "cert")


class RateLimiter:
    def __init__(self, per_second: float):
        self.interval = 1.0 / max(0.1, per_second)
        self.lock = threading.Lock()
        self.next_at = 0.0

    def wait(self) -> None:
        with self.lock:
            now = time.monotonic()
            if self.next_at <= now:
                self.next_at = now + self.interval
                delay = 0.0
            else:
                delay = self.next_at - now
                self.next_at += self.interval
        if delay > 0:
            time.sleep(delay)


class SameHostRedirectHandler(urllib.request.HTTPRedirectHandler):
    def __init__(self, host: str):
        super().__init__()
        self.allowed_host = host.lower()

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        try:
            new_host = (urllib.parse.urlsplit(newurl).hostname or "").lower()
        except ValueError:
            return None
        if new_host != self.allowed_host:
            return None
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def sanitize_field(value: str, limit: int) -> str:
    value = WS_RE.sub(" ", (value or "").replace("|", "/")).strip()
    return value[:limit]


def normalize_body(text: str) -> str:
    text = text[:300_000]
    text = UUID_RE.sub("{uuid}", text)
    text = HEX_RE.sub("{hex}", text)
    text = BLOB_RE.sub("{blob}", text)
    return WS_RE.sub(" ", text).strip().lower()


def body_hash(text: str) -> str:
    if not text.strip():
        return "empty"
    return hashlib.sha256(normalize_body(text).encode("utf-8", "ignore")).hexdigest()[:24]


def extract_title(text: str) -> str:
    m = TITLE_RE.search(text[:100_000])
    if not m:
        return "-"
    title = html.unescape(m.group(1))
    title = WS_RE.sub(" ", title).strip()
    return sanitize_field(title or "-", 120)


def infer_tech(headers: dict[str, str], text: str) -> str:
    lower_headers = {k.lower(): v.lower() for k, v in headers.items()}
    server = lower_headers.get("server", "")
    powered = lower_headers.get("x-powered-by", "")
    found = set()
    if "cloudflare" in server or "cf-ray" in lower_headers:
        found.add("Cloudflare")
    if "nginx" in server:
        found.add("Nginx")
    if "apache" in server:
        found.add("Apache")
    if "microsoft-iis" in server or re.search(r"\biis\b", server):
        found.add("IIS")
    if "php" in powered:
        found.add("PHP")
    if "asp.net" in powered or "x-aspnet" in " ".join(lower_headers):
        found.add("ASP.NET")
    if "express" in powered:
        found.add("Express")
    low = text[:200_000].lower()
    checks = (
        ("WordPress", ("wp-content", "wp-includes", "/wp-json/")),
        ("Next.js", ("__next_data__", "/_next/static/")),
        ("Angular", ("ng-version", "ng-app")),
        ("Vue.js", ("vue.js", "__vue__", "v-cloak")),
        ("React", ("react-dom", "data-reactroot", "__react")),
        ("Drupal", ("drupal.js", "x-drupal", "sites/default/files")),
        ("Joomla", ("/media/jui/", "joomla")),
        ("Shopify", ("cdn.shopify.com", "shopify.theme")),
        ("jQuery", ("jquery.min.js", "jquery-")),
        ("Bootstrap", ("bootstrap.min.css", "bootstrap.min.js")),
        ("Swagger UI", ("swagger-ui", "swaggerui")),
    )
    for name, needles in checks:
        if any(n in low for n in needles) or any(n in " ".join(lower_headers.values()) for n in needles):
            found.add(name)
    return ",".join(sorted(found)) if found else "-"


def header_fingerprint(headers: dict[str, str]) -> str:
    picked = {}
    for k, v in headers.items():
        lk = k.lower()
        if lk in KEEP_HEADERS and lk not in VOLATILE_HEADERS:
            picked[lk] = sanitize_field(WS_RE.sub(" ", v), 180)
    return ";".join(f"{k}={picked[k]}" for k in sorted(picked)) or "-"


def cert_fingerprint(host: str, port: int, timeout: float, limiter: RateLimiter | None = None) -> str:
    if limiter:
        limiter.wait()
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                der = ssock.getpeercert(binary_form=True)
                if not der:
                    return "-"
                return hashlib.sha256(der).hexdigest()[:24]
    except Exception:
        return "-"


def fetch_host(
    url: str,
    host: str,
    headers: dict[str, str],
    timeout: float,
    limiter: RateLimiter,
    include_cert: bool = True,
) -> dict:
    result = {"url": url, "status": 0, "headers": {}, "body": "", "cert": "-", "error": ""}
    limiter.wait()
    req = urllib.request.Request(url, headers=headers, method="GET")
    opener = urllib.request.build_opener(SameHostRedirectHandler(host))
    try:
        with opener.open(req, timeout=timeout) as resp:
            result["status"] = getattr(resp, "status", 200)
            result["headers"] = {k: v for k, v in resp.headers.items()}
            result["body"] = resp.read(300_000).decode("utf-8", "ignore")
    except urllib.error.HTTPError as exc:
        result["status"] = exc.code
        result["headers"] = {k: v for k, v in (exc.headers.items() if exc.headers else [])}
        try:
            result["body"] = exc.read(300_000).decode("utf-8", "ignore")
        except Exception:
            result["body"] = ""
    except Exception as exc:
        result["error"] = type(exc).__name__
    if include_cert and url.lower().startswith("https://"):
        try:
            port = urllib.parse.urlsplit(url).port or 443
        except ValueError:
            port = 443
        result["cert"] = cert_fingerprint(host, port, timeout, limiter)
    return result


def make_line(host: str, result: dict) -> str:
    fields = [
        host,
        extract_title(result.get("body", "")),
        infer_tech(result.get("headers", {}), result.get("body", "")),
        header_fingerprint(result.get("headers", {})),
        body_hash(result.get("body", "")),
        result.get("cert", "-") or "-",
    ]
    return "|".join(sanitize_field(f, 300) for f in fields)


def load_previous(path: str) -> dict[str, tuple[str, ...]]:
    prev: dict[str, tuple[str, ...]] = {}
    if not os.path.exists(path):
        return prev
    for line in load_lines(path):
        if "|" not in line:
            continue
        parts = line.split("|")
        if len(parts) < 6:
            continue
        prev[parts[0].strip().lower()] = tuple(parts[1:6])
    return prev


def diff_fingerprints(host: str, old: tuple[str, ...], new: tuple[str, ...]) -> str | None:
    details = []
    for i, field in enumerate(OUT_FIELDS):
        if i >= len(old) or i >= len(new):
            continue
        if old[i] != new[i]:
            if field in ("body", "cert"):
                details.append(f"{field}: {old[i]} => {new[i]}")
            else:
                details.append(f'{field}: "{old[i]}" => "{new[i]}"')
    if not details:
        return None
    return f"{host} | " + " | ".join(details)


def selftest() -> int:
    failures = []

    def check(name, cond, detail=""):
        if not cond:
            failures.append(f"{name}: {detail}")

    check("title", extract_title("<html><title> Hello   World </title></html>") == "Hello World")
    check("title missing", extract_title("<html></html>") == "-")
    check("title entity", extract_title("<title>A &amp; B</title>") == "A & B")
    check("body hash stable", body_hash("abc 123\n xyz") == body_hash("abc\n123   xyz"))
    check("body hash token stable", body_hash("nonce=abcdef0123456789abcdef0123456789") == body_hash("nonce=ffffffffffffffffffffffffffffffff"))
    check("body hash differs", body_hash("hello") != body_hash("hello world"))
    check("body empty", body_hash("   ") == "empty")
    hdrs = {"Server": "nginx", "Date": "x", "X-Powered-By": "PHP/8", "Set-Cookie": "a=b", "Content-Type": "text/html; charset=utf-8"}
    fp = header_fingerprint(hdrs)
    check("headers stable", "server=nginx" in fp and "x-powered-by=PHP/8" in fp and "date" not in fp and "set-cookie" not in fp, fp)
    tech = infer_tech({"Server": "cloudflare", "X-Powered-By": "PHP/8"}, "<link href='/wp-content/x.css'><script src='jquery.min.js'>")
    check("tech infer", "Cloudflare" in tech and "PHP" in tech and "WordPress" in tech and "jQuery" in tech, tech)
    old = ("Old", "Nginx", "server=nginx", "abc", "cert1")
    new = ("New", "Nginx,Cloudflare", "server=nginx", "abc", "cert2")
    ch = diff_fingerprints("a.citymesh.com", old, new)
    check("diff fields", ch is not None and 'title: "Old" => "New"' in ch and "tech:" in ch and "cert: cert1 => cert2" in ch, repr(ch))
    check("no diff", diff_fingerprints("a", old, old) is None)
    check("line format", make_line("a.citymesh.com", {"body": "<title>T</title>", "headers": {"Server": "nginx"}, "cert": "cc"}).startswith("a.citymesh.com|T|Nginx|server=nginx|"))
    check("sanitize pipe", "|" not in sanitize_field("a|b", 50))
    check("load prev", load_previous("/nonexistent/path") == {})

    if failures:
        print("host_drift selftest FAILED")
        for f in failures:
            print("  " + f)
        return 1
    print(f"host_drift selftest OK ({14 - len(failures)} checks)")
    return 0


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--alive", default="results/current_alive_hosts.txt")
    ap.add_argument("--previous", default="results/host_drift_previous.txt")
    ap.add_argument("--out-current", default="results/host_drift_current.txt")
    ap.add_argument("--out-changes", default="results/host_drift_changes.txt")
    ap.add_argument("--targets", default="targets.txt")
    ap.add_argument("--excluded", default="excluded.txt")
    ap.add_argument("--max-hosts", type=int, default=500)
    ap.add_argument("--concurrency", type=int, default=6)
    ap.add_argument("--rate-limit", type=float, default=8.0)
    ap.add_argument("--timeout", type=float, default=7.0)
    ap.add_argument("--no-cert", action="store_true")
    ap.add_argument("--selftest", action="store_true")
    args = ap.parse_args(argv)

    if args.selftest:
        return selftest()

    suffixes = load_suffixes(args.targets)
    excluded = load_excluded(args.excluded)
    targets: dict[str, str] = {}
    for entry in load_lines(args.alive):
        host = host_from_entry(entry)
        if not eligible_host(host, suffixes, excluded):
            continue
        url = entry.strip() if "://" in entry else f"https://{host}/"
        if host not in targets or (url.startswith("https://") and not targets[host].startswith("https://")):
            targets[host] = url
    ordered_hosts = sorted(targets)[: max(0, args.max_hosts)]
    if not ordered_hosts:
        print("host_drift: no in-scope live hosts to fingerprint", file=sys.stderr)
        return 1

    os.makedirs(os.path.dirname(args.out_current) or ".", exist_ok=True)
    headers = {
        "User-Agent": os.environ.get("INTIGRITI_UA", "Intigriti-VDP-SubdomainMonitor/1.0"),
        "X-Intigriti-Username": os.environ.get("INTIGRITI_H", ""),
        "Accept": "text/html,application/xhtml+xml,application/json;q=0.9,*/*;q=0.8",
    }
    limiter = RateLimiter(args.rate_limit)
    current: dict[str, str] = {}
    errors = 0

    def work(host: str) -> tuple[str, str | None, str]:
        res = fetch_host(
            targets[host], host, headers, args.timeout, limiter,
            include_cert=not args.no_cert,
        )
        if res.get("error"):
            return host, None, res["error"]
        return host, make_line(host, res), ""

    with ThreadPoolExecutor(max_workers=max(1, args.concurrency)) as pool:
        for host, line, err in pool.map(work, ordered_hosts):
            if err or line is None:
                errors += 1
                print(f"host_drift: {host} failed: {err or 'no fingerprint'}", file=sys.stderr)
                continue
            current[host] = line

    previous = load_previous(args.previous)
    seeded = not previous
    changes = []
    if not seeded:
        for host, line in sorted(current.items()):
            if host not in previous:
                continue
            new_fields = tuple(line.split("|")[1:6])
            change = diff_fingerprints(host, previous[host], new_fields)
            if change:
                changes.append(change)

    with open(args.out_current, "w", encoding="utf-8") as fh:
        fh.write("".join(current[h] + "\n" for h in sorted(current)))
    with open(args.out_changes, "w", encoding="utf-8") as fh:
        fh.write("".join(c + "\n" for c in sorted(changes)))

    print(
        f"host_drift: fingerprinted {len(current)}/{len(ordered_hosts)} host(s), "
        f"errors {errors}, "
        + ("seeded initial baseline (no drift alerts)" if seeded else f"{len(changes)} change(s)")
    )
    for c in sorted(changes)[:20]:
        print("host_drift: CHANGED " + c[:300])
    return 0


if __name__ == "__main__":
    sys.exit(main())
