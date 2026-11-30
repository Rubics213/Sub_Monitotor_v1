#!/usr/bin/env python3
"""OOB (out-of-band) probe runner — curated targets only.

Sends ONE request per entry in an operator-maintained targets file, substituting
a callback URL/domain into a payload template, then exits. It does not crawl,
does not enumerate parameters, and does not run on a schedule.

Why curated: OOB payloads (SSRF URLs, XXE entities, JNDI strings, SQLi DNS
exfil) are real attack strings. Auto-injecting them into every discovered
parameter is spraying and can get you banned. You decide the injection point,
the template and the volume.

Targets file format (see oob/targets.example.json):

  {
    "targets": [
      {
        "id": "pdf-import",
        "method": "POST",
        "url": "https://host.citymesh.com/api/import",
        "location": "json",          // query | header | body | json
        "field": "url",              // for json
        "name": "X-Forwarded-For",   // for header
        "content_type": "application/json",
        "template": "{{CALLBACK}}/ssrf"
      }
    ]
  }

Placeholders: {{CALLBACK}} -> http://<domain>/<id>, {{DOMAIN}} -> <domain>.

Safety
  * dry-run by default; --confirm is required to send anything
  * host must match a suffix in targets.txt
  * max 20 targets, >= 2s between requests
  * redirects not followed, response bodies are not stored
  * status codes only, so no target data lands in the repo

Usage
  oob_probe.py --targets oob/targets.json --callback abc.oast.pro          # dry run
  oob_probe.py --targets oob/targets.json --callback abc.oast.pro --confirm
  oob_probe.py --selftest
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

INTIGRITI_UA = "Intigriti-VDP-OOBProbe/1.0"
TARGETS_FILE = "targets.txt"
RESULTS = "oob/results.jsonl"
MAX_TARGETS = 20
MIN_DELAY = 2.0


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
    host = (urllib.parse.urlsplit(url).hostname or "").lower()
    return any(host == s or host.endswith("." + s) for s in suffixes)


def valid_callback(value: str) -> str:
    value = value.strip().rstrip(".")
    if "://" in value or "/" in value or " " in value:
        raise SystemExit("callback must be a bare domain, e.g. abc.oast.pro")
    if not value or "." not in value:
        raise SystemExit("callback looks invalid")
    return value


def substitute(template: str, domain: str, target_id: str) -> str:
    callback = f"http://{domain}/{target_id}"
    return template.replace("{{CALLBACK}}", callback).replace("{{DOMAIN}}", domain)


def build_request(entry: dict, domain: str) -> tuple[str, str, dict, bytes | None]:
    target_id = entry.get("id") or "probe"
    template = entry.get("template") or "{{CALLBACK}}"
    payload = substitute(template, domain, target_id)
    method = (entry.get("method") or "GET").upper()
    url = entry["url"]
    headers = {"User-Agent": INTIGRITI_UA}
    handle = os.environ.get("INTIGRITI_USERNAME", "").strip()
    if handle:
        headers["X-Intigriti-Username"] = handle
    headers.update(entry.get("headers") or {})
    body = None
    location = (entry.get("location") or "query").lower()

    if location == "query":
        parts = urllib.parse.urlsplit(url)
        pairs = urllib.parse.parse_qsl(parts.query, keep_blank_values=True)
        name = entry.get("name") or "url"
        pairs = [(k, v) for k, v in pairs if k != name] + [(name, payload)]
        url = urllib.parse.urlunsplit(
            (parts.scheme, parts.netloc, parts.path, urllib.parse.urlencode(pairs), "")
        )
    elif location == "header":
        name = entry.get("name")
        if not name:
            raise SystemExit(f"{target_id}: header location needs 'name'")
        headers[name] = payload
    elif location == "json":
        field = entry.get("field")
        if not field:
            raise SystemExit(f"{target_id}: json location needs 'field'")
        body = json.dumps({field: payload}).encode()
        headers.setdefault("Content-Type", "application/json")
    elif location == "body":
        raw = entry.get("body") or "{{CALLBACK}}"
        body = substitute(raw, domain, target_id).encode()
        headers.setdefault("Content-Type", entry.get("content_type") or "text/plain")
    else:
        raise SystemExit(f"{target_id}: unknown location '{location}'")

    return method, url, headers, body


def fetch(method: str, url: str, headers: dict, body: bytes | None, timeout: float = 20.0):
    req = urllib.request.Request(url, data=body, headers=headers, method=method)

    class NoRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, *args, **kwargs):  # noqa: D401
            return None

    opener = urllib.request.build_opener(NoRedirect)
    try:
        with opener.open(req, timeout=timeout) as resp:
            resp.read(4096)  # drain a little, store nothing
            return resp.status, ""
    except urllib.error.HTTPError as exc:
        try:
            exc.read(4096)
        except Exception:
            pass
        return exc.code, ""
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        return 0, str(exc)


def selftest() -> int:
    d = "abc123.oast.pro"
    assert substitute("{{CALLBACK}}/x", d, "t1") == f"http://{d}/t1/x"
    assert substitute("{{DOMAIN}}", d, "t1") == d
    m, u, h, b = build_request({"id": "t", "url": "https://x/y?a=1",
                                "location": "query", "name": "q",
                                "template": "{{CALLBACK}}"}, d)
    assert m == "GET" and "q=http%3A%2F%2Fabc123.oast.pro%2Ft" in u, u
    m, u, h, b = build_request({"id": "t", "url": "https://x/y",
                                "location": "json", "field": "url",
                                "template": "{{CALLBACK}}"}, d)
    assert json.loads(b)["url"] == f"http://{d}/t"
    assert valid_callback("abc.oast.pro") == "abc.oast.pro"
    log("selftest OK")
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--targets", default="oob/targets.json")
    ap.add_argument("--callback", required=False)
    ap.add_argument("--confirm", action="store_true")
    ap.add_argument("--delay", type=float, default=3.0)
    ap.add_argument("--selftest", action="store_true")
    args = ap.parse_args()

    if args.selftest:
        return selftest()
    if not args.callback:
        raise SystemExit("--callback <domain> is required (or use --selftest)")
    domain = valid_callback(args.callback)

    with open(args.targets, encoding="utf-8") as fh:
        targets = json.load(fh).get("targets", [])
    suffixes = load_suffixes(TARGETS_FILE) if os.path.exists(TARGETS_FILE) else []
    targets = [t for t in targets if in_scope(t.get("url", ""), suffixes)][:MAX_TARGETS]
    if not targets:
        raise SystemExit("no in-scope targets to probe")

    delay = max(args.delay, MIN_DELAY)
    log(f"{len(targets)} target(s), callback={domain}, "
        f"{'SENDING' if args.confirm else 'DRY RUN (pass --confirm to send)'}")

    os.makedirs("oob", exist_ok=True)
    rows = []
    for i, entry in enumerate(targets):
        if i and args.confirm:
            time.sleep(delay)
        method, url, headers, body = build_request(entry, domain)
        log(f"  {entry.get('id','?')}: {method} {url}")
        if not args.confirm:
            continue
        status, err = fetch(method, url, headers, body)
        log(f"    -> {status} {err}".rstrip())
        rows.append({"id": entry.get("id"), "method": method, "url": url,
                     "status": status, "error": err})

    if args.confirm:
        with open(RESULTS, "w", encoding="utf-8") as fh:
            for row in rows:
                fh.write(json.dumps(row) + "\n")
        log(f"wrote {RESULTS}; wait for callbacks, then inspect oob/interactions.json")
    return 0


if __name__ == "__main__":
    sys.exit(main())
