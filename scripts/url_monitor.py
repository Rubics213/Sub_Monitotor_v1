#!/usr/bin/env python3
"""Citymesh generic endpoint monitor (JSON schema / status drift).

Supersedes the single-endpoint tenant monitor. Watches every URL listed in
monitor/endpoints.json and reports:

  * HTTP status / content-type / JSON-validity changes
  * top-level key added/removed (tenants, entities, ...)
  * nested field-path added/removed and type changes
  * body-hash change for non-JSON responses (JSON is order-insensitive, so
    hashes are stored but not alerted on)

Only key paths, types and a sha256 are persisted. Response values are never
written to the repo.

Usage
  url_monitor.py                 poll all enabled endpoints, write state/diff
  url_monitor.py --heartbeat     poll once, print one summary line, write nothing
  url_monitor.py --selftest      offline logic check

Exit codes
  0  ran (see monitor/diff.txt for changes)
  1  one or more endpoints failed to fetch/parse
  2  selftest failure
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone

ENDPOINTS_FILE = "monitor/endpoints.json"
STATE_FILE = "monitor/state.json"
DIFF_FILE = "monitor/diff.txt"
HISTORY_FILE = "monitor/history.jsonl"

INTIGRITI_UA = "Intigriti-VDP-EndpointMonitor/1.0"
MAX_ENDPOINTS = 25
MAX_BODY = 5 * 1024 * 1024
SLEEP_BETWEEN = 2.0  # seconds; program cap is 20 rps, this is far below


def log(msg: str) -> None:
    print(msg, flush=True)


def value_type(value) -> str:
    if isinstance(value, bool):
        return "bool"
    if isinstance(value, dict):
        return "object"
    if isinstance(value, list):
        return "array"
    if isinstance(value, (int, float)):
        return "number"
    if value is None:
        return "null"
    return "string"


def schema_paths(obj, prefix: str = "") -> dict[str, str]:
    """Flatten JSON into {field.path: type}; array items sampled (max 3)."""
    out: dict[str, str] = {}
    if isinstance(obj, dict):
        for key, val in obj.items():
            path = f"{prefix}.{key}" if prefix else key
            out[path] = value_type(val)
            out.update(schema_paths(val, path))
    elif isinstance(obj, list):
        label = f"{prefix}[]" if prefix else "[]"
        out[label] = "array"
        for item in obj[:3]:
            out.update(schema_paths(item, label))
    return out


def observe(status: int, content_type: str, body: bytes) -> dict:
    obs: dict = {
        "http": status,
        "content_type": (content_type or "").split(";")[0].strip().lower(),
        "size": len(body),
        "sha256": hashlib.sha256(body).hexdigest(),
        "json": False,
        "top_keys": [],
        "paths": {},
    }
    try:
        payload = json.loads(body)
    except (json.JSONDecodeError, UnicodeDecodeError):
        return obs
    obs["json"] = True
    # JSON is stored schema-only: values (and therefore size/hash) drift
    # constantly without any schema change, and would cause commit churn.
    obs["size"] = 0
    obs["sha256"] = ""
    if isinstance(payload, dict):
        obs["top_keys"] = sorted(payload)
    elif isinstance(payload, list):
        obs["top_keys"] = [f"[{len(payload)} items]"]
    else:
        obs["top_keys"] = [f"[{value_type(payload)}]"]
    obs["paths"] = dict(sorted(schema_paths(payload).items()))
    return obs


def fetch(url: str, timeout: float = 20.0) -> tuple[int, str, bytes]:
    req = urllib.request.Request(url, method="GET")
    req.add_header("User-Agent", INTIGRITI_UA)
    handle = os.environ.get("INTIGRITI_USERNAME", "").strip()
    if handle:
        req.add_header("X-Intigriti-Username", handle)
    req.add_header("Accept", "application/json, text/plain;q=0.9, */*;q=0.8")

    class NoRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, *args, **kwargs):  # noqa: D401
            return None

    opener = urllib.request.build_opener(NoRedirect)
    try:
        with opener.open(req, timeout=timeout) as resp:
            return resp.status, resp.headers.get("Content-Type", ""), resp.read(MAX_BODY)
    except urllib.error.HTTPError as exc:
        return exc.code, exc.headers.get("Content-Type", "") if exc.headers else "", exc.read(MAX_BODY) or b""


def load_endpoints(path: str) -> list[dict]:
    with open(path, encoding="utf-8") as fh:
        data = json.load(fh)
    eps = data.get("endpoints", data) if isinstance(data, dict) else data
    out = []
    for ep in eps:
        if not isinstance(ep, dict) or not ep.get("url"):
            continue
        if ep.get("enabled", True) is False:
            continue
        ep.setdefault("id", urllib.parse.urlsplit(ep["url"]).netloc)
        out.append(ep)
    if not out:
        raise SystemExit(f"no enabled endpoints in {path}")
    return out[:MAX_ENDPOINTS]


def load_state(path: str, endpoints: list[dict]) -> dict:
    if not os.path.exists(path):
        return {}
    with open(path, encoding="utf-8") as fh:
        state = json.load(fh)
    if "endpoints" in state:
        return state["endpoints"]
    # Migrate the legacy tenant-monitor shape: {"schema": {tenant: {paths}}}
    if "schema" in state and endpoints:
        legacy = state["schema"]
        paths: dict[str, str] = {}
        for tenant, info in legacy.items():
            for path, typ in (info.get("paths") or {}).items():
                paths[f"{tenant}.{path}"] = typ
        ep = endpoints[0]
        return {
            ep["id"]: {
                "url": ep["url"],
                "observation": {
                    "http": 200,
                    "content_type": "application/json",
                    "size": 0,
                    "sha256": "",
                    "json": True,
                    "top_keys": sorted(legacy),
                    "paths": dict(sorted(paths.items())),
                },
            }
        }
    return {}


def diff_endpoint(ep_id: str, old: dict, new: dict) -> list[str]:
    if not old:
        return []  # first observation seeds the baseline silently
    changes: list[str] = []
    o_http, n_http = old.get("http"), new.get("http")
    if o_http != n_http:
        changes.append(f"! {ep_id}: HTTP {o_http} -> {n_http}")
    if old.get("json") != new.get("json"):
        changes.append(f"! {ep_id}: JSON valid -> {new.get('json')}")
    o_ct, n_ct = old.get("content_type"), new.get("content_type")
    if o_ct != n_ct:
        changes.append(f"~ {ep_id}: content-type {o_ct or '-'} -> {n_ct or '-'}")

    o_keys, n_keys = set(old.get("top_keys", [])), set(new.get("top_keys", []))
    for key in sorted(n_keys - o_keys):
        changes.append(f"+ {ep_id}: key `{key}`")
    for key in sorted(o_keys - n_keys):
        changes.append(f"- {ep_id}: key `{key}`")

    o_p, n_p = old.get("paths", {}), new.get("paths", {})
    for path in sorted(set(n_p) - set(o_p)):
        changes.append(f"+ {ep_id}: field `{path}` ({n_p[path]})")
    for path in sorted(set(o_p) - set(n_p)):
        changes.append(f"- {ep_id}: field `{path}` ({o_p[path]})")
    for path in sorted(set(o_p) & set(n_p)):
        if o_p[path] != n_p[path]:
            changes.append(f"~ {ep_id}: field `{path}` {o_p[path]} -> {n_p[path]}")

    if not new.get("json") and old.get("sha256") and old["sha256"] != new.get("sha256"):
        changes.append(f"~ {ep_id}: body hash changed (non-JSON)")
    return changes


def selftest() -> int:
    obs = observe(200, "application/json", b'{"aalst":{"feeds":[{"signal":"x","ok":true}]}}')
    assert obs["json"] and obs["top_keys"] == ["aalst"], obs
    assert obs["paths"]["aalst.feeds[]"] == "array"
    assert obs["paths"]["aalst.feeds[].ok"] == "bool"
    assert diff_endpoint("t", obs, obs) == []
    newer = observe(200, "application/json", b'{"aalst":{"feeds":[{"signal":"x","ok":true,"extra":1}]}}')
    assert any("extra" in c for c in diff_endpoint("t", obs, newer))
    down = observe(502, "text/html", b"bad gateway")
    assert any("HTTP 200 -> 502" in c for c in diff_endpoint("t", obs, down))
    legacy = {"schema": {"aalst": {"paths": {"feeds": "array"}}}}
    migrated = load_state_from_dict(legacy, [{"id": "x", "url": "https://x/y"}])
    assert migrated["x"]["observation"]["paths"] == {"aalst.feeds": "array"}, migrated
    log("selftest OK")
    return 0


def load_state_from_dict(state: dict, endpoints: list[dict]) -> dict:
    """Same migration logic as load_state(), factored for the selftest."""
    if "endpoints" in state:
        return state["endpoints"]
    if "schema" in state and endpoints:
        legacy = state["schema"]
        paths = {}
        for tenant, info in legacy.items():
            for path, typ in (info.get("paths") or {}).items():
                paths[f"{tenant}.{path}"] = typ
        ep = endpoints[0]
        return {ep["id"]: {"url": ep["url"], "observation": {
            "http": 200, "content_type": "application/json", "size": 0, "sha256": "",
            "json": True, "top_keys": sorted(legacy),
            "paths": dict(sorted(paths.items()))}}}
    return {}


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--endpoints", default=ENDPOINTS_FILE)
    ap.add_argument("--heartbeat", action="store_true")
    ap.add_argument("--selftest", action="store_true")
    args = ap.parse_args()

    if args.selftest:
        return selftest()

    endpoints = load_endpoints(args.endpoints)
    old_state = load_state(STATE_FILE, endpoints)

    new_state: dict[str, dict] = {}
    all_changes: list[str] = []
    failures = 0
    summary: list[str] = []
    now = datetime.now(timezone.utc).isoformat(timespec="seconds")

    for i, ep in enumerate(endpoints):
        if i:
            time.sleep(SLEEP_BETWEEN)
        ep_id, url = ep["id"], ep["url"]
        status, ctype, body = fetch(url)
        ok = 200 <= status < 300
        obs = observe(status, ctype, body)
        new_state[ep_id] = {"url": url, "observation": obs}

        if not ok:
            failures += 1
            log(f"::error::{ep_id} returned HTTP {status}")
        changes = diff_endpoint(ep_id, (old_state.get(ep_id) or {}).get("observation", {}), obs)
        all_changes.extend(changes)

        if obs["json"]:
            summary.append(f"{ep_id}: HTTP {status}, {len(obs['top_keys'])} keys, "
                           f"{len(obs['paths'])} paths"
                           f"{', changed' if changes else ', unchanged'}")
        else:
            summary.append(f"{ep_id}: HTTP {status}, non-JSON"
                           f"{', changed' if changes else ', unchanged'}")

    if args.heartbeat:
        print(f"endpoint heartbeat | {len(endpoints)} endpoint(s) | "
              f"{'; '.join(summary)} | {now}")
        return 1 if failures else 0

    prev_updated = None
    if os.path.exists(STATE_FILE):
        try:
            with open(STATE_FILE, encoding="utf-8") as fh:
                prev_updated = json.load(fh).get("updated")
        except (json.JSONDecodeError, OSError):
            prev_updated = None
    state_updated = now if (all_changes or not prev_updated) else prev_updated

    with open(STATE_FILE, "w", encoding="utf-8") as fh:
        json.dump({"updated": state_updated, "endpoints": new_state}, fh, indent=2, sort_keys=True)
        fh.write("\n")

    with open(DIFF_FILE, "w", encoding="utf-8") as fh:
        fh.write("\n".join(all_changes) + ("\n" if all_changes else ""))

    if all_changes:
        with open(HISTORY_FILE, "a", encoding="utf-8") as fh:
            fh.write(json.dumps({"at": now, "changes": all_changes}) + "\n")
        log(f"{len(all_changes)} change(s):")
        for line in all_changes:
            log(f"  {line}")
    else:
        log("no endpoint change")

    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
