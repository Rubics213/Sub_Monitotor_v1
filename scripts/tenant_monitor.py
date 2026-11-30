#!/usr/bin/env python3
"""Citymesh tenant/schema monitor for the ffai-summary API.

Watches `https://ffai-summary.citymesh.com/summary?tenants=<ids>` for changes to
the set of *active tenants* and the *field paths* they expose.

Design constraints (deliberate):
* Exactly ONE batched GET per run, all tenant ids in a single `tenants=` list.
  Nothing is enumerated, guessed or brute-forced; candidate ids come from the
  operator-maintained monitor/tenants.txt.
* Only key paths + value types are persisted. Response bodies are never stored,
  so no device/crowd data ends up in the repo.
* Program headers (Intigriti UA + X-Intigriti-Username) are sent on the request,
  redirects are not followed, and the request has a hard timeout.

State
  monitor/tenants.txt   candidate tenant ids, one per line (operator-edited)
  monitor/state.json    last observed schema: {tenant: {"paths": [...], ...}}
  monitor/history.jsonl append-only change log
  monitor/diff.txt      human-readable changes from THIS run (empty = no change)

Exit codes
  0  ran, no change (or changed; see monitor/diff.txt)
  1  request/parse error — reported, state left untouched
  2  selftest failure
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone

ENDPOINT = "https://ffai-summary.citymesh.com/summary"
ALLOWED_HOST = "ffai-summary.citymesh.com"
INTIGRITI_UA = "Intigriti-VDP-TenantMonitor/1.0"
MAX_BODY = 5 * 1024 * 1024  # refuse anything pathological


def log(msg: str) -> None:
    print(msg, flush=True)


def load_tenants(path: str) -> list[str]:
    ids: list[str] = []
    with open(path, encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if line and not line.startswith("#") and line not in ids:
                ids.append(line)
    if not ids:
        raise SystemExit(f"no tenant ids in {path}")
    return ids


def fetch(tenant_ids: list[str], timeout: float = 20.0) -> tuple[int, bytes]:
    query = ",".join(tenant_ids)
    url = f"{ENDPOINT}?tenants={urllib.parse.quote(query, safe=',')}"
    req = urllib.request.Request(url, method="GET")
    req.add_header("User-Agent", INTIGRITI_UA)
    handle = os.environ.get("INTIGRITI_USERNAME", "").strip()
    if handle:
        req.add_header("X-Intigriti-Username", handle)
    req.add_header("Accept", "application/json")

    class NoRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, *args, **kwargs):  # noqa: D401
            return None

    opener = urllib.request.build_opener(NoRedirect)
    try:
        with opener.open(req, timeout=timeout) as resp:
            body = resp.read(MAX_BODY)
            return resp.status, body
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read(MAX_BODY) or b""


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
    """Flatten JSON into {field.path: type}. Array items are sampled (max 3)."""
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


def observe(payload) -> dict[str, dict]:
    if not isinstance(payload, dict):
        raise ValueError(f"unexpected top-level type: {type(payload).__name__}")
    observed = {}
    for tenant, data in payload.items():
        observed[tenant] = {
            "type": value_type(data),
            "paths": dict(sorted(schema_paths(data).items())),
        }
    return observed


def diff_state(old: dict, new: dict) -> list[str]:
    changes: list[str] = []
    old_t, new_t = set(old), set(new)
    for tenant in sorted(new_t - old_t):
        changes.append(f"+ tenant `{tenant}` became active")
    for tenant in sorted(old_t - new_t):
        changes.append(f"- tenant `{tenant}` no longer returned")
    for tenant in sorted(old_t & new_t):
        old_p = old[tenant].get("paths", {})
        new_p = new[tenant].get("paths", {})
        for path in sorted(set(new_p) - set(old_p)):
            changes.append(f"+ {tenant}: field `{path}` ({new_p[path]})")
        for path in sorted(set(old_p) - set(new_p)):
            changes.append(f"- {tenant}: field `{path}` ({old_p[path]})")
        for path in sorted(set(old_p) & set(new_p)):
            if old_p[path] != new_p[path]:
                changes.append(f"~ {tenant}: field `{path}` type {old_p[path]} -> {new_p[path]}")
    return changes


def selftest() -> int:
    sample = {"aalst": {"feeds": [{"id": 1, "signal": "x", "ok": True}]}}
    observed = observe(sample)
    assert observed["aalst"]["paths"]["feeds[]"] == "array", observed
    assert observed["aalst"]["paths"]["feeds[].signal"] == "string"
    assert observed["aalst"]["paths"]["feeds[].ok"] == "bool"
    assert diff_state(observed, observed) == []
    newer = observe({"aalst": {"feeds": [{**sample["aalst"]["feeds"][0], "extra": 1}]}})
    assert any("extra" in c for c in diff_state(observed, newer)), diff_state(observed, newer)
    log("selftest OK")
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--monitor-dir", default="monitor")
    ap.add_argument("--selftest", action="store_true")
    ap.add_argument(
        "--heartbeat",
        action="store_true",
        help="poll once, print a one-line status summary, write no state",
    )
    args = ap.parse_args()

    if args.selftest:
        return selftest()

    d = args.monitor_dir
    tenants_file = os.path.join(d, "tenants.txt")
    state_file = os.path.join(d, "state.json")
    diff_file = os.path.join(d, "diff.txt")
    history_file = os.path.join(d, "history.jsonl")

    tenant_ids = load_tenants(tenants_file)
    log(f"polling {ALLOWED_HOST} for tenants: {','.join(tenant_ids)}")

    status, body = fetch(tenant_ids)
    log(f"HTTP {status}, {len(body)} bytes")
    if status != 200:
        if args.heartbeat:
            print(f"{ALLOWED_HOST} heartbeat | ERROR: HTTP {status}")
        log(f"::error::{ALLOWED_HOST} returned HTTP {status}")
        return 1
    try:
        payload = json.loads(body)
    except json.JSONDecodeError as exc:
        if args.heartbeat:
            print(f"{ALLOWED_HOST} heartbeat | ERROR: non-JSON response")
        log(f"::error::response is not JSON: {exc}")
        return 1

    observed = observe(payload)
    old = {}
    first_run = not os.path.exists(state_file)
    if not first_run:
        with open(state_file, encoding="utf-8") as fh:
            old = json.load(fh).get("schema", {})

    # First run only seeds the baseline; it must not report the entire schema
    # as "new" (same pattern as the subdomain monitor's previous.txt seeding).
    changes = [] if first_run else diff_state(old, observed)
    now = datetime.now(timezone.utc).isoformat(timespec="seconds")

    if args.heartbeat:
        # Read-only: no state/diff/history writes. One line, safe for Discord.
        n_fields = sum(len(v.get("paths", {})) for v in observed.values())
        names = ",".join(sorted(observed)) or "none"
        if first_run:
            baseline = "none (first run)"
        elif changes:
            baseline = f"changed ({len(changes)})"
        else:
            baseline = "unchanged"
        print(
            f"{ALLOWED_HOST} heartbeat | HTTP {status} | "
            f"tenants: {names} ({len(observed)}) | fields: {n_fields} | "
            f"baseline: {baseline} | {now}"
        )
        return 0

    os.makedirs(d, exist_ok=True)

    # Only key paths + types are written — never response values.
    with open(state_file, "w", encoding="utf-8") as fh:
        json.dump({"updated": now, "endpoint": ENDPOINT,
                   "tenants": tenant_ids, "schema": observed},
                  fh, indent=2, sort_keys=True)
        fh.write("\n")

    with open(diff_file, "w", encoding="utf-8") as fh:
        fh.write("\n".join(changes) + ("\n" if changes else ""))

    if changes:
        with open(history_file, "a", encoding="utf-8") as fh:
            fh.write(json.dumps({"at": now, "changes": changes}) + "\n")
        log(f"{len(changes)} change(s):")
        for line in changes:
            log(f"  {line}")
    else:
        log("no schema/tenant change")

    return 0


if __name__ == "__main__":
    sys.exit(main())
