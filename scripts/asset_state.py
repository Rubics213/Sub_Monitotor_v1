#!/usr/bin/env python3
"""Maintain the central asset state / lifecycle file for the Citymesh monitor.

The existing per-stage baselines remain the source of truth for "alert once"
new-finding dedupe. This script adds a central, human-readable lifecycle record
for hosts across runs:

  monitor/asset_state.json
    hosts.<hostname> = {
      first_seen, last_seen, last_live, status, live, missing_runs, runs_seen
    }

Statuses: live (in current alive list), not_live (seen in current subdomain
list but httpx did not find it alive), missing (absent < stale_after runs),
stale (absent >= stale_after runs). A later reappearance is tracked as revived.

Outputs ``results/state_summary.json`` with counts and transition lists (capped)
for the job summary / digests.
"""
from __future__ import annotations

import argparse
import json
import os
import sys
from datetime import datetime, timezone
from pathlib import Path

from passive_discovery import (
    eligible_host,
    host_from_entry,
    load_excluded,
    load_lines,
    load_suffixes,
)

DEFAULT_STATE = "monitor/asset_state.json"
DEFAULT_SUMMARY = "results/state_summary.json"


def now_utc() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def load_state(path: str) -> dict:
    if not os.path.exists(path):
        return {"version": 1, "hosts": {}}
    try:
        with open(path, encoding="utf-8") as fh:
            state = json.load(fh)
    except (OSError, ValueError) as exc:
        raise ValueError(f"cannot read state file {path}: {exc}") from exc
    if not isinstance(state, dict):
        raise ValueError("state file root must be a JSON object")
    hosts = state.get("hosts")
    if not isinstance(hosts, dict):
        raise ValueError("state file 'hosts' must be a JSON object")
    return state


def update_state(
    state: dict,
    seen_hosts: set[str],
    live_hosts: set[str],
    now: str,
    run_id: str,
    stale_after: int,
) -> tuple[dict, dict]:
    hosts = state.setdefault("hosts", {})
    new_hosts: list[str] = []
    newly_live: list[str] = []
    revived_hosts: list[str] = []
    newly_stale: list[str] = []

    for host in sorted(seen_hosts):
        entry = hosts.get(host)
        is_live = host in live_hosts
        if not isinstance(entry, dict):
            entry = {
                "first_seen": now,
                "last_seen": now,
                "last_live": now if is_live else None,
                "status": "live" if is_live else "not_live",
                "live": is_live,
                "missing_runs": 0,
                "runs_seen": 1,
            }
            hosts[host] = entry
            new_hosts.append(host)
            if is_live:
                newly_live.append(host)
            continue

        was_stale = entry.get("status") == "stale"
        was_live = bool(entry.get("live"))
        if was_stale:
            revived_hosts.append(host)
        if is_live and not was_live:
            newly_live.append(host)
        entry["last_seen"] = now
        entry["status"] = "live" if is_live else "not_live"
        entry["live"] = is_live
        entry["missing_runs"] = 0
        entry["runs_seen"] = int(entry.get("runs_seen", 0)) + 1
        if is_live:
            entry["last_live"] = now

    for host, entry in list(hosts.items()):
        if host in seen_hosts or not isinstance(entry, dict):
            continue
        old_status = entry.get("status")
        missing = int(entry.get("missing_runs", 0)) + 1
        entry["missing_runs"] = missing
        entry["live"] = False
        if missing >= stale_after:
            entry["status"] = "stale"
            if old_status != "stale":
                newly_stale.append(host)
        else:
            entry["status"] = "missing"

    state["version"] = 1
    state["updated_at"] = now
    state["last_run_id"] = str(run_id)
    state["stale_after_runs"] = stale_after

    def capped(lst: list[str], n: int = 50) -> list[str]:
        return sorted(lst)[:n]

    active = sum(1 for e in hosts.values() if isinstance(e, dict) and e.get("status") == "live")
    stale = sum(1 for e in hosts.values() if isinstance(e, dict) and e.get("status") == "stale")
    summary = {
        "updated_at": now,
        "run_id": str(run_id),
        "tracked_hosts": len(hosts),
        "live_hosts": active,
        "stale_hosts": stale,
        "new_hosts": len(new_hosts),
        "newly_live": len(newly_live),
        "revived_hosts": len(revived_hosts),
        "newly_stale": len(newly_stale),
        "new_hosts_list": capped(new_hosts),
        "newly_live_list": capped(newly_live),
        "revived_hosts_list": capped(revived_hosts),
        "newly_stale_list": capped(newly_stale),
    }
    return state, summary


def write_json_atomic(path: str, obj: dict) -> None:
    os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(obj, fh, indent=2, sort_keys=True)
        fh.write("\n")
    os.replace(tmp, path)


def selftest() -> int:
    failures = []

    def check(name, cond, detail=""):
        if not cond:
            failures.append(f"{name}: {detail}")

    st = {"version": 1, "hosts": {}}
    now1 = "2026-12-29T00:00:00Z"
    st, s1 = update_state(st, {"a.citymesh.com", "b.citymesh.com"}, {"a.citymesh.com"}, now1, "1", 3)
    check("initial new", s1["new_hosts"] == 2 and s1["newly_live"] == 1, s1)
    check("initial live count", s1["live_hosts"] == 1 and s1["tracked_hosts"] == 2, s1)
    check("initial status", st["hosts"]["a.citymesh.com"]["status"] == "live" and st["hosts"]["b.citymesh.com"]["status"] == "not_live", st)

    # b disappears: missing, not stale yet
    st, s2 = update_state(st, {"a.citymesh.com"}, {"a.citymesh.com"}, "2026-12-29T06:00:00Z", "2", 3)
    check("missing 1", s2["newly_stale"] == 0 and st["hosts"]["b.citymesh.com"]["status"] == "missing", s2)
    # b disappears runs 2 and 3 -> stale at threshold 3
    st, s3 = update_state(st, {"a.citymesh.com"}, {"a.citymesh.com"}, "2026-12-29T12:00:00Z", "3", 3)
    check("missing 2", s3["newly_stale"] == 0, s3)
    st, s4 = update_state(st, {"a.citymesh.com"}, {"a.citymesh.com"}, "2026-12-29T18:00:00Z", "4", 3)
    check("stale at threshold", s4["newly_stale"] == 1 and st["hosts"]["b.citymesh.com"]["status"] == "stale", s4)
    # b comes back -> revived, not new
    st, s5 = update_state(st, {"a.citymesh.com", "b.citymesh.com"}, {"a.citymesh.com", "b.citymesh.com"}, "2026-12-30T00:00:00Z", "5", 3)
    check("revived", s5["revived_hosts"] == 1 and s5["new_hosts"] == 0 and s5["newly_live"] == 1, s5)
    check("first_seen preserved", st["hosts"]["b.citymesh.com"]["first_seen"] == now1, st["hosts"]["b.citymesh.com"])
    check("runs_seen", st["hosts"]["b.citymesh.com"]["runs_seen"] == 2, st["hosts"]["b.citymesh.com"])

    if failures:
        print("asset_state selftest FAILED")
        for f in failures:
            print("  " + f)
        return 1
    print(f"asset_state selftest OK ({9 - len(failures)} checks)")
    return 0


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--state", default=DEFAULT_STATE)
    ap.add_argument("--summary", default=DEFAULT_SUMMARY)
    ap.add_argument("--subdomains", default="results/current.txt")
    ap.add_argument("--alive", default="results/current_alive_hosts.txt")
    ap.add_argument("--targets", default="targets.txt")
    ap.add_argument("--excluded", default="excluded.txt")
    ap.add_argument("--run-id", default=os.environ.get("GITHUB_RUN_ID", "manual"))
    ap.add_argument("--stale-after", type=int, default=4)
    ap.add_argument("--now", default="")
    ap.add_argument("--selftest", action="store_true")
    args = ap.parse_args(argv)

    if args.selftest:
        return selftest()

    suffixes = load_suffixes(args.targets)
    excluded = load_excluded(args.excluded)
    sub_entries = load_lines(args.subdomains)
    alive_entries = load_lines(args.alive)
    if not sub_entries and not alive_entries:
        print("asset_state: no current subdomains or alive hosts available; refusing to mark everything stale", file=sys.stderr)
        return 1

    def norm(entries: list[str]) -> set[str]:
        out = set()
        for e in entries:
            h = host_from_entry(e)
            if suffixes and not eligible_host(h, suffixes, excluded):
                continue
            if h:
                out.add(h)
        return out

    seen_hosts = norm(sub_entries) | norm(alive_entries)
    live_hosts = norm(alive_entries)
    if not seen_hosts:
        print("asset_state: no in-scope hosts after filtering; refusing to update state", file=sys.stderr)
        return 1

    try:
        state = load_state(args.state)
    except ValueError as exc:
        print(f"asset_state: {exc}", file=sys.stderr)
        return 1

    now = args.now or now_utc()
    state, summary = update_state(state, seen_hosts, live_hosts, now, args.run_id, max(1, args.stale_after))
    write_json_atomic(args.state, state)
    write_json_atomic(args.summary, summary)
    print(
        f"asset_state: tracked={summary['tracked_hosts']} live={summary['live_hosts']} "
        f"stale={summary['stale_hosts']} new={summary['new_hosts']} "
        f"newly_live={summary['newly_live']} revived={summary['revived_hosts']} "
        f"newly_stale={summary['newly_stale']}"
    )
    if summary["newly_stale_list"]:
        print("asset_state: newly stale: " + ", ".join(summary["newly_stale_list"]))
    if summary["revived_hosts_list"]:
        print("asset_state: revived: " + ", ".join(summary["revived_hosts_list"]))
    return 0


if __name__ == "__main__":
    sys.exit(main())
