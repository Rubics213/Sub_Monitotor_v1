#!/usr/bin/env python3
"""Heartbeat check for the Citymesh monitor workflow.

Queries the GitHub Actions API for recent runs of the monitor workflow and
alerts when no successful run has completed within the threshold (the monitor
is scheduled every 6 hours, so 9 hours tolerates normal runner lag).

Exit codes
  0  healthy
  2  alert (message printed to stdout)
  1  API/configuration error (message printed to stderr)
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import urllib.error
import urllib.request
from datetime import datetime, timezone

DEFAULT_MAX_AGE_HOURS = 9.0


def parse_time(value: str | None) -> datetime | None:
    if not value:
        return None
    value = value.strip()
    if value.endswith("Z"):
        value = value[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(value)
    except ValueError:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def evaluate_runs(runs: list[dict], now: datetime, max_age_hours: float) -> tuple[bool, str]:
    """Return (healthy, message) for a list of GitHub workflow run objects."""
    completed = [r for r in runs if r.get("status") == "completed"]
    successes = [r for r in completed if r.get("conclusion") == "success"]
    if not completed:
        return False, "No completed monitor runs found in the recent run history."
    if not successes:
        latest = completed[0]
        return False, (
            "No successful monitor runs found. Latest run "
            f"#{latest.get('run_number', '?')} concluded '{latest.get('conclusion', 'unknown')}'."
        )

    latest_success = max(
        successes,
        key=lambda r: parse_time(r.get("updated_at") or r.get("created_at")) or datetime.min.replace(tzinfo=timezone.utc),
    )
    ts = parse_time(latest_success.get("updated_at") or latest_success.get("created_at"))
    if ts is None:
        return False, "Latest successful run has no usable timestamp."
    age_hours = (now - ts).total_seconds() / 3600.0
    if age_hours > max_age_hours:
        return False, (
            f"No successful monitor run for {age_hours:.1f}h "
            f"(threshold {max_age_hours:g}h). Latest success: run "
            f"#{latest_success.get('run_number', '?')} at {ts.isoformat()}."
        )

    latest = completed[0]
    conclusion = latest.get("conclusion", "unknown")
    if conclusion != "success":
        # Recent success exists, so the dead-man's-switch is still green. The
        # failed run's own failure-notification step handles the immediate alert.
        return True, (
            f"Monitor heartbeat healthy: last success {age_hours:.1f}h ago "
            f"(latest completed run #{latest.get('run_number', '?')} was {conclusion})."
        )
    return True, (
        f"Monitor heartbeat healthy: last success {age_hours:.1f}h ago "
        f"(run #{latest_success.get('run_number', '?')})."
    )


def fetch_runs(repo: str, workflow: str, token: str, api_url: str, per_page: int = 30) -> list[dict]:
    base = api_url.rstrip("/")
    url = f"{base}/repos/{repo}/actions/workflows/{workflow}/runs?per_page={per_page}"
    req = urllib.request.Request(url)
    req.add_header("Authorization", f"Bearer {token}")
    req.add_header("Accept", "application/vnd.github+json")
    req.add_header("X-GitHub-Api-Version", "2022-11-28")
    req.add_header("User-Agent", "Citymesh-Monitor-Health/1.0")
    with urllib.request.urlopen(req, timeout=30) as resp:
        data = json.loads(resp.read().decode("utf-8", "ignore"))
    runs = data.get("workflow_runs", [])
    if not isinstance(runs, list):
        raise ValueError("unexpected API response: workflow_runs is not a list")
    return runs


def selftest() -> int:
    now = datetime(2026, 12, 29, 12, 0, tzinfo=timezone.utc)
    cases = [
        (
            "healthy",
            [{"status": "completed", "conclusion": "success", "run_number": 1,
              "updated_at": "2026-12-29T10:00:00Z"}],
            True, 9.0,
        ),
        (
            "stale",
            [{"status": "completed", "conclusion": "success", "run_number": 2,
              "updated_at": "2026-12-28T20:00:00Z"}],
            False, 9.0,
        ),
        (
            "no runs",
            [],
            False, 9.0,
        ),
        (
            "no successes",
            [{"status": "completed", "conclusion": "failure", "run_number": 3,
              "updated_at": "2026-12-29T11:00:00Z"}],
            False, 9.0,
        ),
        (
            "recent failed run but recent success still inside threshold",
            [
                {"status": "completed", "conclusion": "failure", "run_number": 5,
                 "updated_at": "2026-12-29T11:30:00Z"},
                {"status": "completed", "conclusion": "success", "run_number": 4,
                 "updated_at": "2026-12-29T10:00:00Z"},
            ],
            True, 9.0,
        ),
        (
            "latest completed run failed and last success outside threshold",
            [
                {"status": "completed", "conclusion": "failure", "run_number": 7,
                 "updated_at": "2026-12-29T11:45:00Z"},
                {"status": "completed", "conclusion": "success", "run_number": 6,
                 "updated_at": "2026-12-28T21:00:00Z"},
            ],
            False, 9.0,
        ),
    ]
    failures = []
    for name, runs, want_ok, max_age in cases:
        ok, msg = evaluate_runs(runs, now, max_age)
        if ok != want_ok:
            failures.append(f"{name}: expected ok={want_ok}, got ok={ok} ({msg})")
    if failures:
        print("monitor_health selftest FAILED")
        for f in failures:
            print("  " + f)
        return 1
    print(f"monitor_health selftest OK ({len(cases)} cases)")
    return 0


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--repo", default=os.environ.get("GITHUB_REPOSITORY", ""))
    ap.add_argument("--workflow", default="Subdomain_Monitor_V0.01.yml")
    ap.add_argument("--max-age-hours", type=float, default=DEFAULT_MAX_AGE_HOURS)
    ap.add_argument("--api-url", default=os.environ.get("GITHUB_API_URL", "https://api.github.com"))
    ap.add_argument("--selftest", action="store_true")
    args = ap.parse_args(argv)

    if args.selftest:
        return selftest()

    token = os.environ.get("GITHUB_TOKEN", "")
    if not args.repo:
        print("monitor_health: --repo or GITHUB_REPOSITORY is required", file=sys.stderr)
        return 1
    if not token:
        print("monitor_health: GITHUB_TOKEN is required to query Actions runs", file=sys.stderr)
        return 1
    try:
        runs = fetch_runs(args.repo, args.workflow, token, args.api_url)
    except (urllib.error.URLError, urllib.error.HTTPError, ValueError, OSError) as exc:
        print(f"monitor_health: GitHub API request failed: {exc}", file=sys.stderr)
        return 1

    now = datetime.now(timezone.utc)
    ok, message = evaluate_runs(runs, now, args.max_age_hours)
    print(message)
    return 0 if ok else 2


if __name__ == "__main__":
    sys.exit(main())
