#!/usr/bin/env python3
"""CNAME / subdomain-takeover monitor for in-scope Citymesh hosts.

For every current subdomain:
  1. Resolve its CNAME chain (dnspython; installed in the recon venv).
  2. Check whether any chain target belongs to a known third-party service
     with a documented unclaimed-resource response (scripts/takeover_fingerprints.json).
  3. For matching services, make one/two benign GET requests with the program's
     required headers and compare the response body against the service's
     takeover fingerprint. If the final target does not resolve at all, record
     it as a dangling CNAME even without an HTTP fingerprint.

Findings are written to results/takeover_current.txt with an explicit
classification:
  confirmed : CNAME -> known service + matching unclaimed-service response
  dangling  : CNAME -> known service + final target NXDOMAIN/no A/AAAA
  candidate : CNAME -> known service but no fingerprint match (audit only)

Nothing is claimed, registered, or modified. Do not attempt to claim an
unclaimed resource; report confirmed findings privately to the program.
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import time
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

try:
    import dns.resolver  # type: ignore
except Exception:  # pragma: no cover - selftest works without dnspython
    dns = None  # type: ignore

from passive_discovery import (
    eligible_host,
    host_from_entry,
    load_excluded,
    load_lines,
    load_suffixes,
)

DEFAULT_FINGERPRINTS = str(Path(__file__).with_name("takeover_fingerprints.json"))


def load_fingerprints(path: str = DEFAULT_FINGERPRINTS) -> list[dict]:
    with open(path, encoding="utf-8") as fh:
        data = json.load(fh)
    if not isinstance(data, list):
        raise ValueError("fingerprint file must contain a JSON list")
    return data


def suffix_match(target: str, suffix: str) -> bool:
    target = target.lower().rstrip(".")
    suffix = suffix.lower().rstrip(".")
    return target == suffix or target.endswith("." + suffix)


def match_service(chain: list[str], entries: list[dict]) -> tuple[str, dict] | None:
    for target in chain:
        for entry in entries:
            for suffix in entry.get("cname_suffixes", []):
                if suffix_match(target, suffix):
                    return entry.get("service", suffix), entry
    return None


def match_fingerprint(body: str, entry: dict) -> str | None:
    lowered = body.lower()
    for needle in entry.get("fingerprints", []):
        if needle.lower() in lowered:
            return needle
    return None


def evaluate_host(
    host: str,
    chain: list[str],
    final_resolves: bool | None,
    probes: list[tuple[str, int, str]],
    service: str,
    entry: dict,
) -> tuple[str | None, str | None]:
    """Return (finding_line, candidate_line).

    probes = [(scheme, status, body_text), ...]
    """
    matched = None
    matched_status = None
    for scheme, status, body in probes:
        needle = match_fingerprint(body, entry)
        if needle:
            matched = (needle, scheme, status)
            break
    if matched:
        needle, scheme, status = matched
        reason = f"fingerprint:{needle.lower()[:80]}"
        line = f"{host} | {' > '.join(chain)} | {service} | confirmed | {reason} | http {status} ({scheme})"
        return line, None
    if final_resolves is False:
        line = (
            f"{host} | {' > '.join(chain)} | {service} | dangling | "
            "final CNAME target does not resolve (NXDOMAIN/no A/AAAA)"
        )
        return line, None
    status_info = ",".join(f"{scheme}:{status}" for scheme, status, _ in probes) or "no-http-response"
    cand = f"{host} | {' > '.join(chain)} | {service} | candidate | {status_info}"
    return None, cand


def resolve_chain(host: str, resolver) -> list[str]:
    chain: list[str] = []
    cur = host
    for _ in range(6):
        try:
            ans = resolver.resolve(cur, "CNAME", lifetime=6)
            target = str(ans[0].target).rstrip(".").lower()
        except Exception:
            break
        if not target or target == cur or target in chain:
            break
        chain.append(target)
        cur = target
    return chain


def target_resolves(target: str, resolver) -> bool | None:
    """True if A/AAAA exists, False if NXDOMAIN/no-answer, None if unknown/timeout."""
    if not target:
        return None
    for rdtype in ("A", "AAAA"):
        try:
            ans = resolver.resolve(target, rdtype, lifetime=6)
            if ans:
                return True
        except Exception as exc:
            name = type(exc).__name__.lower()
            if "nxdomain" in name or "noanswer" in name or "noanswer" in str(exc).lower():
                continue
            # Timeout / NoNameservers: do not claim the target is dead.
            return None
    return False


def probe_http(host: str, headers: dict[str, str], timeout: float) -> list[tuple[str, int, str]]:
    results: list[tuple[str, int, str]] = []
    for scheme in ("https", "http"):
        url = f"{scheme}://{host}/"
        req = urllib.request.Request(url, headers=headers, method="GET")
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                body = resp.read(200_000).decode("utf-8", "ignore")
                results.append((scheme, resp.status, body))
        except urllib.error.HTTPError as exc:
            try:
                body = exc.read(200_000).decode("utf-8", "ignore")
            except Exception:
                body = ""
            results.append((scheme, exc.code, body))
        except Exception:
            continue
        # Stop after a successful HTTP exchange that already carries a response.
        break
    return results


def check_host(host: str, entries: list[dict], headers: dict[str, str], timeout: float):
    try:
        resolver = dns.resolver.Resolver(configure=True)
        resolver.timeout = 5
        resolver.lifetime = 8
    except Exception as exc:
        return host, None, None, f"resolver-init: {exc}"
    chain = resolve_chain(host, resolver)
    if not chain:
        return host, None, None, None
    svc = match_service(chain, entries)
    if not svc:
        return host, None, None, None
    service, entry = svc
    resolves = target_resolves(chain[-1], resolver)
    probes = probe_http(host, headers, timeout)
    if probes:
        time.sleep(0.15)
    finding, candidate = evaluate_host(host, chain, resolves, probes, service, entry)
    return host, finding, candidate, None


def selftest() -> int:
    entries = load_fingerprints()
    failures = []

    def check(name, cond, detail=""):
        if not cond:
            failures.append(f"{name}: {detail}")

    gh = next(e for e in entries if e["service"] == "GitHub Pages")
    check("suffix exact", suffix_match("github.io", "github.io"))
    check("suffix subdomain", suffix_match("team.github.io", "github.io"))
    check("suffix boundary", not suffix_match("notgithub.io.evil.com", "github.io"))
    svc = match_service(["team.github.io"], entries)
    check("match service", svc is not None and svc[0] == "GitHub Pages", repr(svc))
    check("match none", match_service(["example.com"], entries) is None)
    check("fingerprint", match_fingerprint("There isn't a GitHub Pages site here.", gh) is not None)
    check("fingerprint miss", match_fingerprint("<html>hello</html>", gh) is None)

    line, cand = evaluate_host(
        "old.citymesh.com", ["team.github.io"], True,
        [("https", 404, "There isn't a GitHub Pages site here.")], "GitHub Pages", gh,
    )
    check("confirmed finding", line is not None and "| confirmed |" in line and "http 404 (https)" in line, repr(line))
    check("confirmed no candidate", cand is None)

    line, cand = evaluate_host(
        "dead.citymesh.com", ["old.herokuapp.com"], False,
        [], "Heroku", next(e for e in entries if e["service"] == "Heroku"),
    )
    check("dangling finding", line is not None and "| dangling |" in line, repr(line))

    line, cand = evaluate_host(
        "live.citymesh.com", ["team.github.io"], True,
        [("https", 200, "normal app page")], "GitHub Pages", gh,
    )
    check("candidate only", line is None and cand is not None and "| candidate |" in cand, f"{line!r} {cand!r}")

    if failures:
        print("takeover_monitor selftest FAILED")
        for f in failures:
            print("  " + f)
        return 1
    print(f"takeover_monitor selftest OK ({11 - len(failures)} checks)")
    return 0


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--input", default="results/current.txt")
    ap.add_argument("--targets", default="targets.txt")
    ap.add_argument("--excluded", default="excluded.txt")
    ap.add_argument("--fingerprints", default=DEFAULT_FINGERPRINTS)
    ap.add_argument("--out", default="results/takeover_current.txt")
    ap.add_argument("--out-candidates", default="results/takeover_candidates.txt")
    ap.add_argument("--concurrency", type=int, default=10)
    ap.add_argument("--timeout", type=float, default=7.0)
    ap.add_argument("--selftest", action="store_true")
    args = ap.parse_args(argv)

    if args.selftest:
        return selftest()

    if dns is None:
        print("takeover_monitor: dnspython is required (install in the recon venv)", file=sys.stderr)
        return 1

    suffixes = load_suffixes(args.targets)
    excluded = load_excluded(args.excluded)
    entries = load_fingerprints(args.fingerprints)
    hosts: list[str] = []
    seen = set()
    for entry in load_lines(args.input):
        h = host_from_entry(entry)
        if not h or h in seen:
            continue
        if not eligible_host(h, suffixes, excluded):
            continue
        seen.add(h)
        hosts.append(h)

    headers = {
        "User-Agent": os.environ.get("INTIGRITI_UA", "Intigriti-VDP-SubdomainMonitor/1.0"),
        "X-Intigriti-Username": os.environ.get("INTIGRITI_H", ""),
    }
    findings: set[str] = set()
    candidates: set[str] = set()
    errors = 0
    os.makedirs(os.path.dirname(args.out) or ".", exist_ok=True)
    os.makedirs(os.path.dirname(args.out_candidates) or ".", exist_ok=True)

    print(f"takeover: checking {len(hosts)} host(s) for CNAME takeover fingerprints")
    with ThreadPoolExecutor(max_workers=max(1, args.concurrency)) as pool:
        futures = [
            pool.submit(check_host, h, entries, headers, args.timeout) for h in hosts
        ]
        for fut in futures:
            try:
                host, finding, candidate, err = fut.result()
            except Exception as exc:
                errors += 1
                print(f"takeover: worker error: {type(exc).__name__}", file=sys.stderr)
                continue
            if err:
                errors += 1
                print(f"takeover: {host}: {err}", file=sys.stderr)
            if finding:
                findings.add(finding)
                print(f"takeover: FINDING {finding}")
            if candidate:
                candidates.add(candidate)

    with open(args.out, "w", encoding="utf-8") as fh:
        fh.write("".join(l + "\n" for l in sorted(findings)))
    with open(args.out_candidates, "w", encoding="utf-8") as fh:
        fh.write("".join(l + "\n" for l in sorted(candidates)))
    print(
        f"takeover: {len(hosts)} checked, {len(findings)} finding(s), "
        f"{len(candidates)} candidate(s), {errors} error(s)"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
