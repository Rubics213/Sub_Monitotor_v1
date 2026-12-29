#!/usr/bin/env python3
"""Passive URL + parameter discovery for the Citymesh monitor.

Two passes, both read-only and scope-filtered:

  1. Passive URLs (gau): query public archives (Wayback, Common Crawl, OTX,
     URLScan) for in-scope hostnames selected from the current live-host list.
     Hosts are rotated between runs (driven by GITHUB_RUN_NUMBER) so the whole
     live set is covered over a few scheduled runs without hammering archives.
     Newly-seen high-signal URLs (query-bearing or API-ish) are reported once.
     Query values are stripped before storing: only sorted parameter names are
     kept, so changing tokens / cache-busters do not churn the baseline and no
     archived secrets are committed to the repo.

  2. Active parameter discovery (arjun): run arjun with a small wordlist on a
     few AI-prioritized "promising" hosts per run, with conservative threads
     and an explicit rate limit under the program's 20 req/s cap. Arjun output
     headers are discarded; only newly discovered parameter names are reported
     and should be verified manually before submission.

Everything is delta-based: current files are compared against cumulative
"seen ever" baselines by the workflow, and baselines are only updated after
this script produced its marker files.
"""
from __future__ import annotations

import argparse
import ipaddress
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import urllib.parse

TRACKING_PARAMS = {
    "utm_source", "utm_medium", "utm_campaign", "utm_term", "utm_content",
    "fbclid", "gclid", "dclid", "msclkid", "yclid", "mc_cid", "mc_eid",
    "_ga", "_gl", "igshid", "ref_src", "ref_url",
}

STATIC_EXT_RE = re.compile(
    r"\.(png|jpe?g|gif|svg|ico|webp|bmp|tiff?|css|woff2?|ttf|otf|eot|mp4|webm|"
    r"mp3|wav|ogg|avi|mov|zip|tar|gz|tgz|rar|7z|exe|dmg|iso|bin|pdf)(\?|$)",
    re.I,
)

API_HINT_RE = re.compile(
    r"/(api|v\d+|graphql|swagger|openapi|docs|admin|login|signin|auth|oauth|"
    r"token|upload|export|import|webhook|callback|json|xml|rpc|soap|rest|"
    r"\.well-known)(/|$|\?|\.)|\.(json|xml|php|asp|aspx|jsp|do|action)(\?|$)",
    re.I,
)

PARAM_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_.\[\]-]{0,40}$")

INFRA_HOST_RE = re.compile(
    r"^(mail|smtp|imap|pop|pop3|webmail|ns\d*|dns\d*|vpn|autodiscover|"
    r"autoconfig|msoid|lyncdiscover|sip|sips|ldap|ntp|mx\d*|mta\d*|ftp|ssh|"
    r"remote|rdp|telnet)\.",
    re.I,
)


def load_lines(path: str) -> list[str]:
    try:
        with open(path, encoding="utf-8", errors="ignore") as fh:
            return [ln.strip() for ln in fh if ln.strip() and not ln.lstrip().startswith("#")]
    except OSError:
        return []


def load_suffixes(targets_path: str) -> list[str]:
    out = []
    for line in load_lines(targets_path):
        s = line.lower().strip().lstrip("*.").strip(".")
        if s and "." in s:
            out.append(s)
    return sorted(set(out))


def load_excluded(excluded_path: str) -> list[str]:
    out = []
    for line in load_lines(excluded_path):
        s = line.lower().strip().lstrip("*.").strip(".")
        if s:
            out.append(s)
    return sorted(set(out))


def host_from_entry(entry: str) -> str:
    entry = entry.strip()
    if not entry:
        return ""
    if "://" in entry:
        p = urllib.parse.urlsplit(entry)
        host = (p.hostname or "").lower()
    else:
        host = entry.split("/")[0].split(":")[0].lower()
    return host.rstrip(".")


def is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def in_scope(host: str, suffixes: list[str], excluded: list[str]) -> bool:
    if not host:
        return False
    for ex in excluded:
        if ex in host:
            return False
    for s in suffixes:
        if host == s or host.endswith("." + s):
            return True
    return False


def eligible_host(host: str, suffixes: list[str], excluded: list[str]) -> bool:
    return (
        bool(host)
        and not is_ip(host)
        and not INFRA_HOST_RE.match(host)
        and in_scope(host, suffixes, excluded)
    )


def normalize_url(url: str, suffixes: list[str], excluded: list[str]) -> tuple[str, set[str]] | None:
    """Return (normalized_url_with_param_names_only, param_names) or None."""
    url = url.strip()
    if not url or len(url) > 4000:
        return None
    if not re.match(r"^https?://", url, re.I):
        return None
    try:
        p = urllib.parse.urlsplit(url)
        port = p.port
    except ValueError:
        return None
    scheme = p.scheme.lower()
    if scheme not in ("http", "https"):
        return None
    host = (p.hostname or "").lower().rstrip(".")
    if not eligible_host(host, suffixes, excluded):
        return None
    netloc = host
    if port and not ((scheme == "http" and port == 80) or (scheme == "https" and port == 443)):
        netloc = f"{host}:{port}"
    path = p.path or "/"
    if len(path) > 300:
        return None
    # Strip fragments and values, keep sorted unique parameter names.
    pairs = urllib.parse.parse_qsl(p.query, keep_blank_values=True)
    names = set()
    for k, _v in pairs:
        k = k.strip()
        if not k or k.lower() in TRACKING_PARAMS or not PARAM_RE.match(k):
            continue
        names.add(k)
    query = "&".join(sorted(names))
    norm = urllib.parse.urlunsplit((scheme, netloc, path, query, ""))
    return norm, names


def is_high_signal_url(norm: str, names: set[str]) -> bool:
    p = urllib.parse.urlsplit(norm)
    if STATIC_EXT_RE.search(p.path):
        return False
    if names:
        return True
    return bool(API_HINT_RE.search(p.path))


def select_hosts(
    alive_entries: list[str],
    suffixes: list[str],
    excluded: list[str],
    max_hosts: int,
    run_number: int,
    priority_files: list[str] | None = None,
) -> list[tuple[str, str]]:
    """Return [(host, preferred_base_url)] selected for passive querying.

    Priority hosts (new hosts, ffuf targets) come first; the rest of the live
    set is rotated by run number so every host is eventually covered.
    """
    priority_hosts: list[str] = []
    for pf in priority_files or []:
        for entry in load_lines(pf):
            h = host_from_entry(entry)
            if eligible_host(h, suffixes, excluded) and h not in priority_hosts:
                priority_hosts.append(h)

    by_host: dict[str, str] = {}
    for entry in alive_entries:
        h = host_from_entry(entry)
        if not eligible_host(h, suffixes, excluded):
            continue
        url = entry.strip() if "://" in entry else f"https://{h}/"
        if h not in by_host or (url.startswith("https://") and not by_host[h].startswith("https://")):
            by_host[h] = url
    if not by_host or max_hosts <= 0:
        return []
    # Priority hosts are always included (rotated if there are more than the
    # per-run cap); remaining slots use a rotating window over the rest of the
    # sorted-eligible live set so every host is eventually covered.
    prio_valid = [h for h in priority_hosts if h in by_host]
    if len(prio_valid) > max_hosts:
        pstart = ((max(1, run_number) - 1) * max_hosts) % len(prio_valid)
        chosen = (prio_valid + prio_valid)[pstart:pstart + max_hosts]
    else:
        chosen = list(prio_valid)
        slots = max_hosts - len(chosen)
        remaining = sorted(h for h in by_host if h not in set(chosen))
        if slots > 0 and remaining:
            start = ((max(1, run_number) - 1) * slots) % len(remaining)
            chosen += (remaining + remaining)[start:start + slots]
    return [(h, by_host.get(h, f"https://{h}/")) for h in chosen]


def run_gau(
    gau_bin: str,
    hosts: list[str],
    timeout: int,
    providers: str,
    max_lines: int,
) -> list[str]:
    if not hosts:
        return []
    if not shutil.which(gau_bin) and not os.path.isfile(gau_bin):
        raise RuntimeError(f"gau binary not found: {gau_bin}")
    with tempfile.TemporaryDirectory(prefix="passive-gau-") as td:
        in_path = os.path.join(td, "hosts.txt")
        out_path = os.path.join(td, "out.txt")
        err_path = os.path.join(td, "err.txt")
        with open(in_path, "w", encoding="utf-8") as fh:
            fh.write("\n".join(hosts) + "\n")
        cmd = [
            gau_bin, "--threads", "4", "--timeout", "12", "--retries", "1",
            "--providers", providers,
            "--blacklist", "png,jpg,jpeg,gif,svg,ico,css,woff,woff2,ttf,otf,eot,mp4,webm,mp3,wav,pdf,zip,tar,gz",
        ]
        with open(in_path, "rb") as fin, open(out_path, "wb") as fout, open(err_path, "wb") as ferr:
            proc = subprocess.Popen(cmd, stdin=fin, stdout=fout, stderr=ferr)
            timed_out = False
            try:
                proc.wait(timeout=timeout)
            except subprocess.TimeoutExpired:
                timed_out = True
                proc.kill()
                try:
                    proc.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    pass
        lines: list[str] = []
        try:
            with open(out_path, encoding="utf-8", errors="ignore") as fh:
                for i, line in enumerate(fh):
                    if i >= max_lines:
                        print(f"passive: gau output cap ({max_lines} lines) reached; truncating", file=sys.stderr)
                        break
                    line = line.strip()
                    if line:
                        lines.append(line)
        except OSError:
            pass
        err_tail = ""
        try:
            with open(err_path, encoding="utf-8", errors="ignore") as fh:
                err_tail = " ".join(fh.read()[-400:].split())
        except OSError:
            pass
        if timed_out:
            print(f"passive: gau timed out after {timeout}s; using {len(lines)} partial line(s)", file=sys.stderr)
        elif proc.returncode != 0:
            print(f"passive: gau exited rc={proc.returncode} with {len(lines)} line(s)", file=sys.stderr)
        if err_tail:
            print(f"passive: gau stderr: {err_tail}", file=sys.stderr)
        if not lines:
            print("passive: gau returned no URLs (archive providers may be unavailable/rate-limited)", file=sys.stderr)
        return lines


def run_arjun_one(
    arjun_bin: str,
    url: str,
    headers_arg: str,
    timeout: int,
    rate_limit: int,
    threads: int,
) -> list[str]:
    if not shutil.which(arjun_bin) and not os.path.isfile(arjun_bin):
        raise RuntimeError(f"arjun binary not found: {arjun_bin}")
    with tempfile.TemporaryDirectory(prefix="passive-arjun-") as td:
        out_path = os.path.join(td, "out.json")
        cmd = [
            arjun_bin, "-u", url, "-m", "GET", "-w", "small",
            "-t", str(threads), "--rate-limit", str(rate_limit),
            "-T", "10", "--disable-redirects", "-q",
            "-oJ", out_path, "--headers", headers_arg,
        ]
        try:
            proc = subprocess.run(
                cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                timeout=timeout, text=True, errors="replace",
            )
        except subprocess.TimeoutExpired:
            print(f"passive: arjun timed out after {timeout}s for {url}", file=sys.stderr)
            return []
        if proc.returncode != 0:
            tail = " ".join((proc.stderr or proc.stdout or "")[-300:].split())
            print(f"passive: arjun rc={proc.returncode} for {url}: {tail}", file=sys.stderr)
        if not os.path.exists(out_path):
            return []
        try:
            with open(out_path, encoding="utf-8", errors="ignore") as fh:
                data = json.load(fh)
        except (OSError, ValueError) as exc:
            print(f"passive: could not parse arjun JSON for {url}: {exc}", file=sys.stderr)
            return []
        params = set()
        if isinstance(data, dict):
            for _u, info in data.items():
                if not isinstance(info, dict):
                    continue
                for p in info.get("params", []) or []:
                    p = str(p).strip()
                    if PARAM_RE.match(p):
                        params.add(p)
        return sorted(params)


def header_string(ua: str, intigriti_user: str) -> str:
    parts = []
    if ua:
        parts.append(f"User-Agent: {ua}")
    if intigriti_user:
        parts.append(f"X-Intigriti-Username: {intigriti_user}")
    return "\\n".join(parts)


def selftest() -> int:
    suffixes = ["citymesh.com", "edpnet.nl"]
    excluded = ["static.edpnet.net"]
    failures = []

    def check(name, cond, detail=""):
        if not cond:
            failures.append(f"{name}: {detail}")

    check("scope core", in_scope("api.citymesh.com", suffixes, excluded))
    check("scope suffix boundary", not in_scope("evilcitymesh.com", suffixes, excluded))
    check("scope excluded", not in_scope("a.static.edpnet.net", suffixes, excluded))
    check("eligible rejects infra", not eligible_host("mail.citymesh.com", suffixes, excluded))
    check("eligible rejects ip", not eligible_host("192.0.2.1", suffixes, excluded))

    norm = normalize_url("HTTPS://API.CITYMESH.COM:443/Path?b=2&a=1&utm_source=x&b=3#frag", suffixes, excluded)
    check("normalize url", norm == ("https://api.citymesh.com/Path?a&b", {"a", "b"}), repr(norm))
    check("normalize out of scope", normalize_url("https://evil.test/x?a=1", suffixes, excluded) is None)
    check("normalize strips tracking", normalize_url("https://api.citymesh.com/?utm_source=x", suffixes, excluded)[0] == "https://api.citymesh.com/")

    check("high signal query", is_high_signal_url("https://api.citymesh.com/foo?a", {"a"}))
    check("high signal api", is_high_signal_url("https://api.citymesh.com/api/v1/users", set()))
    check("low signal static", not is_high_signal_url("https://api.citymesh.com/app.js", set()))
    check("low signal plain", not is_high_signal_url("https://api.citymesh.com/about", set()))

    alive = [
        "https://api.citymesh.com", "http://web.citymesh.com",
        "https://mail.citymesh.com", "https://evil.test",
        "https://x.static.edpnet.net",
    ]
    picked = select_hosts(alive, suffixes, excluded, max_hosts=1, run_number=1)
    check("select scope", [h for h, _ in picked] in (["api.citymesh.com"], ["web.citymesh.com"]), repr(picked))
    picked2 = select_hosts(alive, suffixes, excluded, max_hosts=1, run_number=2)
    check("select rotates", picked2 != picked, f"{picked} vs {picked2}")
    prio = select_hosts(alive, suffixes, excluded, max_hosts=2, run_number=1,
                        priority_files=[])
    check("select max", len(prio) == 2, repr(prio))

    check("headers", header_string("UA", "handle") == "User-Agent: UA\\nX-Intigriti-Username: handle", header_string("UA", "handle"))

    if failures:
        print("passive_discovery selftest FAILED")
        for f in failures:
            print("  " + f)
        return 1
    print(f"passive_discovery selftest OK ({15 - len(failures)} checks)")
    return 0


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--targets", default="targets.txt")
    ap.add_argument("--excluded", default="excluded.txt")
    ap.add_argument("--alive", default="results/current_alive_hosts.txt")
    ap.add_argument("--priority-file", action="append", default=[])
    ap.add_argument("--out-dir", default="results")
    ap.add_argument("--gau-bin", default=os.environ.get("GAU_BIN", "gau"))
    ap.add_argument("--arjun-bin", default=os.environ.get("ARJUN_BIN", "arjun"))
    ap.add_argument("--max-hosts", type=int, default=50)
    ap.add_argument("--gau-timeout", type=int, default=240)
    ap.add_argument("--providers", default="urlscan,wayback,commoncrawl,otx")
    ap.add_argument("--max-raw-lines", type=int, default=150000)
    ap.add_argument("--max-urls", type=int, default=1500)
    ap.add_argument("--max-arjun-hosts", type=int, default=3)
    ap.add_argument("--arjun-timeout", type=int, default=120)
    ap.add_argument("--rate-limit", type=int, default=5)
    ap.add_argument("--threads", type=int, default=2)
    ap.add_argument("--run-number", type=int, default=int(os.environ.get("GITHUB_RUN_NUMBER", "1") or "1"))
    ap.add_argument("--skip-urls", action="store_true")
    ap.add_argument("--skip-active", action="store_true")
    ap.add_argument("--selftest", action="store_true")
    args = ap.parse_args(argv)

    if args.selftest:
        return selftest()

    suffixes = load_suffixes(args.targets)
    excluded = load_excluded(args.excluded)
    if not suffixes:
        print("passive: no target suffixes loaded", file=sys.stderr)
        return 1
    os.makedirs(args.out_dir, exist_ok=True)
    alive_entries = load_lines(args.alive)

    # ---------- passive URL collection ----------
    urls_out = os.path.join(args.out_dir, "passive_urls_current.txt")
    params_out = os.path.join(args.out_dir, "passive_params_current.txt")
    if not args.skip_urls:
        selected = select_hosts(
            alive_entries, suffixes, excluded, args.max_hosts, args.run_number,
            priority_files=args.priority_file,
        )
        hostnames = [h for h, _ in selected]
        print(f"passive: querying gau for {len(hostnames)} host(s) (run {args.run_number})")
        try:
            raw = run_gau(args.gau_bin, hostnames, args.gau_timeout, args.providers, args.max_raw_lines)
        except RuntimeError as exc:
            print(f"passive: {exc}", file=sys.stderr)
            return 1
        urls: set[str] = set()
        param_pairs: set[str] = set()
        for raw_url in raw:
            res = normalize_url(raw_url, suffixes, excluded)
            if res is None:
                continue
            norm, names = res
            host = urllib.parse.urlsplit(norm).hostname or ""
            for name in names:
                param_pairs.add(f"{host} | {name}")
            if is_high_signal_url(norm, names):
                urls.add(norm)
        # Keep output bounded; query-bearing URLs first (most useful).
        ordered_urls = sorted(urls, key=lambda u: (0 if "?" in u else 1, u))
        if len(ordered_urls) > args.max_urls:
            ordered_urls = ordered_urls[:args.max_urls]
        with open(urls_out, "w", encoding="utf-8") as fh:
            fh.write("".join(u + "\n" for u in sorted(ordered_urls)))
        with open(params_out, "w", encoding="utf-8") as fh:
            fh.write("".join(p + "\n" for p in sorted(param_pairs)))
        print(
            f"passive: {len(raw)} raw URL(s) -> {len(urls)} high-signal URL(s), "
            f"{len(param_pairs)} host/param pair(s); wrote {len(ordered_urls)} URL(s)"
        )
    else:
        for p in (urls_out, params_out):
            open(p, "w", encoding="utf-8").close()

    # ---------- active parameter discovery (arjun) ----------
    active_out = os.path.join(args.out_dir, "active_params_current.txt")
    if not args.skip_active:
        # Candidates: AI-prioritized hosts from ffuf targets first, then all live.
        entries = []
        for pf in args.priority_file:
            entries.extend(load_lines(pf))
        entries.extend(alive_entries)
        seen_hosts = set()
        candidates: list[tuple[str, str]] = []
        for entry in entries:
            h = host_from_entry(entry)
            if not eligible_host(h, suffixes, excluded) or h in seen_hosts:
                continue
            seen_hosts.add(h)
            base = entry.strip()
            if "://" not in base:
                base = f"https://{h}/"
            if urllib.parse.urlsplit(base).path in ("", "/"):
                base = base.rstrip("/") + "/"
            candidates.append((h, base))
        # Rotate so arjun does not always hit the same three hosts.
        if candidates and args.max_arjun_hosts > 0:
            start = ((max(1, args.run_number) - 1) * args.max_arjun_hosts) % len(candidates)
            chosen = (candidates + candidates)[start:start + args.max_arjun_hosts]
        else:
            chosen = []
        header_arg = header_string(
            os.environ.get("INTIGRITI_UA", "Intigriti-VDP-SubdomainMonitor/1.0"),
            os.environ.get("INTIGRITI_H", ""),
        )
        active_lines: set[str] = set()
        print(f"passive: active arjun discovery on {len(chosen)} host(s) (small wordlist, rate-limit {args.rate_limit}/s)")
        for host, base in chosen:
            try:
                params = run_arjun_one(
                    args.arjun_bin, base, header_arg, args.arjun_timeout,
                    args.rate_limit, args.threads,
                )
            except RuntimeError as exc:
                print(f"passive: {exc}", file=sys.stderr)
                return 1
            if params:
                print(f"passive: arjun found {len(params)} candidate parameter(s) on {base}: {', '.join(params[:20])}")
            else:
                print(f"passive: arjun found no parameters on {base}")
            for p in params:
                active_lines.add(f"{base} | {p}")
        with open(active_out, "w", encoding="utf-8") as fh:
            fh.write("".join(l + "\n" for l in sorted(active_lines)))
    else:
        open(active_out, "w", encoding="utf-8").close()

    return 0


if __name__ == "__main__":
    sys.exit(main())
