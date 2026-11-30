# Endpoint monitor

Watches arbitrary in-scope JSON endpoints for status / schema drift.

## Files

| File | Role |
|---|---|
| `endpoints.json` | The monitored list. Add entries here (or let discovery add them). |
| `state.json` | Last observation per endpoint. Schema-only for JSON; no response values. |
| `history.jsonl` | Append-only change log (created on first real change). |
| `scan_state.json` | Discovery cursor: hosts already scanned. |
| `diff.txt` | Changes from the current run (gitignored, uploaded as artifact). |
| `candidates.txt` | Discovery accept/reject log (gitignored, uploaded as artifact). |

## Adding an endpoint manually

```json
{
  "endpoints": [
    {
      "id": "short-name",
      "url": "https://host.citymesh.com/path?query=value",
      "enabled": true,
      "source": "manual",
      "added": "2026-11-30"
    }
  ]
}
```

`id` must be unique. Set `"enabled": false` to pause one without deleting it.
Max 25 endpoints per run (oldest first, list order preserved).

## Automatic discovery

`scripts/discover_endpoints.py` (workflow: **Citymesh Endpoint Discovery**, daily):

1. Picks unscanned live hosts from `results/previous_alive.txt`
   (skips mail/ns/vpn/relay infrastructure), 12 per day by default.
2. Fetches the page and up to 3 same-host JS bundles.
3. Extracts absolute/relative URLs, keeps only:
   - hosts under a suffix in `targets.txt`, and
   - URLs with a query string or an API-ish path
     (`/api`, `/summary`, `/graphql`, `/v1`, `/data`, ...).
4. Probes each candidate **once**; accepts only `2xx` + parseable JSON.
5. Appends accepted endpoints to `endpoints.json` and commits.

Dedupe is on `host + path`, so `?tenants=aalst` and `?tenants=brussel` are
treated as the same endpoint and won't stack.

Run it in dry mode locally:

```bash
python3 scripts/discover_endpoints.py --suggest-only --max-seeds 2
```

To restrict discovery to specific seeds:

```bash
python3 scripts/discover_endpoints.py --seeds my_hosts.txt --max-seeds 5
```

## Safety rails

- ~1 request/second (program allows 20 rps).
- No parameter mutation, no brute force, no third-party hosts.
- Redirects are not followed.
- Only key paths + value types are stored; response values never hit the repo.
- A failing endpoint makes the monitor exit 1 and the heartbeat job fail;
  Discord still receives the status line first.
