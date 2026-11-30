# OOB (out-of-band) probing

Manual, curated, confirm-gated. **Never scheduled, never auto-injected.**

## Why this is manual

OOB payloads are real attack strings (SSRF URLs, XXE entities, JNDI lookups,
DNS-exfil SQLi). Injecting them into every parameter you discover is spraying.
Each entry in `targets.json` is a deliberate decision: *this* field, *this*
template, one request.

## Before you run

1. Confirm the program allows callback/OOB testing. If it does not say so,
   ask the program first.
2. Only in-scope hosts (`targets.txt` enforces this in the script).
3. Do **not** use payloads that target cloud metadata (`169.254.169.254`),
   localhost, or internal RFC1918 ranges — OOB only proves egress.
4. Public `interactsh` servers see callback metadata (target egress IP,
   headers). For sensitive targets, self-host interactsh or use a private
   collaborator.

## Targets

```bash
cp oob/targets.example.json oob/targets.json
# edit: one entry per injection point, max 20
```

Fields: `id`, `method`, `url`, `location` (`query|header|body|json`),
`name` (query/header), `field` (json), `content_type`, `template`.
Placeholders: `{{CALLBACK}}` → `http://<domain>/<id>`, `{{DOMAIN}}` → `<domain>`.

## Local dry run

```bash
python3 scripts/oob_probe.py --targets oob/targets.json --callback abc.oast.pro
```

Prints the exact requests, sends nothing. Add `--confirm` to send (min 2 s
between requests, max 20 targets).

## GitHub Actions

**Actions → OOB Probe (manual) → Run workflow**, set `confirm=true`.

The job starts `interactsh-client`, injects the callback, waits
`wait_seconds`, then reports which targets produced DNS/HTTP/LDAP
interactions. Output: `oob/interactions.json`, `oob/results.jsonl`,
`oob/summary.txt` (artifact). No commits.

## Interpreting results

- A DNS/HTTP hit proves the target made an outbound request → SSRF/XXE/blind
  injection **candidate**.
- It does not prove internal access, data exfiltration, or RCE. Those need
  separate, authorized validation.
- A miss is weak evidence: egress may be blocked, the payload may be
  sanitised, or the feature may be async (re-check the client for a few
  minutes before concluding).
