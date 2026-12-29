#!/usr/bin/env bash
# DeepSeek chat completion, trying both DeepSeek keys we hold.
#
# Sourced by the AI steps, which then do:
#
#   SUMMARY=$(deepseek_complete "$PROMPT_TEXT")
#
# Empty output means every key failed; the caller falls through to the next
# tier. Diagnostics go to stderr so the caller's command substitution stays
# clean, and GitHub captures both streams in the job log anyway.
#
# Env
#   DEEPSEEK_OPENCODE_API_KEY / DEEPSEEK_OPENCODE_KEY
#                          OpenCode Console (Zen) key, prefix oc_sk_...
#                          (either secret name works; ai_keys.sh aliases them)
#   DEEPSEEK_API_KEY       DeepSeek platform key, prefix sk-...
#
# The two keys belong to different services:
#
#   DEEPSEEK_OPENCODE_KEY -> OpenCode Console free models (zero-retention /
#     no-training list; default deepseek-v4.1-flash-free, hy4-flash-free,
#     subq-savant-1.4-free, muse-ember-1.1-free). Console answers 403 to free
#     models from anything that is not the OpenCode client, even with a valid
#     Console key, so the helper runs the real `opencode run` CLI (which
#     identifies itself as the OpenCode client and uses the free models
#     legitimately). Free quota is metered per model, so the helper rotates to
#     the next model when one reports a usage limit. The CLI is installed on
#     demand the first time the tier is reached.
#
#   DEEPSEEK_API_KEY      -> https://api.deepseek.com/v1/chat/completions
#     model deepseek-flash (only live id; aliases retired 2026-07). The old
#     secret answered 402 "Insufficient Balance", so it stays only as a last
#     resort in case the account is topped up.

# Locate or install the OpenCode CLI. Sets OPENCODE_BIN. Returns 1 on failure.
_opencode_ensure_cli() {
  local log
  if command -v opencode >/dev/null 2>&1; then
    OPENCODE_BIN=$(command -v opencode)
    return 0
  fi
  if [ -x "$HOME/.opencode/bin/opencode" ]; then
    OPENCODE_BIN="$HOME/.opencode/bin/opencode"
    return 0
  fi

  echo "deepseek: installing OpenCode CLI (needed to call the free Console model)..." >&2
  log=$(mktemp)
  if ! curl -fsSL --max-time 120 https://opencode.ai/install -o "$log.install.sh"; then
    echo "deepseek: OpenCode installer download failed" >&2
    rm -f "$log" "$log.install.sh"
    return 1
  fi
  if ! bash "$log.install.sh" --no-modify-path >"$log" 2>&1; then
    echo "deepseek: OpenCode CLI install failed: $(tail -c 300 "$log" | tr '\n' ' ')" >&2
    rm -f "$log" "$log.install.sh"
    return 1
  fi
  rm -f "$log" "$log.install.sh"

  if [ -x "$HOME/.opencode/bin/opencode" ]; then
    OPENCODE_BIN="$HOME/.opencode/bin/opencode"
    return 0
  fi
  echo "deepseek: OpenCode CLI install finished but binary is missing at $HOME/.opencode/bin/opencode" >&2
  return 1
}

# Call the free Console models through the OpenCode CLI. Prints the reply text
# on stdout, diagnostics on stderr, empty stdout on failure.
#
# Free Console quota is metered per model; the provider error itself says
# "or switch models", so try a short list of free models that document
# zero-retention / no-training before giving up. OPENCODE_FREE_MODELS overrides
# the list (space-separated model ids without the opencode/ prefix);
# OPENCODE_FREE_BUDGET bounds the whole loop in seconds.
opencode_console_complete() {
  local prompt="${1:-}"
  local workdir cfg raw out errfile rc errmsg stderr_tail combined model
  local models="${OPENCODE_FREE_MODELS:-deepseek-v4.1-flash-free hy4-flash-free subq-savant-1.4-free muse-ember-1.1-free}"
  local budget="${OPENCODE_FREE_BUDGET:-150}"
  local started now remaining per_model

  if [ -z "${DEEPSEEK_OPENCODE_KEY:-}" ]; then
    echo "deepseek: DEEPSEEK_OPENCODE_KEY is empty - skipped" >&2
    return 0
  fi
  _opencode_ensure_cli || return 0

  workdir=$(mktemp -d)
  errfile="$workdir/stderr.log"
  mkdir -p "$workdir/work"

  # Run OpenCode as a plain text responder: no tools, no MCP, no plugins, no
  # AGENTS.md discovery, no update checks and no models.dev fetch. A fixed
  # --title plus --archived stops the session-title call (which would ask a
  # different, paid model) and keeps CI sessions out of the session list.
  cfg=$(cat <<'JSON'
{
  "update": "disable",
  "snapshots": false,
  "instructions": [],
  "plugins": [],
  "skills": [],
  "tools": {
    "edit": false, "glob": false, "grep": false, "question": false,
    "read": false, "shell": false, "skill": false, "subagent": false,
    "webfetch": false, "write": false, "execute": false, "todowrite": false,
    "task": false, "bash": false, "patch": false
  },
  "policies": [
    { "action": "tool.use", "resource": "*", "effect": "deny" },
    { "action": "websearch.use", "resource": "*", "effect": "deny" }
  ]
}
JSON
)

  started=$(date +%s)
  for model in $models; do
    now=$(date +%s)
    remaining=$((budget - (now - started)))
    if [ "$remaining" -le 0 ]; then
      echo "deepseek: OpenCode free-model budget (${budget}s) exhausted before opencode/$model" >&2
      break
    fi
    per_model=$((remaining < 90 ? remaining : 90))
    rc=0
    raw=$(cd "$workdir/work" && \
      OPENCODE_API_KEY="$DEEPSEEK_OPENCODE_KEY" \
      OPENCODE_CONFIG_CONTENT="$cfg" \
      OPENCODE_DISABLE_AUTOUPDATE=1 \
      OPENCODE_DISABLE_MODELS_FETCH=1 \
      XDG_DATA_HOME="$workdir/data" \
      XDG_CONFIG_HOME="$workdir/config" \
      XDG_STATE_HOME="$workdir/state" \
      XDG_CACHE_HOME="$workdir/cache" \
      timeout -k 10 "$per_model" "$OPENCODE_BIN" run --standalone --archived \
        --title "Citymesh AI triage" --format json \
        -m "opencode/$model" -- "$prompt" \
        2>"$errfile") || rc=$?

    # Parse line by line with fromjson? so a stray non-JSON line on stdout cannot
    # make jq drop the whole reply.
    out=$(printf '%s\n' "$raw" | jq -Rr 'fromjson? | select(type == "object" and .type == "text") | .part.text // empty' 2>/dev/null || true)

    if [ -n "$out" ]; then
      echo "deepseek: ok with DEEPSEEK_OPENCODE_KEY (OpenCode Console free model opencode/$model)" >&2
      rm -rf "$workdir"
      printf '%s' "$out"
      return 0
    fi

    errmsg=$(printf '%s\n' "$raw" | jq -Rr 'fromjson? | select(type == "object" and .type == "error") | (.error.message // .error.type // "error")' 2>/dev/null | tr '\n' ';' || true)
    stderr_tail=$(tail -c 240 "$errfile" 2>/dev/null | tr '\n' ' ' || true)
    if [ "$rc" -eq 124 ]; then
      errmsg="timed out after ${per_model}s${errmsg:+; $errmsg}"
    fi
    echo "deepseek: DEEPSEEK_OPENCODE_KEY failed (opencode/$model): ${errmsg:-no text in output}${stderr_tail:+ | stderr: $stderr_tail}" >&2

    # Wrong/rejected key cannot be fixed by another model id: stop the loop.
    combined="$errmsg $stderr_tail"
    if printf '%s' "$combined" | grep -Eqi 'Reconnect OpenCode Console|provider\.auth|authentication_error|invalid api key|unauthorized|\b401\b'; then
      echo "deepseek: auth error - not trying more free models" >&2
      break
    fi
  done

  rm -rf "$workdir"
  return 0
}

_deepseek_post() {
  local label="$1" url="$2" model="$3" key="$4" prompt="$5" session="${6:-}"
  local payload resp out
  local -a headers=(-H "Content-Type: application/json" -H "Authorization: Bearer $key")
  [ -n "$session" ] && headers+=(-H "x-opencode-session: $session")

  if ! payload=$(jq -n --arg m "$model" --arg text "$prompt" \
      '{model: $m, messages: [{role: "user", content: $text}]}'); then
    echo "deepseek: jq failed to build the payload" >&2
    return 0
  fi

  resp=$(curl -sS --max-time 120 -X POST "$url" \
    "${headers[@]}" \
    -d "$payload" || true)

  out=$(printf '%s' "$resp" | jq -r '.choices[0].message.content // empty' 2>/dev/null || true)

  if [ -n "$out" ]; then
    printf '%s' "$out"
    return 0
  fi

  # 401 = key rejected, 402/403 = out of balance or model not allowed for this
  # key/client. All are properties of this key, so the caller moves on.
  echo "deepseek: $label failed ($model at $url): $(printf '%.240s' "$resp")" >&2
  return 0
}

deepseek_complete() {
  local prompt="${1:-}" out

  if [ -n "${DEEPSEEK_OPENCODE_KEY:-}" ]; then
    out=$(opencode_console_complete "$prompt")
    if [ -n "$out" ]; then
      printf '%s' "$out"
      return 0
    fi
  fi

  if [ -n "${DEEPSEEK_API_KEY:-}" ]; then
    out=$(_deepseek_post \
      "DEEPSEEK_API_KEY" \
      "https://api.deepseek.com/v1/chat/completions" \
      "deepseek-flash" \
      "$DEEPSEEK_API_KEY" \
      "$prompt")
    if [ -n "$out" ]; then
      echo "deepseek: ok with DEEPSEEK_API_KEY (api.deepseek.com, deepseek-flash)" >&2
      printf '%s' "$out"
      return 0
    fi
  else
    echo "deepseek: DEEPSEEK_API_KEY is empty - skipped" >&2
  fi

  return 0
}
