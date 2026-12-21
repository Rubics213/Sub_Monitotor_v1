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
#   DEEPSEEK_OPENCODE_KEY  OpenCode Console (Zen) key, prefix oc_sk_...
#   DEEPSEEK_API_KEY       DeepSeek platform key, prefix sk-...
#
# The two keys belong to different services, so each has its own endpoint and
# model id:
#
#   DEEPSEEK_OPENCODE_KEY -> https://opencode.ai/inference/openai/v1/chat/completions
#                            model deepseek-v4.1-flash (paid, ~$0.12/$0.48 per 1M)
#   DEEPSEEK_API_KEY      -> https://api.deepseek.com/v1/chat/completions
#                            model deepseek-flash (only live id; aliases retired 2026-07)
#
# Console's free DeepSeek model (deepseek-v4.1-flash-free) answers 403 to any
# client that is not the OpenCode app, so the paid id is used here. Console
# documents x-opencode-session as the header for stable routing and prompt
# cache reuse; a fixed value keeps one logical session for the monitor.
#
# Why two keys: the original platform key answered 402 "Insufficient Balance",
# an account-level problem no retry can fix. Each key is a different account,
# so the first one that answers wins and the other costs one request.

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
    out=$(_deepseek_post \
      "DEEPSEEK_OPENCODE_KEY" \
      "https://opencode.ai/inference/openai/v1/chat/completions" \
      "deepseek-v4.1-flash" \
      "$DEEPSEEK_OPENCODE_KEY" \
      "$prompt" \
      "ses_citymesh-monitor")
    if [ -n "$out" ]; then
      echo "deepseek: ok with DEEPSEEK_OPENCODE_KEY (OpenCode Console, deepseek-v4.1-flash)" >&2
      printf '%s' "$out"
      return 0
    fi
  else
    echo "deepseek: DEEPSEEK_OPENCODE_KEY is empty - skipped" >&2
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
