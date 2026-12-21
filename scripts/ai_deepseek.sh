#!/usr/bin/env bash
# DeepSeek chat completion, with more than one key to fall back on.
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
#   DEEPSEEK_OPENCODE_KEY  tried first; the re-issued key, kept separate from
#                          the older secret so either one can be replaced
#                          without touching the other
#   DEEPSEEK_API_KEY       tried second; the original secret
#
# Why a key list instead of one key: the platform reports account-level
# failures, not request-level ones, so a dead key cannot be repaired by
# retrying. The original secret answered 402 "Insufficient Balance" - a top-up
# problem, not a bad request - so the tier would have stayed dark until someone
# noticed. Trying both keys means an exhausted or revoked key costs one request
# instead of the whole tier.
#
# Unlike AgentRouter there is no per-model budget pool here, so there is only
# one model to call: deepseek-flash, the only id the API still accepts (the
# chat/reasoner aliases were retired in 2026-07). Response shape is plain
# OpenAI: .choices[0].message.content.

deepseek_complete() {
  local prompt="${1:-}"
  local key_var key resp out payload

  for key_var in DEEPSEEK_OPENCODE_KEY DEEPSEEK_API_KEY; do
    key="${!key_var-}"
    if [ -z "$key" ]; then
      echo "deepseek: $key_var is empty - skipped" >&2
      continue
    fi

    if ! payload=$(jq -n --arg text "$prompt" \
        '{model: "deepseek-flash", messages: [{role: "user", content: $text}]}'); then
      echo "deepseek: jq failed to build the payload" >&2
      return 0
    fi

    resp=$(curl -sS --max-time 120 -X POST "https://api.deepseek.com/v1/chat/completions" \
      -H "Content-Type: application/json" \
      -H "Authorization: Bearer $key" \
      -d "$payload" || true)

    out=$(printf '%s' "$resp" | jq -r '.choices[0].message.content // empty' 2>/dev/null || true)

    if [ -n "$out" ]; then
      echo "deepseek: ok with $key_var" >&2
      printf '%s' "$out"
      return 0
    fi

    # 401 = key rejected, 402 = account out of balance. Both are properties of
    # this key, so the next key gets a turn either way.
    echo "deepseek: $key_var failed: $(printf '%.240s' "$resp")" >&2
  done

  return 0
}
