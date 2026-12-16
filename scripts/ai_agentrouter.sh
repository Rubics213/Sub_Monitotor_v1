#!/usr/bin/env bash
# OpenAI-compatible chat completion through AgentRouter.
#
# Sourced by the AI steps, which then do:
#
#   SUMMARY=$(agentrouter_complete "$PROMPT_TEXT")
#
# Empty output means every model failed; the caller falls through to the next
# tier. Diagnostics go to stderr so the caller's command substitution stays
# clean, and GitHub captures both streams in the job log anyway.
#
# Env
#   AGENTROUTER_API_KEY   required; supplied by the workflow from a secret
#   AGENTROUTER_BASE_URL  default https://agentrouter.org/v1
#                         (co.agentrouter.org/v1 is the same service; set the
#                          repo variable AGENTROUTER_BASE_URL to switch)
#   AGENTROUTER_MODEL     preferred model id, tried first; set the repo
#                         variable AGENTROUTER_MODEL once we know which ids
#                         the key can call
#
# Why a model list instead of one model: agentrouter.org is a free relay where
# each model has its own shared "budget pool" that can be exhausted
# independently (HTTP 402 "Budget pool quota has been exhausted" - a global
# per-model cap, not the account balance). The documented remedy is to switch
# model or retry later, so the tier walks a short list. A 401 is different: the
# key itself is rejected, and no other model id can fix that, so the walk stops
# immediately instead of burning four identical failures.
#
# The response shape is plain OpenAI: .choices[0].message.content.

agentrouter_complete() {
  local prompt="${1:-}"
  local base model resp out payload
  local models=()

  if [ -z "${AGENTROUTER_API_KEY:-}" ]; then
    echo "agentrouter: AGENTROUTER_API_KEY is empty - tier skipped" >&2
    return 0
  fi

  base="${AGENTROUTER_BASE_URL:-https://agentrouter.org/v1}"
  base="${base%/}"

  if [ -n "${AGENTROUTER_MODEL:-}" ]; then
    models+=("$AGENTROUTER_MODEL")
  fi
  # Model ids from the relay's own public catalog (GET /api/pricing on the
  # console host, 2026-12-16): deepseek-v4.1-flash is the only one enabled for
  # the default group; the gemini ones need a neon/core/svip group. Their
  # announcements say that when the Claude/GPT pools are dry the documented
  # fallback is DeepSeek, so it leads. gpt-4o is a long-shot generic id kept
  # last in case the catalog changes.
  models+=("deepseek-v4.1-flash" "gemini-4-neon" "gemini-4-carbon" "gemini-4-neon1" "gpt-4o")

  for model in "${models[@]}"; do
    if ! payload=$(jq -n --arg m "$model" --arg text "$prompt" \
        '{model: $m, messages: [{role: "user", content: $text}]}'); then
      echo "agentrouter: jq failed to build the payload" >&2
      return 0
    fi

    resp=$(curl -sS --max-time 90 -X POST "$base/chat/completions" \
      -H "Content-Type: application/json" \
      -H "Authorization: Bearer $AGENTROUTER_API_KEY" \
      -d "$payload" || true)

    out=$(printf '%s' "$resp" | jq -r '.choices[0].message.content // empty' 2>/dev/null || true)

    if [ -n "$out" ]; then
      echo "agentrouter: ok with $model at $base" >&2
      printf '%s' "$out"
      return 0
    fi

    # Edge block, not an API error. agentrouter.org sits behind Aliyun WAF,
    # which serves an HTML challenge page to GitHub-hosted runners (Azure IP
    # ranges) before the request ever reaches the gateway - the smoke probe saw
    # exactly that (<meta name="aliyun_waf_aa">). Trying other model ids from
    # here cannot help, and neither can the key, so stop with a clear reason.
    case "$resp" in
      *aliyun_waf*|*'<!doctype'*|*'<!DOCTYPE'*|*'<html'*|*'<HTML'*)
        echo "agentrouter: edge returned HTML (WAF/challenge), not the API - $base is not reachable from this runner" >&2
        echo "agentrouter: this is an IP/network block, not a key or model problem; falling through" >&2
        return 0
        ;;
    esac

    echo "agentrouter: $model failed: $(printf '%.240s' "$resp")" >&2

    case "$resp" in
      *UNAUTHENTICATED*|*unauthorized_client*|*'"code":401'*|*'Invalid API Key'*)
        echo "agentrouter: key rejected (401) - not trying more models" >&2
        return 0
        ;;
    esac
  done

  return 0
}
