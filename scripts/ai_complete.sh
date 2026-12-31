#!/usr/bin/env bash
# Shared AI completion chain for workflow steps.
#
# Usage:
#   source scripts/ai_complete.sh
#   ai_complete_from_file PROMPT_FILE SUMMARY_FILE [PROVIDER_FILE]
#   # or, for short prompts:
#   SUMMARY=$(ai_complete "$PROMPT_TEXT" [PROVIDER_FILE])
#
# Provider order:
#   1. Gemini          (GEMINI_API_KEY, GEMINI_API_KEY_2, GEMINI_API_KEY_3)
#   2. AgentRouter     (optional; only when AGENTROUTER_API_KEY is set)
#   3. DeepSeek        (OpenCode Console free models, then DEEPSEEK_API_KEY)
#   4. Cohere          (COHERE_API_KEY, COHERE_API_KEY_2, COHERE_API_KEY_3)
#
# Env overrides:
#   GEMINI_MODEL          default gemini-3.8-flash
#   COHERE_MODEL          default command-a-03-2025
#   AI_HTTP_TIMEOUT       per-request curl timeout in seconds, default 120
#   OPENCODE_FREE_MODELS / OPENCODE_FREE_BUDGET / AGENTROUTER_MODEL
#                         passed through to the provider helpers
#
# Diagnostics go to stderr; the provider reply is returned on stdout /
# written verbatim to SUMMARY_FILE. Empty summary + provider "none" means
# every configured provider failed.
#
# `ai_keys.sh` normalises keys and logs only key names/lengths, never values.

_AI_COMPLETE_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

# shellcheck source=scripts/ai_keys.sh
source "$_AI_COMPLETE_DIR/ai_keys.sh"
# shellcheck source=scripts/ai_agentrouter.sh
source "$_AI_COMPLETE_DIR/ai_agentrouter.sh"
# shellcheck source=scripts/ai_deepseek.sh
source "$_AI_COMPLETE_DIR/ai_deepseek.sh"

_ai_complete_prompt_file() {
  local prompt_file="$1"
  local summary_file="$2"
  local provider_file="${3:-}"

  local workdir summary="" provider="none"
  local gemini_model="${GEMINI_MODEL:-gemini-3.8-flash}"
  local cohere_model="${COHERE_MODEL:-command-a-03-2025}"
  local timeout="${AI_HTTP_TIMEOUT:-120}"
  local key_var key_val response payload_file prompt_text

  workdir=$(mktemp -d)
  payload_file="$workdir/payload.json"

  # Tier 1: Gemini. Build the JSON payload with --rawfile so large prompts do
  # not have to fit in a shell argument or execve argv entry.
  if [ -z "$summary" ]; then
    for key_var in GEMINI_API_KEY GEMINI_API_KEY_2 GEMINI_API_KEY_3; do
      key_val="${!key_var}"
      [ -z "$key_val" ] && continue

      if ! jq -n --rawfile text "$prompt_file" \
          '{contents: [{parts: [{text: $text}]}]}' > "$payload_file"; then
        echo "ai_complete: jq failed to build Gemini payload" >&2
        continue
      fi

      response=$(curl -sS --max-time "$timeout" -X POST \
        "https://generativelanguage.googleapis.com/v1beta/models/${gemini_model}:generateContent?key=$key_val" \
        -H "Content-Type: application/json" \
        --data-binary "@$payload_file" || true)

      summary=$(printf '%s' "$response" | jq -r \
        '.candidates[0].content.parts[0].text // empty' 2>/dev/null || true)
      if [ -n "$summary" ]; then
        echo "ai_complete: Gemini $key_var ($gemini_model) succeeded" >&2
        provider="Gemini ($key_var, $gemini_model)"
        break
      fi

      echo "ai_complete: Gemini $key_var ($gemini_model) failed: $(printf '%.300s' "$response")" >&2
    done
  fi

  # Tier 2: AgentRouter (optional; only when this job is given the key).
  if [ -z "$summary" ] && [ -n "${AGENTROUTER_API_KEY:-}" ]; then
    prompt_text=$(cat "$prompt_file")
    summary=$(agentrouter_complete "$prompt_text")
    if [ -n "$summary" ]; then
      echo "ai_complete: AgentRouter succeeded" >&2
      provider="AgentRouter (tier-2)"
    else
      echo "ai_complete: AgentRouter failed" >&2
    fi
  fi

  # Tier 3: DeepSeek (OpenCode Console free models, then api.deepseek.com).
  if [ -z "$summary" ] && [ -n "${DEEPSEEK_OPENCODE_KEY:-}${DEEPSEEK_API_KEY:-}" ]; then
    prompt_text=$(cat "$prompt_file")
    summary=$(deepseek_complete "$prompt_text")
    if [ -n "$summary" ]; then
      if [ -n "${DEEPSEEK_OPENCODE_KEY:-}" ]; then
        provider="DeepSeek (OpenCode Console free model or api.deepseek.com fallback)"
      else
        provider="DeepSeek (api.deepseek.com)"
      fi
    fi
  fi

  # Tier 4: Cohere.
  if [ -z "$summary" ]; then
    for key_var in COHERE_API_KEY COHERE_API_KEY_2 COHERE_API_KEY_3; do
      key_val="${!key_var}"
      [ -z "$key_val" ] && continue

      if ! jq -n --rawfile text "$prompt_file" --arg model "$cohere_model" \
          '{model: $model, messages: [{role: "user", content: $text}]}' > "$payload_file"; then
        echo "ai_complete: jq failed to build Cohere payload" >&2
        continue
      fi

      response=$(curl -sS --max-time "$timeout" -X POST "https://api.cohere.com/v2/chat" \
        -H "Content-Type: application/json" \
        -H "Authorization: Bearer $key_val" \
        --data-binary "@$payload_file" || true)

      summary=$(printf '%s' "$response" | jq -r \
        '.message.content[0].text // empty' 2>/dev/null || true)
      if [ -n "$summary" ]; then
        echo "ai_complete: Cohere $key_var ($cohere_model) succeeded" >&2
        provider="Cohere ($key_var, $cohere_model, fallback)"
        break
      fi

      echo "ai_complete: Cohere $key_var ($cohere_model) failed: $(printf '%.300s' "$response")" >&2
    done
  fi

  rm -rf "$workdir"
  printf '%s' "$summary" > "$summary_file"
  if [ -n "$provider_file" ]; then
    printf '%s' "$provider" > "$provider_file"
  fi
  return 0
}

# Complete a prompt held in a file. Writes the reply to SUMMARY_FILE and the
# selected provider label to PROVIDER_FILE (when given). Fails loudly if the
# prompt file is missing.
ai_complete_from_file() {
  local prompt_file="$1"
  local summary_file="$2"
  local provider_file="${3:-}"

  if [ ! -f "$prompt_file" ]; then
    echo "ai_complete: prompt file not found: $prompt_file" >&2
    : > "$summary_file"
    if [ -n "$provider_file" ]; then
      printf 'none' > "$provider_file"
    fi
    return 1
  fi

  _ai_complete_prompt_file "$prompt_file" "$summary_file" "$provider_file"
}

# Complete a prompt passed as a string. Prints the reply to stdout and, when
# PROVIDER_FILE is given, writes the provider label to that file.
ai_complete() {
  local prompt="${1:-}"
  local provider_file="${2:-}"
  local workdir summary_file

  workdir=$(mktemp -d)
  printf '%s' "$prompt" > "$workdir/prompt.txt"
  summary_file="$workdir/summary.txt"

  _ai_complete_prompt_file "$workdir/prompt.txt" "$summary_file" "$provider_file"
  cat "$summary_file"
  rm -rf "$workdir"
  return 0
}
