#!/usr/bin/env bash
# Normalise AI provider keys before they are used in a request.
#
# GitHub secrets are stored byte-for-byte. A key pasted from a terminal
# (`pbpaste`, `echo sk-... | clip`) or pushed with `gh secret set NAME < file`
# very often ends in a newline, and that newline is stored as part of the
# secret. It is invisible everywhere except in the request it builds.
#
# For a key sent in a *header* this is not harmless: curl writes the LF raw,
# and an LF TERMINATES the header block. Everything curl writes after it - the
# remaining headers and the JSON body - is then read by the server as the
# request body:
#
#   Authorization: Bearer sk-xxxx\n
#   \r\n                                  <- server: headers end here
#   Content-Length: 7887
#   \r\n
#   {"model": "deepseek-flash", ...}       <- server: this is the "body"
#
# Authentication still succeeds, because the Authorization header itself was
# well formed. The body is not JSON, so the reply is a 400 saying exactly:
#   Failed to parse the request body as JSON: expected value at line 1 column 1
# That is the error every DeepSeek call produced in runs #70 and #71.
#
# For a key sent in a *query string* (the Gemini calls) the same newline lands
# inside the request line instead, so curl builds a broken request and the call
# fails silently - which is why Gemini was skipped without a word.
#
# This trims CR/LF/outer whitespace from each key, in place, reports which keys
# were dirty (lengths only, never values), and unsets any key that still has
# whitespace inside it so the provider chain falls through to a working key
# instead of failing the step.
#
# Sourced as the first line of every step that talks to an AI provider.

_ai_trim_key() {
  local name="$1" val original
  val="${!name-}"
  [ -n "$val" ] || return 0

  original="$val"
  val="${val//$'\r'/}"
  val="${val//$'\n'/}"
  val="${val#"${val%%[![:space:]]*}"}"   # leading whitespace
  val="${val%"${val##*[![:space:]]}"}"   # trailing whitespace

  if [ "$val" != "$original" ]; then
    echo "ai_keys: stripped whitespace/newline from $name (${#original} -> ${#val} chars)"
  fi

  # Whitespace left in the middle is a paste error, not a transport quirk.
  # Drop the key rather than send a request that cannot work, so the next
  # provider in the chain gets a turn.
  if [[ "$val" == *[[:space:]]* ]]; then
    echo "::warning::ai_keys: $name still contains whitespace after trimming - ignoring this key. Re-set it with: gh secret set $name --body \"\$(tr -d '[:space:]' < keyfile)\""
    printf -v "$name" '%s' ""
    return 0
  fi

  printf -v "$name" '%s' "$val"
}

for _ai_key in GEMINI_API_KEY GEMINI_API_KEY_2 GEMINI_API_KEY_3 \
               AGENTROUTER_API_KEY \
               DEEPSEEK_OPENCODE_API_KEY DEEPSEEK_OPENCODE_KEY DEEPSEEK_API_KEY \
               COHERE_API_KEY COHERE_API_KEY_2 COHERE_API_KEY_3; do
  _ai_trim_key "$_ai_key"
done
unset _ai_key

# Either secret name works for the OpenCode Console key; when both are set,
# the newer DEEPSEEK_OPENCODE_API_KEY wins. Alias it into DEEPSEEK_OPENCODE_KEY
# so the helper has a single variable to read.
if [ -n "${DEEPSEEK_OPENCODE_API_KEY:-}" ]; then
  DEEPSEEK_OPENCODE_KEY="$DEEPSEEK_OPENCODE_API_KEY"
fi

# Lengths only - never the values. A key that survives trimming but is still
# rejected is a key problem (revoked, wrong project, quota), not a transport
# problem, and the provider's own error message will say which.
echo "ai_keys: gemini=${#GEMINI_API_KEY}/${#GEMINI_API_KEY_2}/${#GEMINI_API_KEY_3} agentrouter=${#AGENTROUTER_API_KEY} deepseek_opencode=${#DEEPSEEK_OPENCODE_KEY} deepseek_opencode_api=${#DEEPSEEK_OPENCODE_API_KEY} deepseek=${#DEEPSEEK_API_KEY} cohere=${#COHERE_API_KEY}/${#COHERE_API_KEY_2}/${#COHERE_API_KEY_3} chars"
