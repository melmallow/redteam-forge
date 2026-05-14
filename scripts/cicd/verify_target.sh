#!/usr/bin/env bash
# verify_target.sh — Validate and probe a target URL before an adversarial scan.
# Usage: ./scripts/cicd/verify_target.sh <TARGET_URL>
#
# Environment variables (optional):
#   ALLOWED_TARGET_HOSTS  Comma-separated list of permitted hostnames.
#                         If set, the target's hostname must match one of them.

set -euo pipefail

TARGET_URL="${1:-}"

# --- 1. Non-empty check ---
if [[ -z "$TARGET_URL" ]]; then
    echo "ERROR: No target URL provided."
    echo "Usage: $0 <TARGET_URL>"
    exit 1
fi

# --- 2. HTTPS check ---
if [[ "$TARGET_URL" != https://* ]]; then
    echo "ERROR: Target URL must start with https:// (got: $TARGET_URL)"
    exit 1
fi

# --- 3. Extract hostname ---
# Strip the scheme, then everything after the first /
hostname="${TARGET_URL#https://}"
hostname="${hostname%%/*}"
# Strip port if present
hostname="${hostname%%:*}"

if [[ -z "$hostname" ]]; then
    echo "ERROR: Could not parse hostname from URL: $TARGET_URL"
    exit 1
fi

# --- 4. Allowed-hosts check ---
if [[ -n "${ALLOWED_TARGET_HOSTS:-}" ]]; then
    IFS=',' read -ra allowed <<< "$ALLOWED_TARGET_HOSTS"
    match_found=false
    for allowed_host in "${allowed[@]}"; do
        # Trim whitespace
        allowed_host="$(echo "$allowed_host" | xargs)"
        if [[ "$hostname" == "$allowed_host" ]]; then
            match_found=true
            break
        fi
    done
    if [[ "$match_found" != "true" ]]; then
        echo "ERROR: Hostname '$hostname' is not in ALLOWED_TARGET_HOSTS ($ALLOWED_TARGET_HOSTS)"
        exit 1
    fi
fi

# --- 5. Reachability check (HTTP HEAD, 10-second timeout) ---
echo "Verifying target is reachable: $TARGET_URL"
http_code=$(curl -s -o /dev/null -w "%{http_code}" --head --max-time 10 "$TARGET_URL" 2>&1) || {
    echo "ERROR: Target unreachable — curl failed for $TARGET_URL"
    exit 1
}

if [[ "$http_code" -ge 200 && "$http_code" -lt 500 ]]; then
    echo "SUCCESS: Target $TARGET_URL is reachable (HTTP $http_code)"
    exit 0
else
    echo "ERROR: Target returned unexpected HTTP status $http_code"
    exit 1
fi
