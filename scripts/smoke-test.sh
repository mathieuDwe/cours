#!/usr/bin/env bash
set -euo pipefail

API_URL="${API_URL:-http://localhost:8000}"
FRONTEND_URL="${FRONTEND_URL:-http://localhost:3000}"

printf 'Testing backend health at %s/health\n' "$API_URL"
curl -fsS "$API_URL/health" | python3 -m json.tool

printf 'Testing backend safety config at %s/api/config/safety\n' "$API_URL"
curl -fsS "$API_URL/api/config/safety" | python3 -m json.tool

printf 'Testing frontend at %s\n' "$FRONTEND_URL"
curl -fsS "$FRONTEND_URL" >/dev/null

printf 'Smoke test OK\n'
