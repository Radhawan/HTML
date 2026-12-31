#!/usr/bin/env bash
# Starts the platform with a temporary database and one administrator. Everything is removed on exit.
set -euo pipefail
here=$(cd "$(dirname "$0")/.." && pwd)
dir=$(mktemp -d)
trap 'kill "${pid:-}" 2>/dev/null || true; rm -rf "$dir"' EXIT INT TERM
py=${PYTHON:-python3}
cd "$here/../backend"
export FWA_ENV=development FWA_COOKIE_SECURE=false FWA_DATA_DIR="$dir/data" FWA_DATABASE_URL="sqlite:///$dir/e2e.db" FWA_STATIC_DIR="$here/dist" FWA_ADMIN_PASSWORD='e2e only: brick by brick'
FWA_MASTER_KEY=$("$py" -m app.cli generate-key | tail -1); export FWA_MASTER_KEY
"$py" -m app.cli migrate
"$py" -m app.cli create-admin --email admin@example.com --name Admin --organization Example
"$py" -m uvicorn app.main:app --port "$1" --log-level warning & pid=$!
wait "$pid"
