#!/bin/sh
# Replaces the content of the database with a backup. usage: deploy/restore.sh <file> --yes
set -eu
cd "$(dirname "$0")/.."
file=${1:?usage: deploy/restore.sh <file> --yes}
[ "${2:-}" = --yes ] || { echo "This deletes the current database content. Add --yes to continue." >&2; exit 1; }
docker compose exec -T db pg_restore --list < "$file" > /dev/null || { echo "not a readable backup: $file" >&2; exit 1; }
docker compose stop proxy web worker
docker compose exec -T db pg_restore -U soor -d soor --clean --if-exists --no-owner --single-transaction --exit-on-error < "$file"
docker compose run --rm migrate                                            # an older backup gets the current schema
docker compose up -d --no-build
docker compose exec -T web python -m app.cli verify-log                    # needs the right master key
