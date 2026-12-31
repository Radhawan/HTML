#!/bin/sh
# Writes a compressed copy of the database. usage: deploy/backup.sh [target directory]
# Configurations, findings, comments, evidence and reports are encrypted in it; names, e-mail
# addresses, severities and the activity log are not. The master key is not part of the backup.
set -eu
cd "$(dirname "$0")/.."
dir=${1:-backups}
umask 077
mkdir -p "$dir"
out=$dir/soor-$(date -u +%Y%m%dT%H%M%SZ).dump
trap 'rm -f "$out.part"' EXIT
docker compose exec -T db pg_dump -U soor -d soor -Fc > "$out.part"
docker compose exec -T db pg_restore --list < "$out.part" > /dev/null      # the archive is complete and readable
mv "$out.part" "$out"
echo "$out"
