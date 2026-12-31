#!/bin/sh
# Encrypts all stored data with a new master key. The platform is restarted twice.
# If the script stops half way, run it again: the key file keeps every key that is still needed.
set -eu
cd "$(dirname "$0")/.."
f=deploy/secrets/master_key
umask 077
put() { chmod 444 "$f.new"; mv -f "$f.new" "$f"; }
restart() { docker compose up -d --no-build --no-deps --force-recreate --wait web worker; }

{ openssl rand -base64 32; cat "$f"; echo; } | sed '/^$/d' > "$f.new"; put     # new key first, old keys stay readable
restart
docker compose exec -T web python -m app.cli rotate-keys
head -n 1 "$f" > "$f.new"; put                                                 # the old keys are no longer needed
restart
docker compose exec -T web python -m app.cli verify-log
echo "Copy $f to your safe place. Keep the old key as long as you keep older backups."
