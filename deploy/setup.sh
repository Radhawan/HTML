#!/bin/sh
# Prepares a deployment: creates the secrets and the .env file. Existing files are never changed.
# usage: deploy/setup.sh [host name of the platform]
set -eu
cd "$(dirname "$0")/.."
umask 077
mkdir -p deploy/secrets/tls
chmod 700 deploy/secrets                       # only this account can enter; inside, files stay readable for the container users
chmod 755 deploy/secrets/tls
new() {                                        # name, number of random bytes, encoding
	f=deploy/secrets/$1
	if [ -s "$f" ]; then echo "kept     $f"; return; fi
	case $3 in
		base64) openssl rand -base64 "$2" | tr -d '\n' > "$f" ;;
		hex) openssl rand -hex "$2" | tr -d '\n' > "$f" ;;
	esac
	chmod 444 "$f"
	echo "created  $f"
}
new master_key 32 base64
new db_password 24 hex
new redis_password 24 hex
if [ -e .env ]; then
	echo "kept     .env"
else
	host=${1:-}
	if [ -z "$host" ]; then printf 'Host name of the platform [localhost]: '; read -r host || true; fi
	sed "s|^SOOR_HOST=.*|SOOR_HOST=${host:-localhost}|" deploy/env.example > .env
	echo "created  .env"
fi
cat <<'T'

Copy deploy/secrets/master_key to a safe place that is separate from the database backups.
Without it, stored configurations, findings and reports cannot be read any more.

Next:
  docker compose up -d --build
  docker compose exec web python -m app.cli create-admin --email you@example.com --name "Your name" --organization "Your organisation"
T
