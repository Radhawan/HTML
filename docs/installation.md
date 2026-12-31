# Installation and operation

## Requirements

- Linux server with Docker and the Compose plugin. Tested with Docker 29; older versions were not tested
- Suggested: 4 CPU cores and 8 GB of memory for two parallel jobs, or 2 cores and 4 GB with `FWA_MAX_PARALLEL_JOBS=1` for small rulebases. This is an estimate from the [measurements](testing.md#results-on-31-december-2026), not a load test
- A host name that points to the server

## Install

```sh
./deploy/setup.sh soor.example.com
docker compose up -d --build
docker compose exec web python -m app.cli create-admin --email you@example.com --name "Your name" --organization "Your organisation"
```

`setup.sh` creates `.env` and three files in `deploy/secrets`: the master key, the database password and the Redis password. It never changes files that exist.

**Copy `deploy/secrets/master_key` to a safe place now.** It encrypts all configurations, findings and reports. If it is lost, they cannot be recovered, not even from a backup.

The first administrator signs in with the password you entered and must set up a one-time code (`FWA_REQUIRE_MFA_FOR_ADMINS=true`). Other users are added under *Settings, Users*; they get a temporary password.

### Certificate

Set `SOOR_TLS` in `.env`, then run `docker compose up -d`.

| Value | Meaning |
|---|---|
| `internal` | Soor creates its own certificate authority. Works offline. Distribute the root certificate to the browsers: `docker compose cp proxy:/data/caddy/pki/authorities/local/root.crt .` |
| `/certs/cert.pem /certs/key.pem` | Your certificate. Put both files in `deploy/secrets/tls` and run `chmod 444` on them. The parent directory is closed to other accounts. |
| `admin@example.com` | Public certificate through ACME. Needs internet access and a public name. |

### Server without internet

Build on a computer with internet access and carry the images over:

```sh
docker compose build
docker save soor:1.0.0 caddy:2-alpine postgres:17-alpine redis:8-alpine | gzip > soor-images.tar.gz
# on the server
gunzip -c soor-images.tar.gz | docker load
docker compose up -d --no-build
```

At run time nothing needs the internet. The web server and the worker are in networks without a route to it.

### Build behind a proxy that inspects TLS

```sh
docker build --secret id=ca,src=/path/to/ca.pem --build-arg HTTPS_PROXY=http://proxy.example.com:3128 -t soor:1.0.0 .
```

The certificate is used during the build only.

## Settings

`.env` holds the settings you are likely to change; `deploy/env.example` explains them. All settings of the application use the prefix `FWA_` and are defined in `backend/app/config.py`.

| Setting | Default | |
|---|---|---|
| `SOOR_HOST` | | Name in the address bar. Requests for other names are refused. |
| `SOOR_HTTPS_PORT`, `SOOR_HTTP_PORT` | 443, 80 | HTTP only redirects |
| `FWA_REQUIRE_MFA_FOR_ADMINS` | true | |
| `FWA_SESSION_HOURS`, `FWA_SESSION_IDLE_MINUTES` | 10, 30 | |
| `FWA_MAX_UPLOAD_MB` | 25 | Up to 200 |
| `FWA_MAX_PARALLEL_JOBS` | 2 | Audits and reports at the same time |
| `FWA_ANALYSIS_TIMEOUT_S`, `FWA_ANALYSIS_MEMORY_MB` | 300, 1536 | Limits of one analysis |
| `SOOR_WORKER_MEMORY` | 4g | Limit of the worker container |
| `FWA_REPORT_RETENTION_DAYS` | 90 | Older reports are deleted every hour |

### Malware scanner

Remove the comment signs in front of `COMPOSE_PROFILES=scanner` and `FWA_CLAMAV_HOST=clamav` in `.env` and run `docker compose up -d`. Plan extra memory for ClamAV, which keeps its signatures in memory (estimate: 2 GB). Uploads and evidence files are then scanned, and refused while the scanner cannot be reached. The scanner container has internet access for signature updates; it has no access to the database.

### AI explanations (optional)

Off by default. Two switches are needed: you configure an endpoint with the OpenAI-compatible chat interface, and an administrator turns it on under *Settings, AI*. Without `FWA_AI_ALLOW_EXTERNAL=true` only local and private addresses are accepted. Create `compose.override.yaml`:

```yaml
services:
  web:
    environment:
      FWA_AI_URL: http://llm:8000/v1/chat/completions
      FWA_AI_MODEL: your-model
  llm:                       # your model server, in the internal network
    image: your-model-server
    networks: [app]
```

See [security](security.md#ai-explanations) for what is sent.

## Operation

### Check

```sh
docker compose ps
curl -s https://soor.example.com/api/health          # {"ok":true,"database":true,"queue":true}
docker compose logs --since 1h web worker proxy
```

The proxy writes an access log with client addresses, without cookies or tokens. The application does not write configuration text to its logs.

### Backup and restore

```sh
./deploy/backup.sh /srv/backup            # prints the name of the new file
./deploy/restore.sh /srv/backup/soor-20261231T175408Z.dump --yes
```

Run the backup from cron, for example `15 2 * * * cd /opt/soor && ./deploy/backup.sh /srv/backup`, and copy the files to another system. The script does not delete old files. Keep the master key apart from the backups. Configurations, findings details, comments, evidence and reports are encrypted in the file; [some fields are not](security.md#encryption-at-rest).

A restore replaces the database, updates the schema if the backup is older, and checks the activity log. It needs the master key that was in use when the backup was made. Practise it once before you need it.

### Change the master key

```sh
./deploy/rotate-key.sh
```

Encrypts all data with a new key and restarts the web server and the worker twice. Keep the old key as long as you keep backups that were made with it.

### Update

```sh
./deploy/backup.sh /srv/backup
git pull
docker compose up -d --build
```

The `migrate` service updates the database before the new version starts. Existing audits keep the engine version that produced them; use *Analyse again* to apply new checks.

### Command line

`docker compose exec web python -m app.cli <command>`

| Command | |
|---|---|
| `create-admin` | First administrator, or an administrator of another organisation |
| `reset-password --email … [--reset-mfa]` | When nobody can sign in |
| `verify-log` | Checks the hash chain of the activity log; exit code 1 if it is broken |
| `rotate-keys`, `migrate`, `cleanup`, `generate-key` | Used by the scripts |

### Test the deployment

`backend/tests/integration/test_deployment.py` runs the complete workflow against a running installation. Use an account of a separate test organisation without a second factor.

## Without Docker

For development or a small installation. Needs Python 3.12 or later, Node 22 for the interface, and Pango for PDF files (`libpango-1.0-0 libpangoft2-1.0-0 libharfbuzz-subset0`).

```sh
cd frontend && npm ci && npm run build && cd ../backend
python -m venv .venv && . .venv/bin/activate && pip install .
export FWA_ENV=development FWA_COOKIE_SECURE=false FWA_STATIC_DIR=../frontend/dist
python -m app.cli migrate
python -m app.cli create-admin --email you@example.com --name "Your name" --organization "Your organisation"
uvicorn app.main:app --port 8000
```

This uses SQLite and runs jobs inside the web process. In development mode a master key is created in `data/master.key`. For production set `FWA_ENV=production`, provide the key and HTTPS, and use PostgreSQL; add Redis and `celery -A app.worker worker --beat` when you need more than one web process.
