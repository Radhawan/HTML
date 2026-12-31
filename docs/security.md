# Security architecture

A firewall configuration is a map for an attacker. This document describes how Soor protects it, and what remains your task.

## Trust boundaries

```
 browser ──HTTPS──> proxy ──> web server ──> PostgreSQL        networks "app" and "data":
                    (edge)        │   └────> Redis              no route to the internet
                                  │
                              worker ──pipe──> analysis process
                                               no network, no files, no environment,
                                               memory and time limits
```

- Only the proxy is reachable from outside.
- The uploaded file is untrusted. It is parsed in a process that ends after each audit.
- The database and Redis are not trusted with readable configurations: the application encrypts them first.

## Uploaded configurations

| Threat | Measure |
|---|---|
| Commands in the file | Nothing is ever executed. Text is parsed into a model. |
| Archive, binary or damaged file | Refused with a reason: signatures, NUL bytes, control characters, encoding, line length |
| Oversized upload | Limit checked before the body is accepted; requests without a declared length are refused; bodies above 1 MB need a valid session |
| Parser exploit, endless loop, memory exhaustion | Separate process with an empty environment, `RLIMIT_AS`, `RLIMIT_CPU`, `RLIMIT_NPROC` 0, `RLIMIT_FSIZE` 0, and an audit hook that refuses sockets, processes and writing. The depth of nesting is limited and groups that contain themselves are detected. |
| Path traversal | File names are shown, never used as a path. Contents are stored in the database, not in the file system. |
| Malware | Optional ClamAV scan of uploads and evidence; fails closed |
| HTML or script in object names | React escapes, reports are rendered with automatic escaping, `script-src 'self'`; tests with hostile names |
| Formula injection in CSV | Cells that start with `=`, `+`, `-`, `@` are neutralised |
| Text direction tricks | Control characters for bidirectional text are removed from names and commands |
| Command injection through names | Names in remediation commands are quoted for the vendor's command line and cleaned |
| Requests from the PDF renderer | The renderer has no access to URLs or files |

**Passwords, keys and communities** in the configuration are masked before anything is stored in a finding or shown. The original file is kept encrypted, because a new analysis needs it. The interface and the API only return the masked version; there is no function to download the original.

## Accounts and sessions

- Passwords: Argon2id, at least 12 characters, common words and the own address are refused.
- One-time codes (TOTP) with protection against replay. Mandatory for administrators in the container deployment.
- Five failed attempts lock the account for 15 minutes; login is also limited by address. Unknown accounts, wrong passwords and locked accounts get the same answer in the same time.
- Sessions are random tokens. The database holds only their hash. Cookie: `__Host-`, `Secure`, `HttpOnly`, `SameSite=Strict`. End after 10 hours or 30 minutes without activity, and at once after a password change, role change or deactivation.
- Every change needs a CSRF token and a matching `Origin`.

| Role | Rights |
|---|---|
| Viewer | Read audits, findings and reports |
| Analyst | Also: status, assignment, comments, evidence |
| Auditor | Also: upload, delete, reports, accept risks, risk policy, own rules |
| Administrator | Also: users, sessions, activity log, AI switch |

Each query is limited to the organisation of the user. Tests request the objects of another organisation and expect "not found".

## Encryption at rest

AES-256-GCM with a key that is not in the database. Each value is bound to its table and column, so it cannot be moved. The key identifier is stored with the value; rotation is supported.

| Encrypted | Not encrypted |
|---|---|
| Configuration files | Names of firewalls, audits and users, e-mail addresses |
| Parsed model, details and evidence of findings | Severity, score, check, status, dates |
| Comments, evidence files, reports | **Rule identifiers, rule names and zone names**, needed for search and filters |
| One-time code secrets, keys of the activity log, sensitive networks | Own audit rules, risk policy, activity log, file names |

Somebody with only the database or a backup learns which kinds of problems a firewall has and how its rules are named, but no addresses, no services and no configuration text. If this is too much for you, encrypt the disk and the backups as well.

## Encryption in transit

TLS 1.2 or 1.3 at the proxy, HSTS. Between the containers of one host the connections are not encrypted; they do not leave the host. If you use a database on another server, set `sslmode=verify-full` in `FWA_DATABASE_URL`.

## Activity log

Logins, uploads, deletions, status changes, reports, downloads and settings are recorded with user, address and time. Every entry contains an HMAC over its content and the entry before it, with a key per organisation that is itself encrypted. *Settings, Activity log, Check integrity* or `verify-log` finds changed entries and entries removed from the middle. Removing the newest entries cannot be detected from the log alone; compare the number of entries with a backup.

## Containers

Unprivileged user, read-only file system, no capabilities, `no-new-privileges`, limits for memory and processes. Python packages are installed with exact versions and hashes. Base images use version tags; pin them by digest if your policy asks for it.

Secrets are files, not environment variables. They are readable inside the containers that need them. On the host, only the account that owns `deploy/secrets` can reach them.

## AI explanations

Off by default, and the platform is complete without them. When enabled:

- The model receives one finding that the engine has already produced, with every name, address and value from the configuration replaced by a neutral word. It never receives configuration text.
- Only local and private addresses are accepted unless the operator sets `FWA_AI_ALLOW_EXTERNAL=true`.
- The answer is labelled as AI text, names the finding and the configuration lines it is based on, and is not stored. Lines that look like device commands are removed.
- The model cannot create findings, change severities or influence reports.

## Deletion

Deleting an audit removes its findings, comments, evidence and reports, and the configuration if no other audit uses it. Deleting a firewall removes all of its audits. Older backups still contain the data. Reports are deleted after `FWA_REPORT_RETENTION_DAYS`.

## Your tasks

- Keep the master key apart from the backups, and test a restore.
- Restrict access to the platform to the networks of the people who use it.
- Update the images regularly: `docker compose build --pull`.
- Treat exported reports as confidential. Soor cannot protect them after the download.
- Have the installation tested before you use it for the data of others. No independent penetration test has been done.

## Report a vulnerability

Send details to the maintainers of this repository in private, not as a public issue. Never attach a real configuration.
