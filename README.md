# Soor | سور

Soor reviews firewall configuration files. You upload the backup of a firewall; Soor reads every line, checks the rules one by one and against each other, and reports what is wrong, where it is in the file, why it matters and how to fix it. The interface and the reports exist in English and Arabic (right to left).

**Supported:** Fortinet FortiGate (FortiOS). Cisco ASA 8.3 and later is supported with a smaller scope. Palo Alto, Firepower, Check Point, Sophos, Juniper SRX and MikroTik files are recognised and refused with an explanation; there is no parser for them yet. See the [vendor matrix](docs/vendor-matrix.md).

> A result without findings does not prove that a firewall is secure. Soor sees one file. Every audit shows how much of that file was analysed and which checks could not be answered.

## What it does

- **124 checks** in eleven areas: rules, rule relationships, NAT, objects, services, segmentation, management access, VPN, logging, high availability and the device itself.
- **Proof for "shadowed" and "duplicate".** Rules are compared as exact sets of addresses, ports, users and applications, in the order the firewall evaluates them.
- **Evidence for every finding:** file line, original text, affected rule, related rule, reason for the score, and whether the issue is confirmed or a potential risk.
- **Remediation** with FortiOS or ASA commands, verification, operational impact and rollback. Decisions that only you can take are shown as `<PLACEHOLDER>`.
- **Work on findings:** status, assignment, due date, comments, evidence files, risk acceptance with an end date. Handling is carried over to the next audit of the same firewall.
- **Comparison** of two configurations: changed rules, objects, NAT and settings, new and resolved findings.
- **Reports** as PDF, HTML, JSON and CSV in both languages; six kinds, 25 sections.
- **Mapping** to NIST SP 800-53, NIST CSF 2.0, NIST SP 800-41, CIS Controls and MITRE ATT&CK. A mapping, not a certification.
- **Own rules and risk policy** per organisation.
- **Runs without internet.** Configurations are encrypted in the database, analysed in a separate limited process and never leave the server.

## Start

You need Docker with Compose 2.24 or later.

```sh
./deploy/setup.sh soor.example.com          # creates secrets and .env; use "localhost" to try it
docker compose up -d --build
docker compose exec web python -m app.cli create-admin --email you@example.com --name "Your name" --organization "Your organisation"
```

Open `https://soor.example.com` and upload `samples/fortios/branch-vulnerable.conf` for a first look. Details, certificates and offline installation: [installation](docs/installation.md).

Without the platform, the engine also works on the command line:

```sh
cd backend && pip install . && python -m fwaudit.sandbox --help
```

## Documentation

| | |
|---|---|
| [Installation and operation](docs/installation.md) | Deployment, settings, backup, key rotation, updates |
| [User guide](docs/user-guide.md), [دليل المستخدم](docs/user-guide.ar.md) | From upload to report |
| [Security architecture](docs/security.md) | Trust boundaries, encryption, threats, what is not covered |
| [Developer guide](docs/developer-guide.md) | Structure, interfaces, how to add a check or a vendor |
| [Vendor matrix](docs/vendor-matrix.md) | Versions, sections and commands that are read |
| [Known limitations](docs/known-limitations.md) | Read this before you rely on a result |
| [Tests and measurements](docs/testing.md) | What was tested, with numbers and their limits |
| [Roadmap](docs/roadmap.md) | What exists and what does not |

## Layout

```
backend/fwaudit   audit engine: parsers, model, analysis, catalogue, remediation (no web, database or network code)
backend/app       platform: API, login, jobs, storage, reports, command line
backend/tests     engine, API, PDF, queue, performance and deployment tests
frontend          web interface (React, TypeScript, Tailwind)
samples           synthetic configurations with the expected findings
deploy            setup, backup, restore and key rotation
```

The fonts IBM Plex Sans Arabic and IBM Plex Mono are included under the SIL Open Font License.
