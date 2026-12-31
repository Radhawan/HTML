# Developer guide

## Two layers

`fwaudit` is the engine: bytes in, `AuditResult` out. It does not import web, database or network code, holds no secrets, and gives the same result for the same input. `app` is the platform. It runs the engine in a limited process and stores the result. Keep this border.

```
bytes ─> decode ─> detect ─> parse ─> FirewallConfig ─> modules ─> findings ─> scoring, remediation ─> AuditResult
         parsers/base.py     parsers/<vendor>/          analysis/              scoring.py, remediation/
```

| Module | Content |
|---|---|
| `model.py` | Vendor-neutral configuration. Every object has a `SourceRef` (lines, path); every setting has an origin: written in the file, documented default, or unknown |
| `sets.py` | Exact sets of addresses, ports, protocols, names; boxes; proof that a box is covered by others |
| `analysis/base.py` | `Context` with resolved rules, zones and NAT links; `Finding`, `CheckOutcome`, `Module` |
| `analysis/*.py` | One file per area, functions registered with `@module` |
| `catalog/*.yaml` | All texts in English and Arabic, control mappings, highest severity per check |
| `remediation/<vendor>.py` | Commands per check |
| `custom.py` | Rules of an organisation |
| `sandbox.py` | Worker process and command line |

Principles that the tests enforce:

1. A line that is not understood is reported, never dropped.
2. Missing information gives `not_assessable`, not a finding and not "no issue".
3. Findings contain parameters, not sentences. The catalogue makes the sentences, in both languages.
4. A command is only written when its syntax was checked against the vendor's reference. Decisions are `<PLACEHOLDER>`.
5. A shadowed rule is a proof. FQDN and other opaque objects never support one.

## Set up

```sh
cd backend && python -m venv .venv && . .venv/bin/activate && pip install -e '.[dev]'
cd ../frontend && npm ci && npm run dev          # proxies /api to port 8000
```

Start the backend as described in [installation](installation.md#without-docker). In development mode the API description is at `/api/docs`.

## Add a check

1. Add the texts to the fitting `catalog/*.yaml`. The keys are explained at the top of `rules.yaml`. `map` lists controls from `_frameworks.yaml`; every control needs a source and a reason.
2. Register the ID in the `@module` line and write the check:

   ```python
   @module("example", "RULE_EXAMPLE")
   def example(ctx: Context) -> None:
       for v in ctx.allow:                                   # active allow rules, resolved
           if v.svc.is_any and v.inbound:
               x, kind, reason = ctx.exposure(v)
               ctx.add("RULE_EXAMPLE", ctx.rule_subject(v.r), impact=.7, exploit=.6, exposure=x, exposure_kind=kind,
                       refs=[v.r.ref], view=v, params={"rule": v.r.id})
   ```

   When the file cannot answer the question, call `ctx.na(["RULE_EXAMPLE"], "na_setting", "name of the setting")`.
3. Optional: add commands to `COMMANDS` in `remediation/<vendor>.py`. New FortiOS parameters must be added to `fortios_params.json` from the CLI reference.
4. Add a positive and a negative case to `CASES` in `tests/engine/test_checks.py`. A test fails when a check appears neither in a test nor in the expectations of a sample.
5. Update `samples/*.expected.yaml` if a sample is affected. Decide whether the new finding is right before you change the expectation.

## Add a vendor

1. Create `parsers/<vendor>/parser.py` with a class that implements `Parser` from `parsers/base.py`:
   - `detect(src)` returns a `Detection` with confidence and the lines it is based on
   - `parse(src)` returns a `FirewallConfig` with a complete `ParseReport`
   - `redact(lines)` masks secrets and keeps the number of lines
2. Add it to `registry()` and remove the entry from `_UNSUPPORTED`.
3. Set `capabilities` to what the parser delivers. Checks without the capability say "not assessable".
4. Describe rule order through `SecurityRule.ruleset` and `position`. The first match wins within a rule set. A vendor with another evaluation needs changes in `analysis/relations.py`.
5. Add wording to `catalog/_vendors.yaml` where the general text does not fit, and commands in `remediation/`.
6. Add samples with intended problems and a hardened one, both with `.expected.yaml`, and parser tests including damaged files.
7. Update [vendor-matrix.md](vendor-matrix.md), and the vendor names in `app/api/audits.py` and `frontend/src/lib/i18n.tsx`.

## Scoring

`technical = 100 × (0.45 × impact + 0.25 × exploitability + 0.30 × exposure) × (1 − mitigation)`, each factor from 0 to 1 with a stated reason. Severity follows from the technical score: 85 critical, 65 high, 40 medium, 15 low. `business` multiplies it with the criticality of the firewall and the sensitivity of the networks. A check can have a highest severity in the catalogue. Weights, limits and thresholds are part of the risk policy.

## Platform

| File | |
|---|---|
| `api/*.py` | Routes. Roles are parameters: `Viewer`, `Analyst`, `Auditor`, `Admin` |
| `security.py` | Passwords, sessions, CSRF, rate limits, upload checks |
| `jobs.py`, `worker.py` | Audits and reports, through Celery or threads |
| `crypto.py` | Column types `EncryptedBytes`, `EncryptedJSON` |
| `activity.py` | `record()` for everything that changes data |
| `present.py`, `compare.py` | Views of the model, comparison |
| `reporting/` | One data structure for all formats; HTML template for HTML and PDF |

Errors are codes, for example `{"detail": {"code": "name_exists"}}`. The interface translates them (`e_…` in `strings.ts`).

**Database changes:** change `models.py`, then `alembic revision --autogenerate -m "…"`, read the result, and test `upgrade` and `downgrade` on PostgreSQL.

**Interface:** texts are pairs in `strings.ts`, `[English, Arabic]`; the type checker finds missing keys. Use logical CSS properties (`ms-`, `ps-`, `text-start`), and `<Code>` for identifiers so that they stay left to right in Arabic.

**Dependencies:** after a change in `pyproject.toml`, update `requirements.lock` with the command in its first lines.
