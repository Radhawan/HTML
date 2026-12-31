# Tests and measurements

## Run

```sh
cd backend && pip install -e '.[dev]'
pytest                                       # everything; "-m 'not slow'" leaves out performance and queue tests
ruff check .
python -m fwaudit.evaluate ../samples        # detection against the expected findings
cd ../frontend && npm ci
npm run typecheck && npm test
npm run build && npx playwright test --trace off      # PYTHON=/path/to/venv/bin/python if needed
```

`TEST_DATABASE_URL=postgresql+psycopg://user:password@host/db` runs the API tests on PostgreSQL. **All tables in that database are deleted.**

| Tests | What they check |
|---|---|
| `engine/test_checks.py` | Pairs of configurations: one that must trigger a check and one that must not. Checks without a pair are covered by the samples: the vulnerable ones must trigger them, the hardened ones must not. A test makes sure that no check is without coverage |
| `engine/test_fortios_parser.py`, `test_asa.py` | Syntax, defaults, line numbers, versions, damaged and hostile files, redaction of secrets |
| `engine/test_relations_oracle.py` | Shadowing results against a simple packet-by-packet evaluation of random rulebases |
| `engine/test_sets.py`, `test_index.py` | The set algebra, with generated cases |
| `engine/test_ground_truth.py` | Complete results for the samples |
| `engine/test_catalog_remediation.py` | Texts in both languages, real control IDs, commands only with documented parameters, no injection through names |
| `engine/test_sandbox.py` | Limits of the analysis process |
| `engine/test_performance.py` | Thousands of rules, worst cases |
| `api/` | Workflow, roles, sessions, CSRF, uploads, isolation of organisations, encryption, key rotation, exports, reports |
| `api/test_pdf.py` | English and Arabic PDF: text, fonts, direction, page count, hostile names |
| `integration/test_queue.py` | Web server, Redis and worker as separate processes |
| `integration/test_deployment.py` | A running deployment through HTTPS |
| `frontend/e2e` | The workflow in a browser, both languages, phone width, HTML report |

## Results on 31 December 2026

**Detection on the synthetic samples**

| Sample | Expected findings | Found | Missed | Unexpected | Relevant lines analysed |
|---|---|---|---|---|---|
| fortios/branch-vulnerable | 97 | 97 | 0 | 0 | 94.7 % |
| fortios/dc-multi-vdom | 11 | 11 | 0 | 0 | 100 % |
| fortios/hq-hardened | 0 | 0 | 0 | 0 | 94.6 % |
| cisco_asa/branch-vulnerable | 74 | 74 | 0 | 0 | 85.2 % |
| cisco_asa/hq-hardened | 1 | 1 | 0 | 0 | 84.1 % |

**These numbers are not an accuracy rate.** The samples, the expected findings and the checks were written by the same author. The table shows that nothing has changed unintentionally. It says nothing about files from real networks. To measure accuracy, let an experienced engineer list the findings of real, independent configurations and add them as `*.expected.yaml`.

**Speed and memory** (4 CPU cores, generated FortiOS files, each rule with random objects)

| Rules | Time | Memory |
|---|---|---|
| 1,000 | 0.6 s | 58 MiB |
| 4,000 | 2.5 s | 125 MiB |
| 10,000 | 9 s | below the limit of 1,536 MiB |
| 20,000 | 21 s | below the limit |
| 50,000 | 71 s | below the limit |

The three larger sizes were measured at the same time on the same computer, including the start of the process.

**Deployment.** The images were built and the complete stack was run on Docker 29: workflow over HTTPS with an internal and with an own certificate, no route to the internet from the web server and the worker, read-only file systems, ClamAV with the EICAR test file, backup, restore, and key rotation.

## Not tested

- Real configurations from production devices
- Commands on real firewalls
- FortiOS 6.x, 7.2, 7.6 and 8.0 files
- Public certificates through ACME, Docker on other platforms than x86-64 Linux
- A real AI endpoint; the tests use a stand-in
- An independent penetration test of the platform
