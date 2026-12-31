# Roadmap

## Available

| | |
|---|---|
| Several firewalls | Overview across all firewalls, filters, criticality, environment, sensitive networks |
| Separate organisations | Data, users, keys of the activity log, policies and own rules are separate; isolation is tested |
| Audit history | Every configuration version, trend of the posture score, handling carried over |
| Drift | Comparison of any two audits, new and resolved findings |
| Own audit rules and risk policy | Per organisation, with a declarative format |
| Compliance view | Mapping per audit, compliance report |
| Remediation tracking | Status, owner, due date, comments, evidence, end date for accepted risks |
| API | Everything the interface does, with a session |
| Command line for pipelines | `python -m fwaudit.sandbox file --json --fail-on high` |

## Not available yet

In suggested order. None of these is simulated in the product.

1. **Validation with real configurations.** Files from real FortiGate devices, checked by an engineer who did not write the engine. This has the largest effect on trust.
2. **API keys** for machines, limited to a role. Needed by most of the following points.
3. **Scheduled audits.** A drop folder or a pull from an existing backup system. Soor should not store firewall passwords.
4. **Notifications.** E-mail and signed webhooks for new critical findings, expired risk acceptances and failed audits.
5. **SIEM and tickets.** Activity log as syslog or CEF; findings to Jira or ServiceNow with the status coming back.
6. **Baselines.** Mark one audit as approved, report every deviation.
7. **Approval of accepted risks** by a second person.
8. **Single sign-on** with OIDC or SAML, permissions per firewall group.
9. **More FortiOS:** policy-based NGFW mode, proxy policies and ZTNA, policy routes, BGP and OSPF authentication, FortiManager packages.
10. **CVE matching** from an offline copy of the vendor's advisories.
11. **More vendors.** PAN-OS and Firepower first, because the model already covers applications and users.
