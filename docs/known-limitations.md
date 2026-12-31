# Known limitations

## What a configuration file cannot show

- **Runtime state.** Hit counters, active sessions, routes learned from peers, contents of dynamic address objects, resolved FQDNs and the state of tunnels are not in the file. A rule that looks unused may be busy, and the other way round.
- **Other systems.** Policies of a central management system, RADIUS, TACACS+, LDAP and SAML servers, and the log platform are outside the file. Checks that depend on them report "not assessable", for example a second factor on a remote authentication server.
- **Vulnerabilities.** Soor reports when a FortiOS branch no longer receives updates. It does not compare the version with published CVEs. No dates are stored for Cisco ASA.
- **Intent.** Soor does not know which access your business needs. Findings such as "very broad address range" are marked as potential risks for that reason.

## How to read results

- **No finding is not proof.** The *Coverage* tab lists for every check whether it found something, found nothing, could not be answered or does not apply, and which lines were not analysed.
- **Confirmed and potential.** "Confirmed" means that the file proves the statement. "Potential" means that the risk depends on something the file does not show.
- **The posture score** compares states of the same firewall. It is not a grade that can be compared between different kinds of firewalls, and it depends on your risk policy.
- **Zone types** (external, internal, DMZ, guest and so on) come from roles, default routes, public addresses and names, in this order. A wrong type changes the severity of many findings. Check them in the *Zones* tab and correct them under *Firewalls*.

## Analysis

- Rules are compared with exact sets. FQDN, geography, ISDB and dynamic objects have no fixed addresses, so they never count as proof that one rule covers another. Shadowing through such objects is not reported.
- The comparison of one rule with the union of many earlier rules is limited to 300 candidates. When this limit is reached, the *Coverage* tab and the report name the rules concerned.
- Routing is used only for the default route and static routes. Soor does not simulate the path of a packet through several devices.
- "Unused" is only claimed when all sections of the file were scanned for references. References from outside the file, such as FortiManager, are not visible.
- Accepting a risk needs a person with the role Auditor or higher. There is no separate approval step.

## FortiOS

- Policy-based NGFW mode, proxy policies, ZTNA access proxies, policy routes, dynamic routing, WAF, wireless and switch configuration are not analysed. They are listed as such.
- Policies that use the Internet Service Database are analysed, but the addresses behind a service name are unknown.
- In multi-VDOM mode the commands for event logging are written for a VDOM. Fortinet's reference does not state the scope of this section, so check it on your device.
- Encrypted backups are refused.

## Cisco ASA

- NAT rules are compared within their section. A manual rule that hides an object NAT rule is not reported.
- Dynamic routing makes the outgoing interface uncertain; such rules are treated as leading to an unknown zone.
- Traffic inspection depends on policy maps or a FirePOWER module, which are not analysed. The inspection checks say "not assessable".

## Remediation

Commands are proposals for a person who knows the device. Values that need a decision are placeholders. Soor never connects to a firewall and executes nothing. Commands were compared with documentation, not executed on real devices.

## Platform

- All users of an organisation see all firewalls of that organisation. There are no permissions per firewall.
- One organisation per account. Organisations are created on the command line.
- Sign-in uses local accounts with an optional one-time code. There is no SAML, OIDC or LDAP.
- No scheduled audits, e-mail, webhooks, ticketing or SIEM connection; see the [roadmap](roadmap.md).
- PDF reports of very large rulebases take time. The full Arabic report of the test sample with 97 findings has 217 pages and took about 25 seconds.
- PDF files contain structure tags for screen readers, but they were not checked against PDF/UA. The HTML report is the safer choice for accessibility.
