# Vendor matrix

| Vendor | Status | Tested with | Checks that apply |
|---|---|---|---|
| Fortinet FortiGate, FortiOS | Supported, deepest | Synthetic files for 7.0.12, 7.4.3 (multi-VDOM) and 7.4.4 | 118 |
| Cisco ASA 8.3 and later | Supported, smaller scope | Synthetic files for 9.8(4) and 9.20(2) | 118 |
| Cisco ASA before 8.3 | Refused (`unsupported_version`) | | The NAT and access list model is different |
| Palo Alto PAN-OS, Cisco Firepower (FTD), Check Point, Sophos Firewall, Juniper SRX, MikroTik RouterOS | Recognised and refused (`unsupported_vendor`) | Detection only | none |

"Supported" means: parser, analysis, remediation and tests exist and the coverage of each file is reported. It does not mean that every feature of the product is analysed. **All test files are synthetic.** The first audits of your own devices should be compared with the devices; see [known limitations](known-limitations.md).

## FortiOS

**Input:** the text backup of the device (`execute backup config …` or *Configuration, Backup* in the interface) or the output of `show full-configuration`. The header line `#config-version=` gives model and version. Without it the version is unknown, and version-dependent checks say so. Encrypted backups cannot be read.

**Versions.** The syntax was taken from the CLI reference of 7.0.x and 7.4.4. Files of other 6.x, 7.x and 8.x versions are read with the same parser; unknown settings are listed, not dropped. Version-dependent behaviour that is implemented: the default of `match-vip` for deny policies (since 7.2.4), separate and combined IPv6 policies, and the end of support of a branch (dates from endoflife.date, stored on 31 December 2026).

**Defaults.** A FortiOS backup leaves out settings that have their default value. Soor uses the documented default and marks the finding with it, so you can see whether a value was written in the file or assumed.

| Area | Sections that are analysed |
|---|---|
| Policies | `firewall policy`, `firewall policy6`, `firewall local-in-policy`, `firewall DoS-policy`, `firewall central-snat-map` |
| Objects | `firewall address`, `address6`, `addrgrp`, `addrgrp6`, `wildcard-fqdn`, `service custom`, `service group`, `schedule onetime`, `recurring`, `group` |
| NAT | `firewall vip`, `vipgrp`, `ippool`, policy NAT, central SNAT |
| Network | `system interface`, `system zone`, `system sdwan`, `system virtual-wan-link`, `router static`, `system settings` |
| Management | `system global`, `admin`, `accprofile`, `api-user`, `password-policy`, `snmp`, `ntp`, `auto-install` |
| VPN | `vpn ipsec phase1`, `phase1-interface`, `phase2`, `phase2-interface`, `vpn ssl settings`, `vpn ssl web portal`, `user local`, `user group` |
| Inspection | `ips sensor`, `antivirus profile`, `webfilter profile`, `application list`, `firewall ssl-ssh-profile` |
| Logging | `log setting`, `eventfilter`, `disk setting`, `syslogd` 1 to 4, `fortianalyzer` 1 to 3, `fortianalyzer-cloud`, `fortiguard` |
| Availability | `system ha` |

Every other section is shown in the *Coverage* tab as "not analysed" with its line numbers. Examples: `router bgp`, `router ospf`, `router policy`, `firewall proxy-policy`, `firewall access-proxy` (ZTNA), `firewall security-policy` (policy-based NGFW mode), `firewall shaping-policy`, `waf profile`, `wireless-controller`, `switch-controller`.

**Commands.** Remediation parameters were compared with the 7.4.4 CLI reference, and a test keeps them that way. The diagnostic commands in the verification steps were compared with Fortinet's technical notes.

## Cisco ASA

**Input:** `show running-config` in single context mode, with its indentation.

| Area | Commands that are analysed |
|---|---|
| Access lists | `access-list` extended, `access-group`, remarks, time ranges, inactive entries |
| Objects | `object`, `object-group` for networks, services, protocols and ICMP types, `name` |
| NAT | Object NAT, manual NAT before and after object NAT |
| Management | `ssh`, `telnet`, `http`, `aaa`, `username`, `snmp-server`, `ssl`, banners, passwords |
| VPN | `crypto ikev1` and `ikev2`, `crypto map`, `tunnel-group`, `group-policy`, `webvpn` |
| Logging, availability | `logging`, `failover`, `ntp`, `threat-detection` |

Not analysed: control-plane access lists, `policy-map` connection limits and protocol inspection, FirePOWER modules, TrustSec, dynamic routing, multiple contexts.

## Other vendors

Detection exists so that you get a clear answer instead of a misleading result. How to write a parser: [developer guide](developer-guide.md#add-a-vendor).
