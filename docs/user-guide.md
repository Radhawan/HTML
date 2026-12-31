# User guide

[العربية](user-guide.ar.md)

## Your first audit

1. **Sign in.** Administrators need a one-time code from an authenticator app. Switch between English and Arabic at the bottom of the navigation; nothing on the page is lost.
2. **New audit.** Export the configuration of the firewall as text. On a FortiGate: menu under your user name, *Configuration, Backup*, without encryption. Drop the file on the page.
3. **Check result.** Soor shows the vendor, model, version, host name and what was read, before anything is analysed. Look at the messages of the parser. If the vendor is wrong, choose it yourself. If the vendor is not supported, Soor says so and stops.
4. **Which firewall is this?** Choose an existing firewall to continue its history, or enter a new name. The criticality changes the business risk, not the severity.
5. **Start audit.** You can leave the page; the audit continues.

## Read the result

Start with these three tabs, in this order:

- **Coverage:** which lines were analysed, which were not, and which checks could not be answered. This tells you how much the rest is worth.
- **Zones:** Soor decides which zone is external, internal, DMZ and so on, and shows the reason. If a zone is wrong, correct it under *Firewalls* and choose *Analyse again*. Severities depend on it.
- **Summary:** each brick is a rule in the order the firewall evaluates it. The colour shows its most severe open finding. Click a brick to open the rule.

The posture score goes from 0 to 100. 100 means that the checks that ran found nothing. It does not prove that the firewall is secure.

| Tab | Content |
|---|---|
| Findings | All findings with filters. The filters are part of the address, so you can send a link |
| Rules | Rulebase with relations to other rules |
| NAT | Translations and the rules that let traffic through |
| Objects | Objects, their content and the rules that use them |
| VPN, Management | Tunnels, remote access, administrators, services of the firewall itself |
| Frameworks | Controls touched by findings. A mapping, not a certification |
| Configuration | The file with line numbers; passwords and keys are masked |

## A finding

- **Confirmed** means that the file proves it. **Potential risk** means that it depends on something the file does not show.
- **Score** is the technical risk with the reasons for every point. **Business risk** also considers the firewall and its networks. **Priority** P1 to P4 combines both.
- **Configuration evidence** shows the exact lines, and for relationships the lines of the other rule as well.
- **Commands** are written for your device. Replace every `<PLACEHOLDER>`, read the operational impact, and test the change first. Soor changes nothing on a firewall. If there are no verified commands, the page says that it is a general recommendation.
- **Rollback** returns to the values in the uploaded file.

## Work on findings

| Status | Use |
|---|---|
| Open | New |
| Under review | Somebody checks whether it applies |
| In progress | The change is planned or running |
| Remediated | The change was made. Needs a comment. The next audit checks it: if the problem is still in the file, the finding opens again |
| Accepted risk | Needs the role Auditor, a reason and an end date of at most one year. It opens again after that date |
| False positive | Needs a comment. Tell the maintainers as well, so that the check can be improved |

Select several findings to change or export them together. Comments, evidence files (PNG, JPEG, PDF, text), owner and due date are on the page of the finding. Every change is recorded.

When you upload a new version of the same firewall, status, owner and dates are carried over for findings that are still there.

## Compare

Choose two audits. You see changed rules, objects, NAT and settings with the values before and after, the findings that are new or resolved, and the change of the posture score. Order matters: a rule that was moved is shown as changed.

## Reports

| Report | For |
|---|---|
| Executive | Management: state, largest risks, plan |
| Technical | Engineers: every finding with evidence and commands |
| Full security audit | Everything, with rulebase, NAT, objects and appendix |
| Compliance | Mapping to the frameworks |
| Findings | Working list |
| Custom | Your choice of sections |

Formats: PDF and HTML to read, JSON for other programs, CSV for a spreadsheet. The language of the report does not depend on the language of the interface. Every report contains the coverage and the limits of the analysis, also when you choose the sections yourself.

## Settings

- **Risk policy:** weights, thresholds, limits such as "more ports than this is broad", checks that are switched off, fixed severities. A switched-off check is listed in every report.
- **Own rules:** requirements of your organisation, for example "no rule from the guest zone without logging". All conditions must match. No programming.
- **Users, Sessions, Activity log, AI:** for administrators.

New settings apply to new audits. Use *Analyse again* for existing ones.
