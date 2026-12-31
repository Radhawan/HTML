"""FortiOS reference facts. Defaults were taken from the public FortiOS 7.4.4 and 7.0.x CLI
reference ("Default" column); a FortiOS backup omits settings that hold their default."""

CLI_REF = "https://docs.fortinet.com/document/fortigate/7.4.4/cli-reference/84566/fortios-cli-reference"

DEFAULTS: dict[str, dict[str, object]] = {
    "system global": {
        "admintimeout": 5, "admin-lockout-threshold": 3, "admin-lockout-duration": 60,
        "admin-https-redirect": "enable", "admin-https-ssl-versions": "tlsv1-2 tlsv1-3",
        "admin-port": 80, "admin-sport": 443, "admin-ssh-port": 22, "admin-telnet-port": 23,
        "admin-ssh-v1": "disable", "strong-crypto": "enable", "pre-login-banner": "disable",
        "private-data-encryption": "disable",
    },
    "system password-policy": {"status": "disable", "minimum-length": 8},
    "system auto-install": {"auto-install-config": "disable", "auto-install-image": "disable"},
    "log setting": {"fwpolicy-implicit-log": "disable", "local-in-deny-unicast": "disable"},
    "log eventfilter": {"event": "enable", "system": "enable", "user": "enable", "vpn": "enable", "ha": "enable"},
    "log disk setting": {"maximum-log-age": 7},
    "system ha": {"session-pickup": "disable", "encryption": "disable", "authentication": "disable"},
    "vpn ssl settings": {"ssl-min-proto-ver": "tls1-2", "port": 10443},
}

# protocol, destination ranges. Used only when a rule references a predefined service that
# is not present in the uploaded file (partial backup).
BUILTIN_SERVICES: dict[str, list[tuple[int | None, int, int]]] = {
    "ALL": [(None, 0, 65535)], "ALL_TCP": [(6, 1, 65535)], "ALL_UDP": [(17, 1, 65535)],
    "ALL_ICMP": [(1, 0, 65535)], "ALL_ICMP6": [(58, 0, 65535)], "PING": [(1, 8, 8)],
    "HTTP": [(6, 80, 80)], "HTTPS": [(6, 443, 443)], "SSH": [(6, 22, 22)], "TELNET": [(6, 23, 23)],
    "FTP": [(6, 21, 21)], "TFTP": [(17, 69, 69)], "DNS": [(6, 53, 53), (17, 53, 53)],
    "SMTP": [(6, 25, 25)], "SMTPS": [(6, 465, 465)], "POP3": [(6, 110, 110)], "POP3S": [(6, 995, 995)],
    "IMAP": [(6, 143, 143)], "IMAPS": [(6, 993, 993)], "NTP": [(6, 123, 123), (17, 123, 123)],
    "RDP": [(6, 3389, 3389)], "SMB": [(6, 445, 445)], "SAMBA": [(6, 139, 139)],
    "LDAP": [(6, 389, 389)], "LDAP_UDP": [(17, 389, 389)], "SNMP": [(6, 161, 162), (17, 161, 162)],
    "SYSLOG": [(17, 514, 514)], "MYSQL": [(6, 3306, 3306)], "MS-SQL": [(6, 1433, 1434)],
    "VNC": [(6, 5900, 5900)], "IKE": [(17, 500, 500), (17, 4500, 4500)], "ESP": [(50, 0, 65535)],
    "GRE": [(47, 0, 65535)], "KERBEROS": [(6, 88, 88), (6, 464, 464), (17, 88, 88), (17, 464, 464)],
    "RADIUS": [(17, 1812, 1813)], "DHCP": [(17, 67, 68)],
}

# Section -> how the parser treats it. "analyzed": mapped into the model.
ANALYZED = {
    "system global", "system settings", "system interface", "system zone", "system admin", "system accprofile",
    "system password-policy", "system ha", "system snmp sysinfo", "system snmp community", "system snmp user",
    "system ntp", "system auto-install", "system api-user", "system sdwan", "system virtual-wan-link",
    "router static", "firewall address", "firewall address6", "firewall addrgrp", "firewall addrgrp6",
    "firewall wildcard-fqdn custom", "firewall wildcard-fqdn group", "firewall service custom",
    "firewall service group", "firewall schedule onetime", "firewall schedule recurring",
    "firewall schedule group", "firewall vip", "firewall vipgrp", "firewall ippool", "firewall policy",
    "firewall policy6", "firewall central-snat-map", "firewall DoS-policy", "firewall local-in-policy",
    "vpn ipsec phase1-interface", "vpn ipsec phase2-interface", "vpn ipsec phase1", "vpn ipsec phase2",
    "vpn ssl settings", "vpn ssl web portal", "user local", "user group", "log syslogd setting",
    "log syslogd2 setting", "log syslogd3 setting", "log syslogd4 setting", "log fortianalyzer setting",
    "log fortianalyzer2 setting", "log fortianalyzer3 setting", "log fortianalyzer-cloud setting",
    "log fortiguard setting", "log disk setting", "log setting", "log eventfilter", "ips sensor",
    "antivirus profile", "application list", "webfilter profile", "firewall ssl-ssh-profile",
}
# No influence on access control, management, VPN or logging posture.
IRRELEVANT_PREFIX = (
    "system replacemsg", "system object-tagging", "system fortiview", "system dashboard", "system sms-server",
    "firewall service category", "system console", "system custom-language", "report ", "system lldp",
    "gui ", "system geoip-override", "wireless-controller hotspot20", "system fsso-polling", "system storage",
    "firewall internet-service-name", "firewall schedule category", "system physical-switch",
    "system virtual-switch", "system cluster-sync", "system npu", "system ftm-push", "system fips-cc",
    "web-proxy global", "system ipam", "extender", "system session-helper", "system tos-based-priority",
    "system email-server", "webfilter ftgd-local-cat", "application name", "ips rule", "log threat-weight",
)
