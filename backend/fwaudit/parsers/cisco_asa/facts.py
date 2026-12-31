"""Cisco ASA tables and documented defaults.

Sources: Cisco Secure Firewall ASA General Operations CLI Configuration Guide 9.20 (chapter "Addresses,
Protocols, and Ports") and the Cisco ASA Series Command Reference (section "Command Default").
"""
from __future__ import annotations

PROTOCOLS = {"ah": 51, "eigrp": 88, "esp": 50, "gre": 47, "icmp": 1, "icmp6": 58, "igmp": 2, "igrp": 9, "ip": None, "ipinip": 4, "ipsec": 50, "nos": 94,
             "ospf": 89, "pcp": 108, "pim": 103, "pptp": 47, "sctp": 132, "snp": 109, "tcp": 6, "udp": 17}

PORTS = {"aol": 5190, "bgp": 179, "biff": 512, "bootpc": 68, "bootps": 67, "chargen": 19, "cifs": 3020, "citrix-ica": 1494, "cmd": 514, "ctiqbe": 2748, "daytime": 13,
         "discard": 9, "dnsix": 195, "domain": 53, "echo": 7, "exec": 512, "finger": 79, "ftp": 21, "ftp-data": 20, "gopher": 70, "h323": 1720, "hostname": 101,
         "http": 80, "https": 443, "ident": 113, "imap4": 143, "irc": 194, "isakmp": 500, "kerberos": 750, "klogin": 543, "kshell": 544, "ldap": 389, "ldaps": 636,
         "login": 513, "lotusnotes": 1352, "lpd": 515, "mobile-ip": 434, "nameserver": 42, "netbios-dgm": 138, "netbios-ns": 137, "netbios-ssn": 139, "nfs": 2049,
         "nntp": 119, "ntp": 123, "pcanywhere-data": 5631, "pcanywhere-status": 5632, "pim-auto-rp": 496, "pop2": 109, "pop3": 110, "pptp": 1723, "radius": 1645,
         "radius-acct": 1646, "rip": 520, "rsh": 514, "rtsp": 554, "secureid-udp": 5510, "sip": 5060, "smtp": 25, "snmp": 161, "snmptrap": 162, "sqlnet": 1521,
         "ssh": 22, "sunrpc": 111, "syslog": 514, "tacacs": 49, "talk": 517, "telnet": 23, "tftp": 69, "time": 37, "uucp": 540, "vxlan": 4789, "who": 513,
         "whois": 43, "www": 80, "xdmcp": 177}

ICMP = {"echo-reply": 0, "unreachable": 3, "source-quench": 4, "redirect": 5, "alternate-address": 6, "echo": 8, "router-advertisement": 9, "router-solicitation": 10,
        "time-exceeded": 11, "parameter-problem": 12, "timestamp-request": 13, "timestamp-reply": 14, "information-request": 15, "information-reply": 16,
        "mask-request": 17, "mask-reply": 18, "traceroute": 30, "conversion-error": 31, "mobile-redirect": 32}
ICMP6 = {"unreachable": 1, "packet-too-big": 2, "time-exceeded": 3, "parameter-problem": 4, "echo": 128, "echo-reply": 129, "membership-query": 130,
         "membership-report": 131, "membership-reduction": 132, "router-solicitation": 133, "router-advertisement": 134, "neighbor-solicitation": 135,
         "neighbor-advertisement": 136, "neighbor-redirect": 137, "router-renumbering": 138}

LEVELS = {"emergencies": 0, "alerts": 1, "critical": 2, "errors": 3, "warnings": 4, "notifications": 5, "informational": 6, "debugging": 7}

# message IDs whose loss removes a whole class of evidence (levels: Cisco ASA Syslog Messages guide)
EVENT_MESSAGES = {"traffic": {302013, 302014, 302015, 302016}, "deny": {106023, 106100}, "admin": {111008, 111010, 605004, 605005}}

# commands without security relevance; everything else that is not analysed is reported as such
IRRELEVANT = {"pager", "mtu", "asdm", "boot", "ftp", "jumbo-frame", "prompt", "names", "arp", "domain-name", "dns", "dns-guard", "Cryptochecksum", "clock", "terminal", "hostname",
              "checkheaps", "crashinfo", "call-home", "firewall", "license", "dns-group", "xlate", "end", "no asdm", "no pager", "no names", "no arp", "no call-home", "no terminal",
              "no hostname", "no clock", "no license", "no xlate"}

# sub-commands of analysed blocks that say nothing about security
QUIET = {"interface": {"speed", "duplex", "mtu", "delay", "flowcontrol", "lacp", "mac-address", "description", "no mac-address", "hardware-queue", "power", "poe"}}

ENC = {"des": "des", "3des": "3des", "aes": "aes128", "aes-192": "aes192", "aes-256": "aes256", "aes-gcm": "aes128gcm", "aes-gcm-192": "aes192gcm", "aes-gcm-256": "aes256gcm",
       "aes-gmac": "null", "aes-gmac-192": "null", "aes-gmac-256": "null", "null": "null"}
HASH = {"sha": "sha1", "sha-1": "sha1", "sha1": "sha1", "md5": "md5", "sha256": "sha256", "sha-256": "sha256", "sha384": "sha384", "sha-384": "sha384", "sha512": "sha512",
        "sha-512": "sha512", "null": ""}

# hash of the empty password and of "cisco" (calculated with the ASA MD5 format, see tests)
FACTORY_HASHES = {"8Ry2YjIyt7RRXU24", "2KFQnbNIdI.2KYOU"}

# Commands with fewer words than this are damaged. They are reported and not used.
MIN_WORDS = {
    "access-list": 3, "access-group": 3, "object": 3, "object-group": 3, "nat": 4, "interface": 2, "route": 5, "name": 3, "username": 2, "tunnel-group": 2, "group-policy": 2, "crypto": 3,
    "time-range": 2, "aaa": 3, "aaa-server": 2, "snmp-server": 2, "logging": 2, "ssh": 2, "telnet": 2, "http": 3, "icmp": 4, "ssl": 2, "monitor-interface": 2, "threat-detection": 2,
    "banner": 2, "passwd": 2, "enable": 2, "no": 2, "ntp": 2, "sysopt": 2, "hostname": 2, "password-policy": 2,
}
