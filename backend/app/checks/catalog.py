"""The check catalogue and compliance frameworks.

This file is the source of truth; `sync_catalog()` copies it into the database at start-up.
Remediation commands are keyed by platform: ios (IOS / IOS XE), nxos, asa, fortinet, juniper, paloalto.
Values in <angle brackets> must be replaced by the engineer.
"""

from dataclasses import dataclass, field

ALL_ROLES = ("firewall", "router", "switch", "wireless")


@dataclass(frozen=True)
class CheckDef:
    id: str
    title: str
    severity: str
    cvss: float
    category: str
    roles: tuple[str, ...]
    description: str
    impact: str
    fix: str
    cli: dict[str, str]
    compliance: tuple[tuple[str, str], ...] = field(default_factory=tuple)
    version: int = 1
    # Only devices running these OSes (empty: any). Used by known-vulnerability checks.
    platforms: tuple[str, ...] = ()
    source: str = ""  # advisory URL for known-vulnerability checks
    vector: str = ""  # CVSS v3.1 base vector

    def applies(self, role: str, os: str) -> bool:
        return role in self.roles and (not self.platforms or os in self.platforms)


CHECKS: list[CheckDef] = [
    # ------------------------------------------------------------ management plane
    CheckDef(
        "ABH-MGMT-001", "Telnet enabled for management access", "critical", 9.1, "Weak protocols", ALL_ROLES,
        "The device accepts Telnet for management. Telnet sends credentials and session data in clear text.",
        "Anyone on the network path can capture administrator credentials and take full control of the device.",
        "Disable Telnet and allow SSH only.",
        {"ios": "line vty 0 15\n transport input ssh", "nxos": "no feature telnet",
         "asa": "no telnet <network> <mask> <interface>", "fortinet": "config system interface\n    edit \"<port>\"\n        unselect allowaccess telnet\n    next\nend",
         "juniper": "delete system services telnet\ncommit", "paloalto": "set deviceconfig system service disable-telnet yes\ncommit"},
        (("cis", "1.1.3"), ("pci", "2.2.7"), ("nist", "SC-8"), ("iso", "A.8.20")),
    ),
    CheckDef(
        "ABH-MGMT-002", "Management access not restricted by source", "high", 8.1, "Management plane", ALL_ROLES,
        "SSH or web management accepts connections from any source address.",
        "Management services are exposed to password guessing and to vulnerabilities from untrusted networks.",
        "Allow management only from the management network or jump hosts.",
        {"ios": "ip access-list standard MGMT-ONLY\n permit <mgmt-network> <wildcard>\nline vty 0 15\n access-class MGMT-ONLY in",
         "nxos": "ip access-list MGMT-ONLY\n permit tcp <mgmt-network>/<len> any eq 22\nline vty\n ip access-class MGMT-ONLY in",
         "asa": "no ssh 0.0.0.0 0.0.0.0 <interface>\nssh <mgmt-network> <mask> <interface>",
         "fortinet": "config system admin\n    edit \"<admin>\"\n        set trusthost1 <mgmt-network> <mask>\n    next\nend",
         "juniper": "set firewall filter PROTECT-RE term MGMT from source-address <mgmt-network>/<len>\nset interfaces lo0 unit 0 family inet filter input PROTECT-RE\ncommit",
         "paloalto": "set deviceconfig system permitted-ip <mgmt-network>/<len>\ncommit"},
        (("pci", "1.4.1"), ("nist", "AC-17"), ("iso", "A.8.20"), ("cis", "1.1.4")),
    ),
    CheckDef(
        "ABH-MGMT-003", "HTTP management interface enabled", "high", 7.4, "Weak protocols", ALL_ROLES,
        "The web management interface accepts unencrypted HTTP.",
        "Session cookies and credentials can be intercepted on the network.",
        "Disable the HTTP server and use HTTPS only.",
        {"ios": "no ip http server\nip http secure-server", "nxos": "no feature nxapi\n! or: nxapi https port 443 and no nxapi http",
         "asa": "! ASDM uses HTTPS only; no change needed", "fortinet": "config system interface\n    edit \"<port>\"\n        unselect allowaccess http\n    next\nend",
         "juniper": "delete system services web-management http\ncommit", "paloalto": "set deviceconfig system service disable-http yes\ncommit"},
        (("pci", "2.2.7"), ("nist", "SC-8"), ("cis", "1.1.5")),
    ),
    CheckDef(
        "ABH-MGMT-004", "Management sessions never time out", "low", 3.5, "Management plane", ALL_ROLES,
        "An idle-session timeout is set to 0, so logged-in management sessions stay open indefinitely.",
        "An unattended session can be reused by someone else with full privileges.",
        "Set an idle timeout of 10 minutes or less.",
        {"ios": "line vty 0 15\n exec-timeout 10 0\nline con 0\n exec-timeout 10 0", "nxos": "line vty\n exec-timeout 10",
         "asa": "console timeout 10\nssh timeout 10", "fortinet": "config system global\n    set admintimeout 10\nend",
         "juniper": "set system login class <class> idle-timeout 10\ncommit", "paloalto": "set deviceconfig setting management idle-timeout 10\ncommit"},
        (("pci", "8.2.8"), ("nist", "AC-12"), ("cis", "1.1.6")),
    ),
    CheckDef(
        "ABH-SEG-002", "Management service reachable from the internet", "critical", 9.8, "Segmentation", ("firewall", "router"),
        "SSH, web or Telnet management is allowed on an internet-facing interface without a source restriction.",
        "The device can be attacked directly from the internet.",
        "Remove management access from internet-facing interfaces. Use a VPN or an out-of-band management network.",
        {"ios": "ip access-list standard MGMT-ONLY\n permit <mgmt-network> <wildcard>\nline vty 0 15\n access-class MGMT-ONLY in",
         "nxos": "line vty\n ip access-class MGMT-ONLY in",
         "asa": "no ssh 0.0.0.0 0.0.0.0 outside\nno http 0.0.0.0 0.0.0.0 outside",
         "fortinet": "config system interface\n    edit \"wan1\"\n        set allowaccess ping\n    next\nend",
         "juniper": "delete security zones security-zone untrust host-inbound-traffic system-services ssh\ncommit",
         "paloalto": "delete network profiles interface-management-profile <untrust-profile>\ncommit"},
        (("pci", "1.4.1"), ("nist", "SC-7"), ("cis", "1.1.4")),
    ),
    # ------------------------------------------------------------ rules
    CheckDef(
        "ABH-FW-001", "Any-to-any permit rule", "critical", 9.3, "Permissive rules", ("firewall", "router", "switch"),
        "An applied access rule permits any source to any destination on any service.",
        "Filtering on that interface is effectively disabled, and every rule after it is bypassed.",
        "Replace the rule with explicit rules for the sources, destinations and services the business needs.",
        {"ios": "ip access-list extended <acl>\n no <seq>\n <seq> permit tcp any host <server> eq <port>",
         "nxos": "ip access-list <acl>\n no <seq>",
         "asa": "no access-list <acl> extended permit ip any any\naccess-list <acl> extended permit tcp any object <server> eq <port>",
         "fortinet": "config firewall policy\n    edit <id>\n        set dstaddr \"<server>\"\n        set service \"<service>\"\n    next\nend",
         "juniper": "delete security policies from-zone <from> to-zone <to> policy <name>\ncommit", "paloalto": "delete rulebase security rules <name>\ncommit"},
        (("pci", "1.3.1"), ("nist", "SC-7"), ("iso", "A.8.22"), ("cis", "3.1.1")),
    ),
    CheckDef(
        "ABH-FW-002", "Shadowed rule: a later rule can never match", "medium", 5.3, "Rule hygiene", ("firewall", "router", "switch"),
        "An earlier rule with the opposite action already matches all traffic this rule covers, so this rule never takes effect.",
        "The intended policy is not enforced. Reviewers may believe a block or restriction is in place when it is not.",
        "Move the narrower rule above the broader one, or remove it if it is no longer needed.",
        {"ios": "ip access-list extended <acl>\n no <seq>\n <lower-seq> <rule>", "nxos": "ip access-list <acl>\n no <seq>\n <lower-seq> <rule>",
         "asa": "no access-list <acl> <rule>\naccess-list <acl> line <n> <rule>", "fortinet": "config firewall policy\n    move <id> before <id>\nend",
         "juniper": "insert security policies from-zone <from> to-zone <to> policy <narrow> before policy <broad>\ncommit",
         "paloalto": "move rulebase security rules <narrow> before <broad>\ncommit"},
        (("pci", "1.2.7"), ("cis", "3.2.4")),
    ),
    CheckDef(
        "ABH-FW-003", "Redundant rule", "low", 2.7, "Rule hygiene", ("firewall", "router", "switch"),
        "An earlier rule with the same action already covers all traffic this rule matches. It adds nothing.",
        "Larger rule sets are harder to review and raise the chance of future mistakes.",
        "Remove the redundant rule.",
        {"ios": "ip access-list extended <acl>\n no <seq>", "nxos": "ip access-list <acl>\n no <seq>", "asa": "no access-list <acl> <rule>",
         "fortinet": "config firewall policy\n    delete <id>\nend", "juniper": "delete security policies from-zone <from> to-zone <to> policy <name>\ncommit",
         "paloalto": "delete rulebase security rules <name>\ncommit"},
        (("pci", "1.2.7"),),
    ),
    CheckDef(
        "ABH-SEG-001", "Guest network can reach internal networks", "critical", 8.8, "Segmentation", ("firewall",),
        "A rule on the guest interface allows traffic to internal networks beyond basic services such as DNS.",
        "Untrusted guest devices can attack internal systems directly.",
        "Allow guests only to the internet and required services such as DNS and DHCP. Deny guest traffic to internal networks.",
        {"ios": "ip access-list extended <guest-acl>\n <seq> deny ip <guest-network> <wildcard> 10.0.0.0 0.255.255.255",
         "nxos": "ip access-list <guest-acl>\n <seq> deny ip <guest-network>/<len> 10.0.0.0/8",
         "asa": "no access-list <acl> <rule>\naccess-list <acl> line 1 extended deny ip object <guest-network> 10.0.0.0 255.0.0.0",
         "fortinet": "config firewall policy\n    edit <id>\n        set action deny\n    next\nend",
         "juniper": "delete security policies from-zone guest to-zone <internal> policy <name>\ncommit", "paloalto": "delete rulebase security rules <name>\ncommit"},
        (("pci", "1.3.2"), ("nist", "SC-7"), ("iso", "A.8.22")),
    ),
    # ------------------------------------------------------------ logging and time
    CheckDef(
        "ABH-LOG-001", "No remote syslog server configured", "medium", 5.0, "Logging & monitoring", ALL_ROLES,
        "Logs are kept only on the device. No remote syslog destination is configured.",
        "Logs are lost on reboot or tampering, and incidents cannot be investigated centrally.",
        "Send logs to a central syslog or SIEM collector.",
        {"ios": "logging host <syslog-server>\nlogging trap informational", "nxos": "logging server <syslog-server> 6",
         "asa": "logging enable\nlogging host <interface> <syslog-server>\nlogging trap informational",
         "fortinet": "config log syslogd setting\n    set status enable\n    set server \"<syslog-server>\"\nend",
         "juniper": "set system syslog host <syslog-server> any info\ncommit", "paloalto": "set shared log-settings syslog SIEM server s1 server <syslog-server>\ncommit"},
        (("pci", "10.2.1"), ("nist", "AU-9"), ("iso", "A.8.15"), ("cis", "2.3.1")),
    ),
    CheckDef(
        "ABH-LOG-002", "Permit rules without logging", "low", 3.1, "Logging & monitoring", ("firewall",),
        "Some applied permit rules don't log the traffic they allow.",
        "Allowed traffic leaves no record, which limits investigations.",
        "Enable logging on permit rules, at least for traffic from untrusted networks.",
        {"ios": "ip access-list extended <acl>\n <seq> <rule> log", "nxos": "ip access-list <acl>\n <seq> <rule> log",
         "asa": "access-list <acl> extended <rule> log", "fortinet": "config firewall policy\n    edit <id>\n        set logtraffic all\n    next\nend",
         "juniper": "set security policies from-zone <from> to-zone <to> policy <name> then log session-close\ncommit",
         "paloalto": "set rulebase security rules <name> log-end yes\ncommit"},
        (("pci", "10.2.1"), ("cis", "3.4.2")),
    ),
    CheckDef(
        "ABH-SYS-002", "NTP not authenticated", "low", 3.7, "Logging & monitoring", ALL_ROLES,
        "NTP servers are configured without authentication.",
        "Time could be spoofed, breaking log correlation and certificate checks.",
        "Enable NTP authentication with a shared key.",
        {"ios": "ntp authentication-key 1 hmac-sha2-256 <key>\nntp authenticate\nntp trusted-key 1\nntp server <ntp-server> key 1",
         "nxos": "ntp authentication-key 1 md5 <key>\nntp authenticate\nntp trusted-key 1\nntp server <ntp-server> key 1",
         "asa": "ntp authentication-key 1 sha256 <key>\nntp authenticate\nntp trusted-key 1\nntp server <ntp-server> key 1",
         "fortinet": "config system ntp\n    set authentication enable\nend", "juniper": "set system ntp authentication-key 1 type sha256 value <key>\ncommit",
         "paloalto": "set deviceconfig system ntp-servers primary-ntp-server authentication-type symmetric-key\ncommit"},
        (("pci", "10.6.2"), ("cis", "2.4.1")),
    ),
    CheckDef(
        "ABH-SYS-003", "No NTP server configured", "low", 3.1, "Logging & monitoring", ALL_ROLES,
        "The device has no NTP server, so its clock is not synchronised.",
        "Log timestamps drift, making it hard to correlate events across devices.",
        "Configure at least two internal NTP servers.",
        {"ios": "ntp server <ntp-server-1>\nntp server <ntp-server-2>", "nxos": "ntp server <ntp-server-1> use-vrf management",
         "asa": "ntp server <ntp-server-1> source <interface>", "fortinet": "config system ntp\n    set ntpsync enable\nend",
         "juniper": "set system ntp server <ntp-server-1>\ncommit", "paloalto": "set deviceconfig system ntp-servers primary-ntp-server ntp-server-address <ntp-server-1>\ncommit"},
        (("pci", "10.6.1"), ("cis", "2.4.1")),
    ),
    # ------------------------------------------------------------ authentication
    CheckDef(
        "ABH-AAA-001", "No centralised authentication (AAA)", "medium", 5.9, "Authentication", ALL_ROLES,
        "Administrators sign in with local accounts only. No TACACS+ or RADIUS server is used for logins.",
        "Access can't be revoked centrally and admin actions aren't tied to individual people.",
        "Configure TACACS+ or RADIUS for logins, keeping one local break-glass account.",
        {"ios": "aaa new-model\ntacacs server ISE\n address ipv4 <tacacs-server>\n key <shared-secret>\naaa authentication login default group tacacs+ local",
         "nxos": "feature tacacs+\ntacacs-server host <tacacs-server> key <shared-secret>\naaa group server tacacs+ ISE\n server <tacacs-server>\naaa authentication login default group ISE",
         "asa": "aaa-server ISE protocol tacacs+\naaa-server ISE (<interface>) host <tacacs-server>\n key <shared-secret>\naaa authentication ssh console ISE LOCAL",
         "fortinet": "config user tacacs+\n    edit \"ISE\"\n        set server \"<tacacs-server>\"\n    next\nend",
         "juniper": "set system tacplus-server <tacacs-server> secret <shared-secret>\nset system authentication-order [ tacplus password ]\ncommit",
         "paloalto": "set shared server-profile tacplus ISE server s1 address <tacacs-server>\ncommit"},
        (("pci", "8.2.1"), ("nist", "AC-2"), ("iso", "A.5.16"), ("cis", "1.2.1")),
    ),
    CheckDef(
        "ABH-AAA-002", "Weak password storage for an account", "high", 7.5, "Authentication", ALL_ROLES,
        "A local account or the enable password is stored in plain text, reversible type 7 or MD5.",
        "Anyone with a copy of the configuration can recover or quickly crack the password.",
        "Re-create the password with type 9 (scrypt) or type 8 (PBKDF2), or PBKDF2 on ASA.",
        {"ios": "username <name> privilege <level> algorithm-type scrypt secret <new-password>\nno enable password\nenable algorithm-type scrypt secret <new-password>",
         "nxos": "username <name> password <new-password> role <role>",
         "asa": "username <name> password <new-password> privilege <level>\nenable password <new-password>",
         "fortinet": "config system password-policy\n    set status enable\nend", "juniper": "set system login password format sha512\ncommit",
         "paloalto": "set mgt-config users <name> password\ncommit"},
        (("pci", "8.3.2"), ("nist", "IA-5"), ("cis", "1.2.3")),
    ),
    CheckDef(
        "ABH-AAA-003", "Password encryption service disabled", "low", 2.4, "Authentication", ("router", "switch", "wireless"),
        "`service password-encryption` is off, so line and other legacy passwords are shown in clear text.",
        "Passwords are visible to anyone who sees the configuration, including over the shoulder or in backups.",
        "Turn on password encryption, and prefer type 8/9 secrets for accounts.",
        {"ios": "service password-encryption", "nxos": "! not applicable", "asa": "! not applicable",
         "fortinet": "! not applicable", "juniper": "! not applicable", "paloalto": "! not applicable"},
        (("cis", "1.2.2"), ("nist", "IA-5")),
    ),
    CheckDef(
        "ABH-SYS-001", "No login banner configured", "info", 0.0, "Management plane", ALL_ROLES,
        "There is no legal warning banner shown before login.",
        "In some jurisdictions this can weaken legal action against unauthorised users.",
        "Add an approved legal warning banner.",
        {"ios": "banner login ^C Authorised access only. Activity is monitored. ^C",
         "nxos": "banner motd # Authorised access only. Activity is monitored. #",
         "asa": "banner login Authorised access only. Activity is monitored.",
         "fortinet": "config system global\n    set pre-login-banner enable\nend",
         "juniper": "set system login message \"Authorised access only.\"\ncommit", "paloalto": "set deviceconfig system login-banner \"Authorised access only.\"\ncommit"},
        (("cis", "1.6.1"), ("nist", "AC-8")),
    ),
    # ------------------------------------------------------------ SNMP
    CheckDef(
        "ABH-SNMP-001", "SNMP community string is a default value", "high", 8.2, "SNMP", ALL_ROLES,
        "SNMP uses a well-known community string such as \"public\" or \"private\".",
        "Attackers can read the device configuration and, with write access, change it.",
        "Remove default communities and move to SNMPv3 with authentication and privacy.",
        {"ios": "no snmp-server community <community>\nsnmp-server group ABH2-RO v3 priv\nsnmp-server user <user> ABH2-RO v3 auth sha <auth-key> priv aes 128 <priv-key>",
         "nxos": "no snmp-server community <community>\nsnmp-server user <user> network-operator auth sha <auth-key> priv aes-128 <priv-key>",
         "asa": "no snmp-server community <community>\nsnmp-server group ABH2-RO v3 priv\nsnmp-server user <user> ABH2-RO v3 auth sha <auth-key> priv aes 128 <priv-key>",
         "fortinet": "config system snmp community\n    delete <id>\nend", "juniper": "delete snmp community <community>\ncommit",
         "paloalto": "set deviceconfig system snmp-setting access-setting version v3\ncommit"},
        (("cis", "1.5.1"), ("pci", "2.2.2"), ("nist", "IA-5")),
    ),
    CheckDef(
        "ABH-SNMP-002", "SNMP v1/v2c community without an access list", "medium", 5.3, "SNMP", ALL_ROLES,
        "An SNMP v1/v2c community is configured without an access list restricting which hosts may use it.",
        "Any host that learns or guesses the community can query the device.",
        "Restrict the community to the monitoring servers, and plan a move to SNMPv3.",
        {"ios": "ip access-list standard SNMP-MGRS\n permit <monitoring-server>\nsnmp-server community <community> RO SNMP-MGRS",
         "nxos": "snmp-server community <community> use-acl SNMP-MGRS", "asa": "snmp-server host <interface> <monitoring-server> poll community <community>",
         "fortinet": "config system snmp community\n    edit <id>\n        config hosts\n            edit 1\n                set ip <monitoring-server>\n            next\n        end\n    next\nend",
         "juniper": "set snmp community <community> clients <monitoring-server>/32\ncommit", "paloalto": "set deviceconfig system permitted-ip <monitoring-server>\ncommit"},
        (("cis", "1.5.2"), ("nist", "AC-3")),
    ),
    # ------------------------------------------------------------ crypto
    CheckDef(
        "ABH-CRY-001", "SSH version 1 or weak SSH ciphers allowed", "medium", 5.9, "Cryptography", ALL_ROLES,
        "SSH allows protocol version 1, or ciphers such as 3DES or CBC modes.",
        "Sessions may be downgraded or decrypted by a capable attacker.",
        "Allow SSHv2 only, with AES-GCM or AES-CTR ciphers.",
        {"ios": "ip ssh version 2\nip ssh server algorithm encryption aes256-gcm aes256-ctr aes128-ctr", "nxos": "ssh ciphers aes256-gcm aes256-ctr",
         "asa": "ssh version 2\nssh cipher encryption high", "fortinet": "config system global\n    set ssh-cbc-cipher disable\nend",
         "juniper": "set system services ssh ciphers [ aes256-gcm@openssh.com aes256-ctr ]\ncommit",
         "paloalto": "set deviceconfig system ssh ciphers mgmt aes256-gcm\ncommit"},
        (("pci", "4.2.1"), ("nist", "SC-13"), ("iso", "A.8.24")),
    ),
    CheckDef(
        "ABH-CRY-002", "VPN uses weak cryptographic algorithms", "high", 7.4, "Cryptography", ("firewall", "router"),
        "An IKE or IPsec proposal uses DES, 3DES, MD5, or Diffie-Hellman group 1, 2 or 5.",
        "VPN traffic could be decrypted, or the tunnel downgraded to weak keys.",
        "Use IKEv2 with AES-256-GCM, SHA-256 or better, and DH group 19, 20 or 21.",
        {"ios": "crypto ikev2 proposal STRONG\n encryption aes-gcm-256\n prf sha384\n group 20\ncrypto ipsec transform-set TS-STRONG esp-gcm 256",
         "nxos": "! not applicable",
         "asa": "crypto ikev2 policy 10\n encryption aes-gcm-256\n integrity null\n prf sha384\n group 20",
         "fortinet": "config vpn ipsec phase1-interface\n    edit \"<tunnel>\"\n        set proposal aes256gcm-prfsha384\n        set dhgrp 20\n    next\nend",
         "juniper": "set security ike proposal <name> encryption-algorithm aes-256-gcm\nset security ike proposal <name> dh-group group20\ncommit",
         "paloalto": "set network ike crypto-profiles ike-crypto-profiles <name> encryption aes-256-gcm dh-group group20\ncommit"},
        (("pci", "4.2.1"), ("nist", "SC-13"), ("iso", "A.8.24")),
    ),
    # ------------------------------------------------------------ wireless
    CheckDef(
        "ABH-WLS-001", "Shared password (PSK) on a corporate Wi-Fi network", "high", 7.1, "Authentication", ("wireless",),
        "A non-guest Wi-Fi network uses a pre-shared key instead of 802.1X (enterprise) authentication.",
        "A leaked key gives network access to anyone, and individual users can't be revoked.",
        "Move the corporate network to WPA2/WPA3-Enterprise with 802.1X.",
        {"ios": "wlan <profile> <id> <ssid>\n no security wpa akm psk\n security wpa akm dot1x\n security dot1x authentication-list <list>",
         "nxos": "! not applicable", "asa": "! not applicable",
         "fortinet": "config wireless-controller vap\n    edit \"<ssid>\"\n        set security wpa3-enterprise\n    next\nend",
         "juniper": "# Mist: set the WLAN to Enterprise (802.1X)", "paloalto": "! not applicable"},
        (("pci", "2.3.1"), ("nist", "AC-18")),
    ),
    CheckDef(
        "ABH-WLS-002", "Open Wi-Fi network without encryption", "low", 3.7, "Authentication", ("wireless",),
        "A Wi-Fi network has no WPA encryption. A captive portal (web-auth) does not encrypt traffic.",
        "Traffic of connected users can be read by anyone nearby.",
        "Use WPA3 with OWE (Enhanced Open) or WPA2-PSK for guest networks.",
        {"ios": "wlan <profile> <id> <ssid>\n security wpa\n security wpa wpa3\n security wpa akm owe",
         "nxos": "! not applicable", "asa": "! not applicable",
         "fortinet": "config wireless-controller vap\n    edit \"<ssid>\"\n        set security owe\n    next\nend",
         "juniper": "# Mist: set the WLAN to Enhanced Open (OWE)", "paloalto": "! not applicable"},
        (("nist", "AC-18"),),
    ),
    # ------------------------------------------------------------ logging and time (added in 1.1)
    CheckDef(
        "ABH-LOG-003", "Log messages have no timestamps", "low", 0, "Logging & monitoring", ALL_ROLES,
        "Log messages are sent without a date and time.",
        "Events can't be placed in time or correlated with other systems during an investigation.",
        "Add date and time (with milliseconds and time zone) to log messages.",
        {"ios": "service timestamps log datetime msec localtime show-timezone\nservice timestamps debug datetime msec localtime show-timezone",
         "asa": "logging timestamp", "nxos": "! timestamps are on by default", "fortinet": "! timestamps are always included",
         "juniper": "! timestamps are always included", "paloalto": "! timestamps are always included"},
        (("pci", "10.2.2"), ("nist", "AU-8"), ("iso", "A.8.15")), platforms=("IOS", "IOS XE", "ASA"),
    ),
    CheckDef(
        "ABH-LOG-004", "Remote logging level records too little", "low", 0, "Logging & monitoring", ALL_ROLES,
        "The level of messages sent to the syslog servers is set below 'informational', or, on an ASA, not set at all "
        "(an ASA sends nothing to its syslog servers without 'logging trap').",
        "Logins, configuration changes and denied connections are not recorded centrally.",
        "Send messages of level informational (6) or higher to the syslog servers.",
        {"ios": "logging trap informational", "asa": "logging trap informational\nlogging enable",
         "nxos": "logging server <ip> 6", "fortinet": "! set severity information under config log syslogd setting",
         "juniper": "! set system syslog host <ip> any info", "paloalto": "! set the log forwarding profile to include informational"},
        (("pci", "10.2.1"), ("nist", "AU-2"), ("iso", "A.8.15")), platforms=("IOS", "IOS XE", "ASA"),
    ),
    CheckDef(
        "ABH-SYS-004", "Only one time source configured", "low", 0, "Logging & monitoring", ALL_ROLES,
        "A single NTP server is configured.",
        "If that server fails or is wrong, the device's clock drifts or is set wrongly, and log times can't be trusted.",
        "Configure at least two (preferably three) independent NTP servers.",
        {"ios": "ntp server <second-ntp-server>", "nxos": "ntp server <second-ntp-server>", "asa": "ntp server <second-ntp-server>",
         "fortinet": "config system ntp\n    config ntpserver\n        edit 2\n            set server \"<second-ntp-server>\"\n        next\n    end\nend",
         "juniper": "set system ntp server <second-ntp-server>\ncommit", "paloalto": "set deviceconfig system ntp-servers secondary-ntp-server ntp-server-address <second-ntp-server>\ncommit"},
        (("pci", "10.6.2"), ("nist", "AU-8"), ("iso", "A.8.17")),
    ),
    # ------------------------------------------------------------ accounts (added in 1.1)
    CheckDef(
        "ABH-AAA-004", "No local login fallback for central authentication", "low", 0, "Authentication", ALL_ROLES,
        "Administrator logins use TACACS+ or RADIUS with no local method after it.",
        "If the authentication servers are unreachable (often during an outage), nobody can log in to fix the device.",
        "Add the local user database as the last login method, and keep one strong break-glass account.",
        {"ios": "aaa authentication login default group tacacs+ local", "asa": "aaa authentication ssh console <server-group> LOCAL",
         "nxos": "aaa authentication login default group <group> local", "fortinet": "! local admins always remain available",
         "juniper": "set system authentication-order [ tacplus password ]\ncommit", "paloalto": "! add a local admin to the authentication sequence"},
        (), platforms=("IOS", "IOS XE", "NX-OS", "ASA", "Junos OS"),
    ),
    CheckDef(
        "ABH-AAA-005", "Default administrator account name in use", "low", 0, "Authentication", ALL_ROLES,
        "A local administrator account uses a well-known default name (admin, administrator, cisco).",
        "Attackers only have to guess the password, and shared default accounts can't be traced to a person.",
        "Create named administrator accounts and remove or disable the default one.",
        {"ios": "username <your-name> privilege 15 algorithm-type scrypt secret <password>\nno username <default>",
         "asa": "username <your-name> password <password> privilege 15\nno username <default>",
         "nxos": "username <your-name> password <password> role network-admin\nno username <default>",
         "fortinet": "config system admin\n    edit \"<your-name>\"\n        set accprofile \"super_admin\"\n        set password <password>\n    next\n    delete \"admin\"\nend",
         "juniper": "set system login user <your-name> class super-user authentication plain-text-password\ndelete system login user <default>\ncommit",
         "paloalto": "set mgt-config users <your-name> permissions role-based superuser yes\ndelete mgt-config users admin\ncommit"},
        (("pci", "2.2.2"), ("nist", "AC-2"), ("iso", "A.5.16")),
    ),
    CheckDef(
        "ABH-SNMP-003", "SNMPv3 user without encryption", "low", 0, "SNMP", ALL_ROLES,
        "An SNMPv3 user is configured without privacy (encryption), so SNMP data is sent in clear text.",
        "Configuration and interface information collected over SNMP can be read on the network.",
        "Use the authPriv security level with SHA authentication and AES encryption.",
        {"ios": "snmp-server group <group> v3 priv\nsnmp-server user <user> <group> v3 auth sha <auth-key> priv aes 128 <priv-key>",
         "asa": "snmp-server group <group> v3 priv\nsnmp-server user <user> <group> v3 auth sha <auth-key> priv aes 128 <priv-key>",
         "nxos": "snmp-server user <user> <role> auth sha <auth-key> priv aes-128 <priv-key>",
         "fortinet": "! set security-level auth-priv under config system snmp user", "juniper":
         "set snmp v3 usm local-engine user <user> privacy-aes128 privacy-key <priv-key>\ncommit", "paloalto": "! use SNMPv3 with privacy in the SNMP profile"},
        (("nist", "SC-8"), ("iso", "A.8.20")), platforms=("IOS", "IOS XE", "NX-OS", "ASA", "Junos OS"),
    ),
    # ------------------------------------------------------------ organisation baselines (app/baselines.py)
    CheckDef(
        "ABH-BASE-001", "Deviation from the organisation's hardening baseline", "medium", 0, "Baseline", ALL_ROLES,
        "The configuration differs from a hardening baseline your organisation has set for this platform: a required line is missing, "
        "a forbidden line is present, or a setting is outside the allowed value.",
        "Devices that drift from the approved build are harder to secure and audit, and often carry the weaknesses the baseline exists to prevent.",
        "Bring the device back in line with the baseline, or update the baseline if the difference is approved.",
        {k: "! Each finding gives the exact commands for its deviation." for k in ("ios", "nxos", "asa", "fortinet", "juniper", "paloalto")},
        (("pci", "2.2.1"), ("nist", "CM-6"), ("iso", "A.8.9")),
    ),
]

# CVSS v3.1 base vector for every check. The score and severity are computed from it (app/cvss.py), never typed in.
VECTORS = {
    "ABH-MGMT-001": "AV:A/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H", "ABH-MGMT-002": "AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H",
    "ABH-MGMT-003": "AV:A/AC:H/PR:N/UI:N/S:C/C:H/I:H/A:N", "ABH-MGMT-004": "AV:P/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N",
    "ABH-SEG-002": "AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H", "ABH-FW-001": "AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:L",
    "ABH-FW-002": "AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:L/A:N", "ABH-FW-003": "AV:N/AC:H/PR:H/UI:N/S:U/C:N/I:L/A:N",
    "ABH-SEG-001": "AV:A/AC:L/PR:N/UI:N/S:C/C:H/I:L/A:N", "ABH-LOG-001": "AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:H/A:N",
    "ABH-LOG-002": "AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:L/A:N", "ABH-SYS-002": "AV:A/AC:H/PR:N/UI:N/S:U/C:N/I:L/A:N",
    "ABH-SYS-003": "AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:L/A:N", "ABH-AAA-001": "AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N",
    "ABH-AAA-002": "AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N", "ABH-AAA-003": "AV:L/AC:L/PR:N/UI:R/S:U/C:L/I:N/A:N",
    "ABH-SYS-001": "AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N", "ABH-SNMP-001": "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:N",
    "ABH-SNMP-002": "AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:L/A:N", "ABH-CRY-001": "AV:A/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:N",
    "ABH-CRY-002": "AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:N", "ABH-WLS-001": "AV:A/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:N",
    "ABH-WLS-002": "AV:A/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N",
    "ABH-LOG-003": "AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:L/A:N", "ABH-LOG-004": "AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:L/A:N",
    "ABH-SYS-004": "AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:L/A:N", "ABH-AAA-004": "AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:N/A:L",
    "ABH-AAA-005": "AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:L/A:N", "ABH-SNMP-003": "AV:A/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N",
    "ABH-BASE-001": "AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:L/A:L",
}


def _scored(c: CheckDef, vector: str) -> CheckDef:
    from dataclasses import replace

    from ..cvss import base_score, rating

    score = base_score(vector)
    return replace(c, vector=vector, cvss=score, severity=rating(score))


CHECKS[:] = [_scored(c, "CVSS:3.1/" + VECTORS[c.id]) for c in CHECKS]
BASE_CHECKS = list(CHECKS)


def _severity(score: float) -> str:
    return "critical" if score >= 9 else "high" if score >= 7 else "medium" if score >= 4 else "low" if score > 0 else "info"


def advisory_checks() -> list[CheckDef]:
    """One check per known-vulnerability advisory (app/advisories), applicable to devices running that OS."""
    from ..advisories import OS_PLATFORM, active

    out = []
    for a in active():
        fixes = ", ".join(t["fixed"] for t in a["affected"] if t.get("fixed"))
        platform = OS_PLATFORM[a["os"]]
        cli = (f"! {a['cve']}: upgrade {a['os']} to a fixed release ({fixes or 'see the vendor advisory'}).\n"
               + (f"! Until then: {a['workaround']}" if a.get("workaround") else "! No workaround published; upgrade."))
        title = f"{a['cve']}: {a['title']}"
        out.append(CheckDef(
            a["cve"], title[:200], _severity(float(a["cvss_score"])), float(a["cvss_score"]), "Software vulnerabilities", ALL_ROLES,
            f"{a['summary']}" + (f" Exposure requires: {a['condition']}." if a.get("condition") else ""),
            "A known, publicly documented vulnerability" + (" that attackers are actively exploiting (CISA KEV)." if a.get("kev") else "."),
            f"Upgrade {a['os']} to a release that fixes {a['cve']}" + (f" ({fixes})" if fixes else "") + ".",
            {platform: cli}, (("pci", "6.3.3"), ("nist", "SI-2"), ("iso", "A.8.8")), platforms=(a["os"],), source=a["sources"][0],
            vector=a.get("cvss_vector", ""),
        ))
    return out


CUSTOM_CHECKS: list[CheckDef] = []  # the organisation's own checks (app/checks/custom.py)
CHECKS[:] = BASE_CHECKS + advisory_checks()
CHECK_BY_ID = {c.id: c for c in CHECKS}


def rebuild() -> None:
    """Rebuild the catalogue in place (callers keep their references): built-in, advisory and custom checks."""
    CHECKS[:] = BASE_CHECKS + advisory_checks() + CUSTOM_CHECKS
    CHECK_BY_ID.clear()
    CHECK_BY_ID.update({c.id: c for c in CHECKS})


_ADVISORY_SET: list = []


def refresh_if_changed() -> None:
    """Every process picks up an advisory update (another worker may have imported it)."""
    from ..advisories import active

    if active() is not (_ADVISORY_SET[0] if _ADVISORY_SET else None):
        refresh_advisory_checks()


def refresh_advisory_checks() -> None:
    """After an advisory update: rebuild the catalogue in place (callers keep their references)."""
    from ..advisories import active

    _ADVISORY_SET[:] = [active()]
    rebuild()

FRAMEWORKS = [
    ("cis", "CIS Benchmarks (network devices)", "v2.0"),
    ("pci", "PCI DSS", "4.0.1"),
    ("nist", "NIST SP 800-53", "Rev. 5"),
    ("iso", "ISO/IEC 27001 Annex A", "2022"),
]

# (framework, control) -> (title, section, assessable from configuration)
CONTROLS: dict[tuple[str, str], tuple[str, str, bool]] = {
    ("cis", "1.1.3"): ("Ensure Telnet is disabled on management lines", "Management plane", True),
    ("cis", "1.1.4"): ("Ensure management access is restricted to trusted sources", "Management plane", True),
    ("cis", "1.1.5"): ("Ensure the HTTP server is disabled", "Management plane", True),
    ("cis", "1.1.6"): ("Ensure idle management sessions time out", "Management plane", True),
    ("cis", "1.2.1"): ("Ensure AAA is enabled for administrator logins", "Authentication", True),
    ("cis", "1.2.2"): ("Ensure password encryption is enabled", "Authentication", True),
    ("cis", "1.2.3"): ("Ensure strong password hashing is used", "Authentication", True),
    ("cis", "1.5.1"): ("Ensure default SNMP communities are not used", "SNMP", True),
    ("cis", "1.5.2"): ("Ensure SNMP access is restricted by ACL", "SNMP", True),
    ("cis", "1.6.1"): ("Ensure a login banner is set", "Management plane", True),
    ("cis", "1.7.1"): ("Ensure firmware is supported by the vendor", "Lifecycle", False),
    ("cis", "2.3.1"): ("Ensure remote syslog is configured", "Logging", True),
    ("cis", "2.4.1"): ("Ensure NTP is configured and authenticated", "Logging", True),
    ("cis", "3.1.1"): ("Ensure no any/any permit rules exist", "Data plane", True),
    ("cis", "3.2.4"): ("Ensure no shadowed rules exist", "Data plane", True),
    ("cis", "3.4.2"): ("Ensure permit rules log traffic", "Data plane", True),
    ("pci", "1.2.7"): ("Configurations of network security controls are reviewed at least every six months", "Req 1: Network security controls", True),
    ("pci", "1.3.1"): ("Inbound traffic to the CDE is restricted", "Req 1: Network security controls", True),
    ("pci", "1.3.2"): ("Outbound traffic from the CDE is restricted", "Req 1: Network security controls", True),
    ("pci", "1.4.1"): ("Network security controls are implemented between trusted and untrusted networks", "Req 1: Network security controls", True),
    ("pci", "2.2.2"): ("Vendor default accounts are managed", "Req 2: Secure configurations", True),
    ("pci", "2.2.7"): ("All non-console administrative access is encrypted", "Req 2: Secure configurations", True),
    ("pci", "2.3.1"): ("Wireless vendor defaults are changed", "Req 2: Secure configurations", True),
    ("pci", "4.2.1"): ("Strong cryptography protects data in transit", "Req 4: Protect data in transit", True),
    ("pci", "8.2.1"): ("All users are assigned a unique ID", "Req 8: Identify and authenticate", True),
    ("pci", "8.2.8"): ("Idle sessions require re-authentication after 15 minutes", "Req 8: Identify and authenticate", True),
    ("pci", "8.3.2"): ("Strong cryptography renders authentication factors unreadable", "Req 8: Identify and authenticate", True),
    ("pci", "10.2.1"): ("Audit logs are enabled and active", "Req 10: Log and monitor", True),
    ("pci", "10.6.1"): ("System clocks are synchronised", "Req 10: Log and monitor", True),
    ("pci", "10.6.2"): ("Systems are configured to the correct and consistent time", "Req 10: Log and monitor", True),
    ("pci", "12.5.2"): ("PCI DSS scope is documented and confirmed annually", "Req 12: Policies and programs", False),
    ("pci", "6.3.3"): ("All system components are protected from known vulnerabilities by installing applicable security patches",
                       "Req 6: Secure systems and software", True),
    ("nist", "SI-2"): ("Flaw remediation", "System and information integrity", True),
    ("iso", "A.8.8"): ("Management of technical vulnerabilities", "Technological controls", True),
    ("pci", "10.2.2"): ("Audit logs record the details of each auditable event, including date and time", "Req 10: Log and monitor", True),
    ("nist", "AU-2"): ("Event logging", "Audit and accountability", True),
    ("nist", "AU-8"): ("Time stamps", "Audit and accountability", True),
    ("iso", "A.8.17"): ("Clock synchronization", "Technological controls", True),
    ("nist", "AC-2"): ("Account management", "Access control", True),
    ("nist", "AC-3"): ("Access enforcement", "Access control", True),
    ("nist", "AC-8"): ("System use notification", "Access control", True),
    ("nist", "AC-12"): ("Session termination", "Access control", True),
    ("nist", "AC-17"): ("Remote access", "Access control", True),
    ("nist", "AC-18"): ("Wireless access", "Access control", True),
    ("nist", "AU-9"): ("Protection of audit information", "Audit and accountability", True),
    ("nist", "CM-3"): ("Configuration change control", "Configuration management", False),
    ("nist", "CM-6"): ("Configuration settings", "Configuration management", True),
    ("pci", "2.2.1"): ("Configuration standards are developed, implemented and maintained", "Req 2: Secure configurations", True),
    ("iso", "A.8.9"): ("Configuration management", "Technological controls", True),
    ("nist", "IA-5"): ("Authenticator management", "Identification and authentication", True),
    ("nist", "SC-7"): ("Boundary protection", "System and communications protection", True),
    ("nist", "SC-8"): ("Transmission confidentiality and integrity", "System and communications protection", True),
    ("nist", "SC-13"): ("Cryptographic protection", "System and communications protection", True),
    ("iso", "A.5.16"): ("Identity management", "Organisational controls", True),
    ("iso", "A.5.37"): ("Documented operating procedures", "Organisational controls", False),
    ("iso", "A.8.15"): ("Logging", "Technological controls", True),
    ("iso", "A.8.20"): ("Networks security", "Technological controls", True),
    ("iso", "A.8.22"): ("Segregation of networks", "Technological controls", True),
    ("iso", "A.8.24"): ("Use of cryptography", "Technological controls", True),
}


def platform_key(vendor: str, os: str) -> str:
    if vendor == "cisco":
        return {"ASA": "asa", "NX-OS": "nxos"}.get(os, "ios")
    return vendor


def _validate() -> None:
    for c in CHECKS:
        for fw, ctl in c.compliance:
            assert (fw, ctl) in CONTROLS, f"{c.id} maps to unknown control {fw} {ctl}"
        assert c.severity in ("critical", "high", "medium", "low", "info"), c.id


_validate()
