"""Mask secrets in configuration text before it is shown or reported.

Evidence lines, the device source view and reports must not leak passwords, password hashes, pre-shared keys, SNMP
communities or authentication keys: reports are meant to be shared. The keyword and any hash/encryption type stay
visible ("enable secret 9 <removed>"), so the evidence still proves the finding.

Well-known default values (public, private, cisco…) are left visible on purpose: they are not secret, and they are
exactly what a default-credential finding has to show.
"""

import re

MASK = "<removed>"
DEFAULTS = {"public", "private", "cisco", "community", "admin", "password", "secret", "manager", "ilmi", "write", "read", "default"}

_V = r'(?:"[^"]*"|\'[^\']*\'|\S+)'  # one token, or a quoted string

# (pattern, group to mask). Patterns are case-insensitive and applied to a single line.
_RULES: list[tuple[re.Pattern[str], int]] = [(re.compile(p, re.IGNORECASE), g) for p, g in [
    # Cisco IOS / IOS XE / NX-OS / ASA
    (rf"^\s*(?:enable\s+)?(?:secret|password)(?:\s+level\s+\d+)?(?:\s+(?:\d+|sha256|sha512|pbkdf2|encrypted))?\s+({_V})", 1),
    (rf"\busername\s+\S+(?:\s+privilege\s+\d+)?(?:\s+role\s+\S+)?\s+(?:secret|password)(?:\s+\d+)?\s+({_V})", 1),
    (rf"\bsnmp-server\s+community\s+({_V})", 1),
    (rf"\bsnmp-server\s+host\s+\S+(?:\s+\S+)*?\s+(?:community|version\s+(?:1|2c))\s+({_V})", 1),
    (rf"\bsnmp-server\s+user\s+.*?\bauth\s+(?:md5|sha\S*)\s+({_V})", 1),
    (rf"\bpriv\s+(?:(?:des|3des|aes\S*)\s+)?(?:\d+\s+)?({_V})", 1),
    (rf"\bset-key\s+(?:ascii|hex)(?:\s+\d+)?\s+({_V})", 1),
    (rf"\b(?:tacacs-server|radius-server)\s+(?:.*\s)?key(?:\s+\d+)?\s+({_V})", 1),
    (rf"^\s*key(?:\s+[0-7])?\s+({_V})\s*$", 1),
    (rf"\bkey-string(?:\s+\d+)?\s+({_V})", 1),
    (rf"\bcrypto\s+isakmp\s+key(?:\s+\d+)?\s+({_V})", 1),
    (rf"\bpre-shared-key(?:\s+(?:local|remote|address\s+\S+(?:\s+\S+)?|\d+))?\s+({_V})", 1),
    (rf"\bip\s+ospf\s+(?:authentication-key|message-digest-key\s+\d+\s+md5)(?:\s+\d+)?\s+({_V})", 1),
    (rf"\bneighbor\s+\S+\s+password(?:\s+\d+)?\s+({_V})", 1),
    (rf"\bntp\s+authentication-key\s+\d+\s+md5\s+({_V})", 1),
    (rf"\bwpa-psk\s+(?:ascii|hex)(?:\s+\d+)?\s+({_V})", 1),
    (rf"\bpasswd\s+({_V})", 1),
    (rf"\bppp\s+(?:chap|pap)\s+(?:password|sent-username\s+\S+\s+password)(?:\s+\d+)?\s+({_V})", 1),
    # FortiOS
    ((rf"\bset\s+(?:password|passwd|psksecret|secret|key|private-key|auth-pwd|priv-pwd|passphrase|ppk-secret|sso-password|"
     rf"ldap-password|auth-password|priv-password|md5-key|authentication-key)\s+(?:ENC\s+)?({_V})"), 1),
    # Junos
    (rf"\b(?:encrypted-password|secret|authentication-key|authentication-password|privacy-password|privacy-key|simple-password)\s+({_V})\s*;?\s*(?:##.*)?$", 1),
    (rf"\bauthentication-key\s+\d+\s+(?:type\s+\S+\s+)?value\s+({_V})", 1),
    (rf"\bpre-shared-key\s+(?:ascii-text|hexadecimal)\s+({_V})", 1),
    (rf"\bset\s+snmp\s+community\s+({_V})", 1),
    (rf"^\s*community\s+({_V})\s*\{{?\s*$", 1),
]]

# PAN-OS (XML): the text content of these elements.
_XML = re.compile(r"(<(phash|password|key|secret|community|snmp-community-string|authentication-password|privacy-password|pre-shared-key|"
                  r"authpwd|privpwd|passwd|bind-password)>)([^<]+)(</\2>)", re.IGNORECASE)


def _keep(value: str) -> bool:
    return value.strip("\"'").lower() in DEFAULTS


def redact_line(line: str) -> str:
    """The line with secret values replaced by <removed>."""
    out = _XML.sub(lambda m: m.group(0) if _keep(m.group(3)) else f"{m.group(1)}{MASK}{m.group(4)}", line)
    for pat, g in _RULES:
        m = pat.search(out)
        if m and m.group(g) and m.group(g) != MASK and not _keep(m.group(g)):
            out = out[:m.start(g)] + MASK + out[m.end(g):]
    return out


def redact_text(text: str) -> str:
    return "\n".join(redact_line(line) for line in text.split("\n"))
