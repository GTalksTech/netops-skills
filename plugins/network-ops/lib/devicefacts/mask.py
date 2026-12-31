# ============================================================
# Script:       mask.py
# Purpose:      Hide secret values on config lines, so a fact's proof lines (and a check's
#               evidence) can be shown and saved without leaking a password or key.
# Author:       G Talks Tech
# ============================================================
import re

# Secret values that may sit on a config line. mask() walks the words of a line: after a secret
# keyword it skips an encryption type (0, 6, 7, ENC...), an algorithm or format word (md5,
# hmac-sha2-256, ascii, local...) and hides the next word. Words that name things rather than
# hold a secret (key-chain, key-string, address...) stop the walk, so key chain NAMES stay visible.
# Covered: IOS/IOS-XE enable/username secrets, line passwords, SNMP communities and v3 user keys,
# snmp-server host communities, NTP keys, TACACS+/RADIUS keys, IKE pre-shared keys, OSPF/EIGRP/BGP
# keys, HSRP/VRRP/GLBP keys, WPA PSKs; FortiOS 'set <secret-name> ENC ...'; Junos and ASA forms
# that use the same keywords.
_KEYWORDS = {"community", "secret", "password", "passwd", "psksecret", "key-string", "authentication-key",
             "encrypted-password", "md5", "key", "auth-password", "priv-password", "passphrase", "auth-pwd",
             "secondary-secret", "ldap-password", "private-key", "server-key", "pre-shared-key", "wpa-psk",
             "password-encrypt", "message-digest-key", "shared-key", "shared-secret", "phash",
             "community-string", "auth-pass", "priv-pass", "auth-encrypted", "privacy-encrypted",
             "password-hash", "auth-pass-phrase", "auth-pass-phrase-hashed", "privacy-pass-phrase",
             "privacy-pass-phrase-hashed"}
_TYPE = re.compile(r"^(\d{1,3}|ENC|encrypted|cipher|irreversible-cipher|simple|plain|ciphertext|plaintext)$", re.I)
_ALG = re.compile(r"^(md5|sha|sha1|sha-1|sha2?-?(224|256|384|512)|sha256|sha384|sha512|hmac-\S+|cmac-\S+|aes|"
                  r"des|3des|ascii|hex|ascii-text|hexadecimal|local|remote|unencrypted)$", re.I)
# EOS prints these types only in front of a value that starts with '$': 'key 8a $...', 'secret yescrypt $y$...'
_DOLLAR_TYPE = {"8a", "scrypt", "yescrypt"}
_EOS_KEY_TYPE = {"0", "7", "8a"}
# An algorithm only when a value follows it, or a password that is one of these words would show
_AES = re.compile(r"^aes-?(128|192|256)$", re.I)
_HEX_KEY = re.compile(r"^[0-9a-f]{16,}$", re.I)
# Secrets inside one word: TerminAttr's key for CloudVision (EOS), and the password in a URL
_INLINE = re.compile(r"(auth=key,)\S+|(://[^\s:/@]+:)[^\s/]+(?=@)")
_KEEP = {"chain", "key-chain", "key-string", "generate", "key", "md5", "text", "<hidden>", "config-key",
         "address", "hostname", "mode", "algorithm-type", "level", "encryption"}
# Words between a keyword and its secret that name something else: the access of a Huawei or EXOS
# community, the ProCurve account a password belongs to.
_SKIP_AFTER = {"community": {"read", "write", "readonly", "readwrite"}, "password": {"manager", "operator"}}
# FortiOS: 'set <name> [ENC] <value>' where the name holds a secret. ssh-hsk is the SSH host's private
# key. After any name, ENC marks an encrypted value.
_FGT_SECRET = re.compile(r"^([\w-]*-)?(password|passwd|pwd|secret|passphrase|psksecret|private-key|key|"
                         r"ppk-secret|ldap-password|authpasswd|psksecret-remote|ssh-hsk|authkey|enckey|"
                         r"key-string|auth-string|md5-keys|token|psk)"
                         r"(-l\d|\d)?$", re.I)
_FHRP = {"standby", "vrrp", "glbp"}
# Words that never hold a secret when masking prose (a finding's detail): stops a sentence such as
# "VTP mode server with no password on a switch" losing the word "on".
_PROSE = {"a", "an", "and", "as", "at", "by", "for", "from", "in", "is", "it", "no", "not", "of", "on", "or",
          "the", "to", "with", "was", "are", "be", "only", "set", "line", "lines", "string", "strings", "types",
          "name", "names", "list", "lists", "exchange"}


def _hide_after(w, i, out, prose):
    """Mark the secret word after the keyword at w[i]: skip a type and algorithm/format words."""
    j = i + 1
    skipped_type = None
    skip = _SKIP_AFTER.get(w[i].lower(), ())
    while j < len(w):
        low = w[j].lower()
        if low in ("level", "user-name") and j + 1 < len(w):   # 'secret level 15 5 ...', 'user-name admin'
            j += 2
        elif low in skip or (low in _DOLLAR_TYPE and w[j + 1:j + 2] and w[j + 1].startswith("$")) \
                or (_AES.match(low) and w[j + 1:j + 2] and w[j + 1]):
            j += 1
        elif (_TYPE.match(w[j]) or _ALG.match(w[j])) and low not in _KEEP:
            if _TYPE.match(w[j]):
                skipped_type = j
            j += 1
        else:
            break
    if j < len(w):
        tok = w[j]
        if tok.lower() in _KEEP or tok == "<hidden>":
            return
        core = tok.rstrip(":,;.)")
        if prose and (core.lower() in _PROSE or core.isdigit() or tok[:1] in "('\""
                      or (skipped_type is None and re.fullmatch(r"[a-z][a-z()/-]*", core))):
            return
        out.add(j)
    elif skipped_type is not None and w[i].lower() != "key" and not prose:
        out.add(skipped_type)       # "password 1234": a numeric secret, not a type


def mask(line, prose=False):
    """A config line with any secret value replaced by <hidden>. prose=True for free text (a
    finding's detail): common words and words ending in punctuation are never hidden."""
    text = _INLINE.sub(lambda m: (m.group(1) or m.group(2)) + "<hidden>", str(line))
    parts = re.split(r"(\s+)", text)
    w = [p for p in parts[::2]]           # words at even positions, whitespace at odd ones
    low = [x.lower() for x in w]
    hide = set()
    first = next((k for k, x in enumerate(low) if x), None)
    value = [x for x in low[first + 2:] if x] if first is not None and low[first] == "set" else []
    # 'set save-password disable' is an on/off setting whose name only sounds like a secret
    if value and (value[0] == "enc" or _FGT_SECRET.match(w[first + 1]) and value not in (["enable"], ["disable"])):
        hide |= {k for k in range(first + 2, len(w)) if w[k] and low[k] not in ("enc",)}
    # Check Point Gaia: a route map's 'community' is a BGP community, and on an authentication line the
    # value always follows its own 'secret' or 'simple' ('authtype md5 secret X', 'key 1 algorithm A
    # secret X'), never 'md5' or 'key'.
    names = set()
    if first is not None and low[first:first + 2] == ["set", "routemap"]:
        names = {"community"}
    elif first is not None and low[first] == "set" and ("authtype" in low or low[first + 1:first + 2] == ["isis"]):
        names = {"md5", "key"}
    # EXOS: 'configure ntp ... key 1 vr NAME' and 'configure ntp key 1 trusted' give a key's number (its
    # value is on 'create ntp key'), and 'configure ssh2 key algorithm A' names an algorithm.
    elif first is not None and (low[first:first + 2] == ["configure", "ntp"]
                                or low[first:first + 4] == ["configure", "ssh2", "key", "algorithm"]):
        names = {"key"}
    # A route map's 'set community 65000:1' and 'match community NAME' (IOS, EOS), and EOS lines whose
    # keyword names a file or a hash type.
    elif first is not None and low[first:first + 2] in (["set", "community"], ["match", "community"]):
        names = {"community"}
    elif first is not None and low[first] == "certificate" and low[first + 2:first + 3] == ["key"]:
        names = {"key"}
    elif first is not None and low[first:first + 2] == ["secret", "hash"] and len(w) == first + 3:
        names = {"secret"}
    # EOS lines with an ID the user picks between the keyword and the secret:
    # 'secret ID 7 X receive-lifetime ...' and MACsec 'key CKN 7 X [fallback]'
    elif first is not None and low[first] == "secret" and "receive-lifetime" in low[first + 2:]:
        names = {"secret"}
        hide.add(low.index("receive-lifetime") - 1)
    elif first is not None and low[first] == "key" and len(w) > first + 3 \
            and low[first + 2] in _EOS_KEY_TYPE and w[first + 3]:
        names = {"key"}
        hide.add(first + 3)
    # OSPFv3 with IPsec (IOS, EOS): '... ipsec spi 300 esp aes-128-cbc 7 X sha1 7 Y', or the bare hex key
    elif first is not None and "ipsec" in low and "spi" in low:
        if "passphrase" in low:         # 'md5 passphrase 7 X': the passphrase is the secret
            names = {"md5"}
        for i in range(low.index("spi") + 2, len(w)):
            if _HEX_KEY.match(w[i]) or (low[i - 1] in _EOS_KEY_TYPE and w[i] and i > low.index("spi") + 2):
                hide.add(i)
    for i, x in enumerate(low):
        if low[i + 1:i + 3] == ["shared-secret", "profile"] or low[i:i + 2] == ["shared-secret", "profile"]:
            continue                    # EOS: the name of a shared-secret profile follows
        if prose and x == "community" and "vpn" in low[max(i - 1, 0):i] and "vrf" not in low[max(i - 2, 0):i] \
                and not any("snmp" in k for k in low):
            continue                    # "in VPN community X": a Check Point's group of VPN gateways. "vrf vpn community X" is SNMP
        if x in _KEYWORDS and x not in names:
            _hide_after(w, i, hide, prose)
        elif x == "simple" and i and low[i - 1] == "authtype" and i + 1 < len(w) \
                and low[i + 1] not in _KEYWORDS:        # Gaia: OSPF, RIP, VRRP
            hide.add(i + 1)
        elif x == "text" and i and low[i - 1] == "authentication" and i + 1 < len(w):
            # EOS prints a type first: 'vrrp 5 peer authentication text 7 X'
            hide.add(i + 2 if low[i + 1] in _EOS_KEY_TYPE and w[i + 2:i + 3] and w[i + 2] else i + 1)
        elif x == "authentication" and i + 1 < len(w) and (
                (i >= 1 and low[i - 1] in _FHRP) or (i >= 2 and low[i - 2] in _FHRP and low[i - 1].isdigit())) \
                and low[i + 1] not in ("md5", "text") and w[i + 1]:
            hide.add(i + 1)
    # SNMPv3 user keys: snmp-server user U G [remote ..] v3 [encrypted] auth ALG KEY [priv ALG [BITS] KEY]
    if first is not None and low[first:first + 2] == ["snmp-server", "user"]:
        for i, x in enumerate(low):
            if x in ("auth", "priv"):
                _hide_after(w, i, hide, prose)
    # snmp-server host ADDR [vrf V] [informs|traps] [version 1|2c|3 [auth|noauth|priv]] COMMUNITY ...
    # EXOS prints every secret after the word 'encrypted', some with a type word or key number between:
    # 'create account LEVEL NAME encrypted HASH', 'configure isis area A area-password encrypted simple X',
    # 'configure ospf vlan V authentication encrypted md5 1 X'
    if first is not None and low[first] in ("create", "configure"):
        for i, x in enumerate(low):
            if x == "encrypted":
                k = i + 1
                while k + 1 < len(w) and (low[k] in ("simple", "simple-password", "md5") or
                                          (low[k].isdigit() and low[k - 1] == "md5")) and w[k + 1]:
                    k += 1
                if k < len(w) and w[k]:
                    hide.add(k)
    # EXOS: 'configure snmpv3 add community ... name encrypted NAME'
    if first is not None and low[first:first + 4] == ["configure", "snmpv3", "add", "community"] and "name" in low:
        _hide_after(w, low.index("name"), hide, prose)
    if first is not None and low[first:first + 2] == ["snmp-server", "host"] and len(w) > first + 3 \
            and "community" not in low:
        i = first + 3
        while i < len(w):
            if low[i] == "vrf":
                i += 2
            elif low[i] == "version":
                i += 2
            elif low[i] in ("informs", "traps", "auth", "noauth", "priv"):
                i += 1
            else:
                if w[i] and w[i] != "<hidden>":
                    hide.add(i)
                break
    for k in hide:
        tok = parts[2 * k]
        parts[2 * k] = "<hidden>" + (";" if tok.endswith(";") and len(tok) > 1 else "")   # PAN-OS 'phash X;'
    return "".join(parts)


# Live VPN session keys in status output, which mask() does not know: FortiOS prints them as
# 'enc: aes-cb <hex>', 'auth: sha256 <hex>', 'key=32 <hex>' and 'SK_ei: <hex>-<hex>'.
_HEX = r"(?<![\w-])(?:0x)?[0-9a-f]{16,}(?:-[0-9a-f]{8,})*(?![\w-])"
_KEY_LABEL = re.compile(r"(?<![\w-])(?:enc|auth|ah|esp|key|sk_\w+|skeyid\w*)\s*[:=]", re.I)
_KEY_WORD = re.compile(r"(?<![\w-])(?:enc|auth|ah|esp|keys?|sk_\w+|skeyid\w*)(?![\w-])", re.I)
_ANY_KEY, _LONG_KEY = re.compile(_HEX, re.I), re.compile(_HEX.replace("16,", "32,"), re.I)
_ONLY_HEX = re.compile(r"\s*(?:0x)?[0-9a-f]{8,}(?:[-\s]+[0-9a-f]{8,})*\s*", re.I)


def hide_session_keys(text):
    """Any command's output with live VPN keys replaced by <hidden>. SPIs, cookies and counters stay: a value counts as a
    key after a key label, or when it has 32 hex digits or more on a line that names a key. A key that runs on over the next
    lines is hidden there too."""
    out, after_key = [], False
    for line in str(text).split("\n"):
        if after_key and _ONLY_HEX.fullmatch(line.rstrip("\r")):
            out.append(re.match(r"\s*", line)[0] + "<hidden>")
            continue
        label = _KEY_LABEL.search(line)
        new = line[:label.end()] + _ANY_KEY.sub("<hidden>", line[label.end():]) if label else line
        if _KEY_WORD.search(new):
            new = _LONG_KEY.sub("<hidden>", new)
        after_key = new != line
        out.append(new)
    return "\n".join(out)


_RUN = re.compile(r"<hidden>(?:\s+<hidden>)+")
_PROSE_LINE = re.compile(r"(^|\s)(description|remark)(\s|$)", re.I)
_QUOTE = re.compile(r'\\.|(")')          # FortiOS writes a quote inside a value as \"
# FortiOS tables of names and values the engineer made up, where a password sits in 'set value' as plain text: the login a
# web portal bookmark fills in (https://docs.fortinet.com/document/fortigate/7.0.11/cli-reference/357620/config-vpn-ssl-web-portal)
# and the headers a webhook sends (config system automation-action, .../7.4.2/cli-reference/124620). Read 2026-12-24
_PAIRS = {"config form-data", "config http-headers"}
_OPEN_QUOTE = re.compile(r'\s"(?:\\.|[^"\\])*$')     # a quoted value that this line does not close
_VALUE = re.compile(r"^(\s*set value )\s*\S.*$")


def _quotes(line):
    """How many quotes in a line open or close a value: an escaped one does neither."""
    return sum(1 for m in _QUOTE.finditer(line) if m.group(1))


def redact(text):
    """Redaction for committed config (ADR 0005): every secret value becomes <hidden>, one-way
    hashes included; the line, the keyword and the type digit or algorithm word stay. Free-text
    lines (description, remark) keep their words. A quoted secret that runs over several lines
    (a FortiOS private key) is hidden whole: its continuation lines are dropped. in_text: inside another
    FortiOS value that runs over several lines (a comment, a certificate), where the closing quote opens nothing."""
    out, in_block, in_text, in_pairs = [], False, False, False
    lines = str(text).split("\n")
    last_quote = max((n for n, line in enumerate(lines) if '"' in line), default=-1)
    for n, line in enumerate(lines):
        if in_block:
            in_block = not _quotes(line)
            continue
        words = line.strip()
        if not in_text:
            in_pairs = words in _PAIRS or in_pairs and words != "end"
        new = _VALUE.sub(r"\1<hidden>", line) if in_pairs else line
        new = mask(new, prose=bool(_PROSE_LINE.search(line)))
        odd, is_set = _quotes(line) % 2 == 1, words.startswith("set ")
        if new != line:
            new = _RUN.sub("<hidden>", new)
            # only when the hidden value itself opened the quote and a later line closes it: a lone quote
            # in a password or a description must not cost the rest of the config
            in_block = (odd and (is_set or not in_text) and _quotes(new) % 2 == 0 and last_quote > n
                        and _OPEN_QUOTE.search(line) is not None)
        if odd:
            in_text = not in_text and is_set and not in_block
        out.append(new)
    return "\n".join(out)
