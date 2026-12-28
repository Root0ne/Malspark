"""The benchmark's evidence as the docs publish it: defanged, with internal names removed.

The docs benchmark page links the scored run's report, its evidence ledger,
the evidence bundle the report cites, the STIX 2.1 bundle and the ATT&CK
mapping, so a reader can check every verdict. The run folder those come from
is the runner's own record and is never published as it is. This step writes
the published copies from it, and does nothing else to them:

- local file-system paths (``/home/...``, ``/tmp/...``) keep only their last
  component, the file name;
- the job, report and sample ids the server gave the run (read from the run
  folder's ``job.json`` and ``meta.json``) become ``<job>``, ``<report>`` and
  ``<sample>``, the ids a sandbox gave its detonations (read from the run
  summary, :data:`_SERVICE_ID`) become ``<detonation>``, and a ledger entry's
  row id is dropped (its ``entry_id``, ``ev_0001`` ..., is what the report cites
  and stays);
- run tags (a word such as ``run``, ``local`` or ``hk`` followed by digits,
  ``run97``, ``run 97``, ``local98``, and a collection name built on one,
  ``<prefix>_hk99*``) become ``<run>``; the product's former name
  (``malspark.core.previous_name``) becomes Malspark;
- a credential becomes ``<redacted>``, in text and as the value of a JSON field
  whose name ends in a secret's name. In what the run says of the sample (the
  report, the ledger, the exports) these are the forms that belong to whoever
  ran it (:data:`SECRETS_OF_THE_OPERATOR`): keys and tokens of services,
  ``Authorization`` headers, user info in an address, private keys, JSON Web
  Tokens and settings that hold a password. The password a sample asks for is a
  finding and stays there. In the run's own records (:data:`RECORDS_OF_THE_RUN`,
  and a run summary inside another file) and in text given to :class:`Sanitiser`
  as it is, a value after any secret's name goes, short ones too, in the forms
  listed (:data:`ALL_SECRETS`), and so does every string below a JSON field with
  such a name; a number goes under the name of a password only, for under
  ``tokens`` it is a count. A mask (``***``), a placeholder (``--password PASS``),
  the word in a sentence, the digest a run summary records of a setting and the
  constant name of a Windows privilege or right (``Token: SeBackupPrivilege``,
  as a sandbox prints one), a decompiler's name (``param_1``), the quote that
  ends a string of a detection rule (``"api_key="``), what a regular expression
  or a format has in a value's place (:data:`_PATTERN`) and characters nobody can
  see are no credentials;
- in a ``settings_snapshot`` the names stay, and of the values null, booleans,
  numbers and plain words (:data:`_PLAIN`) that are no host name; any other
  value becomes ``<not shown>``;
- two keys of a JSON object that become the same placeholder both stay, the
  second with a number;
- a word the publisher names (``publish_series``) becomes ``<redacted>``;
- every network indicator is defanged: ``http`` becomes ``hxxp`` and the dots
  of a host name or an IPv4 address become ``[.]``, in URLs and in plain text,
  so the docs site never serves a live malicious address. The colons of an IPv6
  address become ``[:]`` where the run lists the address, where it stands in the
  brackets of a URL, and where it is a global one written with four or more
  groups. A host name is any
  dotted name, also with an underscore below its registered name, whose last
  label is a top-level domain in IANA's list
  (``tlds.list`` beside this file) or the ending of an overlay network
  (:data:`OVERLAY_NETWORKS`) and not a common file extension, also behind the
  dot a detection rule, a certificate or a cookie writes before it
  (``".evil.example"``, ``*.evil.example``; that dot stays) and with a dot a rule writes
  as ``\\.`` or ``|2e|``, but not the name of a
  section of an ELF file (:data:`SECTIONS`); every
  domain, address and URL of the run's ``iocs.json`` and of its sandbox and
  capture records is defanged as well, whatever its ending. A hex run whose
  decoded bytes hold an indicator is replaced by the hex of the defanged text.
  Links to the public reference services in ``REFERENCE_HOSTS`` stay as they
  are;
- a defanged copy made for open publication is marked TLP:CLEAR, whatever
  Traffic Light Protocol marking the report kept in the platform carries (the
  platform escalates it to AMBER when the report holds live network
  indicators): the report's marking banner (``**TLP:AMBER**``, in HTML
  ``<strong>TLP:AMBER</strong>``) and every ``tlp`` field of a JSON copy read
  CLEAR; a mention of TLP in prose, in code or in decoded evidence bytes stays
  as written;
- a word is found also right after a line end, a tab or a character by its number
  that is written out as text (``\\nhttp://``, ``\\u0026token=``, ``%26token=``), as
  text quoted twice or an encoded address holds it (:data:`_WRITTEN`);
- in an HTML copy each placeholder is written escaped (``&lt;job&gt;``);
- in a run summary (:meth:`Sanitiser.run_summary`; ``publish_series`` publishes
  one with each run) the strings at the key paths of ``KEPT_AS_RECORDED``, each
  matched in full from the summary's root (the model identifiers its
  ``environment`` block records), are exempt from the host and run-name rules:
  they name models, and those rules would rewrite a model name that looks like
  a host or a run tag. Every other rule applies to them, the local-path rule
  first (the record keeps a path-shaped identifier by its base name already).
  The same shape anywhere else, in any other document, is the run's text.

Defanging changes bytes, so a published ledger entry no longer matches the
digest it carries; the docs say so and point at reproducing the run instead.
The step prints what it replaced, by rule and by value, for review.

    python -m scripts.benchmark.publish_evidence RUN_DIR [--out DIR]
"""

from __future__ import annotations

import argparse
import html
import ipaddress
import json
import re
from collections import Counter
from collections.abc import Callable, Iterable, Sequence
from pathlib import Path
from typing import Any

from malspark.core.previous_name import CURRENT_NAME, PREVIOUS_NAME
from malspark.reporting.string_row_form import (
    DOTTED_NAME,
    EXPORTED_FORM_KINDS,
    NOT_A_PLAIN_HOST_BY_FORM,
)

OUT = Path(__file__).resolve().parents[2] / "apps" / "docs" / "public" / "assets" / "benchmark"

# The published files, under the names the report's own links use.
TEXT_FILES = ("report.md", "report.html", "evidence-bundle.html")
JSON_FILES = ("evidence.json", "evidence-bundle.json", "stix-bundle.json", "mitre.json")
# The run's own summary, which ``publish_series`` publishes and the docs do not link.
RUN_SUMMARY = "run-summary.json"
# The records a run keeps of itself; every other file is about the sample.
RECORDS_OF_THE_RUN = frozenset({"job.json", "usage.json", "events.json", RUN_SUMMARY})
# The rules whose match no command prints.
NOT_SHOWN = frozenset({"credential", "word"})

# Public reference services the report links to for the sample or a technique;
# a link to one of them (or to a subdomain) is not an indicator of the sample.
REFERENCE_HOSTS = (
    "virustotal.com",
    "bazaar.abuse.ch",
    "attack.mitre.org",
    "w3.org",
)

# The top-level domains IANA delegates, one per line; a dotted name ending in
# anything else (a CSS class, a rule keyword, a detection label) is not a host.
TLDS = frozenset(
    line.strip().lower()
    for line in (Path(__file__).with_name("tlds.list")).read_text(encoding="ascii").splitlines()
    if line.strip() and not line.startswith("#")
)

# The endings an overlay network resolves itself, in no list of IANA's: Tor (RFC 7686), I2P.
OVERLAY_NETWORKS = frozenset({"onion", "i2p"})

# Top-level domains that are also file extensions; a name ending in one is a file.
FILE_EXTENSIONS = frozenset(
    "zip mov py sh so md rs pl cab ps bat exe dll sys dat bin cmd js json log txt csv".split()
)

# Detection-rule keywords that end in a top-level domain (Suricata's
# ``http.host`` buffer); a rule the report prints keeps them.
RULE_KEYWORDS = frozenset({"http.host"})

# Sections of an ELF file whose name, behind its dot, ends in a top-level domain.
SECTIONS = frozenset({"data.rel.ro", "bss.rel.ro", "note.gnu.property", "text.hot"})

# The run-folder records that hold network indicators, and the keys of a
# sandbox or capture record whose values are an address or a host name.
# A domain row of the file's strings that nothing in the run reads as a host
# is served as its form (``string_row_form``); its value is defanged as every
# domain row's is.
INDICATOR_KINDS = (
    "ip",
    "domain",
    "url",
    EXPORTED_FORM_KINDS[DOTTED_NAME],
    EXPORTED_FORM_KINDS[NOT_A_PLAIN_HOST_BY_FORM],
)
NETWORK_RECORD_KINDS = ("sandbox_network", "pcap")
NETWORK_KEYS = frozenset({"dst", "src", "ip", "domain", "host", "hostname", "query", "url"})

# The key paths of a run summary, from its root, whose strings the host and
# run-name rules leave as recorded: ``*`` is any key, ``[]`` any item of a
# list. A key at a path is treated as its value is (the model identifiers that
# key a count).
_Paths = tuple[tuple[str, ...], ...]
KEPT_AS_RECORDED: _Paths = (
    ("environment", "agents", "*", "requests", "[]", "model"),
    ("environment", "agents", "*", "response_models", "*"),
    ("environment", "agents", "*", "response_models_reduced", "[]"),
)

_UUID = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"
# A character written out as text: ``\n``, ``\x22``, ``\u0026``, ``\046``, ``%26``, ``%2526``,
# ``%u0026`` and PowerShell's `` `n ``. Most end in a letter or a digit, which hides where the
# next word begins, so the rules read a text that holds one twice: with a mark after each, then
# as it is, for ``\run97`` may be a line end or a folder. The mark is no character of Unicode
# and is taken out again. ``\b`` and its like are left alone: in a rule they bound a word.
_WRITTEN = re.compile(
    r"\\(?:[nrt]|x[0-9A-Fa-f]{2}|u[0-9A-Fa-f]{4}|U[0-9A-Fa-f]{8}|[0-3][0-7]{2}|0)"
    r"|`[nrt0]|%(?:25)*(?:u[0-9A-Fa-f]{4}|[0-9A-Fa-f]{2})"
)
_MARK = "\U0010ffff"
# A quote written out as text, but for the ones that only have backslashes.
_WRITTEN_QUOTE = re.compile(
    r"(?<!\\)(?P<depth>\\++)(?:(?:x|u00|U000000)(?:(?P<double>22)|27)|0(?:(?P<octal>42)|47))"
    r"|(?P<of_an_address>%)(?:25)*(?:u00)?(?:(?P<percent>22)|27)"
    r"|&(?:(?P<entity>quot|#0*34|#[xX]0*22)|apos|#0*39|#[xX]0*27);"
)
# A path starts a word; after a slash written out it is a part of a longer one.
_LOCAL_PATH = re.compile(
    rf"(?<![\w.~])(?<!2[Ff]{_MARK})/(?:home|tmp|root|Users|var/folders)/"
    r"[^\s\"'<>&|,;)\]}\\]*"
)
# A run tag: a tag word with digits joined on, or ``run`` / ``hk`` and a spaced
# number, with the collection prefix it was given. A Ghidra local such as
# ``local_18`` and a model id such as ``x-5-5`` are not run tags.
_RUN_NAME = re.compile(
    r"\b(?:[a-z][a-z0-9]*_)?(?:(?:haiku|hk|run|local)\d+|(?:run|hk) \d+\b)[a-z0-9_]*\*?",
    re.IGNORECASE,
)
_FORMER_NAME = re.compile(re.escape(PREVIOUS_NAME), re.IGNORECASE)
# A quote, also escaped in quoted text or written as an HTML entity.
_Q = r"(?:\\*[\"'`]|&(?:quot|apos|#0?3[49]|#x2[27]);)"
# Where a secret's name may begin: after a prefix (``DB_``, ``auth-``) or at a capital
# (``dbPassword``).
_START = r"(?:(?<![A-Za-z0-9])|(?<=[a-z0-9])(?=(?-i:[A-Z])))"
# ``:`` and ``=`` written out as text, and the space.
_WRITTEN_SEP = rf"(?:%(?:25)*|\\+x|\\+u00)3[ADad]{_MARK}"
_SPACE = rf"(?:\s|(?:%(?:25)*|\\+x|\\+u00)20{_MARK})"
_SEP = rf"{_Q}?[ \t]*(?::(?![:=/])|=(?![=~>])|:=|=>|{_WRITTEN_SEP})[ \t]*"
_CHAR = r"(?:[^\s\"'`<>&\\]|&(?!(?:quot|apos|lt|gt|#\w+);)|\\(?![\"'`nrt\\]))"
_VALUE = rf"(?={_CHAR}{{3}}){_CHAR}*(?![.,;:)\]}}]){_CHAR}"
# What tells an unquoted value from the next word of a sentence.
_LOOKS = rf"(?={_CHAR}{{16}}|{_CHAR}*(?:[0-9@#$%^*+=~]|[!?](?={_CHAR})|(?-i:[a-z][A-Z])))"
_SCHEME = r"(?:basic|bearer|digest|token|negotiate|ntlm|apikey)"
# What a decompiler calls a variable, a function or an address, and a short number.
_CODE = (
    r"(?:(?-i:(?:local|param|[a-z]{1,3}Var|(?:PTR_)?(?:FUN|DAT|LAB)|PTR)_?[0-9a-f]+)"
    r"|0x[0-9a-f]{1,16})(?=->|[\s;,:.)(\[\]}*&<>|\"'`\\]|\Z)"
)
# Characters nobody can see, as they are and written out: the end of a string and what fills it.
_UNSEEN = (
    r"(?:(?:[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f\xad\u200b-\u200f\u2060-\u2064\ufeff]"
    r"|(?:%(?:25)*|\\+x|\\+u00)(?:[01][0-9a-f]|7f)|\\+0{1,3}(?![0-7]))"
    rf"{_MARK}?)++"
)
# What stands in a secret's place: a mask, a variable, a placeholder, a type, a state.
_STAND_IN = (
    rf"(?:{_SCHEME}[ \t]+)?(?:\*+|x{{3,}}|\.{{3}}|…|(?-i:<[a-z][a-z _-]*>|&lt;[a-z][a-z _-]*&gt;"
    r"|\[[a-z][a-z _-]*\]|\$[A-Z_][A-Z0-9_]*|Se[A-Z][A-Za-z]+(?:Privilege|Right))"
    r"|\$?\{[A-Za-z_.!]*\}|%[a-z]|--?[a-z][a-z-]*|your[_-][a-z_-]+|pass|password|passwd|pwd"
    r"|passphrase|cookie|(?:api[_-]?)?key|token|secret|value|string|str|bytes|int|bool|any"
    r"|none|null|nil|undefined|true|false|empty|unknown|required|optional|unset|missing|redacted"
    r"|masked|hidden|example|not|yes|no|n/a"
    # Of an access token its kind, of a key its algorithm or its place in the registry.
    r"|primary|impersonation|identification|delegation|anonymous"
    r"|(?:x|ed)(?:25519|448)|(?:rsa|aes|sha|chacha|salsa)-?\d{0,4}(?:-(?:cbc|ctr|ecb|gcm))?"
    r"|(?-i:HKEY_[A-Z_]+|HK(?:LM|CU|CR|U))(?:\\[^\r\n\"'`]{0,400})?"
    rf"|{_CODE}|{_SCHEME}|{_UNSEEN})"
)
_STANDS = rf"(?!{_STAND_IN}[.,;:)\]}}|]*(?:\s|{_Q}|[<\\]|&[lg]t;|\Z))"
# The end of a regular expression, what it lets a value be, and the place of one in a format.
_PATTERN = (
    r"/[a-z]{0,4}(?:[\s\"'`]|\Z)|\(?(?:\[\^?[^\]\s]{1,64}\]|\.|\\+[dswDSW])(?:[*+?]|\{\d)"
    r"|%[-0-9.]{0,8}l{0,2}[a-z](?=[&;,/]|\Z)|\$?\{[a-z_.]{0,64}\}(?=[&/])"
)
# An expression of a program that reads the value from elsewhere.
_NO_CODE = (
    r"(?![A-Za-z_.]+[(\[]|\$\(|(?:self|cls|args|settings|config|os|env|process)\.[A-Za-z_.]+(?!\w)"
    rf"|[*(]*{_CODE}|\*?\(\w+ \*+\)|{_PATTERN})"
)


def _after(names: str, value: str = _VALUE) -> tuple[re.Pattern[str], ...]:
    """The forms in which a value follows one of ``names``; group 1 is what stays."""
    named = rf"{_START}(?:{names})"
    return tuple(
        re.compile(form, re.IGNORECASE | re.MULTILINE)
        for form in (
            # name: "value", --name "value", "--name", "value"
            rf"((?:{named}{_SEP}|(?<![\w-])--?(?:[a-z0-9]+-)*(?:{names})(?:{_Q},)?[ \t]+)"
            rf"[fbr]{{0,2}}(?P<q>{_Q}))"
            rf"(?!{_STAND_IN}(?P=q))(?:(?!(?P=q))[^\r\n])++(?=(?P=q))",
            # name=value
            rf"({named}{_Q}?(?:=(?!=)|{_WRITTEN_SEP})){_STANDS}{_NO_CODE}{value}",
            # name: value, name = value, --name value
            rf"((?:{named}{_SEP}|(?<![\w-])--?(?:[a-z0-9]+-)*(?:{names})[ \t]+))"
            rf"{_STANDS}{_NO_CODE}{_LOOKS}{value}",
            # a line that is only name: value
            rf"((?:^|(?<=[nr]{_MARK}))[ \t>*-]*+(?:[\w.-]*[_.-])?(?:{names}){_Q}?[ \t]*:[ \t]+)"
            rf"{_STANDS}{_NO_CODE}{value}(?=[ \t]*[,;]?[ \t]*(?:$|[\\`]+[nr]{_MARK}))",
        )
    )


_SERVICE_NAMES = (
    r"api[_-]?keys?|(?:api|auth|access|refresh|bot)[_-]?tokens?|access[_-]?key(?:s|[_-]?id)?"
    r"|(?:secret[_-]?)?access[_-]?keys?|secret[_-]?keys?|client[_-]?secrets?"
)
# A variable of the environment that holds a key; that of a cipher, of a table or of the
# registry is none.
_KEY_VARIABLE = (
    r"(?-i:(?<=[A-Z0-9]_)(?<!PUBLIC_)(?<!PRIMARY_)(?<!FOREIGN_)(?<!REG_)(?<!REGISTRY_)(?<!RUN_)"
    r"(?<!XOR_)(?<!AES_)(?<!DES_)(?<!RC4_)(?<!RSA_)KEY)"
)
# A setting that holds a secret: as a variable of the environment, or by its path.
_SETTING_NAMES = (
    r"(?-i:(?<=[A-Z0-9]_)(?:PASSWORD|PASSWD|PASS|PWD|TOKEN|SECRET))"
    rf"|{_KEY_VARIABLE}"
    r"|(?:llm|memory|sandbox|static|mcp|database|storage)\.(?:[\w-]{1,64}\.){0,8}[\w-]{0,64}"
    r"(?:password|passwd|token|secret)"
)
_NAMES = (
    rf"{_SERVICE_NAMES}|{_KEY_VARIABLE}|passwords?|passwd|pwd|(?<=_)pass|passphrase"
    r"|secrets?|credentials|cookie"
    # ``PublicKeyToken`` is part of the name of a program library.
    r"|(?<!publickey)(?<!public[_-]key[_-])tokens?|private[_-]?keys?|authorization"
)
# The names under which a number is a secret; under any other it is a count.
_OF_A_PASSWORD = re.compile(
    rf"(?:pass(?:word|wd|phrase)?|pwd|secret)(?P<field>{_Q})?(?:{_Q}|[\s:=>,])*$", re.IGNORECASE
)
_OF_TOKENS = re.compile(rf"tokens(?:{_Q}|[\s:=>,])*$", re.IGNORECASE)
_COUNT = re.compile(r"[\[({]*[-+]?(?!\d{20})\d[\d.,_/]*(?:e[-+]?\d+)?[km%]?", re.IGNORECASE)
# What every one of these names holds; a field named without it needs no closer look.
_MAY_NAME_A_SECRET = re.compile(
    r"key|token|secret|pass|pwd|credential|cookie|authorization", re.IGNORECASE
)
_LINE = rf"(?:\\+[nr]{_MARK}?|[\s\"'+,])"
# The forms that are a credential whatever the text is about.
_BY_FORM = (
    re.compile(
        rf"(?i)({_START}authorization{_SEP}{_Q}?(?:{_SCHEME}[ \t]+)?){_STANDS}(?:"
        rf"(?:[\w-]+=(?:{_Q}[^\"'\r\n\\]*{_Q}|[^\s,\"'<>\\]+)(?:,[ \t]*)?)+(?![\w+/=])"
        rf"|{_LOOKS}{_VALUE})"
    ),
    re.compile(rf"(?i)\b(bearer{_SPACE}+)[A-Za-z0-9._~+/=-]{{16,}}"),
    re.compile(
        r"(?i)\b((?:api[_-]?key|x-apikey|token|secret|cookie)[\"']?\s*"
        # On the line after ``=`` a quoted value is the name's, and other text is the next string.
        rf"(?:=[ \t]*(?:\r?\n[ \t]*(?=[\"']))?|(?::|{_WRITTEN_SEP})\s*)[\"']?)"
        rf"(?!(?-i:Se[A-Z][A-Za-z]+(?:Privilege|Right))(?!\.*[A-Za-z0-9_~+/=-])|{_CODE}|HKEY_)"
        r"[A-Za-z0-9._~+/=-]{16,}"
    ),
    re.compile(r"(?<![A-Za-z0-9])(?:sk|pk|rk)-[A-Za-z0-9_-]{20,}\b"),
    re.compile(r"(?<![A-Za-z0-9])(?:gh[oprsu]|github_pat)_[A-Za-z0-9_]{20,}\b"),
    re.compile(r"(?<![A-Za-z0-9])(?:hf_[A-Za-z0-9]{16,}|(?:xox[bp]|glpat)-[A-Za-z0-9_-]{16,})\b"),
    re.compile(r"(?<![A-Za-z0-9])A[KS]IA[0-9A-Z]{16}\b"),
    re.compile(r"(?<![A-Za-z0-9])AIza[A-Za-z0-9_-]{35}"),
    re.compile(r"(?<![A-Za-z0-9])ey[JA][A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*"),
    # A private key's block; without its end line, as many whole lines as follow.
    re.compile(
        rf"(-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY(?: BLOCK)?-----){_LINE}*+"
        rf"(?:[A-Z][A-Za-z-]+: [^\r\n\\]*{_LINE}++)*[A-Za-z0-9+/=]{{16,}}+"
        rf"(?:(?:{_LINE}++[A-Za-z0-9+/=]++)*{_LINE}*-----END [A-Z0-9 ]+-----"
        rf"|(?:{_LINE}++[A-Za-z0-9+/=]{{16,}}+)*)"
    ),
    # scheme://user:password@host, scheme://token@host, also with escaped slashes
    re.compile(
        rf"(?i)(?<![a-z0-9])([a-z][a-z0-9+.-]{{0,20}}:\\*/\\*/)"
        rf"(?:[^\s/@:\"'`<>\[\](){{}}\\]*:(?!{_STAND_IN}@)[^\s/?#\"'`<>\\]+|[a-z0-9_-]{{20,}})(?=@)"
    ),
)
SECRETS_OF_THE_OPERATOR = (
    *_BY_FORM,
    *_after(_SERVICE_NAMES, r"[^\s\"'`<>&,;\\]*(?![.:)\]}])[^\s\"'`<>&,;\\]"),
    *_after(_SETTING_NAMES),
)
ALL_SECRETS = (
    re.compile(
        rf"(?i)({_START}cookie{_SEP}{_Q}?)[\w.%-]+=[^\s;,\"'`<>\\]+"
        r"(?:;[ \t]*[\w.%-]+(?:=[^\s;,\"'`<>\\]*)?)*"
    ),
    *_BY_FORM,
    *_after(_NAMES),
    re.compile(rf"(?i)\b(bearer{_SPACE}+){_STANDS}{_LOOKS}{_VALUE}"),
)
# A value that is a secret under every name of one.
_ANY_SECRET = "a1" * 12
# The digest a run summary records of each setting, under the setting's name.
_SETTING_DIGESTS = ("fingerprint", "parts", "settings")
# A value of a settings snapshot that is shown.
_PLAIN = re.compile(r"[A-Za-z0-9._-]{0,64}")
_NOT_SHOWN = "<not shown>"
# A host ends where another address begins (``http://|https://``, a search pattern). JSON
# may write each slash with a backslash, and so does a regular expression.
_URL = re.compile(
    r"\b[hH][tT][tT][pP]([sS]?):(\\*/\\*/)"
    r"((?:<redacted>@)?(?:(?!\b(?i:https?):\\*/\\*/)[^/\s\"'<>&)\]\\])+"
    r"|(?=\b(?i:https?):\\*/\\*/))"
)
# What begins with the name or the number of a host, whatever follows it, also behind labels
# that a wildcard or the place of a value stands for (``*.``, ``{id}.``, ``cdn-%s.``); the parts
# of a pattern that a repetition or a range of characters goes on from are none.
_PLAIN_HOST = re.compile(
    r"(?:<redacted>@|\w[\w.%+:~!$=-]*@)?(?:[\w%${}*-]{1,64}\.){0,8}?[\w-]++(?:\.[\w-]++)++"
    r"(?!\+|\{\d|\*(?!\*|[.,;:!?]*\Z)|\[\^?\w-\w)"
)
# Where a host's name begins: not inside a longer name. A detection rule, a certificate and a
# cookie write a domain with all that is below it behind a dot of its own
# (``content:".evil.example"``, ``*.evil.example``, ``Domain=.evil.example``), and there it begins
# after that dot: behind a quote, also one written out as text, a wildcard, an equals sign or the
# tag of a code span or a cell, and at the start of a text, as in a JSON string, which is read
# without its quotes. Elsewhere such a word is a style sheet's (``.card.name``).
_OPENS = (
    r"[\"'`\u201c\u2018\u00ab*=]",
    *("quot;", "apos;", "ldquo;", "lsquo;"),
    *("#x27;", "#x22;", "#39;", "#34;", "#039;", "#034;"),
    *(rf"2[27Aa]{_MARK}", rf"04[27]{_MARK}"),
    *("<code>", "<td>", "<th>", "<li>", "<strong>", "<em>", r"\A"),
)
_BEGINS = rf"(?:(?<![\w.\-])|{'|'.join(rf'(?<={opens}\.)' for opens in _OPENS)})"
_DOMAIN = re.compile(
    _BEGINS + r"((?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+([a-z]{2,24}|i2p))(?![\w-]|\.[a-z0-9])",
    re.IGNORECASE,
)
# A host with an underscore below its registered name, which itself can hold none.
_UNDERSCORED = re.compile(
    _BEGINS + r"(?=[\w.\-]*_)((?:[a-z0-9_-]+\.)+[a-z0-9-]+\.(?:[a-z]{2,24}|i2p))"
    r"(?![\w-]|\.[a-z0-9])",
    re.IGNORECASE,
)
# An address of an overlay network begins after any dot of its own, also the last one of an
# ellipsis: nothing else ends as it does.
_OVERLAY = re.compile(
    r"(?<![\w\-])(?<![\w\-]\.)((?:[a-z0-9_-]+\.)+(?:"
    + "|".join(sorted(OVERLAY_NETWORKS))
    + r"))(?![\w-]|\.[a-z0-9])",
    re.IGNORECASE,
)
# A dot as a rule writes it for itself: escaped in a pattern, by its number in a content string.
_WRITTEN_DOT = r"(?:(?<!\\)\\++\.|\|2[eE]\|)"
_ANY_DOT = rf"(?:\.|{_WRITTEN_DOT})"
# Every run of labels and dots, each read once; :meth:`Sanitiser._defang_written_host` says
# which is a host with a dot written so.
_LABELS = re.compile(rf"(?:[A-Za-z0-9_-]++|{_ANY_DOT})++")
# Where a backslash is a folder's: behind a drive or a variable of the environment.
_FOLDER = re.compile(r"(?<![A-Za-z])[A-Za-z]:\\|%\w{1,64}%\\")
# The backslash between two parts of a path, as written or as JSON text escapes it.
_PATH_PART = re.compile(r"[\w)$](\\{1,2}|\\{4})\Z")
# The word before a ``\s`` that is a pattern's blank and no folder's first letter: one in
# capitals, as a request's method is, but no root of the registry, or one that holds a
# character no path can.
_BEFORE_A_BLANK = re.compile(r"(?:\\b)?+[^\w\\]*+(?!HK[A-Z_]*+\Z)[A-Z]++|[^\\]*[|*?<>][^\\]*")
_HEX = re.compile(r"(?<![0-9a-fA-F])(?:[0-9a-fA-F]{2}){12,}(?![0-9a-fA-F])")
# Bytes read back as UTF-16LE show as a run of characters above U+00FF.
_WIDE = re.compile("[\u0100-\ud7ff\ue000-\uffff]{8,}")
_PLACEHOLDER = re.compile(r"<(job|report|sample|detonation|run|redacted)>")
# The report's Traffic Light Protocol marking banner, at any level, as the
# Markdown prints it and the HTML renders it.
TLP_LEVELS = frozenset({"CLEAR", "WHITE", "GREEN", "AMBER", "AMBER+STRICT", "AMBER_STRICT", "RED"})
_TLP = re.compile(
    r"(\*\*|<strong>)TLP:(?:CLEAR|WHITE|GREEN|AMBER(?:\+STRICT|_STRICT)?|RED)"
    r"(?![\w+\-])(?=\*\*|</strong>)",
    re.IGNORECASE,
)
PUBLIC_TLP = "CLEAR"
_OCTET = r"(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)"
# An address may end a sentence; a fifth dotted number makes it something else.
_IPV4 = re.compile(rf"(?<!\d)(?<!\d\.)(?:{_OCTET}\.){{3}}{_OCTET}(?!\d|\.\d)")
_WRITTEN_IPV4 = re.compile(
    r"(?<!\d)(?<!\d\.)(?<!\d\\\.)(?<!\d\\\\\.)(?<!\d\|2[eE]\|)"
    rf"(?=[\d.]*+{_WRITTEN_DOT})(?:{_OCTET}{_ANY_DOT}){{3}}{_OCTET}"
    rf"(?!\d|{_ANY_DOT}\d)"
)
# A run of hex groups and colons; :func:`_ipv6` says whether it is an address.
_IPV6 = re.compile(
    r"(?<![\w:])(?=[0-9A-Fa-f]{0,4}:[0-9A-Fa-f:])[0-9A-Fa-f:]++"
    r"(?:\.\d{1,3}){0,3}(?!\w)"
)
_GLOBAL_IPV6 = ipaddress.IPv6Network("2000::/3")


def _ipv6(text: str) -> ipaddress.IPv6Address | None:
    """The IPv6 address ``text`` is, in brackets, with a port or before a colon too."""
    bracketed = re.fullmatch(r"\[([^\]]+)\](?::\d+)?", text.strip())
    text = (bracketed.group(1) if bracketed else text.strip()).split("%")[0]
    for candidate in (text, text.removesuffix(":")):
        try:
            return ipaddress.IPv6Address(candidate)
        except ValueError:
            continue
    return None


def _is_reference(host: str) -> bool:
    host = host.lower().split(":")[0].rstrip(".")
    return any(host == ref or host.endswith("." + ref) for ref in REFERENCE_HOSTS)


def is_host(name: str) -> bool:
    last = name.rsplit(".", 1)[-1].lower()
    return (
        last in TLDS | OVERLAY_NETWORKS
        and last not in FILE_EXTENSIONS
        and name.lower() not in RULE_KEYWORDS
        and not _is_reference(name)
    )


def is_plain_host(text: str) -> bool:
    """Whether ``text``, what follows the slashes of an address, names a host and is no pattern."""
    return bool(_PLAIN_HOST.match(text))


def _defang(value: str) -> str:
    return re.sub(_ANY_DOT, "[.]", re.sub(r"^[hH][tT][tT][pP]", "hxxp", value))


def _in_a_windows_path(text: str, at: int, end: int) -> bool:
    """Whether the run of labels from ``at`` to ``end`` is a part of a Windows path.

    It is where its word names a drive or a variable before it, and where a word
    and a backslash stand before it and its one dot is behind the same
    (``Program Files\\x\\.com``, ``\\\\srv\\share\\.me``, ``HKCU\\Software\\.net``): a
    folder, a share or a key whose own name begins with the dot. The blank a pattern
    escapes before a host (``GET\\sevil\\.com``) is none, where the word before it shows
    a pattern (:data:`_BEFORE_A_BLANK`).
    """
    word = re.split(r"\s", text[max(0, at - 260) : at])[-1]
    if _FOLDER.search(word):
        return True
    before = _PATH_PART.search(text, max(0, at - 5), at)
    if before is None:
        return False
    word = re.split(rf"[\"'{_MARK}]", word)[-1].removesuffix(before.group(1))
    if re.match(r"s[A-Za-z0-9]", text[at:end]) and _BEFORE_A_BLANK.fullmatch(word):
        return False
    return bool(re.fullmatch(rf"[\w-]++{re.escape(before.group(1))}\.[\w-]++", text[at:end]))


def _openings(text: str, quote: str) -> frozenset[int]:
    """Where ``quote``, written with the backslashes it has, opens a string of its line.

    An apostrophe or a quote after a letter opens none, unless the letter marks the string.
    """
    depth = len(quote) - len(quote.lstrip("\\"))
    line = r"[\r\n]" + (rf"|(?<!\\)\\{{{(depth + 1) // 2}}}[nr]" if depth else "")
    # A longer row of backslashes before the quote stands for backslashes inside the string.
    token = rf"{line}|(?<!\\)(?:\\{{{2 * (depth + 1)}}})*+(?P<q>{re.escape(quote)})"
    found: set[int] = set()
    inside = False
    for match in re.finditer(token, text, re.IGNORECASE):
        at = match.start("q")
        if at < 0:
            inside = False
        elif inside:
            apostrophe = quote.endswith("'") and text[match.start() - 1].isalnum()
            inside = apostrophe and text[match.end() : match.end() + 1].isalnum()
        elif not re.search(r"\w$(?<!\W[bfruL])(?<!^[bfruL])", text[max(0, at - 2) : at]):
            found.add(at)
            inside = True
    return frozenset(found)


def _is_sentence(name: str, value: str) -> bool:
    """Whether ``value``, under ``tokens``, says how many there were; no token has a space."""
    return bool(_OF_TOKENS.search(name)) and len(value.split()) > 2


def _holds_a_secret(match: re.Match[str], openings: dict[str, frozenset[int]]) -> bool:
    """Whether what a credential rule matched is one: no text between two strings, no count.

    ``openings`` keeps what :func:`_openings` found in the text, by the quote.
    """
    if quote := match.groupdict().get("q"):
        if quote not in openings:
            openings[quote] = _openings(match.string, quote)
        value = match.string[match.end(1) : match.end()]
        return match.start("q") in openings[quote] and not _is_sentence(match.group(1), value)
    if not match.lastindex or not _COUNT.fullmatch(
        value := match.string[match.end(1) : match.end()]
    ):
        return True
    name = _OF_A_PASSWORD.search(match.group(1))
    # A small number in a JSON field is a count under any name.
    return bool(name) and not (name["field"] and len(value) < 5)


def _marked(text: str) -> str:
    """``text`` with the mark after each character written out as text."""
    return _WRITTEN.sub(rf"\g<0>{_MARK}", text.replace(_MARK, ""))


def _id(value: str) -> re.Pattern[str]:
    """What finds an id: the server's own wherever it stands, a sandbox's as a word."""
    if re.fullmatch(_UUID, value):
        return re.compile(value)
    return re.compile(rf"(?<![A-Za-z0-9]){re.escape(value)}(?![A-Za-z0-9])")


def undone(text: str, nested: bool = False) -> str:
    """``text`` with what is written out as text undone once: HTML entities, escapes, percent
    encoding. An ampersand or a percent sign that is encoded over and over is undone whole.

    With ``nested`` a quote that is written out keeps backslashes before it, and one with
    backslashes stays as it is: the quote of a string inside a string ends the inner one only.
    """
    text = re.sub(r"&(?:(?:amp|#0*38|#[xX]0*26);)+", "&", text)
    if not nested:
        return re.sub(rf"{_WRITTEN.pattern}|\\([\"'\\/])", _character, html.unescape(text))
    text = html.unescape(_WRITTEN_QUOTE.sub(_nested_quote, text))
    return re.sub(rf"(?<!\\)\\++[\"']|{_WRITTEN.pattern}|\\([\\/])", _character, text)


def _nested_quote(match: re.Match[str]) -> str:
    """The quote that is written out: by an escape, with the backslashes it has where it is not;
    else with a number no nested string gives it, so it pairs only with one written alike."""
    double = match["double"] or match["octal"] or match["percent"] or match["entity"]
    if match["depth"]:
        depth = 2 * len(match["depth"]) - 1
    else:
        depth = 4 if match["of_an_address"] else 2
    return "\\" * depth + ('"' if double else "'")


def _character(match: re.Match[str]) -> str:
    """The character that is written out."""
    if match.group(1):
        return match.group(1)
    written = match.group(0)
    if written[-1] in "\"'":
        return written
    if short := {"n": "\n", "r": "\r", "t": "\t"}.get(written[1:]):
        return short
    if written[1].isdigit() and written[0] != "%":
        number = int(written[1:], 8)
    else:
        number = int(re.split("[uU]", written)[-1] if "u" in written.lower() else written[-2:], 16)
    if number >= 0x110000 or 0xD800 <= number < 0xE000:
        return "\ufffd"
    # What nobody can see is part of no value.
    return char if (char := chr(number)).isprintable() or char in "\t\n\r" else " "


def _former_name(match: re.Match[str]) -> str:
    word = match.group(0)
    if word.isupper():
        return CURRENT_NAME.upper()
    return CURRENT_NAME.capitalize() if word[0].isupper() else CURRENT_NAME


class Sanitiser:
    """Applies the rules above to text and counts each replacement by rule and value."""

    def __init__(
        self,
        ids: dict[str, str],
        indicators: frozenset[str] = frozenset(),
        words: Sequence[str] = (),
    ) -> None:
        self.secrets: tuple[re.Pattern[str], ...] = ALL_SECRETS
        self.digests: set[str] = set()  # the digests of settings that were left as recorded
        # An id a server gave the run -> its placeholder; the longest first, one may begin another.
        self.ids = dict(sorted(ids.items(), key=lambda item: (-len(item[0]), item[0])))
        # Words the publisher does not repeat, in any case and also inside a longer word.
        self.words = re.compile("|".join(map(re.escape, words)), re.IGNORECASE) if words else None
        self.counts: Counter[tuple[str, str]] = Counter()
        # The run's own indicators, longest first, so a URL goes before its host.
        self.addresses = {a for a in map(_ipv6, indicators) if a and a.packed.strip(b"\0") > b"\1"}
        literals = sorted(
            (i for i in indicators if not _is_reference(i) and not _ipv6(i)), key=len, reverse=True
        )
        self.indicators = (
            re.compile(
                # A dot of its own may stand before one (see _BEGINS), wherever it is written.
                r"(?<![\w\-])(?<![\w.\-]\.)(?:"
                + "|".join(re.escape(i).replace(r"\.", _ANY_DOT) for i in literals)
                + r")(?![\w-]|\.\w)",
                re.IGNORECASE,
            )
            if literals
            else None
        )

    def fresh(self) -> Sanitiser:
        """A sanitiser with the same rules that has counted nothing yet."""
        other = Sanitiser(self.ids)
        other.indicators, other.words = self.indicators, self.words
        other.addresses, other.secrets = self.addresses, self.secrets
        return other

    def reading(self, secrets: tuple[re.Pattern[str], ...]) -> Sanitiser:
        """These rules with ``secrets`` for the credentials, counted together with this one's."""
        other = self.fresh()
        other.secrets, other.counts, other.digests = secrets, self.counts, self.digests
        return other

    def for_file(self, name: str) -> Sanitiser:
        """The rules for a run's file: all secrets in its own records, else the operator's."""
        return self.reading(ALL_SECRETS if name in RECORDS_OF_THE_RUN else SECRETS_OF_THE_OPERATOR)

    def _sub(
        self, rule: str, pattern: re.Pattern[str], text: str, repl: Callable[[re.Match[str]], str]
    ) -> str:
        def counted(match: re.Match[str]) -> str:
            new = repl(match)
            if new != match.group(0):
                self.counts[(rule, match.group(0).replace(_MARK, "")[:80])] += 1
            return new

        return pattern.sub(counted, text)

    def _redact(self, pattern: re.Pattern[str], text: str) -> str:
        """``text`` with ``<redacted>`` for each credential ``pattern`` finds."""
        openings: dict[str, frozenset[int]] = {}
        parts: list[str] = []
        done = at = 0
        while match := pattern.search(text, at):
            stays = match.end(1) if match.lastindex else match.start()
            if _holds_a_secret(match, openings):
                self.counts[("credential", match.group(0).replace(_MARK, "")[:80])] += 1
                parts += [text[done:stays], "<redacted>"]
                done = at = match.end()
            else:
                at = stays
        return "".join([*parts, text[done:]])

    def text(self, text: str, html: bool = False) -> str:
        text = self._text(text)
        if html:
            text = _PLACEHOLDER.sub(r"&lt;\1&gt;", text)
        return text

    def _text(self, text: str, decode: bool = True, names: bool = True) -> str:
        """``text`` with the rules applied; without ``names``, the host and run-name rules
        are left out (:data:`KEPT_AS_RECORDED`)."""
        if (marked := _marked(text)) != text:
            text = self._reading(marked, decode, names).replace(_MARK, "")
        return self._reading(text, decode, names)

    def _reading(self, text: str, decode: bool, names: bool) -> str:
        """``text`` with each rule applied once, in their order."""
        for value, placeholder in self.ids.items():
            if value in text and (found := len(_id(value).findall(text))):
                self.counts[("server id", placeholder)] += found
                text = _id(value).sub(placeholder, text)
        if self.words:
            text = self._sub("word", self.words, text, lambda m: "<redacted>")
        text = self._sub(
            "local path", _LOCAL_PATH, text, lambda m: m.group(0).rstrip("/").rsplit("/", 1)[-1]
        )
        if names:
            text = self._sub("run name", _RUN_NAME, text, lambda m: "<run>")
        text = self._sub("former name", _FORMER_NAME, text, _former_name)
        for pattern in self.secrets:
            text = self._redact(pattern, text)
        if decode:
            text = self._sub("tlp", _TLP, text, lambda m: f"{m.group(1)}TLP:{PUBLIC_TLP}")
            text = self._sub("hex", _HEX, text, self._defang_hex)
            text = self._sub("utf16le", _WIDE, text, self._defang_wide)
        text = self._sub("url", _URL, text, self._defang_url)
        if self.indicators:
            text = self._sub("indicator", self.indicators, text, lambda m: _defang(m.group(0)))
        if names:
            for pattern in (_DOMAIN, _UNDERSCORED, _OVERLAY):
                text = self._sub("host", pattern, text, self._defang_host)
            text = self._sub("host", _LABELS, text, self._defang_written_host)
        text = self._sub("indicator", _IPV6, text, self._defang_listed_ipv6)
        text = self._sub("ipv6", _IPV6, text, self._defang_ipv6)
        text = self._sub("ipv4", _WRITTEN_IPV4, text, lambda m: _defang(m.group(0)))
        return self._sub("ipv4", _IPV4, text, lambda m: m.group(0).replace(".", "[.]"))

    def holds_a_credential(self, text: str) -> bool:
        """Whether a credential rule finds one in ``text``; none is counted."""
        read = self.fresh()
        for reading in {text, _marked(text)}:
            for pattern in self.secrets:
                read._redact(pattern, reading)
        return bool(read.counts)

    def ids_in(self, text: str) -> list[str]:
        """The ids of the servers that stand in ``text``."""
        held = [value for value in self.ids if value in text]
        readings = (text, _marked(text)) if held else ()
        return [value for value in held if any(_id(value).search(read) for read in readings)]

    def _defanged_bytes(self, data: bytes) -> bytes | None:
        """``data`` with the rules applied to it read as Latin-1; ``None`` when nothing changed."""
        decoded = data.decode("latin-1")
        clean = self.fresh()._text(decoded, decode=False)
        return None if clean == decoded else clean.encode("latin-1", errors="replace")

    def _defang_hex(self, match: re.Match[str]) -> str:
        """A hex run whose bytes hold an indicator, as the hex of the defanged bytes."""
        raw = match.group(0)
        clean = self._defanged_bytes(bytes.fromhex(raw))
        if clean is None:
            return raw
        return clean.hex().upper() if raw.isupper() else clean.hex()

    def _defang_wide(self, match: re.Match[str]) -> str:
        """Bytes shown as UTF-16LE that hold an indicator, as the defanged bytes shown so."""
        clean = self._defanged_bytes(match.group(0).encode("utf-16le"))
        if clean is None:
            return match.group(0)
        if len(clean) % 2:
            clean += b"\x00"
        return clean.decode("utf-16le", errors="replace")

    @staticmethod
    def _defang_url(match: re.Match[str]) -> str:
        secure, slashes, host = match.group(1, 2, 3)
        # With escaped slashes it may be a rule that looks for any address.
        if _is_reference(host) or ("\\" in slashes and not is_plain_host(host)):
            return match.group(0)
        return f"hxxp{secure}:{slashes}{host.replace('.', '[.]')}"

    @staticmethod
    def _defang_host(match: re.Match[str]) -> str:
        host = match.group(1)
        behind_a_dot = match.string.endswith(".", 0, match.start())
        if not is_host(host) or (behind_a_dot and host.lower() in SECTIONS):
            return host
        return host.replace(".", "[.]")

    @staticmethod
    def _defang_written_host(match: re.Match[str]) -> str:
        """A host with a dot written as a rule writes one, the dots before and after it kept."""
        run = match.group(0)
        if not re.search(_WRITTEN_DOT, run):
            return run
        # Labels at the even places, the dots between them at the odd ones.
        parts = re.split(rf"({_ANY_DOT})", run)
        first = next((i for i in range(0, len(parts), 2) if parts[i]), 0)
        last = next((i for i in range(len(parts) - 1, -1, -2) if parts[i]), 0)
        host = ".".join(parts[first : last + 1 : 2])
        if "." not in host or not is_host(host) or _in_a_windows_path(match.string, *match.span()):
            return run
        parts[first + 1 : last : 2] = ["[.]"] * ((last - first) // 2)
        return "".join(parts)

    def _defang_listed_ipv6(self, match: re.Match[str]) -> str:
        found = match.group(0)
        return found.replace(":", "[:]") if _ipv6(found) in self.addresses else found

    @staticmethod
    def _defang_ipv6(match: re.Match[str]) -> str:
        """An address in the brackets of a URL, or a global one of four or more groups."""
        found, address = match.group(0), _ipv6(match.group(0))
        in_url = re.search(r"(?:/|@)\[$", match.string[max(0, match.start() - 2) : match.start()])
        groups = len([group for group in found.split(":") if group])
        if address and (in_url or (address in _GLOBAL_IPV6 and groups >= 4)):
            return found.replace(":", "[:]")
        return found

    def json(self, value: Any) -> Any:
        """``value`` with every key and string sanitised; a ledger entry's row id is dropped.

        A ``tlp`` field that holds a marking level reads ``CLEAR``.
        """
        return self._json(value, (), ())

    def run_summary(self, summary: Any) -> Any:
        """A run summary as :meth:`json` sanitises it, the strings at the key paths of
        :data:`KEPT_AS_RECORDED` (from the summary's root) left by the host and run-name rules.

        What :func:`write_copies` sanitises a :data:`RUN_SUMMARY` with.
        """
        return self._json(summary, (), KEPT_AS_RECORDED)

    def _key_or_string(self, value: str, path: tuple[str, ...], kept: _Paths) -> str:
        return self._text(value, names=not _kept(path, kept))

    def _json(self, value: Any, path: tuple[str, ...], kept: _Paths, below: str = "") -> Any:
        """``value`` sanitised; ``below`` is the field with a secret's name it stands in."""
        if isinstance(value, str):
            return self._key_or_string(value, path, kept)
        if isinstance(value, list):
            return self._list(below, value, path, kept)
        if isinstance(value, dict):
            if "entry_id" in value and re.fullmatch(_UUID, str(value.get("id", ""))):
                value = {k: v for k, v in value.items() if k != "id"}
            copy: dict[str, Any] = {}
            for k, v in value.items():
                key = _unused(self._key_or_string(k, (*path, k), kept), copy)
                copy[key] = self._field(k, v, (*path, k), kept, below)
            return copy
        return value

    def _list(self, key: str, items: list[Any], path: tuple[str, ...], kept: _Paths) -> list[Any]:
        """The items of the list under ``key``; one may follow the option that names it."""
        copy = []
        for before, item in zip(["", *items], items, strict=False):
            option = before if isinstance(before, str) and before.startswith("-") else ""
            if self._is_secret(key, item) or self._is_secret(option, item):
                self.counts[("credential", key or option)] += 1
                copy.append("<redacted>")
            else:
                copy.append(self._json(item, (*path, "[]"), kept, key))
        return copy

    def _field(
        self, key: str, value: Any, path: tuple[str, ...], kept: _Paths, below: str = ""
    ) -> Any:
        """The value of a field, by the field's name, or the one it stands ``below``, where
        that says what it holds."""
        if key.lower() == "tlp" and isinstance(value, str) and value.upper() in TLP_LEVELS:
            if value.upper() != PUBLIC_TLP:
                self.counts[("tlp", value)] += 1
            return PUBLIC_TLP.lower() if value.islower() else PUBLIC_TLP
        digest = path[-4:-1] == _SETTING_DIGESTS and re.fullmatch(r"[0-9a-f]{64}", str(value))
        if digest:
            self.digests.add(str(value))
        elif self._is_secret(key, value) or (
            isinstance(value, str) and self._is_secret(below, value)
        ):
            self.counts[("credential", key)] += 1
            return "<redacted>"
        if key == "settings_snapshot" and isinstance(value, dict):
            shown: dict[str, Any] = {}
            for k, v in value.items():
                shown[_unused(self._text(k, names=False), shown)] = self._setting(k, v)
            return shown
        if key == "run_summary" and self.secrets is not ALL_SECRETS:
            return self.reading(ALL_SECRETS)._json(value, path, kept)
        if isinstance(value, dict | list):
            below = key if self._is_secret(key, _ANY_SECRET) else below
        return self._json(value, path, kept, below)

    def _is_secret(self, key: str, value: Any) -> bool:
        """Whether the value of the field ``key`` is one a credential rule takes out."""
        if isinstance(value, int) and abs(value) > 9999 and _OF_A_PASSWORD.search(key):
            value = str(value)
        if not _MAY_NAME_A_SECRET.search(key) or not isinstance(value, str):
            return False
        if _is_sentence(key, value):
            return False
        name = json.dumps(key, ensure_ascii=False)
        field = f"{name}: {json.dumps(value, ensure_ascii=False)}"
        return any(
            match.start() < len(name) < match.end()
            for pattern in self.secrets
            if (match := pattern.search(field))
        )

    def _setting(self, name: str, value: Any) -> Any:
        """A setting's value where it says nothing of the machine, else ``<not shown>``."""
        if self._is_secret(name, value):
            self.counts[("credential", name)] += 1
            return "<redacted>"
        if value is None or isinstance(value, bool | int | float):
            return value
        for word in value if isinstance(value, list) else [value]:
            if not isinstance(word, str) or not (
                word in (_NOT_SHOWN, "<redacted>")
                or re.fullmatch(r"\*+", word)
                or (_PLAIN.fullmatch(word) and self._says_nothing(word))
            ):
                self.counts[("setting", name)] += 1
                return _NOT_SHOWN
        return value

    def _says_nothing(self, word: str) -> bool:
        """Whether ``word`` is no host name, under any ending, and no rule replaces it."""
        host = "." in word and word.rstrip(".").rsplit(".", 1)[-1][:1].isalpha()
        return not host and self.fresh()._text(word) == word


def _unused(key: str, copy: dict[str, Any]) -> str:
    """``key``, with a number where ``copy`` holds an entry under it already."""
    free, number = key, 1
    while free in copy:
        number += 1
        free = f"{key} {number}"
    return free


def _kept(path: tuple[str, ...], kept: _Paths) -> bool:
    """Whether ``path``, the keys from the document's root, is one of ``kept`` in full."""
    return any(
        len(pattern) == len(path)
        and all(
            want == got or (want == "*" and got != "[]")
            for want, got in zip(pattern, path, strict=True)
        )
        for pattern in kept
    )


# An id a sandbox gives: letters and digits mixed. A number alone is a counter, a word with a
# short number a name (``windows10``) and a bare digest that of the file; those stay.
_SERVICE_ID = re.compile(
    r"(?=[^0-9]*[0-9])(?=[^A-Za-z]*[A-Za-z])(?![A-Za-z]+[-_]?[0-9]{1,3}\Z)"
    r"(?!(?:[0-9A-Fa-f]{32}|[0-9A-Fa-f]{40}|[0-9A-Fa-f]{64})\Z)[A-Za-z0-9_+=-]{6,}"
)


def _detonation_ids(summary: Any) -> set[str]:
    """The ids under which the sandbox holds the detonations a run summary records."""
    stated: list[Any] = []
    environment = summary.get("environment") if isinstance(summary, dict) else None
    for record in (summary, environment):
        rows = record.get("detonations") if isinstance(record, dict) else None
        for row in rows if isinstance(rows, list) else []:
            if isinstance(row, dict):
                named = row.get("task_ids")
                stated += [row.get("task_id"), *(named.values() if isinstance(named, dict) else ())]
    parts = {part for value in stated if isinstance(value, str) for part in re.split("[/:]", value)}
    return {part for part in parts if _SERVICE_ID.fullmatch(part)}


def server_ids(run: Path) -> dict[str, str]:
    """The ids the server gave the run's job, report and sample, and the sandbox its
    detonations, each to its placeholder."""
    ids: dict[str, str] = {}
    for name in (RUN_SUMMARY, "report.json"):
        path = run / name
        data = json.loads(path.read_text(encoding="utf-8")) if path.exists() else {}
        if name != RUN_SUMMARY:
            data = data.get("run_summary") if isinstance(data, dict) else None
        ids |= dict.fromkeys(_detonation_ids(data), "<detonation>")
    for name in ("job.json", "meta.json"):
        path = run / name
        if not path.exists():
            continue
        data = json.loads(path.read_text(encoding="utf-8"))
        for key, placeholder in (
            ("id", "<job>"),
            ("job_id", "<job>"),
            ("report_id", "<report>"),
            ("sample_id", "<sample>"),
        ):
            value = data.get(key)
            if isinstance(value, str) and re.fullmatch(_UUID, value):
                ids[value] = placeholder
    return ids


def run_indicators(run: Path) -> frozenset[str]:
    """Every domain, address and URL of the run's IOC list, sandbox and capture records."""
    found: set[str] = set()
    iocs = run / "iocs.json"
    if iocs.exists():
        for item in json.loads(iocs.read_text(encoding="utf-8")).get("items", []):
            if item.get("kind") in INDICATOR_KINDS and isinstance(item.get("value"), str):
                found.add(item["value"])
    ledger = run / "evidence.json"
    if ledger.exists():
        for entry in json.loads(ledger.read_text(encoding="utf-8")).get("items", []):
            if (entry.get("facts") or {}).get("kind") in NETWORK_RECORD_KINDS:
                found.update(_network_values(entry.get("structured")))
    return frozenset(found)


def _network_values(value: Any, key: str = "") -> set[str]:
    """The addresses and host names (a port dropped) under a network record's address keys."""
    if isinstance(value, dict):
        return {found for k, v in value.items() for found in _network_values(v, str(k).lower())}
    if isinstance(value, list):
        return {found for v in value for found in _network_values(v, key)}
    if isinstance(value, str) and key in NETWORK_KEYS:
        if address := _ipv6(value):
            return {str(address)}
        if "." in value:
            return {re.sub(r":\d+$", "", value.strip())}
    return set()


def publish(run: Path, out: Path) -> Sanitiser:
    """Writes the published copies of ``run``'s files into ``out``; returns the counts."""
    sanitiser = Sanitiser(server_ids(run), run_indicators(run))
    write_copies(run, out, sanitiser, TEXT_FILES + JSON_FILES)
    return sanitiser


def write_copies(run: Path, out: Path, sanitiser: Sanitiser, names: Iterable[str]) -> None:
    """Writes the sanitised copy of each of ``run``'s files ``names`` into ``out``.

    A JSON file is sanitised value by value, the run summary by its own entry point; which
    credentials are looked for depends on the file (:meth:`Sanitiser.for_file`).
    """
    out.mkdir(parents=True, exist_ok=True)
    for name in names:
        original = (run / name).read_text(encoding="utf-8")
        rules = sanitiser.for_file(name)
        if name.endswith(".json"):
            data = json.loads(original)
            indent, ascii_only = layout(original, data)
            clean = rules.run_summary(data) if name == RUN_SUMMARY else rules.json(data)
            text = json.dumps(clean, ensure_ascii=ascii_only, indent=indent)
            text += "\n" if original.endswith("\n") else ""
        else:
            text = rules.text(original, html=name.endswith(".html"))
        (out / name).write_text(text, encoding="utf-8")


def layout(original: str, data: Any) -> tuple[int | None, bool]:
    """The indent and ASCII escaping ``original`` was written with.

    The copy is written the same way, so it differs from the original only where it was sanitised.
    """
    for indent in (1, 2, None):
        for ascii_only in (True, False):
            if json.dumps(data, ensure_ascii=ascii_only, indent=indent) == original.rstrip("\n"):
                return indent, ascii_only
    return 1, False


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n", 1)[0])
    parser.add_argument("run", type=Path, help="the scored run's folder")
    parser.add_argument("--out", type=Path, default=OUT, help=f"where to write (default {OUT})")
    args = parser.parse_args(argv)
    sanitiser = publish(args.run, args.out)
    by_rule: Counter[str] = Counter()
    for (rule, value), count in sorted(sanitiser.counts.items()):
        by_rule[rule] += count
        print(f"{rule:12} {count:5}  {'(not shown)' if rule in NOT_SHOWN else value}")
    print(", ".join(f"{rule}: {count}" for rule, count in sorted(by_rule.items())))
    for name in TEXT_FILES + JSON_FILES:
        print(f"{(args.out / name).stat().st_size:>10,}  {name}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
