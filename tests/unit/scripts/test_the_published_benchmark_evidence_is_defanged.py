"""The benchmark evidence the docs publish is defanged and carries no internal name.

The docs page links the scored run's report, ledger, evidence bundle, STIX
bundle and ATT&CK mapping. Those copies are written by
``scripts.benchmark.publish_evidence`` from the runner's own folder; a live C2
address served from the docs site gets the site flagged, and a local path or a
run tag in them says nothing a reader can use. The rules are checked on
invented text, and the published copies are checked by a scan of their own,
written apart from the sanitiser's patterns so that a gap in those is caught.
"""

from __future__ import annotations

import json
import re
from pathlib import Path

import pytest
from scripts.benchmark.publish_evidence import (
    ALL_SECRETS,
    JSON_FILES,
    OUT,
    SECRETS_OF_THE_OPERATOR,
    TEXT_FILES,
    Sanitiser,
    layout,
    publish,
    run_indicators,
    server_ids,
    undone,
)

from malspark.core.previous_name import PREVIOUS_NAME
from tests.credential_shapes import (
    jwt,
    lowercase_body,
    password,
    prefixed_key,
    standard_base64_key,
)
from tests.linear_cost import assert_scales_grown

JOB = "11111111-2222-4333-8444-555555555555"
OLD = PREVIOUS_NAME


def clean(text: str, indicators: frozenset[str] = frozenset()) -> str:
    return Sanitiser({JOB: "<job>"}, indicators).text(text)


# --- The rules, on invented text ---------------------------------------------


def test_an_indicator_url_is_defanged_and_a_reference_link_is_not() -> None:
    assert clean("POST https://bad-host.top/live/ now") == "POST hxxps://bad-host[.]top/live/ now"
    assert clean("http://198.51.100.7:8080/x") == "hxxp://198[.]51[.]100[.]7:8080/x"
    reference = "https://www.virustotal.com/gui/file/abc"
    assert clean(reference) == reference
    # A reference link that names an indicator keeps its own host and defangs the indicator.
    assert clean("https://www.virustotal.com/gui/domain/bad-host.top") == (
        "https://www.virustotal.com/gui/domain/bad-host[.]top"
    )


@pytest.mark.parametrize(
    ("text", "public"),
    [
        ("find http://|https://, here", "find hxxp://|hxxps://, here"),
        ("http://,https://evil.example.com/x", "hxxp://,hxxps://evil[.]example[.]com/x"),
        ("http://HTTPS://evil.example.com", "hxxp://hxxpS://evil[.]example[.]com"),
    ],
)
def test_an_address_that_follows_another_at_once_is_defanged_too(text: str, public: str) -> None:
    """One pass is enough: the copy read again holds nothing a rule would still replace."""
    assert clean(text) == public
    assert clean(public) == public


def test_a_host_under_any_delegated_top_level_domain_is_defanged() -> None:
    assert clean('content:"bad-host.top"; dns') == 'content:"bad-host[.]top"; dns'
    assert clean("Host: c.pki.goog\n") == "Host: c[.]pki[.]goog\n"
    assert clean("the sandbox at tria.ge, then evil.de.") == (
        "the sandbox at tria[.]ge, then evil[.]de."
    )
    assert clean("resolved 192.0.2.10.") == "resolved 192[.]0[.]2[.]10."


def test_an_address_of_an_overlay_network_is_defanged() -> None:
    """No list of IANA's names these endings, and a run may list the address in another form."""
    name = "abcdefghijklmnopqrstuvwxyz234567" + "abcdefghijklmnopqrstuvwx"
    assert clean(f"write to {name}.onion or http://{name}.ONION/x") == (
        f"write to {name}[.]onion or hxxp://{name}[.]ONION/x"
    )
    assert clean("ask node.i2p.") == "ask node[.]i2p."


@pytest.mark.parametrize(
    ("text", "public"),
    [
        (
            'dotprefix; content:".bad-host.top"; endswith',
            'dotprefix; content:".bad-host[.]top"; endswith',
        ),
        ("content:&quot;.bad-host.top&quot;", "content:&quot;.bad-host[.]top&quot;"),
        ("content:&#x27;.bad-host.top&#x27;", "content:&#x27;.bad-host[.]top&#x27;"),
        ("QueryName|endswith: '.a.evil.de'", "QueryName|endswith: '.a[.]evil[.]de'"),
        ("a certificate for *.evil.de.", "a certificate for *.evil[.]de."),
        ('content:".a_b.example.com"', 'content:".a_b[.]example[.]com"'),
        (f'content:".{"a2" * 28}.onion"', f'content:".{"a2" * 28}[.]onion"'),
        # The quote inside quoted text, written out as text or as another entity.
        ('content:\\".bad-host.top\\"', 'content:\\".bad-host[.]top\\"'),
        ("content:\\u0022.bad-host.top\\u0022", "content:\\u0022.bad-host[.]top\\u0022"),
        ("content:\\x27.bad-host.top\\x27", "content:\\x27.bad-host[.]top\\x27"),
        ("content:\\042.bad-host.top\\042", "content:\\042.bad-host[.]top\\042"),
        ("q=%22.bad-host.top%22", "q=%22.bad-host[.]top%22"),
        ("content:&amp;quot;.bad-host.top", "content:&amp;quot;.bad-host[.]top"),
        ("content:&#34;.bad-host.top&#34;", "content:&#34;.bad-host[.]top&#34;"),
        ("content:&#039;.bad-host.top&#039;", "content:&#039;.bad-host[.]top&#039;"),
        ("content:&#034;.bad-host.top&#034;", "content:&#034;.bad-host[.]top&#034;"),
        ("&ldquo;.bad-host.top&rdquo;", "&ldquo;.bad-host[.]top&rdquo;"),
        ("&lsquo;.bad-host.top&rsquo;", "&lsquo;.bad-host[.]top&rsquo;"),
        ("\u201c.bad-host.top\u201d", "\u201c.bad-host[.]top\u201d"),
        # What a code span and a cell of a table become in the HTML copies.
        ("<code>.bad-host.top</code>", "<code>.bad-host[.]top</code>"),
        ("<td>.bad-host.top</td>", "<td>.bad-host[.]top</td>"),
        ("<th>.bad-host.top</th>", "<th>.bad-host[.]top</th>"),
        ("<li>.bad-host.top</li>", "<li>.bad-host[.]top</li>"),
        ("<strong>.bad-host.top</strong>", "<strong>.bad-host[.]top</strong>"),
        ("<em>.bad-host.top</em>", "<em>.bad-host[.]top</em>"),
        ("a cookie with Domain=.bad-host.top", "a cookie with Domain=.bad-host[.]top"),
    ],
)
def test_a_host_behind_a_dot_of_its_own_is_defanged(text: str, public: str) -> None:
    """So a detection rule and a certificate name a domain with everything below it."""
    assert clean(text) == public
    assert clean(public) == public


def test_a_json_string_that_is_a_host_behind_its_dot_is_defanged() -> None:
    """Its quotes are the file's and not part of the text a rule reads."""
    made = Sanitiser({JOB: "<job>"}).json(
        {"endswith": ".bad-host.top", "any": [".www.bad-host.top"], ".a.evil.de": ".data.rel.ro"}
    )
    assert made == {
        "endswith": ".bad-host[.]top",
        "any": [".www[.]bad-host[.]top"],
        ".a[.]evil[.]de": ".data.rel.ro",
    }


def test_a_run_s_own_host_is_defanged_behind_a_dot_wherever_it_stands() -> None:
    listed = frozenset({"c2.internal-zone", "evil.de"})
    assert clean("- .c2.internal-zone\n- .evil.de", listed) == "- .c2[.]internal-zone\n- .evil[.]de"
    # Inside a longer name it is another host.
    assert clean("x.c2.internal-zone ..c2.internal-zone", listed) == (
        "x.c2.internal-zone ..c2.internal-zone"
    )


def test_an_address_of_an_overlay_network_is_defanged_behind_any_dot() -> None:
    """No style sheet, file or program names anything that ends so."""
    assert clean("everything below .node.onion, (.a.node.i2p)") == (
        "everything below .node[.]onion, (.a[.]node[.]i2p)"
    )
    assert clean("and so on...node.onion") == "and so on...node[.]onion"


@pytest.mark.parametrize(
    ("text", "public"),
    [
        ('content:"evil|2e|example|2E|com"', 'content:"evil[.]example[.]com"'),
        (r'pcre:"/\bevil\.example\.com\/gate/"', r'pcre:"/\bevil[.]example[.]com\/gate/"'),
        (r"[a-z]+\.evil.example\.com$", r"[a-z]+\.evil[.]example[.]com$"),
        (r"^evil\.com\.?", r"^evil[.]com\.?"),
        (r'{"rule": "evil\\.com"}', r'{"rule": "evil[.]com"}'),
        (r"198\.51\.100\.7", "198[.]51[.]100[.]7"),
        ("198|2e|51|2e|100|2e|7", "198[.]51[.]100[.]7"),
        # The ending of a file, a folder's own name behind a drive, and a name with no such dot.
        (r"\/gate\.php", r"\/gate\.php"),
        (r"C:\work\.app and %APPDATA%\x\.com", r"C:\work\.app and %APPDATA%\x\.com"),
        (r"\.com", r"\.com"),
        # A longer dotted number is no address, and a folder, a share or a key no host.
        (r"1\.2\.3\.4\.5", r"1\.2\.3\.4\.5"),
        (r"1\\.2\\.3\\.4\\.5", r"1\\.2\\.3\\.4\\.5"),
        ("1|2e|2|2e|3|2E|4|2e|5", "1|2e|2|2e|3|2E|4|2e|5"),
        (r"C:\Program Files\x\.com", r"C:\Program Files\x\.com"),
        (r"\\srv\share\.me", r"\\srv\share\.me"),
        (r"HKCU\Software\.net", r"HKCU\Software\.net"),
        (r'{"key": "HKCU\\Software\\.net"}', r'{"key": "HKCU\\Software\\.net"}'),
        (r"/\bevil\.com/", r"/\bevil[.]com/"),
        # The blank a pattern escapes before a host, and a folder that begins with its letter.
        (r"GET\sevil-host\.com", r"GET\sevil-host[.]com"),
        (r"/^GET\sevil-host\.com/", r"/^GET\sevil-host[.]com/"),
        (r"(?:get|post)\sevil-host\.com", r"(?:get|post)\sevil-host[.]com"),
        (r'{"rule": "GET\\sevil-host\\.com"}', r'{"rule": "GET\\sevil-host[.]com"}'),
        (r"C:\sevil\.com", r"C:\sevil\.com"),
        (r"C:\DATA\sevil\.com", r"C:\DATA\sevil\.com"),
        (r"\\SRV\share\.me", r"\\SRV\share\.me"),
        (r'{"path": "\\\\SRV\\share\\.me"}', r'{"path": "\\\\SRV\\share\\.me"}'),
        (r"HKCU\software\.net", r"HKCU\software\.net"),
        (r"C:\Program Files\share\.me", r"C:\Program Files\share\.me"),
        (r"GET\s\.com", r"GET\s\.com"),
    ],
)
def test_a_host_whose_dots_a_rule_writes_its_own_way_is_defanged(text: str, public: str) -> None:
    assert clean(text) == public
    assert clean(public) == public


def test_a_run_s_own_host_is_defanged_however_a_rule_writes_its_dots() -> None:
    own = frozenset({"evil.odd"})
    assert clean(r"evil\.odd evil|2e|odd evil.odd", own) == "evil[.]odd evil[.]odd evil[.]odd"


def test_a_section_of_a_program_is_no_host() -> None:
    for text in ("`.data.rel.ro`", '".note.gnu.property"', "<code>.data.rel.ro</code>"):
        assert clean(text) == text
    assert clean("x.data.rel.ro data.rel.ro") == "x[.]data[.]rel[.]ro data[.]rel[.]ro"


def test_the_selectors_of_a_style_sheet_are_no_hosts() -> None:
    for text in (".card.name { color: red }", ".row.open,.note.info{margin:0}", "td>.a.name{}"):
        assert clean(f"<style>\n{text}") == f"<style>\n{text}"


def test_an_address_with_escaped_slashes_is_defanged() -> None:
    assert clean('"u": "https:\\/\\/bad-host.top\\/x"') == '"u": "hxxps:\\/\\/bad-host[.]top\\/x"'
    assert clean("https:\\/\\/me:letters@bad-host.top\\/x") == (
        "hxxps:\\/\\/<redacted>@bad-host[.]top\\/x"
    )


@pytest.mark.parametrize("scheme", ["http", "https"])
@pytest.mark.parametrize(
    ("after", "public"),
    [
        ("evil.pl?id=1", "evil[.]pl?id=1"),
        ("evil.sh,x", "evil[.]sh,x"),
        ("evil.zip;x", "evil[.]zip;x"),
        ("evil.py#x", "evil[.]py#x"),
        ("evil.pl|x", "evil[.]pl|x"),
        ("evil.internal-zone%2Fx", "evil[.]internal-zone%2Fx"),
        ("evil.pl...", "evil[.]pl[.][.][.]"),
        ("evil.pl** x", "evil[.]pl** x"),
        ("evil.pl(x", "evil[.]pl(x"),
        ("evil.pl[1]", "evil[.]pl[1]"),
        ("evil.pl:8080\\/x", "evil[.]pl:8080\\/x"),
        ("user@evil.pl\\/x", "user@evil[.]pl\\/x"),
        ("user:pass@evil.pl?x", "user:pass@evil[.]pl?x"),
        ("evil.pl{path}", "evil[.]pl{path}"),
        ("evil.pl*.", "evil[.]pl*[.]"),
        ("*.evil.com\\/*", "*[.]evil[.]com\\/*"),
        ("*.evil.zz\\/*", "*[.]evil[.]zz\\/*"),
        ("{id}.evil.pl\\/gate", "{id}[.]evil[.]pl\\/gate"),
        ("%s.evil.sh", "%s[.]evil[.]sh"),
        ("cdn-%s.evil.pl\\/gate", "cdn-%s[.]evil[.]pl\\/gate"),
        ("$host.evil.pl\\/", "$host[.]evil[.]pl\\/"),
    ],
)
def test_what_follows_the_host_of_an_address_with_escaped_slashes_does_not_hide_it(
    scheme: str, after: str, public: str
) -> None:
    copy = f"{scheme.replace('tt', 'xx')}:\\/\\/{public}"
    assert clean(f"{scheme}:\\/\\/{after}") == copy
    assert clean(copy) == copy


def test_an_address_with_escaped_slashes_that_follows_another_is_defanged_too() -> None:
    assert clean("http:\\/\\/evil.pl,https:\\/\\/bad.sh") == (
        "hxxp:\\/\\/evil[.]pl,hxxps:\\/\\/bad[.]sh"
    )


@pytest.mark.parametrize(
    "rule",
    [
        r"/^http:\/\/[a-z0-9]+\.php/",
        r'pcre:"/http:\/\/(\d+\.){3}\d+/U"',
        r"/\brun\d+\b/",
        r"https:\/\/.*",
        r"http:\/\/[a-z]+\.",
        r"/http:\/\/.{4,40}\/gate/",
        r"/https:\/\/[a-z0-9.-]+\/gate/",
        r"/http:\/\/www.gate[0-9]+\.php/",
        r"/http:\/\/a.b+\/|https:\/\/.*/",
        r"http:\/\/%d.%d.%d.%d",
        r"/http:\/\/.{4,40}\.[a-z]{2,6}\//",
    ],
)
def test_a_rule_that_looks_for_any_address_keeps_its_words(rule: str) -> None:
    assert clean(rule) == rule


def test_a_file_name_a_label_and_a_rule_keyword_are_not_hosts() -> None:
    for text in (
        "update_data.dat",
        "rundll32.exe",
        "UpdaterTag.dll",
        "files/bp.dat",
        "setup.py",
        "notes.zip",
        "version 10.0.19041.1",
        "Trojan.Win64.Agent",
        "http.host; content",
        "nav.toc",
    ):
        assert clean(text) == text
    # Already defanged text is left as it is.
    assert clean("ocsp[.]digicert[.]com") == "ocsp[.]digicert[.]com"


def test_a_host_with_an_underscore_is_defanged() -> None:
    assert clean("asked a_b.example.com.") == "asked a_b[.]example[.]com."
    assert clean('"a_b.bin.DATA"') == '"a_b[.]bin[.]DATA"'
    # A registered name holds no underscore, and a file is no host.
    for text in ("x_y.name", "a_b.c.dll", "an_object.field"):
        assert clean(text) == text


def test_the_run_s_own_indicators_are_defanged_whatever_their_ending() -> None:
    indicators = frozenset({"c2.internal-zone", "Odd.Host.Zz"})
    assert clean("beacon to c2.internal-zone and odd.host.zz", indicators) == (
        "beacon to c2[.]internal-zone and odd[.]host[.]zz"
    )


def test_a_hex_run_that_holds_an_indicator_is_re_encoded_defanged() -> None:
    raw = b"https://bad-host.top/live/\x00\x01junk"
    out = clean(f'"hex_head": "{raw.hex()}"')
    decoded = bytes.fromhex(out.split('"')[3]).decode("latin-1")
    assert decoded == "hxxps://bad-host[.]top/live/\x00\x01junk"
    digest = "ab" * 32
    assert clean(digest) == digest


def test_a_capitalised_host_is_defanged_and_a_capitalised_label_is_not() -> None:
    assert clean('$s1 = "EVIL.COM" ascii') == '$s1 = "EVIL[.]COM" ascii'
    assert clean("Dropper.Win64.Origami") == "Dropper.Win64.Origami"


def test_bytes_shown_as_utf16le_that_hold_an_indicator_are_rebuilt_defanged() -> None:
    raw = b"https://bad-host.top/live/\x00\x60"
    shown = raw.decode("utf-16le")
    out = clean(f'"utf16le": "{shown}"').split('"')[3]
    assert out.encode("utf-16le").rstrip(b"\x00") == b"hxxps://bad-host[.]top/live/\x00\x60"


def test_a_local_path_keeps_only_its_file_name() -> None:
    assert clean('"path": "/home/someone/work/data/samples/.tmp/abc.exe"') == '"path": "abc.exe"'
    assert clean("Analyzing: \\n/tmp/scratch/abc.exe\\n") == "Analyzing: \\nabc.exe\\n"
    assert clean("/data/samples/abc.exe") == "/data/samples/abc.exe"


def test_ids_run_tags_and_the_former_name_are_replaced() -> None:
    assert clean(f"job {JOB} done") == "job <job> done"
    assert clean("scored as run97, beside local98, hk99 and run 97") == (
        "scored as <run>, beside <run>, <run> and <run>"
    )
    assert clean("the empty collections store_hk99*") == "the empty collections <run>"
    upper, title = OLD.upper(), OLD.capitalize()
    assert clean(f"{title}_AutoGen_x, {OLD}-evidence-bundle/1, {upper}") == (
        "Malspark_AutoGen_x, malspark-evidence-bundle/1, MALSPARK"
    )
    # A decompiler's local and a model id are not run tags.
    assert clean("local_18 = 0; model claude-haiku-5-5") == "local_18 = 0; model claude-haiku-5-5"


def test_the_ids_a_sandbox_gave_its_detonations_are_replaced(tmp_path: Path) -> None:
    """A number is a counter, a word a state, a word with a short number a machine and a bare
    digest that of the file; none names a submission."""
    environment = {"task_id": "260102-ab12cd34ef", "task_ids": {"/sample/id": "S-77aa88bb"}}
    summary = {
        "environment": {"detonations": [environment, {"task_id": "not reported"}]},
        "detonations": [
            {"task_id": "123456789"},
            {"task_id": "uploaded", "task_ids": None},
            {"task_id": "windows10", "task_ids": {"a": "sandbox-1", "b": "ab" * 32, "c": 7}},
            {"task_id": "260102-ab12cd34ef/behavioral1"},
        ],
    }
    expected = {"260102-ab12cd34ef": "<detonation>", "S-77aa88bb": "<detonation>"}
    (tmp_path / "run-summary.json").write_text(json.dumps(summary), encoding="utf-8")
    assert server_ids(tmp_path) == expected
    (tmp_path / "run-summary.json").unlink()
    report = json.dumps({"run_summary": summary})
    (tmp_path / "report.json").write_text(report, encoding="utf-8")
    assert server_ids(tmp_path) == expected
    rules = Sanitiser(expected)
    assert rules.text("job 260102-ab12cd34ef ran") == "job <detonation> ran"
    assert rules.text("<p>S-77aa88bb</p>", html=True) == "<p>&lt;detonation&gt;</p>"


def test_an_id_is_replaced_whole_and_only_as_a_word() -> None:
    short, long = "260102-ab12cd34ef", "260102-ab12cd34ef-b1"
    for ids in ((short, long), (long, short)):
        rules = Sanitiser(dict.fromkeys(ids, "<detonation>"))
        assert rules.text(f"{long}, {short}_1.pcap") == "<detonation>, <detonation>_1.pcap"
    assert Sanitiser({"a1b2c3d": "<detonation>"}).text("9a1b2c3d4") == "9a1b2c3d4"


def test_a_credential_shaped_value_is_redacted() -> None:
    token = lowercase_body(40)
    assert token not in clean(f"Authorization: Bearer {token}")
    assert clean(f"api_key={token}") == "api_key=<redacted>"


def test_the_constant_name_of_a_windows_privilege_is_no_credential() -> None:
    for text in (
        "Token: SeBackupPrivilege",
        '"token": "SeInteractiveLogonRight"',
        "Token: SeDebugPrivilege.",
    ):
        assert clean(text) == text


@pytest.mark.parametrize("joined", ["", ".", "-", "_", "/", "="])
def test_a_value_that_only_begins_or_reads_like_a_privilege_is_redacted(joined: str) -> None:
    body = lowercase_body(24)
    assert clean(f"Token: SeBackupPrivilege{joined}{body}") == "Token: <redacted>"
    assert clean(f"password: se{body}right") == "password: <redacted>"


def test_an_html_copy_writes_its_placeholders_escaped() -> None:
    assert Sanitiser({JOB: "<job>"}).text(f"<p>job {JOB}</p>", html=True) == (
        "<p>job &lt;job&gt;</p>"
    )


def test_a_ledger_entry_drops_its_row_id_and_keeps_its_entry_id() -> None:
    entry = {"id": JOB.replace("1", "9"), "entry_id": "ev_0001", "args": {"path": "/home/a/b.exe"}}
    assert Sanitiser({}).json({"items": [entry]}) == {
        "items": [{"entry_id": "ev_0001", "args": {"path": "b.exe"}}]
    }
    # A STIX object's id is part of the bundle and stays.
    stix = {"id": "indicator--" + JOB, f"x_{OLD}_confidence": 0.9}
    assert Sanitiser({}).json(stix) == {"id": "indicator--" + JOB, "x_malspark_confidence": 0.9}


def test_the_report_s_marking_banner_reads_clear() -> None:
    for level in ("AMBER", "AMBER+STRICT", "AMBER_STRICT", "RED", "GREEN", "WHITE", "CLEAR"):
        assert clean(f"**TLP:{level}** · Report X") == "**TLP:CLEAR** · Report X"
    assert clean("<p><strong>TLP:RED</strong> · Report X") == (
        "<p><strong>TLP:CLEAR</strong> · Report X"
    )
    # A level the banner does not print is not partly rewritten.
    assert clean("**TLP:AMBER-STRICT**") == "**TLP:AMBER-STRICT**"


def test_a_tlp_mention_outside_the_banner_stays_as_written() -> None:
    for text in (
        "The vendor's note was shared under TLP:RED.",
        "the rule matches `TLP:AMBER` in the mail header",
        "<code>TLP:AMBER</code>",
    ):
        assert clean(text) == text
    # Evidence bytes shown as hex are decoded only to defang an indicator.
    for raw in (b"TLP:AMBER sample string padding".hex(), b"**TLP:AMBER** sample padding".hex()):
        assert Sanitiser({}).text(raw) == raw


def test_a_tlp_field_of_a_json_copy_reads_clear_in_its_own_case() -> None:
    sanitiser = Sanitiser({})
    assert sanitiser.json({"tlp": "AMBER", "front_matter": {"TLP": "red"}}) == {
        "tlp": "CLEAR",
        "front_matter": {"TLP": "clear"},
    }
    assert sanitiser.json({"tlp": "clear"}) == {"tlp": "clear"}
    assert sanitiser.counts == {("tlp", "AMBER"): 1, ("tlp", "red"): 1}
    # A field that is not a marking level is sanitised as any other.
    assert Sanitiser({}).json({"tlp": "see evil.de"}) == {"tlp": "see evil[.]de"}


def test_the_platform_still_escalates_and_the_public_copy_reads_clear() -> None:
    from malspark.reporting.builder import MalwareReportBuilder
    from malspark.reporting.models import (
        FileHashes,
        MalwareReport,
        NetworkIOCs,
        NetworkIP,
        SampleIdentity,
    )

    builder = MalwareReportBuilder(
        file_hash="a" * 64,
        file_name=None,
        sample_path=None,
        sandbox_report=None,
        reports={},
        isr_reports={},
        stix_output=None,
        run_summary=None,
        discussion_history=None,
        final_decision="Malware",
    )
    report = MalwareReport(
        identity=SampleIdentity(hashes=FileHashes(sha256="a" * 64)),
        network=NetworkIOCs(ips=[NetworkIP(address="198.51.100.7", port=443)]),
    )
    tlp = builder._build_front_matter(report).tlp
    # The report kept in the platform holds live C2, so it is marked AMBER ...
    assert tlp == "AMBER"
    # ... and the copy written for open publication is not.
    assert clean(f"**TLP:{tlp}** · Report X") == "**TLP:CLEAR** · Report X"


@pytest.mark.parametrize("indent", [1, 2, None])
def test_a_json_copy_keeps_the_original_layout(indent: int | None) -> None:
    data = {"a": ["é", 1]}
    for ascii_only in (True, False):
        assert layout(json.dumps(data, indent=indent, ensure_ascii=ascii_only), data) == (
            indent,
            ascii_only,
        )


def test_a_domain_row_served_as_its_form_is_defanged_as_a_domain_row(tmp_path: Path) -> None:
    """A domain row of the file's strings nothing reads as a host is served as its form
    (``string_row_form.EXPORTED_FORM_KINDS``); its value is defanged as before."""
    run = tmp_path / "run"
    run.mkdir()
    items = [
        {"kind": "dotted_name", "value": "odd.zz"},
        {"kind": "text_not_a_plain_host_name", "value": "\\\\.\\pipe\\x.yy"},
        {"kind": "name_at_domain_text", "value": "a@b.zz"},
    ]
    (run / "iocs.json").write_text(json.dumps({"items": items}), encoding="utf-8")
    assert run_indicators(run) == {"odd.zz", "\\\\.\\pipe\\x.yy"}


def test_a_run_folder_is_published_whole(tmp_path: Path) -> None:
    run, out = tmp_path / "run", tmp_path / "out"
    run.mkdir()
    (run / "job.json").write_text(json.dumps({"id": JOB}), encoding="utf-8")
    (run / "iocs.json").write_text(
        json.dumps({"items": [{"kind": "domain", "value": "odd.zz"}]}), encoding="utf-8"
    )
    sandbox = {"facts": {"kind": "sandbox_network"}, "structured": {"tcp": [{"dst": "zz.yy:443"}]}}
    for name in TEXT_FILES:
        (run / name).write_text(
            f"**TLP:AMBER** job {JOB} beacons to https://bad-host.top/live/ via odd.zz and zz.yy\n",
            encoding="utf-8",
        )
    for name in JSON_FILES:
        body = (
            {"items": [sandbox]}
            if name == "evidence.json"
            else {"url": "https://bad-host.top/", "tlp": "RED", "markdown": "**TLP:AMBER**"}
        )
        (run / name).write_text(json.dumps(body, indent=1), encoding="utf-8")
    assert run_indicators(run) == {"odd.zz", "zz.yy"}
    publish(run, out)
    for name in TEXT_FILES:
        job = "&lt;job&gt;" if name.endswith(".html") else "<job>"
        assert (out / name).read_text(encoding="utf-8") == (
            f"**TLP:CLEAR** job {job} beacons to hxxps://bad-host[.]top/live/"
            " via odd[.]zz and zz[.]yy\n"
        )
    assert json.loads((out / "stix-bundle.json").read_text(encoding="utf-8")) == {
        "url": "hxxps://bad-host[.]top/",
        "tlp": "CLEAR",
        "markdown": "**TLP:CLEAR**",
    }


# --- Credentials, in what the run says of the sample and in its own records --

SHORT = password(8)
ODD = f"p@{password(5)}!x"
PEM = "-----{} RSA PRIVATE " + "KEY-----"
SERVICE_SECRETS = [
    (f"QDRANT_API_KEY={SHORT}", SHORT),
    (f"auth_token={SHORT}", SHORT),
    (f"X_TOKEN={SHORT}", SHORT),
    (f"DB_PASSWORD={ODD}", ODD),
    (f"llm.openai.password={SHORT}", SHORT),
    (f"secret_key={SHORT}", SHORT),
    (f"aws_secret_access_key = {standard_base64_key()}", standard_base64_key()),
    (f"'apiKey': '{ODD}'", ODD),
    (f"--api-key {SHORT}", SHORT),
    (f'\\"api_key\\": \\"{ODD}\\"', ODD),
    (f"&quot;api_key&quot;: &quot;{SHORT}&quot;", SHORT),
    (f"Authorization: Basic {SHORT}", SHORT),
    (f'Authorization: Digest username="a", response="{SHORT}"', SHORT),
    (f"ftp://user:{ODD}@host/x", ODD),
    (f"see {jwt()} here", jwt()),
    ("\n".join((PEM.format("BEGIN"), lowercase_body(64), SHORT, PEM.format("END"))), SHORT),
    (f"OPENAI_KEY={SHORT}", SHORT),
    (f"api_keys: {SHORT}", SHORT),
    *((f"see {key} here", key) for key in map(prefixed_key, ("hf_", "xoxb-", "xoxp-", "glpat-"))),
]
OTHER_SECRETS = [
    (f"passwd={SHORT}", SHORT),
    (f"pwd={SHORT}", SHORT),
    (f"--password {SHORT}", SHORT),
    ('--password "two words"', "two words"),
    (f"password: {ODD}", ODD),
    ("password: letters\nnext: 1", "letters"),
    (f"dbPassword={SHORT}", SHORT),
    (f"token={SHORT}", SHORT),
    (f"Cookie: a=1; session={SHORT}", SHORT),
    (f"Bearer {SHORT}", SHORT),
    *((f"{name}={SHORT}", SHORT) for name in ("tokens", "secrets", "passwords", "credentials")),
    ("password=123456", "123456"),
]
NO_SECRETS = [
    "--password PASS",
    "--password <pass>",
    "the `--password` option to run",
    "use --password to unlock it",
    "the password is asked for",
    "password: the note says it",
    "password: ***",
    "password=$PASS",
    "password=os.environ[1]",
    "token = next(rows)",
    "if token == other",
    "max_tokens=4096",
    "Authorization: required",
    "basic authentication",
    PEM.format("BEGIN") + " is what the rule looks for",
    "first_token: 123456",
    "tokens: 12,345/20,000",
    '{"total_tokens":123456,"token":0.123456789012345678,"tokens":[12345,678],"n":1}',
    "x, PublicKeyToken=" + "0123456789abcdef",
    "AES_KEY = " + SHORT,
]
# Rules that look for the name of a secret: the quote after it ends a string.
RULES = [
    '$a = "access_token=" ascii wide',
    '$a = "x&access_token=" ascii wide $b = "id="',
    'content:"api_key="; http_uri; content:"id=";',
    "CommandLine|contains: ['--api-key ', 'x api_key=', 'id=']",
    "condition: 1 of api_key_* and not 'client_secret=' or 'x'",
    '{"rule": "$a = \\"access_token=\\" ascii\\n$b = \\"id=\\" wide"}',
    "$a = &quot;access_token=&quot; ascii wide $b = &quot;id=&quot;",
    '$p = "C:\\\\" $a = "access_token=" ascii $b = "id="',
    'access_token="',
    "$r = /api_key=/ nocase",
    'pcre:"/api_key=/U"; http_uri;',
    "/api_key=[a-z0-9]{32}/",
    "/access_token=[^&]+&/",
    r"/api_key=(\w+)&id=\d/",
    "/client_secret=.{8,40}/",
    '$r = /api_key="/ ascii wide',
]
# What a decompiler and a sandbox write after such a name.
CODE = [
    "api_key = param_1",
    "access_token=%s&id=%d",
    "api_key={key}&id={id}",
    "access_token=" + "\0" * 8,
    "access_token=" + "\\x00" * 8,
    "access_token=" + "\\u0000" * 4,
    "access_token=" + "\u200b" * 8,
    "access_key=local_58;",
    "client_secret = uVar12;",
    "api_key=\nGetModuleFileNameFromHandle",
    "secret_key = FUN_140001000(param_1);",
    "api_key = PTR_FUN_140001000;",
    "secret_key = *(undefined8 *)(param_1 + 8);",
    "access_key = param_1->field_8;",
    "access_token: impersonation",
    "access_token: 0x3e7",
    "Token: 0x00000000000003e7",
    '"access_token": "0x3e7"',
    "secret_key: X25519",
    "AccessKey: HKEY_LOCAL_MACHINE\\Software\\Key1",
    '"AccessKey": "HKEY_LOCAL_MACHINE\\\\Software\\\\Key1"',
]


def of_the_sample(value: object) -> object:
    """``value`` as the report, the ledger and the exports are read."""
    rules = Sanitiser({}).reading(SECRETS_OF_THE_OPERATOR)
    return rules.text(value) if isinstance(value, str) else rules.json(value)


@pytest.mark.parametrize(("text", "secret"), SERVICE_SECRETS)
def test_a_credential_of_the_operator_is_redacted_everywhere(text: str, secret: str) -> None:
    for public in (clean(text), str(of_the_sample(text))):
        assert secret not in public
        assert "<redacted>" in public
        assert clean(public) == of_the_sample(public) == public


@pytest.mark.parametrize(
    "assignment",
    [
        'const apiKey =\n  "{}";',
        "api_key =\n    '{}'",
        'token =\n  "{}"',
        'process.env.API_KEY =\n "{}"',
        'var cookie =\r\n\t"{}"',
    ],
)
def test_a_credential_on_the_line_after_its_name_is_redacted(assignment: str) -> None:
    """A long assignment is broken after its ``=``; the value is quoted there."""
    secret = password(24)
    for public in (
        clean(assignment.format(secret)),
        str(of_the_sample(assignment.format(secret))),
    ):
        assert public == assignment.format("<redacted>")


@pytest.mark.parametrize(("text", "secret"), OTHER_SECRETS)
def test_a_password_the_sample_asks_for_stays_in_what_is_said_of_it(text: str, secret: str) -> None:
    """In the run's own records and in documents the same words are a credential."""
    assert secret not in clean(text)
    assert clean(clean(text)) == clean(text)
    assert of_the_sample(text) == text


# What text quoted twice, or percent-encoded, holds in front of a word: a line end, a tab, a
# character by its number. Each ends in a letter or a digit.
ESCAPES = (
    *("\\n", "\\\\n", "\\r\\n", "\\t", "\\x22", "\\u0026", "\\\\u201c"),
    *("\\U0000000a", "\\012", "\\000"),
    *("%26", "%0A", "%2526", "%25250A", "%u0026", "`n", "`r`n"),
)


@pytest.mark.parametrize("escape", ESCAPES)
def test_a_word_after_an_escape_is_found_as_after_a_space(escape: str) -> None:
    indicators = frozenset({"c2.internal-zone", "2001:db8::7"})
    for text, public in (
        ("https://bad-host.top/x", "hxxps://bad-host[.]top/x"),
        ("http://c2.internal-zone/x", "hxxp://c2[.]internal-zone/x"),
        ("c2.internal-zone", "c2[.]internal-zone"),
        ("a_b.example.com", "a_b[.]example[.]com"),
        ("198.51.100.7", "198[.]51[.]100[.]7"),
        ("2001:db8::7", "2001[:]db8[:][:]7"),
        ("/home/someone/abc.exe", "abc.exe"),
        ("run97", "<run>"),
        (JOB, "<job>"),
    ):
        for before in (" ", escape):
            assert clean(f"x{before}{text} y", indicators) == f"x{before}{public} y"
    for text, secret in SERVICE_SECRETS:
        assert secret not in clean(f"x{escape}{text}")
        assert secret not in str(of_the_sample(f"x{escape}{text}"))
    for text, secret in OTHER_SECRETS:
        assert secret not in clean(f"x{escape}{text}") or secret == "letters"


def test_a_word_is_found_with_the_letter_an_escape_would_take() -> None:
    """``\\run97`` may be a line end before ``un97``, and a folder."""
    assert clean("C:\\tmp\\run97\\x") == "C:\\tmp\\<run>\\x"
    assert clean("\\\\nas.example.com\\x") == "\\\\nas[.]example[.]com\\x"
    assert "letters" not in clean("\\token=letters")
    assert Sanitiser({}, words=("rental",)).text("\\\\pc\\rental") == "\\\\pc\\<redacted>"


def test_a_slash_written_out_begins_no_local_path() -> None:
    assert clean("https://w3.org/a%2F/home/page/index") == "https://w3.org/a%2F/home/page/index"


@pytest.mark.parametrize(
    "text",
    [
        "api_key%3D{}",
        "x%26access_token%3D{}",
        "client_secret%253d{}",
        "access_token\\u003d{}",
        "api_key\\x3a{}",
        "Bearer%20{}",
    ],
)
def test_a_credential_after_a_separator_written_out_is_redacted(text: str) -> None:
    secret = lowercase_body(24)
    for public in (clean(text.format(secret)), str(of_the_sample(text.format(secret)))):
        assert public == text.format("<redacted>")


def test_what_is_written_out_is_undone() -> None:
    for text, plain in (
        ("evil\\x2eexample%2Ecom", "evil.example.com"),
        ("a%252525252Eb", "a.b"),
        ("&amp;amp;#46;", "."),
        ("\\u0041\\101\\U00000041%41%u0041", "AAAAA"),
        ("a\\nb`tc\\0d", "a\nb\tc d"),
        ("a\\x00b%00c\\u200bd\\U0010ffffe\\x07f", "a b c d e f"),
        ('\\/\\"\\\\n', '/"\\n'),
        ("\\ud800\\U00110000", "\ufffd\ufffd"),
        ("%2525", "%"),
        ("50% of C:\\bin", "50% of C:\\bin"),
    ):
        assert undone(text) == plain


def test_a_quote_written_out_stays_one_level_below_the_string_it_stands_in() -> None:
    for text, plain in (
        ('"a \\"b\\""', '"a \\"b\\""'),
        ('"a \\u0022b%22&quot;&amp;#34;\\x22\\042"', r'"a \"b\\\\"\\"\\"\"\""'),
        ('\\"a \\\\u0022b', '\\"a \\\\\\"b'),
        ("\\u0027%2527&apos;&#39;", r"\'\\\\'\\'\\'"),
        ("C:\\\\x \\/ \\x41", "C:\\x / A"),
    ):
        assert undone(text, nested=True) == plain
        assert undone(plain, nested=True) == plain


def test_a_line_that_is_only_a_name_and_its_value_is_found_in_quoted_text() -> None:
    for end in ("\\n", "\\\\r\\\\n"):
        quoted = f"a{end}password: letters{end}b"
        assert clean(quoted) == f"a{end}password: <redacted>{end}b"
        assert of_the_sample(quoted) == quoted


@pytest.mark.parametrize("text", NO_SECRETS)
def test_a_word_a_placeholder_and_code_are_no_credentials(text: str) -> None:
    assert clean(text) == text
    assert of_the_sample(text) == text


@pytest.mark.parametrize("text", RULES)
def test_a_rule_that_looks_for_the_name_of_a_secret_still_compiles(text: str) -> None:
    assert clean(text) == text
    assert of_the_sample(text) == text


def test_a_credential_beside_a_rule_or_an_apostrophe_is_redacted() -> None:
    for before in ('$a = "access_token=" ', "the users' and the host's ", '$p = "C:\\\\" '):
        for quote in ('"', "'"):
            text = f"{before}api_key: {quote}{SHORT}{quote}"
            for public in (clean(text), of_the_sample(text)):
                assert public == f"{before}api_key: {quote}<redacted>{quote}"


@pytest.mark.parametrize("text", CODE)
def test_code_and_token_facts_are_no_credentials(text: str) -> None:
    assert of_the_sample(text) == text
    beside = f"{text}\nsecret_key = {SHORT}"
    assert of_the_sample(beside) == f"{text}\nsecret_key = <redacted>"


def test_a_value_that_only_begins_like_code_is_redacted() -> None:
    for begins in ("param_1", "0x3e7", "FUN_1400"):
        assert of_the_sample(f"api_key={begins}{ODD}") == "api_key=<redacted>"


@pytest.mark.parametrize("table", [SECRETS_OF_THE_OPERATOR, ALL_SECRETS])
@pytest.mark.parametrize(
    "unit",
    [
        *('".a', "*.a_b.", '".onion.', "\\x22.a."),
        *("llm.", "llm.a-", 'api_key="', 'api_key=\\"', "A_KEY: ", "tokens: 1"),
        *(
            "api_key=\\x00",
            "api_key=\0",
            "api_key=[a",
            "http:\\/\\/a.b",
            "http:\\/",
            "https:\\/\\/a:b",
        ),
        *("a\\.", "a|2e|", "1\\.", "a\\.com ", "C:\\a\\.com", "\\"),
    ],
)
def test_the_time_to_read_a_text_grows_with_its_length(
    table: tuple[re.Pattern[str], ...], unit: str
) -> None:
    """Eight times the text costs far less than sixty-four times as much, a square's ratio."""
    assert_scales_grown(
        lambda length: (unit * length)[:length],
        4_000,
        lambda text: Sanitiser({}).reading(table).text(text),
        most=16_000,
    )


@pytest.mark.parametrize("unit", ["\\", "\\x", "\\u0022", "%22", "&quot", "\\\\'", "%25"])
def test_the_time_to_undo_a_text_grows_with_its_length(unit: str) -> None:
    assert_scales_grown(
        lambda length: (unit * length)[:length],
        40_000,
        lambda text: undone(text, nested=True),
        most=160_000,
    )


@pytest.mark.parametrize(
    "name", ["api_key", "password", "token", "secret", "cookie", "authorization", "x.auth_token"]
)
def test_a_json_field_named_as_a_secret_loses_its_value(name: str) -> None:
    assert Sanitiser({}).json({name: SHORT, "n": [{name: [ODD]}]}) == {
        name: "<redacted>",
        "n": [{name: ["<redacted>"]}],
    }
    for held in ("***", "", None, 7, "<redacted>"):
        assert Sanitiser({}).json({name: held}) == {name: held}


@pytest.mark.parametrize(
    "name", ["api_keys", "tokens", "secrets", "passwords", "credentials", "api_key", "OPENAI_KEY"]
)
def test_every_string_below_a_field_named_as_a_secret_is_redacted(name: str) -> None:
    held = {name: {"a": SHORT, "b": [{"value": ODD, "n": 123456}], "c": "***", "d": None}}
    assert Sanitiser({}).json({"x": [held]}) == {
        "x": [{name: {"a": "<redacted>", "b": [{"value": "<redacted>", "n": 123456}]} | REST}]
    }
    assert Sanitiser({}).json({name: SHORT}) == {name: "<redacted>"}


REST = {"c": "***", "d": None}


def test_a_number_is_a_secret_only_under_the_name_of_a_password() -> None:
    for name in ("db_pass", "pwd", "passphrase", "secret", "password"):
        assert Sanitiser({}).json({name: 123456}) == {name: "<redacted>"}
    for name in ("token", "first_token", "tokens", "api_key", "cookie"):
        assert Sanitiser({}).json({name: 123456}) == {name: 123456}


def test_a_cost_record_stays_as_it_is() -> None:
    counts = {"input_tokens": 123456, "output_tokens": 23456, "total_tokens": 146912}
    said = "The run used 146,912 tokens in 12 calls."
    agent = counts | {"cached_input_tokens": 0, "llm_calls": 12, "models": {"some/model-1": 12}}
    record = {
        "calls": 12,
        "tokens": counts | {"per_agent": {"judge": agent}, "sentence": said},
        "all": {"tokens": said},
        "completion_tokens": 23456,
        "first_token": 123456,
        "last_token": 12345.678,
        "spend": {"spent_usd": 1.25, "by_model": [{"model": "some/model-1", "tokens": 146912}]},
    }
    rules = Sanitiser({})
    assert rules.json(record) == record
    for indent in (None, 1):
        text = json.dumps(record, indent=indent)
        assert rules.text(text) == text
    assert not rules.counts
    # A credential in such a sentence still goes.
    assert rules.json({"tokens": [f"{said} api_key={SHORT}"]}) == {
        "tokens": [f"{said} api_key=<redacted>"]
    }
    library = {"PublicKeyToken": "0123456789abcdef"}
    assert rules.json(library) == library


def test_a_json_field_about_the_sample_keeps_its_password() -> None:
    held = {"password": SHORT, "token": "SeDebugPrivilege", "key": SHORT, "max_tokens": 4096}
    assert of_the_sample(held) == held
    assert of_the_sample({"api_key": SHORT}) == {"api_key": "<redacted>"}
    # The run summary inside a report is still a record of the run.
    assert of_the_sample({"run_summary": {"password": SHORT}}) == {
        "run_summary": {"password": "<redacted>"}
    }


def test_the_value_after_an_option_in_a_list_is_redacted() -> None:
    assert Sanitiser({}).json(["x", "--password", SHORT]) == ["x", "--password", "<redacted>"]


def test_the_digest_a_run_summary_records_of_a_setting_stays() -> None:
    digest = "ab" * 32
    summary = {"efficiency": {"fingerprint": {"parts": {"settings": {"google_api_key": digest}}}}}
    assert Sanitiser({}).run_summary(summary) == summary
    assert Sanitiser({}).run_summary({"google_api_key": digest}) == {"google_api_key": "<redacted>"}


def test_a_settings_snapshot_shows_only_values_that_say_nothing_of_the_machine() -> None:
    shown = {
        "a.name": None,
        "a.on": True,
        "a.size": 7,
        "a.model": "some-model_4.5",
        "a.kinds": ["pe", "elf"],
        "a.api_key": "***",
    }
    hidden = {
        "b.url": "http://inner:8080/x",
        "b.host": "db.example.com",
        "b.zone": "db.odd-zone",
        "b.address": "192.0.2.7",
        "b.note": "two words",
        "b.long": "a" * 65,
        "b.job": JOB,
        "b.list": ["pe", "db.example.com"],
        "b.map": {"a": 1},
    }
    rules = Sanitiser({JOB: "<job>"})
    copy = rules.run_summary({"settings_snapshot": shown | hidden | {"c.api_key": SHORT}})
    assert copy["settings_snapshot"] == (
        shown | dict.fromkeys(hidden, "<not shown>") | {"c.api_key": "<redacted>"}
    )
    again = rules.fresh()
    assert again.run_summary(copy) == copy
    assert not again.counts


def test_two_keys_with_the_same_placeholder_both_stay() -> None:
    assert Sanitiser({}).json({"run1": 1, "run2": 2, "run3": 3}) == {
        "<run>": 1,
        "<run> 2": 2,
        "<run> 3": 3,
    }
    assert Sanitiser({}).json({"<run> 2": 2}) == {"<run> 2": 2}


def test_an_ipv6_address_opens_nothing() -> None:
    listed = frozenset({"2001:DB8:0::1", "[2001:db8::2]:443"})
    assert clean("asked 2001:db8::1, then 2001:db8::2: no", listed) == (
        "asked 2001[:]db8[:][:]1, then 2001[:]db8[:][:]2[:] no"
    )
    assert clean("http://[2001:db8::1]:80/ ws://[::1]/") == (
        "hxxp://[2001[:]db8[:][:]1]:80/ ws://[[:][:]1]/"
    )
    public = clean("asked 2001:db8:1:2::3.")
    assert public == "asked 2001[:]db8[:]1[:]2[:][:]3."
    assert clean(public) == public


def test_a_time_a_hardware_address_and_code_are_no_ipv6_address() -> None:
    for text in ("12:30:45", "aa:bb:cc:dd:ee:ff", "00:11:22:33:44:55:66:77", "a::b", "std::add"):
        assert clean(text, frozenset({"::", "2001:db8::1"})) == text


def test_an_ipv6_address_of_a_network_record_is_an_indicator(tmp_path: Path) -> None:
    entry = {
        "facts": {"kind": "pcap"},
        "structured": [{"dst": "2001:db8::1"}, {"src": "[2001:db8::2]:443"}, {"dst": "a:b"}],
    }
    (tmp_path / "evidence.json").write_text(json.dumps({"items": [entry]}), encoding="utf-8")
    assert run_indicators(tmp_path) == {"2001:db8::1", "2001:db8::2"}


# --- The published copies, scanned apart from the sanitiser ------------------

# Links that are not indicators of the sample.
REFERENCE = ("virustotal.com", "bazaar.abuse.ch", "attack.mitre.org", "w3.org")
# Dotted names that end in a file extension are files. An extension that is
# also a top-level domain (.zip, .md, .py ...) is not listed: a file name with
# one is allowed by name in NOT_HOSTS.
EXTENSIONS = frozenset(
    "dll exe dat sys txt json html htm js css pyc ps1 bat cmd vbs lnk ini cfg log xml yaml "
    "yml csv tmp bin rar gz tar pdf doc docx xls xlsx png jpg gif svg ico msi db elf "
    "apk jar crl cer crt".split()
)
# Dotted names in the copies that are no host, each read where it stands: CSS
# selectors of the HTML report, keywords of the Suricata, Sigma and YARA rules
# it prints, keys of the sandbox's own records, a truncated command line, and
# file names whose extension is also a top-level domain (a tool's script,
# certificate lists the sandbox fetched). ``_label_names`` adds the detection
# labels of the reputation answers.
NOT_HOSTS = frozenset(
    {
        "authrootstl.cab",
        "disallowedcertstl.cab",
        "pinrulesstl.cab",
        "qu1cksc0pe.py",
        "agreement.dropped",
        "agreement.listed",
        "agreement.rewritten",
        "attack.discovery",
        "attack.execution",
        "attack.stealth",
        "cmd.ex",
        "dns.query",
        "gcp.audit",
        "header.cover",
        "http.host",
        "http.uri",
        "nav.toc",
        "network.icmp",
        "network.tls",
        "ol.notes",
        "pe.imphash",
        "sup.cite",
        "task.analysis",
        "task.network.ips",
        "task.sample",
        "task.task",
        "task.version",
    }
)
# Public ids the copies carry outside a STIX ``type--uuid``: the Sigma rule id
# the sandbox matched, the generated Sigma rule's id and a CDN file path the
# sandbox recorded.
PUBLIC_IDS = frozenset(
    {
        "e79a9e79-eb72-4e78-a628-0e7e8f59e89c",
        "a6e1bfe4-ea83-11e9-45a2-abee89f6f77f",
        "315ca852-f356-4361-8815-086f38f13875",
    }
)

_NAME = re.compile(
    r"(?:(?<![\w.\-\[\]])|(?<=[\"'`*;]\.))((?:[a-z0-9-]+\.)+([a-z]{2,24}))(?![\w-]|\.\w)",
    re.IGNORECASE,
)
_LIVE_URL = re.compile(r"https?://([^/\s\"'<>\\)]+)", re.IGNORECASE)
_ADDRESS = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.]*\d)")
_RUN_TAG = re.compile(r"\b(?:haiku|run|local|hk)[ _-]?\d[\w-]*", re.IGNORECASE)
_ID = re.compile(
    r"(?<![\w-])([a-z][a-z0-9-]*--)?([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})"
)
_HEX_RUN = re.compile(r"(?<![0-9a-fA-F])(?:[0-9a-fA-F]{2}){12,}(?![0-9a-fA-F])")
# Bytes read back as UTF-16LE show as a run of characters above U+00FF.
_WIDE_RUN = re.compile("[\u0100-\ud7ff\ue000-\uffff]{8,}")


_LISTED = Path(__file__).resolve().parents[3] / "scripts" / "benchmark" / "tlds.list"
DOMAINS = frozenset(_LISTED.read_text(encoding="utf-8").lower().split())


def _label_names() -> frozenset[str]:
    """The dotted names in the detection labels the published reputation answers list.

    A label that ends in a top-level domain reads as a host and is not among them:
    the copies hold it defanged.
    """
    items = json.loads((OUT / "evidence.json").read_text(encoding="utf-8"))["items"]
    answers = [
        json.loads(item["output"])["data"]["detections"]
        for item in items
        if item["output"].startswith("{") and '"detections"' in item["output"]
    ]
    return frozenset(
        m.group(1)
        for labels in answers
        for label in labels
        for m in _NAME.finditer(label)
        if m.group(2).lower() not in DOMAINS
    )


LABEL_NAMES = _label_names()


def _reference(host: str) -> bool:
    host = host.lower().split(":")[0]
    return any(host == ref or host.endswith("." + ref) for ref in REFERENCE)


def live_names(text: str) -> list[str]:
    """Every live dotted name in ``text`` that is not a file, a known non-host or a reference."""
    return [
        m.group(1)
        for m in _NAME.finditer(text)
        if m.group(2).lower() not in EXTENSIONS
        and m.group(1) not in NOT_HOSTS | LABEL_NAMES
        and not _reference(m.group(1))
    ]


def live_urls(text: str) -> list[str]:
    return [m.group(0) for m in _LIVE_URL.finditer(text) if not _reference(m.group(1))]


def test_the_scan_catches_a_live_host_put_back() -> None:
    for host in ("evil.de", "c.pki.goog", "bad-host.top", "EVIL.COM", "evil.zip"):
        assert live_names(f'"dst": "{host}", text') == [host]
        assert live_names(f'content:".{host}"; endswith') == [host]
    assert live_urls("GET https://evil.de/x") == ["https://evil.de"]
    assert _ADDRESS.findall("to 203.0.113.9.") == ["203.0.113.9"]


def test_a_label_that_ends_in_a_top_level_domain_is_no_known_label() -> None:
    assert {"tr", "top"} <= DOMAINS
    ends = {name.rsplit(".", 1)[1].lower() for name in LABEL_NAMES}
    assert ends and not ends & DOMAINS


def _copies() -> list[tuple[str, str]]:
    return [(name, (OUT / name).read_text(encoding="utf-8")) for name in TEXT_FILES + JSON_FILES]


@pytest.mark.parametrize(("name", "text"), _copies(), ids=[n for n, _ in _copies()])
def test_the_published_copy_holds_no_live_indicator(name: str, text: str) -> None:
    assert live_names(text) == []
    assert live_urls(text) == []
    assert _ADDRESS.findall(text) == []


@pytest.mark.parametrize(("name", "text"), _copies(), ids=[n for n, _ in _copies()])
def test_the_published_copy_holds_no_internal_name_path_or_server_id(name: str, text: str) -> None:
    assert not re.search(rf"{PREVIOUS_NAME}|/home/|/tmp/", text, re.IGNORECASE)
    tags = {
        m.group(0)
        for m in _RUN_TAG.finditer(text)
        # A decompiler's locals and the model's id are not run tags.
        if not re.fullmatch(r"local_[0-9a-f]+", m.group(0))
        and not m.group(0).startswith("haiku-5-5")
    }
    assert tags == set()
    ids = {m.group(2) for m in _ID.finditer(text) if not m.group(1)}
    assert ids <= PUBLIC_IDS


@pytest.mark.parametrize(("name", "text"), _copies(), ids=[n for n, _ in _copies()])
def test_the_published_copy_carries_no_restricted_tlp_marking(name: str, text: str) -> None:
    # The copies are published openly; a limited-distribution marking contradicts that.
    banners = _BANNER.findall(text)
    if name in BANNERED:
        assert banners, "the report's marking banner is missing"
    assert {level.upper() for level in banners} <= {"CLEAR"}
    if name.endswith(".json"):
        assert {str(v).upper() for v in _tlp_fields(json.loads(text))} <= {"CLEAR"}


# The report's marking banner as the Markdown prints it and the HTML renders it,
# whatever the level reads; the copies that print the report carry one.
_BANNER = re.compile(r"(?:\*\*|<strong>)TLP:([^*<\s]+)(?=\*\*|</strong>)", re.IGNORECASE)
BANNERED = frozenset({"report.md", "report.html", "evidence-bundle.html", "evidence-bundle.json"})


def test_the_banner_scan_reads_the_banner_the_sanitiser_rewrites() -> None:
    for banner in ("**TLP:AMBER**", "<strong>tlp:red</strong>", "**TLP:AMBER+STRICT**"):
        assert _BANNER.findall(banner) and _BANNER.findall(clean(banner)) == ["CLEAR"]
    prose = "shared under TLP:RED. and `TLP:AMBER`"
    assert _BANNER.findall(prose) == [] and clean(prose) == prose


def _tlp_fields(value: object) -> list[object]:
    """The value of every ``tlp`` field in a parsed JSON value."""
    if isinstance(value, dict):
        own = [v for k, v in value.items() if str(k).lower() == "tlp"]
        return own + [f for v in value.values() for f in _tlp_fields(v)]
    if isinstance(value, list):
        return [f for v in value for f in _tlp_fields(v)]
    return []


@pytest.mark.parametrize("name", [n for n in TEXT_FILES if n.endswith(".html")])
def test_the_published_html_holds_no_raw_placeholder(name: str) -> None:
    text = (OUT / name).read_text(encoding="utf-8")
    assert not re.search(r"<(?:job|report|sample|run|redacted)>", text)


@pytest.mark.parametrize("name", JSON_FILES)
def test_a_hex_field_of_the_published_copy_decodes_to_no_live_indicator(name: str) -> None:
    text = (OUT / name).read_text(encoding="utf-8")
    for match in _HEX_RUN.finditer(text):
        decoded = bytes.fromhex(match.group(0)).decode("latin-1")
        assert live_urls(decoded) == [], match.group(0)[:40]
        assert live_names(decoded) == [], match.group(0)[:40]


@pytest.mark.parametrize("name", JSON_FILES)
def test_a_utf16le_field_of_the_published_copy_decodes_to_no_live_indicator(name: str) -> None:
    for string in _strings(json.loads((OUT / name).read_text(encoding="utf-8"))):
        for match in _WIDE_RUN.finditer(string):
            decoded = match.group(0).encode("utf-16le").decode("latin-1")
            assert live_urls(decoded) == [], decoded[:40]
            assert live_names(decoded) == [], decoded[:40]


def _strings(value: object) -> list[str]:
    """Every string in a parsed JSON value, keys included."""
    if isinstance(value, str):
        return [value]
    if isinstance(value, dict):
        return [s for k, v in value.items() for s in (*_strings(k), *_strings(v))]
    if isinstance(value, list):
        return [s for v in value for s in _strings(v)]
    return []


# --- The environment block's model identifiers ------------------------------


def test_a_run_summary_s_model_strings_skip_the_host_and_run_name_rules() -> None:
    # Model names that look like a host name or a run tag: those rules would
    # rewrite them, and a reader stating the configuration would then quote a
    # model that does not exist.
    agents = {
        "static": {
            "requests": [{"position": 0, "provider": "openai", "model": "x-ai/grok-4.fast"}],
            "response_models": {"hk14-model": 1, "deepseek.chat": 2},
            "response_models_reduced": ["run7-model.gguf"],
        }
    }
    summary = {"environment": {"agents": agents}, "note": "see deepseek.chat"}
    copy = Sanitiser({JOB: "<job>"}).run_summary(summary)
    assert copy["environment"]["agents"] == agents
    # The same strings elsewhere in the summary are still the run's text.
    assert copy["note"] == "see deepseek[.]chat"


def test_the_local_path_rule_applies_at_a_kept_path() -> None:
    # A server with no alias, configured by the file it loads, in the user's home.
    summary = {
        "environment": {
            "agents": {
                "static": {
                    "requests": [{"model": "/home/alice/models/Qwen3.6.gguf"}],
                    "response_models": {"/home/alice/models/Qwen3.6.gguf": 1},
                }
            }
        }
    }
    copy = Sanitiser({}).run_summary(summary)["environment"]["agents"]["static"]
    assert copy == {"requests": [{"model": "Qwen3.6.gguf"}], "response_models": {"Qwen3.6.gguf": 1}}


def test_an_address_at_a_kept_path_is_still_defanged() -> None:
    summary = {
        "environment": {"agents": {"x": {"response_models": {"http://evil.example.com/c2": 1}}}}
    }
    copy = Sanitiser({}).run_summary(summary)["environment"]["agents"]["x"]
    assert copy["response_models"] == {"hxxp://evil[.]example[.]com/c2": 1}


def test_the_same_shape_in_evidence_or_deeper_is_the_run_s_text() -> None:
    # The kept paths are matched from a run summary's root, and only in one.
    environment = {
        "agents": {
            "x": {
                "response_models": {"http://evil.example.com/c2": 1, "evil.example.com": 1},
                "requests": [{"model": "185.1.2.3"}],
            }
        }
    }
    evidence = {"entries": [{"tool": "strings", "output": {"environment": environment}}]}
    for copy in (
        Sanitiser({}).json(evidence)["entries"][0]["output"]["environment"],
        Sanitiser({}).json({"environment": environment})["environment"],
        Sanitiser({}).run_summary({"output": {"environment": environment}})["output"][
            "environment"
        ],
    ):
        assert copy["agents"]["x"]["response_models"] == {
            "hxxp://evil[.]example[.]com/c2": 1,
            "evil[.]example[.]com": 1,
        }
        assert copy["agents"]["x"]["requests"] == [{"model": "185[.]1[.]2[.]3"}]


def test_only_the_model_paths_are_kept() -> None:
    copy = Sanitiser({JOB: "<job>"}).run_summary(
        {"environment": {"agents": {"static": {"requests": [{"provider": "hk14"}]}}}}
    )
    assert copy["environment"]["agents"]["static"]["requests"] == [{"provider": "<run>"}]
