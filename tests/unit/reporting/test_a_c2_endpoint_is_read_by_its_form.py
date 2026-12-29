"""A C2 endpoint the report model wrote is read by its form before it is read as a host.

A value with no scheme is a name on the analysed machine (a device or pipe
name, a file on a local volume, a rooted, environment, home, relative or
registry path), a network path (a share, its long-path spelling, its WebDAV
spelling, a ``//`` path), a URL written with backslashes, or a host. Only a
host form is defanged and asked whether a host outside the analysed network
could answer: a name on the machine prints as written, with no mark; a network
path keeps its host defanged and asks the mark of that host alone; a URL
written with backslashes prints as written, defanged as a URL, its host read
from the URL its forward slashes spell. A mailbox has the reason of its own row,
and a text no host is written as (a messenger's id) says that alone.
"""

from __future__ import annotations

import pytest

from malspark.extractors.network_extractor import (
    MORE_THAN_A_HOST,
    NO_HOST_BY_ITS_FORM,
    no_host_by_its_form,
)
from malspark.reporting.ledger_projection import path_or_host_form
from malspark.reporting.models import MalwareReport
from malspark.reporting.renderers.markdown import _endpoint

# The mark names the test that refused the host and what it read.
HOST_MARK = " (fails the host test: "
ADDRESS_MARK = " (not an address this run publishes as an indicator)"


# Written from the forms a value takes (a namespace prefix, a drive, a share,
# a hive, the separators), not from the code: (value, form, host).
FORMS = [
    (r"\\.\pipe\putty-connshare", "device", ""),
    ("//./pipe/x", "device", ""),
    (r"\\.\PhysicalDrive0", "device", ""),
    (r"\??\pipe\x", "device", ""),
    (r"\\?\GLOBALROOT\Device\HarddiskVolumeShadowCopy1\x.exe", "device", ""),
    (r"\\?\C:\x\a.exe", "volume", ""),
    (r"\??\C:\Windows\a.sys", "volume", ""),
    (r"\\.\C:\x.dll", "volume", ""),
    (r"\\?\UNC\evil.com\share\x", "share", "evil.com"),
    (r"\??\UNC\203.0.113.7\s\x", "share", "203.0.113.7"),
    (r"\\evil.com\share\x", "share", "evil.com"),
    (r"\\fileserver.corp.example\share\a.exe", "share", "fileserver.corp.example"),
    (r"\\203.0.113.7@80\DavWWWRoot\x.dll", "share", "203.0.113.7"),
    (r"\\evil.com@SSL@443\DavWWWRoot\x", "share", "evil.com"),
    ("//evil.com/a", "slashes", "evil.com"),
    # A host written with a port is the host without it.
    ("//evil.com:8080/a", "slashes", "evil.com"),
    (r"\\evil.com:445\s", "share", "evil.com"),
    (r"\\?\UNC\evil.com:445\s", "share", "evil.com"),
    (r"\\[2001:4860::1]:445\s", "share", "[2001:4860::1]"),
    (r"\\[2001:4860::1]\s", "share", "[2001:4860::1]"),
    (r"\\2001:4860::1\s", "share", "2001:4860::1"),
    (r"http:\\evil.com\gate.php", "url", "evil.com"),
    (r"https:/\evil.com/a", "url", "evil.com"),
    (r"evil\.com", "escaped", ""),
    (r"sub\.evil\.com", "escaped", ""),
    (r"C:\Users\a\b.exe", "volume", ""),
    ("C:/Users/a/b.exe", "volume", ""),
    (r"C:\\Users\\a\\b.exe", "volume", ""),
    ("/tmp/.x/run.sh", "local", ""),
    (r"\Device\HarddiskVolume1\x.exe", "local", ""),
    (r"%APPDATA%\x\y.dll", "local", ""),
    ("~/.config/x.sh", "local", ""),
    ("./payload.bin", "local", ""),
    ("../lib/x.so", "local", ""),
    (r"HKLM\Software\a.b", "registry", ""),
    ("HKCU/Software/a.b", "registry", ""),
    ("evil.com", "other", ""),
    ("update.zip", "other", ""),
    ("evil.com:8443", "other", ""),
    ("evil.com/path/a.php", "other", ""),
    (r"evil.com\gate.php", "other", ""),
    ("pipe/putty-connshare.1", "other", ""),
]


@pytest.mark.parametrize(("value", "form", "host"), FORMS)
def test_each_form_is_read_with_the_host_it_names(value: str, form: str, host: str) -> None:
    read = path_or_host_form(value)
    assert (read.form, read.host) == (form, host)
    if host:
        start, end = read.at
        # The host's place in the value as written, so it can be defanged there.
        assert value[start:end].replace("[.]", ".") == host


def test_a_url_with_a_scheme_is_not_a_form_this_reads() -> None:
    assert path_or_host_form("http://evil.com/a").form == "other"


@pytest.mark.parametrize(
    "value",
    [
        r"\\.\pipe\putty-connshare",
        "//./pipe/x",
        r"\\.\PhysicalDrive0",
        r"\\?\C:\x\a.exe",
        r"C:\Users\a\b.exe",
        "/tmp/.x/run.sh",
        r"%APPDATA%\x\y.dll",
        "./payload.bin",
        r"HKLM\Software\a.b",
    ],
)
def test_a_name_on_the_analysed_machine_prints_as_written_with_no_mark(value: str) -> None:
    assert _endpoint(value) == f"`{value}`"


@pytest.mark.parametrize(
    ("value", "printed"),
    [
        (r"\\evil.com\share\a.exe", r"`\\evil[.]com\share\a.exe`"),
        (r"\\?\UNC\evil.com\share\x", r"`\\?\UNC\evil[.]com\share\x`"),
        (
            r"\\fileserver.corp.example\share\a.exe",
            r"`\\fileserver[.]corp[.]example\share\a.exe`"
            + HOST_MARK
            + 'it ends in ".example", a suffix this rule lists as reserved)',
        ),
        (r"\\10.1.2.3\pipe\x", r"`\\10[.]1[.]2[.]3\pipe\x`" + ADDRESS_MARK),
        (
            r"\\203.0.113.7@80\DavWWWRoot\x.dll",
            r"`\\203[.]0[.]113[.]7@80\DavWWWRoot\x.dll`" + ADDRESS_MARK,
        ),
        ("//evil.com/a", "`//evil[.]com/a`"),
        # The port stays as written beside the host; the mark is the host's.
        ("//evil.com:8080/a", "`//evil[.]com:8080/a`"),
        (r"\\evil.com:445\s", r"`\\evil[.]com:445\s`"),
        (r"\\10.1.2.3:445\s", r"`\\10[.]1[.]2[.]3:445\s`" + ADDRESS_MARK),
        (r"\\[2001:4860::1]:445\s", r"`\\[2001[:]4860::1]:445\s`"),
        # An address in brackets is defanged as the address; its brackets stay
        # where they are written.
        (r"\\[2001:4860::1]\s", r"`\\[2001[:]4860::1]\s`"),
        (r"\\[::1]\s", r"`\\[[:]:1]\s`" + ADDRESS_MARK),
    ],
)
def test_a_network_path_keeps_its_host_defanged_and_asks_the_mark_of_it(
    value: str, printed: str
) -> None:
    assert _endpoint(value) == printed


@pytest.mark.parametrize(
    ("value", "printed"),
    [
        ("[2606:4700::1111]", "`[2606[:]4700::1111]`"),
        ("[2606:4700::1111]:443", "`[2606[:]4700::1111]:443`"),
        ("[2606:4700::1111]:443/a", "`[2606[:]4700::1111]:443/a`"),
        ("[2001:db8::1]:443", "`[2001[:]db8::1]:443`" + ADDRESS_MARK),
        # An IPv4 address in brackets is defanged at its dots.
        ("[8.8.8.8]:443", "`[8[.]8[.]8[.]8]:443`"),
        ("[8[.]8[.]8[.]8]:443", "`[8[.]8[.]8[.]8]:443`"),
        # A mailbox whose dot is written in brackets is the mailbox.
        ("reach_us@example7731[.]com", "`reach_us[@]example7731[.]com`"),
        ("reach_us@example7731.com", "`reach_us[@]example7731[.]com`"),
    ],
)
def test_an_address_in_brackets_and_a_mailbox_print_defanged_with_their_own_reason(
    value: str, printed: str
) -> None:
    assert _endpoint(value) == printed


@pytest.mark.parametrize(
    ("value", "printed"),
    [
        (r"http:\\evil.com\gate.php", r"`hxxp:\\evil[.]com\gate.php`"),
        (r"https:/\evil.com/a", r"`hxxps:/\evil[.]com/a`"),
        (r"http:\\10.1.2.3\gate.php", r"`hxxp:\\10[.]1[.]2[.]3\gate.php`" + ADDRESS_MARK),
        # A dot in brackets is the dot it stands for, so its host is read.
        (r"hxxp:\\evil[.]com\a", r"`hxxp:\\evil[.]com\a`"),
        # Its slash twin is a URL the parser cannot read a host from, and the
        # mark says so rather than that it names no host.
        (r"http:\\[evil.com\a", r"`hxxp:\\[evil[.]com\a` (the URL parser could not read its host)"),
    ],
)
def test_a_url_written_with_backslashes_prints_as_written_with_its_host_read(
    value: str, printed: str
) -> None:
    assert _endpoint(value) == printed


@pytest.mark.parametrize(
    ("value", "printed"),
    [
        ("evil.com", "`evil[.]com`"),
        ("10.0.0.5", "`10[.]0[.]0[.]5`" + ADDRESS_MARK),
        ("http://evil.com/gate.php", "`hxxp://evil[.]com/gate.php`"),
        (
            r"evil\.com",
            r"`evil\[.]com`"
            + HOST_MARK
            + 'its label "evil{U+005C}" holds "{U+005C}" (U+005C), which is not a letter a-z, a '
            "digit or a hyphen)",
        ),
        ("evil.com:8443", "`evil[.]com:8443`"),
    ],
)
def test_a_host_an_address_and_a_url_read_as_they_did(value: str, printed: str) -> None:
    assert _endpoint(value) == printed


MAILBOX = "reach_us@example7731.com"


@pytest.mark.parametrize(
    ("value", "printed"),
    [
        # A mailbox is asked its own test, never a host's of its whole text.
        (MAILBOX, "`reach_us[@]example7731[.]com`"),
        # A messenger's id is written as no host is.
        ("TOX ID " + "8A" * 38, "`TOX ID " + "8A" * 38 + f"` ({NO_HOST_BY_ITS_FORM})"),
        ("8A" * 38, "`" + "8A" * 38 + f"` ({NO_HOST_BY_ITS_FORM})"),
        # A wallet's address and an account's name neither.
        ("bc1q" + "7a" * 19, "`bc1q" + "7a" * 19 + f"` ({NO_HOST_BY_ITS_FORM})"),
        ("0x" + "7a" * 20, "`0x" + "7a" * 20 + f"` ({NO_HOST_BY_ITS_FORM})"),
        ("@some_user7731", f"`@some_user7731` ({NO_HOST_BY_ITS_FORM})"),
        # The forms a mailbox is also written in.
        (f"<{MAILBOX}>", "`<reach_us[@]example7731[.]com>`"),
        (f"mailto:{MAILBOX}", "`mailto:reach_us[@]example7731[.]com`"),
    ],
)
def test_a_contact_that_is_no_host_is_not_asked_the_host_test(value: str, printed: str) -> None:
    assert _endpoint(value) == printed


def test_one_short_label_may_be_a_machine_s_name_and_keeps_the_host_test() -> None:
    assert _endpoint("srv-7731").endswith('(fails the host test: "srv-7731" is a single label)')


@pytest.mark.parametrize(
    "value",
    [
        "example7731.com port 443",
        "93.184.216.34 8080",
        "example7731.com (backup)",
        "example7731.com, example8842.net",
        "example7731.com,example8842.net",
        "panel (example7731.com:8443)",
        "example7731[.]com port 443",
        "[2606:4700::1111]:443, example7731.com",
        "[2606:4700::1111] example7731.com",
        "[2606:4700::1111]:443 (backup)",
    ],
)
def test_a_host_beside_other_words_is_not_said_to_be_none(value: str) -> None:
    assert _endpoint(value).endswith(f" ({MORE_THAN_A_HOST})")


@pytest.mark.parametrize(
    ("value", "printed"),
    [
        ("example7731[.]com", "`example7731[.]com`"),
        ("example7731[.]com:8443", "`example7731[.]com:8443`"),
        ("8[.]8[.]8[.]8:443", "`8[.]8[.]8[.]8:443`"),
        ("\\\\example7731[.]com\\share", "`\\\\example7731[.]com\\share`"),
    ],
)
def test_a_dot_in_brackets_is_read_as_the_dot(value: str, printed: str) -> None:
    assert _endpoint(value) == printed


@pytest.mark.parametrize("value", ["[fe80::1]:443", "fe80::1", "[fe80::1]"])
def test_an_address_is_not_said_to_be_none(value: str) -> None:
    assert no_host_by_its_form(value) == ""


@pytest.mark.parametrize(
    ("value", "said"),
    [
        ("[8.8.8.8]:443 and [1.1.1.1]:443", MORE_THAN_A_HOST),
        ("[2606:4700::1111]:443 (backup)", MORE_THAN_A_HOST),
        ("ID 1234567890", NO_HOST_BY_ITS_FORM),
    ],
)
def test_several_words_are_read_word_by_word(value: str, said: str) -> None:
    assert no_host_by_its_form(value) == said


def test_a_mailbox_no_host_stands_behind_says_so_of_its_domain() -> None:
    written = _endpoint("reach_us@nowhere")

    assert written.startswith("`reach_us[@]nowhere` (its domain part fails the host test: ")
    assert "reach_us" not in written.partition(" (")[2]


def test_a_mailbox_has_the_reason_of_its_own_row_in_both_places() -> None:
    from malspark.reporting.builder import build_consolidated_iocs
    from malspark.reporting.models import (
        C2Channel,
        HostIdentifier,
        StaticAnalysis,
        StringIOC,
        TechnicalAnalysis,
    )
    from malspark.reporting.publish_parts import answer_state
    from malspark.reporting.renderers.markdown import MarkdownRenderer

    report = _channel_report()
    report.c2_channels = [C2Channel(name="note contact", endpoints=[MAILBOX])]
    report.static = StaticAnalysis(
        interesting_strings=[StringIOC(value=MAILBOX, kind="email", entry="ev_0001")]
    )
    report.technical_analysis = TechnicalAnalysis(
        host_identifiers=[HostIdentifier(kind="string", value=MAILBOX, use="creates/writes")]
    )
    report.overall_confidence = 0.9
    report.consolidated_iocs = build_consolidated_iocs(report)
    (row,) = [r for r in report.consolidated_iocs if r.kind == "email"]
    assert str(row.published).startswith("no: ")

    lines = MarkdownRenderer().render(report).splitlines()
    (channel,) = [line for line in lines if line.startswith("| note contact")]
    (identifier,) = [line for line in lines if line.startswith("| string")]
    state = str(answer_state(row.published)).removeprefix("no: ")
    assert state in channel.replace("\\_", "_")
    assert state in identifier.replace("\\_", "_")
    assert "names no host object" not in identifier


def _channel_report() -> MalwareReport:
    from malspark.reporting.models import C2Channel, FileHashes, SampleIdentity

    return MalwareReport(
        identity=SampleIdentity(hashes=FileHashes(sha256="a" * 64), file_name="s.exe"),
        verdict="Malware",
        c2_channels=[
            C2Channel(
                name="pipe channel",
                protocol="SMB",
                endpoints=[r"\\.\pipe\putty-connshare", r"\\evil.com\share\a.exe"],
            )
        ],
    )


@pytest.mark.parametrize("layout", ["full", "analyst"])
def test_the_channel_table_prints_each_endpoint_by_its_form(layout: str) -> None:
    from malspark.reporting.renderers.layout import ANALYST
    from malspark.reporting.renderers.markdown import MarkdownRenderer

    renderer = MarkdownRenderer(layout=ANALYST) if layout == "analyst" else MarkdownRenderer()
    text = renderer.render(_channel_report())
    (row,) = [line for line in text.splitlines() if line.startswith("| pipe channel")]
    assert r"`\\.\pipe\putty-connshare`" in row
    assert r"\\[.]\pipe" not in row
    assert HOST_MARK not in row
    assert r"`\\evil[.]com\share\a.exe`" in row


def test_the_html_report_prints_the_share_host_defanged() -> None:
    from malspark.reporting.renderers.html import HtmlRenderer

    out = HtmlRenderer(layout="analyst").render(_channel_report(), embed_figures=False)  # type: ignore[arg-type]
    assert r"\\evil[.]com\share\a.exe" in out
    assert r"\\[.]\pipe" not in out
