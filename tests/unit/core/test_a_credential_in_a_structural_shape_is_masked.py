"""A credential no setting holds is masked by where it stands, whatever stands around it (T-481).

The structural rules (``malspark.core.settings_masking``) read a user name and
password after a path in the same word, and an address followed by more text in
that word. A path ends at a separator, an ``=`` or a closer, anything may follow
the host after a separator or a closer, and a backslash in a password before a
host with no port or path marks no path unless a path or an escaped quote stands
in it. Ordinary text (paths, mail addresses, URLs without userinfo, versions)
is kept as written.
"""

from __future__ import annotations

import json

import pytest
from tests.credential_shapes import lowercase_body
from tests.linear_cost import assert_scales_grown

from malspark.core import settings_overrides as ov
from malspark.core.settings_catalog import configured_secret_values
from malspark.core.settings_masking import (
    bare_addresses,
    masked_text,
    masked_written_credentials,
)


def _token() -> str:
    return "Kq" + lowercase_body(30)


# Each shape the rules kept before, with what is left once it is masked.
_SHAPES = [
    ("C:\\x=u:{pw}@h:8080", "C:\\x=***@h:8080"),
    ("C:\\x)u:{pw}@h:8080", "C:\\x)***@h:8080"),
    ("[C:\\x]u:{pw}@h:8080", "[C:\\x]***@h:8080"),
    ("C:\\x}u:{pw}@h/v1", "C:\\x}***@h/v1"),
    ("u:{pw}@h:8080,x", "***@h:8080,x"),
    ("u:{pw}@h,x", "***@h,x"),
    ("u:{pw}@h:8080)x", "***@h:8080)x"),
    ("u:{pw}@h:8080;D:\\y", "***@h:8080;D:\\y"),
    ("C:\\x,u:{pw}@h:8080,C:\\z", "C:\\x,***@h:8080,C:\\z"),
    ("C:\\x=u:{pw}@h:8080,C:\\z", "C:\\x=***@h:8080,C:\\z"),
    ('{"a":"C:\\\\x,\'{pw}@h:8080\'"}', '{"a":"C:\\\\x,\'***@h:8080\'"}'),
    ('{"a":"C:\\\\x,\'{pw}@h:8080\'","b":1}', '{"a":"C:\\\\x,\'***@h:8080\'","b":1}'),
    # The opener and its closer behind the backslashes JSON text, or JSON text
    # inside a JSON string, escapes them with.
    ('{"a":"C:\\\\x,\\\\\'{pw}@h:8080\\\\\'"}', '{"a":"C:\\\\x,\\\\\'***@h:8080\\\\\'"}'),
    ('{"a":"u:{pw}@h:8080\\\\\\"}"}', '{"***@h:8080\\\\\\"}"}'),
    # A backslash in a password before a host with no port or path.
    ("x;u:p\\{pw}@h", "***@h"),
    ("u:p\\{pw}@h", "***@h"),
    ("u:{pw}\\q@h.example", "***@h.example"),
]


@pytest.mark.parametrize(("written", "masked"), _SHAPES)
def test_a_credential_in_each_structural_shape_is_masked(written, masked):
    secret = _token()
    text = written.replace("{pw}", secret)

    assert masked_text(text, by_value=False) == masked
    assert masked_text(text) == masked
    assert (
        masked_text(f"Error: cannot connect to {text} now", by_value=False)
        == f"Error: cannot connect to {masked} now"
    )
    assert secret not in masked_text(json.dumps({"detail": text}), by_value=False)
    assert any(secret in address for address in bare_addresses(text))


# Words each part of the reading decides on its own, with what is left: ``>``
# and ``|`` ending a path's value, the list separators' own reading kept beside
# every value separator's, and any character but a letter or digit after a port.
_PINNED = [
    ("C:\\x>admin:{pw}:@[::1]]#f", "C:\\x>***@[::1]]#f"),
    ("PS C:\\>:/{pw}\\x@[::1]:;x'", "PS C:\\>***@[::1]:;x'"),
    (".\\,a/|:a{pw}@h/v1", ".\\,a/|***@h/v1"),
    ("..\\a;{pw}|@h:8080@x;x", "..\\a;***@x;x"),
    # A quote behind a run of backslashes after a host with no port.
    ('u:{pw}@h\\\\"}', '***@h\\\\"}'),
    ('{"a":"u:{pw}@h\\\\\\"}"}', '{"***@h\\\\\\"}"}'),
    ("u:{pw}@h.example\\\\'", "***@h.example\\\\'"),
    *(
        (f"u:{{pw}}@h.example:8080{after}", f"***@h.example:8080{after}")
        for after in ("|jq", "=x", "&x", "+x", "!", "*", "^", "~", "`", "\\x", "é")
    ),
]


@pytest.mark.parametrize(("written", "masked"), _PINNED)
def test_each_part_of_the_reading_masks_its_own_words(written, masked):
    secret = _token()
    text = written.replace("{pw}", secret)

    assert masked_text(text, by_value=False) == masked
    assert secret not in masked_text(f"Error: {text}", by_value=False)


@pytest.mark.parametrize(("written", "masked"), _SHAPES)
def test_the_event_scrub_registers_the_credential_of_each_shape(written, masked):
    secret = _token()
    text = written.replace("{pw}", secret)
    held = configured_secret_values(ov.build_settings({"llm.openai.base_url": text}))

    assert any(secret in found for found in held)


# Ordinary text around the same characters: no credential stands in it.
_ORDINARY = [
    "C:\\Users\\bob@corp",
    "C:\\Users\\bob@corp,x",
    "C:\\Users\\bob@corp.com;D:\\y",
    "C:\\dir(1)\\bob@h:8080",
    "C:\\dir(1)\\bob@h:8080,x",
    "C:\\x)bob@corp",
    "C:\\x]bob@corp",
    "C:\\x=bob@corp",
    "C:\\a=b\\bob@corp",
    "[C:\\x]\\bob@corp",
    "--out=C:\\dir\\bob@h:8080,x",
    "%ProgramFiles(x86)%\\dir\\bob@h:8080,x",
    "\\\\srv\\share\\bob@corp,x",
    "file:C:\\Users\\bob@corp",
    "path:\\\\srv\\share\\bob@corp",
    "log:.\\x\\bob@corp",
    '{"path":"C:\\\\Users\\\\bob@corp","n":1}',
    "CORP\\Administrator@dc01",
    "logs\\app@corp,x",
    "ops@example.com,",
    "ops@example.com,bob@example.com",
    "(ops@example.com),x",
    "x=ops@example.com,y",
    "user@host,x",
    "a@b.c.d,e",
    "mailto:ops@example.com,x",
    "From:alice@evil.com;x",
    '{"to":"\\"bob\\"@corp.com"}',
    '{"to":"\\"bob\\"@corp.com","cc":"x"}',
    '{"a":"{\\"to\\":\\"bob@corp.com\\"}"}',
    "pkg@1.2.3,x",
    "npx -y @scope/pkg@latest,x",
    "git@github.com:org/repo.git,x",
    "image@sha256:0123abcd,x",
    "https://h.example,x",
    "https://h.example/v1,x",
    "v1.2.3,v2.0",
    "release 2.4.1 (build 77) ok",
    # The characters a port may be followed by, after no port or in a path.
    "bob@corp.com|jq",
    "ops@example.com=x",
    "ops@example.com&x",
    "mailto:ops@example.com^",
    "pkg@1.2.3+build",
    "git@github.com:org/repo.git!",
    "image@sha256:0123abcd~",
    "a@b:12x",
    "C:\\Users\\bob@h:8080|x",
    "C:\\dir\\bob@h:8080=x",
    "%APPDATA%\\dir\\bob@h:8080&x",
]


# A word with no password whose token alone stands before a port is masked, as
# it is with nothing after the port (``sent@12:00``), whatever follows it.
@pytest.mark.parametrize("text", ["msg=sent@12:00,ok=true", "user@host:22!", "user@host:22|x"])
def test_a_token_alone_before_a_port_is_masked_whatever_follows(text):
    assert masked_text(text, by_value=False) == "***@" + text.rpartition("@")[2]


@pytest.mark.parametrize("text", _ORDINARY)
def test_ordinary_text_around_the_same_characters_is_kept(text):
    assert masked_text(text, by_value=False) == text
    assert masked_text(f"opened {text} now", by_value=False) == f"opened {text} now"


def test_masking_the_structural_shapes_costs_time_linear_in_the_text():
    from tests.linear_cost import assert_scales

    def masking(text: str) -> None:
        masked_text(text, by_value=False)
        bare_addresses(text)

    # One long word for each new reading: separators and closers after the
    # host, dots and colons the host may not end in, a backslash run before
    # no quote, UNC and environment-variable starts left open, and the value
    # separators between a path and a password. A word most readings pass in
    # C is read ``reads`` times so the small run is measurable.
    for build, reads in (
        (lambda size: "u:p@h" + ",;)" * size, 6),
        (lambda size: "u:p@h" + ".:" * size + "!", 8),
        (lambda size: "u:p@" + "a." * size + "!", 60),
        (lambda size: "u:p@h" + "\\" * size + "x", 140),
        (lambda size: "x:" + "\\\\a" * size + "@h", 1),
        (lambda size: "x:" + "%a" * size + "@h", 85),
        (lambda size: "C:\\x" + "=)]" * size + "u:p@h:8080", 1),
        (lambda size: "C:\\x" + ")D:\\y" * size + ",u:p@h:8080,z", 1),
        (lambda size: "u:" + "\\\\" * size + "@h", 1),
        (lambda size: "u:p@h:8080" + "|!" * size, 48),
        (lambda size: "u:p@" + "a:1" * size + "!", 48),
    ):
        assert_scales(
            build, 20_000, lambda text, reads=reads: [masking(text) for _ in range(reads)]
        )


# A credential its written form alone marks, with what is left once it is masked.
_WRITTEN_FORMS = [
    ("password={pw}", "password=***"),
    ("db_password={pw};timeout=5", "db_password=***;timeout=5"),
    ("--api-key={pw} --limit=5", "--api-key=*** --limit=5"),
    ("GET /v1?api_key={pw}&page=2", "GET /v1?api_key=***&page=2"),
    ("proxy.example:1080:user:{pw}", "proxy.example:1080:***"),
    ("[2001:db8::1]:1080:user:{pw}", "[2001:db8::1]:1080:***"),
    ("socks5://proxy.example:1080:user:{pw}", "socks5://proxy.example:1080:***"),
    ("Bearer {pw}", "Bearer ***"),
    ("Authorization: Bearer {pw}", "Authorization: Bearer ***"),
    ("https://user:p/{pw}@h.example/v1", "https://***@h.example/v1"),
    ("https://user:p?{pw}@h.example/v1", "https://***@h.example/v1"),
    ("https://user:/{pw}#x@h.example:8080", "https://***@h.example:8080"),
    (
        "http://a.example:8080,https://user:p/{pw}@b.example",
        "http://a.example:8080,https://***@b.example",
    ),
]


@pytest.mark.parametrize(("written", "masked"), _WRITTEN_FORMS)
def test_a_credential_its_written_form_marks_is_masked_by_every_reader(written, masked):
    secret = _token()
    text = written.replace("{pw}", secret)

    assert masked_text(text, by_value=False) == masked
    assert ov.redact_url(text, by_value=False) == masked
    assert masked_text(masked, by_value=False) == masked, "masked twice is masked once"
    around = f"Error: {text} was refused"
    assert masked_text(around, by_value=False) == f"Error: {masked} was refused"
    assert ov.redact_url(around, by_value=False) == f"Error: {masked} was refused"
    assert secret not in masked_text(json.dumps({"detail": text}), by_value=False)


def test_a_password_may_be_a_number():
    number = "4" * 6
    assert masked_text(f"db_password={number} port=5432", by_value=False) == (
        "db_password=*** port=5432"
    )


def test_a_plain_word_is_a_bearer_s_value_only_where_a_header_holds_it():
    word = lowercase_body(12)
    assert masked_text(f"Bearer {word}", by_value=False) == "Bearer ***"
    header = json.dumps({"Authorization": f"Bearer {word}"})
    assert masked_text(header, by_value=False) == '{"Authorization": "Bearer ***"}'


@pytest.mark.parametrize(
    ("written", "masked"),
    [
        (
            "Can't open the file: password={pw} was refused by 10.0.0.5, see log 77",
            "Can't open the file: password=*** was refused by 10.0.0.5, see log 77",
        ),
        (
            "Couldn't log in with password='{pw}' on host",
            "Couldn't log in with password=*** on host",
        ),
        (
            "Can\u2019t open the file: password={pw} was refused, see log 77",
            "Can\u2019t open the file: password=*** was refused, see log 77",
        ),
        ("The users' file: password={pw} was refused", "The users' file: password=*** was refused"),
        ('a 5" disk: password={pw} was refused', 'a 5" disk: password=*** was refused'),
        ("an open 'quote: password={pw} was refused", "an open 'quote: password=*** was refused"),
        ("password={pw}'s owner isn't known", "password=*** owner isn't known"),
        ("password='{pw} was refused", "password=*** was refused"),
        ("it's set by 'password={pw} and more', twice", "it's set by 'password=***', twice"),
        ("set by 'password={pw}, isn't it' twice", "set by 'password=***' twice"),
    ],
)
def test_an_apostrophe_and_a_quote_that_never_closes_open_no_string(written, masked):
    secret = _token()
    text = written.replace("{pw}", secret)

    assert masked_text(text, by_value=False) == masked
    assert ov.redact_url(text, by_value=False) == masked


@pytest.mark.parametrize("secret", [_token(), "0x" + "8" * 9, "a/b-" + "7" * 5])
def test_an_address_with_a_user_and_a_password_is_masked_inside_a_sentence(secret):
    text = f"at 10:15:30 the proxy 10.0.0.5:1080:worker:{secret} refused it, see x.py:12:error:E7"
    masked = "at 10:15:30 the proxy 10.0.0.5:1080:*** refused it, see x.py:12:error:E7"
    assert masked_text(text, by_value=False) == masked
    assert ov.redact_url(text, by_value=False) == masked


def test_a_password_of_letters_alone_is_masked_where_the_address_is_the_whole_text():
    word = "".join(c for c in _token() if c.isalpha())
    assert masked_text(f"proxy.example:1080:user:{word}\n", by_value=False) == (
        "proxy.example:1080:***\n"
    )


@pytest.mark.parametrize(
    "before",
    [
        "10.0.0.5:1080:",
        "http/10.0.0.5:1080:",
        "localhost:1080:",
        "squid:3128:",
        "proxy.example.com:1080:",
        "proxy.example.com.:1080:",
        "proxy.dc1.corp:3128:",
        "proxy.internal:3128:",
        "socks5://squid:1080:",
        "//proxy.example.com:1080:",
        "refused\\n10.0.0.5:1080:",
        "refused\\nproxy.example.com:1080:",
        "refused\\u000a10.0.0.5:1080:",
        "dial.go:40:connect:10.0.0.5:1080:",
        "dial.go:40:connect:proxy.example.com:1080:",
        "dial.py:40:error:squid:1080:",
        "dial.go:40:connect:tcp,10.0.0.5:1080:",
    ],
)
def test_an_address_is_told_from_a_file_by_its_host(before):
    secret = _token()
    for around in ("{}", "the proxy {} refused it"):
        text = around.format(f"{before}worker:{secret}")
        masked = around.format(f"{before}***")
        assert masked_text(text, by_value=False) == masked
        assert ov.redact_url(text, by_value=False) == masked


def test_each_line_of_a_proxy_list_is_masked():
    secret = _token()
    lines = ["10.0.0.5:1080:one:{}", "proxy.example.com:1080:two:{}", "squid:3128:three:{}"]
    text = "\n".join(lines).format(secret, secret, secret)
    assert masked_text(text, by_value=False) == (
        "10.0.0.5:1080:***\nproxy.example.com:1080:***\nsquid:3128:***"
    )


@pytest.mark.parametrize(
    "name", ["public_key", "publicKey", "PublicKeyToken", "ssh_public_key", "NEXT_PUBLIC_KEY"]
)
def test_the_name_of_a_public_key_marks_no_credential(name):
    text = f"{name}={_token()}"
    assert masked_text(text, by_value=False) == text


@pytest.mark.parametrize(
    "name",
    [
        "public_password",
        "NEXT_PUBLIC_SECRET",
        "public_client_secret",
        "public_token",
        "public_api_key",
        "public_key_password",
        "publicKeySecret",
    ],
)
def test_public_elsewhere_in_a_name_lifts_no_mask(name):
    assert masked_text(f"{name}={_token()}", by_value=False) == f"{name}=***"


@pytest.mark.parametrize(
    "text",
    [
        "the server asks for a Bearer token, and none is set",
        "max_tokens=4096 timeout=30",
        "retry key=value and token=1, auth=basic",
        "2001:12:ab:cd:1:2:3:4 answered",
        "aa:12:bb:cc:dd:ee is its hardware address",
        "at 10:15:30 line 12:34: refused",
        "http://minio:9000/bucket/a@b",
        "https://h.example:8443/@scope/pkg",
        "http://[::1]:8080/a@b",
        "http://a.example:8080,http://b.example:8080/x",
        "tool.py:12:error:cannot open C:\\x.exe",
        "tool.py:12:error:0x80070005",
        "main.c:12:warning:unused",
        "x.c:7:warning:C4996",
        "x.c:7:Note:see x.h:9:info:I2001",
        "TCP 10.0.0.5:445:tcp:LISTENING",
        "TCP 10.0.0.5:49152:tcp:203.0.113.7:443",
        "2026-12-28T10:12:Error:foo",
        "2026-12-28T10:12:worker:0x80070005",
        "20261228T10:12:worker:7f",
        "10:12:worker:0x80070005",
        "localhost:5432:password:authentication failed",
        "docker://registry:tag/x@sha256:" + "0a" * 32,
        "Some.Library, Version=1.0.0.0, PublicKeyToken=" + "0a" * 8,
        "/src/app.js:3:SyntaxError:Unexpected_token",
        "rules/a.yar:12:syntax:unexpected_identifier, expected x",
        "src/main.go:40:undefined:foo_bar",
        "conf.yml:4:critical:key_missing",
        "main.c:12:static:int_x",
        "./tools/build.sh:3:unexpected:token_1 in tools\\build.sh:3:unexpected:token_1",
        "src/Makefile:12:missing:separator_x",
    ],
)
def test_words_and_addresses_without_a_credential_are_kept(text):
    assert masked_text(text, by_value=False) == text
    assert ov.redact_url(text, by_value=False) == text


@pytest.mark.parametrize(
    "unit",
    [
        "a:1:b:",
        "a.",
        "bearer ",
        "Bearer a",
        "password=",
        "a://",
        "u:p/@",
        "://u:p/",
        "1:1:",
        "=\"'",
        "'a ",
        "a'a",
        "password='a",
        " 'a'a password=",
        '\\"password="',
        "h:1:u:w ",
        "a.c:1:b:",
        "a.py:1:error:",
        "10:12:b:",
        "/a.sh:1:b:",
        "a.c:1:b:c ",
    ],
)
def test_the_written_forms_are_read_in_linear_time(unit):
    assert_scales_grown(
        lambda length: (unit * length)[:length], 4_000, masked_written_credentials, most=32_000
    )
