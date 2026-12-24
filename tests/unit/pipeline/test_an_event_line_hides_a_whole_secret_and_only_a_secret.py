"""An event's scrub takes a URL's whole password, leaves plain words, and reads a head."""

from __future__ import annotations

from typing import Any

import pytest

from malspark.pipeline import events
from tests.credential_shapes import password
from tests.linear_cost import assert_scales


@pytest.mark.parametrize("mark", [",", ")", "]", "'", ";", ",)]"])
def test_a_password_with_a_mark_in_it_is_hidden_whole(mark: str) -> None:
    head, tail = password(6), password(6, 1)
    said = events.scrub(f"fetched http://user:{head}{mark}{tail}@files.example.org/a.bin today")
    assert head not in said and tail not in said and "user" not in said
    assert "http://files.example.org/" in said


@pytest.mark.parametrize(
    ("before", "host"),
    [
        ("files.example.org,me", "files.example.org"),
        ("files.example.org,a,me", "files.example.org"),
        ("user,name:" + password(6), "post.example.org"),
        ("user:" + password(6) + ",me", "post.example.org"),
        ("user", "post.example.org"),
    ],
)
def test_a_comma_is_a_password_s_only_behind_a_colon(before: str, host: str) -> None:
    said = events.scrub(f"see http://{before}@post.example.org:8080 now")
    assert f"http://{host}" in said and password(6) not in said
    assert ("http://post.example.org" in said) is (host == "post.example.org")


@pytest.mark.parametrize("quote", ['"', "'"])
def test_a_url_beside_a_mail_address_keeps_its_host(quote: str) -> None:
    fields = {"url": "http://files.example.org", "mail": "me@post.example.org"}
    text = ",".join(f"{quote}{k}{quote}:{quote}{v}{quote}" for k, v in fields.items())
    assert "http://files.example.org/" in events.scrub("{" + text + "}")


@pytest.mark.parametrize(
    "text",
    ["the token was duplicated", "Visual Basic for Applications", "a token that is held"],
)
def test_the_small_words_of_a_sentence_are_kept(text: str) -> None:
    assert events.scrub(text) == text


@pytest.mark.parametrize("scheme", ["Basic", "Bearer", "token"])
def test_any_other_word_after_a_scheme_is_hidden(scheme: str) -> None:
    for secret in (password(4), password(8).capitalize(), "WAS"):
        assert secret not in events.scrub(f"sent {scheme} {secret} to it")


_LINE = "row {n} http://user@h{n}.example.org/p holds C:\\Users\\op\\f{n}.txt and more words\n"
_LONG = "".join(_LINE.format(n=n) for n in range(2_000))


@pytest.mark.parametrize(
    "text",
    [_LONG, "a " * 20_000, "x" * 20_000, "\n" * 20_000 + "end"],
    ids=["rows", "short words", "one word", "blank lines"],
)
def test_a_long_result_s_line_is_the_cut_of_its_whole_scrub(text: str) -> None:
    whole = events._cut_whole(events.scrub(text), events.RESULT_SUMMARY_CHARS)
    assert events.summarize_result(text) == whole


def test_a_long_result_is_read_by_its_head(monkeypatch: pytest.MonkeyPatch) -> None:
    read: list[int] = []
    scrub = events.scrub

    def _counted(text: Any) -> str:
        read.append(len(str(text)))
        return scrub(text)

    monkeypatch.setattr(events, "scrub", _counted)
    events.summarize_result(_LONG)
    assert read and max(read) <= events._HEAD_WINDOW


@pytest.mark.parametrize("piece", ["http://a,", "a'", "a,)", "a@", ":", "a:,", ":@"])
def test_a_url_s_user_part_is_read_in_linear_time(piece: str) -> None:
    assert_scales(
        lambda size: "http://" + piece * (size // len(piece)),
        300_000,
        lambda text: events._URL_RUN.sub(events._shorten_url, text),
    )
