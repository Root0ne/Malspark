"""An argument that takes something about an indicator is never bound to the indicator.

A role is read of an argument only where it can take the value itself: not of
one whose name ends in a property (``hash_type``) or leads with an amount, and
still of one where such a word only qualifies the value (``email_domain``).
"""

from __future__ import annotations

from typing import Any

import pytest

from malspark.core.declaration_proposals import _read_arguments
from malspark.core.derived_declarations import _roles

TEXT = {"type": "string"}


def _schema(*required: str, **props: Any) -> dict[str, Any]:
    return {"type": "object", "properties": props, "required": list(required)}


def _proposed(schema: dict[str, Any]) -> dict[str, str]:
    return {role: held.value for role, held in _read_arguments(schema).roles.items()}


@pytest.mark.parametrize("read", [lambda s: _roles(s)[0], _proposed])
@pytest.mark.parametrize(
    ("schema", "roles"),
    [
        (_schema("hash_type", "file_hash", hash_type=TEXT, file_hash=TEXT), {"hash": "file_hash"}),
        (_schema("hashAlgorithm", hashAlgorithm=TEXT), {}),
        (_schema("hash", hash={"type": "string", "enum": ["md5", "sha256"]}), {}),
        (_schema("sha256", sha256={"type": ["boolean", "null"]}), {}),
        (
            _schema("domain_age_days", "domain", domain_age_days={"type": "integer"}, domain=TEXT),
            {"domain": "domain"},
        ),
        (_schema("ip_count", "max_url_depth", ip_count=TEXT, max_url_depth=TEXT), {}),
        (_schema("email_address", email_address=TEXT), {}),
        (_schema("include_hash", "num_domain", include_hash=TEXT, num_domain=TEXT), {}),
        (_schema("email_domain", email_domain=TEXT), {"domain": "email_domain"}),
        (_schema("mail_domain", mail_domain=TEXT), {"domain": "mail_domain"}),
        (_schema("domain_or_email", domain_or_email=TEXT), {"domain": "domain_or_email"}),
        (_schema("file_version_hash", file_version_hash=TEXT), {"hash": "file_version_hash"}),
        (_schema("sha256", sha256=TEXT), {"hash": "sha256"}),
        (_schema("ip_address", ip_address=TEXT), {"ip": "ip_address"}),
    ],
)
def test_a_role_goes_to_the_argument_that_takes_the_value(
    read: Any, schema: dict[str, Any], roles: dict[str, str]
) -> None:
    assert read(schema) == roles


def test_the_role_s_own_word_comes_before_a_longer_name() -> None:
    assert _roles(_schema(parent_hash=TEXT, hash=TEXT))[0] == {"hash": "hash"}
    # A required one still comes first: a call without it is refused.
    assert _roles(_schema("parent_hash", parent_hash=TEXT, hash=TEXT))[0] == {"hash": "parent_hash"}


def test_a_number_may_still_be_a_place_in_the_file() -> None:
    assert _proposed(_schema("address", address={"type": "integer"})) == {"address": "address"}


def test_a_mail_address_is_no_place_in_the_file() -> None:
    said = {"type": "string", "description": "The address to look up"}
    assert _proposed(_schema("email", email=said)) == {}
