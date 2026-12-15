from __future__ import annotations

from passenger.preflight import (
    alias_variants,
    canonical_email,
    is_disposable,
    is_role_account,
    normalize_email,
    provider_for_domain,
    provider_from_mx,
    typo_suggestion,
    validate_syntax,
)


def test_validate_syntax_accepts_normal_addresses():
    assert validate_syntax("user@example.com")[0]
    assert validate_syntax("first.last+tag@sub.example.co.uk")[0]


def test_validate_syntax_rejects_bad_addresses():
    for bad in ["", "plain", "a@b", "a@@b.com", ".a@b.com", "a..b@c.com", "a@-bad.com", "a@b..com", "a@b.c"]:
        ok, err = validate_syntax(bad)
        assert not ok, bad
        assert err


def test_normalize_email():
    assert normalize_email("  <User@Example.com> ") == "User@Example.com"


def test_gmail_canonical_alias_strips_dots_and_plus():
    assert canonical_email("John.Doe+news@googlemail.com") == "johndoe@gmail.com"
    assert canonical_email("a.b.c@GMAIL.com") == "abc@gmail.com"


def test_outlook_plus_alias_only_strips_tag():
    assert canonical_email("john.doe+tag@outlook.com") == "john.doe@outlook.com"
    assert alias_variants("john.doe+tag@outlook.com") == [
        "john.doe+tag@outlook.com",
        "john.doe@outlook.com",
    ]


def test_custom_domain_kept_verbatim():
    assert canonical_email("John.Doe+tag@company.com") == "john.doe+tag@company.com"
    assert alias_variants("john@company.com") == ["john@company.com"]


def test_disposable_detection():
    assert is_disposable("mailinator.com")
    assert is_disposable("sub.mailinator.com")
    assert not is_disposable("gmail.com")
    assert not is_disposable("proton.me")


def test_role_account_detection():
    assert is_role_account("admin")
    assert is_role_account("support+urgent")
    assert not is_role_account("jane.doe")


def test_provider_detection_helpers():
    assert provider_for_domain("gmail.com") == "Google Gmail"
    assert provider_from_mx("aspmx.l.google.com") == "Google Workspace"
    assert provider_from_mx("example-com.mail.protection.outlook.com") == "Microsoft 365"
    assert typo_suggestion("gmial.com") == "gmail.com"
