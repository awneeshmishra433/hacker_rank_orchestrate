import os
import sys

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from auditor.identity_resolver.resolver import IdentityResolver


def test_resolves_current_and_historical_email_chain_with_hashes_and_phones():
    identities = [
        {
            "user_id": "user_100",
            "name": "Morgan Lee",
            "email": "morgan.current@example.com",
            "phone": "+1 555 010 9999",
            "email_hash": "hash_current_100",
        }
    ]
    audit_logs = [
        {
            "audit_id": "aud_1",
            "user_id": "user_100",
            "field_name": "email",
            "old_value": "morgan.first@example.com",
            "new_value": "morgan.middle@example.com",
        },
        {
            "audit_id": "aud_2",
            "user_id": "user_100",
            "field_name": "email",
            "old_value": "morgan.middle@example.com",
            "new_value": "morgan.current@example.com",
        },
        {
            "audit_id": "aud_3",
            "user_id": "user_100",
            "field_name": "phone",
            "old_value": "+1 555 010 0001",
            "new_value": "+1 555 010 9999",
        },
        {
            "audit_id": "aud_4",
            "user_id": "user_100",
            "field_name": "email_hash",
            "old_value": "hash_old_100",
            "new_value": "hash_current_100",
        },
    ]

    resolver = IdentityResolver(identities, audit_logs)
    profile = resolver.resolve("MORGAN.FIRST@EXAMPLE.COM")

    assert profile.user_id == "user_100"
    assert profile.emails == {
        "morgan.first@example.com",
        "morgan.middle@example.com",
        "morgan.current@example.com",
    }
    assert profile.phones == {"+1 555 010 0001", "+1 555 010 9999"}
    assert profile.email_hashes == {"hash_old_100", "hash_current_100"}
    assert profile.names == {"Morgan Lee"}


def test_unknown_email_returns_profile_without_user_id():
    resolver = IdentityResolver([], [])
    profile = resolver.resolve("Nobody@Example.com")
    assert profile.user_id is None
    assert profile.emails == {"nobody@example.com"}
    assert profile.phones == set()
    assert profile.email_hashes == set()
