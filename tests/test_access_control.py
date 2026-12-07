from datetime import UTC, datetime, timedelta

import pytest

from resurgimus.errors import AccessDenied, FactNotFound, ValidationError
from resurgimus.policy import revalidate, validate_scope_id

NOW = datetime(2026, 6, 1, tzinfo=UTC)


# --- pure policy checks (no database needed) -----------------------------------


def _row(**over):
    row = {
        "scope_id": "personal",
        "consent_active": True,
        "forgotten": False,
        "consent_expires_at": None,
        "fact_expires_at": None,
        "ciphertext": "abc",
        "nonce": "def",
    }
    row.update(over)
    return row


def test_revalidate_accepts_valid_row():
    assert revalidate(_row(), "personal", NOW)


@pytest.mark.parametrize(
    "over",
    [
        {"scope_id": "work"},
        {"consent_active": False},
        {"consent_active": None},
        {"forgotten": True},
        {"forgotten": None},
        {"consent_expires_at": NOW},
        {"consent_expires_at": NOW - timedelta(seconds=1)},
        {"fact_expires_at": NOW},
        {"ciphertext": None},
        {"nonce": None},
    ],
)
def test_revalidate_fails_closed(over):
    assert not revalidate(_row(**over), "personal", NOW)


@pytest.mark.parametrize("bad", ["", "Personal", "a b", "../x", "x" * 65, "-x", None])
def test_scope_validation(bad):
    with pytest.raises(ValidationError):
        validate_scope_id(bad)


# --- consent enforcement against the real Relate engine ------------------------


def texts(result):
    return [m.text for m in result.memories]


def test_explicit_grant_required(service):
    fact = service.remember("secret", "topic-x")
    assert service.recall("personal").memories == ()
    service.grant("personal", fact)
    assert texts(service.recall("personal")) == ["secret"]


def test_cross_scope_denial(service):
    fact = service.remember("secret", "topic-x", scopes=["personal"])
    assert texts(service.recall("personal")) == ["secret"]
    assert service.recall("work").memories == ()
    assert not service.policy.check_access("work", fact)
    with pytest.raises(AccessDenied):
        service.recall_fact("work", fact)


def test_multiple_scopes_are_independent(service):
    a = service.remember("personal note", "t", scopes=["personal"])
    b = service.remember("work note", "t", scopes=["work"])
    shared = service.remember("shared note", "t", scopes=["personal", "work"])
    assert {m.fact_id for m in service.recall("personal").memories} == {a, shared}
    assert {m.fact_id for m in service.recall("work").memories} == {b, shared}
    service.revoke("work", shared)
    assert {m.fact_id for m in service.recall("work").memories} == {b}
    assert {m.fact_id for m in service.recall("personal").memories} == {a, shared}


def test_revocation(service):
    fact = service.remember("secret", "topic-x", scopes=["personal"])
    assert service.revoke("personal", fact).revoked == 1
    assert service.recall("personal").memories == ()
    # Key is kept: a new grant restores access.
    service.grant("personal", fact)
    assert texts(service.recall("personal")) == ["secret"]


def test_revoke_covers_duplicate_grants(service):
    fact = service.remember("secret", "t", scopes=["personal"])
    service.grant("personal", fact)
    assert service.revoke("personal", fact).revoked == 2
    assert not service.policy.check_access("personal", fact)


def test_expired_consent(service, clock):
    fact = service.remember("secret", "t")
    service.grant("personal", fact, expires_at=clock.now + timedelta(hours=1))
    assert service.policy.check_access("personal", fact)
    clock.advance(hours=1)
    assert not service.policy.check_access("personal", fact)
    assert service.recall("personal").memories == ()


def test_longest_lived_grant_wins(service, clock):
    fact = service.remember("secret", "t")
    service.grant("personal", fact, expires_at=clock.now + timedelta(minutes=5))
    service.grant("personal", fact, expires_at=clock.now + timedelta(hours=5))
    clock.advance(minutes=10)
    assert texts(service.recall("personal")) == ["secret"]


def test_fact_retention_expiry(service, clock):
    fact = service.remember(
        "secret", "t", scopes=["personal"], retain_until=clock.now + timedelta(days=1)
    )
    assert service.policy.check_access("personal", fact)
    clock.advance(days=2)
    assert not service.policy.check_access("personal", fact)


def test_default_grant_ttl(graph, keystore, clock):
    from resurgimus.memory import MemoryService

    svc = MemoryService(graph, keystore, clock=clock, default_grant_ttl=timedelta(minutes=30))
    fact = svc.remember("secret", "t", scopes=["personal"])
    assert svc.policy.check_access("personal", fact)
    clock.advance(minutes=31)
    assert not svc.policy.check_access("personal", fact)


def test_grant_validation(service, clock):
    fact = service.remember("secret", "t")
    with pytest.raises(ValidationError):
        service.grant("personal", fact, expires_at=clock.now - timedelta(seconds=1))
    with pytest.raises(ValidationError):
        service.grant("personal", fact, expires_at=datetime(2030, 1, 1))  # naive
    with pytest.raises(FactNotFound):
        service.grant("personal", "fact_0000000000000000")
    with pytest.raises(ValidationError):
        service.grant("personal", "not-a-fact-id")


def test_denial_is_indistinguishable(service):
    fact = service.remember("secret", "t", scopes=["personal"])
    with pytest.raises(AccessDenied) as unauthorized:
        service.recall_fact("work", fact)
    with pytest.raises(AccessDenied) as missing:
        service.recall_fact("work", "fact_0000000000000000")
    assert str(unauthorized.value) == str(missing.value)


def test_list_authorized_facts_only_returns_ciphertext_for_scope(service):
    service.remember("p", "t", scopes=["personal"])
    w = service.remember("w", "t", scopes=["work"])
    rows = service.policy.list_authorized_facts("work")
    assert [r["fact_id"] for r in rows] == [w]
    assert all(r["scope_id"] == "work" for r in rows)
