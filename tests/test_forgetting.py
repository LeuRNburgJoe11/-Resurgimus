import pytest

from resurgimus.crypto import b64decode, build_aad, decrypt
from resurgimus.errors import AccessDenied, FactForgotten, FactNotFound, KeyNotFound, KeystoreError


def fact_row(graph, fact_id):
    return graph.one(
        "MATCH (t:Topic)-[:CONTAINS]->(f:Fact {fact_id: $id})<-[:RECORDED]-(s:Session) "
        "RETURN f.key_id AS key_id, f.ciphertext AS ct, f.nonce AS nonce, f.forgotten AS forgotten, "
        "t.topic_id AS topic_id, s.session_id AS session_id",
        {"id": fact_id},
    )


def test_forget_destroys_key_and_blocks_recall(service, graph, keystore):
    fact = service.remember("secret", "t", scopes=["personal", "work"])
    before = fact_row(graph, fact)
    result = service.forget(fact)
    assert result.key_destroyed and not result.already_forgotten
    assert result.consents_deactivated == 2
    assert not keystore.key_exists(before["key_id"])
    assert service.recall("personal").memories == ()
    assert service.recall("work").memories == ()
    with pytest.raises(AccessDenied):
        service.recall_fact("personal", fact)


def test_backup_ciphertext_cannot_be_decrypted_after_forget(service, graph, keystore):
    fact = service.remember("secret", "t", scopes=["personal"])
    backup = fact_row(graph, fact)  # e.g. a copy of the .rl taken earlier
    service.forget(fact)
    with pytest.raises(KeyNotFound):
        key = keystore.get_key(backup["key_id"])
        decrypt(
            b64decode(backup["ct"]),
            b64decode(backup["nonce"]),
            key,
            build_aad(fact, backup["key_id"], backup["topic_id"], backup["session_id"]),
        )


def test_forget_keeps_only_structural_metadata(service, graph):
    fact = service.remember("secret", "t", scopes=["personal"])
    service.forget(fact)
    after = fact_row(graph, fact)
    assert after["forgotten"] is True
    assert after["ct"] is None and after["nonce"] is None
    assert after["topic_id"].startswith("tpc_")  # relationships survive
    st = service.status(fact)
    assert st.forgotten and not st.key_present and st.active_scopes == ()
    assert st.forgotten_at is not None


def test_cannot_grant_forgotten_fact(service):
    fact = service.remember("secret", "t")
    service.forget(fact)
    with pytest.raises(FactForgotten):
        service.grant("personal", fact)


def test_forget_is_idempotent(service):
    fact = service.remember("secret", "t", scopes=["personal"])
    service.forget(fact)
    again = service.forget(fact)
    assert again.already_forgotten and again.key_destroyed and again.consents_deactivated == 0


def test_forget_unknown_fact(service):
    with pytest.raises(FactNotFound):
        service.forget("fact_0000000000000000")


def test_forget_fails_closed_when_key_deletion_fails(service, keystore, monkeypatch):
    fact = service.remember("secret", "t", scopes=["personal"])

    def broken(_key_id):
        raise KeystoreError("disk error")

    monkeypatch.setattr(keystore, "delete_key", broken)
    result = service.forget(fact)
    assert not result.key_destroyed
    # Graph step already happened: the memory is unreachable despite the key surviving.
    assert service.recall("personal").memories == ()
    monkeypatch.undo()
    retry = service.forget(fact)
    assert retry.already_forgotten and retry.key_destroyed


def test_other_memories_unaffected(service):
    keep = service.remember("keep me", "t", scopes=["personal"])
    gone = service.remember("forget me", "t", scopes=["personal"])
    service.forget(gone)
    assert [m.fact_id for m in service.recall("personal").memories] == [keep]
