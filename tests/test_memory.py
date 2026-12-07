import re

import pytest

from resurgimus.agent import NO_MEMORY_ANSWER, MemoryAgent
from resurgimus.errors import StorageError, ValidationError
from resurgimus.memory import MAX_TEXT_CHARS

SECRET = "Synthetic: appointment Friday 09:30"
TOPIC = "Dentist Appointment"


def all_property_values(graph):
    rows = graph.execute("MATCH (n) RETURN properties(n) AS p")
    rows += graph.execute("MATCH ()-[r]->() RETURN properties(r) AS p")
    return [str(v) for r in rows for v in r["p"].values()]


def test_remember_returns_opaque_id(service):
    fact = service.remember(SECRET, TOPIC, scopes=["personal"])
    assert re.fullmatch(r"fact_[0-9a-f]{16}", fact)


def test_no_plaintext_text_or_topic_in_graph(service, graph):
    service.remember(SECRET, TOPIC, scopes=["personal"])
    values = " ".join(all_property_values(graph))
    assert "Friday" not in values
    assert "Dentist" not in values and "dentist" not in values


def test_graph_models_topic_session_and_consent(service, graph):
    fact = service.remember(SECRET, TOPIC, scopes=["personal"])
    row = graph.one(
        "MATCH (t:Topic)-[:CONTAINS]->(f:Fact {fact_id: $id})<-[:RECORDED]-(s:Session), "
        "(:AgentScope {scope_id: 'personal'})-[:HAS_GRANT]->(:Consent)-[:PERMITS]->(f) "
        "RETURN t.topic_id AS t, s.session_id AS s",
        {"id": fact},
    )
    assert row["t"].startswith("tpc_") and row["s"] == service.session_id


def test_recall_returns_structured_record(service):
    fact = service.remember(SECRET, TOPIC, scopes=["personal"])
    [record] = service.recall("personal").memories
    assert record.fact_id == fact
    assert record.text == SECRET and record.topic == TOPIC
    assert record.session_id == service.session_id
    assert record.created_at is not None and record.created_at.tzinfo is not None
    assert SECRET not in repr(record)  # plaintext hidden from repr/logs


def test_same_topic_maps_to_one_node(service, graph):
    service.remember("a", "Appointment")
    service.remember("b", "  appointment ")
    assert graph.label_counts()["Topic"] == 1


def test_topic_filter(service):
    service.remember("a", "appointment", scopes=["personal"])
    service.remember("b", "meeting", scopes=["personal"])
    assert [m.text for m in service.recall("personal", topic="Appointment").memories] == ["a"]


@pytest.mark.parametrize(
    "text,topic,scopes",
    [
        ("", "t", ()),
        ("   ", "t", ()),
        ("x" * (MAX_TEXT_CHARS + 1), "t", ()),
        ("x", "", ()),
        ("x", "t" * 65, ()),
        ("x", "bad\ntopic", ()),
        ("x", "t", ("Bad Scope",)),
    ],
)
def test_invalid_input_rejected(service, keystore, text, topic, scopes):
    before = set(keystore.directory.iterdir())
    with pytest.raises(ValidationError):
        service.remember(text, topic, scopes=scopes)
    assert set(keystore.directory.iterdir()) - before <= {keystore.directory / "index.key"}


def test_failed_graph_write_removes_key(service, keystore, graph):
    keystore.index_key()
    before = set(keystore.directory.iterdir())
    graph.close()
    with pytest.raises(Exception):  # noqa: B017 - any storage failure
        service.remember(SECRET, TOPIC)
    assert set(keystore.directory.iterdir()) == before


def test_tampered_ciphertext_is_withheld(service, graph):
    a = service.remember("first", "t", scopes=["personal"])
    b = service.remember("second", "t", scopes=["personal"])
    # Move b's ciphertext onto a: AAD binds it to b's ids, so it must not decrypt as a.
    row = graph.one(
        "MATCH (f:Fact {fact_id: $id}) RETURN f.ciphertext AS c, f.nonce AS n", {"id": b}
    )
    graph.execute(
        "MATCH (f:Fact {fact_id: $id}) SET f.ciphertext = $c, f.nonce = $n",
        {"id": a, "c": row["c"], "n": row["n"]},
    )
    result = service.recall("personal")
    assert [m.fact_id for m in result.memories] == [b]
    assert result.unavailable == 1


def test_missing_key_is_withheld_not_returned_raw(service, graph, keystore):
    fact = service.remember(SECRET, TOPIC, scopes=["personal"])
    key_id = graph.one("MATCH (f:Fact {fact_id: $id}) RETURN f.key_id AS k", {"id": fact})["k"]
    keystore.delete_key(key_id)
    result = service.recall("personal")
    assert result.memories == () and result.unavailable == 1


def test_malformed_query_raises_storage_error(graph):
    with pytest.raises(StorageError):
        graph.execute("MATC (n) RETURN n")
    with pytest.raises(StorageError):
        graph.execute("RETURN $missing AS x")


# --- restricted agent interface -------------------------------------------------


def test_agent_only_sees_its_scope(service):
    service.remember(SECRET, "appointment", scopes=["personal"])
    personal, work = MemoryAgent(service, "personal"), MemoryAgent(service, "work")
    assert [m.text for m in personal.recall()] == [SECRET]
    assert work.recall() == []
    assert "Friday" in personal.answer("When is my appointment?")
    assert work.answer("When is my appointment?") == NO_MEMORY_ANSWER


def test_agent_remember_grants_only_its_own_scope(service):
    work = MemoryAgent(service, "work")
    fact = work.remember("Synthetic: sprint review Thursday", "meeting")
    assert service.status(fact).active_scopes == ("work",)
    assert MemoryAgent(service, "personal").recall() == []


def test_agent_exposes_no_raw_access(service):
    agent = MemoryAgent(service, "personal")
    public = {name for name in dir(agent) if not name.startswith("_")}
    assert public == {"answer", "recall", "remember", "scope_id"}
    for forbidden in ("graph", "keys", "execute", "grant", "revoke", "forget", "service"):
        assert not hasattr(agent, forbidden)


def test_agent_custom_responder_only_gets_authorized_memories(service):
    service.remember("mine", "t", scopes=["personal"])
    service.remember("not mine", "t", scopes=["work"])
    seen = []
    agent = MemoryAgent(service, "personal", responder=lambda q, ms: seen.extend(ms) or "ok")
    assert agent.answer("anything") == "ok"
    assert [m.text for m in seen] == ["mine"]
