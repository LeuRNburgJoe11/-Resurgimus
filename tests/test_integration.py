"""End-to-end tests against the real Relate engine (no mocks)."""

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest
from conftest import requires_relate

from resurgimus.cli import main
from resurgimus.errors import DatabaseLocked, DatabaseNotFound, StorageError

pytestmark = [pytest.mark.integration, requires_relate]

ROOT = Path(__file__).resolve().parents[1]


def open_service(db_path, key_dir, clock=None):
    from resurgimus.graph import GraphStore
    from resurgimus.keystore import KeyStore
    from resurgimus.memory import MemoryService

    graph = GraphStore(db_path)
    return graph, MemoryService(graph, KeyStore(key_dir), clock=clock)


def test_persistence_across_reopen(tmp_path):
    db, keys = tmp_path / "p.rl", tmp_path / "keys"
    graph, svc = open_service(db, keys)
    kept = svc.remember("Synthetic: standup 10:00", "meeting", scopes=["work"])
    gone = svc.remember("Synthetic: appointment Fri", "appointment", scopes=["personal"])
    svc.forget(gone)
    first_session = svc.session_id
    graph.close()
    assert db.is_file()

    graph, svc = open_service(db, keys)
    try:
        assert svc.session_id != first_session
        [m] = svc.recall("work").memories
        assert (m.fact_id, m.text, m.session_id) == (
            kept,
            "Synthetic: standup 10:00",
            first_session,
        )
        assert svc.recall("personal").memories == ()
        assert svc.status(gone).forgotten
        # Topic lookup still works after reopening (index key persisted).
        assert [x.fact_id for x in svc.recall("work", topic="meeting").memories] == [kept]
        rels = graph.relationship_counts()
        assert rels["CONTAINS"] == 2 and rels["RECORDED"] == 2
    finally:
        graph.close()


def test_schema_constraints_survive_reopen(tmp_path):
    from resurgimus.graph import GraphStore

    db = tmp_path / "c.rl"
    with GraphStore(db) as g:
        g.execute("CREATE (:Fact {fact_id: 'fact_dup', key_id: 'k1', forgotten: false})")
    with GraphStore(db) as g:  # ensure_schema runs again: must be idempotent
        with pytest.raises(StorageError):
            g.execute("CREATE (:Fact {fact_id: 'fact_dup', key_id: 'k2', forgotten: false})")


def test_transaction_rolls_back(tmp_path):
    from resurgimus.graph import GraphStore

    with GraphStore(tmp_path / "t.rl") as g:
        with pytest.raises(RuntimeError):
            with g.transaction():
                g.execute("CREATE (:Topic {topic_id: 'tpc_rollback'})")
                raise RuntimeError("boom")
        assert g.label_counts().get("Topic", 0) == 0


def test_missing_database_not_created_when_disallowed(tmp_path):
    from resurgimus.graph import GraphStore

    with pytest.raises(DatabaseNotFound):
        GraphStore(tmp_path / "nope.rl", create=False)
    assert not (tmp_path / "nope.rl").exists()


def test_second_writer_is_refused(tmp_path):
    from resurgimus.graph import GraphStore

    with GraphStore(tmp_path / "l.rl"):
        with pytest.raises(DatabaseLocked):
            GraphStore(tmp_path / "l.rl")


# --- CLI ------------------------------------------------------------------------


def cli(capsys, tmp_path, *args):
    code = main(["--json", "--db", str(tmp_path / "cli.rl"), "--keys", str(tmp_path / "k"), *args])
    out, err = capsys.readouterr()
    return code, (json.loads(out) if out.strip() else None), err


def test_cli_end_to_end(capsys, tmp_path):
    code, _, err = cli(capsys, tmp_path, "recall", "--scope", "personal")
    assert code == 6 and "init" in err  # database missing -> clear storage error

    assert cli(capsys, tmp_path, "init")[0] == 0
    code, out, _ = cli(
        capsys,
        tmp_path,
        "remember",
        "--scope",
        "personal",
        "--topic",
        "appointment",
        "--text",
        "My appointment is Friday at 9:30 AM",
    )
    assert code == 0
    fact = out["fact_id"]

    code, out, _ = cli(capsys, tmp_path, "recall", "--scope", "personal")
    assert code == 0 and out["memories"][0]["text"] == "My appointment is Friday at 9:30 AM"

    code, out, _ = cli(capsys, tmp_path, "recall", "--scope", "work")
    assert code == 0 and out["memories"] == []

    code, out, err = cli(capsys, tmp_path, "recall", "--scope", "work", "--fact-id", fact)
    assert code == 3 and out["error"]["code"] == "access_denied" and "Friday" not in err

    assert cli(capsys, tmp_path, "grant", "--scope", "work", "--fact-id", fact)[0] == 0
    assert cli(capsys, tmp_path, "recall", "--scope", "work", "--fact-id", fact)[0] == 0
    code, out, _ = cli(capsys, tmp_path, "revoke", "--scope", "work", "--fact-id", fact)
    assert code == 0 and out["revoked"] == 1
    assert cli(capsys, tmp_path, "recall", "--scope", "work", "--fact-id", fact)[0] == 3

    code, out, _ = cli(capsys, tmp_path, "forget", "--fact-id", fact)
    assert code == 0 and out["key_destroyed"] is True
    assert cli(capsys, tmp_path, "recall", "--scope", "personal")[1]["memories"] == []
    assert cli(capsys, tmp_path, "grant", "--scope", "work", "--fact-id", fact)[0] == 5
    assert cli(capsys, tmp_path, "forget", "--fact-id", "fact_0000000000000000")[0] == 4
    assert cli(capsys, tmp_path, "grant", "--scope", "Bad Scope", "--fact-id", fact)[0] == 2

    code, out, _ = cli(capsys, tmp_path, "inspect")
    assert code == 0 and out["nodes"]["Fact"] == 1
    assert "Friday" not in json.dumps(out)


def test_cli_grant_expiry_and_ask(capsys, tmp_path):
    cli(capsys, tmp_path, "init")
    fact = cli(capsys, tmp_path, "remember", "--topic", "meeting", "--text", "Standup at 10")[1][
        "fact_id"
    ]
    code, out, _ = cli(
        capsys, tmp_path, "grant", "--scope", "work", "--fact-id", fact, "--expires-in", "3600"
    )
    assert code == 0 and out["expires_at"] is not None
    assert (
        cli(
            capsys,
            tmp_path,
            "grant",
            "--scope",
            "work",
            "--fact-id",
            fact,
            "--expires-at",
            "2020-01-01T00:00:00Z",
        )[0]
        == 2
    )
    code, out, _ = cli(capsys, tmp_path, "ask", "--scope", "work", "--question", "when is standup?")
    assert code == 0 and "Standup at 10" in out["answer"]


def test_python_dash_m_entry_point(tmp_path):
    env = {
        **os.environ,
        "RESURGIMUS_DB": str(tmp_path / "m.rl"),
        "RESURGIMUS_KEYS": str(tmp_path / "k"),
    }
    env["PYTHONPATH"] = str(ROOT / "src") + os.pathsep + env.get("PYTHONPATH", "")
    run = subprocess.run(  # noqa: S603 - fixed argv
        [sys.executable, "-m", "resurgimus", "init"], env=env, capture_output=True, text=True
    )
    assert run.returncode == 0, run.stderr
    assert (tmp_path / "m.rl").exists() and (tmp_path / "k" / "index.key").exists()


def test_demo_runs_and_all_scenarios_pass(tmp_path, capsys):
    sys.path.insert(0, str(ROOT))
    try:
        import demo
    finally:
        sys.path.remove(str(ROOT))
    assert demo.main(["--data-dir", str(tmp_path / "demo")]) == 0
    out = capsys.readouterr().out
    assert "FAIL" not in out and "checks passed" in out
