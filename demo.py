"""Resurgimus end-to-end demonstration (synthetic data only).

Run from the repository root:

    python demo.py                     # writes to data/demo/
    python demo.py --data-dir C:\\tmp\\x # any other directory

Each run starts from a fresh demo database and keystore in that directory.
The process exits non-zero if any scenario does not behave as expected.
"""

from __future__ import annotations

import argparse
import shutil
import sys
from pathlib import Path

from resurgimus.agent import MemoryAgent
from resurgimus.crypto import b64decode, build_aad, decrypt
from resurgimus.errors import AccessDenied, KeyNotFound
from resurgimus.graph import GraphStore
from resurgimus.keystore import KeyStore
from resurgimus.memory import MemoryService

APPOINTMENT = "Synthetic: dentist appointment on Friday at 9:30 AM"
STANDUP = "Synthetic: team standup moved to 10:00 on Mondays"

_results: list[bool] = []


def banner(title: str) -> None:
    print(f"\n=== {title} " + "=" * max(0, 66 - len(title)))


def check(label: str, expected: str, actual: str) -> None:
    ok = expected == actual
    _results.append(ok)
    print(f"  {label:<46} expected={expected:<8} actual={actual:<8} {'PASS' if ok else 'FAIL'}")


def outcome(agent: MemoryAgent, fact_id: str) -> str:
    return "ALLOWED" if any(m.fact_id == fact_id for m in agent.recall()) else "DENIED"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--data-dir", type=Path, default=Path("data") / "demo")
    args = parser.parse_args(argv)
    data_dir: Path = args.data_dir
    db_path, key_dir = data_dir / "demo.rl", data_dir / "keys"

    # Fresh start: remove only the demo's own database and keystore.
    if db_path.exists():
        db_path.unlink()
    shutil.rmtree(key_dir, ignore_errors=True)
    data_dir.mkdir(parents=True, exist_ok=True)
    keys = KeyStore(key_dir)

    print("Resurgimus demo: consent-scoped, encrypted, revocable agent memory on Relate")
    print(f"Relate database: {db_path}\nKeystore:        {key_dir}")

    with GraphStore(db_path) as graph:
        owner = MemoryService(graph, keys)  # trusted gateway (the user)
        personal = MemoryAgent(owner, "personal")
        work = MemoryAgent(owner, "work")

        appt = owner.remember(APPOINTMENT, "appointment", scopes=["personal"])
        standup = owner.remember(STANDUP, "meeting", scopes=["work", "personal"])
        print(f"\nStored 2 encrypted memories: appointment={appt}, standup={standup}")
        stored = graph.one("MATCH (f:Fact {fact_id: $id}) RETURN f.ciphertext AS c", {"id": appt})
        assert stored is not None
        print(f"  In Relate the appointment is ciphertext only: {stored['c'][:40]}...")

        banner("Scenario 1: authorized recall")
        print("  personal assistant asks: 'When is my appointment?'")
        print(f"  -> {personal.answer('When is my appointment?')}")
        check("personal recalls appointment", "ALLOWED", outcome(personal, appt))

        banner("Scenario 2: cross-scope isolation")
        print("  work assistant asks: 'When is my appointment?'")
        print(f"  -> {work.answer('When is my appointment?')}")
        check("work recalls appointment", "DENIED", outcome(work, appt))
        try:
            owner.recall_fact("work", appt)
            denied = "ALLOWED"
        except AccessDenied:
            denied = "DENIED"
        check("work recalls appointment by fact id", "DENIED", denied)

        banner("Scenario 3: consent grant and revocation")
        grant = owner.grant("work", appt)
        print(f"  user grants work -> {appt} (consent {grant.consent_id})")
        check("work recalls while consent active", "ALLOWED", outcome(work, appt))
        revoked = owner.revoke("work", appt)
        print(f"  user revokes work -> {appt} ({revoked.revoked} grant deactivated, key kept)")
        check("work recalls after revocation", "DENIED", outcome(work, appt))
        check("personal unaffected by work revocation", "ALLOWED", outcome(personal, appt))

        banner("Scenario 4: cryptographic forgetting")
        backup = graph.one(
            "MATCH (t:Topic)-[:CONTAINS]->(f:Fact {fact_id: $id})<-[:RECORDED]-(s:Session) "
            "RETURN f.key_id AS key_id, f.ciphertext AS ct, f.nonce AS nonce, "
            "t.topic_id AS topic_id, s.session_id AS session_id",
            {"id": appt},
        )
        assert backup is not None
        print("  (simulating an old backup: copied the appointment's ciphertext first)")
        result = owner.forget(appt)
        print(
            f"  user forgets {appt}: key destroyed={result.key_destroyed}, "
            f"consents deactivated={result.consents_deactivated}"
        )
        check("personal recalls forgotten memory", "DENIED", outcome(personal, appt))
        try:
            key = keys.get_key(backup["key_id"])
            aad = build_aad(appt, backup["key_id"], backup["topic_id"], backup["session_id"])
            decrypt(b64decode(backup["ct"]), b64decode(backup["nonce"]), key, aad)
            backup_state = "READABLE"
        except KeyNotFound:
            backup_state = "SEALED"
        check("decrypt backed-up ciphertext", "SEALED", backup_state)
        st = owner.status(appt)
        print(
            f"  graph keeps structure only: forgotten={st.forgotten} key_present={st.key_present}"
        )

    banner("Scenario 5: persistent connected context (restart)")
    print("  closed the database; reopening it in a new session ...")
    with GraphStore(db_path, create=False) as graph:
        owner = MemoryService(graph, KeyStore(key_dir))
        personal = MemoryAgent(owner, "personal")
        work = MemoryAgent(owner, "work")
        print(f"  work assistant asks: 'When is standup?' -> {work.answer('When is standup?')}")
        check("work recalls standup after restart", "ALLOWED", outcome(work, standup))
        check("personal recalls standup after restart", "ALLOWED", outcome(personal, standup))
        check("forgotten appointment after restart", "DENIED", outcome(personal, appt))
        overview = owner.overview()
        print(f"  nodes:         {overview['nodes']}")
        print(f"  relationships: {overview['relationships']}")

    passed = sum(_results)
    print(f"\n{passed}/{len(_results)} checks passed.")
    return 0 if passed == len(_results) else 1


if __name__ == "__main__":
    sys.exit(main())
