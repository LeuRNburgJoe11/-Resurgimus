"""The .cypher files are documentation; make sure they match what the code runs."""

import re
from pathlib import Path

from resurgimus.config import Settings
from resurgimus.queries import NAMED_QUERIES, SCHEMA_STATEMENTS

CYPHER = Path(__file__).resolve().parents[1] / "cypher"


def norm(text: str) -> str:
    return " ".join(text.split()).rstrip(";").strip()


def test_queries_file_matches_code():
    blocks = re.findall(r"// name: (\w+)\n(.*?);\n", (CYPHER / "queries.cypher").read_text(), re.S)
    in_file = {name: norm(body) for name, body in blocks}
    assert in_file == {name: norm(q) for name, q in NAMED_QUERIES.items()}


def test_schema_file_matches_code():
    lines = [
        ln for ln in (CYPHER / "schema.cypher").read_text().splitlines() if ln.startswith("CREATE")
    ]
    assert [norm(ln) for ln in lines] == [norm(s) for s in SCHEMA_STATEMENTS]


def test_queries_are_parameterized():
    for name, query in NAMED_QUERIES.items():
        # No string literals at all: every value arrives as a $parameter.
        assert "'" not in query and '"' not in query, name
        assert "$" in query or name.endswith("OVERVIEW"), name


def test_config_from_env(tmp_path):
    s = Settings.from_env(
        {
            "RESURGIMUS_DB": str(tmp_path / "x.rl"),
            "RESURGIMUS_KEYS": str(tmp_path / "k"),
            "RESURGIMUS_GRANT_TTL": "60",
            "RESURGIMUS_LOG_LEVEL": "nonsense",
        }
    )
    assert s.db_path == tmp_path / "x.rl" and s.keystore_dir == tmp_path / "k"
    assert s.default_grant_ttl is not None and s.default_grant_ttl.total_seconds() == 60
    assert s.log_level == "WARNING"
    assert Settings.from_env({}).default_grant_ttl is None
