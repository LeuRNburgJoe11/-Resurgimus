"""Every Cypher statement the application runs, in one place.

All statements are fixed strings with ``$parameters``: no user input is ever
interpolated into Cypher. ``cypher/schema.cypher`` and
``cypher/queries.cypher`` mirror these constants for review and for running
by hand; ``tests/test_cypher_sync.py`` fails if the two drift apart.

Timestamps are timezone-aware UTC ``datetime`` values bound as parameters
(Relate stores them as DATETIME and compares them natively).
"""

from __future__ import annotations

SCHEMA_STATEMENTS: tuple[str, ...] = (
    "CREATE CONSTRAINT fact_id_unique IF NOT EXISTS FOR (f:Fact) REQUIRE f.fact_id IS UNIQUE",
    "CREATE CONSTRAINT fact_key_unique IF NOT EXISTS FOR (f:Fact) REQUIRE f.key_id IS UNIQUE",
    "CREATE CONSTRAINT topic_id_unique IF NOT EXISTS FOR (t:Topic) REQUIRE t.topic_id IS UNIQUE",
    "CREATE CONSTRAINT session_id_unique IF NOT EXISTS FOR (s:Session) REQUIRE s.session_id IS UNIQUE",
    "CREATE CONSTRAINT scope_id_unique IF NOT EXISTS FOR (s:AgentScope) REQUIRE s.scope_id IS UNIQUE",
    "CREATE CONSTRAINT consent_id_unique IF NOT EXISTS FOR (c:Consent) REQUIRE c.consent_id IS UNIQUE",
)

# 1 + 2. Create an encrypted fact and link it to its topic and session.
CREATE_FACT = """
MERGE (t:Topic {topic_id: $topic_id})
MERGE (s:Session {session_id: $session_id})
  ON CREATE SET s.started_at = $now
CREATE (f:Fact {fact_id: $fact_id, key_id: $key_id,
                ciphertext: $ciphertext, nonce: $nonce,
                created_at: $now, expires_at: $retain_until,
                forgotten: false})
CREATE (t)-[:CONTAINS]->(f)
CREATE (s)-[:RECORDED]->(f)
RETURN f.fact_id AS fact_id
"""

# 3. Create a consent grant. Refuses forgotten facts (no row returned).
CREATE_CONSENT = """
MATCH (f:Fact {fact_id: $fact_id})
WHERE f.forgotten = false
MERGE (s:AgentScope {scope_id: $scope_id})
CREATE (c:Consent {consent_id: $consent_id, active: true,
                   granted_at: $now, expires_at: $expires_at})
CREATE (s)-[:HAS_GRANT]->(c)
CREATE (c)-[:PERMITS]->(f)
RETURN c.consent_id AS consent_id
"""

# 4. Revoke every active grant a scope holds on a fact (keys are untouched).
REVOKE_CONSENT = """
MATCH (s:AgentScope {scope_id: $scope_id})-[:HAS_GRANT]->(c:Consent)
      -[:PERMITS]->(f:Fact {fact_id: $fact_id})
WHERE c.active = true
SET c.active = false, c.revoked_at = $now
RETURN count(c) AS revoked
"""

# 5 + 6. The authorization gate: only facts reachable through an active,
# unexpired consent of this scope, and not forgotten or past retention.
# Optional filters: $fact_id and $topic_id (pass null to disable).
AUTHORIZED_FACTS = """
MATCH (s:AgentScope {scope_id: $scope_id})-[:HAS_GRANT]->(c:Consent)
      -[:PERMITS]->(f:Fact)
WHERE c.active = true
  AND f.forgotten = false
  AND (c.expires_at IS NULL OR c.expires_at > $now)
  AND (f.expires_at IS NULL OR f.expires_at > $now)
  AND ($fact_id IS NULL OR f.fact_id = $fact_id)
MATCH (t:Topic)-[:CONTAINS]->(f)
WHERE ($topic_id IS NULL OR t.topic_id = $topic_id)
MATCH (ses:Session)-[:RECORDED]->(f)
RETURN f.fact_id AS fact_id, f.key_id AS key_id,
       f.ciphertext AS ciphertext, f.nonce AS nonce,
       f.created_at AS created_at, f.forgotten AS forgotten,
       f.expires_at AS fact_expires_at,
       t.topic_id AS topic_id, ses.session_id AS session_id,
       s.scope_id AS scope_id, c.consent_id AS consent_id,
       c.active AS consent_active, c.expires_at AS consent_expires_at
ORDER BY created_at, fact_id
"""

# Owner view of a single fact: state plus scopes with currently valid grants.
FACT_STATE = """
MATCH (f:Fact {fact_id: $fact_id})
OPTIONAL MATCH (s:AgentScope)-[:HAS_GRANT]->(c:Consent {active: true})-[:PERMITS]->(f)
WHERE c.expires_at IS NULL OR c.expires_at > $now
RETURN f.fact_id AS fact_id, f.key_id AS key_id, f.forgotten AS forgotten,
       f.created_at AS created_at, f.forgotten_at AS forgotten_at,
       collect(DISTINCT s.scope_id) AS active_scopes
"""

# 7. Mark a fact forgotten and drop its ciphertext from the live graph.
# The opaque key_id is kept so key destruction can be retried idempotently.
MARK_FORGOTTEN = """
MATCH (f:Fact {fact_id: $fact_id})
SET f.forgotten = true, f.forgotten_at = $now,
    f.ciphertext = null, f.nonce = null
RETURN f.key_id AS key_id
"""

DEACTIVATE_FACT_CONSENTS = """
MATCH (c:Consent)-[:PERMITS]->(f:Fact {fact_id: $fact_id})
WHERE c.active = true
SET c.active = false, c.revoked_at = $now
RETURN count(c) AS deactivated
"""

# 8. Non-sensitive inspection of the graph structure.
SCOPE_OVERVIEW = """
MATCH (s:AgentScope)
OPTIONAL MATCH (s)-[:HAS_GRANT]->(c:Consent)-[:PERMITS]->(f:Fact)
WHERE c.active = true AND f.forgotten = false
  AND (c.expires_at IS NULL OR c.expires_at > $now)
RETURN s.scope_id AS scope_id, count(DISTINCT f) AS authorized_facts
ORDER BY scope_id
"""

TOPIC_OVERVIEW = """
MATCH (t:Topic)-[:CONTAINS]->(f:Fact)
RETURN t.topic_id AS topic_id, count(f) AS facts,
       sum(CASE WHEN f.forgotten THEN 1 ELSE 0 END) AS forgotten
ORDER BY topic_id
"""

# Name -> statement, used by the sync test and documentation.
NAMED_QUERIES: dict[str, str] = {
    "CREATE_FACT": CREATE_FACT,
    "CREATE_CONSENT": CREATE_CONSENT,
    "REVOKE_CONSENT": REVOKE_CONSENT,
    "AUTHORIZED_FACTS": AUTHORIZED_FACTS,
    "FACT_STATE": FACT_STATE,
    "MARK_FORGOTTEN": MARK_FORGOTTEN,
    "DEACTIVATE_FACT_CONSENTS": DEACTIVATE_FACT_CONSENTS,
    "SCOPE_OVERVIEW": SCOPE_OVERVIEW,
    "TOPIC_OVERVIEW": TOPIC_OVERVIEW,
}
