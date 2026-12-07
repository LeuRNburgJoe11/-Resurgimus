// Resurgimus schema for Relate (relate-db 1.5.0).
// Generated from src/resurgimus/queries.py; tests/test_cypher_sync.py keeps them in sync.
// Relate runs ONE statement per execute() call: run these one at a time.
// GraphStore.ensure_schema() applies them automatically (idempotent).
//
// Graph model (all identifiers are opaque; no plaintext memory or topic names):
//   (:Topic {topic_id})                 topic_id = 'tpc_' + HMAC-SHA256(index key, topic name)
//   (:Session {session_id, started_at})
//   (:Fact {fact_id, key_id, ciphertext, nonce, created_at, expires_at,
//           forgotten, forgotten_at})   ciphertext = AES-256-GCM, base64
//   (:AgentScope {scope_id})
//   (:Consent {consent_id, active, granted_at, expires_at, revoked_at})
//
//   (:Topic)-[:CONTAINS]->(:Fact)
//   (:Session)-[:RECORDED]->(:Fact)
//   (:AgentScope)-[:HAS_GRANT]->(:Consent)-[:PERMITS]->(:Fact)

CREATE CONSTRAINT fact_id_unique IF NOT EXISTS FOR (f:Fact) REQUIRE f.fact_id IS UNIQUE;
CREATE CONSTRAINT fact_key_unique IF NOT EXISTS FOR (f:Fact) REQUIRE f.key_id IS UNIQUE;
CREATE CONSTRAINT topic_id_unique IF NOT EXISTS FOR (t:Topic) REQUIRE t.topic_id IS UNIQUE;
CREATE CONSTRAINT session_id_unique IF NOT EXISTS FOR (s:Session) REQUIRE s.session_id IS UNIQUE;
CREATE CONSTRAINT scope_id_unique IF NOT EXISTS FOR (s:AgentScope) REQUIRE s.scope_id IS UNIQUE;
CREATE CONSTRAINT consent_id_unique IF NOT EXISTS FOR (c:Consent) REQUIRE c.consent_id IS UNIQUE;
