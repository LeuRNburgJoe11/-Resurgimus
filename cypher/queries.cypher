// Resurgimus queries. Mirrors src/resurgimus/queries.py (checked by tests/test_cypher_sync.py).
// Every value is a $parameter; timestamps are timezone-aware UTC datetimes.
// Each block starts with '// name: <CONSTANT>' and ends with ';'.

// name: CREATE_FACT
MERGE (t:Topic {topic_id: $topic_id})
MERGE (s:Session {session_id: $session_id})
  ON CREATE SET s.started_at = $now
CREATE (f:Fact {fact_id: $fact_id, key_id: $key_id,
                ciphertext: $ciphertext, nonce: $nonce,
                created_at: $now, expires_at: $retain_until,
                forgotten: false})
CREATE (t)-[:CONTAINS]->(f)
CREATE (s)-[:RECORDED]->(f)
RETURN f.fact_id AS fact_id;

// name: CREATE_CONSENT
MATCH (f:Fact {fact_id: $fact_id})
WHERE f.forgotten = false
MERGE (s:AgentScope {scope_id: $scope_id})
CREATE (c:Consent {consent_id: $consent_id, active: true,
                   granted_at: $now, expires_at: $expires_at})
CREATE (s)-[:HAS_GRANT]->(c)
CREATE (c)-[:PERMITS]->(f)
RETURN c.consent_id AS consent_id;

// name: REVOKE_CONSENT
MATCH (s:AgentScope {scope_id: $scope_id})-[:HAS_GRANT]->(c:Consent)
      -[:PERMITS]->(f:Fact {fact_id: $fact_id})
WHERE c.active = true
SET c.active = false, c.revoked_at = $now
RETURN count(c) AS revoked;

// name: AUTHORIZED_FACTS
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
ORDER BY created_at, fact_id;

// name: FACT_STATE
MATCH (f:Fact {fact_id: $fact_id})
OPTIONAL MATCH (s:AgentScope)-[:HAS_GRANT]->(c:Consent {active: true})-[:PERMITS]->(f)
WHERE c.expires_at IS NULL OR c.expires_at > $now
RETURN f.fact_id AS fact_id, f.key_id AS key_id, f.forgotten AS forgotten,
       f.created_at AS created_at, f.forgotten_at AS forgotten_at,
       collect(DISTINCT s.scope_id) AS active_scopes;

// name: MARK_FORGOTTEN
MATCH (f:Fact {fact_id: $fact_id})
SET f.forgotten = true, f.forgotten_at = $now,
    f.ciphertext = null, f.nonce = null
RETURN f.key_id AS key_id;

// name: DEACTIVATE_FACT_CONSENTS
MATCH (c:Consent)-[:PERMITS]->(f:Fact {fact_id: $fact_id})
WHERE c.active = true
SET c.active = false, c.revoked_at = $now
RETURN count(c) AS deactivated;

// name: SCOPE_OVERVIEW
MATCH (s:AgentScope)
OPTIONAL MATCH (s)-[:HAS_GRANT]->(c:Consent)-[:PERMITS]->(f:Fact)
WHERE c.active = true AND f.forgotten = false
  AND (c.expires_at IS NULL OR c.expires_at > $now)
RETURN s.scope_id AS scope_id, count(DISTINCT f) AS authorized_facts
ORDER BY scope_id;

// name: TOPIC_OVERVIEW
MATCH (t:Topic)-[:CONTAINS]->(f:Fact)
RETURN t.topic_id AS topic_id, count(f) AS facts,
       sum(CASE WHEN f.forgotten THEN 1 ELSE 0 END) AS forgotten
ORDER BY topic_id;
