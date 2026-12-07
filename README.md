# Resurgimus

**AI memory you can revoke:** a local-first memory graph for AI agents, built on Relate. Every memory is encrypted with its own key. A graph of consent decides which agent scope may read it, and deleting the key erases it cryptographically.

## Use case

Assistants are more useful when they remember context across sessions. A user's *personal* assistant and *work* assistant should not share one memory pool, though. A work agent has no business reading a medical appointment the personal agent learned about. Today, memory layers are usually either shared or siloed, and "delete" rarely means the data is truly gone.

Resurgimus keeps memory **connected but scoped**:

- Facts are linked to the **topic** they belong to and the **session** that recorded them, so context survives restarts.
- Each **agent scope** reaches a fact only through an explicit **consent** node, which can expire or be revoked.
- **Forgetting** destroys the fact's encryption key. Ciphertext that still exists anywhere (the live graph, an old copy of the `.rl` file) can then no longer be decrypted through the application.

These are relationship questions ("which facts can *this* scope reach through an *active, unexpired* consent?"), so they map naturally onto a graph traversal:

```text
(:Topic)-[:CONTAINS]->(:Fact)<-[:RECORDED]-(:Session)
(:AgentScope)-[:HAS_GRANT]->(:Consent {active, expires_at})-[:PERMITS]->(:Fact)
```

## How it uses Relate

- **Mode:** single file. One persistent `data/resurgimus.rl` store, opened in-process with `relate.connect(path)` (relate-db 1.5.0).
- **Why this mode:** it is fully local and portable: no server, no cloud, no Docker. Each CLI invocation reopens the same file, so memories and their relationships persist between runs. Relate's single-writer lock also gives the prototype a simple concurrency rule.
- **What the graph models:**
  - `Fact`: AES-256-GCM ciphertext and nonce, an opaque `key_id`, `created_at`, an optional retention `expires_at`, `forgotten` and `forgotten_at`.
  - `Topic`: an opaque `topic_id`, an HMAC-SHA256 of the topic name under a local key, so topic names such as "oncology" never appear in the graph.
  - `Session`: which run recorded the fact.
  - `AgentScope`: an authorization context such as `personal` or `work`.
  - `Consent`: `active`, `granted_at`, `expires_at` and `revoked_at`.
- **Relate features used (all verified):**
  - parameterized Cypher (`$params`) with every value bound, never interpolated
  - `MERGE`
  - `CREATE CONSTRAINT … IF NOT EXISTS … IS UNIQUE` on all six id properties
  - native `DATETIME` parameters and comparisons
  - explicit transactions (`autocommit = False`, `commit`/`rollback`)
  - `OPTIONAL MATCH` and `collect`
  - DB-API exception mapping

All Cypher lives in [`src/resurgimus/queries.py`](src/resurgimus/queries.py). It is mirrored for review in [`cypher/schema.cypher`](cypher/schema.cypher) and [`cypher/queries.cypher`](cypher/queries.cypher), and a test keeps the copies identical. The authorization gate is this query:

```cypher
MATCH (s:AgentScope {scope_id: $scope_id})-[:HAS_GRANT]->(c:Consent)-[:PERMITS]->(f:Fact)
WHERE c.active = true
  AND f.forgotten = false
  AND (c.expires_at IS NULL OR c.expires_at > $now)
  AND (f.expires_at IS NULL OR f.expires_at > $now)
  AND ($fact_id IS NULL OR f.fact_id = $fact_id)
MATCH (t:Topic)-[:CONTAINS]->(f)
WHERE ($topic_id IS NULL OR t.topic_id = $topic_id)
MATCH (ses:Session)-[:RECORDED]->(f)
RETURN f.fact_id AS fact_id, f.key_id AS key_id, f.ciphertext AS ciphertext, ...
```

Relate returns ciphertext only for facts on a valid consent path. Python never loads all facts and filters them afterwards. Python also re-checks every returned row before it decrypts.

## Setup and run

**Prerequisites:**
- Python 3.11 or newer.
- A platform with a `relate-db` wheel (Windows x64, macOS and Linux are published).
- No API keys or network services are needed at runtime.

Run all commands from the repository root (the folder containing `pyproject.toml`).

**Windows PowerShell** (no venv activation needed, which avoids execution-policy problems):

```powershell
py -3.11 -m venv .venv            # or any Python >= 3.11
.\.venv\Scripts\python.exe -m pip install -e ".[dev]"
.\.venv\Scripts\python.exe demo.py
.\.venv\Scripts\python.exe -m pytest -v
```

**macOS / Linux:**

```bash
python3 -m venv .venv
.venv/bin/python -m pip install -e '.[dev]'
.venv/bin/python demo.py
.venv/bin/python -m pytest -v
```

> **Windows Smart App Control / WDAC:** the `relate-db` wheel ships an unsigned native extension (`relate/_native.pyd`). If Smart App Control is **On**, Windows blocks it: `ImportError: DLL load failed while importing _native: An Application Control policy has blocked this file`. In that case:
> - The CLI exits with code 6 and an explanation.
> - The tests that need Relate are reported as **skipped** with that reason; they are not reported as passed.
> - The crypto, keystore and policy unit tests still run.
>
> To run the full suite on such a machine without changing OS security settings, use WSL or a Linux container. For example, with Docker (used here for verification only; Resurgimus does not need Docker):
>
> ```powershell
> docker run --rm -v "${PWD}:/src:ro" python:3.13-slim sh -c "cp -r /src /app && cd /app && rm -rf .venv && pip install -q -e '.[dev]' && python -m pytest -v && python demo.py"
> ```

### CLI commands

Each command works the same as `python -m resurgimus …` or the `resurgimus` entry point. On Windows without activation, use `.\.venv\Scripts\python.exe -m resurgimus …`.

```powershell
python -m resurgimus init
python -m resurgimus remember --scope personal --topic appointment --text "My appointment is Friday at 9:30 AM"
python -m resurgimus recall --scope personal                 # ALLOWED
python -m resurgimus recall --scope work                     # nothing authorized
python -m resurgimus recall --scope work --fact-id FACT_ID   # DENIED, exit code 3
python -m resurgimus grant  --scope work --fact-id FACT_ID [--expires-in 3600 | --expires-at 2026-12-31T23:59:00Z]
python -m resurgimus revoke --scope work --fact-id FACT_ID   # key kept; can be re-granted
python -m resurgimus forget --fact-id FACT_ID                # key destroyed; irreversible
python -m resurgimus status --fact-id FACT_ID                # owner view, no plaintext
python -m resurgimus inspect                                 # node/relationship counts, no plaintext
python -m resurgimus ask --scope personal --question "When is my appointment?"
```

- `remember` grants **only** the `--scope` values you list. With none, no agent can read the fact until you run `grant`.
- `--stdin` reads the memory text from standard input, which keeps it out of shell history. For example, in PowerShell: `"text" | python -m resurgimus remember --stdin --topic t --scope personal`.
- Global options `--db`, `--keys` and `--json` work before or after the command.

**Exit codes:**

| Code | Meaning |
|---|---|
| 0 | ok |
| 2 | invalid input |
| 3 | access denied |
| 4 | fact not found |
| 5 | fact forgotten |
| 6 | storage error, including a missing database or another writer holding the lock |
| 7 | keystore error |
| 9 | forget incomplete: the fact is already unreachable, but its key file could not be deleted. Re-run `forget`. |

Scopes acting as agents get one uniform **DENIED** whether a fact does not exist, was never granted, was revoked, expired or was forgotten, so they learn nothing about memories they cannot read. Owner commands (`grant`, `forget`, `status`) do distinguish **not found** (4) from **forgotten** (5).

## Where the data lives

| What | Default path | Override |
|---|---|---|
| Relate graph (ciphertext, opaque ids, consent, relationships) | `data/resurgimus.rl` | `--db` or `RESURGIMUS_DB` |
| Encryption keys (one `<key_id>.key` per fact, plus `index.key` for topic HMACs) | `data/.keys/` | `--keys` or `RESURGIMUS_KEYS` |
| Demo database and keys (recreated on every `demo.py` run) | `data/demo/` | `demo.py --data-dir` |

Paths are relative to the current directory.

**Other settings:**
- `RESURGIMUS_GRANT_TTL` sets the default consent lifetime in seconds (`0` means no expiry).
- `RESURGIMUS_LOG_LEVEL` sets the logging level.

The database and the keystore must **both** persist for recall to work. Everything under `data/` except `.gitkeep` is git-ignored, and the keystore writes its own `.gitignore` (`*`). Never commit either one.

## Architecture

| Module | Responsibility |
|---|---|
| `graph.py` | Relate lifecycle: open or create, schema constraints, parameterized `execute` returning `list[dict]`, transactions, and error mapping (`DatabaseNotFound`, `DatabaseLocked`, `StorageError`) |
| `crypto.py` | AES-256-GCM from `cryptography`, with a fresh 96-bit nonce per encryption. The associated data binds `fact_id`, `key_id`, `topic_id` and `session_id`, so ciphertext moved to another fact fails authentication. |
| `keystore.py` | Per-fact 256-bit keys stored outside the `.rl` file. Atomic exclusive writes, `0700`/`0600` permissions on POSIX, strict `key_id` validation (blocks path traversal), and a best-effort overwrite before unlink. |
| `policy.py` | Fail-closed consent engine: `grant_access`, `revoke_access`, `check_access`, `list_authorized_facts`, and a Python `revalidate()` run before decryption. Uses UTC-aware timestamps. |
| `memory.py` | Trusted gateway: `remember`, `recall`, `recall_fact`, `grant`, `revoke`, `forget`, `status`, `overview` |
| `agent.py` | `MemoryAgent`, the restricted interface bound to one scope. It offers only `remember` (granted to its own scope), `recall` and `answer`; there is no Cypher, keystore, grant, revoke or forget. `answer` is a deterministic local keyword matcher, and an optional `responder` hook can wrap an LLM later. |
| `models.py`, `errors.py`, `config.py`, `cli.py` | Typed dataclasses (plaintext hidden from `repr`), structured exceptions with codes, settings, and the argparse CLI |

**Order of operations**

There is no transaction that spans the graph and the keystore, so each operation is ordered to fail closed.

`remember`:
1. Write the key.
2. Write the fact, its topic and session links, and any initial grants in one Relate transaction.
3. If the graph write fails, delete the key.

`forget`:
1. In one Relate transaction, deactivate the fact's consents, set `forgotten = true` and remove the ciphertext from the live graph.
2. Destroy the key.

If step 2 fails, the fact is already unreachable, and `forget` can safely be retried.

## Privacy guarantees and limitations

What the prototype enforces (all covered by tests):

- No plaintext memory text or topic name is stored in Relate.
- Reading requires an active, unexpired consent on the scope-to-fact path, checked both in Cypher and in Python. Missing, revoked, expired or forgotten consent all mean deny.
- Scopes are isolated: revoking one scope's access does not affect another scope.
- Tampered ciphertext, swapped ciphertext and missing keys are withheld (counted as `unavailable`), never returned raw.
- After `forget`, the key is gone. Previously copied ciphertext cannot be decrypted through the application, and the fact cannot be granted again.

What it does **not** do:

- **`scope_id` is not authentication.** It is an authorization context asserted by trusted code: the CLI operator, or the host that builds a `MemoryAgent`. Anyone with local access to the `.rl` file and the key directory can read everything that has not been forgotten. That is outside this prototype's boundary. Run untrusted agents in a separate process that can call only `MemoryAgent` methods; a Python object is not a sandbox.
- **Cryptographic erasure has limits.** It cannot reach plaintext that was already shown to a person or an LLM, printed, logged or copied, or a key file that was copied or backed up before deletion. Deleting a file does not guarantee physical erasure on SSDs, copy-on-write or snapshot filesystems, or cloud-synced folders such as OneDrive.
- The keystore is a plain directory, not an HSM or OS keychain. It is not encrypted at rest beyond your disk encryption.
- Structural metadata is visible to anyone who can read the `.rl` file: opaque ids, timestamps, which scopes hold grants, and how many facts share a topic.
- `--text` can appear in shell history and process listings; use `--stdin` or synthetic data.
- Graph and keystore updates are not atomic together (see "Order of operations" above). An orphan key with no ciphertext can be left behind after a crash, which is harmless.
- There is no PII detection, differential privacy, multi-user support or concurrent writers (Relate allows one writer per store).

## Testing

```powershell
.\.venv\Scripts\python.exe -m pytest -v          # Windows
.venv/bin/python -m pytest -v                      # macOS / Linux
ruff check src tests demo.py; mypy                 # lint + strict type check (dev extras)
```

| File | What it covers |
|---|---|
| `test_crypto.py` | round trip, wrong key, tampered ciphertext, nonce and AAD, nonce uniqueness over 1000 encryptions, key-length validation, no plaintext in errors |
| `test_keystore.py` | create, get and delete; missing and corrupted keys; path-traversal ids; no overwrite; no temp files left; permissions on POSIX |
| `test_access_control.py` | explicit grants, cross-scope denial, independent scopes, revocation and re-grant, expired consent, retention expiry, default TTL, indistinguishable denials, Python re-validation |
| `test_memory.py` | no plaintext in the graph, the topic/session/consent model, topic filter, input validation, key cleanup on a failed write, swapped ciphertext and missing key withheld, agent restrictions |
| `test_forgetting.py` | key destroyed, backup ciphertext sealed, structural metadata only, no re-grant, idempotent, fail-closed when key deletion fails, then retry |
| `test_integration.py` | real Relate: persistence across reopen, constraints, rollback, missing database, single-writer lock, the full CLI flow with exit codes, `python -m resurgimus`, and `demo.py` |
| `test_cypher_sync.py` | `cypher/*.cypher` matches the code, no string literals in queries, config parsing |

Relate is never mocked. Tests that need it skip with an explicit reason when the native engine cannot be loaded.

**Verified results:**
- Linux container, Python 3.11 and 3.13, relate-db 1.5.0: **108 passed**. `ruff check` is clean, and `mypy --strict` reports no issues.
- Windows 11 host with Smart App Control on: **57 passed, 51 skipped** (Relate blocked by policy).

## Hackathon demonstration

`python demo.py` runs five scenarios on synthetic data. It prints the expected and actual result for each check and exits non-zero if any check fails.

1. **Authorized recall:** the personal assistant answers "When is my appointment?" → ALLOWED.
2. **Cross-scope isolation:** the work assistant asks the same question → DENIED (both by listing and by fact id).
3. **Grant, then revoke:** the work scope succeeds only while its consent is active; the personal scope is unaffected.
4. **Cryptographic forgetting:** the demo first copies the ciphertext to simulate an old backup. After `forget`, the key is gone, recall is DENIED, and the backed-up ciphertext is SEALED.
5. **Persistence:** the database is closed and reopened in a new session. The standup memory and its relationships are still there; the forgotten appointment stays inaccessible.

## License

MIT. See [LICENSE](LICENSE).
