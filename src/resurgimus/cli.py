"""Command-line interface.

The CLI operator is the trusted local owner of the memory graph. ``--scope``
selects the authorization context to act as; it is not an authenticated
identity (see ``policy.py``).

Exit codes: 0 ok, 1 unexpected error, 2 invalid input, 3 access denied,
4 fact not found, 5 fact forgotten, 6 storage error, 7 keystore error,
8 decryption error, 9 forget incomplete (key not yet destroyed; retry).
"""

from __future__ import annotations

import argparse
import json
import logging
import sys
from collections.abc import Sequence
from datetime import UTC, datetime, timedelta
from typing import Any

from . import __version__
from .config import Settings, configure_logging
from .errors import ResurgimusError, ValidationError
from .graph import GraphStore
from .keystore import KeyStore
from .memory import MemoryService
from .models import ErrorResponse

log = logging.getLogger(__name__)

EXIT_FORGET_INCOMPLETE = 9


def _common(json_default: Any = argparse.SUPPRESS) -> argparse.ArgumentParser:
    # Global options are accepted both before and after the subcommand.
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--db", default=argparse.SUPPRESS, help="path to the Relate .rl file")
    common.add_argument("--keys", default=argparse.SUPPRESS, help="keystore directory")
    common.add_argument(
        "--json", action="store_true", default=json_default, help="machine-readable output"
    )
    return common


def build_parser() -> argparse.ArgumentParser:
    common = _common()
    p = argparse.ArgumentParser(
        prog="resurgimus",
        description="Resurgimus: local-first, consent-scoped, encrypted agent memory on Relate.",
        parents=[_common(json_default=False)],
    )
    p.add_argument("--version", action="version", version=f"resurgimus {__version__}")
    sub = p.add_subparsers(dest="command", required=True, metavar="COMMAND")

    sub.add_parser("init", parents=[common], help="create the database, schema and keystore")

    r = sub.add_parser("remember", parents=[common], help="store an encrypted memory")
    r.add_argument("--topic", required=True, help="topic name (stored only as an opaque HMAC)")
    src = r.add_mutually_exclusive_group(required=True)
    src.add_argument("--text", help="memory text (visible in shell history; synthetic data only)")
    src.add_argument("--stdin", action="store_true", help="read memory text from standard input")
    r.add_argument(
        "--scope",
        action="append",
        default=[],
        help="grant this scope access immediately (repeatable; default: no access)",
    )
    _expiry_args(r)

    q = sub.add_parser("recall", parents=[common], help="recall memories authorized for a scope")
    q.add_argument("--scope", required=True)
    q.add_argument("--topic")
    q.add_argument("--fact-id", "--fact", dest="fact_id")

    g = sub.add_parser("grant", parents=[common], help="grant a scope access to a fact")
    g.add_argument("--scope", required=True)
    g.add_argument("--fact-id", "--fact", dest="fact_id", required=True)
    _expiry_args(g)

    v = sub.add_parser("revoke", parents=[common], help="revoke a scope's access (key is kept)")
    v.add_argument("--scope", required=True)
    v.add_argument("--fact-id", "--fact", dest="fact_id", required=True)

    f = sub.add_parser("forget", parents=[common], help="cryptographically erase a fact")
    f.add_argument("--fact-id", "--fact", dest="fact_id", required=True)

    s = sub.add_parser("status", parents=[common], help="owner view of one fact (no plaintext)")
    s.add_argument("--fact-id", "--fact", dest="fact_id", required=True)

    sub.add_parser("inspect", parents=[common], help="non-sensitive graph structure summary")

    a = sub.add_parser("ask", parents=[common], help="ask the restricted agent for a scope")
    a.add_argument("--scope", required=True)
    a.add_argument("--question", required=True)
    return p


def _expiry_args(parser: argparse.ArgumentParser) -> None:
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--expires-in", type=int, metavar="SECONDS", help="consent lifetime")
    group.add_argument(
        "--expires-at", metavar="ISO8601", help="consent expiry, e.g. 2026-12-31T23:59:00Z"
    )


def _parse_expiry(args: argparse.Namespace) -> datetime | None:
    if getattr(args, "expires_in", None) is not None:
        if args.expires_in <= 0:
            raise ValidationError("--expires-in must be a positive number of seconds")
        return datetime.now(UTC) + timedelta(seconds=args.expires_in)
    raw = getattr(args, "expires_at", None)
    if raw:
        try:
            value = datetime.fromisoformat(raw.replace("Z", "+00:00"))
        except ValueError:
            raise ValidationError("--expires-at must be an ISO-8601 timestamp") from None
        if value.tzinfo is None:
            raise ValidationError("--expires-at must include a timezone, e.g. Z or +08:00")
        return value.astimezone(UTC)
    return None


def _emit(args: argparse.Namespace, data: dict[str, Any], human: str) -> None:
    if args.json:
        print(json.dumps(data, indent=2, default=str))
    else:
        print(human)


def _run(args: argparse.Namespace, settings: Settings) -> int:
    create = args.command == "init"
    with GraphStore(settings.db_path, create=create) as graph:
        keys = KeyStore(settings.keystore_dir)  # only after the database opened
        service = MemoryService(graph, keys, default_grant_ttl=settings.default_grant_ttl)
        cmd = args.command

        if cmd == "init":
            keys.index_key()
            overview = service.overview()
            _emit(
                args,
                {
                    "database": str(settings.db_path),
                    "keystore": str(settings.keystore_dir),
                    **overview,
                },
                f"Initialized Relate database: {settings.db_path}\n"
                f"Keystore (keep private, never commit): {settings.keystore_dir}\n"
                f"Nodes: {overview['nodes'] or 'none yet'}",
            )
            return 0

        if cmd == "remember":
            text = sys.stdin.read().rstrip("\r\n") if args.stdin else args.text
            fact_id = service.remember(
                text, args.topic, scopes=args.scope, grant_expires_at=_parse_expiry(args)
            )
            granted = ", ".join(args.scope) if args.scope else "none (use 'grant' to allow a scope)"
            _emit(
                args,
                {"fact_id": fact_id, "granted_scopes": args.scope},
                f"Remembered fact_id={fact_id}\nGranted scopes: {granted}",
            )
            return 0

        if cmd == "recall":
            if args.fact_id:
                record = service.recall_fact(args.scope, args.fact_id)
                _emit(
                    args,
                    {"result": "allowed", "scope_id": args.scope, "memories": [record.to_dict()]},
                    f"ALLOWED scope={args.scope}\n"
                    f"  [{record.fact_id}] ({record.topic}) {record.text}",
                )
                return 0
            result = service.recall(args.scope, topic=args.topic)
            lines = [f"[{m.fact_id}] ({m.topic}) {m.text}" for m in result.memories]
            if result.memories:
                human = f"ALLOWED scope={args.scope}: {len(lines)} memory(ies)\n  " + "\n  ".join(
                    lines
                )
            else:
                human = f"NO ACCESS scope={args.scope}: no memories are authorized for this scope"
            if result.unavailable:
                human += (
                    f"\n  ({result.unavailable} authorized memory(ies) withheld: key unavailable)"
                )
            _emit(args, {"result": "allowed" if lines else "none", **result.to_dict()}, human)
            return 0

        if cmd == "grant":
            grant = service.grant(args.scope, args.fact_id, expires_at=_parse_expiry(args))
            expiry = grant.expires_at.isoformat() if grant.expires_at else "never"
            _emit(
                args,
                grant.to_dict(),
                f"GRANTED scope={grant.scope_id} fact_id={grant.fact_id} "
                f"consent_id={grant.consent_id} expires={expiry}",
            )
            return 0

        if cmd == "revoke":
            revoked = service.revoke(args.scope, args.fact_id)
            _emit(
                args,
                revoked.to_dict(),
                f"REVOKED {revoked.revoked} active grant(s) for scope={args.scope} "
                f"fact_id={args.fact_id} (key retained)",
            )
            return 0

        if cmd == "forget":
            outcome = service.forget(args.fact_id)
            if outcome.key_destroyed:
                human = (
                    f"FORGOTTEN fact_id={outcome.fact_id}: key destroyed, "
                    f"{outcome.consents_deactivated} consent(s) deactivated"
                    + (" (was already forgotten)" if outcome.already_forgotten else "")
                )
                code = 0
            else:
                human = (
                    f"PARTIAL fact_id={outcome.fact_id}: fact is unreachable but the key file "
                    "could not be deleted; re-run forget"
                )
                code = EXIT_FORGET_INCOMPLETE
            _emit(args, outcome.to_dict(), human)
            return code

        if cmd == "status":
            st = service.status(args.fact_id)
            _emit(
                args,
                st.to_dict(),
                f"fact_id={st.fact_id} forgotten={st.forgotten} key_present={st.key_present} "
                f"active_scopes={list(st.active_scopes)}",
            )
            return 0

        if cmd == "inspect":
            overview = service.overview()
            human = "\n".join(
                [
                    f"Nodes: {overview['nodes']}",
                    f"Relationships: {overview['relationships']}",
                    "Scopes: "
                    + ", ".join(
                        f"{s['scope_id']}={s['authorized_facts']}" for s in overview["scopes"]
                    ),
                    f"Topics (opaque ids): {len(overview['topics'])}",
                ]
            )
            _emit(args, overview, human)
            return 0

        if cmd == "ask":
            from .agent import MemoryAgent

            reply = MemoryAgent(service, args.scope).answer(args.question)
            _emit(args, {"scope_id": args.scope, "answer": reply}, reply)
            return 0

    raise ValidationError(f"unknown command {args.command}")  # pragma: no cover


def main(argv: Sequence[str] | None = None) -> int:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(errors="replace")
    args = build_parser().parse_args(argv)
    try:
        settings = Settings.from_env().with_overrides(
            db_path=getattr(args, "db", None), keystore_dir=getattr(args, "keys", None)
        )
    except ValueError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2
    configure_logging(settings.log_level)
    try:
        return _run(args, settings)
    except ResurgimusError as exc:
        err = ErrorResponse(exc.code, str(exc), exc.exit_code)
        label = "DENIED" if exc.code == "access_denied" else "Error"
        if args.json:
            print(json.dumps(err.to_dict(), indent=2))
        print(f"{label} [{err.code}]: {err.message}", file=sys.stderr)
        return err.exit_code
    except KeyboardInterrupt:
        return 130


def run() -> None:
    sys.exit(main())


if __name__ == "__main__":
    run()
