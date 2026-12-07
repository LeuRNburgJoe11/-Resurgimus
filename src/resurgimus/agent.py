"""Restricted, agent-facing memory interface.

A :class:`MemoryAgent` is bound to one trusted execution scope chosen by the
host application. It exposes exactly three operations:

* ``remember`` -- store a memory readable only by this agent's own scope
* ``recall``   -- read memories this scope currently has consent for
* ``answer``   -- a deterministic, local answer built from those memories

It does not expose Cypher, the graph store, the keystore, grant, revoke or
forget. Python cannot enforce object-capability isolation against code in
the same process, so this is an API boundary for well-behaved agent tooling,
not a sandbox: run untrusted agent code in a separate process that can only
call these methods.

An optional ``responder`` callable can wrap an LLM later. It receives only
the question and the memories this scope is already authorized to see. The
default implementation is deterministic and needs no network or API key.
"""

from __future__ import annotations

import re
from collections.abc import Callable, Sequence

from .memory import MemoryService
from .models import MemoryRecord
from .policy import validate_scope_id

Responder = Callable[[str, Sequence[MemoryRecord]], str]

_WORD_RE = re.compile(r"[a-z0-9]+")
_STOPWORDS = frozenset(
    "a an and are at do does for i in is it me my of on the to was what when where which who "
    "will with you your".split()
)
NO_MEMORY_ANSWER = "I don't have any memory I'm permitted to use for that."


def _tokens(text: str) -> set[str]:
    return {w for w in _WORD_RE.findall(text.casefold()) if w not in _STOPWORDS}


def keyword_responder(question: str, memories: Sequence[MemoryRecord]) -> str:
    """Pick the authorized memory with the largest keyword overlap."""
    wanted = _tokens(question)
    best: tuple[int, MemoryRecord] | None = None
    for memory in memories:
        score = len(wanted & (_tokens(memory.text) | _tokens(memory.topic)))
        if score and (best is None or score > best[0]):
            best = (score, memory)
    if best is None:
        return NO_MEMORY_ANSWER
    return f"From your {best[1].topic} memory: {best[1].text}"


class MemoryAgent:
    __slots__ = ("__service", "_responder", "_scope_id")

    def __init__(
        self, service: MemoryService, scope_id: str, *, responder: Responder | None = None
    ):
        self.__service = service
        self._scope_id = validate_scope_id(scope_id)
        self._responder: Responder = responder or keyword_responder

    @property
    def scope_id(self) -> str:
        return self._scope_id

    def remember(self, text: str, topic: str) -> str:
        """Store a memory granted to this agent's scope only."""
        return self.__service.remember(text, topic, scopes=(self._scope_id,))

    def recall(self, topic: str | None = None) -> list[MemoryRecord]:
        return list(self.__service.recall(self._scope_id, topic=topic).memories)

    def answer(self, question: str) -> str:
        return self._responder(question, self.recall())
