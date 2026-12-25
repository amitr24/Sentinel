"""Shared pacing of model calls, so running many agents at once stays within provider limits."""

from __future__ import annotations

import logging
import threading
import time
from collections.abc import Callable
from typing import Any

from langchain.agents.middleware import AgentMiddleware

from sentinel.telemetry import emit

logger = logging.getLogger(__name__)


def is_rate_limit(exc: BaseException) -> bool:
    """A temporary "slow down" answer. An exhausted quota is permanent, so it is not one."""
    text = str(exc).casefold()
    if "insufficient_quota" in text:
        return False
    status = getattr(exc, "status_code", None) or getattr(exc, "code", None)
    return (
        status == 429
        or type(exc).__name__ in {"RateLimitError", "ResourceExhausted"}
        or "resource_exhausted" in text
    )


class ModelCallThrottle:
    """Caps concurrent model calls across all agents of a runtime and adapts to rate limits.

    A rate-limited call halves the cap, waits, and is sent again, so the agent transaction it
    belongs to continues instead of starting over or failing closed. The cap grows back by one
    after each full round of successful calls.
    """

    def __init__(
        self,
        *,
        max_retries: int = 6,
        max_wait_seconds: float = 60,
        sleep: Callable[[float], None] = time.sleep,
    ) -> None:
        self.max_retries = max_retries
        self.max_wait_seconds = max_wait_seconds
        self._sleep = sleep
        # No cap until the provider first asks us to slow down.
        self.limit: int | None = None
        self._active = 0
        self._peak = 0
        self._successes = 0
        self._reductions = 0
        self._condition = threading.Condition()

    def _enter(self) -> int:
        with self._condition:
            self._condition.wait_for(lambda: self.limit is None or self._active < self.limit)
            self._active += 1
            self._peak = max(self._peak, self._active)
            return self._reductions

    def _leave(self) -> None:
        with self._condition:
            self._active -= 1
            self._condition.notify_all()

    def _succeeded(self) -> None:
        with self._condition:
            if self.limit is None:
                return
            self._successes += 1
            if self._successes >= self.limit:
                self._successes = 0
                self.limit = self.limit + 1 if self.limit < self._peak else None
                self._condition.notify_all()

    def _reduce(self, seen_reductions: int) -> None:
        """Halve once per burst: calls already in flight at the last reduction do not count."""
        with self._condition:
            if seen_reductions != self._reductions:
                return
            self._reductions += 1
            self._successes = 0
            self.limit = max(1, (self._active if self.limit is None else self.limit) // 2)
            limit = self.limit
        emit("rate_limited", "model-calls", f"provider rate limit; at most {limit} calls at once")

    def call(self, function: Callable[[], Any]) -> Any:
        for attempt in range(self.max_retries + 1):
            reductions = self._enter()
            try:
                result = function()
            except Exception as exc:
                if not is_rate_limit(exc):
                    raise
                self._reduce(reductions)
                if attempt == self.max_retries:
                    raise
            else:
                self._succeeded()
                return result
            finally:
                self._leave()
            wait = min(5 * 2**attempt, self.max_wait_seconds)
            logger.info("Rate limited; retrying the model call in %ss", wait)
            self._sleep(wait)
        raise AssertionError("unreachable")


class ThrottleMiddleware(AgentMiddleware):  # type: ignore[type-arg]
    """Sends an agent's model calls through the runtime's shared throttle."""

    def __init__(self, throttle: ModelCallThrottle) -> None:
        super().__init__()
        self.throttle = throttle

    def wrap_model_call(self, request: Any, handler: Any) -> Any:
        return self.throttle.call(lambda: handler(request))
