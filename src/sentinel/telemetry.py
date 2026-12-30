"""Per-scan run metrics and events (technical specification section 15: publish observed scan
coverage and budget exhaustion to users).

The active collector is held in a context variable rather than on the shared runtime, so
concurrent API scans never mix their metrics.
"""

from __future__ import annotations

import threading
import time
from collections.abc import Callable, Iterator
from concurrent.futures import FIRST_EXCEPTION, ThreadPoolExecutor, wait
from contextlib import contextmanager
from contextvars import ContextVar, copy_context
from typing import Any

from langchain_core.callbacks import BaseCallbackHandler

from sentinel.contracts import RunEvent, RunEventKind, StageMetric

_CURRENT: ContextVar[RunTelemetry | None] = ContextVar("sentinel_run_telemetry", default=None)


def current() -> RunTelemetry | None:
    return _CURRENT.get()


def emit(kind: RunEventKind, stage: str, detail: str = "") -> None:
    telemetry = current()
    if telemetry is not None:
        telemetry.event(kind, stage, detail)


class TokenLimitReached(RuntimeError):
    """The scan may not start another model call."""


class ScanStopped(RuntimeError):
    """The user stopped the scan; agents that are still running must not call the model again."""


# Text averages about 3 to 5 characters per token; the low end makes a scan stop early, not late.
CHARS_PER_TOKEN = 3


class TokenLimit:
    """Ceiling on one scan's input plus output tokens, checked before every model call.

    A prompt's estimated size is held until the provider reports the real usage. A call that only
    has to wait for that report waits. A call that can no longer fit ends the scan: every later
    call is refused too, so nothing is spent on work that cannot finish. The length of a reply is
    not known beforehand, so replies already being written can take the total over the limit.
    """

    def __init__(self, limit: int, on_stop: Callable[[str], None] | None = None) -> None:
        if limit < 1:
            raise ValueError("the token limit must be a positive number")
        self.limit = limit
        self.used = 0
        self._on_stop = on_stop
        self._stopped: str | None = None
        self._held: dict[Any, int] = {}
        self._changed = threading.Condition()

    def start(self, call_id: Any, estimate: int) -> None:
        """Hold room for one call, or raise TokenLimitReached."""
        with self._changed:
            while True:
                if self._stopped is None and self.used + estimate > self.limit:
                    self._stopped = (
                        f"Token limit reached: about {self.used:,} of {self.limit:,} tokens used, "
                        f"and the next model call needs about {estimate:,}."
                    )
                    self._changed.notify_all()
                    if self._on_stop is not None:
                        self._on_stop(self._stopped)
                if self._stopped is not None:
                    raise TokenLimitReached(self._stopped)
                if self.used + sum(self._held.values()) + estimate <= self.limit:
                    self._held[call_id] = estimate
                    return
                self._changed.wait()

    def finish(self, call_id: Any, spent: int | None, *, reply_estimate: int = 0) -> None:
        """Replace the held estimate with real usage; None means the provider reported none."""
        with self._changed:
            estimate = self._held.pop(call_id, 0)
            self.used += estimate + reply_estimate if spent is None else spent
            self._changed.notify_all()


def _estimate_tokens(*parts: Any) -> int:
    return sum(len(str(part)) for part in parts if part) // CHARS_PER_TOKEN + 1


class _StageCounter(BaseCallbackHandler):
    """Counts model calls, tokens, and tool calls for one stage, including nested subagents."""

    # LangChain only logs a callback's exception unless this is set, and the call would go out.
    raise_error = True

    def __init__(
        self, token_limit: TokenLimit | None = None, stopped: threading.Event | None = None
    ) -> None:
        self.token_limit = token_limit
        self.stopped = stopped or threading.Event()
        self.model_calls = 0
        self.input_tokens = 0
        self.cached_input_tokens = 0
        self.output_tokens = 0
        self.tool_calls = 0
        self._lock = threading.Lock()

    def on_chat_model_start(
        self, serialized: Any, messages: list[list[Any]], *, run_id: Any, **details: Any
    ) -> None:
        if self.stopped.is_set():
            raise ScanStopped("the scan was stopped")
        if self.token_limit is None:
            return
        parts = [
            part
            for batch in messages
            for message in batch
            for part in (message.content, getattr(message, "tool_calls", None))
        ]
        tools = (details.get("invocation_params") or {}).get("tools")
        self.token_limit.start(run_id, _estimate_tokens(*parts, tools))
        if self.stopped.is_set():  # while this call waited for its turn
            self.token_limit.finish(run_id, 0)
            raise ScanStopped("the scan was stopped")

    def on_llm_end(self, response: Any, *, run_id: Any = None, **_: Any) -> None:
        spent = 0
        reply: list[Any] = []
        with self._lock:
            self.model_calls += 1
            for generations in response.generations:
                for generation in generations:
                    message = getattr(generation, "message", None)
                    usage = getattr(message, "usage_metadata", None) or {}
                    read = int(usage.get("input_tokens", 0) or 0)
                    written = int(usage.get("output_tokens", 0) or 0)
                    self.input_tokens += read
                    details = usage.get("input_token_details") or {}
                    self.cached_input_tokens += int(details.get("cache_read", 0) or 0)
                    self.output_tokens += written
                    spent += max(read + written, int(usage.get("total_tokens", 0) or 0))
                    reply += [
                        getattr(message, "content", None),
                        getattr(message, "tool_calls", None),
                    ]
        if self.token_limit is not None:
            self.token_limit.finish(run_id, spent or None, reply_estimate=_estimate_tokens(*reply))

    def on_llm_error(self, error: BaseException, *, run_id: Any = None, **_: Any) -> None:
        if self.token_limit is None:
            return
        # A rejected request (4xx) is not billed. Anything else, such as a timeout, might be.
        status = getattr(error, "status_code", None) or getattr(error, "code", None)
        rejected = isinstance(status, int) and 400 <= status < 500
        self.token_limit.finish(run_id, 0 if rejected else None)

    def on_tool_start(self, serialized: Any, input_str: str, **_: Any) -> None:
        with self._lock:
            self.tool_calls += 1


class RunTelemetry:
    def __init__(
        self, progress: Callable[[str], None] | None = None, *, max_tokens: int | None = None
    ) -> None:
        self.progress = progress
        self.token_limit = (
            TokenLimit(max_tokens, lambda detail: self.event("token_limit_reached", "scan", detail))
            if max_tokens is not None
            else None
        )
        self.stopped = threading.Event()
        self.started = time.monotonic()
        self.metrics: list[StageMetric] = []
        self.events: list[RunEvent] = []
        self._budgets: dict[str, tuple[int, int]] = {}
        self._lock = threading.Lock()

    def _say(self, text: str) -> None:
        if self.progress is not None:
            self.progress(f"[{time.monotonic() - self.started:8.1f}s] {text}")

    def event(self, kind: RunEventKind, stage: str, detail: str = "") -> None:
        with self._lock:
            self.events.append(RunEvent(kind=kind, stage=stage, detail=detail[:2_000]))
        self._say(f"{kind:<24} {stage}  {detail[:300]}")

    def budget_refusal(self, label: str, limit: int) -> None:
        with self._lock:
            _, refused = self._budgets.get(label, (limit, 0))
            self._budgets[label] = (limit, refused + 1)
            first = refused == 0
        if first:
            self._say(f"{'budget_exhausted':<24} {label}  {limit}-call budget spent")

    @contextmanager
    def stage(self, name: str) -> Iterator[_StageCounter]:
        counter = _StageCounter(self.token_limit, self.stopped)
        began = time.monotonic()
        self._say(f"{'stage_start':<24} {name}")
        outcome = "failed"
        try:
            yield counter
            outcome = "ok"
        finally:
            metric = StageMetric(
                stage=name,
                outcome=outcome,  # type: ignore[arg-type]
                duration_seconds=round(time.monotonic() - began, 2),
                model_calls=counter.model_calls,
                input_tokens=counter.input_tokens,
                cached_input_tokens=counter.cached_input_tokens,
                output_tokens=counter.output_tokens,
                tool_calls=counter.tool_calls,
            )
            with self._lock:
                self.metrics.append(metric)
            self._say(
                f"{'stage_' + outcome:<24} {name}  {metric.duration_seconds}s "
                f"calls={metric.model_calls} tools={metric.tool_calls} "
                f"in={metric.input_tokens} cached={metric.cached_input_tokens} "
                f"out={metric.output_tokens}"
            )

    def snapshot(self) -> tuple[tuple[StageMetric, ...], tuple[RunEvent, ...]]:
        with self._lock:
            budget_events = [
                RunEvent(
                    kind="budget_exhausted",
                    stage=label,
                    detail=f"{limit}-call budget spent; {refused} further calls refused",
                )
                for label, (limit, refused) in sorted(self._budgets.items())
            ]
            return tuple(self.metrics), tuple([*self.events, *budget_events])


def parallel_map(function: Callable[[Any], Any], items: Any, workers: int) -> list[Any]:
    """Map over independent items, in order, on up to `workers` threads.

    Each call runs in a copy of the caller's context so run telemetry keeps collecting. After a
    failure, or Ctrl+C, items that have not started are dropped: each one costs money. Calls that
    are running finish after a failure. After Ctrl+C they stop before their next model call.
    """
    items = list(items)
    if workers <= 1 or len(items) <= 1:
        return [function(item) for item in items]
    pool = ThreadPoolExecutor(max_workers=min(workers, len(items)))
    try:
        futures = [pool.submit(copy_context().run, function, item) for item in items]
        pending = set(futures)
        while pending and not any(future.exception() for future in futures if future.done()):
            # A short timeout: Windows cannot interrupt an endless wait with Ctrl+C.
            _, pending = wait(pending, timeout=0.5, return_when=FIRST_EXCEPTION)
        pool.shutdown(wait=True, cancel_futures=True)
        for future in futures:
            if not future.cancelled() and (error := future.exception()):
                raise error
        return [future.result() for future in futures]
    except (KeyboardInterrupt, SystemExit):
        telemetry = current()
        if telemetry is not None:
            telemetry.stopped.set()
        pool.shutdown(wait=False, cancel_futures=True)
        raise


@contextmanager
def collecting(telemetry: RunTelemetry) -> Iterator[RunTelemetry]:
    token = _CURRENT.set(telemetry)
    try:
        yield telemetry
    finally:
        _CURRENT.reset(token)
