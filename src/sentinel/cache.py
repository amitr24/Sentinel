"""Saved agent results on disk. A bad file or a full disk costs a repeat, never the scan."""

from __future__ import annotations

import logging
import os
import tempfile
import time
from collections.abc import Callable
from pathlib import Path

logger = logging.getLogger(__name__)


def read_cache[T](path: Path, parse: Callable[[str], T]) -> T | None:
    """The saved value, or None when there is none or it cannot be used."""
    try:
        return parse(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return None
    except (OSError, ValueError, KeyError, TypeError, AttributeError, RecursionError) as exc:
        # Damaged, half-written or from another version: do the work again and replace it.
        logger.warning("ignoring unusable saved result %s: %s", path, type(exc).__name__)
        return None


def write_cache(path: Path, text: str) -> bool:
    """Save a result in one step. Returns False when it could not be saved."""
    name = None
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        # A private temporary name: two scans of one repository may save the same result.
        descriptor, name = tempfile.mkstemp(dir=path.parent, prefix=f"{path.stem}.", suffix=".tmp")
        with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
            handle.write(text)
        for attempt in range(4):
            try:
                os.replace(name, path)
                return True
            except PermissionError:  # Windows refuses while another program has the file open
                if attempt == 3:
                    raise
                time.sleep(0.05 * 2**attempt)
    except (OSError, ValueError) as exc:  # ValueError: text that UTF-8 cannot hold
        logger.warning("could not save %s: %s", path, exc)
        if name is not None:
            Path(name).unlink(missing_ok=True)
    return False
