from __future__ import annotations

import hashlib
from functools import lru_cache
from importlib.metadata import PackageNotFoundError, version
from pathlib import Path


@lru_cache
def code_version() -> dict[str, str]:
    """The package version and a fingerprint of its code and agent skills.

    The fingerprint also tells apart two uncommitted versions, which a commit ID would not."""
    root = Path(__file__).parent
    digest = hashlib.sha256()
    for path in sorted([*root.rglob("*.py"), *root.rglob("SKILL.md")]):
        digest.update(path.relative_to(root).as_posix().encode() + b"\0")
        digest.update(path.read_bytes().replace(b"\r\n", b"\n") + b"\0")
    try:
        release = version("sentinel-security")
    except PackageNotFoundError:
        release = "unknown"
    return {"sentinel": release, "code": digest.hexdigest()[:12]}
