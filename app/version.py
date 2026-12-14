"""Application and component versions recorded in /health and (later) scan snapshots."""
from __future__ import annotations

import os
import re
from functools import lru_cache
from importlib.metadata import PackageNotFoundError, version
from pathlib import Path

APP_VERSION = "1.0.0"  # matches the v1.0.0 release tag
NORMALIZER_SCHEMA_VERSION = "1"
EVALUATOR_SCHEMA_VERSION = "1"

_REPO_ROOT = Path(__file__).resolve().parent.parent
_SHA = re.compile(r"^[0-9a-f]{40}$")


def hcl2_version() -> str:
    try:
        return version("python-hcl2")
    except PackageNotFoundError:  # pragma: no cover - dependency is pinned
        return "unknown"


@lru_cache(maxsize=1)
def git_commit(repo_root: Path = _REPO_ROOT) -> str | None:
    """Short commit SHA from APP_GIT_COMMIT, else read from .git files (no subprocess). None if unavailable."""
    env = os.environ.get("APP_GIT_COMMIT")
    if env:
        return env[:40]
    git = repo_root / ".git"
    try:
        head = (git / "HEAD").read_text(encoding="utf-8").strip()
        if head.startswith("ref: "):
            ref = head[5:]
            ref_file = git / ref
            if ref_file.is_file():
                sha = ref_file.read_text(encoding="utf-8").strip()
            else:
                sha = ""
                packed = git / "packed-refs"
                if packed.is_file():
                    for line in packed.read_text(encoding="utf-8").splitlines():
                        if line.endswith(" " + ref):
                            sha = line.split(" ", 1)[0]
                            break
        else:
            sha = head
    except OSError:
        return None
    return sha[:7] if _SHA.match(sha) else None
