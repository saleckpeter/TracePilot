"""Minimal local .env loader.

The project reads configuration from process environment variables. To keep
credentials out of shells, command lines and Git, an optional ``.env`` file in
the project root is loaded on startup. Real environment variables always win,
so CI or a shell can still override every value.
"""

from __future__ import annotations

import os
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_ENV_FILE = PROJECT_ROOT / ".env"


def load_local_env(path: Path | None = None) -> Path | None:
    """Load KEY=VALUE pairs from ``.env`` if it exists.

    Returns the file that was read, or ``None`` when there was nothing to load.
    Existing environment variables are never overwritten.
    """

    target = path or DEFAULT_ENV_FILE
    if not target.is_file():
        return None

    for raw_line in target.read_text(encoding="utf-8-sig").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, _, value = line.partition("=")
        key = key.strip()
        value = value.strip()
        if len(value) >= 2 and value[0] == value[-1] and value[0] in {"'", '"'}:
            value = value[1:-1]
        if key and key not in os.environ:
            os.environ[key] = value

    return target
