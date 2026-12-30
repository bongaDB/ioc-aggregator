"""Minimal .env loader (no python-dotenv dependency)."""
from __future__ import annotations

import os


def load_env(path: str = ".env") -> None:
    """Load KEY=VALUE lines from a .env file into os.environ (without
    overwriting values already set in the real environment)."""
    if not os.path.exists(path):
        return
    with open(path, "r", encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            key, _, val = line.partition("=")
            key = key.strip()
            val = val.strip().strip('"').strip("'")
            os.environ.setdefault(key, val)
