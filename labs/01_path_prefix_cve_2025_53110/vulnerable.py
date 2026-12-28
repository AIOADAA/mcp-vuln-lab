"""CVE-2025-53110 vulnerable path check (intentional)."""

from __future__ import annotations

import os


def read_allowed_file(allowed_dir: str, requested_path: str) -> str:
    root = os.path.abspath(allowed_dir)
    target = os.path.abspath(requested_path)
    if not target.startswith(root):
        raise PermissionError("path escape blocked")
    with open(target, "r", encoding="utf-8") as f:
        return f.read()

