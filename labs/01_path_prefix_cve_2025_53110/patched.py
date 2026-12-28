"""CVE-2025-53110 patched path containment check."""

from __future__ import annotations

import os


def read_allowed_file(allowed_dir: str, requested_path: str) -> str:
    root = os.path.realpath(allowed_dir)
    target = os.path.realpath(requested_path)
    try:
        in_root = os.path.commonpath([root, target]) == root
    except ValueError:
        in_root = False
    if not in_root:
        raise PermissionError("path escape blocked")
    with open(target, "r", encoding="utf-8") as f:
        return f.read()

