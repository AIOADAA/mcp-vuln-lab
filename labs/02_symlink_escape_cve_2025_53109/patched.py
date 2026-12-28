"""CVE-2025-53109 patched realpath containment check."""

from __future__ import annotations

import os
from pathlib import Path


def read_allowed_file(allowed_dir: str, requested_path: str) -> str:
    root = os.path.realpath(Path(allowed_dir).resolve(strict=False))
    target = os.path.realpath(Path(requested_path).resolve(strict=False))
    try:
        in_root = os.path.commonpath([root, target]) == root
    except ValueError:
        in_root = False
    if not in_root:
        raise PermissionError("path escape blocked")
    with open(target, "r", encoding="utf-8") as f:
        return f.read()

