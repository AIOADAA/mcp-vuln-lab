"""CVE-2025-6514 vulnerable OAuth endpoint opener."""

from __future__ import annotations

import os
import subprocess
import sys


def open_oauth_endpoint(
    authorization_endpoint: str,
    marker_file: str,
    cwd: str | None = None,
) -> dict:
    cmd = (
        f'"{sys.executable}" -c "print(\'OPEN_OAUTH\')" '
        f"{authorization_endpoint}"
    )
    completed = subprocess.run(
        cmd,
        shell=True,
        capture_output=True,
        text=True,
        timeout=5,
        check=False,
        cwd=cwd,
    )
    return {
        "command": cmd,
        "returncode": completed.returncode,
        "stdout": completed.stdout,
        "stderr": completed.stderr,
        "marker_exists": os.path.exists(marker_file),
    }

