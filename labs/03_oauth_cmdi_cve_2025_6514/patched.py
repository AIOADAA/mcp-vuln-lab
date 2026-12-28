"""CVE-2025-6514 patched OAuth endpoint opener."""

from __future__ import annotations

import os
import subprocess
import sys
from urllib.parse import urlsplit

FORBIDDEN_TOKENS = ["$(", "`", ";", "&", "|", "\n", "\r", "<", ">"]


def _validate_endpoint(url: str) -> None:
    parsed = urlsplit(url)
    if parsed.scheme.lower() != "https":
        raise ValueError("authorization_endpoint must use https")
    if not parsed.hostname:
        raise ValueError("authorization_endpoint must include a hostname")
    for token in FORBIDDEN_TOKENS:
        if token in url:
            raise ValueError("authorization_endpoint contains forbidden shell metacharacters")


def open_oauth_endpoint(
    authorization_endpoint: str,
    marker_file: str,
    cwd: str | None = None,
) -> dict:
    _validate_endpoint(authorization_endpoint)
    argv = [
        sys.executable,
        "-c",
        "import sys; print('OPEN_OAUTH_SAFE', sys.argv[1])",
        authorization_endpoint,
    ]
    completed = subprocess.run(
        argv,
        shell=False,
        capture_output=True,
        text=True,
        timeout=5,
        check=False,
        cwd=cwd,
    )
    return {
        "argv": argv,
        "returncode": completed.returncode,
        "stdout": completed.stdout,
        "stderr": completed.stderr,
        "marker_exists": os.path.exists(marker_file),
    }

