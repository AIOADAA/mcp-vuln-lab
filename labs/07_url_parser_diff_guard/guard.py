from __future__ import annotations

import re
from urllib.parse import urlsplit, urlunsplit


_CONTROL_OR_SPACE = re.compile(r"[\s\x00-\x1f\x7f\\]")
_ENCODED_DELIM = re.compile(r"%(?:25|2f|5c|40|3f|23|0d|0a|00)", re.IGNORECASE)
_HEADER_NAME = re.compile(r"^[A-Za-z0-9-]+$")
_HEADER_UNSAFE = re.compile(r"[\r\n\x00]")


def validate_single_parse_url(
    raw_url: str,
    allowed_origins: set[tuple[str, str, int]],
    allowed_paths: set[str] | None = None,
) -> dict:
    """Validate URL once and return a canonical URL; never resolve or connect."""

    def deny(reason: str) -> dict:
        return {
            "allowed": False,
            "reason": reason,
            "canonical_url": None,
            "origin": None,
        }

    if not isinstance(raw_url, str) or not raw_url:
        return deny("invalid_url")
    if _CONTROL_OR_SPACE.search(raw_url):
        return deny("invalid_url")
    if _ENCODED_DELIM.search(raw_url):
        return deny("encoded_delimiter")

    try:
        parsed = urlsplit(raw_url)
    except ValueError:
        return deny("invalid_url")

    if parsed.fragment or "#" in raw_url:
        return deny("fragment_forbidden")
    if parsed.username is not None or parsed.password is not None or "@" in parsed.netloc:
        return deny("userinfo_forbidden")

    scheme = parsed.scheme.lower()
    if scheme not in {"http", "https"}:
        return deny("scheme_forbidden")

    try:
        host = parsed.hostname
        port = parsed.port
    except ValueError:
        return deny("invalid_authority")

    if not host or not parsed.netloc.isascii() or parsed.netloc.endswith(":") or port == 0:
        return deny("invalid_authority")

    normalized_host = host.lower()
    effective_port = port if port is not None else (443 if scheme == "https" else 80)
    origin = (scheme, normalized_host, effective_port)
    if origin not in allowed_origins:
        return deny("origin_not_allowlisted")

    path = parsed.path
    if not path.startswith("/") or "//" in path or any(seg in {".", ".."} for seg in path.split("/")):
        return deny("non_canonical_path")
    if allowed_paths is not None and path not in allowed_paths:
        return deny("path_not_allowlisted")

    canonical_host = f"[{normalized_host}]" if ":" in normalized_host else normalized_host
    canonical_netloc = f"{canonical_host}:{effective_port}" if port is not None else canonical_host
    canonical_url = urlunsplit((scheme, canonical_netloc, path, parsed.query, ""))
    return {
        "allowed": True,
        "reason": "allowlisted",
        "canonical_url": canonical_url,
        "origin": origin,
    }


def build_scoped_request(
    raw_url: str,
    *,
    allowed_origins: set[tuple[str, str, int]],
    allowed_paths: set[str],
    internal_headers: dict[str, str] | None = None,
    public_headers: dict[str, str] | None = None,
) -> dict:
    """Attach internal headers only for allowlisted canonical origins and disable redirects."""
    verdict = validate_single_parse_url(raw_url, allowed_origins, allowed_paths)
    if not verdict["allowed"]:
        return {
            "allowed": False,
            "reason": verdict["reason"],
            "url": None,
            "headers": {},
            "allow_redirects": False,
        }

    merged: dict[str, str] = {}
    for source in (public_headers or {}, internal_headers or {}):
        for name, value in source.items():
            if (
                not isinstance(name, str)
                or not _HEADER_NAME.fullmatch(name)
                or not isinstance(value, str)
                or _HEADER_UNSAFE.search(value)
            ):
                return {
                    "allowed": False,
                    "reason": "invalid_header",
                    "url": None,
                    "headers": {},
                    "allow_redirects": False,
                }
            merged[name] = value

    return {
        "allowed": True,
        "reason": "allowlisted",
        "url": verdict["canonical_url"],
        "headers": merged,
        "allow_redirects": False,
    }
