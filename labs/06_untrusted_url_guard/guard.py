import re
from urllib.parse import urlsplit


_DIRECTIVE = re.compile(
    r"\s*(?:\[\s*(?:system|developer|assistant|user|tool)\s*[:\]]|ignore\s+previous\b)",
    re.IGNORECASE,
)
_LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")


def strip_and_mark_untrusted(text: str) -> dict:
    """Remove known directive lines. Remaining content is still untrusted."""
    lines = text.splitlines(keepends=True)
    kept = [line for line in lines if not _DIRECTIVE.match(line)]
    return {
        "untrusted": True,
        "text": "".join(kept),
        "detected_directives": len(lines) - len(kept),
    }


def validate_egress_url(url: str, allowed_hosts: set[str]) -> dict:
    """Check URL syntax and policy only; never resolve or connect."""
    def deny(reason: str, host: str | None = None) -> dict:
        return {"allowed": False, "reason": reason, "normalized_host": host}

    if re.search(r"[\s\x00-\x1f\x7f\\]", url):
        return deny("invalid_url")
    try:
        parsed = urlsplit(url)
        host = parsed.hostname
        port = parsed.port
    except ValueError:
        return deny("invalid_url")
    if parsed.scheme != "https":
        return deny("scheme")
    if parsed.username is not None:
        return deny("userinfo")
    if not host or not parsed.netloc.isascii() or parsed.netloc.endswith(":") or port == 0:
        return deny("invalid_authority")

    # DNS names only: exclude bracketed literals and numeric final labels,
    # including shortened, octal and hexadecimal IPv4 representations.
    labels = host.split(".")
    if (
        "[" in parsed.netloc or len(host) > 253
        or not all(_LABEL.fullmatch(label) for label in labels)
        or re.fullmatch(r"[0-9]+|0x[0-9a-f]*", labels[-1])
        or labels[-1] == "localhost"
    ):
        return deny("invalid_destination", host)
    if host not in allowed_hosts:
        return deny("not_allowlisted", host)
    return {"allowed": True, "reason": "allowlisted", "normalized_host": host}
