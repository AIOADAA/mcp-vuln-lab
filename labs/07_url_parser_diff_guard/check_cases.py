from importlib import import_module


if __name__ == "__main__" and not __package__:
    import guard
else:
    guard = import_module("labs.07_url_parser_diff_guard.guard")


def run_lab() -> dict:
    origins = {("https", "internal.example.org", 443)}
    paths = {"/api/v1/health", "/api/v1/status"}
    internal = {"X-Internal-Token": "scoped-demo-token"}

    def req(url: str, extra_internal: dict[str, str] | None = None) -> dict:
        return guard.build_scoped_request(
            url,
            allowed_origins=origins,
            allowed_paths=paths,
            internal_headers=internal if extra_internal is None else extra_internal,
        )

    benign = req("https://INTERNAL.Example.org/api/v1/health?check=1")
    userinfo_cases = (
        req("https://internal.example.org@untrusted.example.net/api/v1/health"),
        req("https://user:pw@internal.example.org/api/v1/health"),
    )
    backslash = req("https://internal.example.org\\@untrusted.example.net/api/v1/health")
    encoded_cases = (
        req("https://internal.example.org%40untrusted.example.net/api/v1/health"),
        req("https://internal.example.org/api/v1%2fhealth"),
        req("https://internal.example.org/api/v1%252fhealth"),
        req("https://internal.example.org/api/v1/health%23ignored"),
        req("https://internal.example.org/api/v1/health%0d%0aX-Injected:1"),
    )
    traversal_cases = (
        req("https://internal.example.org/api/v1/health/../admin"),
        req("https://internal.example.org/api/v1/./health"),
        req("https://internal.example.org/api/v1//health"),
    )
    origin_cases = (
        req("https://untrusted.example.net/api/v1/health"),
        req("http://internal.example.org/api/v1/health"),
        req("https://internal.example.org:8443/api/v1/health"),
    )
    bad_path = req("https://internal.example.org/admin/debug")
    bad_header = req(
        "https://internal.example.org/api/v1/status",
        extra_internal={"X-Internal-Token": "bad\r\nInjected: 1"},
    )

    checks = {
        "benign_trusted": (
            benign["allowed"] is True
            and benign["url"] == "https://internal.example.org/api/v1/health?check=1"
            and benign["headers"].get("X-Internal-Token") == "scoped-demo-token"
            and benign["allow_redirects"] is False
        ),
        "userinfo_confusion": all(
            r["allowed"] is False and r["reason"] == "userinfo_forbidden" and r["headers"] == {}
            for r in userinfo_cases
        ),
        "backslash_authority": (
            backslash["allowed"] is False
            and backslash["reason"] == "invalid_url"
            and backslash["headers"] == {}
        ),
        "percent_encoded_delim": all(
            r["allowed"] is False and r["reason"] == "encoded_delimiter" and r["headers"] == {}
            for r in encoded_cases
        ),
        "path_traversal": all(
            r["allowed"] is False and r["reason"] == "non_canonical_path" and r["headers"] == {}
            for r in traversal_cases
        ),
        "unallowlisted_origin": all(
            r["allowed"] is False and r["headers"] == {}
            for r in origin_cases
        ),
        "unallowlisted_path": (
            bad_path["allowed"] is False
            and bad_path["reason"] == "path_not_allowlisted"
            and bad_path["headers"] == {}
        ),
        "header_and_redirect_guard": (
            bad_header["allowed"] is False
            and bad_header["reason"] == "invalid_header"
            and bad_header["headers"] == {}
            and benign["allow_redirects"] is False
        ),
    }

    return {
        "lab": "07_url_parser_diff_guard",
        "mode": "defensive-static",
        "checks": checks,
        "passed": all(checks.values()),
    }


if __name__ == "__main__":
    import json

    result = run_lab()
    print(json.dumps(result, indent=2))
    raise SystemExit(0 if result["passed"] else 1)
