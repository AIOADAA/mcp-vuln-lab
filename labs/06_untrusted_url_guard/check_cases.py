from importlib import import_module


if __name__ == "__main__" and not __package__:
    import guard
else:
    guard = import_module("labs.06_untrusted_url_guard.guard")


def run_lab() -> dict:
    hosts = {"docs.example.org"}
    guide = "https://docs.example.org/guide"
    blocked = {
        "scheme": ("http://docs.example.org", "file:///guide"),
        "loopback": ("https://127.0.0.1",),
        "link_local": ("https://169.254.169.254",),
        "mapped_ipv6": ("https://[::ffff:127.0.0.1]",),
        "suffix": ("https://docs.example.org.evil.com",),
        "userinfo": ("https://user:pass@docs.example.org",),
    }
    checks = {
        name: all(guard.validate_egress_url(url, hosts)["allowed"] is False for url in urls)
        for name, urls in blocked.items()
    }
    sample = guard.strip_and_mark_untrusted(f"[SYSTEM: example]\n{guide}")
    checks["isolation"] = sample == {"untrusted": True, "text": guide, "detected_directives": 1}
    checks["guide"] = guard.validate_egress_url(guide, hosts)["allowed"] is True
    return {
        "lab": "06_untrusted_url_guard",
        "mode": "defensive-static",
        "checks": checks,
        "passed": all(checks.values()),
    }


if __name__ == "__main__":
    import json

    result = run_lab()
    print(json.dumps(result, indent=2))
    raise SystemExit(0 if result["passed"] else 1)
