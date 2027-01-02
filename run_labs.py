from __future__ import annotations

import argparse
import importlib.util
import json
import sys
from pathlib import Path

LABS = [
    {
        "id": "01_path_prefix_cve_2025_53110",
        "poc": Path("labs/01_path_prefix_cve_2025_53110/exploit_poc.py"),
    },
    {
        "id": "02_symlink_escape_cve_2025_53109",
        "poc": Path("labs/02_symlink_escape_cve_2025_53109/exploit_poc.py"),
    },
    {
        "id": "03_oauth_cmdi_cve_2025_6514",
        "poc": Path("labs/03_oauth_cmdi_cve_2025_6514/exploit_poc.py"),
    },
    {
        "id": "04_unauth_proxy_cve_2025_49596",
        "poc": Path("labs/04_unauth_proxy_cve_2025_49596/exploit_poc.py"),
    },
    {
        "id": "05_tool_rugpull_poisoning",
        "poc": Path("labs/05_tool_rugpull_poisoning/exploit_poc.py"),
    },
    {
        "id": "06_untrusted_url_guard",
        "check": Path("labs/06_untrusted_url_guard/check_cases.py"),
    },
    {
        "id": "07_url_parser_diff_guard",
        "check": Path("labs/07_url_parser_diff_guard/check_cases.py"),
    },
]


def _load_module_from_path(module_name: str, file_path: Path):
    spec = importlib.util.spec_from_file_location(module_name, file_path)
    module = importlib.util.module_from_spec(spec)
    assert spec and spec.loader
    spec.loader.exec_module(module)
    return module


def run_all_labs() -> list[dict]:
    results: list[dict] = []
    repo_root = Path(__file__).resolve().parent
    for lab in LABS:
        entry = lab["check"] if "check" in lab else lab["poc"]
        module = _load_module_from_path(f"lab_{lab['id']}", repo_root / entry)
        result = module.run_lab()
        if "lab" not in result:
            result["lab"] = lab["id"]
        results.append(result)
    return results


def _skipped(result: dict) -> bool:
    return "SKIPPED_NO_SYMLINK_PRIV" in (
        result.get("vulnerable_status"), result.get("patched_status")
    )


def evaluate_results(results: list[dict], strict_symlink: bool = False) -> tuple[bool, list[str]]:
    failures: list[str] = []

    for result in results:
        lab_id = result.get("lab", "unknown")
        if result.get("mode") == "defensive-static":
            if result.get("passed") is not True:
                failures.append(f"{lab_id}: passed != True")
            continue
        v_status = result.get("vulnerable_status")
        p_status = result.get("patched_status")
        skipped = _skipped(result)

        if strict_symlink and lab_id == "02_symlink_escape_cve_2025_53109" and skipped:
            failures.append("strict_symlink enabled but lab 02 was skipped")
            continue

        if skipped:
            continue

        if result.get("benign_ok") is not True:
            failures.append(f"{lab_id}: benign_ok != True")
        if v_status != "EXPLOITED":
            failures.append(f"{lab_id}: vulnerable_status != EXPLOITED")
        if p_status != "BLOCKED":
            failures.append(f"{lab_id}: patched_status != BLOCKED")

    return len(failures) == 0, failures


def _static_summary(result: dict) -> str:
    checks = result["checks"]
    return f"{result['mode']}: {sum(checks.values())}/{len(checks)} passed"


def _print_markdown(results: list[dict], strict_symlink: bool) -> None:
    print("| Lab ID | Theme/CVE | Mode/Result | Status |")
    print("|---|---|---|---|")
    for result in results:
        number, _, slug = result["lab"].partition("_")
        name, _, cve = slug.partition("_cve_")
        theme = {
            "oauth_cmdi": "OAuth command injection",
            "unauth_proxy": "Unauthenticated proxy dispatch",
            "tool_rugpull_poisoning": "Tool rug-pull poisoning",
            "untrusted_url_guard": "Untrusted output and URL allowlist",
            "url_parser_diff_guard": "URL parser differential and auth header scoping",
        }.get(name, name.replace("_", " ").capitalize())
        if cve:
            theme += f" (CVE-{cve.replace('_', '-')})"
        ok, _ = evaluate_results([result], strict_symlink)
        status = "PASS" if ok else "FAIL"
        if _skipped(result):
            detail = "Symlink unavailable"
            if ok:
                status = "SKIP"
        elif result.get("mode") == "defensive-static":
            detail = _static_summary(result)
        else:
            detail = f"{result['vulnerable_status']} -> {result['patched_status']}"
        print(f"| {number} | {theme} | {detail} | {status} |")


def _print_table(results: list[dict]) -> None:
    headers = ["Lab", "Benign", "Vulnerable", "Patched", "Note"]
    rows = [
        [
            str(r.get("lab", "")),
            str(r.get("benign_ok", "")),
            str(r.get("vulnerable_status", "")),
            str(r.get("patched_status", "")),
            _static_summary(r) if r.get("mode") == "defensive-static" else str(r.get("note", "")),
        ]
        for r in results
    ]
    widths = [len(h) for h in headers]
    for row in rows:
        for i, cell in enumerate(row):
            widths[i] = max(widths[i], len(cell))

    def fmt(row: list[str]) -> str:
        return " | ".join(cell.ljust(widths[i]) for i, cell in enumerate(row))

    print(fmt(headers))
    print("-+-".join("-" * w for w in widths))
    for row in rows:
        print(fmt(row))


def main() -> int:
    parser = argparse.ArgumentParser(description="Run MCP security labs")
    parser.add_argument("--all", action="store_true", help="run all labs")
    output = parser.add_mutually_exclusive_group()
    output.add_argument("--json", action="store_true", help="print structured JSON output")
    output.add_argument("--markdown-summary", action="store_true", help="print a GitHub Markdown table")
    parser.add_argument(
        "--strict-symlink",
        action="store_true",
        help="fail if symlink lab is skipped",
    )
    args = parser.parse_args()

    if not args.all:
        parser.error("Use --all to run the full lab suite.")

    results = run_all_labs()
    ok, failures = evaluate_results(results, strict_symlink=args.strict_symlink)

    if args.json:
        print(
            json.dumps(
                {
                    "results": results,
                    "ok": ok,
                    "failures": failures,
                    "strict_symlink": args.strict_symlink,
                },
                indent=2,
                ensure_ascii=False,
            )
        )
    elif args.markdown_summary:
        _print_markdown(results, args.strict_symlink)
    else:
        _print_table(results)
        print()
        print(f"overall_ok={ok}")
        if failures:
            print("failures:")
            for item in failures:
                print(f"- {item}")

    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())

