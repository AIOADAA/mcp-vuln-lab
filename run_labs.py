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
        module = _load_module_from_path(f"poc_{lab['id']}", repo_root / lab["poc"])
        result = module.run_lab()
        if "lab" not in result:
            result["lab"] = lab["id"]
        results.append(result)
    return results


def evaluate_results(results: list[dict], strict_symlink: bool = False) -> tuple[bool, list[str]]:
    failures: list[str] = []

    for result in results:
        lab_id = result.get("lab", "unknown")
        v_status = result.get("vulnerable_status")
        p_status = result.get("patched_status")
        skipped = v_status == "SKIPPED_NO_SYMLINK_PRIV" or p_status == "SKIPPED_NO_SYMLINK_PRIV"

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


def _print_table(results: list[dict]) -> None:
    headers = ["Lab", "Benign", "Vulnerable", "Patched", "Note"]
    rows = [
        [
            str(r.get("lab", "")),
            str(r.get("benign_ok", "")),
            str(r.get("vulnerable_status", "")),
            str(r.get("patched_status", "")),
            str(r.get("note", "")),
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
    parser = argparse.ArgumentParser(description="Run MCP vuln lab PoCs")
    parser.add_argument("--all", action="store_true", help="run all labs")
    parser.add_argument("--json", action="store_true", help="print structured JSON output")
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

