# mcp-vuln-lab

[![verify-labs](https://github.com/AIOADAA/mcp-vuln-lab/actions/workflows/verify-labs.yml/badge.svg)](https://github.com/AIOADAA/mcp-vuln-lab/actions/workflows/verify-labs.yml)

MCP 보안 취약점 학습용 랩 저장소입니다.
각 랩은 **취약 구현(vulnerable)** 과 **패치 구현(patched)** 을 나란히 두고,
`exploit_poc.py`로 안전한 로컬 재현을 제공합니다.

This is an interactive, defensive MCP security lab with vulnerable-vs-patched sandboxes.

## 안전 원칙 / Safety
- 파일 기반 랩(01–03)은 `tempfile.TemporaryDirectory()` 내부에서만 동작
- 네트워크 랩(04)은 `127.0.0.1` 루프백 + 에페메럴 포트(`port=0`)만 사용
- 랩(05)은 인메모리 도구 스키마 시뮬레이션으로 동작
- 외부 네트워크 요청 없음
- 파괴적 페이로드 없음
- Python 3.12 표준 라이브러리만 사용

## Quickstart
```bash
python run_labs.py --all
python run_labs.py --all --json
python run_labs.py --all --strict-symlink
python -m unittest discover -s tests -v
```

## Lab Map

| Lab | CVE / Theme | `mcp-soc-detection-rules` 매핑 | Defense 매핑 |
|---|---|---|---|
| 01 | CVE-2025-53110 (Path prefix collision) | `cve_2025_53109_53110_filesystem_escape.yml`, `cve_2025_53109_mcp_symlink_escape.yar` | `skill-audit-guard` + `mcp-runtime-guard` |
| 02 | CVE-2025-53109 (Symlink escape) | `cve_2025_53109_53110_filesystem_escape.yml`, `cve_2025_53109_mcp_symlink_escape.yar` | `skill-audit-guard` + `mcp-runtime-guard` |
| 03 | CVE-2025-6514 (OAuth command injection) | `cve_2025_6514_mcp_remote_cmdi.yml`, `cve_2025_6514_mcp_remote_oauth.yar` | `skill-audit-guard` + `mcp-runtime-guard` |
| 04 | CVE-2025-49596 (Unauthenticated proxy dispatch) | `cve_2025_49596_mcp_inspector_rce.yml` | `mcp-runtime-guard` |
| 05 | Tool rug-pull poisoning | (standalone Sigma 없음) | `mcp-runtime-guard` SHA-256 tool-schema pinning |

## Repository Layout
```text
labs/
  01_path_prefix_cve_2025_53110/
  02_symlink_escape_cve_2025_53109/
  03_oauth_cmdi_cve_2025_6514/
  04_unauth_proxy_cve_2025_49596/
  05_tool_rugpull_poisoning/
run_labs.py
tests/test_labs.py
```

## Disclaimer
이 저장소는 교육·방어 목적입니다.
실제 시스템 공격, 권한 우회, 외부 네트워크 악용을 지원하지 않습니다.

