# Lab 01 — CVE-2025-53110 (경로 prefix 충돌)

이 랩은 `startswith()` 기반 경로 검증이 왜 위험한지 보여줍니다.

- 취약 원인: `os.path.abspath(requested).startswith(os.path.abspath(allowed_dir))`
- 문제점: `allowed/` 와 `allowed_evil/` 처럼 접두사만 겹치면 우회됩니다.
- CWE: **CWE-22 (Path Traversal)**

PoC 흐름:
1. `allowed/ok.txt`는 정상 접근
2. 같은 레벨의 `allowed_evil/secret.txt`를 요청
3. 취약 구현은 읽기 성공(`EXPLOITED`), 패치 구현은 `PermissionError`(`BLOCKED`)

패치 핵심:
- `os.path.realpath()` 로 실제 경로 정규화
- `os.path.commonpath([root, target]) == root` 로 루트 포함 관계 검증

참고: `CVE-2025-53110`

