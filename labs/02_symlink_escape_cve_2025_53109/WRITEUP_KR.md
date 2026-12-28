# Lab 02 — CVE-2025-53109 (심볼릭 링크 탈출)

이 랩은 문자열 기반 경로 검증이 심볼릭 링크에서 깨지는 이유를 재현합니다.

- 취약 원인: `abspath + commonpath`만 사용하고 실제 경로(`realpath`)를 확인하지 않음
- 결과: `allowed/escape_link.txt -> outside/outside_secret.txt` 같은 링크로 루트 밖 파일 읽기 가능

PoC 흐름:
1. `allowed/ok.txt`는 정상 접근
2. `allowed/escape_link.txt`를 통해 외부 비밀 파일 접근 시도
3. 취약 구현은 읽기 성공(`EXPLOITED`), 패치 구현은 차단(`BLOCKED`)

패치 핵심:
- 루트/타깃 모두 `os.path.realpath()`로 해석 후 `commonpath` 비교

참고: `CVE-2025-53109`

참고로 CI(Ubuntu Linux)에서는 실제 `os.symlink` 테스트가 항상 수행됩니다.

