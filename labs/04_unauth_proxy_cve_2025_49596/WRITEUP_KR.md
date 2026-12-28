# Lab 04 — CVE-2025-49596 (인증 없는 프록시 디스패치)

이 랩은 로컬 프록시 엔드포인트가 인증·출처 검증 없이 열려 있을 때의 위험을 보여줍니다.

- 취약 포인트: `POST /sse/dispatch`에 인증 없음, `Host`/`Origin` 검증 없음, 3개 mock 명령(`status`, `ping`, `run_arbitrary`) 디스패치를 그대로 수용
- 영향: 같은 머신의 다른 앱/브라우저 컨텍스트에서 임의 디스패치 요청 가능
- 영향 버전 맥락: `< 0.14.1`

PoC 흐름:
1. 정상 요청(`status`)은 양쪽 모두 200
2. `Origin: http://evil.example` + 무인증 + `run_arbitrary` 요청
3. 취약 구현은 200(`EXPLOITED`), 패치 구현은 401/403(`BLOCKED`)

패치 핵심:
- 세션별 랜덤 Bearer 토큰 + `hmac.compare_digest`
- 엄격한 루프백 `Host` / `Origin` 검사
- 명령 allowlist(`status`, `ping`) 강제

참고: `CVE-2025-49596`

