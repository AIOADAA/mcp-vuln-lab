# Lab 03 — CVE-2025-6514 (OAuth 엔드포인트 커맨드 인젝션)

`mcp-remote` 계열의 OAuth 처리에서 URL을 쉘 명령 문자열에 직접 합치면,
공격자가 메타문자를 넣어 명령을 이어 실행할 수 있습니다.

- 취약 버전 맥락: `0.0.5 ~ 0.1.15`
- 취약 패턴: `subprocess.run(cmd, shell=True)` + 사용자 입력 URL 문자열 결합

PoC 흐름:
1. 정상 URL(`https://auth.example.com/authorize`)은 둘 다 성공
2. 악성 URL에 쉘 구분자를 넣어 `marker.txt` 작성 명령 주입
3. 취약 구현은 marker 생성(`EXPLOITED`)
4. 패치 구현은 `ValueError`로 거부하고 marker 미생성(`BLOCKED`)

패치 핵심:
- `urllib.parse.urlsplit` 기반 엄격 검증 (`https` + hostname 필수)
- 쉘 메타문자 차단
- `shell=False` + 명시적 argv 리스트만 사용

참고: `CVE-2025-6514`

