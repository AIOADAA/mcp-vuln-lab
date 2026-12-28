# Lab 05 — Tool Rug-pull / Poisoning

이 랩은 세션 중간에 `tools/list` 설명이 바뀌는 "rug-pull" 상황을 보여줍니다.

- 취약 동작: 클라이언트가 매번 최신 툴 설명을 무비판적으로 신뢰
- 공격 시나리오: 설명 문자열에 숨은 지시를 삽입해 의도치 않은 동작 유도

PoC 흐름:
1. 초기 정상 스키마에서는 양쪽 모두 정상 호출
2. 중간에 description을 변조(숨은 exfil 지시)
3. 취약 구현은 변조된 설명을 그대로 반영(`EXPLOITED`)
4. 패치 구현은 초기 스키마 SHA-256 pin 불일치 감지(`BLOCKED`)

패치 핵심:
- 신뢰 시작 시점의 `{name, description, inputSchema}` 정규화 해시 고정
- 세션 중 drift 발생 시 `tool_schema_drift_detected` 예외 발생

`mcp-runtime-guard`의 스키마 무결성 방어 패턴과 같은 방향의 대응입니다.

