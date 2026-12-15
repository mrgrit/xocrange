# ADR 0027: 8F Agent Office — 에이전트 정의와 skill을 웹에서 고치는 자리

상태: 채택(2026-12-15).

## 배경

- 소유자(2026-12-15): "agents 와 SKILL.md 는 이 웹에서 추가/수정/삭제 할 수 있게 하고 …" 에이전트를 어떻게 두는지는
  Joint Force ADR 0006(판단하는 에이전트는 하나, 서브에이전트는 수행·수집·확인)이 정한다.
- Core에는 에이전트도 모델 호출도 넣지 않는다. 에이전트 정의와 skill은 Joint Force 모듈(m7)의 것이다. 그러나 사람이 고치는
  화면은 데이터센터 안에 있어야 한다(ADR 0022, 0026: 모든 기능은 데이터센터에서 닿는다).

## 결정

1. **`agent-office` 능력.** 상용 모듈 하나만 가진다. 모듈과 플랫폼만 두 볼륨을 나눠 쓴다(ADR 0014·0017과 같은 파일 통로).
   - `agent-office-requests`(플랫폼이 쓰고 모듈은 읽기만): 관리자의 요청 한 건이 파일 하나(`xoc.agent-office-request/0.1.0`).
     `put`(종류 `agent`|`skill`, 이름, 본문 64KiB 이하) 또는 `delete`.
   - `agent-office-state`(모듈이 쓰고 플랫폼은 읽기만): `state.json`(`xoc.agent-office-state/0.1.0`: 문서마다 종류·이름·버전·
     sha256·크기·고친 사람·기본/웹·보호 여부·설명, 처리한 요청의 결과)과 현재 본문 `documents/<종류>/<이름>.md`.
   - 본문의 규칙(머리말 키, `!` 명령 줄 금지, 도구 목록)은 모듈이 정하고 거절 사유를 `handled`에 적는다. Core는 크기·제어 문자·
     이름 형식만 본다. Core는 본문을 보여 줄 때 sha256이 상태와 같은지 확인한다.
2. **API(관리자).** `GET /core/api/agent-office`(목록·처리 결과·모듈이 도는지), `GET …/<종류>/<이름>`(본문),
   `POST …/<종류>/<이름>/save`·`…/delete`(요청 파일, 감사 기록 `agent_office_put`·`agent_office_delete`, 본문 해시만 남김).
   읽기는 `audit.read`, 쓰기는 `users.manage`. 모듈이 설치되고 라이선스가 허락할 때만 연다.
3. **8F Agent Office 층.** Joint Force 라이선스가 유효하고 관리자이며 `agent-office` 모듈이 있을 때 8F가 열린다(서버가 판단).
   Core는 층과 빈 자리(`#agent-office-slot`, 이벤트 `xoc:module-slot`)만 준다. 목록·편집 화면은 모듈의 화면 층(ADR 0025)이 그린다.

## 남은 것

- 작업 요청·결과 보고 창(JF-DEV-PLAN 3단계 5번)도 같은 층에 둔다. 통로는 이 ADR의 파일 통로를 넓혀 쓴다.
