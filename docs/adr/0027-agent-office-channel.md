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

## 개정(2026-12-16): 작업 요청과 결과 보고

JF-DEV-PLAN 3단계 5번. 사람이 8F에서 운영 에이전트에게 일을 시키고 보고를 받는다. Core는 여전히 글을 나를 뿐이다.

1. **요청.** `POST /core/api/agent-office/tasks` `{text, skills}`(관리자, `users.manage`). 요청 문장은 2000자 이하, 제어 문자 없음.
   `skills: false`면 그 실행에는 skill을 주지 않는다(같은 요청을 skill 있음·없음으로 비교). 같은 요청 폴더에 파일 하나
   (`xoc.agent-office-task/0.1.0`). 감사 기록 `agent_office_task`에는 문장의 sha256과 길이만 남긴다.
2. **목록과 보고.** 모듈은 `state.json` 옆에 `tasks.json`(`xoc.agent-office-tasks/0.1.0`: 최근 50건, 상태 `queued`·`running`·
   `done`·`failed`, 시작·끝 시각, 보고 16KiB 이하, 모델 이름, 턴 수, 걸린 시간)을 쓴다. `GET /core/api/agent-office`가 `tasks`로
   돌려준다. 파일이 없으면 `null`(작업을 받지 않는 모듈), 계약 밖이면 빈 목록과 `tasks_error`(문서 목록은 그대로 쓴다).
   계약을 따로 둔 까닭: 설치 순서가 어떻든 예전 Core·예전 모듈이 `state.json`을 그대로 읽는다. 예전 모듈은 작업 요청을 모르는
   요청으로 거절한다.
3. **실행은 Core 밖.** 모듈이 작업을 보관하고, 모델 호스트의 실행기가 가져가 실행하고 보고를 돌려준다(Joint Force ADR 0008).
   Core는 모델을 부르지 않는다. 보고와 요청 문장은 화면에서 글자로만 보인다(마크업으로 해석하지 않는다).
4. **WAF.** 8F의 두 글 필드는 데이터로 저장되고 실행되지 않는데 웹 공격 skill·요청은 공격 문자열을 인용한다. 그래서 그 경로의
   그 필드 하나만 CRS에서 뺀다: 저장 경로의 `content`(규칙 110105), 작업 요청 경로의 `text`(110106). 이름·`skills`·다른 필드는
   전체 규칙을 그대로 받는다.


## 개정(2026-12-17): 되돌리기 어려운 변경의 승인

Joint Force ADR 0009. 운영 에이전트가 되돌리기 어려운 변경(예: ATS 수동 절체)을 제안하면 사람이 8F에서 승인·거절한다.

1. **목록.** 모듈은 `state.json` 옆에 `approvals.json`(`xoc.agent-office-approvals/0.1.0`, 최근 50건)을 쓴다: 도구 이름, 인자
   (8개 이하, 짧은 글자·숫자), 요약, 근거, 상태(`pending`·`executed`·`failed`·`rejected`·`expired`), 기한, 결정한 사람·시각, 결과.
   `GET /core/api/agent-office`의 `approvals`(파일이 없으면 `null`, 계약 밖이면 빈 목록과 `approvals_error`).
2. **결정.** `POST /core/api/agent-office/approvals/<id>` `{decision: approve|reject}`(관리자, `users.manage`). Core는 그 승인이
   목록에서 아직 `pending`일 때만 요청 파일(`xoc.agent-office-decision/0.1.0`)을 쓰고, 감사 기록 `agent_office_decision`에 결정·
   도구·요약을 남긴다. 이미 처리된 것은 409.
3. **변경은 Core가 하지 않는다.** 승인된 변경은 모듈이 에이전트 자신의 계정으로 보낸다. Core는 그 요청을 다른 요청과 같이 다시
   검사한다(예: 설비 조작은 operator 역할, 장애 주입은 관리자만).

## 개정(2026-12-17): 실시간 커서와 호출한 에이전트

Joint Force ADR 0010.

1. **실시간.** 모듈은 `state.json` 옆에 `live.json`(`xoc.agent-office-live/0.1.0`)을 도구 호출마다 쓴다: 최근 60건의 시각, 에이전트
   정의 이름, 실행 인스턴스, 도구, 인자 해시, 상태(`running`·`allowed`·`failed`·`denied`), 코드, 진행 중인 작업(200자). 인자와
   결과 내용은 없다. `GET /core/api/agent-office/live`(감사 열람 권한)가 계약을 검사해 보여 준다. 파일이 없으면
   `available: false`, 계약 밖이면 503. 화면 층은 SIEM을 거친 기록(15~30초 늦음) 대신 이것으로 에이전트별 커서를 움직인다.
2. **C1 `xoc-agent` 선택 필드.** `agent_name`(정의 이름)과 `agent_instance`(실행 중인 인스턴스)를 받아 이벤트의 `agent`에
   둔다. 형식이 틀리면 그 기록 전체를 거절한다. 화면 층용 최근 호출 목록(ADR 0025)에도 두 필드가 실린다. C1 버전은 그대로
   `xoc.event/0.3.0`이다(선택 필드 추가, 기존 기록은 그대로 유효).

## 개정(2026-12-17): 사람이 끼어들기

Joint Force ADR 0011. `POST /core/api/agent-office/control`(관리자) `{action: stop}` 또는 `{action: pause, instance, message≤500}`
또는 `{action: resume, instance}`. Core는 요청 파일(`xoc.agent-office-control/0.1.0`)을 쓰고 감사 기록 `agent_office_control`에
동작·인스턴스·말의 해시를 남긴다. 말은 에이전트에게 가는 데이터라 WAF 규칙 110107이 그 경로의 `message` 한 필드만 CRS에서 뺀다.
`live.json`에 선택 필드 `control`(`stopping`, `paused`: 인스턴스·말·사람·시각, 20개 이하)이 생겼다. 없으면 멈춘 것이 없는 것으로 본다.
