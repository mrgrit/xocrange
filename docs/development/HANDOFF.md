# 인계 (2026-12-08, 같은 날 오후 갱신)

다른 계정·다른 세션이 이어서 일할 수 있게 적은 현재 상태다. 규칙은 각 저장소의 `CLAUDE.md`, Core 표준은
[CORE-STANDARD.md](CORE-STANDARD.md), 진행 상태는 [ROADMAP-STATUS.md](ROADMAP-STATUS.md)가 정본이고 이 문서는 그 위의 요약이다.
비밀번호·토큰·키는 여기 없다(개발 VM의 세션 메모리와 각 장비의 `/etc/xocrange*`에 있다).

## 저장소 (모두 `main`, 푸시됨, 작업 트리 깨끗함)

| 저장소 | 로컬 | HEAD | 무엇 |
|---|---|---|---|
| `mrgrit/xocrange` | `~/xocrange` | 이 문서를 넣은 커밋 | Core/Community |
| `mrgrit/xocrange_jointforce` | `~/xocrange_jointforce` | `fef4435` | Joint Force: 운영자 모듈, MCP 도구 서버 |
| `mrgrit/experience_graph_mcp` | `~/experience_graph_mcp` | `64db3f6` | Experience Graph(검증된 경험 0.2.0) |
| `mrgrit/xocrange_plan` | `~/xocrange_plan` | `0c09ce8` | 정본 계획 |
| `mrgrit/xocrange_livefire` | `~/xocrange_livefire` | `4deb7df` | Live Fire(Range Control) |
| `mrgrit/xocrange_cloud` | `~/xocrange_cloud` | `8b944b6` | 클라우드 실습(M20) |
| `mrgrit/xocrange_network` | `~/xocrange_network` | `1c8bcf2` | 네트워크 시뮬레이터(Core에 사본으로 들어감) |

다른 세션도 같은 저장소에 올린다. 올리기 전에 `git pull --rebase`.

## 장비

| 장비 | 주소 | 상태 |
|---|---|---|
| 개발 VM | 192.168.16.100 | 소스·시험. 여기 Core 설치본은 더 올리지 않는다 |
| 수업용 미니 PC 1호 | 192.168.12.110 | 릴리스 `xocrange-core-20261208-40bd8b6`(2026-12-08). 수업 중에는 올리지 않는다 |
| 시험용 미니 PC 2호(전체 옵션 표준) | 192.168.12.111 | 릴리스 `xocrange-core-20261208-40bd8b6`, 모듈 m15-assessor·m15-notes·m4-facility, 클라우드 실습 설치. 소유자도 직접 올린다 |
| 시험용 미니 PC 3호(Live Fire 모든 옵션) | 192.168.12.112 | 2026-12-08 새로 설치. 릴리스 `xocrange-core-20261208-40bd8b6`, 등록 `core3.lab`, 모듈 3개, 클라우드 `cloud.core3.lab:4567` |
| 미니 PC 4호(`xoc-jf1`, **Joint Force 공식 장비** — 소유자 2026-12-15) | 192.168.12.113 | 릴리스 `xocrange-core-20261218-1a041cf`(2026-12-18, 8F가 실제 에이전트 정의를 그림), 운영자 모듈 0.1.27(2026-12-18, 기록 재생 버튼 상단 막대, 에이전트 이름 `xoc-collector`·`xoc-executor`·`xoc-verifier`, 느린 호출이 실행기 훅을 막지 않음; 에이전트마다 칸·보고 있는 화면은 다시 찾아가지 않음 JF ADR 0012, 멈춤·말 걸기·대상 잠금 JF ADR 0011, 2026-12-17, 보안 장비 규칙 변경·operator 계정 JF ADR 0007, 작업 요청·보고 JF ADR 0008, 설비 조작과 되돌리기 어려운 변경의 8F 승인 JF ADR 0009, 호출한 에이전트 기록·서브에이전트 한도·실시간 커서 JF ADR 0010). 8F 요청은 개발 VM의 사용자 서비스 `jf113-runner`가 `claude -p`로 실행, 설비 모듈 m4-facility 0.2.0(라이선스 `lic-9b0c2d5529c181e2`, 2027-01-15), 실습 클라우드 `4cb5c57`(`cloud.jf1.lab:4567`, 학습자·에이전트 계정 각 1), Live Fire 등록 `jf1.lab`, Joint Force 라이선스(2027-01-13), 운영자 모듈 0.1.6(도구 서버에 `siem`·`dc`·`soc`·`academy`·에이전트 정의). 개발 중에는 묻지 않고 올린다(소유자 2026-12-15), 실행기. 에이전트는 개발 VM `~/jf-113/`에서 붙인다(Joint Force `docs/development/JF-TEST-MINIPC4.md`). 개발 순서는 Joint Force `docs/development/JF-DEV-PLAN.md`. 옛 등록 `lf1.lab` 파일은 `/etc/xocrange/livefire.lf1-20261214` |
| Joint Force 시험 Core | 192.168.16.52 | Joint Force 라이선스(2026-12-20 만료). Core는 `main` `dda2b48` 소스 설치(2026-12-15, ADR 0029), 운영자 모듈 0.1.8. SIEM은 2026-12-15에 다시 비웠다. 시험용이라 공간이 모자라면 SIEM·보안 장비 로그를 지워도 된다(소유자 2026-12-15) |
| Range Control | 192.168.16.101 | Live Fire. `backups/forensic-20261206/`은 소유자 말 없이 지우지 않는다 |
| 클라우드 서버 | 192.168.16.250 | 클라우드 실습 개발용 |
| 시험 PC | 192.168.16.99 | 브라우저 확인용(`~/xc-browser/.venv`) |

`xoc update` 전에: `sudo xoc siem status`에 `store_full`이 없고 `sysmon_source_lag_seconds`가 90 미만인지, 이미 도는 `xoc update`가
없는지, 한 시간 동안 그 장비를 쓸 사람이 없는지 본다. 설치는 한 번에 한 대만 한다.

## 방금까지 한 일: Joint Force = 모든 기능에 MCP

소유자 지시(2026-12-08): xOC Range의 모든 기능(클라우드, 네트워크, 데이터센터, 보안관제, 공방전, 아카데미)을 에이전트가 MCP로 쓸 수
있게 하고, Claude·Codex·오픈웨이트 모델이 모두 붙게 한다. Claude부터 시험한다. 결정과 검증은 `xocrange_jointforce`의
`docs/adr/0003-tool-server-mcp.md`(도구 서버), `docs/adr/0004-verified-experience.md`(검증된 경험), 쓰는 법은 `toolserver/README.md`.

| 영역 | 상태 |
|---|---|
| 네트워크 시뮬레이터 `net_` 16개 | 실행 검증(Claude sonnet·haiku, gpt-oss:20b) |
| 데이터센터 `dc_` 6개, 보안관제 `soc_` 4개, 아카데미 `academy_` 5개 | 읽기만. 실행 검증(시험용 미니 PC 2호의 Core, Claude) |
| 클라우드 실습 `cloud_` 6개 | 실행 검증(에이전트 전용 계정 `jf-agent`, Claude). 명령·코드 실행 호출은 거절 |
| SIEM 검색 `siem_` 4개 | 실제 SIEM에서 실행 검증(192.168.16.52). 모듈 0.1.1로 설치한 형태도 실행 검증(HTTP MCP, 호출 기록의 SIEM 저장) |
| 공방전 `battle_` | **만들지 않았다.** 학생 계정은 자기 공방전만 보고, 순위 답에 학습자 이름·이메일이 있다(ADR 0003 표) |

공용 인프라를 바꾸는 도구(방화벽 정책 적용, 설비 조작, 장애 주입)는 목록에 있지만 호출로 실행되지 않는다(`approval_required`).
에이전트는 셸을 받지 않는다. 호출마다 기록이 남는다.

약한 모델의 품질(ADR 0004): 채점을 통과한 실행만 절차와 함께 Experience Graph에 남기고 다음 에이전트가 랩을 열 때 준다.
gpt-oss:20b로 조건마다 한 번씩만 쟀다(경험 없이 29·29·14, 비슷한 랩의 경험 30, 같은 랩의 경험 14와 30, 만점 30). **효과가 있다고
말할 수 있는 측정이 아니다.** 조건마다 5회 이상, 랩 여러 개가 필요하다. 모델 서버가 매우 느려 소유자가 "너무 많이는 하지 말라"고 했다.

## 다음에 할 일 (순서는 내 제안, 소유자가 정한 것 아님)

0. 근거 서비스 수정(`40bd8b6`)은 2026-12-08 미니 PC 1·2·3호에 설치했다. 공개 저장소 게시는 소유자 차례다.
1. (끝남) SIEM 도구의 설치 형태 검증. 192.168.16.52의 SIEM을 비운 뒤(소유자 결정) 운영자 모듈 0.1.1 업그레이드가 exit 0, HTTP MCP로 도구 4개
   정상, 호출 기록이 SIEM에 들어감(Joint Force ADR 0003). 이어서 Core를 `main` `9733174` 소스로 업데이트(exit 0): 근거 서비스 누수가 고쳐졌다
   (도구 호출 30번 전후 열린 파일 수 5 → 5). 업그레이드 실패 때의 사본 두 개(failed-state 9.0 GB, 업그레이드 전 복구 지점)는 개발 VM
   `~/xoc-backups/`에 해시 확인 뒤 보관했다. 필요 없어지면 지워도 된다.
2. (Codex는 이 개발 환경에서 쓸 수 없다 — 소유자 2026-12-08) gpt-oss:120b는 해 봤다: 네트워크 랩 세 조건 모두 만점, 설치된 SIEM 도구로 질문 세 개(Joint Force ADR 0003·0004). 다음은 120b가 경험 없이 틀리는 더 어려운 랩으로 경험의 효과를 재는 것.
3. 공방전 도구: 에이전트 전용 계정을 강사가 관전자로 넣는 길, 이름·이메일을 뺀 순위. Range Control 쪽 변경이 필요하다.
4. 검증된 경험 측정 늘리기(위의 조건으로). 오래된 경험을 무효로 하는 방법, Experience Graph 데이터베이스를 둘 곳은 아직 정하지 않았다.
5. (끝남) 수업용 미니 PC 1호 최신 릴리스 반영.
6. 계획 이미지 `xocrange_plan/visuals/master-plan/01-vision.png` 다시 그리기(SVG·JSON 원본은 고쳤다. Pillow와 Noto Sans CJK가 있는 장비에서
   `scripts/render_plan_images.py`).
7. 운영자 모듈의 "시험 제안" 문구(옛 "그림자 제안")는 192.168.16.52에 0.1.1로 반영됐다(화면 확인은 안 함).
8. 클라우드 점검 `scripts/smoke.py`의 `instance-and-alb`는 중앙 서버의 이름 관문을 거친다. Core 옆 클라우드(미니 PC)에서는 관문이 없어
   실패한다(공인 주소로 직접 부르면 된다 — CORE-STANDARD.md 2026-12-08 미니 PC 3호 기록). 점검을 Core 옆 클라우드에 맞게 고친다.

## 소유자 결정을 기다리는 것

- 2026-12-06에 Range Control에서 지워진 기록을 원본 사본에서 되살릴지(내 추천: 사본만 보관).
- 화이트보드를 공식 Excalidraw 패키지로 넣을지(내 추천: 넣는다).
- kt66에는 있고 xOC Range에는 없는 것들의 구현 순서([KT66-GAP-2026-12-06.md](KT66-GAP-2026-12-06.md)).
- 네트워크 시뮬레이터 랩 160개를 모두 Community에 넣을지.
- 시설 훈련에서 에이전트의 설비 조작을 `change`로 둘지 `practice`로 볼지(ADR 0003 "열린 것").
- 평가·피드백 재설계는 소유자가 미뤘다. 시키기 전에는 시작하지 않는다.

## 일하는 방식 (소유자가 정한 것)

- 답은 한국어, 맨 위에 결론. 보고는 정해진 한 가지 모양(결론 한 줄 / **한 일** / **확인**(검증됨·미확인) / **필요한 결정**), 12줄 안팎.
- 검증하지 않은 것을 완료로 쓰지 않는다. 실패·미확인·공용 서버 변경·내 실수는 빼지 않는다.
- 화면과 문서에는 현업에서 쓰는 말만 쓴다. 영어 용어의 직역(궤적, 영수증, 그림자 운영, 환류)과 내부 코드명은 쓰지 않는다.
- 공개 저장소(`mrgrit/hack_ir_release`)에 릴리스를 올리는 일은 소유자가 한다.
- 192.168.16.128/25는 학과 실습 주소라 쓰지 않는다. 학과 방화벽(192.168.16.1)은 바꿀 수 없다.
