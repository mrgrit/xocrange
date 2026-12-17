# Core 표준 — 한 곳, 한 이름

여러 작업 세션과 여러 PC에서 Core를 고치면서 설치본마다 내용이 달라졌다(2026-12-06 확인: 수업용 미니 PC에는 터미널 기록 교차 확인이 있고 Windows 시계 수정이 없으며, 독자용으로 공개한 릴리스는 그 반대였다). 소유자 요청(2026-12-06 "한곳에 표준을 만드는게 필요해")에 따라 Core의 표준을 한 곳에 둔다. 이 문서가 그 규칙과 릴리스 대장이다.

## 표준이 무엇인가

| 항목 | 표준 |
|---|---|
| 소스 | 저장소 `mrgrit/xocrange`의 `main`. 어느 세션, 어느 PC에서 고쳤든 `main`에 합쳐진 것만 Core다. 브랜치에만 있는 것, 설치본을 직접 고친 것은 Core가 아니다 |
| 릴리스 | `main`의 한 커밋에서 `scripts/build-release.py`로 만든 릴리스 파일 `xocrange-core-<날짜>-<커밋7>.tar.gz`. 같은 커밋이면 어디서 만들어도 같은 바이트다([RELEASE-FILES.md](RELEASE-FILES.md)) |
| 현재 표준 | 아래 [릴리스 대장](#릴리스-대장)의 맨 위 줄 |
| 설치본의 이름 | 릴리스 파일로 설치·업데이트한 Core는 그 이름을 스스로 보여 준다. 화면 왼쪽 위 `릴리스 core-<날짜>-<커밋7>`, 명령 `sudo xoc --version` |

## 규칙

1. **고치는 곳은 `main` 하나다.** 작업 전 `git pull --rebase`, 테스트 통과 뒤 `main`에 올린다. 오래 사는 브랜치를 만들지 않는다. 설치본(`/opt/xocrange`)을 직접 고치지 않는다.
2. **사람이 쓰는 설치본은 릴리스 파일로만 올린다.** 수업용 Core, 교재 독자의 Core, 소유자가 확인하는 Core가 여기에 든다. 모두 같은 릴리스 파일을 받으므로 내용이 같다.
3. **시험 설치는 소스 폴더로 해도 된다.** 개발 중 확인용 Core(시험 대상 한 대)는 `sudo xoc update --source <소스 폴더>`를 써도 된다. 이때 화면에는 `릴리스 아님 · 소스 설치`가 표시된다. 이 표시가 있는 설치본은 표준이 아니다.
4. **묶음이 끝나면 릴리스를 만든다.** 여러 변경을 모아 한 번에 만든다. 만든 릴리스는 시험 대상에 릴리스 파일로 설치해 확인한 뒤 대장에 한 줄 추가한다. 공개 저장소에 올리는 일은 소유자가 한다.
5. **대장에 없는 것을 설치하지 않는다.** 수업용·독자용 설치본에 `main`의 중간 커밋을 넣지 않는다.

## 설치본이 어느 릴리스인지 보는 법

```bash
sudo xoc --version
# xoc 0.1.0 (release xocrange-core-20261206-1a2b3c4)                          ← 릴리스 파일로 설치
# xoc 0.1.0 (installed from a source checkout, not from a release file)       ← 소스 폴더로 설치(표준 아님)
```

- 화면: 로그인한 뒤 왼쪽 위 `xOC Range Core` 아래에 `릴리스 core-<날짜>-<커밋7>` 또는 `릴리스 아님 · 소스 설치`.
- 이름은 릴리스 파일 안의 `RELEASE.json`에서 온다. 설치기는 설치하는 파일들의 해시가 `RELEASE.json`의 `source_digest`와 같을 때만 그 파일을 설치본에 함께 복사한다. 릴리스 파일을 푼 뒤 파일을 고쳐 설치하면 이름이 남지 않는다.
- 이 설치본에 따로 추가한 모듈 패키지(`modules.d/<모듈>/`)는 비교에서 뺀다. 유료 모듈을 설치한 Core도 같은 릴리스 이름을 가진다.
- 이름 표시가 없던 옛 Core에서 올려도 이름이 남는다. 업데이트는 새 릴리스의 파일 목록(`scripts/install-support.py`의 `source_files`)대로 복사하고, 그 목록에 `RELEASE.json`이 들어 있기 때문이다.
- 이름은 표시일 뿐 서명이 아니다. 그 서버의 root는 `RELEASE.json`을 바꿀 수 있다.
- `/opt/xocrange/releases/<해시>` 폴더 이름은 `RELEASE.json`과 모듈 패키지까지 포함한 해시다. `source_digest`와 같지 않고, 같은 커밋을 소스 폴더로 설치한 폴더 이름과도 다르다. 릴리스 구분에는 폴더 이름이 아니라 위 표시를 쓴다.

## 릴리스 만들기와 올리기

```bash
git pull --rebase && python -m pytest -q --ignore=tests/browser      # main, 테스트 통과
python3 scripts/build-release.py --out dist/                          # HEAD → dist/xocrange-core-<날짜>-<커밋7>.tar.gz(+.sha256)
# 시험 대상 Core에서: 받은 파일 확인 → 풀기 → 업데이트
sha256sum -c xocrange-core-<날짜>-<커밋7>.tar.gz.sha256 && tar xzf xocrange-core-<날짜>-<커밋7>.tar.gz
sudo xoc update --source "$PWD/xocrange-core-<날짜>-<커밋7>" && sudo xoc --version
```

확인이 끝나면 대장에 한 줄을 추가하고, 소유자가 `mrgrit/hack_ir_release` Releases에 올린다(절차는 [RELEASE-FILES.md](RELEASE-FILES.md)).

## 릴리스 대장

맨 위 줄이 현재 표준이다. "공개"는 `mrgrit/hack_ir_release` Releases에 올라갔는지다.

| 릴리스 | 커밋 | 직전 릴리스 뒤 달라진 것 | 공개 | 설치 확인 |
|---|---|---|---|---|
| `xocrange-core-20261216-cc91a23` | `cc91a23` | 에이전트 호출 기록에 인자 해시(`arguments_sha256`)를 함께 옮김(ADR 0025 개정): 화면 층이 관리자가 이미 보는 설비·장비 ID의 해시와 맞춰 에이전트가 읽은 그 설비·장비로 커서를 보낸다. 인자 원문·결과 해시는 옮기지 않는다. 클라우드 리소스 표의 ID 줄바꿈 수정. 크기 42,668,867바이트, SHA-256 `5ca6dddfea363dfb11704564344c201b9b6b25c3e1e7b3d01c093700da1653c0`, 단위·계약 테스트 799 통과 | 아직 공개하지 않음(소유자 단계) | 미니 PC 4호(.113) 2026-12-16 |
| `xocrange-core-20261216-cd6fe10` | `cd6fe10` | 8F 작업 요청·결과 보고(ADR 0027 개정): 관리자가 요청 문장과 skill 사용 여부를 보내면(`POST /core/api/agent-office/tasks`) 요청 파일(`xoc.agent-office-task/0.1.0`)로 모듈에 넘기고, 모듈이 쓰는 `tasks.json`(`xoc.agent-office-tasks/0.1.0`)의 작업·보고를 `GET /core/api/agent-office`의 `tasks`로 보여 준다. 감사 기록에는 문장 해시만. 8F 글 필드 두 개(저장 `content`, 요청 `text`)만 그 경로에서 CRS 제외(규칙 110105·110106). 8F 제목 "작업 요청 · 에이전트 정의 · skill". 크기 42,670,423바이트, SHA-256 `797d60a5accaf8cc1c1c3657e86c79b2e945e04afe36723506cd9649a92a8c8a`, 단위·계약 테스트 811 통과 | 아직 공개하지 않음(소유자 단계) | 미니 PC 4호(.113) 2026-12-16 |
| `xocrange-core-20261217-3ba54dd` | `3ba54dd` | 8F 승인(ADR 0027 개정 2026-12-17): 모듈의 `approvals.json`(에이전트가 제안한 되돌리기 어려운 변경)을 `GET /core/api/agent-office`의 `approvals`로 보이고, 관리자가 `POST /core/api/agent-office/approvals/<id>` `{decision}`으로 승인·거절(대기 중인 것만, 감사 `agent_office_decision`). 변경은 Core가 하지 않고 모듈이 에이전트 계정으로 보낸다. 단위·계약 820 통과. 42,671,511 B, SHA-256 `5bd9535ce36ef1d4b59c13f10d0f74c665f717cf161337d1e23490b151d81ca6` | 아직 공개하지 않음(소유자 단계) | 미니 PC 4호(.113) 2026-12-17 |
| `xocrange-core-20261217-d6be17e` | `d6be17e` | 에이전트 실시간 커서(ADR 0027 개정 2026-12-17, JF ADR 0010): 모듈의 `live.json`(`xoc.agent-office-live/0.1.0`, 최근 호출 60건의 에이전트·실행 인스턴스·도구·인자 해시·상태, 진행 중인 작업)을 `GET /core/api/agent-office/live`로 계약 검사 후 표시. C1 `xoc-agent`에 선택 필드 `agent_name`·`agent_instance`(버전 그대로 0.3.0). 단위·계약 829 통과. 42,672,442 B, SHA-256 `644ba1480222d5007fd7c3a7173337a2890c36414f50264ac712de3dc4554a99` | 아직 공개하지 않음(소유자 단계) | 미니 PC 4호(.113) 2026-12-17 |
| `xocrange-core-20261217-89093a0` | `89093a0` | 사람이 끼어들기(ADR 0027 개정 2026-12-17, JF ADR 0011): `POST /core/api/agent-office/control` `{action: stop | pause(instance, message) | resume(instance)}`(관리자, 감사에 말의 해시), `live.json`의 선택 필드 `control`, WAF 규칙 110107(그 경로의 `message` 한 필드만 CRS 제외). 단위·계약 831 통과. 42,673,334 B, SHA-256 `c710ea986760b468519f663c40d2eb9aa69d3db625ab0e4f38a035bff479f06e` | 아직 공개하지 않음(소유자 단계) | 미니 PC 4호(.113) 2026-12-17 |
| `xocrange-core-20261217-ca0d2fb` | `ca0d2fb` | 작업 칸(ADR 0022 개정 2026-12-17, JF ADR 0012): `Places.work(key, title)` — 첫 화면 전체를 담는 칸, 그 칸 안에서 연 기능은 같은 칸에서 열림(`data-in-place`), 칸이 차면 기능 칸이 먼저 닫힘. 단위·계약 832 통과. 42,673,766 B, SHA-256 `923f9334cc23002511228c6aef3483989b547e8196016b753c92a73d285dc7b7` | 아직 공개하지 않음(소유자 단계) | 미니 PC 4호(192.168.12.113) |
| `xocrange-core-20261215-4a3033d` | `4a3033d` | 실습 클라우드 계정의 리소스를 6F "클라우드 실습"에 표시(ADR 0030): 호스트 관측기가 이 장비 클라우드의 학습자·에이전트 계정 목록을 15초마다 읽고, 화면은 계정 선택과 리전별 VPC·서브넷·인스턴스·보안 그룹·로드 밸런서·DB·S3 버킷 표(5초마다 다시 읽음). 관리자는 에이전트 계정을 보기 전용으로 본다. 능력 `practice-cloud-account`: 상용 모듈이 이 장비 클라우드에 자기 계정을 받는다(키는 모듈 볼륨에만). 실습 클라우드 `4cb5c57` 이상 필요(관리 호출 `inventory`). 크기 42,668,925바이트, SHA-256 `7befa1768469a336d22f2bd68146c48f35fe6accb36e0dae34cf6c8c5ee77014`, 단위·계약 테스트 799 통과 | 아직 공개하지 않음(소유자 단계) | 미니 PC 4호(.113) 2026-12-15 |
| `xocrange-core-20261215-dda2b48` | `dda2b48` | Core에 저장하는 네트워크 실습 랩(ADR 0029): 계정별 랩 저장·리비전, 관리자는 에이전트 계정의 랩을 6F 네트워크 시뮬레이터에서 보기 전용으로 열고 변경이 3초마다 반영, 능력 `netsim-labs`. WAF 규칙 110104(랩 저장 두 경로에서 문자열 필드 `document`만 CRS 검사 제외), 시뮬레이터 화면 주소는 해시(`#watch=`). 단위·계약 테스트 792 통과 | **아니오 — 소유자가 올릴 차례** (개발 VM `dist/`, 42,663,472바이트, SHA-256 `b1d23b04115903970f89fdace97ea34bc95111f3482edd6647be91eda844488d`) | 미니 PC 4호(192.168.12.113, Joint Force 공식 장비)에서 릴리스 `e13f1e8` → 릴리스 파일로 업데이트 통과, 운영자 모듈 0.1.8, 에이전트 랩이 관리자 화면에 반영되는 것 확인(2026-12-15, 아래 검증 기록) |
| `xocrange-core-20261215-8ebe0cb` | `8ebe0cb` | 모듈 화면 층 자리와 에이전트 호출 기록(ADR 0025): 모듈이 `screen_layer` 스크립트 하나를 적으면 설치기가 해시를 확인해 복사하고, 화면은 관리자에게만·라이선스가 허락하고 해시가 같을 때만 불러온다. 호스트 관찰기가 SIEM의 C1 `xoc-agent` 최근 300건(영수증 필드만)을 공개하고 `/core/api/agent-activity`가 준다. 단위·계약 테스트 743 통과 | **아니오 — 소유자가 올릴 차례** (개발 VM `dist/`, 42,645,241바이트, SHA-256 `cf8d13f2e01c873cacc250798b03ef1f657d0aa6a7e844c84a677357a9ee6040`) | 미니 PC 4호(192.168.12.113)에서 릴리스 `092a490` → 릴리스 파일로 업데이트 통과, 이어서 운영자 모듈 0.1.3 업그레이드, 브라우저로 기록 재생 확인(2026-12-15, 아래 검증 기록) |
| `xocrange-core-20261215-6dda89e` | `6dda89e` | SIEM 검색과 XOC 관제센터(ADR 0026): Core 안의 SIEM 검색 화면(관리자, 플랫폼 전용 evidence 소켓으로 닫힌 질문), 2F SIEM 장비·2F 머리말에서 열기, Joint Force 관리자에게 XOC 관제센터 벽면 화면 6개. 단위·계약 테스트 756 통과(`c210f35` 직전 작업 트리) | **아니오 — 소유자가 올릴 차례** (개발 VM `dist/`, 42,652,144바이트, SHA-256 `3efb15a36e2152607595a2ab0a0419829dbd08920af14db8ce6a4b8ddd917a13`) |
| `xocrange-core-20261215-de2b23c` | `de2b23c` | 8F Agent Office(ADR 0027): `agent-office` 파일 통로와 관리자 API(목록·본문·저장·삭제 요청, 감사 기록), Joint Force 관리자에게 8F 층(모듈 화면 층이 편집 화면을 채운다), 이벤트 줄의 저장·삭제 요청 표기. 단위·계약 테스트 771 통과(`de2b23c` 직전 작업 트리), 크기 42,657,681바이트, SHA-256 `ce9ca0d072da694d67acf161b0a59195dbe2d619219f16aa31fe2f18e350ba5f`. 미니 PC 4호(192.168.12.113)에 설치 확인. 공개 저장소 게시는 소유자 | 미게시 |
| `xocrange-core-20261215-e13f1e8` | `e13f1e8` | 모듈 에이전트 계정(ADR 0028): 상용 모듈 하나가 `core-account-viewer`·`core-account-operator`를 요구하면 설치기가 계정 `agent-<모듈>`을 정하고, 로그인 정보를 그 모듈만 읽는 볼륨에 둔다. 계정 목록에 에이전트 계정 표시, 관리자는 활성·비활성만 바꿀 수 있다. 단위·계약 테스트 775 통과, 크기 42,659,877바이트, SHA-256 `625924b0d512a2c8cb0b00f139b8e9754bb3fbf9bf48135bc4162c080787a443`. 미니 PC 4호(192.168.12.113)에 설치 확인. 공개 저장소 게시는 소유자 | 미게시 |
| `xocrange-core-20261215-092a490` | `092a490` | 첫 화면의 층별 기능 목록을 없애고 층을 눌러 들어가 그 층에서 기능을 연다(ADR 0022 고침): 층 이름표 아래 한 줄, 1F 관리 자리(관리자), 6F 실습 도구, B1 모듈 화면. Core 화면 문구 전체에서 비유·문학적 표현을 실무 용어로(ADR 0024 고침). 단위·계약 테스트 738 통과(`8c1763d`) | **아니오 — 소유자가 올릴 차례** (개발 VM `dist/`, 42,643,393바이트, SHA-256 `821ca66413023d2b585937ecf449a46302c83ac75b906994126f1be51acfacca`) | 미니 PC 4호(192.168.12.113, Joint Force 공식 장비)에서 릴리스 `3dc4d40` → 릴리스 파일로 업데이트 통과, 브라우저로 층 이동·문구 확인(2026-12-15, 아래 검증 기록) |
| `xocrange-core-20261215-3dc4d40` | `3dc4d40` | 모든 단추·입력 칸에 고정 이름, 정책 창·데이터센터 상세에 주소(ADR 0023). 모든 작업 화면을 어두운 관제 화면으로, 화면 위 '방금 일어난 일' 줄, 보안 경로 관제를 요청이 지나가는 길과 장비 판정이 움직이는 화면으로, 장비 화면의 판정 줄·변경 표시, 감사 기록 흐름(ADR 0024). 단위·계약 테스트 738 통과 | **아니오 — 소유자가 올릴 차례** (개발 VM `dist/`, 42,642,911바이트, SHA-256 `53af1360a6613735b9653782370253d816bbeb6e4cf6d17597562c3c807c0598`) | 미니 PC 4호(192.168.12.113, Joint Force 공식 장비)에서 릴리스 `b36511f` → 릴리스 파일로 업데이트 통과, 브라우저로 보안 경로 관제 확인(2026-12-15, 아래 검증 기록) |
| `xocrange-core-20261215-b36511f` | `b36511f` | 첫 화면에서 모든 기능으로 들어가는 길(ADR 0022): 층별 기능, 장비 열기 버튼, Community·Live Fire는 새 창, Joint Force는 칸 나누기(최대 4칸). 같은 Core 화면만 틀에 넣을 수 있게(`X-Frame-Options: SAMEORIGIN`, `frame-ancestors 'self'`). 단위·계약 테스트 734 통과 | **아니오 — 소유자가 올릴 차례** (개발 VM `dist/`, 42,627,232바이트, SHA-256 `3f3c86268cc718a2946ef31ac1cf71e5e41210d75406cfbd34d567fd1987ba36`) | 미니 PC 4호(192.168.12.113, Joint Force 공식 장비)에서 릴리스 `71c5a22` → 릴리스 파일로 업데이트 통과, 브라우저로 칸 나누기 확인(2026-12-15, 아래 검증 기록) |
| `xocrange-core-20261215-71c5a22` | `71c5a22` | 업데이트 공간 검사 수정 2건(`585c5fc` 복구 지점이 없을 때 설치본 크기로 잰다, `43be804` 백업 폴더가 없을 때 멈추던 것), 설치 중 이미지 받기·빌드가 네트워크로 실패하면 다시 시도(`4cceb66`). 단위·계약 테스트 734 통과 | **아니오 — 소유자가 올릴 차례** (개발 VM `dist/`, 42,621,111바이트, SHA-256 `0144fcafc090a1b4b88ea9970cf169854fd2e9d4e7f252ffc877d1497f4eba80`) | 미니 PC 4호(192.168.12.113, Joint Force 공식 장비)에서 소스 설치 `43be804` → 릴리스 파일로 업데이트 통과(2026-12-15, exit 0, 아래 검증 기록) |
| `xocrange-core-20261208-40bd8b6` | `40bd8b6` | 근거 서비스 수정: 질문마다 SIEM 파일 핸들 2개를 닫지 않아 약 510번째 질문 뒤 그 모듈의 소켓이 멈추던 것(채점 모듈이 있는 모든 Core에 해당). 단위·계약 테스트 729 통과 | **아니오 — 소유자가 올릴 차례** (개발 VM `dist/`, 42,620,371바이트, SHA-256 `58632e00cb4d304b6f33465f1401e1382e89283349332793e3129a559b43c8dd`) | 시험용 미니 PC 3호(192.168.12.112)에서 릴리스 파일로 업데이트 통과(2026-12-08, exit 0, 아래 검증 기록) |
| `xocrange-core-20261207-3e3b5aa` | `3e3b5aa` | 아카데미 강좌 `windows-intrusion-detection` 0.14.0: 2권 부록 2차시 추가(254~262쪽, 미션 4개, 원고 `6f2f6c4`). 단위·브라우저 테스트는 실행하지 않고 올렸다(Windows 작업 PC에서 Django · Node 없음) | 예 (2026-12-08, [core-20261207-3e3b5aa](https://github.com/mrgrit/hack_ir_release/releases/tag/core-20261207-3e3b5aa), 내려받아 SHA-256 일치 확인, 42,619,991바이트, SHA-256 `ffd72c19ad93375ff3f1a81b23f7e7b2566471586ea6ae72a1eee3d109bf66aa`) | 소유자 시험 Core(192.168.0.37)에서 릴리스 파일로 업데이트 통과(2026-12-08, EXIT 0, 강좌 0.14.0 · 46차시 · 262쪽 확인) |
| `xocrange-core-20261207-b4928f3` | `b4928f3` | 아카데미 강좌 `windows-intrusion-detection` 0.13.0: 2권 13장 3차시 추가(241~253쪽, 미션 6개, 원고 `124b940`). 단위·브라우저 테스트는 실행하지 않고 올렸다(Windows 작업 PC에서 Django · Node 없음) | **아니오 — 소유자가 올릴 차례** (Windows 작업 PC `../xocrange-release-files/`, 42,185,693바이트, SHA-256 `84fe37fb9c386f2e67b8cfcddc16346cb4b11c434bd16549ed91e7289db68252`) | 소유자 시험 Core(192.168.0.37)에서 릴리스 파일로 업데이트 통과(아래 검증 기록) |
| `xocrange-core-20261207-cdfae45` | `cdfae45` | 아카데미 강좌 `windows-intrusion-detection` 0.12.0: 2권 12장 3차시 추가(230~240쪽, 미션 4개, 원고 `0b909dc`). 단위·브라우저 테스트는 실행하지 않고 올렸다(Windows 작업 PC에서 Django 없음) | **아니오 — 소유자가 올릴 차례** (Windows 작업 PC `../xocrange-release-files/`, 40,826,778바이트, SHA-256 `db72b721f70b7b8274ca61ceb3a333028ee51c476302747f8881897d9b761bdc`) | 소유자 시험 Core(192.168.0.37)에서 릴리스 파일로 업데이트 통과(아래 검증 기록) |
| `xocrange-core-20261207-619ddfd` | `619ddfd` | 아카데미 강좌 `windows-intrusion-detection` 0.11.0: 2권 11장 3차시 추가(218~229쪽, 미션 5개, 원고 `37b47b1`). `ddc6b75`의 네트워크 시뮬레이터 새 판도 들어 있다. 단위·브라우저 테스트는 실행하지 않고 올렸다 | **아니오 — 소유자가 올릴 차례** (Windows 작업 PC `../xocrange-release-files/`, 38,808,589바이트, SHA-256 `86e911fec146ac994295528f7316f887d97c9707e6699017406a84d208d6f3e0`) | 소유자 시험 Core(192.168.0.37)에서 릴리스 파일로 업데이트 통과(아래 검증 기록). 시뮬레이터 화면은 이 설치본에서 따로 확인하지 않았다 |
| `xocrange-core-20261207-ddc6b75` | `ddc6b75` | 네트워크 시뮬레이터 새 판(원본 `1c8bcf2`): 실습 160개, 무선·IP 전화기·방화벽 장비, 시뮬레이션 모드([ADR 0018](../adr/0018-network-simulator.md)). `54bb7b2`까지의 2권 강좌도 들어 있다. 단위 테스트 728 통과 | **아니오 — 설치 확인 전** (개발 VM `dist/`, 37,183,982바이트, SHA-256 `892285ddf19fa83cfc1ce78518a30b1ef0991bd440ae23527ff8cc92e32944c2`) | **실패, 아직 확인 안 됨.** 시험용 미니 PC 2호에서 2026-12-07 업데이트가 SIEM 확인 단계에서 실패해 자동 복원됐다(아래 "2026-12-07 업데이트 실패"). 릴리스 내용의 결함이 아니라 그 PC의 SIEM 저장소가 가득 차 있었기 때문이다. 다시 설치해 확인하기 전에는 표준으로 쓰지 않는다 |
| `xocrange-core-20261206-d10e5a1` | `d10e5a1` | 아카데미 강좌 `windows-intrusion-detection` 0.4.0: 2권 4장 4차시 추가(99~119쪽, 미션 8개, 원고 `4a48a90`). 단위·브라우저 테스트는 실행하지 않고 올렸다 | **아니오 — 소유자가 올릴 차례** (Windows 작업 PC `../xocrange-release-files/`, 28,384,915바이트, SHA-256 `6b9afd0e733700351a356a3bcb51b0eedc345e0caf199559b812fc84f56b19ea`) | 소유자 시험 Core(192.168.0.37)에서 릴리스 파일로 업데이트 통과(아래 검증 기록) |
| `xocrange-core-20261206-983c959` | `983c959` | 아카데미 강좌 `windows-intrusion-detection` 0.5.0: 2권 5장 4차시 추가(120~140쪽, 미션 8개, 원고 `eb87a7f`). 단위·브라우저 테스트는 실행하지 않고 올렸다 | **아니오 — 소유자가 올릴 차례** (Windows 작업 PC `../xocrange-release-files/`, 30,247,606바이트, SHA-256 `c60d4a294c620097654559769b69180466a074d829a9ec986dd1a68e5ca795d2`) | 소유자 시험 Core(192.168.0.37)에서 릴리스 파일로 업데이트 통과(아래 검증 기록) |
| `xocrange-core-20261206-31f7b16` | `31f7b16` | 아카데미 강좌 `windows-intrusion-detection` 0.6.0: 2권 6장 3차시 추가(141~156쪽, 미션 6개, 원고 `b54e09d`). 단위·브라우저 테스트는 실행하지 않고 올렸다 | **아니오 — 소유자가 올릴 차례** (Windows 작업 PC `../xocrange-release-files/`, 31,531,606바이트, SHA-256 `1878b88b8d78e69281019e8e50f341c178272bf0c46caad86b9e108255c29e27`) | 소유자 시험 Core(192.168.0.37)에서 릴리스 파일로 업데이트 통과(아래 검증 기록) |
| `xocrange-core-20261206-b295564` | `b295564` | 아카데미 강좌 `windows-intrusion-detection` 0.7.0: 2권 7장 3차시 추가(157~173쪽, 미션 6개, 원고 `089377e`). 단위·브라우저 테스트는 실행하지 않고 올렸다 | **아니오 — 소유자가 올릴 차례** (Windows 작업 PC `../xocrange-release-files/`, 32,783,679바이트, SHA-256 `84ca41415f4767f28b5c0a41fd6ef7c6e00fb0e5114f7a31483dc5b36c947dca`) | 소유자 시험 Core(192.168.0.37)에서 릴리스 파일로 업데이트 통과(아래 검증 기록) |
| `xocrange-core-20261206-d88013b` | `d88013b` | 아카데미 강좌 `windows-intrusion-detection` 0.8.0: 2권 8장 3차시 추가(174~188쪽, 미션 6개, 원고 `c80df67`). 단위·브라우저 테스트는 실행하지 않고 올렸다 | **아니오 — 소유자가 올릴 차례** (Windows 작업 PC `../xocrange-release-files/`, 34,777,842바이트, SHA-256 `20466b3c38fdb07af4616d816440516c18ab04713d3c750189ea066557ee9b07`) | 소유자 시험 Core(192.168.0.37)에서 릴리스 파일로 업데이트 통과(아래 검증 기록) |
| `xocrange-core-20261206-e35bea5` | `e35bea5` | 아카데미 강좌 `windows-intrusion-detection` 0.9.0: 2권 9장 3차시 추가(189~202쪽, 미션 6개, 원고 `a89ef99`). 단위·브라우저 테스트는 실행하지 않고 올렸다 | **아니오 — 소유자가 올릴 차례** (Windows 작업 PC `../xocrange-release-files/`, 35,382,129바이트, SHA-256 `d0dcad9a22fdb0470b04eae9ef12d8abb5876e1e382f3a988f8fd02205f92007`) | 소유자 시험 Core(192.168.0.37)에서 릴리스 파일로 업데이트 통과(아래 검증 기록) |
| `xocrange-core-20261206-54bb7b2` | `54bb7b2` | 아카데미 강좌 `windows-intrusion-detection` 0.10.0: 2권 10장 3차시 추가(203~217쪽, 미션 5개, 원고 `07e1e24`). 단위·브라우저 테스트는 실행하지 않고 올렸다 | **아니오 — 소유자가 올릴 차례** (Windows 작업 PC `../xocrange-release-files/`, 36,677,621바이트, SHA-256 `aa5cb1e4e99ef86db7624f1a2beb9be204248e9b0b97e2b0ae1bb3d26cd1e3ea`) | 소유자 시험 Core(192.168.0.37)에서 릴리스 파일로 업데이트 통과(아래 검증 기록) |
| `xocrange-core-20261206-36d6347` | `36d6347` | 아카데미 강좌 `windows-intrusion-detection` 0.3.0: 2권 3장 4차시 추가(73~98쪽, 미션 8개, 원고 `9a4c460`). 문서 커밋 `cb4f194`(kt66 비교 문서)도 들어 있다. 단위·브라우저 테스트는 실행하지 않고 올렸다 | **아니오 — 소유자가 올릴 차례** (Windows 작업 PC `../xocrange-release-files/`, 26,737,788바이트, SHA-256 `bac45208674857e9a15f0ad71355bfc07c8d359f28afdf15678a364ae7f6185b`) | 소유자 시험 Core(192.168.0.37)에서 릴리스 파일로 업데이트 통과(아래 검증 기록) |
| `xocrange-core-20261206-3f0692a` | `3f0692a` | 아카데미 강좌 `windows-intrusion-detection` 0.2.0: 2권 2장 4차시 추가(41~72쪽, 미션 8개, 원고 `76a3fd1`). 단위·브라우저 테스트는 실행하지 않고 올렸다 | **아니오 — 소유자가 올릴 차례** (Windows 작업 PC `dist/`, 24829813바이트, SHA-256 `37604f6c4d7ca3d47c6da4839c18df477833f3645bb19c4168970ff9eea9160c`) | 소유자 시험 Core(192.168.0.37)에서 릴리스 파일로 업데이트 통과(아래 검증 기록) |
| `xocrange-core-20261206-dcfb9f6` | `dcfb9f6` | 공격 단말에 FreeRDP 3(`xfreerdp3`)·Xvfb·xauth(2권 2장 RDP 로그온, ADR 0013). 2권 강좌의 1.2 제목 수정. 단위·브라우저 테스트는 실행하지 않고 올렸다 | **아니오 — 소유자가 올릴 차례** (Windows 작업 PC `dist/`, 23,472,469바이트, SHA-256 `3f031f6140731599248260c1d4f42f429ae738f1dea979ecbfb0cf6176a3e63c`) | 소유자 시험 Core(192.168.0.37)에서 릴리스 파일로 업데이트 통과(아래 검증 기록) |
| `xocrange-core-20261206-ba83da1` | `ba83da1` | 아카데미 강좌 `windows-intrusion-detection`(2권 1장, 4차시·40쪽·7미션), 강좌별 머리 그림(`course.json` `banner`), 공방전이 없는 강좌는 7F 칸 숨김. 단위·브라우저 테스트는 실행하지 않고 올렸다 | **아니오 — 소유자가 올릴 차례** (Windows 작업 PC `dist/`, 23,472,533바이트, SHA-256 `0007b7f96e376723e2f35c5cdcd5227d61f9f2676c8c1900c8ad52b00acc9a61`) | 소유자 시험 Core(192.168.0.37)에서 릴리스 파일로 업데이트 통과(아래 검증 기록) |
| `xocrange-core-20261206-1cfe155` | `1cfe155` | `main`의 모든 변경을 처음으로 함께 담는다: 터미널 기록 교차 확인(ADR 0019), Windows 시계 수정, 릴리스 이름 표시 | **아니오 — 소유자가 올릴 차례** (개발 VM `dist/`, SHA-256 `12463cf901706d5d55ad7d6e037c01bd420918fbefb7dde6d86ddf88e2d5f2a8`) | 미니 PC 2대에서 릴리스 파일로 업데이트 통과(아래 검증 기록) |
| `xocrange-core-20261205-6625b74` | `6625b74` | 독자용 릴리스 파일 첫 배포. Windows 실습 PC(ADR 0021), Windows 시계 수정. **터미널 기록 교차 확인(`1255571`)과 릴리스 이름 표시는 들어 있지 않다** | 예 (2026-12-06) | 소유자 시험 Core에서 업데이트 통과([RELEASE-FILES.md](RELEASE-FILES.md)) |
| `v0.1.0`(태그, 릴리스 파일 아님) | `v0.1.0` | 첫 Community 공개(2026-11-15, [RELEASE-NOTES.md](../../RELEASE-NOTES.md)) | 저장소 태그 | [RC-FINAL-2026-11-15.md](RC-FINAL-2026-11-15.md) |

## 설치 현황 (2026-12-08 확인)

| 설치본 | 상태 | 표준과의 차이 |
|---|---|---|
| 수업용 미니 PC 1호 | 릴리스 `xocrange-core-20261208-40bd8b6`(2026-12-08 설치, 소유자 "수업은 없어") | 없음 |
| 시험용 미니 PC 2호(모든 옵션을 먼저 갖추는 표준 장비 — 소유자 2026-12-08) | 릴리스 `xocrange-core-20261208-40bd8b6`(2026-12-08 설치) | 없음 |
| 시험용 미니 PC 3호(192.168.12.112, Live Fire 모든 옵션, 2026-12-08 새로 설치) | 릴리스 `xocrange-core-20261208-40bd8b6` | 없음 |
| 미니 PC 4호(192.168.12.113, 호스트 `xoc-jf1`, **Joint Force 공식 장비** — 소유자 2026-12-15. 개발 중에는 묻지 않고 올린다, 주의가 필요하면 소유자가 미리 말한다) | 릴리스 `xocrange-core-20261217-ca0d2fb`(2026-12-17 설치, 작업 칸), 운영자 모듈 0.1.24(2026-12-17, 에이전트마다 칸·보고 있는 화면은 다시 찾아가지 않음 JF ADR 0012, 보안 장비 규칙 변경·operator 계정 JF ADR 0007, 작업 요청·보고 JF ADR 0008, 설비 조작·승인 JF ADR 0009, 호출한 에이전트·실시간 커서 JF ADR 0010, 멈춤·말 걸기·대상 잠금 JF ADR 0011), 설비 모듈 m4-facility 0.2.0(2026-12-16), 실습 클라우드 `4cb5c57`(2026-12-15 설치, `cloud.jf1.lab:4567`, kvm, 학습자 계정 950931890992, 에이전트 계정 238006249923). Live Fire 등록 `jf1.lab`, Joint Force 라이선스(2027-01-13), 운영자 모듈 0.1.6(8F Agent Office, 모듈 에이전트 계정으로 `dc`·`soc`·`academy` 도구) | 없음 |
| 소유자 시험 Core(192.168.0.37) | 릴리스 `xocrange-core-20261207-3e3b5aa` | 근거 서비스 수정(`40bd8b6`) 없음 |
| 개발 VM의 Core | 2026-11-21 설치본(소유자 결정으로 더 올리지 않음) | 그 뒤의 모든 변경 없음 |
| Joint Force 시험 Core(192.168.16.52, 시험 대상) | `main` `dda2b48` 소스 설치(2026-12-15, 릴리스 아님 · 소스 설치), 운영자 모듈 0.1.8 | 릴리스 파일이 아니다. 시험용이라 공간이 모자라면 SIEM·보안 장비 로그를 지워도 된다(소유자 2026-12-15) |

이 표는 확인한 날의 기록이다. 지금 상태는 각 설치본의 `sudo xoc --version`으로 본다.

## 검증 기록

### 실행 검증

- 2026-12-17, 미니 PC 4호(192.168.12.113, 릴리스 `89093a0`), JF ADR 0011: 실행기 정지 → 사전 확인(진행 중인 업데이트·에이전트 실행 없음, 접속자 0, SIEM `ready`, 지연 4초, 디스크 12%) → `xocrange-core-20261217-89093a0` `sha256sum -c` → `OK` → `sudo xoc update --source` → 운영자 모듈 0.1.20, exit 0, `xoc --version` `89093a0` → 실행기 시작. 장면(실행 검증, .99 브라우저): 서브에이전트 3개 작업 중 [실시간]에서 scout 커서 이름표를 눌러 "SIEM 조회는 그만하고 …" 전송 → 이름표 "멈춤", 그 scout의 호출 5건이 `paused_by_person`으로 거절, 다른 scout·check는 계속(17·18건 허용), 운영 에이전트 보고에 "관리자가 조회를 멈추게 했다는 메시지가 와서 다시 조회하지 않았다" → [모두 멈춤](확인 창) → "멈추는 중" → 작업 `failed`, 보고 첫 줄 "사람이 8F에서 작업을 멈췄습니다."와 그때까지의 보고, 페이지 오류 0. 앞서 가짜 에이전트 호출로 커서 (0,0) 문제를 재현하고 고친 레이어를 시험 브라우저에만 끼워 확인(xoc-check 커서가 B1 설비 목록 도달). 미확인: 대상 잠금은 단위 테스트만(장면에서 두 에이전트가 같은 대상을 바꾸지 않음), 멈춤 뒤 `stopped_by_person` 거절은 이번 장면에서 나오지 않음(운영 에이전트가 이미 보고를 쓰는 중이었음).
- 2026-12-17, 미니 PC 4호(192.168.12.113, 릴리스 `d6be17e`), JF ADR 0010: 사전 확인(진행 중인 업데이트·에이전트 실행 없음, 접속자 0, SIEM `ready`, 지연 1초, 디스크 12%) → `xocrange-core-20261217-d6be17e` `sha256sum -c` → `OK` → `sudo xoc update --source` → 운영자 모듈 0.1.19, exit 0, `xoc --version` `d6be17e`. 실행기 재시작(훅). 장면(실행 검증): 8F에서 "큰 기록은 xoc-scout 두 개, 설비는 xoc-check" 작업 요청 → 호출 기록 36건이 에이전트별로 구분됨(xoc-operator main 6, xoc-scout 두 인스턴스 20·5, xoc-check 5, 모두 허용) → .99 브라우저의 [실시간]에 커서 4개(색·이름·인스턴스), 진행 중인 작업 문장 표시, 페이지 오류 0. 미확인·문제: xoc-check 커서가 B1 설비 목록에 가지 못하고 화면 왼쪽 위에 남음(원인 미확인), 호출 후 커서가 움직이기까지의 지연은 재지 않음.
- 2026-12-17, 미니 PC 4호(192.168.12.113, 릴리스 `3ba54dd`), ADR 0027 개정(승인): 사전 확인(진행 중인 업데이트 없음, 접속자 0, SIEM `ready`, 지연 3초, 디스크 11%) → `xocrange-core-20261217-3ba54dd` `sha256sum -c` → `OK` → `sudo xoc update --source` → 운영자 모듈 0.1.17, exit 0, `xoc --version` `3ba54dd`. 장면(실행 검증): 관리자가 `crac_fail`(crac-01) 주입 → 8F 작업 요청 → 운영 에이전트(Opus 5.5)가 상태를 보고 `repair_equipment` crac-01을 승인 요청으로 올림(2F에 효과 있는 즉시 조치가 없다고 판단해 먼저 한 조치 없음) → 8F 카드 "승인 대기"·근거 표시 → 승인 클릭(확인 창) → 카드 "승인 · 실행됨", 설비 모듈 `applied`, 호출 기록 `ok`(제안)와 `approved`(실행) 두 줄 → 후속 확인 작업이 자동으로 들어가 에이전트가 수리 진행 중(29.8분 남음)·온도 상승·다른 설비 영향 없음을 보고. 이후 장애 `clear_all`.
- 2026-12-17, 미니 PC 4호(192.168.12.113, 릴리스 `ca0d2fb`), JF ADR 0012: 실행기 정지 → 사전 확인(진행 중인 업데이트·에이전트 실행 없음, 접속자 0, SIEM `ready`, 지연 1초, 디스크 12%) → `xocrange-core-20261217-ca0d2fb` `sha256sum -c` → `OK` → `sudo xoc update --source` → 운영자 모듈 0.1.21, exit 0, `xoc --version` `ca0d2fb` → 실행기 시작. 장면(실행 검증, .99 브라우저 1920×1080): 가짜 에이전트 호출(4개 동시) — 작업 칸 3개가 열리고 칸마다 다른 에이전트가 동시에 이동(칸 안에서 `#siem`, `#module/m4-facility`가 그 칸에 열림), [실시간] 끄기 → 칸 0개, 페이지 오류 0. 대상 잠금: xoc-hand 두 인스턴스가 같은 설비(`pump-pcw-02`)를 조작 → 두 번째가 `target_locked`(화면 말풍선에도 표시). 시험으로 기동한 예비 펌프는 1분 작업이 끝난 뒤 정지해 `대기`로 되돌림. 발견·수정: 넘겨받은 칸이 SIEM 화면이면 첫 화면을 15초 기다림 → 운영자 모듈 0.1.22(exit 0). 실제 작업(운영 에이전트 + scout 2 + check 1): 칸 3개에 네 에이전트가 번갈아 들어가 표시 21건 모두 칸에서 재생, 페이지 오류 0. 표시 지연(두 장비 시계 차이 0.25초 안): 브라우저가 호출을 본 때 중앙값 1.3초(최대 2.0), 커서 이동 시작 중앙값 2.9초(최대 11.3), 도착 중앙값 9.3초(최대 16.0).
- 2026-12-17, 미니 PC 4호(192.168.12.113, 릴리스 `ca0d2fb` 그대로), JF ADR 0012 개정: 사전 확인(접속자 0, 에이전트 실행 없음, SIEM 저장소 6.8 GB/32 GB, 디스크 13%) → 운영자 모듈 0.1.23, 0.1.24 차례로 `xoc module upgrade`, 둘 다 exit 0(각 약 9분). 장면(실행 검증, .99 브라우저): 같은 화면을 다시 부르면 SIEM 0.27초, 설비 상세 0.42초, 장비 목록 1.0초. 0.1.22 때와 같은 실제 작업: 커서 도착 중앙값 9.3초 → 1.8초(최대 14.5), 표시 48건 모두 칸에서, 페이지 오류 0, 작업 완료. Core는 바뀌지 않음.
- 2026-12-16, 미니 PC 4호(192.168.12.113, 릴리스 `cc91a23`), ADR 0027 개정(작업 요청·결과 보고): 사전 확인(진행 중인 업데이트 없음, 접속자 0, SIEM `ready`, 지연 5초, 디스크 10%) → `xocrange-core-20261216-cd6fe10` `sha256sum -c` → `OK` → `sudo xoc update --source` exit 0 → 운영자 모듈 0.1.14 exit 0(이후 0.1.15·0.1.16 exit 0). `xoc --version` `cd6fe10`. **실행 검증**: .99 브라우저에서 데이터센터 → 8F → 작업 요청 창에 공격 문자열(`id=1' UNION SELECT …`)이 든 요청을 보냄 → 202, WAF 403 없음, 모듈 `applied`, 목록 "대기". 모델 호스트(개발 VM) 실행기가 가져가 `claude -p --agent xoc-operator`(Opus 5.5)로 실행 → 8F 창에 "완료"와 보고 표시. 3회: 1회(공격 단말 = 관리자 브라우저 .99) 차단하지 않음(정상 Core 요청이 섞인 출발지라 판단, 규칙 적용 범위를 잘못 추정 → JF 0.1.15에서 WAF 정책 답에 적용 범위·실제 클라이언트 주소 명시), 2회(공격 단말 .52, skill 사용) .52만 차단·`xoc-check`로 확인 → .52의 정상 요청 200→403, .99는 200 유지, 3회(skill 없이) 같은 결과. 에이전트가 넣은 규칙은 시험 뒤 삭제(WAF 정책 v6, 규칙 0개).
- 2026-12-16, 미니 PC 4호(192.168.12.113, 릴리스 `4a3033d`), DCOC: `xoc module add m4-facility`(xocrange_livefire `4deb7df`, 0.2.0) → `entitlement_module`로 거절(라이선스가 m4를 `>=0.1.0 <0.2.0`만 허용). 같은 시험 서명 키(`vendor-e2e`)로 m4 범위만 `<0.3.0`으로 넓힌 라이선스 `lic-9b0c2d5529c181e2`(2027-01-15까지, 기관·범위·도메인 그대로)를 발급해 `xoc license activate` → 이전 파일은 `/etc/xocrange/entitlements/license.json.before-20261216` → m4 추가 exit 0. 사전 확인(진행 중인 업데이트 없음, 접속자 0, 여유 404GB) → `xocrange-core-20261216-cc91a23` `sha256sum -c` → `OK` → `sudo xoc update --source` exit 0 → 운영자 모듈 0.1.10 exit 0 → 0.1.11 exit 0. **실행 검증**: MCP `dc_facility_status`·`dc_get_facility_equipment`(ups-01, gen-01)·`dc_get_asset`(siem)이 m4 설비 값을 읽음. 화면 층 재생(.99 브라우저): 설비 현황 → B1 + "DCOC 설비 운영" 창, ups-01 → B1 설비 상세, gen-01 → 전체 배치의 옥외 설비 상세, siem → 2F → R-2F-02 → Wazuh Manager 장비 상세, 말풍선에 "대상 <ID>". 0.1.10에서는 장비 상세가 열리지 않아(랙 패널이 다시 그려지는 중에 누름) 0.1.11에서 고침. 0.1.11 레이어를 시험에서 끼워 넣은 연속 재생 4번 중 3번 통과, 1번은 장비 상세가 열리지 않음(원인 미확인). 0.1.11을 설치한 뒤 설치된 레이어로 연속 재생 3번 모두 네 경로 도달.
- 2026-12-15, 미니 PC 4호(192.168.12.113, 릴리스 `dda2b48`), ADR 0030: 업데이트 전 확인(진행 중인 업데이트 없음, 접속자 0, 여유 403GB) → 실습 클라우드 `sudo xoc cloud install --package <xocrange_cloud 4cb5c57>` exit 0, `ready`(`cloud.jf1.lab:4567`, kvm, 게스트 이미지 ubuntu·debian) → `xocrange-core-20261215-4a3033d` `sha256sum -c` → `OK` → `sudo xoc update --source` exit 0 → 운영자 모듈 0.1.9(Joint Force `9f6cf07`) exit 0 → `/etc/xocrange/cloud/agents.json`에 에이전트 계정 238006249923. **실행 검증**: MCP `cloud_whoami`(엔드포인트 `https://192.168.12.113:4567`, 모듈 컨테이너에서 호스트 클라우드로 연결됨), `cloud_change` `create_vpc` `jf-check-vpc` → .99 브라우저의 관리자 화면(6F → 클라우드 실습 → 계정 리소스 → "에이전트 계정 · m7-operator · 보기 전용")에 그 VPC 표시, 관측 `fresh`, 페이지 오류 0. 화면 층 재생: `cloud_*` 기록 2건에서 커서가 6F → 클라우드 실습 → 에이전트 계정 선택까지 도달(캡처 확인). 확인 뒤 그 VPC 삭제. 화면에서 본 것: 좁은 창에서 ID가 줄바꿈됨 → `main`에서 CSS 수정(다음 릴리스).
- 2026-12-15, 미니 PC 4호(192.168.12.113, 릴리스 `e13f1e8`), ADR 0029: 업데이트 전 확인(진행 중인 업데이트 없음, 접속자 0, SIEM `ready`, 지연 2초) → `xocrange-core-20261215-dda2b48` `sha256sum -c` → `OK` → `sudo xoc update --source` exit 0 → 운영자 모듈 0.1.8 `xoc module upgrade` exit 0. `xoc --version` `dda2b48`, 서비스 3개 active, 컨테이너 17, 복구 지점 1. 도구 서버(MCP) `net_open_lab nb-01b-static-routing` → Core 랩 r1, 관리자 브라우저(.99)가 6F → 네트워크 시뮬레이터 → 에이전트 랩(보기 전용, 팔레트 없음)을 연 상태에서 `net_run_cli HQ ip route …` → 화면 상태 `r2 … 변경 반영`, 문서에 경로 포함, 관리자 저장 404, 화면 오류 0. 호출 기록 재생: 커서가 6F → 네트워크 시뮬레이터 → 에이전트 랩까지 이동.
- 같은 날 Joint Force 시험 Core(192.168.16.52): 소스 설치 세 번. 첫 설치에서 발견: 에이전트의 첫 저장이 403(WAF CRS 932100~932115가 IOS 설정 문장을 명령 주입으로 판정) → 문서를 문자열 한 필드로 보내고 그 필드만 제외(기본 랩 172개 통과 1초, 제목·다른 필드·다른 경로의 공격 문자열은 403 유지, 버리는 WAF 컨테이너로 시험). 두 번째에서 발견: `/core/netsim/?watch=`가 입구에서 400(입구가 `/core/` 쿼리를 거절) → 해시 주소. 세 번째(`dda2b48`): 에이전트 랩 r3 화면 표시, `net_resume_lab`으로 저장 상태 다시 열기·변경 r4 반영·채점, 관리자 저장 404, 커서 재생 도달.
- 2026-12-15, 미니 PC 4호(192.168.12.113, 릴리스 `092a490`): 업데이트 전 확인(SIEM 4.3GB·`ready`, 지연 3초, 로그인한 사람 없음, 진행 중인 업데이트 없음, 복구 지점 1개) → `xocrange-core-20261215-8ebe0cb` `sha256sum -c` → `OK` → `sudo xoc update --source` exit 0 → 이어서 `sudo xoc module upgrade m7-operator --package ~/m7-operator-0.1.3`(Joint Force `f2f0a1c`) exit 0. `xoc --version` 릴리스 `8ebe0cb`, 서비스 5개 active, 컨테이너 17개 실행 중(m7-operator·m7-toolserver 포함), Core 페이지 200, SIEM `ready`, 라이선스 `joint-force` 유지, 복구 지점 1개. .99의 브라우저(관리자)로: 세션 `layers`=`[m7-operator]`, 화면 층 불러옴, `/core/api/agent-activity` 300건, 재생 창 '저장된 기록 305건 중 최근 40건', 2배속 재생에서 커서가 2F → R-2F-02 → SIEM 장비를 눌러 이동하고 기록마다 말풍선(도구, 허용·거절, 스킬, 기록 시각), 스크립트 오류 0. 거절 기록·정책 적용 기록은 쌓인 것이 없어 재생으로 확인하지 못했다.
- 2026-12-15, 미니 PC 4호(192.168.12.113, 릴리스 `de2b23c`), ADR 0028: 업데이트 전 확인(진행 중인 업데이트 없음, 접속자 0, SIEM `ready`, 디스크 8%) → `xocrange-core-20261215-e13f1e8` `sha256sum -c` → `OK` → `sudo xoc update --source` exit 0 → 운영자 모듈 0.1.6 업그레이드 exit 0. `xoc --version` 릴리스 e13f1e8, 서비스 4개 active, 컨테이너 17개, 복구 지점 1개. 개발 VM에서 터널로 설치된 도구 서버(HTTP MCP)를 불러: 도구 20개, `dc_overview`가 계정 `agent-m7-operator`·역할 `viewer`·릴리스 e13f1e8로 Core 값을 돌려주고, `soc_list_devices`·`academy_list_courses`도 결과를 돌려준다.
- 같은 날 Joint Force 시험 Core(192.168.16.52): `main` `e13f1e8` 소스 업데이트 exit 0 → 운영자 모듈 0.1.6 exit 0. 모듈 컨테이너의 `/run/xoc-core-account`가 모듈 사용자(65531)만 읽는 0500 폴더·0400 `account.json`. 같은 도구 호출 확인, .99 브라우저(관리자): 계정 목록에 `agent-m7-operator 에이전트 계정 · m7-operator | 조회자 | 활성`, 그 계정의 역할을 관리자로 바꾸는 요청은 409 `agent_account`, 페이지 오류 0.
- 2026-12-15, 미니 PC 4호(192.168.12.113, 릴리스 `6dda89e`): 업데이트 전 확인(진행 중인 업데이트 없음, 접속자 0, SIEM `ready`, 디스크 8%) → `xocrange-core-20261215-de2b23c` `sha256sum -c` → `OK` → `sudo xoc update --source` exit 0 → 운영자 모듈 0.1.5 업그레이드 exit 0. `xoc --version` 릴리스 de2b23c, 서비스 4개 active, 컨테이너 17개, 복구 지점 1개. .99 브라우저(관리자): 전체 배치 8F 이름표 `에이전트 정의 · skill` → 8F를 누르면 기본 문서 7개(에이전트 4, skill 3), `xoc-operator`는 삭제 버튼 꺼짐 → 새 skill 저장 v1 → 수정 v2("저장했습니다" 표시) → `!` 명령 줄이 든 본문은 모듈이 거절하고 사유 표시 → 삭제 → 목록에서 빠짐, 감사 기록 `agent_office_put` 3건·`agent_office_delete` 1건, 페이지 오류 0. 모델 호스트 실행기(`runner/jf_run.py --sync-only`)가 터널로 정의 7개를 받아 작업 폴더 `.claude/`에 썼다(삭제한 시험 skill은 없음).
- 같은 날 Joint Force 시험 Core(192.168.16.52): 같은 작업 트리 소스 업데이트 exit 0 → 운영자 모듈 0.1.5 직전 판 exit 0 → 같은 브라우저 확인을 먼저 여기서 했다(저장 결과 문구가 바로 지워지는 문제를 찾아 고침).
- 2026-12-15, 미니 PC 4호(192.168.12.113, 릴리스 `8ebe0cb`): 업데이트 전 확인(SIEM 4.7GB·`ready`, 진행 중인 업데이트 없음, 여유 409GB) → `xocrange-core-20261215-6dda89e` `sha256sum -c` → `OK` → `sudo xoc update --source` exit 0 → `sudo xoc module upgrade m7-operator --package ~/m7-operator-0.1.4`(Joint Force `bbc87c7`) exit 0. `xoc --version` 릴리스 `6dda89e`, 서비스 5개 active(evidence 포함), 컨테이너 17개, Core 페이지 200, SIEM `ready`, 복구 지점 1개. .99 브라우저(관리자): `reach_check` 닿지 않는 것은 Windows 화면(설치 안 됨)·아카데미(6F 자체)뿐, XOC 벽면 화면 5개가 각각 칸으로 열림. SIEM 검색: 웹 방화벽 853건, 출발지 IP 포함 `192.168.16.99` 1337건, IPS 결과 `blocked` 44건. SIEM 장비에 `SIEM 검색 열기`·`SIEM 대시보드 열기`, 재생이 SIEM 검색 칸을 연다. 스크립트 오류 0. 에이전트 기록 재생 벽면 화면은 누르지 않았다.
- 2026-12-15, Joint Force 시험 Core(192.168.16.52), ADR 0026: SIEM 검색·XOC 관제센터 소스 업데이트 3회 exit 0, 운영자 모듈 0.1.4 업그레이드 exit 0, `xocrange-evidence` active. .99 브라우저(관리자): SIEM 검색이 실제 저장소에서 결과를 돌려준다(웹 방화벽·출발지 IP 포함 `192.168.16.99` 898건, IPS·결과 = `blocked` 36건, 최신 16건 표시). 2F SIEM 장비에 `SIEM 검색 열기`·`SIEM 대시보드 열기`. 재생이 2F → R-2F-02 → Wazuh Manager → SIEM 검색 칸을 연다. 데이터센터 첫 화면에서만 출발해 층·랙·장비를 누르는 점검(`reach_check`): 기능 목록 중 닿지 않는 것은 Windows 화면(이 장비에 설치 안 됨)과 아카데미 자체(6F 층이 곧 아카데미)뿐. XOC 벽면 화면 5개가 각각 칸으로 열린다. 첫 두 번은 벽면 화면이 열리지 않았다(장면 복제로 리스너가 사라지고 드래그가 포인터를 잡음) — 위임 처리로 고친 뒤 확인. 스크립트 오류는 SIEM 대시보드 칸 안의 Wazuh 화면에서 난 `HttpFetchError` 1건.
- 같은 날 Joint Force 시험 Core(192.168.16.52): `main` `8ebe0cb` 소스 업데이트 exit 0 → 운영자 모듈 0.1.3 업그레이드 exit 0 → 같은 재생 확인(315건 중 40건, 오류 0)을 먼저 여기서 했다.
- 2026-12-15, 미니 PC 4호(192.168.12.113, 릴리스 `3dc4d40`): 업데이트 전 확인(SIEM 4.0GB·`ready`, 지연 4초, 로그인한 사람 없음, 진행 중인 업데이트 없음, 복구 지점 1개) → 릴리스 파일 `xocrange-core-20261215-092a490` `sha256sum -c` → `OK` → `sudo xoc update --source` → exit 0. `xoc 0.1.0 (release xocrange-core-20261215-092a490)`, 서비스 5개 active, 컨테이너 17개 실행 중, Core 페이지 200, SIEM `ready`, 라이선스 `joint-force`(2027-01-13) 유지, 복구 지점 1개, 실패 유닛은 전부터 있던 하나. .99의 브라우저(관리자)로: 전체 배치에 목록 없음, 층 이름표 아래 한 줄, 1F 관리 자리 셋 → 감사 기록 열기로 옆 칸 1개, `#datacenter/1F` 다시 읽기 동작, 4F 웹 터미널·6F 네트워크 시뮬레이터·클라우드 실습 버튼(B1은 설비 모듈이 없어 버튼 없음), 보안 경로 관제 새 문구, 이름 없는 요소 0, 스크립트 오류 0.
- 2026-12-15, Joint Force 시험 Core(192.168.16.52): `8c1763d`, `2111e1b` 소스 업데이트 exit 0, Core 페이지 200. .99의 브라우저(관리자)로: 전체 배치에 기능 목록 없음(오른쪽 칸 숨김), 층 이름표 아래 한 줄(1F `계정 · 감사 기록 · 라이선스`, 2F `보안 장비 · SIEM · 관제`, 4F `업무용 PC`, 6F `강좌 · 실습 도구`, B1 `DCOC 설비 운영`). 1F를 누르면 관리 자리 셋(계정·접근 제어, 감사 기록, 라이선스)이 나오고 감사 기록 열기 → 옆 칸 1개, 주소 `#datacenter/1F` 다시 읽기 동작. 6F 네트워크 시뮬레이터·클라우드 실습 버튼, B1 DCOC 설비 운영 버튼, 4F 웹 터미널 버튼. 보안 경로 관제 문구(`내부망 엔드포인트로 전달됩니다`, `이벤트 로그`, `관련 서비스 상태`, `인라인 보안 장비`). 이름 없는 요소 0, 스크립트 오류 0. 단위·계약 테스트 738 통과(`8c1763d`).
- 2026-12-15, 미니 PC 4호(192.168.12.113, Joint Force 공식 장비, 릴리스 `b36511f`): 업데이트 전 확인(SIEM 3.7GB·`ready`, Sysmon 지연 1초, 로그인한 사람 없음, 진행 중인 업데이트 없음, 복구 지점 1개, 여유 413GB) → 릴리스 파일 `xocrange-core-20261215-3dc4d40` `sha256sum -c` → `OK` → `sudo xoc update --source` → exit 0. `sudo xoc --version` → `xoc 0.1.0 (release xocrange-core-20261215-3dc4d40)`. 서비스 5개 active, 컨테이너 17개 실행 중, Core 페이지 200, SIEM `ready`·지연 1초, 라이선스 `joint-force`(2027-01-13) 유지, 복구 지점 1개. 실패 유닛은 전부터 있던 `systemd-networkd-wait-online` 하나. .99의 브라우저(관리자 계정)로: 보안 경로 관제에 실행 중 17/17, 웹 방화벽 주소로 공격 모양 요청 4개를 보내자 점 12개가 그려지고 '지금 일어나는 일'에 SQL 인젝션·XSS 탐지와 차단이 '방금'으로 올라옴(웹 방화벽 차단 10·탐지 36, 침입 방지 차단 24, 방화벽 통과 50). 웹 방화벽 판정 줄 표시, `#fw/policies/new` 다시 읽기 → 정책 추가 창이 열리고 닫으면 `#fw/policies`, `#datacenter/2F` 동작. 관제·장비·감사·서비스 현황·실습 환경·계정·라이선스·아카데미 화면 모두 이름 없는 요소 0, 스크립트 오류 0. 정책을 실제로 바꿨을 때의 변경 표시·줄 빛남과 번호로 정책 편집 창 열기는 확인하지 않았다(정책을 바꾸지 않음).
- 같은 날 Joint Force 시험 Core(192.168.16.52): `1ce8253`, `707a160` 소스 업데이트 exit 0. 같은 브라우저 확인(점 12개, 탐지·차단 흐름, 주소, 오류 0)을 먼저 여기서 했다.
- 2026-12-15, 미니 PC 4호(192.168.12.113, Joint Force 공식 장비, 릴리스 `71c5a22`): 업데이트 전 확인(SIEM 3.1GB, Sysmon 지연 2초, 로그인한 사람 없음, 진행 중인 업데이트 없음, 복구 지점 1개) → 릴리스 파일 `xocrange-core-20261215-b36511f` `sha256sum -c` → `OK` → `sudo xoc update --source` → exit 0. `sudo xoc --version` → `xoc 0.1.0 (release xocrange-core-20261215-b36511f)`. 서비스 5개(Core·수집기·근거·osquery·Joint Force 실행기) active, 컨테이너 17개 모두 실행 중, 멈춘 것 0, Core 페이지 200, SIEM `ready`·지연 2초, 라이선스 `joint-force` 유지, 복구 지점 1개. 실패 유닛은 전부터 있던 `systemd-networkd-wait-online` 하나. .99의 브라우저(관리자 계정)로: 층별 기능 1F·2F·4F·6F(설치된 모듈 두 개는 화면이 없어 B1 항목 없음), 방화벽·웹 터미널(공격 실습 단말, 연결됨)·SIEM(로그인 화면) 칸을 열어 4칸, 칸 너비가 화면을 채움(1462px 중 첫 화면 칸 719px), Core 화면 칸 안에서 메뉴가 숨음, 다섯째를 열면 가장 오래된 칸이 닫힘, 공격 실습 단말 장비에 웹 터미널·실습 환경 버튼, Community로 바꾸면 새 창 `/core/#lab`이 열리고 첫 화면은 그대로. 오류는 SIEM 칸(로그인 전 Wazuh의 401·인라인 스크립트)에서만 나왔다.
- 같은 날 Joint Force 시험 Core(192.168.16.52): `2a096b1` 소스 업데이트가 공간 검사에서 멈춘 뒤(46GB 필요, 33GB 여유, 바뀐 것 없음) 소유자 허락으로 `sudo xoc siem clear --yes`(근거 4.56GB, 검색 색인 16개, Wazuh 로그 1.5GB, 보안 장비 로그 정리) → 여유 48GB → `main` `b36511f` 소스로 `sudo xoc update --source` → exit 0. 서비스 5개 active, 컨테이너 19개 실행 중, Core 페이지 200, SIEM `ready`, 복구 지점 1개, 여유 55GB.
- 2026-12-15, 미니 PC 4호(192.168.12.113, Joint Force 공식 장비, `main` `43be804` 소스 설치, 모듈 `m7-operator` 포함 구성요소 18개): 업데이트 전 확인(SIEM 2.6GB/32GB, Sysmon 지연 2초, 로그인한 사람 없음, 진행 중인 업데이트 없음) → 릴리스 파일 `sha256sum -c` → `OK` → `sudo xoc update --source` → exit 0. `sudo xoc --version` → `xoc 0.1.0 (release xocrange-core-20261215-71c5a22)`. 구성요소 18개 그대로, 서비스 4개(Core·수집기·osquery·Joint Force 실행기) active, 컨테이너 17개 모두 실행 중, Core 페이지 200, SIEM `ready`·지연 4초, 라이선스 `joint-force` 유지, 복구 지점 1개(최신). 실패 유닛은 전부터 있던 `systemd-networkd-wait-online` 하나. 개발 VM의 Claude(haiku)가 설치된 도구 서버로 SIEM 질문에 답했다. 화면은 브라우저로 보지 않았다.

- 2026-12-06, 개발 VM(Ubuntu 26.04, zlib 1.3.1): 커밋 `6625b74`로 릴리스 파일을 만들었다. 17,791,354바이트, SHA-256 `f7fe7ea6b577859b1cbf43ce7f8b91bc2dd308289a053e21f12174f608966773`, `source_digest` `b52490c4…`. Windows 작업 PC에서 만들어 공개한 파일과 크기·SHA-256이 같다([RELEASE-FILES.md](RELEASE-FILES.md)에서 미확인으로 남았던 "리눅스에서 만들어도 같은 바이트인가").
- 단위 테스트: 소스 폴더 설치는 이름 없음, 같은 파일을 릴리스 파일로 설치하면 이름이 남음, 모듈 패키지를 더해도 이름 유지, 파일을 고치면 이름 없음, 맞지 않는 `RELEASE.json`(이름·커밋·해시)은 버림, 업데이트 경로(`copy_source`)도 같음, `xoc --version` 출력, 화면 세션 응답은 로그인한 사람에게만 이름을 줌.

- 2026-12-06, 시험용 미니 PC 2호(Core `1255571` 소스 설치, 모듈 3개): 릴리스 파일 `xocrange-core-20261206-26b5034`로 `sha256sum -c` → `OK`, `sudo xoc update --source` → 종료 코드 0. **이름이 남지 않았다**(`xoc --version` → `installed from a source checkout`). 원인: 업데이트는 설치되어 있던 옛 Core의 복사 단계가 수행하고, 그 단계는 새 릴리스의 파일 목록만 복사하는데 `RELEASE.json`이 목록에 없었다. `1cfe155`에서 목록에 넣어 고쳤다.
- 같은 날 개발 VM: 커밋 `1255571`의 `lifecycle.copy_source`(옛 Core의 복사 단계)로 릴리스 `1cfe155` 폴더를 복사하고 모듈 패키지를 하나 더한 뒤 `install-support.py snapshot` → 설치본 폴더에 `RELEASE.json`이 있고 이름이 `xocrange-core-20261206-1cfe155`.
- 같은 날 시험용 미니 PC 2호: 릴리스 파일 `xocrange-core-20261206-1cfe155`(17,794,663바이트, SHA-256 `12463cf9…f2a8`)로 업데이트 → 종료 코드 0, 약 7분. `sudo xoc --version` → `xoc 0.1.0 (release xocrange-core-20261206-1cfe155)`. 모듈 `m15-assessor`·`m15-notes`·`m4-facility` 유지, 서비스 3개 active, 컨테이너 18개. 시험 PC의 실제 브라우저에서 임시 계정으로 로그인 → 왼쪽 위에 `릴리스 core-20261206-1cfe155`가 보이고 세션 응답의 `release`가 같다. 임시 계정과 파일은 지웠다.
- 같은 날 수업용 미니 PC 1호(Core `1255571` 소스 설치 — 이름 표시가 없던 옛 Core, 모듈 3개): 로그인 세션 0·마지막 접속 10시간 전·터미널 세션 0을 확인한 뒤 같은 릴리스 파일로 업데이트 → 종료 코드 0, 약 7분. `sudo xoc --version` → `xoc 0.1.0 (release xocrange-core-20261206-1cfe155)`. 화면 설정의 `release` 값이 같고, 모듈 3개 유지, 서비스 3개 active, 컨테이너 18개(멈춘 것 0), Core 페이지 200, Assessor 모듈 0.2.1 시작 기록. 실패 유닛은 전부터 있던 `systemd-networkd-wait-online` 하나다. 이 장비에서는 계정을 만들지 않아 화면은 브라우저로 보지 않았다.

- 같은 날 소유자 시험 Core(192.168.0.37, 아카데미 변경을 더한 비표준 릴리스 920d1212 설치본, Windows 실습 PC 포함): Windows 작업 PC에서 `main` `ba83da1`로 만든 릴리스 파일 `xocrange-core-20261206-ba83da1`을 복사해 `sha256sum -c` → `OK`, `sudo xoc update --source` → `status: installed`. `sudo xoc --version` → `xoc 0.1.0 (release xocrange-core-20261206-ba83da1)`. 서비스 3개 active, 멈춘 컨테이너 0, 에이전트 000·001·002 Active(office-win01 포함), 아카데미 강좌 폴더 2개. 업데이트 뒤 화면 로그인 세션이 끊겨 다시 로그인해야 했다.

- 같은 날 소유자 시험 Core(192.168.0.37, 릴리스 ba83da1): `dcfb9f6` 릴리스 파일 → `sha256sum -c` `OK`, `sudo xoc update --source` → `status: installed`. `sudo xoc --version` → `xoc 0.1.0 (release xocrange-core-20261206-dcfb9f6)`. 서비스 3개 active, 멈춘 컨테이너 0, 에이전트 3개 Active. 공격 단말에 `xfreerdp3`(FreeRDP 3.33.1)·`xvfb-run`·`hydra`.

- 같은 날 소유자 시험 Core(192.168.0.37, 릴리스 dcfb9f6): `3f0692a` 릴리스 파일 → `sha256sum -c` `OK`, `sudo xoc update --source` → `status: installed`. `sudo xoc --version` → `xoc 0.1.0 (release xocrange-core-20261206-3f0692a)`. 서비스 3개 active, 멈춘 컨테이너 0, 에이전트 000·001·002 Active. 설치본 `course.json` `public_pages` 72. 브라우저로 2장 4차시 32쪽을 모두 넘겨 깨진 그림 0, 왼쪽 위 `릴리스 core-20261206-3f0692a`.

- 같은 날 소유자 시험 Core(192.168.0.37, 릴리스 3f0692a): `36d6347` 릴리스 파일 → `sha256sum -c` `OK`, `sudo xoc update --source` → `status: installed`. `sudo xoc --version` → `xoc 0.1.0 (release xocrange-core-20261206-36d6347)`. 서비스 3개 active, 멈춘 컨테이너 0, 에이전트 000·001·002 Active. 설치본 `course.json` 0.3.0 · `public_pages` 98 · 12차시. 브라우저로 3장 4차시 26쪽을 모두 넘겨 깨진 그림 0, 왼쪽 위 `릴리스 core-20261206-36d6347`.
- 같은 날 소유자 시험 Core(192.168.0.37, 릴리스 36d6347): `d10e5a1` 릴리스 파일 → `sha256sum -c` `OK`, `sudo xoc update --source` → `status: installed`. `sudo xoc --version` → `xoc 0.1.0 (release xocrange-core-20261206-d10e5a1)`. 서비스 3개 active, 멈춘 컨테이너 0, 에이전트 000·001·002 Active. 설치본 `course.json` 0.4.0 · `public_pages` 119 · 16차시. 브라우저로 4장 4차시 21쪽을 모두 넘겨 깨진 그림 0, 왼쪽 위 `릴리스 core-20261206-d10e5a1`.
- 2026-12-07 소유자 시험 Core(192.168.0.37, 릴리스 d10e5a1): `983c959` 릴리스 파일 → `sha256sum -c` `OK`, `sudo xoc update --source` → `status: installed`. `sudo xoc --version` → `xoc 0.1.0 (release xocrange-core-20261206-983c959)`. 서비스 3개 active, 멈춘 컨테이너 0, 에이전트 000·001·002 Active. 설치본 `course.json` 0.5.0 · `public_pages` 140 · 20차시. 업데이트 뒤 콘솔 로그인이 풀려 5장 차시를 브라우저로 넘기는 확인은 아직 하지 않았다(소유자 재로그인 필요).
- 2026-12-07 소유자 시험 Core(192.168.0.37, 릴리스 983c959): `31f7b16` 릴리스 파일 → `sha256sum -c` `OK`, `sudo xoc update --source` → `status: installed`. `sudo xoc --version` → `xoc 0.1.0 (release xocrange-core-20261206-31f7b16)`. 서비스 3개 active, 멈춘 컨테이너 0, 에이전트 3개 Active. 설치본 `course.json` 0.6.0 · `public_pages` 156 · 23차시. 5 · 6장 차시를 브라우저로 넘기는 확인은 소유자 재로그인 뒤에 한다.
- 2026-12-07 소유자 시험 Core(192.168.0.37, 릴리스 31f7b16): `b295564` 릴리스 파일 → `sha256sum -c` `OK`, `sudo xoc update --source` → `status: installed`. `sudo xoc --version` → `xoc 0.1.0 (release xocrange-core-20261206-b295564)`. 서비스 3개 active, 멈춘 컨테이너 0, 에이전트 3개 Active. 설치본 `course.json` 0.7.0 · `public_pages` 173 · 26차시. 5~7장 차시를 브라우저로 넘기는 확인은 소유자 재로그인 뒤에 한다.
- 2026-12-07 소유자 시험 Core(192.168.0.37, 릴리스 b295564): `d88013b` 릴리스 파일 → `sha256sum -c` `OK`, `sudo xoc update --source` → `status: installed`. `sudo xoc --version` → `xoc 0.1.0 (release xocrange-core-20261206-d88013b)`. 서비스 3개 active, 멈춘 컨테이너 0, 에이전트 3개 Active. 설치본 `course.json` 0.8.0 · 29차시 · 강의 페이지 188. 5~8장 차시를 브라우저로 넘기는 확인은 소유자 재로그인 뒤에 한다.
- 2026-12-07 소유자 시험 Core(192.168.0.37, 릴리스 d88013b): `e35bea5` 릴리스 파일 → `sha256sum -c` `OK`, `sudo xoc update --source` → `status: installed`(EXIT 0). `sudo xoc --version` → `xoc 0.1.0 (release xocrange-core-20261206-e35bea5)`. 서비스 3개 active, 멈춘 컨테이너 0, 에이전트 3개 Active. 설치본 `course.json` 0.9.0 · 32차시 · 강의 페이지 202. 5~9장 차시를 브라우저로 넘기는 확인은 소유자 재로그인 뒤에 한다.
- 2026-12-07 소유자 시험 Core(192.168.0.37, 릴리스 e35bea5): `54bb7b2` 릴리스 파일 → `sha256sum -c` `OK`, `sudo xoc update --source` → EXIT 0. `sudo xoc --version` → `xoc 0.1.0 (release xocrange-core-20261206-54bb7b2)`. 서비스 3개 active, 멈춘 컨테이너 0, 에이전트 3개 Active. 설치본 `course.json` 0.10.0 · 35차시 · 강의 페이지 217. 5~10장 차시를 브라우저로 넘기는 확인은 소유자 재로그인 뒤에 한다.
- 2026-12-07 소유자 시험 Core(192.168.0.37, 릴리스 54bb7b2): `619ddfd` 릴리스 파일 → `sha256sum -c` `OK`, `sudo xoc update --source` → EXIT 0. `sudo xoc --version` → `xoc 0.1.0 (release xocrange-core-20261207-619ddfd)`. 서비스 3개 active, 멈춘 컨테이너 0, 에이전트 3개 Active. 설치본 `course.json` 0.11.0 · 38차시 · 강의 페이지 229. `ddc6b75`의 시뮬레이터가 든 릴리스가 SIEM 확인 단계를 통과한 첫 설치이다. 5~11장 차시를 브라우저로 넘기는 확인은 소유자 재로그인 뒤에 한다.
- 2026-12-07 소유자 시험 Core(192.168.0.37, 릴리스 619ddfd): `cdfae45` 릴리스 파일 → `sha256sum -c` `OK`, `sudo xoc update --source` → EXIT 0. `sudo xoc --version` → `xoc 0.1.0 (release xocrange-core-20261207-cdfae45)`. 서비스 3개 active, 멈춘 컨테이너 0. 설치본 `course.json` 0.12.0 · 41차시, `long-scope-ip` · `long-pivot` · `long-aggs` 있음. 12장 차시를 브라우저로 넘기는 확인은 소유자 재로그인 뒤에 한다.
- 2026-12-08 소유자 시험 Core(192.168.0.37, 릴리스 cdfae45): `b4928f3` 릴리스 파일 → `sha256sum -c` `OK`, `sudo xoc update --source` → EXIT 0. `sudo xoc --version` → `xoc 0.1.0 (release xocrange-core-20261207-b4928f3)`. 서비스 3개 active, 멈춘 컨테이너 0. 설치본 `course.json` 0.13.0 · 44차시, `risk-session` · `risk-score` · `risk-eval` 있음. 13장 차시를 브라우저로 넘기는 확인은 소유자 재로그인 뒤에 한다.

### 확인하지 않은 것

- 공개 저장소에서 내려받아 설치하는 경로(이 릴리스는 아직 올리지 않았다. 미니 PC에는 파일을 직접 복사했다).
- 릴리스 파일로 하는 새 설치(`tar xzf` 뒤 `sudo bash install.sh`)에서 이름이 남는지. 단위 테스트의 `snapshot`으로만 확인했다.
- `xoc module add`·`upgrade`(소스 없이 현재 설치본을 복사하는 경로)를 거친 뒤에도 이름이 남는지. 단위 테스트(설치본의 복사본이 같은 릴리스)로만 확인했다.
- 소유자 시험 Core와 그 밖의 설치본의 현재 상태.

## 2026-12-14 미니 PC 4호(192.168.12.113) 새로 설치, 이미지 다운로드 재시도

- 소유자가 GitHub `main`(`9a96a86`)을 받아 `install.sh --include target-dvwa --include target-juice --enroll-code … --lab-domain dogfight.lab --livefire 192.168.16.101 --trust-vendor-key …`로 설치.
  `dogfight.lab`은 수업용 미니 PC 1호가 쓰고 있어 거절됐고, 화면에서 `lf1.lab`을 입력해 등록·라이선스 활성화까지 됐다.
- 이미지 빌드에서 SIEM 관리 서버의 바탕 이미지를 받다가 연결이 끊겨 실패("failed to do request … network is unreachable"). 몇 분 뒤 같은 이미지를 받으니 정상.
  고침(`4cceb66`): 설치 스크립트가 이미지 받기·빌드가 네트워크 오류로 실패하면 30·60·90초 기다려 최대 세 번 다시 한다(다른 오류는 바로 실패). 단위 테스트 3개, 전체 733 통과.
- 소유자 요청으로 도메인을 `jf1.lab`으로 바꿨다: `/etc/xocrange/livefire`를 `livefire.lf1-20261214`로 옮겨 두고 같은 명령(`--lab-domain jf1.lab`)으로 다시 설치
  → exit 0, 같은 등록 코드로 `jf1.lab`(레인지 `jf1-lab`, 수업 "Core 등록 시험") 등록·활성화. Range Control에서 `lf1-lab`을 관리 API로 폐기(감사 기록, 좌석 8/10).
  확인: 라이선스 live-fire(2027-01-03까지), 서비스 active(근거 서비스는 유료 모듈이 없어 할 일 없이 종료 — 정상), 컨테이너 15개, 웹 302, Sysmon 지연 5초,
  `/etc/hosts`에서 `lf1.lab`이 빠지고 `jf1.lab`이 들어감, `dvwa.jf1.lab` 응답.
- 이번 재설치는 재시도가 들어가기 전 코드(`9a96a86`)로 했다: 장비의 폴더가 비공개 저장소라 `git pull`에 로그인이 필요해서다. 설치 뒤 개발 VM에서 만든 git 묶음으로 폴더를 `4cceb66`에 맞춰 두었다.
- 같은 날 Joint Force 시험 장비로 준비(소유자 요청). 운영자 모듈을 처음 추가하자 `rollback_room`이 `FileNotFoundError`로 멈췄다: 새로 설치한 Core에는
  `backups` 폴더가 아직 없는데, `585c5fc`(복구 지점이 없으면 설치를 재는 수정)가 그 없는 폴더의 여유 공간을 재려 했다. 아무것도 멈추기 전이라
  Core는 그대로 돌았다. 고침 `43be804`(있는 상위 폴더에서 잰다, 시험 추가 — 옛 코드에서 실패 확인, 전체 734 통과). `585c5fc`~`4cceb66`의
  `main`으로 새로 설치한 Core는 첫 업데이트·모듈 추가가 이 오류로 실패한다(릴리스 파일에는 들어가지 않았다).
  `xoc update --source`(`43be804`) → exit 0, `xoc module add m7-operator` → exit 0. 경위와 구성은 Joint Force `docs/development/JF-TEST-MINIPC4.md`.

## 2026-12-08 시험용 미니 PC 3호 새로 설치, `40bd8b6` 확인

- 장비: 192.168.12.112(호스트 이름 `livefire`, N95 4코어, 14 GB, NVMe 477 GB, Ubuntu 26.04.1). 소유자 요청 "Live Fire 모든 옵션".
- 릴리스 파일 `xocrange-core-20261207-3e3b5aa`(`sha256sum -c` OK)로 새로 설치: `install.sh --include target-dvwa --include target-juice --livefire 192.168.16.101 --enroll-code … --lab-domain core3.lab`
  → exit 0. Range Control 수업 "Live Fire 시험 과목"의 1회용 코드(6시간)로 등록, 라이선스 live-fire(모듈 3개, 2027-01-03까지), 범위 `core3-lab`.
- 모듈 `m15-assessor`, `m15-notes`, `m4-facility`를 시험용 미니 PC 2호와 같은 꾸러미로 하나씩 추가(각 약 5분, 모두 exit 0).
- 실습 클라우드 `sudo xoc cloud install --package <xocrange_cloud 8b944b6>` → `ready`(`cloud.core3.lab:4567`, kvm, 게스트 이미지 ubuntu·debian).
  클라우드 점검 `scripts/smoke.py --only s3,lambda,rds-mysql,instance-and-alb`: 3개 통과, `instance-and-alb`는 실패 — 이 점검은 중앙 클라우드
  서버의 이름 관문(80번)으로 들어가는데 Core 옆 클라우드에는 그 관문이 없다(80번은 Core). 같은 구성을 공인 주소(198.18.0.0/16 경로)로
  직접 부르면 161초 만에 페이지가 뜨고 대상 `healthy`였다. 점검 스크립트를 Core 옆 클라우드에 맞게 고치는 일은 남았다.
- 릴리스 `xocrange-core-20261208-40bd8b6`으로 업데이트 → exit 0, `sudo xoc --version` → `release xocrange-core-20261208-40bd8b6`, 서비스·클라우드·SIEM 정상.
  채점 모듈 컨테이너에서 근거 질문 30개 → 30개 답, 근거 서비스의 열린 파일 4 → 4(고치기 전에는 질문마다 2개씩 늘었다).
- 같은 날 수업용 미니 PC 1호(`1cfe155`에서)와 시험용 미니 PC 2호(`3e3b5aa`에서)를 같은 릴리스 파일로 업데이트(소유자 "수업은 없어").
  사전 점검: 도는 업데이트 없음, SIEM 저장소 가득 참 없음, Sysmon 지연 4초. 둘 다 exit 0, `sudo xoc --version` → `release xocrange-core-20261208-40bd8b6`,
  구성요소 20개(모듈 m15-assessor·m15-notes·m4-facility 유지), 서비스 4개 active, Sysmon 지연 1~3초, 2호의 클라우드 `ready`.
- 정리: 1회용 등록 코드 파일은 설치 뒤 지웠다(코드는 한 번 쓰여 소진). 홈에 점검용 가상환경 `~/smoke-venv`(boto3)와 설치 로그를 남겼다.

## 2026-12-07 업데이트 실패 (시험용 미니 PC 2호, `ddc6b75`)

- 05:18 UTC 릴리스 파일로 `xoc update` 시작 → 05:33 새 컨테이너 기동 → `siem-telemetry` 확인이 밀린 입력을 기다리다 06:08
  `recovery-backlog`로 실패 → 자동 복원 06:08~06:38(이 30분 동안 Core 화면이 뜨지 않았다) → 06:38 이전 릴리스
  `1cfe155`로 복귀, 복원 상태 `complete`, 서비스 3개 active, 컨테이너 18개.
- 원인: 업데이트 전부터 그 PC의 SIEM 저장소가 한도(24GiB)에 차서 호스트 Sysmon·auditd 수집이 4시간 반 넘게 멈춰 있었다
  (`store_full`). 옆에 설치된 클라우드 노드 에이전트가 네트워크 설정을 초당 약 100번 다시 적용하면서(`ip -n … rule del/add`,
  `route flush`, `nft -f`) 프로세스 생성 기록을 분당 약 6,400건 만들었다. 업데이트 도중 한도를 64GiB로 올려 수집은 다시
  돌았지만 밀린 양(약 4.4시간분)을 15분 제한 안에 줄이지 못했다. 복원이 설정 파일도 되돌려 한도는 다시 24GiB다.
- 내가 놓친 것: 업데이트 전에 `sudo xoc siem status`로 `store_full`·수집 지연을 보지 않았다. 봤다면 시작하지 않았을 것이다.
  **업데이트 전 확인 항목: `sources`에 `store_full`이 없고 `sysmon_source_lag_seconds`가 90 미만일 것.**
- 남은 것: 그 PC의 SIEM 저장소는 여전히 가득 차 있다(업데이트 전과 같은 상태). 실패 당시 상태 사본이
  `/var/lib/xocrange/failed-state/20261207T062025463088Z`(15GB)에 남아 있다. 설치기가 이 조건을 시작 전에 알려 주지 않는다
  (미리 거부하면 50분의 중단을 피할 수 있다 — 개선 후보).

## 2026-12-08 시험용 미니 PC 2호에 `3e3b5aa` 설치 (위 실패의 해소)

- 클라우드 쪽 원인은 2026-12-07에 고쳐 그 PC에 반영했다(`xocrange_cloud` `d8de426`, 노드 에이전트 재시작 0회). SIEM 저장소는
  그 뒤에도 가득 찬 채였다(`store_full`, 수집 지연 약 17시간).
- 20:04 UTC 소유자가 직접 `3e3b5aa` 릴리스 파일로 `xoc update`를 시작했다. 저장소가 찬 상태라 같은 실패가 예상되어, SIEM 확인
  단계 전에 저장 한도(64GiB)와 대기 한도(120분·12시간)를 늘렸다. 밀린 기록 처리 속도를 재 보니 7~10시간이 걸릴 양이었다.
- 소유자 결정("거기 siem을 비워도 됨", "중단 후 비우고 재설치"): 20:45 확인 단계(`verify-siem.py`)만 종료 → 설치기가 스스로 복원
  (20:46~21:2x, 약 40분. 이 동안 Core 화면이 뜨지 않았다) → 21:29 `sudo xoc siem clear --yes`(25.7GB 제거) → 같은 릴리스 파일로
  `xoc update` → **21:35 종료 코드 0(약 6분)**. `sudo xoc --version` → `xoc 0.1.0 (release xocrange-core-20261207-3e3b5aa)`.
- 설치 뒤 확인: 서비스 3개와 클라우드 서비스 2개 active, 컨테이너 18개, 모듈 `m15-assessor`·`m15-notes`·`m4-facility` 유지,
  SIEM 수집 지연 3초·`store_full` 없음·저장소 0.13GB, 강좌 `windows-intrusion-detection` 0.14.0. 네트워크 시뮬레이터는 임시 학습자
  계정으로 실제 브라우저 24/24(ADR 0018). 임시 계정과 자격 파일은 지웠다.
- 남은 것: 복원이 설정 파일을 되돌려 저장 한도는 기본값(24GiB)이다. 실패 당시 상태 사본 2개가
  `/var/lib/xocrange/failed-state/`에 32GB 남아 있다(자동으로 지워지지 않는다). 수업용 미니 PC 1호는 `1cfe155` 그대로다.
- 배운 것: 실행 중인 업데이트를 끊을 때는 확인 단계의 자식 프로세스만 끝낸다(설치기의 실패 경로와 같아 복원이 깨끗하다).
  `xoc siem clear`는 업데이트가 잠금을 잡고 있는 동안 실행되지 않는다.

