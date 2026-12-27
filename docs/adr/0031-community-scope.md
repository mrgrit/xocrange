# ADR 0031: Community에서 클라우드·네트워크·DCOC를 혼자 해 본다 — 무료 모듈과 무료 패키지

상태: **채택(소유자 결정 2026-12-27).** 코드·단위 테스트, 라이선스 없는 새 설치본에서의 실행 검증(2026-12-27, 영상 `xocrange-048`~`054`)이 있다.

## 배경

Community를 공개하면서 범위를 다시 정했다. 유튜브·인스타 영상은 클라우드·네트워크·DCOC까지 보여 주는데, 지금 Community로
따라 할 수 있는 것은 보안 실습뿐이다. 소유자 판단은 이렇다. 사용자가 많아지는 것이 복제에 맞서 가치를 지키는 방법이고, 사용자는
영상에서 본 것을 직접 해 볼 수 있어야 늘어난다. 유료 등급과의 차이는 도메인이 아니라 **평가되느냐·수업으로 운영하느냐·AI가 하느냐**로
둔다(정본 `xocrange_plan/docs/TIERS.md`, 2026-12-27 결정).

## 결정

1. **Community가 혼자 해 볼 수 있는 것**
   - 클라우드 실습(M20): 학습자 장비에 Core와 함께, 계정 1개. 반 공용 서버는 Live Fire로 남긴다.
   - 네트워크 시뮬레이터: 지금과 같다(ADR 0029).
   - DCOC: 설비 시뮬레이터와 공개 장애 12종을 손으로 주입. 나머지 44종, 시나리오 훈련 과정(drills), 강사의 반 전체 장애는
     Live Fire 시설 모듈에만 있다.
2. **코드는 Core로 옮기지 않는다.** "Core 이미지에 유료 기능을 넣지 않는다", "시설 물리 계산과 장애는 M4의 일" 규칙은 그대로다.
   - 시설 모듈은 같은 소스에서 두 패키지를 만든다. Community 판(`xocrange_livefire/scripts/build-m4-community.py`)은
     `commercial: false`, `minimum_tier: community`이고, `edition.yaml`이 주입할 수 있는 장애를 정하며 `drills.yaml`이 없다.
     모듈 ID는 같은 `m4-facility`라서 Live Fire로 옮길 때는 라이선스를 넣고 `xoc module upgrade m4-facility --package <Live Fire 패키지>`.
   - 클라우드는 무료 릴리스 파일(`xocrange_cloud/scripts/build-community-release.py`)로 낸다. 설치는 지금처럼
     `sudo xoc cloud install --package <폴더>`다.
   - 두 패키지의 사용 허락은 Core와 같은 비상업·교육 범위의 무료 사용 약관이다(초안, 소유자 검토 전). 소스 저장소는 비공개로 둔다.
3. **Core에서 바뀌는 것**
   - 설치 계획: 능력 `facility-state`를 무료 모듈도 가질 수 있다(여전히 하나만). 무료 모듈에는 Range Control 자격 증명 볼륨을
     붙이지 않는다. 반 전체 장애는 Live Fire 기능이다. ADR 0014 1항("유료 모듈 하나만")을 이렇게 고친다.
   - `xoc cloud install`: Live Fire 라이선스 검사를 없앤다. ADR 0015 2026-12-04 개정의 "Live Fire 이상"을 고친다.
   - 화면: 시설 모듈에 시나리오 훈련 과정이 없으면 시설 화면이 "강사 도구" 대신 "장애 주입"을 보여 주고, 훈련 목록 자리에
     "시나리오 훈련 과정은 Live Fire 시설 모듈에 들어 있다"고 알린다. 모듈이 없을 때의 안내도 고친다.
   - C7 계약은 바꾸지 않는다. 무료 모듈은 이미 `community` 모드로 승인된다.

## 검토한 다른 방법

- 무료 부분을 Core 저장소로 옮기기: 키 없이 한 번에 설치된다는 장점이 있다. 하지만 시설 상태·클라우드 계정을 유료 모듈만 갖게 한
  설치 검사와 경계 검사(`boundary.py`)를 곳곳에서 고쳐야 하고, 시설 물리 모델이 공개 소스가 된다.
- 하나의 시설 패키지가 라이선스를 읽어 장애 목록을 바꾸기: Core가 모듈에 등급을 알려 주는 새 통로가 필요하다. 두 패키지 방식은 새
  통로 없이 Community 장비에 유료 내용(훈련 과정)을 아예 두지 않는다.

## 검증

- 단위 테스트: Core `tests/test_facility.py`(무료 모듈의 시설 볼륨, 자격 증명 볼륨 없음, 둘째 보유 모듈 거절),
  `tests/test_cloud_local.py`(community 등급 허용). Live Fire `tests/test_m4_facility.py`(Community 판은 12종만 제공하고 나머지는
  `not_in_edition`으로 거절, 훈련 목록 없음, 패키지 구성). 클라우드 `tests/test_community_release.py`.
- **실행 검증(2026-12-27, 시험용 미니 PC 2호 192.168.12.111, 4코어·16 GB, Ubuntu 26.04).** 기존 설치(Live Fire 라이선스, 모듈 3개,
  클라우드)를 백업(`/root/xoc-before-community-20261227/`) 뒤 모두 지우고 라이선스 없이 차례로 설치했다. 영상: 게시판 `xocrange-048`~`054`.
  - Core 릴리스 `xocrange-core-20261227-65b9986`: 설치기 exit 0, 약 15분, `xoc license status` → `community`. 설치 뒤 메모리 약 4 GB, 디스크 24 GB.
    첫 시도는 실패했다: 지우는 스크립트(내 실수)가 `/opt/sysmon`만 지우고 `sysmon.service`를 남겨 설치기가 Sysmon을 설치된 것으로 보았다.
    설치기는 이제 프로그램 없는 유닛을 미설치로 본다(`install-telemetry.sh`, 다음 릴리스).
  - 시설 모듈 Community 판 m4-facility 0.2.1: `xoc module add` exit 0, 약 5분, 라이선스 없이 승인. 화면: B1 실시간 설비 값, [DCOC 설비 운영]이
    새 창으로 열림, 장애 선택 12종(Live Fire 전용 장애 없음), 항온항습기 정지 주입 → 경보 → 되돌림, 시나리오 훈련 과정 없음 안내.
  - 실습 클라우드 무료 패키지 `ceeb88f`: `xoc cloud install` exit 0, 약 5분, `status: ready`. 콘솔에 IAM 사용자로 로그인 → S3 버킷 생성 →
    Core [클라우드 실습]의 계정 리소스에 그 버킷이 나타남.
  - 네트워크 시뮬레이터(6F): 기본 랩 160개, NA 2-1 랩에서 PC 명령 프롬프트 ping·ipconfig, [Core에 저장]. 채점·AI 어시스턴트 버튼은 숨겨져 있다.
  - 세 가지를 모두 설치한 뒤 메모리 사용 약 5 GB / 14 GB(사용 가능 9 GB), 디스크 27 GB. 장비 한 대에 학습자 한 명 구성으로 여유가 있다.
  - 발견해 고친 문구: 6F 항목과 화면 설명이 "학교 서버의 실습 클라우드", "수업에서 쓰는"으로 되어 있어 이 장비의 클라우드와 맞지 않았다(다음 릴리스).
  - 남은 것: 무료 모듈·패키지 사용 조건(LICENSE)은 초안이며 소유자 검토 전. 공개 저장소·배포 경로 게시는 소유자 단계. 클라우드 콘솔 홈의
    "리소스 한도는 수업 운영자가 계정별로 정합니다" 문구는 혼자 쓰는 설치본에 맞지 않는다(클라우드 저장소에서 고칠 것).
