# ADR 0031: Community에서 클라우드·네트워크·DCOC를 혼자 해 본다 — 무료 모듈과 무료 패키지

상태: **채택(소유자 결정 2026-12-27).** 코드와 단위 테스트는 있음. 라이선스 없는 설치본에서의 실행 검증은 아직 없다(아래 "검증").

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
- **실행 검증은 아직 없다.** 라이선스 없는 새 설치본에 Core 릴리스, 시설 모듈 Community 판, 클라우드 무료 릴리스를 차례로 설치하고
  화면에서 장애 주입, 클라우드 사용, 네트워크 시뮬레이터 사용을 영상으로 남긴다. 학습자 장비 한 대(N95, 16 GB)의 메모리·디스크
  사용량도 함께 잰다.
