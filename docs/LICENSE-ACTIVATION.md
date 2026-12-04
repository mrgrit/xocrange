# 라이선스 적용 절차

xOC Range Core는 라이선스 없이 Community로 동작한다. 유료 등급(Live Fire, Joint Force)은 공급사가
서명한 라이선스를 Core에 활성화해야 쓸 수 있다. 이 문서는 지금 구현된 절차를 적는다. 등급과 판매
정책은 정본 계획(`xocrange_plan`의 `docs/TIERS.md`, `docs/LICENSING.md`, `docs/PACKAGING.md` C7)을 따른다.

## 1. 구성

| 무엇 | 어디 | 설명 |
|---|---|---|
| 라이선스 | `/etc/xocrange/entitlements/license.json` | 등급, 기관, 레인지, 허락한 모듈과 버전 범위, 만료, 학생 도메인. 공급사 키로 서명 |
| 설치 식별 | `/etc/xocrange/entitlements/identity.json` | 이 Core의 기관·레인지. 라이선스의 값과 같아야 한다 |
| 신뢰하는 공급사 키 | `/etc/xocrange/entitlements/trust/<키 이름>.pem` | 공개키만 둔다. 개인키는 Core에 없다 |
| 등록 정보(Live Fire) | `/etc/xocrange/livefire/` | 학교 서버 주소, 레인지, 도메인, 학교 서버에 붙을 자격 증명 |

Core는 요청마다 서명·만료·식별을 다시 확인한다. 화면에 보이는 등급 표시는 안내용이며 권한은
항목별 확인으로 정한다. 만료되면 이미 설치된 유료 기능은 읽기만 된다.

## 2. 경로 A — 반 등록 코드 (Live Fire, 수업용)

학교 서버(Range Control)가 공급사의 발급자 인증서(등급·좌석 수·만료 포함)를 갖고, 학생 Core마다
라이선스를 발급한다.

1. **관리자(한 번):** Range Control에 발급자 인증서와 공급사 공개키를 넣는다(관리 화면 또는
   `POST /admin/issuer`).
2. **강사:** 반 등록 코드를 만든다. 유효 시간과 사용 횟수를 정한다.
3. **학생:** Core를 설치할 때 코드와 자기 실습 도메인을 넣는다.
   ```bash
   sudo bash install.sh --enroll-code <코드> --lab-domain alice.lab
   ```
   학교 서버를 자동으로 찾지 못하면 `--livefire <서버 주소>`를, 공급사 키를 아직 신뢰하지 않는
   Core라면 `--trust-vendor-key <공개키 파일>`을 더한다.
4. 설치기가 학교 서버에 등록하고, 받은 라이선스를 활성화한 뒤 설치를 계속한다. 좌석 하나가 쓰인다.
   설치가 중간에 실패해도 받은 등록 결과는 보관되며, 다시 실행하면 코드를 또 쓰지 않고 이어 간다.

코드가 틀렸거나 만료된 경우, 도메인이 실습용 이름(`.lab`·`.test`·`.internal`·`.home.arpa`)이 아닌
경우, 같은 도메인을 다른 학생이 쓰는 경우, 좌석이 없는 경우에는 등록을 거절하고 안내 문구를 낸다.
코드 없이 설치하면 Community로 설치된다.

## 3. 경로 B — 라이선스 파일 (수동)

공급사가 준 라이선스 파일을 직접 넣는다. Joint Force는 지금 이 경로뿐이다.

```bash
sudo xoc license trust --file <공급사 공개키.pem> --key-id <키 이름>     # 그 키를 처음 쓸 때 한 번
sudo xoc license activate --file <license.json> --institution <기관> --range <레인지>
sudo xoc license status
```

- `--institution`과 `--range`는 라이선스 안의 값과 같아야 한다.
- 이미 라이선스가 있으면 새 것으로 바뀐다(예: Live Fire로 등록한 Core를 Joint Force로 올리기).
- 라이선스 파일은 비밀로 다룬다. 0600으로 두고, 활성화한 뒤 지운다.

## 4. 유료 모듈 받기

라이선스는 권한이고, 모듈은 따로 받는다.

```bash
sudo xoc module login --registry <레지스트리 주소> [--ca <레지스트리 CA 파일>]
sudo xoc module add <모듈 ID> --package <패키지 폴더>
```

- `module login`은 활성 라이선스를 자격 증명으로 공급사 레지스트리에 로그인한다. 레지스트리는
  라이선스가 허락한 모듈 이미지만, 만료 전까지만 내준다.
- 모듈 패키지는 레지스트리 주소와 `@sha256:` 다이제스트로 이미지를 고정해야 설치된다.
- 수업 코드로 등록한 Core에서는 `module add`가 학교 서버에 붙을 자격 증명(등록 때 받은 것)을 모듈에 같이 넣는다(학교 서버와
  통신하는 모듈만, 2026-12-04부터). 모듈에 이미 자격 증명이 있으면 바꾸지 않는다. 다른 자격 증명을 넣거나 다시 넣으려면
  `sudo xoc module credentials <모듈 ID> --from <폴더>`를 쓴다. 등록하지 않고 라이선스 파일로 활성화한 Core는 이 명령을 직접 실행한다.
- 모듈을 새 버전으로 바꿀 때는 `sudo xoc module upgrade --package <패키지 폴더>`.

## 4.1 실습 클라우드를 이 장비에 설치 (Live Fire 이상, 2026-12-04)

실습 클라우드는 Core의 구성요소가 아니라 같은 장비에서 따로 도는 서비스다([ADR 0015](adr/0015-cloud-practice-module.md)의
"2026-12-04 개정"). 그 장비의 학습자 혼자 쓴다.

```bash
sudo xoc cloud install --package <클라우드 패키지 폴더>   # 등급 확인 → 클라우드 설치 → 학습자 계정 1개 → Core에 연결
sudo xoc cloud status                                    # 상태, 주소, 내 PC에 넣을 hosts 줄과 경로
sudo xoc cloud credentials                               # 액세스 키와 콘솔 암호 (화면에는 나오지 않는다)
```

- 활성 라이선스가 Live Fire 이상이 아니면 `cloud_not_licensed`로 거절한다. `/dev/kvm`이 있으면 `kvm`, 없으면 소프트웨어
  에뮬레이션(`tcg`, 인스턴스가 훨씬 느리다)으로 설치한다.
- 설치 뒤 1분 안에 Core의 "클라우드 실습" 메뉴가 이 장비의 클라우드를 보여 주고, 학습자의 API 호출 기록이 SIEM에 들어온다.
  학교 서버에 공용 클라우드가 있어도 이 장비의 것이 우선한다.
- 다시 실행하면 클라우드를 그 패키지로 갱신한다. 계정과 관리 토큰은 그대로 둔다.
- 학습자 PC 준비(hosts 한 줄, 경로, 인증기관 인증서)는 "클라우드 실습" 화면의 "내 PC 준비"에 있다.

## 5. 확인

| 확인할 것 | 방법 |
|---|---|
| 등급·만료·도메인 | `sudo xoc license status` |
| 화면 | Core 화면 머리말의 등급 표시(없으면 Community, 만료면 "만료" 표시) |
| 설치된 모듈 | `sudo xoc module list` |
| 학교 서버 쪽 | Range Control의 반 화면에서 등록된 Core(도메인·주소·최근 접속) |

## 5.1 발급 뒤에 모듈이 늘었을 때: 라이선스 다시 받기

학교의 발급자 인증서에 모듈이 더해지거나 기간이 늘면, 이미 등록한 Core는 한 번 다시 받아야 한다.

```bash
sudo xoc license renew
```

등록 때 받은 범위 인증서로 학교 Range Control에 접속해 지금 기준의 라이선스를 받아 활성화한다. 범위·도메인·좌석은
그대로다. 받은 라이선스는 파일로 넣을 때와 똑같이 오프라인으로 검증하고, 맞지 않으면 쓰던 라이선스를 그대로 둔다.
반 등록 코드로 등록한 Core에서만 된다(구현 2026-11-20, 단위 시험 통과, 설치본에서 실행 검증 전).

## 6. 지금의 한계 (2026-11-19)

- **시험용 키뿐이다.** 개발·시연 환경의 발급자 인증서와 라이선스는 시험용 공급사 키로 서명했다.
  실제 공급사 키의 보관과 발급 업무(백오피스) 운영 절차는 정해지지 않았다. 저장소에는 검증용
  공개키만 두고, 시험 키를 배포 빌드에서 신뢰하지 않는다.
- **Joint Force 자동 발급이 없다.** 반 등록 코드는 Live Fire 등급을 발급한다.
- **등급만으로 열리는 화면은 없다.** Core의 층 접근은 2F·B1·옥외·6F로 고정이고, 유료 층의 내용은
  해당 유료 모듈이 제공한다.
- 공급사 레지스트리의 인증서는 시험용 CA다(`--ca`로 넘긴다).

실행 기록: [Live Fire 학생 도메인](development/LIVEFIRE-DOMAINS-RUN-2026-11-16.md),
Live Fire 저장소의 `docs/development/L17-PAID-DELIVERY.md`.
