# ADR 0004 — OS만 있는 VM에서 한 번 실행으로 설치

- 날짜: 2026-11-07
- 상태: 채택, 실제 VM 설치·통신 검증 통과 ([검증 기록](../development/VM-VALIDATION-2026-11-07.md))
- 근거: 사용자는 Docker 등을 수동으로 준비하는 절차 대신 설치 프로그램이 sudo 권한으로 필요한 작업을 끝내도록 요구했다.

## 결정

사용자 진입점은 `sudo bash install.sh`다. 기본 의존성·Docker/Compose·Python venv·저장 경로·커널 모듈·설치 계획·이미지 빌드·기동·수용 검증·부팅 등록을 설치기가 수행한다. 문서의 수동 Docker 설치는 개발자 조사 절차로만 남긴다.

모듈 선택은 기존 manifest와 plan 계약을 사용한다. 미구현 모듈은 조용히 건너뛰지 않는다. 현재 기본 프로필은 experimental security-path와 검증용 fixture이며, 전체 Community 제품의 완료와 구별해 상태를 기록한다.

Docker·containerd 저장소를 함께 구성하고, 기존 타 서비스나 런타임 데이터를 삭제·자동 이관하지 않는다. 전용 VM만 허용한다. 비밀정보를 릴리스 소스에 복사하지 않으며 실행 로그와 상태는 root 전용으로 저장한다.

성공 조건은 실제 통신·차단·우회 방지·출처 보존·IPS 재시작 복구 검사의 통과다. 명령 종료 코드와 상태 파일은 이를 반영한다. 부팅 서비스는 기존 검증 계획·로컬 이미지를 사용하며 재부팅 때 빌드나 이미지 갱신을 하지 않는다.

## 개정 (2026-12-02) — 물리 장비 허용

소유자 결정(2026-11-29): Core는 학습자마다 미니PC 한 대(N95, 16 GB, 512 GB)에 설치한다. "전용 VM만 허용한다"는 "xOC만 쓰는 전용 VM 또는 물리 장비"로 바꾼다. 설치기는 컨테이너 안에서만 거부한다(커널 모듈·브리지·방화벽 설정을 바꾸므로 자기 커널이 필요하다). 전용 여부는 종전처럼 다른 프로젝트의 컨테이너·겹치는 Docker 망·경로가 있으면 중단하는 검사로 본다. 검사 이름은 `virtual_machine`에서 `own_kernel`로 바뀌었다.

상태: 실행 검증(2026-12-02). 미니PC 한 대(Intel N150 4코어, 16 GB, NVMe 512 GB, Ubuntu Server 26.04, Secure Boot 켜짐)에 새로 설치했다. `--include target-dvwa --include target-juice`와 반 등록 코드로 실행해 Live Fire 등록·라이선스 활성화, 이미지 빌드, 수용 검사, SIEM 화면 검사까지 9분 50초에 `INSTALL_EXIT=0`으로 끝났다. 설치 뒤 Core·수집기·osquery·Sysmon·auditd가 active였고, 관측기가 Range Control에서 실습 클라우드 접속 정보를 읽었다(`cloud.json` `state: ready`). 확인하지 않은 것: 재부팅 뒤 자동 기동, 업데이트·복구, 브라우저 화면(첫 로그인의 암호 변경은 운영자가 한다).

두 번째 장비(2026-12-04, 같은 사양의 미니PC, 새로 설치한 Ubuntu Server 26.04). 같은 옵션과 같은 반 등록 코드로 9분 38초에 `INSTALL_EXIT=0`. 그 뒤 같은 장비에서 확인한 것:

| 확인 | 결과 |
|---|---|
| 재부팅 뒤 자동 기동 | Core·수집기·osquery와 컨테이너 16개가 스스로 올라왔다. 부팅에서 접속까지 약 3분이고 그중 2분은 OS의 `systemd-networkd-wait-online`이 꽂히지 않은 두 번째 랜 포트(`enp4s0`)를 기다린 시간이다(OS 설치 때의 netplan 설정, Core와 무관. 그 포트에 `optional: true`를 주면 없어진다). Core 자체는 47초 |
| `xoc update --source`(소스 한 커밋 변경) | 4분 41초에 통과, 새 릴리스로 교체 |
| 유료 모듈 2개(`m4-facility`, `m15-assessor`) 추가 | 각 4분대에 통과. **고친 것:** `xoc module add` 뒤에 `xoc module credentials`를 따로 실행하지 않으면 모듈이 Range Control에 붙지 않았다(두 장비 모두에서 빠뜨렸다). 이제 등록한 Core에서는 `module add`·`module upgrade`가 등록 때 받은 자격 증명을 넣는다(이미 있으면 그대로 둔다). 모듈을 지우고 다시 넣어 확인: 결과에 `credentials: installed`, 모듈 로그에 `Range Control credentials found` |
| 반 도메인 목록 | 두 미니PC의 `/etc/hosts` 관리 블록에 서로의 도메인(`dogfight.lab`, `core2.lab`)이 들어왔다 |
| 같은 장비에 실습 클라우드(M20)를 같이 설치 | Core의 서비스·컨테이너·타깃 경로(방화벽→IPS→WAF, `dvwa.core2.lab` 200)는 영향받지 않았고, Core 업데이트와 모듈 변경 뒤에도 클라우드가 정상이었다. Core만 돌 때 메모리 5.2 GiB, 3계층 서비스와 EKS(노드 2대)까지 띄웠을 때 8.6 GiB(15 GiB 중). 수치와 그 과정에서 고친 클라우드 쪽 문제는 `xocrange_cloud`의 `docs/development/STATUS.md` 2026-12-04 항목 |

여전히 확인하지 않은 것: 업데이트 실패 시 자동 복원(물리 장비에서), 512 MiB 강좌 패키지, 브라우저로 본 관리자 화면(첫 로그인의 암호 변경은 운영자가 한다).

## 후속 범위

공식 릴리스의 서명·digest 고정, 전체 Core 모듈, 디스크 자동 준비, 제품 업그레이드와 rollback은 별도 구현한다. 현재 자동 설치 코드를 작성했다는 사실을 빈 VM 설치 검증 통과로 취급하지 않는다.
