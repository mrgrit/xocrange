# xOC Range Core Community 사용자 안내

교수자·운영자가 xOC Range Core를 설치하고 수업에 쓰기 위한 안내다. 개발·검증 기록은 [docs/development](development/)에 있다.

## 1. 준비

| 항목 | 요구 사항 |
|---|---|
| 운영체제 | Ubuntu Server 26.04 LTS, amd64. xOC만 쓰는 **전용 VM 또는 서버** |
| CPU | 2 vCPU 이상(설치 사전 검사 기준). 수업용 권장은 [9절](#9-권장-사양) |
| 메모리 | SIEM 대시보드 포함 8 GiB 이상, `--without siem-ui`이면 4 GiB 이상 |
| 디스크 | 데이터 경로 여유 20 GB 이상. SIEM을 쓰면 [9절](#9-권장-사양)의 디스크 권장치를 따른다 |
| 네트워크 | 설치 중 인터넷 접속(패키지·이미지 다운로드. 아카데미 콘텐츠는 소스에 포함). 학습자 PC에서 서버의 443/80 포트 접속 |

다른 Docker 컨테이너나 서비스가 이미 돌고 있는 서버에는 설치하지 않는다. 설치기는 남의 컨테이너·데이터를 지우지 않고 중단한다.

## 2. 설치

```bash
git clone https://github.com/mrgrit/xocrange.git
cd xocrange
sudo bash install.sh
```

Docker를 포함한 필요한 패키지를 설치기가 설치하고, 설치한 뒤 실제 통신·차단·로그 수집을 검사한다. 새 VM에서 7~10분 걸린다. 검사가 하나라도 실패하면 비정상 종료하고 실패 단계와 로그 위치(`/var/log/xocrange/install-*.log`)를 보여 준다.

기본 설치에 포함되는 것:

- 보안 경로: 방화벽(nftables) → IPS(Suricata) → WAF(Apache·ModSecurity) → 검증용 타깃
- 장비 콘솔 3종(방화벽·IPS·WAF), Core 관리 화면, 데이터센터·운영 개요·NOC 2층
- SIEM: 8종 로그 수집, Wazuh 분석, 대시보드(Wazuh Dashboard, 검색·시각화)
- 호스트 로그 수집(엔드포인트 모니터링): osquery·Sysmon·auditd
- 아카데미(교재·실습 노트)

자주 쓰는 설치 옵션:

```bash
sudo bash install.sh --public-host xoc.school.example   # 브라우저에서 쓸 DNS 이름 또는 IP
sudo bash install.sh --without siem-ui                  # 메모리가 작을 때: SIEM 대시보드만 제외
sudo bash install.sh --data-dir /srv/xoc-data           # 미리 마운트한 별도 데이터 디스크
bash install.sh --dry-run                               # 바꾸지 않고 작업 순서만 확인
```

## 3. 처음 접속

서버 터미널에서 접속 정보를 확인한다.

```bash
sudo xoc platform credentials    # Core 관리 화면: https://서버주소/core/  (계정 admin)
sudo xoc siem credentials        # SIEM 대시보드: https://서버주소/siem/  (Core와 별도 계정)
```

`sudo xoc siem credentials`는 SIEM 계정 두 개를 보여 준다.

| 계정 | 쓰는 사람 | 할 수 있는 것 |
|---|---|---|
| `admin` | 강사·운영자 | 전부(대시보드·저장 검색 만들기와 고치기, 규칙 편집, 설정) |
| `student` | 학생(여럿이 같이 쓰는 계정) | 로그·경보 검색, 대시보드와 Wazuh 화면 보기. 저장·수정·삭제·설정 변경·비밀번호 변경은 거부된다 |

`student`로 여러 명이 동시에 접속해도 된다. 검색어·시간 범위·고른 컬럼은 각자의 브라우저에만 남고, 탭을 닫으면 사라진다.
학생이 같이 볼 저장 검색이나 대시보드는 `admin`으로 만들어 둔다. `student`의 비밀번호는 설치할 때 정해져 바뀌지 않는다.

1. 브라우저에서 `https://서버주소/core/`를 연다.
2. 처음 로그인하면 초기 비밀번호를 바꿔야 한다. 바꾼 비밀번호는 위 명령으로 다시 볼 수 없으니 따로 보관한다.
3. **관리자 계정을 하나 더 만든다**(사용자 관리). 비밀번호 재설정 명령이 아직 없어서, 관리자 비밀번호를 잊으면 다른 관리자가 바꿔 줘야 한다.

인증서 경고를 없애려면 서버의 `/etc/xocrange/ca.crt`를 학습자·교수자 PC에 "신뢰할 수 있는 루트 인증 기관"으로 한 번 등록한다.

계정 역할은 관리자(전체), 운영자(장비 정책 미리보기·적용), 조회자(보기만)다. 로그인은 계정마다 15분 동안 **실패 10회**까지 허용한다. 넘으면 그 계정은 15분 뒤에 다시 로그인할 수 있다. 성공한 로그인은 세지 않는다.

## 4. 수업에서 쓰기

| 하고 싶은 것 | 위치 |
|---|---|
| 전체 구성과 장비 상태 보기 | Core → 데이터센터(2층에서 랙 → 장비) |
| 방화벽·IPS·WAF 정책 보기·바꾸기 | Core → 장비 콘솔(`#fw`, `#ips`, `#waf`). 적용하려면 관리자가 **접근 제어 → 쓰기 허용**을 켠다 |
| 공격·차단 로그 분석 | SIEM 대시보드(`/siem/`) 또는 `sudo xoc siem query --source suricata --confirmed` |
| 교재와 실습 노트 | Core → 아카데미(6층). 차시마다 실습 노트가 자동 저장된다 |
| 공격 실습 단말·업무용 PC에서 명령 실행 | Core 왼쪽 메뉴의 **웹 터미널**(화면 위쪽 계정 옆, 실습 환경의 "웹 터미널 열기"로도 열린다. 화면 아래에 뜨고 다른 화면으로 옮겨도 남는다. 연결이 끊겨도 30분 안에는 하던 셸로 돌아온다). SSH 프로그램으로 붙으려면 Core → 실습 환경의 접속 명령. 기존 설치본에는 `sudo xoc module add web-terminal`로 추가한다 |
| 방화벽·IPS·SIEM 등 장비 컨테이너의 셸 | 웹 터미널 위쪽의 **Core 장비** 단추 → 이 장비(Core가 설치된 서버)의 계정과 비밀번호로 로그인 → `sudo docker ps`로 이름을 보고 `sudo docker exec -it <컨테이너> sh`. 여기서 실행한 명령은 터미널 기록에 남지 않는다(ADR 0020). 웹 터미널에서 `ssh <계정>@10.20.30.254`를 쳐도 같은 곳이다 |
| 실행한 명령과 출력을 실습 노트에 넣기 | 아카데미 → 차시의 실습 노트 → **터미널 기록 넣기**. 웹 터미널에서 실행한 명령·종료 코드·출력이 목록으로 나오고, 고른 것이 "명령 · 출력" 블록으로 들어간다(캡처·복사 불필요). 목록은 터미널이 12시간 기억하고, 실행한 명령과 출력은 이 장비에 24시간 남는다(Live Fire의 Assessor 모듈이 설치된 장비에서는 채점 근거로 조회될 수 있다). **기록 비우기**는 둘 다 지운다 |
| 네트워크 구성 연습(라우터·스위치·PC) | Core → **네트워크 시뮬레이터**. 장비를 놓고 케이블로 이은 뒤 장비를 두 번 눌러 명령줄(IOS 형식)로 구성하고, PC의 명령 프롬프트에서 `ping`으로 시험한다. 위쪽 **실습**에서 과제가 딸린 랩을 과정별 목록에서 골라 연다(지금 랩 대신 열리므로, 남길 작업은 먼저 **저장**한다). 무선 공유기·AP, IP 전화기, 방화벽 장비도 놓을 수 있고, **시뮬레이션**을 켜면 `ping` 같은 패킷이 지나간 경로를 단계별로 다시 볼 수 있다. 작업은 그 브라우저에 자동 저장되고, **저장**으로 파일을 받아 다른 PC에서 **열기**로 이어 한다. 브라우저 안에서만 도는 연습용 가상 장비이며 실습망과는 무관하다. 채점은 하지 않는다 |
| 실습 노트를 AI가 정리한 초안 받기 | Live Fire 이상에서 모듈 `m15-notes`를 설치했을 때만 노트에 **AI 정리 초안** 단추가 생긴다. 노트의 글이 학교 서버(Range Control)의 AI 모델로 가고, 받은 초안은 학습자가 눌러야 노트 아래에 덧붙는다. Community에는 없다 |

장비 정책 변경은 미리보기 → 적용 순서이며, 모든 변경이 감사 기록에 남고 이전 상태로 되돌릴 수 있다.

### 실습 타깃 추가 (Juice Shop · DVWA)

```bash
sudo xoc module add target-juice
sudo xoc module add target-dvwa
sudo xoc platform targets        # 학습자 PC hosts 파일에 넣을 한 줄
```

학습자 PC의 hosts 파일(또는 기관 내부 DNS)에 출력된 줄(`서버IP juice.xoc.range dvwa.xoc.range`)을 넣고 `https://juice.xoc.range/`로 접속한다. 요청은 모두 방화벽 → IPS → WAF를 지나며 SIEM에 기록된다.

### 수업 전 초기화

이전 수업의 경보가 새 분석에 섞이지 않도록 수업 전에 SIEM과 장비 로그를 비운다.

```bash
sudo xoc siem clear          # 지울 양만 보여 준다
sudo xoc siem clear --yes    # 실제로 지운다
```

SIEM 수집 이벤트·검색 색인·Wazuh 경보·방화벽/IPS/WAF 로그를 지운다. 계정·장비 정책·감사 기록·학습자 실습 노트·대시보드는 남는다. **되돌릴 수 없으므로** 남겨야 할 기록이 있으면 먼저 백업한다.

## 5. 상태 확인

```bash
sudo xoc siem status                                        # "status": "ready"이면 정상
systemctl status xocrange-core xocrange-collector           # 서비스 상태
sudo xoc lab verify --plan "$(sudo python3 -c "import json;print(json.load(open('/var/lib/xocrange/last-install.json'))['plan'])")" --isolated-vm
```

`xoc siem status`의 `degraded`는 수집이 밀리거나, 손상된 입력이 격리됐거나, 센서가 멈춘 상태다. `sources`에서 `ready`가 아닌 항목을 본다.

| 표시 | 뜻과 조치 |
|---|---|
| `disk_reserve` | 디스크 여유가 2 GiB 미만이라 수집을 멈췄다. 공간을 확보하면 멈춘 동안의 로그까지 이어서 수집한다 |
| `logging_suspended`(sensor-auditd) | 디스크가 찼을 때 auditd가 기록을 멈췄다. 공간이 돌아오면 1~2분 안에 자동으로 다시 시작한다. 멈춘 동안의 감사 기록은 남지 않는다 |
| `quarantined` 증가 | 해석할 수 없는 입력(예: 디스크가 찬 순간 잘린 로그 줄)을 원본째 격리했다. 보존 기간(1일)이 지나면 사라진다 |
| `lagging`(host-sysmon) | 호스트 로그(Sysmon)가 많아 2분 이상 뒤처졌다. 대개 저절로 따라잡는다 |

## 6. 백업·업데이트·복구

```bash
sudo xoc backup create /var/lib/xocrange/backups/before-semester
sudo xoc backup verify /var/lib/xocrange/backups/before-semester
sudo xoc backup restore /var/lib/xocrange/backups/before-semester

cd ~/xocrange && git pull
sudo xoc update --source "$PWD"     # 실패하면 이전 상태로 자동 복원
sudo xoc recover                    # 정전·중단 뒤 남은 작업 정리
```

백업에는 비밀번호·키·로그가 들어 있으니 root만 읽을 수 있게 보관하고 외부에 올리지 않는다. 업데이트는 서비스를 잠시 멈추고 복구 지점을 만든 뒤 진행하며, 검사에 실패하면 이전 설정·데이터·이미지로 되돌린다.

업데이트·재설치의 복구 지점은 `/var/lib/xocrange/backups/before-install-<시각>-<번호>`에 생기며 설치 상태 전체(주로 SIEM DB)를 복사하므로 SIEM DB 크기만큼 디스크를 쓴다. 성공하면 방금 만든 것 하나만 남기고 이전 복구 지점은 자동으로 지운다. `xoc backup create`로 직접 만든 백업(다른 이름)은 지우지 않으므로 필요 없어진 것은 직접 정리한다(`sudo du -sh /var/lib/xocrange/backups/*`).

2026-11-15 이전 개발 버전을 `git clone`으로 설치했다면 아카데미 콘텐츠를 내려받던 `contents/` 폴더가 저장소에 새로 포함된 같은 경로와 겹쳐 `git pull`이 멈춘다. `mv contents ../contents.old` 후 `git pull`, `python3 scripts/verify-contents.py`로 확인하고 업데이트한다. 저장소 파일을 직접 고친 적이 있으면 먼저 `git stash`로 보관한다.

### 릴리스 파일로 업데이트 (Git 저장소 접근이 없을 때)

교재 독자처럼 소스 저장소에 접근할 수 없으면 릴리스 파일로 업데이트한다. 릴리스 파일은 [독자 공유 저장소 hack_ir_release의 Releases](https://github.com/mrgrit/hack_ir_release/releases)에 올라간다. 한 릴리스에 두 파일이 있다.

| 파일 | 내용 |
|---|---|
| `xocrange-core-<날짜>-<커밋>.tar.gz` | Core 소스(설치기가 쓰는 파일만, `contents/` 포함). 압축을 풀면 같은 이름의 폴더 하나가 생긴다 |
| `xocrange-core-<날짜>-<커밋>.tar.gz.sha256` | 위 파일의 SHA-256. `sha256sum -c`로 확인한다 |

Core 서버에서 실행한다. 아래 이름은 예시이며 Releases 화면의 실제 이름으로 바꾼다.

```bash
mkdir -p ~/xoc-release && cd ~/xoc-release
V=xocrange-core-20261205-6625b74
curl -fLO https://github.com/mrgrit/hack_ir_release/releases/download/core-20261205-6625b74/$V.tar.gz
curl -fLO https://github.com/mrgrit/hack_ir_release/releases/download/core-20261205-6625b74/$V.tar.gz.sha256
sha256sum -c $V.tar.gz.sha256          # "<파일 이름>: OK"가 나와야 한다
tar xzf $V.tar.gz
sudo xoc update --source "$PWD/$V"     # 실패하면 이전 상태로 자동 복원
```

- `sha256sum -c`가 `FAILED`를 출력하면 받은 파일이 손상된 것이다. 지우고 다시 받는다. 확인에 실패한 파일로 업데이트하지 않는다.
- `--source`에는 압축을 푼 폴더의 절대 경로를 준다(`$PWD/$V`).
- 업데이트가 끝나면 `sudo xoc --version`이 `xoc 0.1.0 (release <릴리스 이름>)`을 출력한다. 화면 왼쪽 위에도 `릴리스 core-<날짜>-<커밋>`이 보인다. 이 표시는 이름 표시가 들어간 릴리스부터 나온다. 그 전 릴리스(`xocrange-core-20261205-6625b74`)는 `readlink /opt/xocrange/current`의 마지막 부분이 폴더 안 `RELEASE.json`의 `source_digest`와 같은지로 확인한다(모듈을 따로 추가한 Core에서는 다르다).
- 내려받은 폴더(`~/xoc-release`)는 업데이트 뒤 지워도 된다. 설치본은 `/opt/xocrange/releases/`에 따로 복사된다.

릴리스 파일을 만드는 방법(관리자용)은 [docs/development/RELEASE-FILES.md](development/RELEASE-FILES.md)에 있다.

## 7. 문제 해결

| 증상 | 확인 |
|---|---|
| 설치 실패 | 출력된 단계와 `/var/log/xocrange/install-*.log`, `sudo cat /var/lib/xocrange/last-install.json` |
| 접속 안 됨 | 서버 IP·방화벽(443/80), `--public-host` 값, `systemctl status xocrange-core` |
| 브라우저 인증서 경고 | `/etc/xocrange/ca.crt`를 PC에 신뢰 등록 |
| 로그인 거부(잠시 후 다시) | 실패 10회로 15분 잠김. 기다리거나 다른 관리자가 비밀번호를 바꿔 준다 |
| 타깃 주소가 열리지 않음 | 학습자 PC hosts 파일, `sudo xoc platform targets` 출력 |
| SIEM에 로그가 안 보임 | `sudo xoc siem status`의 `sources`, 디스크 여유(`df -h`) |

## 8. 지원 범위와 제한

- 단일 서버·단일 기관용이다. 여러 반을 서로 격리하는 다중 사용자 기능, 공방전·자동 채점, AI 에이전트는 Community에 없다(유료 모듈 범위).
- Core 화면은 정답을 보여 주지 않고 채점하지 않는다. 실습 노트는 기록으로만 보관한다.
- SSH 실습(`ssh-lab`)과 platform만 설치하는 `bootstrap` 단독 구성은 이번 RC에 없다.
- 관리자 비밀번호 재설정 명령이 없다(관리자 2명 이상 권장).
- 학습자 타깃 이름(`*.xoc.range`)은 공개 DNS가 아니라 hosts 파일·기관 DNS로 쓴다.

## 9. 권장 사양

| 구성 | 측정 근거 | 권장 |
|---|---|---|
| SIEM 제외 최소 구성 | 2 vCPU·4 GiB 빈 VM 설치·검증, RAM 사용 약 0.9 GiB | 2 vCPU·4 GiB·디스크 40 GB |
| 기본 구성(SIEM·대시보드 포함) | 8 vCPU·15 GiB 새 VM에서 설치·재부팅·수용 검사 통과. 초당 2건 요청 15분: 메모리 최대 5.2 GiB, CPU 최대 3.2%(약 0.26코어) | 4 vCPU·16 GiB·디스크 100 GB 이상 |
| 기본 구성 24시간 연속 운영 | 메모리 최대 6.0 GiB(평탄), 수집 지연 최대 9초, SIEM 저장 최대 17.6 GiB(DB 1일·회전 로그 2일·인덱스 7일 보존). [기록](development/LONGRUN-2026-11-14.md) | 디스크 100 GB 이상, 최소 60 GB |

메모리 8 GiB에서도 설치·동작은 하지만 여유가 작다. 이미지 빌드와 업데이트 때 CPU를 많이 쓰므로 4 vCPU를 권장한다. 디스크 100 GB는 SIEM DB가 기본 상한(32 GiB)까지 차고 업데이트 때 같은 크기의 복구 지점이 생기는 경우까지 수용한다. 60 GB로 운영하면 `/var/lib/xocrange/siem/retention.json`의 `database_bytes`를 낮춘다([보존 설정](development/SIEM.md#보존과-복구-설정)). 24시간 측정은 다수 학습자 동시 사용 부하가 아니다.

## 10. 라이선스

xOC Range Core는 [xOC Range Core 라이선스(임시)](../LICENSE)로 배포한다. 개인이 자기 학습·연습·연구·평가에 쓰는 것은 무료다. 기업·학교·교육기관·공공기관 등 기관의 사용(수업·실습·사내 교육 포함)은 라이선스 제공자의 허락이 필요하고, 도입 검토를 위한 60일 내부 평가는 허락 없이 할 수 있다. 상업 용도는 상용 라이선스가 필요하다. 서드파티 구성요소는 각자의 라이선스를 따른다([NOTICE](../NOTICE)).
