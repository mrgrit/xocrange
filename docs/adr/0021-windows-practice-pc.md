# ADR 0021: Windows 실습 PC를 Community로, 업무 PC는 4층에

상태: **채택·구현(2026-12-05).** xoc-core VM에서 실행 검증(아래 "실행 검증").

- 소유자 결정(2026-12-05): 2권(Windows 침해 탐지) 실습을 위해 Windows를 Core 안에 둔다("kt66처럼"). Windows는 xOC의 것이
  아니므로 유료 기능으로 팔지 않는다("windows가 내것도 아니고 유료버전에 넣는건 좀 그런데") → **Community로 전환.**
  업무용 PC는 **4층(운영 사무실)**에 둔다. Windows 화면은 Core 메인 화면에서 바로 열 수 있어야 한다.
- 바꾸는 것: [ADR 0012](0012-office-network-and-linux-host.md) 결정 4 "M6(Windows)은 그대로 유료 모듈이다".
  10.20.70.10은 M6 자리가 아니라 Community Windows 실습 PC의 자리다. 4층은 업무 PC 두 자리만 Community에서 연다.
- 바꾸지 않는 것: 업무망의 출입 정책(업무망 → 웹 방화벽 8080, Manager 1514만), 원격 에이전트 등록 차단(`remote_enrollment=no`),
  웹 터미널의 모양과 표(ADR 0016), 4층의 나머지(직원·운영 리드 자리)는 그대로 Live Fire 이상.

## 배경

2026-12-05 실제 Core(xoc-core VM, 8 CPU·16 GB)에서 kt66 방식을 다시 확인했다. `dockurr/windows` 컨테이너가 `/dev/kvm`과
QEMU로 Windows 11 Enterprise 평가판을 띄운다. 이를 위해 Core VM에 중첩 가상화가 필요했고(VMware 호스트의 Hyper-V·메모리
무결성을 끔), 업무망은 인터넷이 막혀 있어 ISO를 받는 설치 단계만 기본 브리지에서 하고 끝나면 업무망으로 옮겼다. 23분 만에
설치·에이전트 연결·Sysmon까지 끝났다.

## 결정

1. **Windows 실습 PC는 Community다. 설치는 선택이다.** `sudo xoc windows install`(설치본의 `scripts/office-win.sh`)이 한 번에
   설치한다: KVM 점검 → 이미지(버전 고정) → `xoc agents enroll`로 에이전트 키 → Wazuh 에이전트 MSI(SHA-512)·Sysmon(Microsoft 서명
   확인) → Windows 설치 끝에 한 번 도는 OEM 스크립트 → 무인 설치 → 업무망 10.20.70.10, 기본 경로 IPS(10.20.70.1) → 에이전트 Active.
   Core 기본 설치에는 넣지 않는다(디스크 60 GB·메모리 4 GB·중첩 가상화가 필요하다).
2. **Windows는 배포하지 않는다.** 설치본·ISO·디스크 이미지를 xOC가 만들어 나눠 주지 않는다. 설치할 때마다 Microsoft 서버에서
   평가판을 받고, Sysmon은 Sysinternals에서 받는다. Microsoft 사용 조건·Sysinternals 조건(`-accepteula`)에 동의하는 사람은
   명령을 실행한 사람이다. 평가판은 90일이 지나면 다시 설치해야 한다(Windows 안의 기록은 사라진다).
3. **업무 PC는 4층에 있다.** 데이터센터의 4층(운영 사무실)을 업무 PC 자리 둘에 한해 Community에서 연다. 리눅스 업무 PC
   (`office-pc`, ADR 0012)와 Windows 실습 PC가 책상에 놓인다. 다른 자리·직원·운영 리드는 지금처럼 Live Fire 이상이다.
   책상은 데이터센터 화면의 보기다: `GET /core/api/datacenter/floors/4F`가 설치된 것으로 자리 목록(`desks`)을 만들고,
   설치 등록부(C5 `floor`는 `2F` 고정)는 바꾸지 않는다. 그래서 2층 랙의 "업무용 리눅스 PC" 항목(컨테이너)도 그대로 있다.
   (처음 안은 C5에 `4F`를 허용하는 것이었으나, 계약 버전을 올릴 만큼의 이득이 없어 구현하며 바꿨다.)
4. **Windows 화면은 웹 터미널이 넘긴다.** Core 화면의 "Windows 화면 열기"가 `POST /core/api/terminal/ticket`(`target: windows`,
   `purpose: console`)로 표를 받아 `/terminal/windows/open?ticket=…`로 간다. 터미널 서비스는 표를 확인하고 그 사용자만의
   쿠키(`Path=/terminal/windows/`, HttpOnly, Secure, SameSite=Strict, 8시간)를 준 뒤 Windows 화면(noVNC, 컨테이너 안의 것)으로
   넘긴다. 이후 `/terminal/windows/` 아래의 요청은 이 쿠키가 있어야 Windows 컨테이너의 8006번으로 전달된다. Core 로그인 쿠키는
   여전히 읽지 않는다. 표의 권한은 터미널과 같다(`registry.read`). 콘솔 표로는 셸이 열리지 않고, 셸 표로는 화면이 열리지 않는다.
   - 화면 페이지(noVNC `vnc.html`)의 인라인 모듈 스크립트는 그 내용의 SHA-256 해시로만 허용한다(CSP에 `unsafe-inline` 없음).
   - 경로는 글자·숫자·`._~-`와 `/`만, `.`·`..`·빈 마디는 404다. 위로 보내는 요청은 HTTP/1.0 GET 하나뿐이다.
   - 화면의 WebSocket 셋(`websockify`·`audio`·`status`)은 쿠키와 Origin을 확인한 뒤 그대로 중계한다.
   - `GET /terminal/consoles`는 표 없이 `{"consoles": {"windows": true|false}}`(8006번이 응답하는지)만 답한다. Core 화면이 버튼을 켤지 정한다.
   - Core 세션에는 `desktops: ["windows"]`가 들어간다(업무망이 설치되었을 때). 기존 `consoles`(방화벽·IPS·WAF)와 다른 이름이다.
   - 버튼은 둘이다: 데이터센터 4층 "업무 PC 자리"의 Windows 카드, 실습 환경 화면의 "Windows 실습 PC" 카드.
5. **길은 터미널 컨테이너 하나에만 연다.** 방화벽은 `10.20.30.21`(터미널)에서 `10.20.30.1:8006`으로 오는 연결만 `10.20.70.10:8006`으로
   넘기고, IPS는 이 흐름을 검사 대기열에 넣지 않고 통과시킨다(관리 화면이지 실습 트래픽이 아니다). 공격 실습 단말 등 외부망의
   다른 주소는 이 길을 쓸 수 없다. Windows가 설치되지 않았으면 이 길 끝에 아무것도 없다.

6. **Windows 시계는 UTC를 읽고 한국 표준시로 보인다(2026-12-05 추가).** 컨테이너는 QEMU에 `-rtc base=localtime`을 주고
   컨테이너의 시간대는 UTC다. 그래서 가상 하드웨어 시계는 UTC인데, Windows는 이를 지역 시각으로 읽고 무인 설치 기본 시간대
   (태평양 표준시)를 적용했다. 그 결과 이벤트 시각(`systemTime`)이 실제 UTC보다 8시간 앞섰다(실측: 실제 12:59Z → 20:59Z).
   설치 스크립트(setup.ps1 3b)가 `RealTimeIsUniversal=1`(QWORD)과 `Korea Standard Time`을 설정한다. 8단계의 재시작 뒤부터
   적용된다. 실측(다시 설치): Windows `Get-Date` 23:33:21+09:00 = UTC 14:33:21, Manager가 받은 `systemTime`과 수신 시각의 차이 2~3초.
   이 설정이 없던 설치본은 다시 설치하거나 Windows에서 같은 두 값을 설정하고 재시작한다.

## 감수하는 것 · 알려진 한계

- Windows 화면 자체에는 로그인이 없다(noVNC). 보호는 Core 로그인 → 표 → 쿠키뿐이다. 업무망 안의 다른 장비(office-pc01)에서는
  10.20.70.10:8006이 열려 있다.
- 평가판 만료, Windows 업데이트·Defender 정의 업데이트 없음(업무망에 인터넷이 없다).
- 설치 단계 동안 컨테이너는 기본 브리지(인터넷)에 있다. 이때 Windows는 업무망 정책 밖이다.
- 설치는 Core 기본 설치·업데이트와 따로 돈다. Core를 업데이트해도 Windows 디스크(`/var/lib/xoc-windows`)는 남는다.
- Windows 컨테이너는 Compose 밖에 있다. 설치 프로그램은 "이 장비에는 xOC 컨테이너만" 규칙을 지키므로, 이 컨테이너에는
  `io.xocrange.optional=windows` 표시를 붙이고 설치 프로그램이 이 표시만 따로 허용한다(표시 없는 컨테이너는 여전히 거부).
  이 표시가 없던 설치본(이 ADR 이전 Core에서 2권 스크립트로 설치한 것)은 `xoc update`가 거부한다:
  `sudo xoc windows remove`(디스크는 남음) → Core 업데이트 → `sudo xoc windows install`(디스크에서 다시 켬, 키·설치 단계는 건너뜀).
- 에이전트가 채널을 읽기 시작하기 전의 이벤트는 오지 않는다(Wazuh 기본 `only-future-events`). 실측: 다시 설치한 뒤
  첫 부팅의 자동 로그온 4624(13:38:32Z)는 Manager에 없고, 처음 받은 이벤트는 13:38:40Z였다.
- Windows 컨테이너가 업무망에 붙어 있는 동안 업무망을 지우는 일(`xoc lab down`)은 실패할 수 있다. 먼저 `sudo xoc windows remove`.

## 실행 검증

xoc-core VM(VMware, 8 CPU·16 GB, Ubuntu 26.04, Wazuh 4.14.10), 2026-12-05.

- **설치(실행 검증)**: 같은 스크립트(`scripts/office-win.sh`의 원본, 2권 저장소 `lab/windows/xoc-windows.sh`)로 처음부터 다시 설치.
  ISO 받기 시작 → `ready`까지 약 25분. OEM 기록: `msiexec exit 0` → Sysmon64.exe 서명 `Valid`(Microsoft Windows Publisher) →
  `sysmon install exit 0` → 스크립트 블록 로깅 켬 → localfile 7개(Application·Security·System·active-responses·Sysmon·PowerShell·Defender)
  → `WazuhSvc Running, Sysmon64 Running`. 업무망 이동 뒤 `eth0 10.20.70.10/24`, `default via 10.20.70.1`, 에이전트
  `ID 002, office-win01, Active`.
- **이벤트(실행 검증, 첫 설치 때)**: Manager archives에서 Security 4624·4672·4798·5379, Sysmon 1·10·11·12·13·22, PowerShell 4104,
  Defender 2001·5007을 확인했다. Security 채널은 기본 규칙에 걸리는 것이 없어 경보는 0건이고 archives에는 있다.
- **단위·계약 테스트(실행 검증)**: Core VM에서 `pytest --ignore=tests/browser` 708 passed(콘솔 표·쿠키·경로·CSP 해시·WebSocket 중계·
  위쪽 끊김 502, 설치 프로그램의 컨테이너 소유 검사 포함).
- **Core 업데이트(실행 검증)**: Windows가 켜진 채 `sudo xoc update --source …`. 처음에는 설치 프로그램의 두 검사
  (`install.sh` dedicated-host-check, `lab.host_check`의 `dedicated_daemon`)가 Windows 컨테이너를 "관계없는 컨테이너"로 거부했다 →
  `io.xocrange.optional=windows` 표시를 만들고 두 검사가 이것만 허용하게 고친 뒤 `status: installed`. 업데이트 뒤 Windows는
  업무망 10.20.70.10에 그대로 붙어 있었고 office-pc01·office-win01 모두 Active(업무 PC 에이전트 재시작 수정도 함께 확인).
- **화면(실행 검증, 앱 브라우저)**: 진입점을 통해 `GET /terminal/consoles` → `{"windows": true}`, 쿠키 없이 화면 → 403.
  Core 로그인(소유자) → 데이터센터 4층 "업무 PC 자리"에 리눅스 PC·Windows 카드 둘 → 표 발급(`purpose: console`) →
  `/terminal/windows/open` → `vnc.html` → Windows 11 바탕 화면 표시. noVNC 파일 약 60개 모두 200, CSP 위반 없음.
  처음에는 `path=terminal/windows/websockify`로 주소가 두 번 붙어 연결이 안 됐다(noVNC 1.7은 `path`를 페이지 폴더 기준으로
  붙인다) → `path=websockify`로 고침.
- **확인하지 않은 것**: 앱 브라우저는 내 클릭이 연 팝업을 막아서, 버튼의 `window.open` 자체는 같은 단계를 새 탭에서 따라 해서
  확인했다(사람이 누른 클릭은 확인 전). 실습 환경 화면에는 "Windows 실습 PC" 카드와 버튼이 나오는 것까지 확인했다.
  소리(`/audio`), 8시간 쿠키 만료, Core 재부팅 뒤 자동 시작은 확인 전.
