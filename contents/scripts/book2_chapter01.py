"""2권 1장(REV02) 강의 페이지와 실습 안내.

강의 페이지는 원고를 줄여 옮긴 것이다. 명령·검색식은 ref('C01-nn')로 원고의 같은 블록을 가져온다.
그림은 원고 저장소 기준 경로로 적는다. 해설(explanation)은 원고의 절을 그대로 쓴다.
"""

SECTION = '1장 Windows 실습 PC와 이벤트 로그'
FIG = 'assets/figures/rev02/chapter01/'
SCR = 'assets/screens/rev02/chapter01/'


def t(text):
    return {'type': 'text', 'text': text}


def p(text):
    return {'type': 'p', 'text': text}


def ul(*items):
    return {'type': 'list', 'style': 'bullet', 'items': list(items)}


def ol(*items):
    return {'type': 'list', 'style': 'number', 'items': list(items)}


def table(head, rows):
    return {'type': 'table', 'head': head, 'rows': rows}


def img(path, caption):
    return {'type': 'image', 'path': path, 'caption': caption}


def code(text):
    return {'type': 'code', 'text': text}


def box(kind, text):
    return {'type': 'box', 'kind': kind, 'text': [text]}


def ref(cid, **override):
    """원고의 command/query 블록. syntax는 강의 페이지에서 뺀다."""
    return {'type': 'ref', 'id': cid, 'override': override}


LESSONS = [
    {
        'id': 'win-practice-pc',
        'title': 'Windows 실습 PC 추가',
        'sections': ['1장', '1.1', '1.2', '1.3', '1.4', '1.5'],
        'slides': [
            [t('1장에서 하는 일'),
             ol('Core에 Windows 실습 PC를 추가한다.',
                'Windows 이벤트 한 건을 Windows 원본 → Wazuh Manager → Discover 순서로 찾는다.',
                '경보가 없을 때 어느 구간을 점검할지 정한다.'),
             img(FIG + 'roadmap.png', '도식 1-1. 1장 학습 순서.'),
             table(['항목', '내용'], [
                 ['실행 위치', '독자 PC(VMware·브라우저), Core VM 터미널, Windows 실습 PC의 PowerShell'],
                 ['선행 조건', '1권의 Core와 업무용 PC(office-pc01). Core VM의 /var/lib 여유 60GB 이상'],
                 ['소요 시간', 'Windows 설치 약 30분(인터넷 속도에 따라 다르다)']])],
            [t('시작 전 점검'),
             table(['현재 상태', '진행'], [
                 ['1권의 Core가 있다', '점검과 Core 업데이트를 한다.'],
                 ['Core가 없다', '부록 A에서 Core를 설치한 뒤 돌아온다.'],
                 ['Windows 실습 PC가 이미 있다', '설치 결과 확인부터 한다.']]),
             ref('C01-01')],
            [t('Manager의 에이전트 목록'),
             p('Wazuh Manager는 siem 컨테이너 안에서 실행된다. 컨테이너 셸로 들어가 명령을 실행하고 exit로 나온다.'),
             ref('C01-02'),
             ref('C01-03')],
            [t('Core 업데이트'),
             p('xoc windows 명령은 xocrange-core-20261205-6625b74 판에 들어 있다. 업데이트 파일은 릴리스 파일로 받는다. '
               '압축 파일(.tar.gz)과 SHA-256 값을 적은 파일(.sha256) 두 개이다.'),
             table(['항목', '값'], [
                 ['릴리스 저장소', 'github.com/mrgrit/hack_ir_book1'],
                 ['파일 이름', 'xocrange-core-20261205-6625b74.tar.gz'],
                 ['SHA-256', 'f7fe7ea6b577859b1cbf43ce7f8b91bc2dd308289a053e21f12174f608966773']]),
             ref('C01-04'),
             ref('C01-05'),
             box('field', '업데이트 전에 VMware 스냅샷을 만든다. 업데이트가 끝나면 C01-01과 C01-03을 다시 실행해 같은 결과가 나오는지 확인한다.')],
            [t('Windows 실습 PC가 실행되는 위치'),
             img(FIG + 'placement.png', '도식 1-2. Windows 실습 PC가 실행되는 위치.'),
             ul('Core VM의 Docker 컨테이너 xoc-windows01이 QEMU와 KVM으로 Windows 11 평가판을 실행한다.',
                'KVM(Kernel-based Virtual Machine)은 Linux 커널의 하드웨어 가상화 기능이다. QEMU는 가상 하드웨어를 만들어 운영체제를 실행한다.',
                'Core VM도 VMware 위의 가상머신이다. 그 안에서 다시 가상머신을 실행하므로 중첩 가상화(nested virtualization)가 필요하다.')],
            [t('이름과 주소'),
             table(['계층', '이름·주소', '어디에서 보이는가'], [
                 ['Docker 컨테이너', 'xoc-windows01', 'Core VM의 docker ps'],
                 ['업무망 주소', '10.20.70.10', '방화벽·IPS 로그, 다른 업무망 장비'],
                 ['Windows 컴퓨터 이름', 'OFFICE-WIN01', 'Windows 이벤트의 Computer 필드'],
                 ['Windows 안의 주소', '172.30.70.2', 'Windows의 ipconfig'],
                 ['Wazuh 에이전트', 'office-win01 (ID 002)', 'Wazuh 경보의 agent.name'],
                 ['Windows 계정', 'Docker (관리자)', '이벤트의 계정 필드']]),
             img(FIG + 'networks.png', '도식 1-3. Windows 실습 PC의 두 가지 통신.'),
             p('Windows 안의 주소 172.30.70.2를 컨테이너가 업무망 주소 10.20.70.10으로 변환(NAT)한다. '
               '에이전트는 IPS(10.20.70.1)를 거쳐 Manager(10.20.32.100)의 1514번 포트로 로그를 보낸다.')],
            [t('중첩 가상화 켜기 · 독자 PC'),
             table(['설정', '위치', '값'], [
                 ['메모리 무결성', 'Windows 보안 → 장치 보안 → 코어 격리 세부 정보', '끔'],
                 ['하이퍼바이저 실행', '관리자 PowerShell의 bcdedit', 'off'],
                 ['VMware 프로세서', 'VM Settings → Processors', 'Virtualize Intel VT-x/EPT or AMD-V/RVI 선택']]),
             ref('C01-06'),
             box('field', '하이퍼바이저를 끄면 WSL 2, Windows Sandbox, Docker Desktop처럼 Hyper-V를 쓰는 기능이 동작하지 않는다. '
                 '원상복구하려면 bcdedit /set hypervisorlaunchtype auto를 실행하고 다시 시작한다.'),
             table(['VMware 메시지', '원인'], [
                 ['Virtualized Intel VT-x/EPT is not supported on this platform.', '독자 PC에서 하이퍼바이저나 메모리 무결성이 켜져 있다.'],
                 ["Module 'HV' power on failed.", '같은 원인으로 VM 전원을 켜지 못했다.']])],
            [t('중첩 가상화 켜기 · Core VM 확인'),
             ref('C01-07'),
             box('predict', '/dev/kvm이 없으면 설치 스크립트는 어느 단계에서 멈출까? 다음 페이지의 단계 표를 보기 전에 예상을 적는다.')],
            [t('설치 아홉 단계'),
             table(['단계', '하는 일'], [
                 ['1 Preflight', '/dev/kvm, 업무망, Manager 실행, 디스크(60GB)와 메모리 여유 확인'],
                 ['2 Image', '버전을 고정한 dockurr/windows 이미지 받기'],
                 ['3 Agent key', 'office-win01의 에이전트 키 발급. 원격 등록은 꺼져 있다'],
                 ['4 MSI · Sysmon', 'Wazuh 에이전트 설치 파일(SHA-512 확인)과 Sysmon 받기'],
                 ['5 OEM files', 'Windows 설치 마지막에 한 번 실행할 setup.ps1 만들기'],
                 ['6 Container', '컨테이너를 Docker 기본 브리지에서 시작'],
                 ['7 Waiting', 'Windows 평가판 다운로드와 무인 설치(20~40분)'],
                 ['8 Office network', '업무망 10.20.70.10으로 옮기고 기본 경로를 IPS로 설정'],
                 ['9 Agent', '에이전트가 Active가 될 때까지 대기']]),
             ref('C01-08'),
             box('field', 'Windows 설치 파일과 Sysmon은 설치할 때마다 Microsoft 서버에서 받는다. 평가판은 90일 동안 쓸 수 있다. '
                 '다시 설치하면 Windows 안의 기록은 사라진다.')],
            [t('설치 결과 확인'),
             ref('C01-10'),
             code('xoc-windows01  Up About an hour\nnetworks: xoc-core-security-path_office\ndefault via 10.20.70.1 dev eth0\n'
                  'setup: done\n   ID: 002, Name: office-win01, IP: any, Active'),
             table(['출력 줄', '읽는 기준'], [
                 ['xoc-windows01  Up …', '컨테이너가 실행 중이다.'],
                 ['networks', 'xoc-core-security-path_office 하나만 있다. bridge가 남아 있으면 8단계가 끝나지 않았다.'],
                 ['default via 10.20.70.1', '기본 경로가 IPS이다.'],
                 ['setup: done', 'Windows 안의 setup.ps1이 끝났다.'],
                 ['ID: 002, … Active', '에이전트가 Manager에 연결되어 있다.']])],
            [t('Discover에서 첫 경보'),
             ref('Q01-01'),
             img(SCR + 'discover-office-win01.png', '화면 1-1. agent.name: "office-win01" 검색 결과.'),
             table(['rule.id', '수준', 'rule.description(요약)', '건수'], [
                 ['92307', '3', '레지스트리에 새 서비스 등록 흔적', '25'],
                 ['92205', '9', 'PowerShell이 Windows 폴더에 실행 파일 생성', '13'],
                 ['92021', '3', 'PowerShell로 파일·디렉터리 삭제', '9'],
                 ['92066', '4', 'SecEdit.exe를 PowerShell이 실행', '9'],
                 ['91816', '4', 'PowerShell 스크립트가 환경 변수 조회', '9'],
                 ['62154', '5', 'Defender 설정 변경', '6']]),
             p('설치 직후 아무 작업도 하지 않은 35분 동안(13:38~14:13 UTC) 경보는 98건, 수준 3~12였다.'),
             box('blind', 'Wazuh 기본 규칙과 일치하지 않거나 수준이 0인 이벤트는 Manager가 받아도 경보 색인에 들어가지 않는다. '
                 '수집 여부는 경보 수 대신 archives.json에서 확인한다.')],
        ],
        'missions': [
            {'id': 'win-practice-pc-install', 'title': '설치와 연결', 'pages': [8, 9, 10],
             'instruction': 'C01-07의 KVM 확인 결과, C01-08의 마지막 줄과 설치에 걸린 시간, C01-10의 출력을 노트에 붙이세요. '
                            '책의 값과 다른 줄이 있으면 표시하고 원인을 적으세요.',
             'response_field': 'output', 'response_label': '설치와 상태 출력'},
            {'id': 'win-practice-pc-alerts', 'title': '첫 경보', 'pages': [11],
             'instruction': 'Q01-01 검색 결과를 캡처하고 많이 나온 rule.id 세 개의 수준과 건수를 적으세요. '
                            '책의 표에 없는 규칙이 나오면 rule.description도 함께 적으세요.',
             'response_field': 'interpretation', 'response_label': '경보 분포와 해석'},
        ],
    },
    {
        'id': 'win-event-record',
        'title': '이벤트 채널과 이벤트 한 건',
        'sections': ['1.6', '1.7'],
        'slides': [
            [t('Windows 화면 열기'),
             ol('브라우저에서 Core 관리 화면(https://192.168.0.37/core/)에 로그인한다.',
                '데이터센터 배치도에서 4F · 운영 사무실을 누른다.',
                'Windows 실습 PC 카드의 Windows 화면 열기 ↗를 누른다.',
                '새 탭에 Windows 바탕 화면이 나타난다.'),
             img(SCR + 'core-4f-office-desks.png', '화면 1-3. 4층 운영 사무실의 업무 PC 자리.'),
             p('버튼을 누르면 Core가 30초 동안 한 번만 쓸 수 있는 티켓을 발급한다. 터미널 서비스는 티켓을 확인한 뒤 8시간짜리 쿠키를 준다. '
               '화면을 열 수 없습니다가 나오면 Core 화면에서 버튼을 다시 누른다.')],
            [t('관리자 PowerShell'),
             ol('작업 표시줄의 Search를 누르고 powershell을 입력한다.',
                'Run as administrator를 누른다. 검색 결과에서 Ctrl+Shift+Enter를 눌러도 된다.',
                '창 제목이 Administrator: Windows PowerShell인지 확인한다.'),
             img(SCR + 'windows-admin-powershell.png', '화면 1-7. 관리자 권한으로 열린 Windows PowerShell.'),
             ref('C01-11'),
             img(SCR + 'powershell-identity.png', '화면 1-8. 관리자 PowerShell에서 확인한 컴퓨터 이름·계정·시각·시간대.')],
            [t('계정과 시간대'),
             p('whoami.exe 출력의 역슬래시(\\) 앞은 컴퓨터 이름, 뒤는 계정 이름이다. 이벤트에는 같은 계정이 Docker로 기록된다. '
               'Windows 이미지의 기본 관리자 계정이고, 업무망 안에서만 쓰는 실습용 계정이다.'),
             table(['기록', '시간대', '예'], [
                 ['Windows 화면 · Get-Date', '한국 표준시(+09:00)', '2026-12-06 06:32'],
                 ['이벤트 SystemTime', 'UTC(끝의 Z)', '2026-12-05T21:32:45.63Z'],
                 ['Wazuh timestamp', 'UTC', '2026-12-05T21:32:47.367+0000'],
                 ['에이전트 ossec.log', '한국 표준시, 시간대 표시 없음', '2026/12/06 00:02:59']]),
             p('조사 기록에는 시간대를 함께 적는다.'),
             box('predict', '방금 실행한 whoami.exe는 Windows의 어느 이벤트 채널에 기록될까? 그 기록은 Wazuh 경보가 될까? 예상을 적는다.')],
            [t('이벤트 한 건을 식별하는 값'),
             table(['값', '뜻', '예'], [
                 ['채널(Channel)', '기록을 저장하는 로그', 'Security'],
                 ['공급자(Provider)', '기록을 만든 구성 요소', 'Microsoft-Windows-Security-Auditing'],
                 ['이벤트 ID(EventID)', '공급자가 정한 사건의 종류', '4624'],
                 ['기록 번호(EventRecordID)', '채널 안의 일련번호', '1053'],
                 ['컴퓨터(Computer)', '기록을 남긴 컴퓨터', 'OFFICE-WIN01'],
                 ['시각(SystemTime)', '기록이 만들어진 UTC 시각', '2026-12-05T15:02:46.16Z']]),
             p('같은 이벤트 ID를 다른 공급자가 다른 뜻으로 쓸 수 있다. 이벤트 ID와 함께 채널·공급자·기록 번호를 적는다.')],
            [t('이벤트 뷰어와 채널'),
             ol('작업 표시줄의 Search에 event viewer를 입력하고 Event Viewer를 누른다.',
                '왼쪽 트리에서 Windows Logs를 펼치고 Security를 누른다.'),
             img(SCR + 'ev-security.png', '화면 1-10. 이벤트 뷰어의 Windows Logs › Security.'),
             p('왼쪽 트리가 채널 목록이다. 프로그램별 채널은 Applications and Services Logs 아래에 있다. '
               'Number of events는 채널에 지금 보관된 기록 수이다.')],
            [t('읽을 채널 다섯 개'),
             ref('C01-12'),
             table(['채널', '담는 기록', '켜는 곳'], [
                 ['Security', '로그온·계정·권한 사용(감사 정책에 따름)', 'Windows 기본'],
                 ['System', '서비스·드라이버·시스템 상태', 'Windows 기본'],
                 ['Sysmon/Operational', '프로세스 생성·네트워크 연결·레지스트리 등', 'Sysmon 설치(setup.ps1)'],
                 ['PowerShell/Operational', '스크립트 블록(4104) 등', '스크립트 블록 로깅(setup.ps1)'],
                 ['Windows Defender/Operational', '탐지·조치·설정 변경', 'Windows 기본']])],
            [t('로그온 감사'),
             p('Security 채널에 무엇이 기록될지는 감사 정책이 정한다. 채널이 켜져 있어도 감사 정책에서 끈 활동은 기록되지 않는다.'),
             p('auditpol.exe는 감사 정책을 조회·변경하는 Windows 도구이다. 하위 범주를 GUID로 지정하면 표시 언어와 관계없이 같은 항목을 읽는다.'),
             ref('C01-13')],
            [t('4624를 필터로 거르기'),
             p('4624는 로그온 세션이 만들어졌다는 Security 이벤트이다(An account was successfully logged on). 서비스 시작에도 생긴다.'),
             ol('Actions 창에서 Filter Current Log...를 누른다.',
                '<All Event IDs> 칸을 지우고 4624를 입력한다.',
                'XML 탭에서 필터가 바뀐 질의를 보고 OK를 누른다.'),
             img(SCR + 'ev-filter-xml.png', '화면 1-13. 같은 필터의 XML 탭.'),
             p('*[System[(EventID=4624)]]는 XPath 식이다. 이벤트의 System 요소에서 EventID가 4624인 기록을 고른다. '
               'Wazuh 에이전트 설정도 같은 형식의 식을 쓴다.')],
            [t('Docker 계정의 로그온 찾기'),
             ol('Actions 창에서 Find...를 누른다. 필터를 건 뒤에는 항목 위치가 바뀐다. 바로 위의 Disable Log를 누르면 채널 기록이 멈추므로 이름을 확인하고 누른다.',
                'Find what에 docker를 입력하고 Find Next를 누른다.',
                '기록이 선택되면 Cancel로 대화 상자를 닫는다.'),
             img(SCR + 'ev-4624-general.png', '화면 1-16. 찾은 4624 기록의 General 탭.'),
             p('책의 화면에서는 2,052건 중 336건이 4624였다. 목록은 최신 기록이 위에 있으므로 Docker 계정의 가장 최근 로그온이 선택된다.')],
            [t('Logon Type'),
             table(['Logon Type', '이름', '예'], [
                 ['2', 'Interactive', '콘솔에서 로그온'],
                 ['3', 'Network', '공유 폴더 접근 등 네트워크 인증'],
                 ['5', 'Service', '서비스 시작'],
                 ['7', 'Unlock', '잠긴 화면 해제'],
                 ['10', 'RemoteInteractive', '원격 데스크톱(RDP)']]),
             p('찾은 기록은 유형 2이다. Windows가 시작될 때 Docker 계정으로 자동 로그온한 기록이다. '
               'Subject는 로그온을 요청한 쪽(OFFICE-WIN01$), New Logon은 만들어진 세션이다.')],
            [t('General 탭과 Details 탭'),
             img(SCR + 'ev-4624-eventdata.png', '화면 1-17. Details 탭의 EventData. TargetUserName·TargetLogonId·LogonType.'),
             table(['General 탭의 표시', 'Details 탭의 필드', '이 기록의 값'], [
                 ['Subject › Account Name', 'SubjectUserName', 'OFFICE-WIN01$'],
                 ['New Logon › Account Name', 'TargetUserName', 'Docker'],
                 ['New Logon › Logon ID', 'TargetLogonId', '0x3A5CF · 0x3a5cf'],
                 ['Logon Information › Logon Type', 'LogonType', '2'],
                 ['Logged', 'System › TimeCreated SystemTime', '2026-12-05T15:02:46.1631378Z']]),
             p('Wazuh와 비교할 때는 Details 탭의 필드 이름을 쓴다. Logon ID는 설명문에서 대문자, 필드 값에서 소문자로 표시된다. '
               'Wazuh에는 필드 값의 형태로 저장되므로 소문자로 찾는다.')],
            [t('PowerShell로 같은 기록 읽기'),
             ref('C01-14'),
             code('TimeCreated : 12/6/2026 12:02:46 AM\nId          : 4624\nRecordId    : 1053\n'
                  'Message     : An account was successfully logged on.\n              …\n'
                  '              New Logon:\n                Account Name:    Docker\n                Logon ID:        0x3A5CF'),
             ref('C01-15')],
            [t('Sysmon 이벤트 1'),
             ol('Applications and Services Logs › Microsoft › Windows › Sysmon › Operational을 누른다.',
                'Filter Current Log...에서 이벤트 ID 1로 거른다.',
                'Find...에서 whoami.exe를 찾는다.'),
             img(SCR + 'ev-sysmon-find.png', '화면 1-22. 이벤트 ID 1로 거른 목록에서 whoami.exe 찾기.'),
             table(['필드', '뜻', '이 기록의 값'], [
                 ['Image', '실행 파일 경로', 'C:\\Windows\\System32\\whoami.exe'],
                 ['User', '프로세스를 실행한 계정', 'OFFICE-WIN01\\Docker'],
                 ['LogonId', '실행한 로그온 세션', '0x3A5CF'],
                 ['ParentImage', '부모 프로세스의 실행 파일', 'powershell.exe'],
                 ['ProcessId · ProcessGuid', '프로세스 번호 · 고유 식별자', '2812 · {1b387ab5-82fd-…}'],
                 ['IntegrityLevel', '무결성 수준', 'High(관리자 권한)']]),
             p('이벤트 뷰어를 연 기록(mmc.exe)도 이벤트 1로 남는다. 맨 위 기록이 whoami.exe가 아닐 수 있으므로 Find로 찾는다.')],
            [t('로그온 세션으로 연결하기'),
             table(['기록', '필드', '값'], [
                 ['Security 4624 · 기록 1053', 'TargetLogonId', '0x3a5cf'],
                 ['Sysmon 1 · 기록 11928', 'LogonId', '0x3a5cf']]),
             p('두 값이 같다. whoami.exe는 Windows 시작 때 만들어진 Docker의 대화형 로그온 세션에서 실행되었다. '
               '로그온 기록과 프로세스 기록은 이 값으로 연결한다. 2장에서 이 연결을 다시 쓴다.'),
             box('field', 'General 탭 아래쪽 표의 User 칸은 SYSTEM이다. 기록을 남긴 Sysmon 서비스의 계정이다. '
                 '프로그램을 실행한 계정은 설명문의 User(OFFICE-WIN01\\Docker)에서 읽는다.')],
            [t('프로세스 ID 두 가지'),
             ref('C01-16'),
             ref('C01-17'),
             table(['위치', '이름', '값', '뜻'], [
                 ['System/Execution', 'ProcessID', '4440', '기록을 남긴 프로세스(Sysmon64.exe)'],
                 ['EventData', 'ProcessId', '2812', '새로 실행된 프로세스(whoami.exe)']]),
             p('새로 실행된 프로그램을 조사할 때는 EventData의 ProcessId를 쓴다. Windows는 끝난 프로세스의 번호를 다시 쓰므로 ProcessGuid와 시각을 함께 적는다.'),
             p('조사가 끝나면 Actions 창의 Clear Filter로 필터를 지우고 이벤트 뷰어를 닫는다.')],
        ],
        'missions': [
            {'id': 'win-event-record-logon', 'title': '4624 한 건', 'pages': [19, 20, 21, 22, 23],
             'instruction': 'Docker 계정의 4624 기록을 이벤트 뷰어와 C01-14로 찾아 캡처하세요. '
                            'EventRecordID, SystemTime(UTC), LogonType, TargetLogonId를 표로 적으세요.',
             'response_field': 'output', 'response_label': '4624 기록과 필드'},
            {'id': 'win-event-record-process', 'title': 'Sysmon 이벤트 1 한 건', 'pages': [24, 25, 26],
             'instruction': 'C01-11에서 실행한 whoami.exe의 Sysmon 이벤트 1을 찾으세요. EventRecordID, ProcessId, ProcessGuid, '
                            'LogonId, Execution ProcessID를 적고, LogonId가 4624 기록의 TargetLogonId와 같은지 확인한 결과를 적으세요.',
             'response_field': 'interpretation', 'response_label': '프로세스 기록과 세션 연결'},
        ],
    },
    {
        'id': 'win-agent-channels',
        'title': '에이전트가 읽는 채널',
        'sections': ['1.8'],
        'slides': [
            [t('에이전트와 Sysmon 서비스'),
             p('Windows에 기록이 있어도 Wazuh 에이전트가 그 채널을 읽지 않으면 Manager로 가지 않는다. '
               '에이전트 설정 파일은 C:\\Program Files (x86)\\ossec-agent\\ossec.conf이다.'),
             ref('C01-18'),
             img(SCR + 'powershell-services.png', '화면 1-29. Wazuh 에이전트(WazuhSvc)와 Sysmon64 서비스 상태.')],
            [t('localfile 블록'),
             ref('C01-19'),
             code('<localfile>\n  <location>Security</location>\n  <log_format>eventchannel</log_format>\n'
                  '  <query>Event/System[EventID != 5145 and\n    EventID != 5156 and … ]</query>\n</localfile>'),
             table(['요소', '뜻'], [
                 ['localfile', '읽을 대상 하나'],
                 ['location', '채널 이름'],
                 ['log_format', 'eventchannel은 Windows 이벤트 채널 형식'],
                 ['query', '읽을 기록을 고르는 XPath 식. 이벤트 뷰어 필터의 XML 탭과 같은 형식']])],
            [t('query가 빼는 이벤트'),
             p('Security 채널의 query는 열세 가지 이벤트 ID를 뺀다.'),
             code('5145 5156 5447 4656 4658 4663 4660\n4670 4690 4703 4907 5152 5157'),
             p('빠지는 것은 파일 접근(4656·4663)과 Windows 방화벽 연결(5156·5157)처럼 양이 많은 기록이다. 4624는 수집 대상에 남는다.'),
             box('blind', 'query에서 뺀 이벤트는 Windows의 Security 채널에는 있지만 Manager로 오지 않는다. '
                 '파일 접근 감사를 켜도 4663은 Wazuh에서 검색되지 않는다. 이 이벤트가 필요하면 이 설정부터 바꾼다.')],
            [t('설치 스크립트가 추가한 채널'),
             ref('C01-20'),
             table(['location', 'log_format', '추가한 곳'], [
                 ['Application · Security · System', 'eventchannel', '에이전트 기본 설정'],
                 ['active-response\\active-responses.log', 'syslog', '에이전트 기본 설정'],
                 ['Microsoft-Windows-Sysmon/Operational', 'eventchannel', 'setup.ps1'],
                 ['Microsoft-Windows-PowerShell/Operational', 'eventchannel', 'setup.ps1'],
                 ['Microsoft-Windows-Windows Defender/Operational', 'eventchannel', 'setup.ps1']])],
            [t('에이전트 로그 ossec.log'),
             p('ossec.log는 에이전트 자신의 동작 기록이다. Windows 이벤트가 아니다. Manager 연결과 채널 읽기 오류를 확인할 때 읽는다.'),
             ref('C01-21'),
             img(SCR + 'powershell-ossec-log.png', '화면 1-32. ossec.log에서 찾은 Manager 연결 기록.'),
             p('ossec.log의 시각은 한국 표준시이고 시간대 표시가 없다. 00:02:59는 UTC로 전날 15:02:59이다. Manager 쪽 기록과 비교할 때는 9시간을 뺀다.')],
        ],
        'missions': [
            {'id': 'win-agent-channels-config', 'title': '수집 설정', 'pages': [28, 29, 30, 31],
             'instruction': 'C01-19~C01-21의 출력을 노트에 붙이세요. localfile의 location을 모두 적고, '
                            'ossec.log의 마지막 Connected to the server 시각을 UTC로 바꿔 적으세요.',
             'response_field': 'output', 'response_label': '에이전트 설정과 연결 기록'},
        ],
    },
    {
        'id': 'win-raw-vs-alert',
        'title': '원본과 경보 대조',
        'sections': ['1.9', '1.10', '1장 정리'],
        'slides': [
            [t('archives.json과 alerts.json'),
             img(FIG + 'event-path.png', '도식 1-5. Windows 이벤트가 경보가 되기까지.'),
             table(['파일·색인', '담는 기록'], [
                 ['archives.json', 'Manager가 받은 기록 전체'],
                 ['alerts.json', '규칙과 일치한 기록(경보)'],
                 ['wazuh-alerts-* (Discover)', 'Core 수집기가 alerts.json에서 보낸 경보']])],
            [t('Discover에서 기록 11928 찾기'),
             p('1.7에서 읽은 Sysmon 기록 11928(whoami.exe)을 찾는다. 데이터 보기는 wazuh-alerts-*, 기간은 Last 24 hours이다.'),
             ref('Q01-02'),
             img(SCR + 'discover-sysmon-11928.png', '화면 1-33. Sysmon 기록 11928의 검색 결과.')],
            [t('Manager의 archives에서 찾기'),
             p('C01-02로 siem 컨테이너의 셸에 들어간 뒤 실행한다.'),
             ref('C01-22'),
             code('"timestamp": "2026-12-05T21:32:47.367+0000",\n"agent": { "id": "002", "name": "office-win01",\n'
                  '           "ip": "172.30.70.2" },\n"data": { "win": { "system": {\n'
                  '    "eventID": "1", "eventRecordID": "11928",\n'
                  '    "channel": "Microsoft-Windows-Sysmon/Operational", … },\n'
                  '  "eventdata": { "processId": "2812",\n    "logonId": "0x3a5cf", … } } }')],
            [t('Windows XML과 Wazuh 필드'),
             table(['Windows XML', 'Wazuh 필드', '값'], [
                 ['System/EventID', 'data.win.system.eventID', '1'],
                 ['System/EventRecordID', 'data.win.system.eventRecordID', '11928'],
                 ['System/Channel', 'data.win.system.channel', '…Sysmon/Operational'],
                 ['System/Computer', 'data.win.system.computer', 'OFFICE-WIN01'],
                 ['System/TimeCreated SystemTime', 'data.win.system.systemTime', '21:32:45.633Z'],
                 ['System/Execution ProcessID', 'data.win.system.processID', '4440'],
                 ['EventData/ProcessId', 'data.win.eventdata.processId', '2812'],
                 ['EventData/LogonId', 'data.win.eventdata.logonId', '0x3a5cf'],
                 ['(Manager가 받은 시각)', 'timestamp', '21:32:47.367Z']]),
             p('필드 이름의 첫 글자는 소문자로 바뀐다. 이 기록에는 rule 항목이 없다. 어떤 규칙과도 일치하지 않아 alerts.json과 Discover에 없다.')],
            [t('경보가 된 기록과 비교'),
             p('Windows Defender 채널의 5007(설정 변경)은 규칙 62154(수준 5)와 일치한다. Windows가 시작될 때마다 몇 건씩 생긴다.'),
             ref('Q01-03'),
             img(SCR + 'discover-62154-fields.png', '화면 1-35. 펼친 62154 경보의 data.win.system 필드.'),
             table(['찾은 곳', 'Sysmon 11928 (whoami.exe)', 'Defender 259 (5007)'], [
                 ['Windows 채널', '있음', '있음'],
                 ['Manager archives.json', '있음 · rule 없음', '있음 · rule 62154'],
                 ['Manager alerts.json', '없음', '있음'],
                 ['Discover wazuh-alerts-*', '없음', '있음']])],
            [t('에이전트가 멈춘 동안의 기록'),
             p('에이전트는 eventchannel 채널을 기본값(only-future-events yes)으로 읽는다. 시작한 뒤에 생긴 기록만 보낸다.'),
             table(['항목', '책의 측정값'], [
                 ['Windows 실습 PC 재시작', '2026-12-05 15:02 UTC'],
                 ['archives.json에 없는 Security 기록', '981~1113 (4624 기록 1053 포함)'],
                 ['archives.json에 없는 Sysmon 기록', '7130~7800'],
                 ['다시 연결된 뒤 처음 받은 기록', 'Sysmon 7801 (15:02:58Z)']]),
             box('blind', 'Windows가 꺼지고 켜지는 동안의 기록은 Manager에 없다. 이 구간은 Windows의 이벤트 뷰어에서 확인한다.')],
            [t('결과가 없을 때 점검 순서'),
             img(FIG + 'no-result.png', '도식 1-6. 검색 결과가 없을 때 확인하는 순서.'),
             ol('Windows에 원본이 있는가: 이벤트 뷰어, C01-14·C01-16',
                '에이전트가 그 채널을 읽는가: C01-18~C01-21',
                'Manager가 받았는가: C01-03·C01-22',
                '경보가 되었는가, Discover의 기간·데이터 보기가 맞는가'),
             p('앞 단계에서 없으면 뒤 단계는 볼 필요가 없다.')],
            [t('기준 상태와 스냅샷'),
             p('Windows 실습 PC의 디스크는 Core VM의 /var/lib/xoc-windows에 있다(설치 직후 11GB). '
               'sudo xoc windows remove는 컨테이너만 지우고 디스크를 남긴다. 원상복구는 Core VM의 스냅샷으로 한다.'),
             table(['스냅샷', '시점', '원상복구할 때'], [
                 ['xoc-ready', '1권 1.8 · Core 설치 직후', 'Core 설치 직후 상태가 필요할 때'],
                 ['windows-ready', '1.10 · Windows 실습 PC 확인 직후', '2권 실습으로 바뀐 Windows를 원상복구할 때']]),
             ref('C01-23'),
             ref('C01-24'),
             box('field', '스냅샷으로 원상복구하면 그 이후 Manager와 Indexer에 저장된 기록도 함께 사라진다. '
                 '조사에 필요한 기록과 메모는 원상복구 전에 독자 PC로 옮긴다.')],
            [t('완료 점검표'),
             table(['완료 조건', '직접 기록'], [
                 ['/dev/kvm 있음 · Virtualization VT-x(또는 AMD-V)', ''],
                 ['Windows practice PC is ready. · 설치 시각(UTC)', ''],
                 ['networks office · default via 10.20.70.1 · setup done', ''],
                 ['office-win01 Active (ID)', ''],
                 ['Windows 화면 열림 · OFFICE-WIN01 · Korea Standard Time', ''],
                 ['4624 한 건의 EventRecordID · 시각', ''],
                 ['같은 기록을 archives.json에서 찾음', ''],
                 ['windows-ready 스냅샷', '']]),
             p('점검표는 오른쪽 실습 노트에 옮겨 채운다.')],
        ],
        'missions': [
            {'id': 'win-raw-vs-alert-trace', 'title': '원본에서 경보까지', 'pages': [33, 34, 35, 36],
             'instruction': '앞 차시에서 찾은 Sysmon 기록 번호로 Q01-02와 C01-22를 실행하세요. Windows 채널, archives.json, '
                            'alerts.json, Discover 네 곳에 그 기록이 있는지 표로 정리하고, 경보가 되지 않았다면 근거를 적으세요.',
             'response_field': 'interpretation', 'response_label': '원본·archives·경보 대조'},
            {'id': 'win-raw-vs-alert-baseline', 'title': '기준 상태', 'pages': [39, 40],
             'instruction': '완료 점검표의 여덟 항목을 채우고 windows-ready 스냅샷 화면을 붙이세요.',
             'response_field': 'output', 'response_label': '완료 점검표와 스냅샷'},
        ],
    },
]
