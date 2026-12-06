"""2권 2장(REV02) 강의 페이지와 실습 안내.

강의 페이지는 원고를 줄여 옮긴 것이다. 명령·검색식은 ref('C02-nn')로 원고의 같은 블록을 가져온다.
그림은 원고 저장소 기준 경로로 적는다. 해설(explanation)은 원고의 절을 그대로 쓴다.
실습 안내의 쪽은 차시 안의 페이지 순서(1부터)로 적고, 아래 _number()가 강좌 전체 쪽 번호로 바꾼다.
"""
from book2_chapter01 import t, p, ul, ol, table, img, code, box, ref
import book2_chapter01

SECTION = '2장 로그온 실패와 원격 접속'
FIG = 'assets/figures/rev02/chapter02/'
SCR = 'assets/screens/rev02/chapter02/'
RELEASE = 'xocrange-core-20261206-dcfb9f6'

LESSONS = [
    {
        'id': 'win-rdp-path',
        'title': 'RDP 경로와 실습 계정',
        'sections': ['2장', '2.1', '2.2', '2.3'],
        'slides': [
            [t('2장에서 하는 일'),
             ol('Windows 실습 PC에 RDP 로그온을 시도한다. 틀린 암호, 없는 계정, 계정 잠금, 로그온 성공 순서이다.',
                '각 시도가 남긴 Security 이벤트(4625·4740·4624·4634)와 Wazuh 경보를 읽는다.',
                'Windows 기록과 office-pc01의 SSH 기록을 시각으로 이어 실제 출발지를 찾는다.'),
             img(FIG + 'roadmap.png', '도식 2-1. 2장 학습 순서.'),
             table(['항목', '내용'], [
                 ['실행 위치', 'Windows 실습 PC의 관리자 PowerShell, 웹 터미널의 공격 단말, 독자 PC의 Discover'],
                 ['선행 조건', '1장 완료. Core가 ' + RELEASE + ' 이상(공격 단말에 xfreerdp3). office-pc01 student 암호'],
                 ['소요 시간', '약 60분']]),
             box('field', '이 장의 암호 대입은 독자가 만든 실습 계정과 실습망에만 한다. 같은 명령을 허가받지 않은 시스템에 쓰면 불법이다.')],
            [t('실습 경로'),
             img(FIG + 'tunnel.png', '도식 2-2. 공격 단말에서 Windows 실습 PC의 RDP 포트로 가는 경로.'),
             table(['구간', '출발지', '목적지', '남는 기록'], [
                 ['공격 단말 → 방화벽', '10.20.30.202', '10.20.30.1:2222', '방화벽 수락 기록, IPS 검사'],
                 ['방화벽 → office-pc01', '10.20.30.202', '10.20.70.21:22', 'office-pc01 auth.log, 경보 5715'],
                 ['office-pc01 → Windows', '10.20.70.21', '10.20.70.10:3389', 'Windows Security 4625·4624·4740']]),
             p('방화벽은 외부망에서 Windows의 3389번으로 가는 연결을 넘기지 않는다. 2222번을 office-pc01의 SSH로 넘기는 규칙만 있다. '
               '공격 단말에서 office-pc01로 SSH 연결을 열고 그 안으로 RDP를 보낸다. 이 방법을 SSH 로컬 포트 포워딩이라고 한다.')],
            [t('출발지 주소 예측'),
             p('Windows는 TCP 연결을 맺은 상대의 주소를 기록한다. 터널을 쓰면 그 상대는 터널 출구인 office-pc01이다. '
               '공격 단말의 주소는 office-pc01의 SSH 기록에 남는다.'),
             box('predict', 'Windows 4625의 IpAddress에는 어느 주소가 남을까? 10.20.30.202, 10.20.70.21, 127.0.0.1 가운데 하나를 고르고 이유를 적는다.')],
            [t('현재 정책 기록'),
             p('1장과 같이 Core 화면에서 Windows 화면을 열고 관리자 PowerShell을 실행한다.'),
             ref('C02-01'),
             code('Lockout threshold:                                    10\nLockout duration (minutes):                           10\n'
                  'Lockout observation window (minutes):                 10\n\nLogon/Logoff\n  Account Lockout                         Success\n'
                  '  Logon                                   Success and Failure'),
             p('Logon 실패 감사가 꺼져 있으면 4625가, Account Lockout 성공 감사가 꺼져 있으면 4740이 남지 않는다.')],
            [t('실습 계정 victim'),
             ref('C02-02'),
             p('Remote Desktop Users 그룹 이름은 Windows 표시 언어에 따라 다르므로 SID S-1-5-32-555로 지정한다. '
               '책의 실행에서 4720(계정 생성)은 규칙 60109(수준 8), 4732(그룹 구성원 추가)는 60179(수준 10)로 경보가 되었다.')],
            [t('잠금 정책 5회·1분'),
             ref('C02-03'),
             table(['값', '뜻', '실습 값'], [
                 ['lockoutthreshold', '잠금까지 허용하는 실패 횟수', '5'],
                 ['lockoutduration', '잠금 유지 시간(분)', '1'],
                 ['lockoutwindow', '실패 횟수를 세는 관찰 기간(분)', '1']]),
             p('관찰 기간은 잠금 기간보다 길 수 없다. 줄일 때는 관찰 기간을, 늘릴 때는 잠금 기간을 먼저 바꾼다. '
               '정책 변경은 Security에 4739(Lockout Policy modified)로 남는다.')],
            [t('터널 열기'),
             p('Core 화면의 웹 터미널에서 공격 단말을 연다. 프롬프트가 student@attacker:~$인지 확인한다. '
               '독자 PC의 PowerShell에서는 10.20.30.1에 닿지 않는다.'),
             ref('C02-04'),
             ref('C02-05')],
            [t('터널 확인과 IPS 시간 제한'),
             ref('C02-06'),
             p('업무망으로 가는 SSH는 IPS(Suricata)를 거친다. 책의 Core에서 IPS는 TCP 연결에 10분 동안 패킷이 없으면 연결 정보를 지운다. '
               'ServerAliveInterval=30이 없으면 쉬는 동안 터널이 응답 없이 끊길 수 있다.'),
             box('field', 'office-pc01의 SSH 서버는 TCP 포워딩을 허용한다(AllowTcpForwarding yes). 운영 환경의 점프 서버나 업무 PC에서는 '
                 '이 설정을 끄거나 PermitOpen으로 목적지를 제한한다.')],
        ],
        'missions': [
            {'id': 'win-rdp-path-prep', 'title': '정책 기록과 실습 계정', 'pages': [4, 5, 6],
             'instruction': 'C02-01의 원래 잠금 정책과 감사 설정, C02-02의 그룹 구성원 출력, C02-03의 마지막 출력을 노트에 붙이세요. '
                            '원래 값은 원상복구에 쓰므로 따로 표시하세요.',
             'response_field': 'output', 'response_label': '정책 값과 계정 출력'},
            {'id': 'win-rdp-path-tunnel', 'title': '터널', 'pages': [7, 8],
             'instruction': 'C02-05를 실행한 시각(UTC)과 C02-06의 출력을 적으세요. 2.1의 예측(4625의 IpAddress)도 함께 적어 두세요.',
             'response_field': 'interpretation', 'response_label': '터널 시각과 예측'},
        ],
    },
    {
        'id': 'win-logon-failure',
        'title': '로그온 실패 4625',
        'sections': ['2.4', '2.5'],
        'slides': [
            [t('실습 31 · 틀린 암호 두 개'),
             p('Hydra는 목록 파일의 암호를 차례로 넣어 보는 인증 시험 도구이다.'),
             ref('C02-07'),
             ref('C02-08'),
             code('[DATA] attacking rdp://127.0.0.1:13389/\n1 of 1 target completed, 0 valid password found')],
            [t('이벤트 뷰어 필터'),
             ol('이벤트 뷰어에서 Windows Logs → Security를 선택한다.',
                'Actions 창의 Filter Current Log...를 누른다.',
                'Event IDs 칸에 4625,4740을 입력하고 OK를 누른다. 2.6의 4740도 같은 필터로 본다.'),
             img(SCR + 'ev-filter-4625.png', '화면 2-1. Security 로그 필터 · 4625와 4740.')],
            [t('4625 EventData'),
             p('필터 결과의 맨 아래 두 줄이 실습 31의 기록이다. 맨 아래 줄을 선택하고 Details 탭의 Friendly View에서 EventData를 읽는다.'),
             img(SCR + 'ev-4625-details.png', '화면 2-3. 4625 EventData.'),
             table(['필드', '값', '뜻'], [
                 ['Status', '0xc000006d', '로그온 실패(일반)'],
                 ['SubStatus', '0xc000006a', '계정은 있고 암호가 틀림'],
                 ['LogonType', '3', '네트워크 로그온'],
                 ['AuthenticationPackageName', 'NTLM', 'NTLM 인증'],
                 ['WorkstationName', 'attacker', '클라이언트가 보낸 컴퓨터 이름'],
                 ['IpAddress', '10.20.70.21', '연결을 맺은 상대(터널 출구)']])],
            [t('유형 3과 클라이언트 이름'),
             p('RDP 로그온인데 LogonType이 3이다. Hydra는 RDP 연결을 시작하면서 NLA(네트워크 수준 인증)로 자격 증명을 먼저 확인한다. '
               'NLA 인증은 원격 세션을 만들기 전의 네트워크 로그온이므로 유형 3으로 남는다.'),
             p('IpAddress는 office-pc01이다. 2.1의 예측과 비교한다. WorkstationName의 attacker는 공격 단말의 호스트 이름이다. '
               '클라이언트가 바꿀 수 있는 값이므로 단독 증거로 쓰지 않고 다른 기록과 맞춰 본다.')],
            [t('PowerShell로 같은 기록'),
             ref('C02-09'),
             p('EventData의 Data 요소는 Name 속성과 값을 가진다. 이름과 값을 해시 테이블에 넣고 필요한 필드만 표로 뽑는다.')],
            [t('Discover의 4625 경보'),
             ref('Q02-01'),
             img(SCR + 'discover-4625-list.png', '화면 2-4. 4625 경보 목록(2.4~2.7의 실습 전체).')],
            [t('펼친 경보의 필드'),
             img(SCR + 'discover-4625-fields.png', '화면 2-5. 펼친 경보의 data.win.eventdata 필드.'),
             p('필드 이름 옆의 느낌표 표시는 이 필드가 색인 패턴의 필드 목록에 없다는 뜻이다. 값은 검색할 수 있다.')],
            [t('실습 32 · 없는 계정'),
             ref('C02-10'),
             ref('C02-11'),
             p('C02-09를 다시 실행한다.'),
             code('User            Sub        Type Wks      Ip\nbook2_missing_a 0xc0000064 3    attacker 10.20.70.21\n'
                  'book2_missing_b 0xc0000064 3    attacker 10.20.70.21\nbook2_missing_c 0xc0000064 3    attacker 10.20.70.21')],
            [t('SubStatus로 구분'),
             table(['SubStatus', '뜻', '조사에서 읽는 것'], [
                 ['0xc000006a', '계정은 있고 암호가 틀림', '실제 계정을 겨냥했다. 암호 대입 또는 입력 실수'],
                 ['0xc0000064', '계정이 없음', '계정 이름을 추측하는 중이다. 이름 목록 대입']]),
             p('Wazuh는 두 경우를 같은 규칙 60122(수준 5)로 경보한다. 구분하려면 subStatus 필드로 검색한다.'),
             ref('Q02-02'),
             box('blind', '4625의 TargetUserName은 공격자가 입력한 문자열 그대로이다. Windows에는 그런 계정이 없으므로 지울 계정도 없다.')],
        ],
        'missions': [
            {'id': 'win-logon-failure-fields', 'title': '4625 필드', 'pages': [3, 4, 5],
             'instruction': '실습 31의 4625 두 건을 이벤트 뷰어와 C02-09로 찾으세요. RecordId, 시각, SubStatus, LogonType, '
                            'WorkstationName, IpAddress를 표로 적고 2.1의 예측과 비교하세요.',
             'response_field': 'output', 'response_label': '4625 기록과 필드'},
            {'id': 'win-logon-failure-substatus', 'title': '암호 오류와 없는 계정', 'pages': [8, 9],
             'instruction': 'Q02-02의 결과를 캡처하고, subStatus 값을 0xc000006a로 바꾼 결과의 건수도 적으세요. '
                            '두 결과로 이름 추측과 암호 대입을 어떻게 구분하는지 적으세요.',
             'response_field': 'interpretation', 'response_label': 'SubStatus 구분'},
        ],
    },
    {
        'id': 'win-account-lockout',
        'title': '계정 잠금 4740',
        'sections': ['2.6'],
        'slides': [
            [t('실습 33 · 잠금 기준'),
             p('앞 실습의 실패가 관찰 기간에 들지 않도록 1분 이상 기다린 뒤 진행한다.'),
             box('predict', '틀린 암호 다섯 개를 넣으면 4625는 몇 건, 4740은 몇 건 남을까? 4740은 몇 번째 실패 뒤에 남을까?'),
             ref('C02-12'),
             ref('C02-13')],
            [t('4740 General'),
             p('이벤트 뷰어의 필터 결과에서 Event ID가 4740인 줄을 선택한다.'),
             img(SCR + 'ev-4740-general.png', '화면 2-6. 4740 · General.'),
             table(['항목', '값', '읽는 법'], [
                 ['Subject', 'SYSTEM · OFFICE-WIN01$', '잠금을 처리한 주체는 이 컴퓨터의 시스템이다'],
                 ['Account That Was Locked Out', 'OFFICE-WIN01\\victim', '잠긴 계정'],
                 ['Caller Computer Name', 'attacker', '실패를 일으킨 클라이언트의 이름']])],
            [t('4740 Details와 기록 순서'),
             img(SCR + 'ev-4740-details.png', '화면 2-7. 4740 · Details.'),
             p('Caller Computer Name은 XML에서 TargetDomainName 요소에 들어 있다. 요소 이름만 보고 도메인 이름으로 읽지 않는다.'),
             table(['RecordId', '시각(KST)', '이벤트'], [
                 ['2374~2377', '17:17:25~17:17:31', '4625 네 건(0xc000006a)'],
                 ['2378', '17:17:33.390', '4740 victim'],
                 ['2379', '17:17:33.390', '4625 다섯 번째']])],
            [t('잠금 경보'),
             table(['시각(UTC)', '규칙', '수준', '설명'], [
                 ['08:17:31.067', '60204', '10', 'Multiple Windows Logon Failures'],
                 ['08:17:35.118', '60115', '9', 'User account locked out (multiple login errors)']]),
             p('60204는 같은 에이전트에서 60122가 규칙에 정한 횟수(frequency 8)만큼 일어나면 붙는다. 계정 이름이 섞여 있어도 센다.'),
             ref('Q02-03'),
             img(SCR + 'discover-60204-60115.png', '화면 2-8. 잠금과 연속 실패 경보.')],
        ],
        'missions': [
            {'id': 'win-account-lockout-record', 'title': '잠금 기록', 'pages': [1, 2, 3, 4],
             'instruction': 'C02-13의 Lockout 값, 4740의 RecordId·시각·Caller Computer Name, Q02-03의 두 경보 시각을 적으세요. '
                            '실습 전에 적은 예측과 실제 4625·4740 건수를 비교하세요.',
             'response_field': 'output', 'response_label': '잠금 기록과 경보'},
        ],
    },
    {
        'id': 'win-remote-logon',
        'title': '원격 로그온과 기록 잇기',
        'sections': ['2.7', '2.8', '2.9', '2장 정리'],
        'slides': [
            [t('실습 34 · RDP 세션'),
             p('공격 단말에는 화면이 없으므로 가상 X 서버 Xvfb 위에서 FreeRDP 3 클라이언트 xfreerdp3를 실행한다. '
               '1분 이상 지나 잠금이 풀렸는지 C02-13으로 먼저 확인한다.'),
             ref('C02-14'),
             p('암호를 명령 줄에 /p:로 넣으면 프로세스 목록과 셸 기록에 남는다. FreeRDP 3도 "Using /p is insecure" 경고를 낸다.')],
            [t('victim의 로그온 찾기'),
             p('Filter Current Log...의 XML 탭에서 Edit query manually를 선택하고 질의를 바꾼다.'),
             code('<QueryList><Query Id="0" Path="Security"><Select Path="Security">\n*[System[(EventID=4624 or EventID=4634)]] and\n'
                  "*[EventData[Data[@Name='TargetUserName']='victim']]\n</Select></Query></QueryList>"),
             img(SCR + 'ev-filter-xml-victim.png', '화면 2-9. XML 필터 · victim의 4624와 4634.')],
            [t('4624 유형 10'),
             img(SCR + 'ev-4624-victim.png', '화면 2-10. 4624 · 로그온 유형 10.'),
             table(['RecordId', '시각(KST)', '이벤트', '유형', 'LogonId'], [
                 ['2391', '17:47:19.514', '4624', '3', '0x11e62c9'],
                 ['2403', '17:47:25.399', '4624', '10', '0x11f1f19'],
                 ['2406', '17:47:57.336', '4634', '10', '0x11f1f19'],
                 ['2407', '17:47:57.639', '4634', '3', '0x11e62c9']])],
            [t('세션 두 개와 세션의 끝'),
             img(SCR + 'ev-4624-victim-2.png', '화면 2-11. 4624 · 출발지와 프로세스.'),
             p('RDP 로그온은 로그온 세션 두 개를 만든다. NLA 인증의 유형 3이 먼저, 원격 대화형 세션의 유형 10이 6초 뒤에 남는다. '
               '유형 10의 WorkstationName은 OFFICE-WIN01이고, attacker는 유형 3 기록에만 있다.'),
             p('4634의 TargetLogonId가 4624의 TargetLogonId와 같으면 같은 세션의 끝이다.')],
            [t('세션 관리자 기록'),
             ref('C02-15'),
             p('책의 실행에서 victim 세션(세션 2)은 로그온 32초 뒤 끝났다. 콘솔의 Docker 세션은 그대로였다. '
               '세션이 남아 있으면 logoff.exe <세션 ID>로 그 세션만 로그오프한다.')],
            [t('원격 로그온 경보'),
             table(['이벤트', '규칙', '수준', '설명(앞부분)'], [
                 ['4624 유형 3', '92657', '6', 'Successful Remote Logon Detected - NTLM authentication'],
                 ['4624 유형 10', '92653', '3', 'User: WORKGROUP\\victim logged using Remote Desktop Connection'],
                 ['4634 유형 10', '67023', '3', 'Non service account logged off.'],
                 ['4634 유형 3', '60137', '3', 'Windows User Logoff']]),
             ref('Q02-04'),
             img(SCR + 'discover-4624-type10-fields.png', '화면 2-12. 유형 10 경보의 data.win.eventdata 필드.')],
            [t('두 에이전트의 기록'),
             img(FIG + 'sources.png', '도식 2-3. 기록마다 남는 출발지와 공격 단말의 흔적.'),
             ref('Q02-05')],
            [t('시간표'),
             img(SCR + 'discover-timeline.png', '화면 2-13. 두 에이전트의 경보 · 최신순.'),
             table(['시각(UTC)', '장비', '기록', '출발지 단서'], [
                 ['08:14:02', 'office-pc01', '5715 sshd 인증 성공(터널)', 'srcip 10.20.30.202'],
                 ['08:15:28~30', 'office-win01', '4625 ×2 (실습 31)', 'Ip 10.20.70.21 · Wks attacker'],
                 ['08:16:12~16', 'office-win01', '4625 ×3, 0xc0000064 (실습 32)', '같음'],
                 ['08:17:27~35', 'office-win01', '4625 ×5, 60204, 4740 (실습 33)', 'Caller attacker'],
                 ['08:42:14', 'office-pc01', '5715 sshd 인증 성공(터널 다시 열기)', 'srcip 10.20.30.202'],
                 ['08:47:21~27', 'office-win01', '4624 유형 3 · 유형 10 (실습 34)', 'Ip 10.20.70.21']]),
             p('경보 시각은 Manager가 받은 시각이라 Windows 기록 시각보다 1~2초 늦다. 실습 32의 기록은 Q02-05의 이름 조건에 맞지 않아 화면에 없다.')],
            [t('연결 고리와 대응'),
             ol('Windows 기록의 IpAddress가 office-pc01(10.20.70.21)이다.',
                '그 직전에 office-pc01에 10.20.30.202의 SSH 로그인(5715)이 있다.',
                'Windows 기록의 클라이언트 이름 attacker가 그 출발지의 호스트 이름과 같다.'),
             p('셋이 맞으면 office-pc01을 거친 접근으로 판단한다. 보고서에는 확인한 사실과 추정을 나눠 쓴다. '
               '대응은 victim의 암호 변경, office-pc01의 student 계정 점검, SSH 포워딩 제한 순으로 검토한다.'),
             box('blind', 'SSH 터널 안의 RDP는 암호화되어 IPS가 내용을 볼 수 없다. office-pc01의 auth.log에도 포워딩 목적지는 기본 로그 수준에서 남지 않는다.')],
            [t('원상복구 · 공격 단말'),
             p('이벤트 로그는 조사 근거이므로 지우지 않는다. victim 계정은 3장에서 다시 쓰므로 남긴다.'),
             ref('C02-16'),
             ref('C02-17'),
             ref('C02-18'),
             ref('C02-19')],
            [t('원상복구 · 잠금 정책과 점검표'),
             ref('C02-20'),
             table(['점검 항목', '직접 기록'], [
                 ['13389 LISTEN 없음 · 터널 프로세스 없음', ''],
                 ['~/book2-ch02 없음 · FreeRDP 인증서 없음', ''],
                 ['잠금 정책 10·10·10 (C02-01 값과 같음)', ''],
                 ['quser에 victim 세션 없음', ''],
                 ['victim 계정 남김(3장에서 사용)', '']]),
             p('점검표는 오른쪽 실습 노트에 옮겨 채운다.')],
        ],
        'missions': [
            {'id': 'win-remote-logon-session', 'title': '원격 세션 한 개', 'pages': [2, 3, 4, 5],
             'instruction': 'victim의 4624 두 건과 4634 두 건을 표로 적으세요(RecordId, 시각, 유형, TargetLogonId, WorkstationName). '
                            '유형 10 세션의 시작과 끝을 어느 값으로 이었는지 적으세요.',
             'response_field': 'output', 'response_label': '로그온 세션 기록'},
            {'id': 'win-remote-logon-timeline', 'title': '시간표', 'pages': [7, 8, 9],
             'instruction': 'Q02-05의 결과를 캡처하고 자신의 실행으로 시간표를 채우세요. 책의 화면에 없는 기록이 있으면 무엇인지 적고, '
                            '연결 고리 세 가지가 맞는지 판단을 적으세요.',
             'response_field': 'interpretation', 'response_label': '시간표와 판단'},
            {'id': 'win-remote-logon-restore', 'title': '원상복구', 'pages': [10, 11],
             'instruction': '원상복구 점검표의 다섯 항목을 채우고 C02-20의 마지막 출력을 붙이세요.',
             'response_field': 'output', 'response_label': '원상복구 점검표'},
        ],
    },
]


def _number(start):
    """실습 안내의 차시 안 쪽 번호를 강좌 전체 쪽 번호로 바꾼다."""
    page = start
    for les in LESSONS:
        for m in les['missions']:
            m['pages'] = [page + n - 1 for n in m['pages']]
        page += len(les['slides'])


_number(sum(len(les['slides']) for les in book2_chapter01.LESSONS) + 1)
