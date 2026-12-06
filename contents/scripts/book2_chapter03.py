"""2권 3장(REV02) 강의 페이지와 실습 안내.

강의 페이지는 원고를 줄여 옮긴 것이다. 명령·검색식은 ref('C03-nn')로 원고의 같은 블록을 가져온다.
그림은 원고 저장소 기준 경로로 적는다. 해설(explanation)은 원고의 절을 그대로 쓴다.
실습 안내의 쪽은 차시 안의 페이지 순서(1부터)로 적고, 아래 _number()가 강좌 전체 쪽 번호로 바꾼다.
"""
from book2_chapter01 import t, p, ul, ol, table, img, code, box, ref
import book2_chapter01
import book2_chapter02

SECTION = '3장 자격 증명과 계정 권한의 변화'
FIG = 'assets/figures/rev02/chapter03/'
SCR = 'assets/screens/rev02/chapter03/'
RELEASE = 'xocrange-core-20261206-3f0692a'

LESSONS = [
    {
        'id': 'win-explicit-credential',
        'title': '명시적 자격 증명과 네트워크 로그온',
        'sections': ['3장', '3.1', '3.2'],
        'slides': [
            [t('3장에서 하는 일'),
             ol('로그온한 세션이 다른 계정의 자격 증명을 쓸 때 남는 기록(4648 · 4624)을 읽는다.',
                '경보가 없는 기록을 Manager의 archives에서 찾는다.',
                '계정 생성 · 관리자 그룹 변경 · 감사 정책 변경 기록을 SID로 잇고 경보 수준과 실제 위험을 나눠 판단한다.'),
             img(FIG + 'roadmap.png', '도식 3-1. 3장 학습 순서.'),
             table(['항목', '내용'], [
                 ['실행 위치', 'Windows 실습 PC의 관리자 PowerShell과 이벤트 뷰어, siem 컨테이너 셸, 독자 PC의 Discover'],
                 ['선행 조건', '2장 완료. victim 계정과 그 암호. Core가 ' + RELEASE + ' 이상'],
                 ['소요 시간', '약 50분']]),
             box('field', '이 장의 계정 생성과 감사 정책 변경은 실습 PC에서만 한다. 운영 PC에서 감사 정책을 끄면 그동안의 기록이 남지 않는다.')],
            [t('계정과 그룹 기준값'),
             ref('C03-01'),
             p('S-1-5-32-544는 Administrators, S-1-5-32-555는 Remote Desktop Users의 SID이다. '
               '책의 실행에서 Administrators에는 Administrator와 Docker, Remote Desktop Users에는 victim이 있었다.')],
            [t('감사 정책 기준값'),
             ref('C03-02'),
             table(['감사 하위 범주', '이 장에서 남기는 이벤트'], [
                 ['Logon', '4624 로그온 성공, 4648 명시적 자격 증명 사용'],
                 ['Special Logon', '4672 특수 권한 할당'],
                 ['User Account Management', '4720 생성, 4738 변경, 4726 삭제'],
                 ['Security Group Management', '4732 · 4733 로컬 그룹, 4728 · 4729 전역 그룹'],
                 ['Audit Policy Change', '4719 감사 정책 변경']]),
             ref('C03-03')],
            [t('victim의 자격 증명 받기'),
             img(FIG + 'explicit.png', '도식 3-2. 명시적 자격 증명 사용과 남는 기록.'),
             ref('C03-04'),
             p('Get-Credential은 대화 상자로 암호를 받아 보안 문자열로 저장한다. 암호를 명령 줄에 쓰면 Sysmon 1의 CommandLine과 '
               'Wazuh 경보의 full_log에 남는다.')],
            [t('C$에 접속하기'),
             box('predict', 'victim은 Administrators 구성원이 아니다. C$ 접속은 성공할까? 실패한다면 4625가 남을까, 4624가 남을까?'),
             ref('C03-05'),
             ref('C03-06')],
            [t('4648 · 명시적 자격 증명 사용'),
             p('이벤트 뷰어의 Security 필터에 4648,4624,4634를 넣고 C03-05 시각의 4648을 고른다.'),
             img(SCR + 'ev-4648.png', '화면 3-1. 4648 · 명시적 자격 증명 사용.'),
             table(['항목', '값', '읽는 법'], [
                 ['Subject', 'Docker · 0x3A5CF', '자격 증명을 넣은 세션'],
                 ['Account Whose Credentials Were Used', 'victim', '넣은 자격 증명의 계정'],
                 ['Process ID / Name', '0x4 / -', 'SMB 클라이언트(System)가 대신 로그온'],
                 ['Network Address · Port', '127.0.0.1 · 445', 'SMB 포트']])],
            [t('4624 유형 3 · 인증 성공과 접근 거부'),
             img(SCR + 'ev-4624-victim.png', '화면 3-2. 4624 · victim의 네트워크 로그온.'),
             table(['항목', '값'], [
                 ['Logon Type', '3'], ['New Logon', 'victim · 0x142129C'], ['Elevated Token', 'No'],
                 ['Source Network Address', '127.0.0.1'], ['Logon Process / Package', 'NtLmSsp / NTLM V2']]),
             p('4625는 없다. 암호는 맞았고 로그온은 성공했다. 거부는 C$의 공유 권한에서 났다. 4624만 보고 "C$에 접근했다"고 쓰지 않는다.')],
            [t('PowerShell과 Discover'),
             ref('C03-07'),
             code('TimeCreated            Id RecordId\n12/6/2026 9:05:34 PM 4648     2529\n'
                  '12/6/2026 9:05:34 PM 4624     2530\n12/6/2026 9:05:34 PM 4634     2531'),
             ref('Q03-01'),
             img(SCR + 'discover-4624-victim-fields.png', '화면 3-4. 이번 4624의 data.win.eventdata 필드.'),
             p('2장의 유형 3은 92657(수준 6), 이번 것은 출발지가 127.0.0.1이라 60106(수준 3)이다.')],
        ],
        'missions': [
            {'id': 'win-explicit-credential-baseline', 'title': '기준값', 'pages': [2, 3],
             'instruction': 'C03-01 · C03-02 · C03-03의 출력에서 Administrators와 Remote Desktop Users 구성원, 감사 정책 여섯 줄, '
                            'Seclogon 상태와 공유 목록을 노트에 적으세요. 3.8 원상복구에서 이 값과 비교합니다.',
             'response_field': 'output', 'response_label': '기준값'},
            {'id': 'win-explicit-credential-events', 'title': '4648과 4624', 'pages': [5, 6, 7, 8],
             'instruction': 'C03-05의 결과와 C03-07의 세 줄을 붙이세요. 4648의 Subject · 사용한 계정 · Network Address와 '
                            '4624의 Logon Type · New Logon ID를 표로 적고, 2절의 예측과 비교해 접근 거부가 어느 단계에서 났는지 적으세요.',
             'response_field': 'interpretation', 'response_label': '기록과 판단'},
        ],
    },
    {
        'id': 'win-archives-newcred',
        'title': '보관 기록과 유형 9 로그온',
        'sections': ['3.3', '3.4'],
        'slides': [
            [t('4648은 경보가 될까'),
             ref('Q03-02'),
             img(SCR + 'discover-4648.png', '화면 3-5. 4648 검색 결과 없음.'),
             p('Manager는 받은 기록 전체를 archives에, 규칙과 일치한 기록만 alerts에 쓴다. Discover의 wazuh-alerts-*에는 경보만 있다.')],
            [t('archives에서 찾기'),
             p('C01-02로 siem 컨테이너의 셸에 들어간 뒤 실행한다. 기록 번호는 C03-07의 4648 값으로 바꾼다.'),
             ref('C03-08'),
             table(['기록', 'alerts', 'archives'], [
                 ['4648 · 2529', '없음', '있음 · rule 없음'],
                 ['4624 · 2530', '60106 · 수준 3', '있음'],
                 ['4634 · 2531', '60137 · 수준 3', '있음']])],
            [t('경보 없음 · 수집 안 됨 · 기록 안 됨'),
             table(['상태', '확인한 곳', '다음 확인'], [
                 ['경보 없음', 'Discover에 없음, archives에 있음', '규칙 · 수준'],
                 ['수집 안 됨', 'archives에 없음, Windows에 있음', '에이전트 채널 설정 · 연결'],
                 ['기록 안 됨', 'Windows Security에 없음', '감사 정책']]),
             box('blind', 'Core의 archives는 Indexer에 색인하지 않는다. 경보가 없는 기록은 Discover로 찾을 수 없다. '
                 '자주 필요한 기록은 사용자 규칙으로 경보를 만든다(4권).')],
            [t('유형 9 · NewCredentials'),
             p('runas /netonly는 로컬에서는 지금 계정 그대로, 네트워크로 나갈 때만 다른 자격 증명을 쓴다. 이때 로그온 유형 9가 남는다. '
               '유형 9는 로그온할 때 암호를 확인하지 않으므로 없는 계정과 빈 암호로도 성공한다.'),
             ref('C03-09')],
            [t('fakeadmin@CORP로 나가는 세션'),
             ref('C03-10'),
             img(SCR + 'ev-4624-type9.png', '화면 3-6. 4624 · 로그온 유형 9.')],
            [t('유형 9에서 읽을 필드'),
             table(['항목', '값', '읽는 법'], [
                 ['Subject', 'Docker · 0x3A5CF', '요청한 세션'],
                 ['New Logon', 'Docker · 0x13A4218', '로컬에서는 여전히 Docker'],
                 ['Elevated Token', 'Yes', '관리자 토큰 복제'],
                 ['Network Account Name / Domain', 'fakeadmin / CORP', '네트워크용 이름. 확인되지 않은 값'],
                 ['Logon Process / Package', 'Advapi / Negotiate', 'LogonUser 함수']]),
             p('같은 초에 4672(특수 권한)가 같은 Logon ID로 남는다. 이 세션으로 다른 PC에 접속하면 그때 4648이 남는다.')],
            [t('Discover의 유형 9'),
             ref('Q03-03'),
             img(SCR + 'discover-type9-fields.png', '화면 3-8. 유형 9 경보의 data.win.eventdata 필드.'),
             p('규칙은 67022(Non network or service local logon, 수준 3)이다. 설명만 보면 다른 이름으로 나가려 한 사실이 드러나지 않는다. '
               'targetOutboundUserName을 함께 본다.')],
        ],
        'missions': [
            {'id': 'win-archives-find', 'title': 'archives에서 4648 찾기', 'pages': [1, 2, 3],
             'instruction': 'Q03-02의 결과와 C03-08의 출력에서 eventID · targetUserName · ipAddress · ipPort를 적으세요. '
                            '출력에 rule 항목이 있는지 확인하고, 이 기록의 상태를 경보 없음 · 수집 안 됨 · 기록 안 됨 가운데 하나로 판단하세요.',
             'response_field': 'interpretation', 'response_label': 'archives 확인'},
            {'id': 'win-newcred-fields', 'title': '유형 9 필드', 'pages': [5, 6, 7],
             'instruction': 'C03-10의 출력과 유형 9 4624의 Subject Logon ID, New Logon ID, Network Account Name/Domain을 적으세요. '
                            'Discover 경보에서 같은 값이 어느 필드에 있는지 적으세요.',
             'response_field': 'output', 'response_label': '유형 9 기록'},
        ],
    },
    {
        'id': 'win-alert-level-accounts',
        'title': '경보 수준과 계정 · 관리자 그룹',
        'sections': ['3.5', '3.6'],
        'slides': [
            [t('수준 15 경보 92213'),
             ref('Q03-04'),
             img(SCR + 'discover-92213-fields.png', '화면 3-10. C03-09 직후의 92213 · csc.exe가 만든 DLL.'),
             table(['시각(KST)', 'Image', 'TargetFilename', '원인'], [
                 ['15:57 · 19:39 · 21:33', 'powershell.exe', '__PSScriptPolicyTest_….ps1', 'PowerShell 시작'],
                 ['20:28:28 (2건)', 'powershell.exe', '4repuolm.dll · .cmdline', 'Add-Type 준비'],
                 ['20:28:29', 'csc.exe', '4repuolm.dll', 'C# 컴파일러'],
                 ['20:58:55', 'msedge.exe', 'cookies.json', 'Edge 첫 실행']])],
            [t('수준과 판단'),
             p('모두 공격이 아니다. 규칙은 "어디에 무엇이 생겼는가"만 보므로 정상 동작에도 수준 15를 붙인다. '
               '공격자가 내려받은 실행 파일도 같은 경로에 생기므로 수준만 보고 무시하지도, 격리하지도 않는다.'),
             table(['확인할 것', '의심할 때'], [
                 ['Image(만든 프로그램)', '브라우저 · 문서 프로그램이 실행 파일을 만듦'],
                 ['TargetFilename', '실행 파일 확장자 · 시작 프로그램 위치'],
                 ['같은 시각의 다른 기록', 'Sysmon 1 · 3이 이어짐'],
                 ['그 파일이 실행되었나', '새 프로세스로 실행됨']]),
             box('blind', '같은 규칙이 정상 동작에 반복해 붙으면 분석가가 그 경보를 보지 않게 된다. 반복 패턴은 기록해 두고 규칙 조정에서 예외를 만든다.')],
            [t('계정을 만들고 관리자 그룹에 넣기'),
             ref('C03-11'),
             code('Name    : book2_ch03\nEnabled : False\nSID     : S-1-5-21-…-1002'),
             ref('C03-12')],
            [t('그룹에서 빼고 계정 지우기'),
             ref('C03-13'),
             ref('C03-14'),
             table(['RecordId', '이벤트', '뜻'], [
                 ['2484', '4728', '기본 그룹 None(RID 513)에 추가'],
                 ['2485', '4720', '계정 생성'],
                 ['2486', '4738', '계정 속성 변경'],
                 ['2487', '4732', 'Administrators에 추가'],
                 ['2489', '4733', 'Administrators에서 제거'],
                 ['2491', '4729', 'None에서 제거'],
                 ['2492', '4726', '계정 삭제']])],
            [t('4732와 SID'),
             img(SCR + 'ev-4732.png', '화면 3-12. 4732 · Administrators 구성원 추가.'),
             p('Member의 Account Name은 -이다. 로컬 계정 구성원은 이름을 기록하지 않는다. 4720의 New Account에 남은 이름과 SID를 짝지어 둔다.'),
             img(FIG + 'sid-chain.png', '도식 3-3. 한 계정의 다섯 기록을 SID로 잇기.')],
            [t('Discover의 계정 · 그룹 경보'),
             ref('Q03-05'),
             table(['이벤트', '규칙', '수준'], [
                 ['4720', '60109', '8'], ['4738', '60110', '8'], ['4732 · 4733', '60154', '12'],
                 ['4726', '60111', '8'], ['4728 · 4729', '60160', '5']]),
             p('4732와 4733이 같은 초에 있으면 넣었다가 바로 뺀 것이다. 그 사이 이 계정으로 한 일을 같은 시각의 4624와 Sysmon 1에서 찾는다. '
               '60160의 설명(Domain Users)과 달리 대상은 이 PC의 None 그룹이다.')],
        ],
        'missions': [
            {'id': 'win-alert-level-judge', 'title': '92213 판단', 'pages': [1, 2],
             'instruction': '자신의 Q03-04 결과에서 92213을 세 건 고르세요. 각각 시각 · Image · TargetFilename을 적고, '
                            '같은 시각에 한 일과 이어 정상인지 의심인지 판단 근거를 쓰세요.',
             'response_field': 'interpretation', 'response_label': '92213 판단'},
            {'id': 'win-account-sid-chain', 'title': 'SID로 잇기', 'pages': [3, 4, 5],
             'instruction': 'C03-11의 SID와 C03-14의 기록 번호 일곱 줄을 붙이세요. 4720 · 4732 · 4733 · 4726에서 이 SID가 들어 있는 필드 이름을 적으세요.',
             'response_field': 'output', 'response_label': '계정 기록'},
        ],
    },
    {
        'id': 'win-audit-policy-restore',
        'title': '감사 정책 변경과 원상복구',
        'sections': ['3.7', '3.8', '3장 정리'],
        'slides': [
            [t('Logon 성공 감사 끄고 켜기'),
             box('predict', '성공 감사를 끈 동안 4624는 남지 않는다. 정책을 끈 기록과 다시 켠 기록은 남을까?'),
             ref('C03-15'),
             p('하위 범주 이름은 표시 언어에 따라 다르므로 GUID로 지정한다. /success:disable은 성공 감사만 끈다.')],
            [t('4719 두 건'),
             img(SCR + 'ev-4719.png', '화면 3-15. 4719 · Success removed.'),
             table(['RecordId', 'Subcategory', 'Changes'], [
                 ['2493', 'Logon', 'Success removed'], ['2494', 'Logon', 'Success added']]),
             ref('Q03-06'),
             p('Success removed 뒤에 Success added가 없으면 그 시각부터 해당 범주가 기록되지 않는다. 그 구간은 Sysmon · 방화벽 · 다른 PC의 기록에서 찾는다.'),
             box('blind', 'Audit Policy Change 하위 범주가 꺼지면 그 뒤의 정책 변경은 4719로도 남지 않는다.')],
            [t('원상복구'),
             p('이벤트 로그는 조사 근거이므로 지우지 않는다. book2_ch03은 3.6에서 지웠다.'),
             ref('C03-16'),
             ref('C03-17'),
             p('책의 실행에서 victim을 지우자 4729 · 4733 · 4726이 같은 초에 남았다.')],
            [t('기준값 확인과 점검표'),
             ref('C03-18'),
             table(['점검 항목', '직접 기록'], [
                 ['$cred 변수 없음 · B3 드라이브 없음', ''],
                 ['book2_ch03 · victim 계정 없음', ''],
                 ['Administrators = Administrator, Docker', ''],
                 ['Remote Desktop Users 비어 있음', ''],
                 ['감사 정책 = C03-02 값', ''],
                 ['Defender 실시간 보호 · 변조 방지 True', '']])],
            [t('3장 정리'),
             ul('4648은 다른 계정의 자격 증명을 쓴 기록이다. 같은 초의 4624 유형 3이 결과이다.',
                '4624는 인증 성공이다. 자원 접근 허용과 다르다.',
                '경보가 없으면 archives에서 찾아 "경보 없음"과 "수집 안 됨"을 구분한다.',
                '유형 9의 네트워크용 이름은 Network Account Name(targetOutboundUserName)에 있고 확인되지 않은 값이다.',
                '경보 수준은 규칙의 기본값이다. Image와 TargetFilename으로 판단한다.',
                '계정 · 그룹 기록은 SID로 잇고, 감사 정책 변경은 4719의 Success removed/added로 확인한다.')],
        ],
        'missions': [
            {'id': 'win-audit-policy-4719', 'title': '4719', 'pages': [1, 2],
             'instruction': 'C03-15의 두 출력과 4719 두 건의 RecordId · Changes를 적으세요. 성공 감사를 끈 동안의 로그온을 어디에서 찾을지 적으세요.',
             'response_field': 'interpretation', 'response_label': '감사 정책 변경'},
            {'id': 'win-audit-policy-restore-check', 'title': '원상복구', 'pages': [3, 4],
             'instruction': '원상복구 점검표의 여섯 항목을 채우고 C03-18의 출력을 3.1 기준값과 비교해 다른 점이 없는지 적으세요.',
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


_number(sum(len(les['slides']) for mod in (book2_chapter01, book2_chapter02) for les in mod.LESSONS) + 1)
