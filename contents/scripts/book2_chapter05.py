"""2권 5장(REV02) 강의 페이지와 실습 안내.

강의 페이지는 원고를 줄여 옮긴 것이다. 명령·검색식은 ref('C05-nn')로 원고의 같은 블록을 가져온다.
그림은 원고 저장소 기준 경로로 적는다. 해설(explanation)은 원고의 절을 그대로 쓴다.
실습 안내의 쪽은 차시 안의 페이지 순서(1부터)로 적고, 아래 _number()가 강좌 전체 쪽 번호로 바꾼다.
"""
from book2_chapter01 import t, p, ul, ol, table, img, code, box, ref
import book2_chapter01
import book2_chapter02
import book2_chapter03
import book2_chapter04

SECTION = '5장 PowerShell과 정상 프로그램 악용'
FIG = 'assets/figures/rev02/chapter05/'
SCR = 'assets/screens/rev02/chapter05/'
RELEASE = 'xocrange-core-20261206-d10e5a1'

LESSONS = [
    {
        'id': 'win-ps-encoded',
        'title': '인코딩된 명령과 4104',
        'sections': ['5장', '5.1', '5.2'],
        'slides': [
            [t('5장에서 하는 일'),
             p('침입자는 자기 도구보다 Windows에 이미 있는 PowerShell, certutil.exe, cmd.exe를 자주 쓴다. '
               '이름과 서명만 보면 관리 작업과 구분되지 않는다.'),
             ol('인코딩한 명령, 다운로드 실행, 의심 문자열 블록, certutil 복원, 정상 이름의 실행 파일을 재현한다.',
                'Sysmon 1의 명령 줄과 4104의 스크립트 블록에 각각 무엇이 남는지 비교한다.',
                '만든 파일을 지우고 기준값과 비교한다.'),
             img(FIG + 'roadmap.png', '도식 5-1. 5장 학습 순서.'),
             table(['항목', '내용'], [
                 ['실행 위치', 'Windows 실습 PC의 관리자 PowerShell과 이벤트 뷰어, siem 컨테이너 셸, 독자 PC의 Discover'],
                 ['선행 조건', '4장 완료. Core가 ' + RELEASE + ' 이상'],
                 ['소요 시간', '약 50분']]),
             box('field', '모든 명령은 문구 하나를 출력하거나 실습 폴더에 작은 파일을 만든다. 내려받는 스크립트는 없다(404). Defender는 켠 채로 둔다.')],
            [t('기준값과 스크립트 블록 로깅'),
             ref('C05-01'),
             ref('C05-02'),
             table(['설정', '이 PC의 값', '뜻'], [
                 ['스크립트 블록 로깅', '1(켜짐)', '모든 코드 블록을 4104로 남긴다'],
                 ['PowerShell/Operational', '켜짐 · 15 MB', '에이전트가 읽는 채널'],
                 ['실행 정책', '모두 Undefined', '-Command · -EncodedCommand를 막지 않는다']])],
            [t('작업 폴더와 시작 시각'),
             ref('C05-03'),
             ref('C05-04'),
             p('web 서버(10.20.32.80)는 이 PC에서 8080 포트로만 닿는다. 실습망 IPS가 8080만 허용한다.')],
            [t('-EncodedCommand'),
             box('predict', '명령 줄에는 Base64만 있다. Sysmon 1과 4104 중 어디서 원래 명령을 읽을 수 있을까?'),
             ref('C05-05'),
             ref('C05-06'),
             ref('C05-07'),
             p('Base64는 암호화가 아니다. PowerShell은 명령을 UTF-16LE 바이트로 바꾼 뒤 Base64로 쓴다.')],
            [t('Sysmon 1과 4104 비교'),
             img(SCR + 'ev-s1-encoded.png', '화면 5-1. Sysmon 1 · -EncodedCommand로 시작한 PowerShell.'),
             ref('C05-08'),
             ref('C05-09'),
             code('RecordId ProcessId LevelDisplayName\n    1661      1236 Verbose\n    1657      8688 Verbose'),
             p('1661은 ProcessId 1236(새 PowerShell)이 실행한 블록이고 내용은 복원된 Write-Output book2-ch05-encoded이다. '
               '4104의 ProcessId와 Sysmon 1의 ProcessId가 같다. 이벤트 뷰어 아래 머리글의 User(SYSTEM)는 Sysmon 서비스 계정이다.')],
            [t('Discover의 92057'),
             ref('Q05-01'),
             img(SCR + 'discover-92057-fields.png', '화면 5-3. C05-06의 92057 · Sysmon 1의 필드.'),
             table(['기록', '보이는 내용', 'Wazuh'], [
                 ['Sysmon 1 23293', '-EncodedCommand VwByAGkA…', '92057 · 수준 12'],
                 ['4104 1657(관리자 창)', 'FromBase64String 코드', '91809 · 수준 10'],
                 ['4104 1661(새 PowerShell)', 'Write-Output book2-ch05-encoded', '경보 없음']]),
             p('경보는 인코딩했다는 사실을 알려 준다. 무엇을 실행했는지는 4104나 직접 복원으로 확인한다.')],
        ],
        'missions': [
            {'id': 'win-ps-baseline', 'title': '기준값', 'pages': [2, 3],
             'instruction': 'C05-01 · C05-02 · C05-03의 출력에서 PowerShell 버전, 스크립트 블록 로깅 값, 실행 정책, Defender 두 값을 노트에 적으세요. '
                            '5.8 원상복구에서 이 값과 비교합니다.',
             'response_field': 'output', 'response_label': '기준값'},
            {'id': 'win-ps-encoded-link', 'title': '명령 줄과 4104 잇기', 'pages': [4, 5, 6],
             'instruction': 'C05-07의 복원 결과와 C05-08 · C05-09의 RecordId · ProcessId를 붙이세요. '
                            '어느 4104가 C05-06의 PowerShell이 실행한 블록인지 무엇으로 판단했는지, 92057이 알려 주는 것과 알려 주지 않는 것을 적으세요.',
             'response_field': 'interpretation', 'response_label': '인코딩 명령 판단'},
        ],
    },
    {
        'id': 'win-ps-download',
        'title': '내려받은 문자열 실행',
        'sections': ['5.3'],
        'slides': [
            [t('IEX와 DownloadString'),
             p('IEX(Invoke-Expression)는 문자열을 코드로 실행한다. DownloadString은 URL의 내용을 문자열로 읽는다. '
               '둘을 합치면 파일을 저장하지 않고 웹에서 받은 코드를 바로 실행한다.'),
             ref('C05-10'),
             p('URL에는 파일이 없다. 요청은 web 서버까지 가고 404를 받는다. 종료 코드는 1이다.')],
            [t('Sysmon 1과 Sysmon 3'),
             img(SCR + 'ev-s1-iex.png', '화면 5-4. Sysmon 1 · IEX를 실행한 PowerShell.'),
             ref('C05-11'),
             code('ProcessId: 1968\nSourceIp: 172.30.70.2\nSourcePort: 50620\nDestinationIp: 10.20.32.80\nDestinationPort: 8080'),
             p('Sysmon 3의 ProcessGuid가 Sysmon 1과 같다. 이 연결에는 Wazuh 경보가 없다.')],
            [t('4104와 91837'),
             ref('Q05-02'),
             img(SCR + 'discover-91837-fields.png', '화면 5-5. 91837 · 4104 1667의 필드.'),
             p('91837(수준 4)은 ScriptBlockText에서 IEX를 찾는 규칙이다. processID 1968이 Sysmon 1과 같다.')],
            [t('web 서버 쪽 기록'),
             ref('Q05-03'),
             img(SCR + 'discover-31101-fields.png', '화면 5-7. 31101 · Apache 접근 로그의 필드.'),
             code('10.20.70.10 - - [06/Dec/2026:15:08:36 +0000] "GET /book2-ch05-lab.ps1 HTTP/1.1" 404 236 "-" "-"'),
             img(FIG + 'nat.png', '도식 5-2. 같은 연결의 양쪽 주소.'),
             p('agent.name은 xoc-manager이다. Windows 안의 주소(172.30.70.2)와 web 서버가 본 주소(10.20.70.10)가 다르다. 시각, 포트 8080, 경로로 잇는다.')],
        ],
        'missions': [
            {'id': 'win-ps-download-host', 'title': 'Windows 쪽 기록', 'pages': [1, 2, 3],
             'instruction': 'C05-10의 오류 문장과 종료 코드, Sysmon 1의 ProcessId, C05-11의 SourceIp · DestinationIp · DestinationPort, 91837 경보의 processID를 적으세요. '
                            '세 기록이 같은 프로세스라는 근거를 쓰세요.',
             'response_field': 'output', 'response_label': 'Windows 쪽 기록'},
            {'id': 'win-ps-download-web', 'title': 'web 서버와 잇기', 'pages': [4],
             'instruction': 'Q05-03 결과의 data.srcip · data.url · 응답 코드 · 시각을 적으세요. '
                            'Sysmon 3의 SourceIp와 주소가 다른 이유와, 두 기록을 무엇으로 이었는지 쓰세요.',
             'response_field': 'interpretation', 'response_label': '양쪽 기록 연결'},
        ],
    },
    {
        'id': 'win-ps-scriptblock-certutil',
        'title': '스크립트 블록 Warning과 certutil',
        'sections': ['5.4', '5.5'],
        'slides': [
            [t('-Command { } 블록'),
             box('predict', '블록에는 VirtualAlloc이라는 글자만 있고 API를 부르지 않는다. 4104의 수준은? Wazuh 경보는?'),
             ref('C05-12'),
             ref('C05-13'),
             code('RecordId ProcessId LevelDisplayName\n    1678      6720 Warning\n    1674      8688 Warning'),
             p('PowerShell은 의심 글자가 든 블록을 스스로 Warning으로 남긴다. 글자만 보므로 C05-13 자신도 Warning으로 남는다.')],
            [t('4104와 Sysmon 1 잇기'),
             img(SCR + 'ev-4104-virtualalloc.png', '화면 5-8. 4104 · 수준 Warning인 스크립트 블록.'),
             p('ProcessId 6720의 Sysmon 1은 23401이다. 독자는 인코딩하지 않았지만 명령 줄에는 -encodedCommand … -inputFormat xml -outputFormat xml이 있다. '
               'PowerShell이 블록을 Base64로 바꿔 넘겼다. 이 Sysmon 1에도 92057이 났다.'),
             img(FIG + 'layers.png', '도식 5-3. 세 실습에서 Sysmon 1, 4104, 경보가 보여 주는 것.')],
            [t('경보가 없는 4104'),
             ref('Q05-04'),
             p('No Results이다. Warning이어도 맞는 규칙이 없으면 경보가 아니다. archives에서 찾는다.'),
             ref('C05-14'),
             code('"eventRecordID": "1678",\n"processID": "6720",\n"severityValue": "WARNING",\n'
                  '"scriptBlockText": " $api = \'VirtualAlloc\'; Write-Output (…)"')],
            [t('certutil -decode'),
             p('certutil.exe는 인증서 관리 도구이다. -decode는 Base64 파일을 원래 바이트로 되돌린다. 침입자는 이것으로 실행 파일을 만든다.'),
             ref('C05-15'),
             ref('C05-16'),
             code('Input Length = 22\nOutput Length = 15\nCertUtil: -decode command completed successfully.\nbook2-ch05-file')],
            [t('certutil 기록'),
             img(SCR + 'ev-s1-certutil.png', '화면 5-10. Sysmon 1 · certutil -decode.'),
             ref('Q05-05'),
             img(SCR + 'discover-92073-fields.png', '화면 5-11. 92073 · certutil -decode의 필드.'),
             p('92073(수준 6). Sysmon 11 23417(p.b64)과 23419(p.txt)가 입력과 출력 파일이다. 결과 파일의 해시를 사건 노트에 적는다.')],
        ],
        'missions': [
            {'id': 'win-ps-scriptblock', 'title': 'Warning 4104 추적', 'pages': [1, 2, 3],
             'instruction': 'C05-13의 두 줄과 C05-14 출력의 level · severityValue · processID를 붙이세요. '
                            'Warning인데 Discover에 경보가 없는 이유와, Sysmon 1 명령 줄에 -encodedCommand가 생긴 이유를 적으세요.',
             'response_field': 'interpretation', 'response_label': '스크립트 블록 판단'},
            {'id': 'win-ps-certutil', 'title': 'certutil 복원', 'pages': [4, 5],
             'instruction': 'C05-16의 출력(입력 · 출력 길이, 복원 내용, SHA256)과 92073 경보의 commandLine · parentImage를 적으세요. '
                            '어떤 기록으로 입력 파일과 출력 파일을 확인할 수 있는지 쓰세요.',
             'response_field': 'output', 'response_label': 'certutil 기록'},
        ],
    },
    {
        'id': 'win-ps-masquerade-restore',
        'title': '정상 이름의 실행 파일과 원상복구',
        'sections': ['5.6', '5.7', '5.8', '5장 정리'],
        'slides': [
            [t('WINWORD.EXE 만들기'),
             p('침입자는 자기 프로그램에 정상 이름을 붙인다. 이 실습은 cmd.exe를 실행하는 C# 코드를 WINWORD.EXE로 컴파일한다.'),
             ref('C05-17'),
             ref('C05-18'),
             p('Length 4096, Status NotSigned이다.')],
            [t('부모와 자식'),
             ref('C05-19'),
             ref('C05-20'),
             img(SCR + 'ev-s1-winword-cmd.png', '화면 5-12. Sysmon 1 · WINWORD.EXE가 실행한 cmd.exe.'),
             img(FIG + 'tree.png', '도식 5-4. 부모와 자식을 ProcessGuid로 잇는다.'),
             p('경로는 임시 폴더, Company는 비었고 서명이 없다. 23439의 ParentProcessGuid가 23437의 ProcessGuid와 같다.')],
            [t('세 경보 잇기'),
             ref('Q05-06'),
             img(SCR + 'discover-winword.png', '화면 5-13. WINWORD.EXE 실습의 경보 세 건.'),
             table(['규칙', '수준', '원본', '설명'], [
                 ['92217', '6', 'Sysmon 11', 'csc가 Windows 폴더 아래에 실행 파일을 만들었다'],
                 ['92066', '4', 'Sysmon 1', 'WINWORD.EXE가 의심스러운 위치에서 실행되었다'],
                 ['92052', '4', 'Sysmon 1', '비정상 프로세스가 명령 창을 실행했다']]),
             p('하나씩은 수준이 낮다. 이으면 "실행 파일 생성 → Word 이름으로 실행 → 명령 창"의 순서가 된다.')],
            [t('경보 한눈에 보기'),
             ref('Q05-07'),
             img(SCR + 'discover-ch5-alerts.png', '화면 5-15. 5장 실습의 Windows 경보 일곱 건(시간 범위 00:08~00:09).'),
             box('blind', '같은 1분에 92213(수준 15) 세 건과 62154 여섯 건이 실습과 무관하게 났다. PowerShell 시작 때의 임시 파일과 Defender 클라우드 조회 실패 기록이다.')],
            [t('원상복구'),
             ref('C05-21'),
             ref('C05-22'),
             ref('C05-23'),
             table(['점검 항목', '직접 기록'], [
                 ['C:\\Windows\\Temp\\book2_ch05 없음', ''],
                 ['WINWORD 프로세스 없음', ''],
                 ['WazuhSvc · Sysmon64 Running', ''],
                 ['Defender 실시간 보호 · 변조 방지 True', ''],
                 ['실행 정책 다섯 범위 Undefined', ''],
                 ['p.txt 해시와 기록 번호를 사건 노트에 적음', '']])],
            [t('5장 정리'),
             ul('-EncodedCommand의 명령 줄에는 Base64만 남는다. 4104에는 복원된 명령이 남는다.',
                '4104의 ProcessId는 Sysmon 1의 ProcessId와 같다. 명령 줄과 실행한 코드를 잇는다.',
                'IEX 다운로드는 Windows(Sysmon 1 · 3 · 4104)와 web 서버(접근 로그) 양쪽에 남는다. 주소가 다르므로 시각 · 포트 · 경로로 잇는다.',
                'Warning 4104도 경보가 아닐 수 있다. archives에서 찾는다.',
                'certutil -decode는 Sysmon 1 · 11과 해시로 기록한다.',
                '이름은 증거가 아니다. 경로, 서명, 부모 · 자식 ProcessGuid로 판단한다.')],
        ],
        'missions': [
            {'id': 'win-ps-masquerade', 'title': '위장 실행 판단', 'pages': [1, 2, 3],
             'instruction': 'C05-18의 Length · Status, C05-20의 RecordId 두 줄, 23437 · 23439의 Image · ProcessGuid · ParentProcessGuid를 표로 적으세요. '
                            '이 WINWORD.EXE가 진짜 Word가 아니라고 판단한 근거 세 가지를 쓰세요.',
             'response_field': 'interpretation', 'response_label': '위장 실행 판단'},
            {'id': 'win-ps-restore-check', 'title': '원상복구', 'pages': [4, 5],
             'instruction': 'Q05-07의 건수와 규칙 번호를 적고, 원상복구 점검표의 여섯 항목을 채우세요. C05-23의 출력을 5.1 기준값과 비교해 다른 점이 없는지 적으세요.',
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


_number(sum(len(les['slides']) for mod in (book2_chapter01, book2_chapter02, book2_chapter03, book2_chapter04)
            for les in mod.LESSONS) + 1)
