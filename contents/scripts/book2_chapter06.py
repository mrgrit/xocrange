"""2권 6장(REV02) 강의 페이지와 실습 안내.

강의 페이지는 원고를 줄여 옮긴 것이다. 명령·검색식은 ref('C06-nn')로 원고의 같은 블록을 가져온다.
그림은 원고 저장소 기준 경로로 적는다. 해설(explanation)은 원고의 절을 그대로 쓴다.
실습 안내의 쪽은 차시 안의 페이지 순서(1부터)로 적고, 아래 _number()가 강좌 전체 쪽 번호로 바꾼다.
"""
from book2_chapter01 import t, p, ul, ol, table, img, code, box, ref
import book2_chapter01
import book2_chapter02
import book2_chapter03
import book2_chapter04
import book2_chapter05

SECTION = '6장 자격증명 접근과 외부 통신'
FIG = 'assets/figures/rev02/chapter06/'
SCR = 'assets/screens/rev02/chapter06/'
RELEASE = 'xocrange-core-20261206-983c959'

LESSONS = [
    {
        'id': 'win-lsass-protect',
        'title': 'LSASS 보호와 센서 필터',
        'sections': ['6장', '6.1', '6.2'],
        'slides': [
            [t('6장에서 하는 일'),
             p('침입자는 다른 PC에도 쓸 수 있는 자격증명과 밖으로 나가는 통신을 노린다. '
               '인증 자료는 lsass.exe의 메모리에 있고, 명령 제어 연결은 짧은 간격으로 반복된다.'),
             ol('lsass.exe의 보호 상태를 설정값과 시작 기록으로 확인한다.',
                'lsass.exe를 읽고 Sysmon 10을 본다. 거부된 접근은 기록이 없다.',
                '웹 요청 세 번과 DNS 질의 두 번을 Sysmon 3 · 22와 web 서버 기록으로 본다.'),
             img(FIG + 'roadmap.png', '도식 6-1. 6장 학습 순서.'),
             table(['항목', '내용'], [
                 ['실행 위치', 'Windows 실습 PC의 관리자 PowerShell과 이벤트 뷰어, siem 컨테이너 셸, 독자 PC의 Discover'],
                 ['선행 조건', '5장 완료. Core가 ' + RELEASE + ' 이상'],
                 ['소요 시간', '약 40분']]),
             box('field', '파일을 만들거나 설정을 바꾸지 않는다. lsass.exe의 메모리는 읽지 않는다. Defender는 켠 채로 둔다.')],
            [t('기준값과 Sysmon 필터'),
             ref('C06-01'),
             ref('C06-02'),
             table(['Sysmon 이벤트', '필터', '남는 것'], [
                 ['10 ProcessAccess', 'include 1개', 'lsass.exe를 연 것만'],
                 ['3 NetworkConnect', 'include 14개', 'PowerShell · cmd · certutil 등과 사용자 · 임시 폴더 프로그램의 연결'],
                 ['22 DnsQuery', 'exclude 6개', 'Microsoft 업데이트 도메인 등을 뺀 모든 질의']]),
             p('기록이 없을 때는 먼저 필터에서 빠졌는지 본다.')],
            [t('DNS 서버와 시작 시각'),
             ref('C06-03'),
             p('실습망에는 인터넷이 없다. DNS 서버 172.30.70.1은 office-pc 같은 실습망 이름만 답한다. '
               'web 서버(10.20.32.80)는 8080 포트로만 닿는다.')],
            [t('LSASS 보호 상태'),
             ref('C06-04'),
             table(['RunAsPPL', '뜻'], [
                 ['0 또는 없음', '보호하지 않는다'],
                 ['1', '보호한다. UEFI에 잠근다'],
                 ['2', '보호한다. UEFI 잠금 없음']]),
             ref('C06-05'),
             img(SCR + 'ev-wininit12.png', '화면 6-1. System · Wininit 12. LSASS 보호 시작 기록.'),
             p('설정값은 다음 부팅에 적용된다. 지금 보호되는지는 마지막 부팅 시각의 Wininit 12로 확인한다.')],
        ],
        'missions': [
            {'id': 'win-cred-baseline', 'title': '기준값과 필터', 'pages': [2, 3],
             'instruction': 'C06-01의 $PID, C06-02의 세 줄, C06-03의 DNS 서버를 노트에 적으세요. '
                            '세 Sysmon 이벤트가 이 PC에서 무엇을 남기고 무엇을 빼는지 한 줄씩 쓰세요.',
             'response_field': 'output', 'response_label': '기준값'},
            {'id': 'win-cred-ppl', 'title': 'LSASS 보호 판단', 'pages': [4],
             'instruction': 'C06-04의 RunAsPPL 값과 C06-05의 TimeCreated · Message를 붙이세요. '
                            '설정값만으로 보호 여부를 판단할 수 없는 이유와, 무엇으로 판단했는지 적으세요.',
             'response_field': 'interpretation', 'response_label': '보호 상태 판단'},
        ],
    },
    {
        'id': 'win-lsass-access',
        'title': 'LSASS 접근과 Sysmon 10',
        'sections': ['6.3'],
        'slides': [
            [t('평소의 lsass.exe 접근'),
             ref('C06-06'),
             code('Count Name\n  167 svchost.exe 0x1000\n   17 svchost.exe 0x2000\n    8 MsMpEng.exe 0x1000\n    6 MicrosoftEdgeUpdate.exe 0x1000\n    2 MsMpEng.exe 0x101000'),
             p('0x1000은 제한된 정보 조회 권한이다. 서비스와 Defender가 평소에도 이 권한으로 연다. 접근했다는 사실만으로는 침입이 아니다.')],
            [t('PowerShell로 lsass.exe 읽기'),
             box('predict', '시작 시각, 경로, 핸들 중 무엇이 성공할까? Sysmon 10은 몇 건 남을까?'),
             ref('C06-07'),
             code('Id          : 868\nProcessName : lsass\nStartTime   : 12/6/2026 9:27:05 PM\n\nPath=[] Handle=[]'),
             p('StartTime만 성공했다. Path와 Handle은 보호된 lsass.exe가 거부했고 PowerShell은 빈 값을 돌려준다.')],
            [t('Sysmon 10 읽기'),
             ref('C06-08'),
             img(SCR + 'ev-s10-lsass.png', '화면 6-2. Sysmon 10 · PowerShell이 lsass.exe를 연 기록.'),
             table(['항목', '값'], [
                 ['SourceImage · SourceProcessId', 'powershell.exe · 8688(이 창)'],
                 ['SourceProcessGUID', '{1b387ab5-5622-6b15-2901-…}'],
                 ['TargetImage', 'lsass.exe · 868'],
                 ['GrantedAccess', '0x1000']])],
            [t('거부된 접근은 남지 않는다'),
             img(FIG + 'access.png', '도식 6-2. 보호된 lsass.exe를 권한별로 열었을 때(책의 측정).'),
             p('0x1410은 메모리 읽기(0x10)를 포함한다. 덤프 도구에 필요한 권한이다. PPL이 거부했고 Sysmon 10은 남지 않았다.'),
             box('blind', 'Sysmon 10은 열기에 성공한 접근만 남긴다. 막힌 덤프 시도는 이 기록에 없다.')],
            [t('Discover와 archives'),
             ref('Q06-01'),
             img(SCR + 'discover-91815-fields.png', '화면 6-4. 91815 · 4104 1839의 필드.'),
             ref('Q06-02'),
             p('91815는 4104의 Get-Process 글자에서 났다. Sysmon 3 · 10 · 22는 경보가 없다. 92900(수준 12)은 0x1010 · 0x40일 때만 난다.'),
             ref('C06-09')],
        ],
        'missions': [
            {'id': 'win-cred-lsass-read', 'title': 'lsass.exe 접근 기록', 'pages': [2, 3],
             'instruction': 'C06-07의 출력과 C06-08의 RecordId를 붙이고, 이벤트 뷰어에서 SourceProcessGUID · GrantedAccess · CallTrace 첫 두 항목을 적으세요. '
                            'StartTime은 성공하고 Path · Handle은 빈 이유를 쓰세요.',
             'response_field': 'output', 'response_label': 'Sysmon 10 기록'},
            {'id': 'win-cred-lsass-judge', 'title': '경보 없는 접근 판단', 'pages': [4, 5],
             'instruction': 'Q06-01 · Q06-02의 결과와 C06-09의 네 줄을 붙이세요. '
                            '덤프 시도가 막혔을 때 Sysmon 10만으로 찾을 수 없는 이유와, 대신 무엇을 볼지 적으세요.',
             'response_field': 'interpretation', 'response_label': 'LSASS 접근 판단'},
        ],
    },
    {
        'id': 'win-beacon-dns',
        'title': '반복 연결과 DNS 질의',
        'sections': ['6.4', '6.5', '6.6', '6.7', '6장 정리'],
        'slides': [
            [t('웹 요청 세 번'),
             ref('C06-10'),
             code('SentUtc      Status Bytes\n16:08:28.469    200   331\n16:08:30.532    200   331\n16:08:32.532    200   331'),
             ref('C06-11'),
             code('24190 2026-12-06 16:08:28.478 172.30.70.2:50650 {…-2901-…}\n24191 2026-12-06 16:08:30.530 172.30.70.2:50651 {…-2901-…}\n24192 2026-12-06 16:08:32.529 172.30.70.2:50652 {…-2901-…}')],
            [t('비컨 판단 기준'),
             img(SCR + 'ev-s3-8080.png', '화면 6-6. Sysmon 3 · 첫 번째 요청의 연결.'),
             table(['기준', '이번 기록', '비컨이면'], [
                 ['간격', '약 2초', '몇 분~몇 시간, 일정하거나 조금씩 흔듦'],
                 ['목적지', '10.20.32.80:8080 하나', '같은 주소 · 같은 경로'],
                 ['응답 크기', '331바이트 세 번', '명령이 없을 때 같은 크기'],
                 ['프로세스', '관리자 PowerShell', '사용자가 열지 않은 프로그램']])],
            [t('web 서버 쪽 기록'),
             ref('Q06-03'),
             img(SCR + 'discover-119671-fields.png', '화면 6-8. 119671 · 첫 번째 요청의 필드.'),
             img(FIG + 'port.png', '도식 6-3. 같은 연결의 양쪽 주소와 포트.'),
             p('remote_port 50650이 Sysmon 3의 SourcePort와 같다. 주소는 바뀌어도 포트는 그대로다. web 서버 시각은 2초 늦었다.'),
             ref('C06-12')],
            [t('DNS 질의'),
             ref('C06-13'),
             ref('C06-14'),
             code('24011 powershell.exe book2-ch06.invalid 9002 -\n24038 powershell.exe office-pc 0 10.20.70.21;'),
             img(SCR + 'ev-s22-office-pc.png', '화면 6-9. Sysmon 22 · 성공한 질의(office-pc).')],
            [t('Sysmon 22의 한계'),
             box('blind', '같은 PowerShell이 같은 이름을 다시 물으면 캐시를 비워도 Sysmon 22가 다시 남지 않았다. 새 PowerShell은 다시 남았다. '
                          'Get-DnsClientCache는 WmiPrvSE.exe의 Sysmon 22(9701)를 만든다.'),
             p('실패한 질의(9002)도 남는다. 실패 자체보다 어떤 프로세스가 어떤 이름을 물었는지를 본다.'),
             ref('C06-15')],
            [t('경보 한눈에'),
             ref('Q06-04'),
             img(SCR + 'discover-ch6-alerts.png', '화면 6-11. 6장 실습의 경보 네 건(시간 범위 01:08~01:09).'),
             img(FIG + 'guid.png', '도식 6-4. 하나의 PowerShell이 남긴 기록.'),
             p('경보는 91815 한 건과 119671 세 건이다. lsass.exe 접근, 연결, 이름 질의는 경보가 아니었다.')],
            [t('원상복구와 6장 정리'),
             ref('C06-16'),
             table(['점검 항목', '직접 기록'], [
                 ['RunAsPPL 2(바꾸지 않았음)', ''],
                 ['WazuhSvc · Sysmon64 Running', ''],
                 ['Defender 실시간 보호 · 변조 방지 True', ''],
                 ['기록 번호와 remote_port를 사건 노트에 적음', '']]),
             ul('보호 여부는 RunAsPPL과 Wininit 12로 본다.',
                '거부된 lsass.exe 접근은 Sysmon 10에 남지 않는다.',
                '반복 연결은 GUID · 목적지 · 간격 · 크기로 보고, web 서버와는 출발 포트로 잇는다.',
                'Sysmon 22는 같은 프로세스의 같은 이름을 다시 남기지 않는다.',
                '경보가 없다고 기록이 없는 것은 아니다.')],
        ],
        'missions': [
            {'id': 'win-cred-beacon', 'title': '양쪽 기록 잇기', 'pages': [1, 2, 3],
             'instruction': 'C06-11의 세 줄과 Q06-03의 remote_port · data.transaction.time을 표로 맞추세요. '
                            '두 기록을 무엇으로 이었는지, 이 세 번을 비컨이라고 판정할 수 없는 이유를 쓰세요.',
             'response_field': 'interpretation', 'response_label': '반복 연결 판단'},
            {'id': 'win-cred-dns-restore', 'title': 'DNS 기록과 원상복구', 'pages': [4, 5, 6, 7],
             'instruction': 'C06-14의 powershell.exe 두 줄, Q06-04의 건수와 규칙 번호를 적고 원상복구 점검표를 채우세요. '
                            '같은 이름을 다시 물으면 어떻게 되는지 직접 확인하고 결과를 적으세요.',
             'response_field': 'output', 'response_label': 'DNS 기록과 점검표'},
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


_number(sum(len(les['slides']) for mod in (book2_chapter01, book2_chapter02, book2_chapter03, book2_chapter04,
                                           book2_chapter05)
            for les in mod.LESSONS) + 1)
