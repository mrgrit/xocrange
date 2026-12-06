"""2권 9장(REV02) 강의 페이지와 실습 안내.

강의 페이지는 원고를 줄여 옮긴 것이다. 명령·검색식은 ref('C09-nn')로 원고의 같은 블록을 가져온다.
그림은 원고 저장소 기준 경로로 적는다. 해설(explanation)은 원고의 절을 그대로 쓴다.
실습 안내의 쪽은 차시 안의 페이지 순서(1부터)로 적고, 아래 _number()가 강좌 전체 쪽 번호로 바꾼다.
"""
from book2_chapter01 import t, p, ul, ol, table, img, code, box, ref
import book2_chapter01
import book2_chapter02
import book2_chapter03
import book2_chapter04
import book2_chapter05
import book2_chapter06
import book2_chapter07
import book2_chapter08

SECTION = '9장 호스트 이상과 파일 판정'
FIG = 'assets/figures/rev02/chapter09/'
SCR = 'assets/screens/rev02/chapter09/'
RELEASE = 'xocrange-core-20261206-d88013b'

LESSONS = [
    {
        'id': 'win-host-baseline',
        'title': 'rootcheck · FIM과 시험 파일',
        'sections': ['9장', '9.1', '9.2'],
        'slides': [
            [t('9장에서 하는 일'),
             p('"악성코드 탐지" 경보가 보이면 바로 감염이라고 쓰고 싶어진다. 이 장은 경보가 무엇을 근거로 났는지 보고, '
               '파일 하나를 판정하는 데 필요한 근거를 정리한다.'),
             ol('rootcheck · FIM 설정과 Manager의 외부 연동을 확인한다.',
                '해롭지 않은 시험 파일 두 개로 513 · 554를 만든다.',
                '크기 · 해시 · 서명 · Defender 검사 · Sysmon 11로 판정하고 지운다.'),
             img(FIG + 'roadmap.png', '도식 9-1. 9장 학습 순서.'),
             table(['항목', '내용'], [
                 ['실행 위치', 'Windows 실습 PC의 관리자 PowerShell과 이벤트 뷰어, siem 컨테이너 셸, 독자 PC의 Discover'],
                 ['선행 조건', '8장 완료. Core가 ' + RELEASE + ' 이상'],
                 ['소요 시간', '약 40분']]),
             box('field', 'System32에 빈 파일 하나, 시작 프로그램 폴더에 한 줄짜리 배치 파일 하나를 만들고 9.6에서 지운다. Defender는 켠 채로 둔다.')],
            [t('에이전트의 rootcheck · FIM'),
             ref('C09-01'),
             code('  <rootcheck>\n    <disabled>no</disabled>\n    <windows_apps>./shared/win_applications_rcl.txt</windows_apps>\n'
                  '    <windows_malware>./shared/win_malware_rcl.txt</windows_malware>\n  </rootcheck>'),
             p('win_malware_rcl.txt에는 알려진 악성코드의 파일 이름과 레지스트리 키가 있다. Ginwui Backdoor 항목은 %WINDIR%\\Sysnative\\zsyhide.dll이다. 내용은 보지 않는다.'),
             ref('C09-02'),
             p('시작 프로그램 폴더는 realtime="yes"로 감시한다. 4장의 지속화와 같은 목적으로 쓰이는 곳이다.')],
            [t('Manager의 외부 연동'),
             ref('C09-03'),
             code('0\n/var/ossec/integrations/virustotal\n/var/ossec/integrations/virustotal.py'),
             p('VirusTotal 스크립트는 있지만 integration 설정이 0개라 쓰지 않는다. 이 실습망은 인터넷이 없다. '
               'ClamAV는 설치되어 있지 않고 규칙 파일(0320-clam_av_rules.xml)만 있다.')],
            [t('시험 파일 두 개'),
             box('predict', '빈 파일에 악성코드의 이름을 붙이면 Wazuh는 악성코드라고 할까? Defender는?'),
             ref('C09-04'),
             ref('C09-05'),
             code('Hash : AA5B37ED868405232887EB2E53E498C3B25087F11586635489761D0B10D6D54F'),
             p('zsyhide.dll은 0바이트, book2_ch09.cmd는 @echo 한 줄이다. 둘 다 아무 일도 하지 않는다.')],
            [t('서명 · Defender 검사 · 재시작'),
             ref('C09-06'),
             code('UnknownError\nUnknownError\nValid'),
             p('배치 파일과 빈 파일은 서명을 담을 수 없는 형식이다. 서명이 없다고 악성이 아니고, 있다고 안전한 것도 아니다.'),
             ref('C09-07'),
             code('Count : 0'),
             ref('C09-08'),
             p('rootcheck는 에이전트가 시작할 때 검사한다.')],
        ],
        'missions': [
            {'id': 'win-host-config', 'title': 'rootcheck · FIM · 연동 설정', 'pages': [2, 3],
             'instruction': 'C09-01 · C09-02 · C09-03의 출력을 붙이세요. rootcheck가 무엇을 보고 무엇을 보지 않는지, '
                            'VirusTotal 연동이 이 실습망에서 동작하지 않는 이유를 쓰세요.',
             'response_field': 'output', 'response_label': '설정 기준값'},
            {'id': 'win-host-testfiles', 'title': '시험 파일 만들기', 'pages': [4, 5],
             'instruction': 'C09-04 · C09-05의 FullName · Length · Hash, C09-06의 세 서명 상태, C09-07의 Count를 적으세요. '
                            '$t9 값도 함께 적어 두세요.',
             'response_field': 'output', 'response_label': '시험 파일 기록'},
        ],
    },
    {
        'id': 'win-file-verdict',
        'title': '두 경보와 파일 판정',
        'sections': ['9.3', '9.4'],
        'slides': [
            [t('rootcheck 513'),
             ref('Q09-01'),
             img(SCR + 'discover-513-fields.png', '화면 9-1. 513 · Windows malware detected의 필드.'),
             p('수준 9, data.title Windows Malware: Ginwui Backdoor, data.file C:\\WINDOWS\\Sysnative\\zsyhide.dll. 크기도 해시도 없다. 이름만으로 났다.'),
             box('blind', 'Sysnative는 32비트 에이전트가 64비트 System32를 가리키는 이름이다. 같은 파일이다.')],
            [t('FIM 554'),
             ref('Q09-02'),
             img(SCR + 'discover-554-fields.png', '화면 9-2. 554 · File added to the system의 필드.'),
             p('수준 5, mode realtime, size_after 23. sha256_after는 C09-05의 Get-FileHash와 같다(대소문자만 다르다).'),
             img(FIG + 'basis.png', '도식 9-2. 두 경보의 근거.'),
             table(['경보', '근거', '수준', '해시'], [
                 ['513 rootcheck', '이름 · 경로가 목록과 같다', '9', '없음'],
                 ['554 FIM', '감시 폴더에 새 파일', '5', 'SHA-256 · MD5 · SHA1']]),
             p('경보 수준은 판정 결과가 아니다.')],
            [t('만든 프로세스 · Sysmon 11'),
             ref('C09-09'),
             code('26437 8688 C:\\WINDOWS\\System32\\WindowsPowerShell\\v1.0\\powershell.exe '
                  'C:\\ProgramData\\Microsoft\\Windows\\Start Menu\\Programs\\Startup\\book2_ch09.cmd'),
             img(SCR + 'ev-sysmon11.png', '화면 9-3. Sysmon 11 26437 · book2_ch09.cmd 생성.'),
             p('배치 파일은 이 창(PID 8688)이 만들었다. zsyhide.dll의 Sysmon 11은 없다. Sysmon은 설정에 정한 파일 생성만 기록한다.')],
            [t('Defender 검사 기록'),
             ref('C09-10'),
             img(SCR + 'ev-1001.png', '화면 9-4. Defender 1001 353 · 사용자 지정 검사 완료.'),
             p('1000 · 1001(352 · 353)만 있고 1116은 없다. 서명이 아는 범위 안에서만 의미가 있다. 8장에서 서명은 445일 지나 있었다.')],
            [t('판정 표'),
             table(['근거', 'zsyhide.dll', 'book2_ch09.cmd'], [
                 ['Wazuh', '513 수준 9', '554 수준 5'],
                 ['크기', '0바이트', '23바이트'],
                 ['SHA-256', 'E3B0C442…(빈 파일)', 'AA5B37ED…'],
                 ['서명', 'UnknownError', 'UnknownError'],
                 ['Defender', '(검사하지 않음)', '1001 · 탐지 없음'],
                 ['만든 프로세스', 'Sysmon 11 없음', 'powershell.exe 8688'],
                 ['판정', '악성 아님(이름만 같은 빈 파일)', '악성 아님(실습 파일)']]),
             p('E3B0C442로 시작하는 SHA-256은 어느 PC에서나 0바이트 파일의 값이다.'),
             box('blind', '판정 뒤에도 누가 왜 System32에 그 이름으로 파일을 만들었는지는 따로 조사한다. 쓴 계정은 관리자 권한이 있다.')],
        ],
        'missions': [
            {'id': 'win-file-alerts', 'title': '두 경보의 근거', 'pages': [1, 2],
             'instruction': 'Q09-01 · Q09-02 경보의 시각 · 수준 · data.file(또는 syscheck.path) · sha256_after를 적으세요. '
                            'sha256_after가 C09-05의 Hash와 같은지 확인하고, 513에 해시가 없는 이유를 쓰세요.',
             'response_field': 'output', 'response_label': '경보 필드'},
            {'id': 'win-file-judge', 'title': '파일 판정 표', 'pages': [3, 4, 5],
             'instruction': 'C09-09 · C09-10의 출력을 붙이고, 두 파일의 판정 표를 직접 채우세요. '
                            'Defender 탐지가 없다는 것만으로 안전하다고 할 수 없는 이유를 쓰세요.',
             'response_field': 'interpretation', 'response_label': '판정'},
        ],
    },
    {
        'id': 'win-verdict-close',
        'title': '외부 검사 · 되돌리기 · 경보',
        'sections': ['9.5', '9.6', '9장 정리'],
        'slides': [
            [t('VirusTotal · ClamAV · Defender'),
             table(['기능', '어디서', '무엇을 보내고 받나', '이 실습망'], [
                 ['VirusTotal 연동', 'Manager', 'FIM 경보의 md5_after를 보내 결과를 받는다. 악성이면 87105(수준 12)', 'integration 0개'],
                 ['ClamAV', '에이전트 PC', 'clamd가 검사하고 Wazuh가 그 로그를 읽는다', '설치 안 됨'],
                 ['Defender', 'Windows', 'PC 안에서 파일을 검사한다', '켜짐 · 서명 445일']]),
             p('virustotal.py는 syscheck 블록과 md5_after가 없으면 조회하지 않는다. 554는 조회 대상이고 513은 아니다. '
               '해시가 VirusTotal에 없으면 "알려지지 않음"일 뿐이다.'),
             box('field', '업무망에서 켜면 감시 폴더의 모든 파일 해시가 외부로 나간다. 감시 폴더와 정책을 먼저 정한다.')],
            [t('되돌리기'),
             ref('C09-11'),
             code('False\nFalse'),
             p('FIM은 지운 것을 553(수준 7)으로 알린다. rootcheck는 "없어졌다"는 경보를 내지 않는다.'),
             ref('C09-12'),
             code('2026-12-05 11:25:48 2026-12-06 20:07:23 Starting rootcheck scan.\n'
                  '2026-12-05 11:26:24 2026-12-06 20:07:28 Ending rootcheck scan.\n'
                  '2026-12-06 19:59:38 2026-12-06 19:59:38 Windows Malware: Ginwui Backdoor {PCI_DSS: 11'),
             p('마지막 검사는 20:07:28(UTC)에 끝났는데 Ginwui의 date_last는 19:59:38이다. 마지막 검사에서는 보이지 않았다.')],
            [t('경보 한눈에'),
             ref('Q09-03'),
             img(SCR + 'discover-ch9-alerts.png', '화면 9-5. 9장 실습의 경보 세 건.'),
             table(['시각(KST)', 'Wazuh', '수준', '내용'], [
                 ['04:59:37', '554', '5', 'book2_ch09.cmd 추가 · SHA-256'],
                 ['04:59:38', '513', '9', 'zsyhide.dll · Ginwui Backdoor 이름'],
                 ['05:07:22', '553', '7', 'book2_ch09.cmd 삭제']]),
             p('Defender 검사와 Sysmon 11은 경보가 아니었다. 판정 근거는 Windows에서 찾았다.')],
            [t('9장 정리'),
             table(['점검 항목', '직접 기록'], [
                 ['513 · 554의 시각과 근거를 적음', ''],
                 ['두 파일의 크기 · SHA-256 · 서명 · Defender 결과를 표로 적음', ''],
                 ['zsyhide.dll · book2_ch09.cmd 없음', ''],
                 ['WazuhSvc · Sysmon64 · WinDefend Running', ''],
                 ['pm_event의 date_last와 마지막 검사 시각 비교', '']]),
             ul('rootcheck는 목록의 이름 · 키만 본다. 내용은 보지 않는다.',
                '경보 수준은 판정 결과가 아니다.',
                'FIM 554의 SHA-256을 Get-FileHash와 맞춘다.',
                '판정은 크기 · 해시 · 서명 · Defender · 만든 프로세스를 모아 내린다.',
                'rootcheck는 해결 경보가 없다. date_last를 본다.')],
        ],
        'missions': [
            {'id': 'win-verdict-external', 'title': '외부 검사 비교', 'pages': [1],
             'instruction': 'VirusTotal 연동을 켰을 때 513과 554 중 어느 경보가 조회되는지, 무엇이 외부로 나가는지 쓰세요. '
                            '업무망에서 켜기 전에 정할 것을 두 가지 쓰세요.',
             'response_field': 'interpretation', 'response_label': '외부 검사 판단'},
            {'id': 'win-verdict-restore', 'title': '되돌리기와 경보 확인', 'pages': [2, 3, 4],
             'instruction': 'C09-11 · C09-12의 출력, Q09-03의 세 건(시각 · 규칙 · 수준)을 적고 점검표를 채우세요.',
             'response_field': 'output', 'response_label': '되돌리기와 경보'},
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
                                           book2_chapter05, book2_chapter06, book2_chapter07, book2_chapter08)
            for les in mod.LESSONS) + 1)
