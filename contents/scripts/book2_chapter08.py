"""2권 8장(REV02) 강의 페이지와 실습 안내.

강의 페이지는 원고를 줄여 옮긴 것이다. 명령·검색식은 ref('C08-nn')로 원고의 같은 블록을 가져온다.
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

SECTION = '8장 취약점과 보안 설정의 우선순위'
FIG = 'assets/figures/rev02/chapter08/'
SCR = 'assets/screens/rev02/chapter08/'
RELEASE = 'xocrange-core-20261206-b295564'

LESSONS = [
    {
        'id': 'win-vuln-baseline',
        'title': '업데이트 · 서명 · SCA 결과',
        'sections': ['8장', '8.1', '8.2'],
        'slides': [
            [t('8장에서 하는 일'),
             p('5~7장은 침입의 기록을 찾았다. 이 장은 PC의 약한 곳을 먼저 찾는다. '
               '업데이트와 Defender 서명을 보고, 보안 설정은 SCA(CIS 벤치마크)로 본다.'),
             ol('OS 빌드 · 업데이트 · 서명 날짜를 적는다.',
                'SCA 실패 항목 중 앞 장의 조사와 이어지는 것을 고른다.',
                '한 항목을 고쳐 4719 · 4688과 재검사로 확인하고 되돌린다.'),
             img(FIG + 'roadmap.png', '도식 8-1. 8장 학습 순서.'),
             table(['항목', '내용'], [
                 ['실행 위치', 'Windows 실습 PC의 관리자 PowerShell과 이벤트 뷰어, siem 컨테이너 셸, 독자 PC의 Wazuh 대시보드와 Discover'],
                 ['선행 조건', '7장 완료. Core가 ' + RELEASE + ' 이상'],
                 ['소요 시간', '약 40분']]),
             box('field', '감사 정책과 레지스트리 값 하나를 바꾸고 8.6에서 되돌린다. Defender는 켠 채로 둔다.')],
            [t('OS와 업데이트'),
             ref('C08-01'),
             code('OsBuildNumber    : 26300\n\nKB5129195 Security Update 9/13/2026\nKB5124007 Security Update 9/13/2026\n'
                  'KB5126052 Update          9/13/2026\nKB5121794 Update          9/13/2026'),
             p('업데이트 네 건이 모두 9월 13일이다. 인터넷이 없는 실습망이라 그 뒤로 받지 않았다. 업무용 PC라면 첫 번째 발견 사항이다.')],
            [t('Defender 서명'),
             ref('C08-02'),
             code('AntivirusSignatureVersion     : 1.437.1.0\nAntivirusSignatureLastUpdated : 9/17/2025 11:08:41 AM\nAntivirusSignatureAge         : 445'),
             p('실시간 보호가 켜져 있어도 서명이 445일 지나면 그 뒤에 나온 악성코드는 잡지 못할 수 있다.')],
            [t('Core의 취약점 탐지'),
             ref('C08-03'),
             code('23:  <vulnerability-detection><enabled>no</enabled></vulnerability-detection>'),
             p('취약점 탐지는 CVE 정보를 인터넷에서 받는다. Core는 실습망용이라 꺼서 배포한다.'),
             box('blind', '결과가 없다는 것이 취약점이 없다는 뜻은 아니다. 업무망에서는 CVE 정보를 받을 수 있는지부터 본다.')],
            [t('SCA 결과'),
             ref('C08-04'),
             img(SCR + 'sca-overview.png', '화면 8-1. office-win01의 SCA 결과.'),
             table(['값', '책의 실행'], [
                 ['Passed', '124'], ['Failed', '349'], ['Not applicable', '9'], ['Score', '26%']]),
             box('blind', 'SCA는 설정만 본다. 업데이트와 서명 날짜는 점수에 나타나지 않는다.')],
        ],
        'missions': [
            {'id': 'win-vuln-inventory', 'title': '업데이트와 서명 기록', 'pages': [2, 3, 4],
             'instruction': 'C08-01의 OS 빌드와 업데이트 목록, C08-02의 서명 날짜 · AntivirusSignatureAge, C08-03의 한 줄을 붙이세요. '
                            'Vulnerability Detection 화면이 비어 있는 이유를 한 줄로 쓰세요.',
             'response_field': 'output', 'response_label': '기준값'},
            {'id': 'win-sca-score', 'title': 'SCA 결과 읽기', 'pages': [5],
             'instruction': 'SCA의 Passed · Failed · Not applicable · Score를 적고, Score가 어떻게 계산되는지 쓰세요. '
                            'SCA 점수에 나타나지 않는 위험 하나를 8.1에서 찾아 쓰세요.',
             'response_field': 'interpretation', 'response_label': 'SCA 해석'},
        ],
    },
    {
        'id': 'win-sca-fix',
        'title': '실패 항목 고르고 고치기',
        'sections': ['8.3', '8.4'],
        'slides': [
            [t('프로세스 감사 항목'),
             img(SCR + 'sca-pc-failed.png', '화면 8-2. Process Creation 검색 · 두 항목 실패.'),
             ref('C08-05'),
             code('  Process Creation                        No Auditing\n\nCount : 0'),
             p('Security 로그에 프로세스 생성 기록이 없다. 5 · 6장의 프로세스 추적은 Sysmon 1에만 기대고 있었다.')],
            [t('LSASS와 로그 크기'),
             ref('C08-06'),
             p('26270은 실패이지만 RunAsPPL은 2(UEFI 잠금 없이 켬)이다. CIS는 1을 요구한다. 실패 글자만 보지 말고 실제 값을 본다.'),
             ref('C08-07'),
             p('Security 로그는 20480KB, 권장값은 196608KB 이상이다.'),
             table(['SCA', '항목', '결과', '관련 장'], [
                 ['26144 · 26222', '프로세스 감사 · 명령줄', 'failed', '5 · 6장'],
                 ['26460', 'Script Block Logging', 'passed', '5장'],
                 ['26270', 'LSASS 보호(UEFI 잠금)', 'failed', '6장'],
                 ['26376', 'Security 로그 크기', 'failed', '7장']])],
            [t('고치기와 4719'),
             box('predict', '프로세스 생성 감사를 켜면 무엇이 새로 남을까? SCA 결과는 언제 바뀔까?'),
             ref('C08-08'),
             ref('C08-09'),
             img(SCR + 'ev-4719.png', '화면 8-5. Security 4719 · 감사 정책 변경(Success Added).'),
             p('4719는 Wazuh 60112(수준 8)이다. 감사를 끄면 같은 4719에 Success removed가 남는다.')],
            [t('새 기록 4688'),
             ref('C08-10'),
             code('3811 0x2178 C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe "C:\\WINDOWS\\system32\\whoami.exe" /user'),
             img(SCR + 'ev-4688.png', '화면 8-6. Security 4688 3811 · 이벤트 속성의 Process Information.'),
             p('Creator Process ID 0x21f0은 8688, 이 창이다. Sysmon이 없어도 Security 로그로 프로세스를 따라갈 수 있다.')],
            [t('SCA 재검사'),
             ref('C08-11'),
             img(SCR + 'sca-after-pc.png', '화면 8-7. 재점검 뒤 · 두 항목 통과(126 · 347).'),
             p('두 항목이 Passed가 됐다. 점수는 26% 그대로이다. 점수가 아니라 무엇을 기록하게 됐는지가 중요하다.')],
            [t('고친 뒤의 비용'),
             ref('Q08-01'),
             img(SCR + 'discover-4688-volume.png', '화면 8-8. 4688 경보 96건 · 대부분 SCA 검사 중.'),
             ref('Q08-02'),
             p('SCA 검사는 auditpol · secedit · net user를 SYSTEM으로 실행한다. 4688이 한 분에 79건, 92205(수준 9) 등 경보가 30건 났다.'),
             box('blind', '부모가 wazuh-agent.exe이고 시각이 SCA 요약(19005)과 같으면 점검 도구의 동작이다. 규칙을 끄지 말고 부모와 시각으로 나눈다.'),
             img(FIG + 'fix.png', '도식 8-2. 고치고 확인하기.')],
        ],
        'missions': [
            {'id': 'win-sca-select', 'title': '실패 항목 확인', 'pages': [1, 2],
             'instruction': 'C08-05~C08-07의 출력을 붙이고, 26144 · 26270 · 26376이 각각 몇 장의 조사와 이어지는지 쓰세요. '
                            '26270이 실패인데도 보호가 켜져 있다고 볼 수 있는 근거를 쓰세요.',
             'response_field': 'interpretation', 'response_label': '실패 항목 판단'},
            {'id': 'win-sca-fixcheck', 'title': '고친 결과 확인', 'pages': [3, 4, 5, 6],
             'instruction': 'C08-09의 4719 기록 번호, C08-10의 4688 한 줄, 재검사 뒤 Passed · Failed, Q08-01의 건수를 적으세요. '
                            '감사를 켠 뒤 함께 고쳐야 할 항목을 쓰세요.',
             'response_field': 'output', 'response_label': '고친 결과'},
        ],
    },
    {
        'id': 'win-sca-priority',
        'title': '우선순위 · 되돌리기 · 경보',
        'sections': ['8.5', '8.6', '8.7', '8장 정리'],
        'slides': [
            [t('우선순위'),
             table(['항목', '지금 상태', '비용', '순위'], [
                 ['보안 업데이트', '9월 13일 이후 없음', '재부팅 · 호환성', '1'],
                 ['Defender 서명', '445일 지남', '업데이트 경로', '1'],
                 ['프로세스 감사', 'No Auditing', '기록 증가', '2'],
                 ['Security 로그 크기', '20MB', '디스크', '2'],
                 ['PowerShell Transcription', '꺼짐', '파일 관리', '3'],
                 ['LSASS UEFI 잠금', '켬(값 2)', '되돌리기 어려움', '3']]),
             p('업데이트와 서명은 SCA 점수에 없지만 가장 먼저이다. 프로세스 감사와 로그 크기는 함께 고친다.'),
             box('field', '업무망에서는 그룹 정책(GPO)으로 배포하고 변경 기록을 남긴다.')],
            [t('되돌리기'),
             ref('C08-12'),
             p('1분 뒤 26144 · 26222가 Failed로 돌아가고 124 · 349가 된다. SCA 경보는 19011(passed → failed, 수준 9)이다.'),
             p('SCA 경보는 결과가 바뀐 항목에서만 난다. 계속 실패인 항목은 검사마다 경보를 내지 않는다.')],
            [t('경보 한눈에'),
             ref('Q08-03'),
             img(SCR + 'discover-sca-change.png', '화면 8-10. 8장 실습의 설정 변경 경보 여섯 건.'),
             table(['시각(KST)', 'Wazuh', '수준', '내용'], [
                 ['04:11:45', '60112', '8', 'Success added'],
                 ['04:12:19 · 21', '19010', '3', 'failed → passed'],
                 ['04:17:17', '60112', '8', 'Success removed'],
                 ['04:17:45 · 47', '19011', '9', 'passed → failed']]),
             p('60112 Success removed와 19011이 함께 나오면 누군가 기록을 줄인 것이다.')],
            [t('8장 정리'),
             table(['점검 항목', '직접 기록'], [
                 ['OS 빌드 · 업데이트 · 서명 날짜를 적음', ''],
                 ['SCA Passed · Failed · Score를 적음', ''],
                 ['4719 · 4688 기록 번호를 적음', ''],
                 ['auditpol Process Creation No Auditing', ''],
                 ['26144 · 26222 Failed(124 · 349)', '']]),
             ul('취약점은 OS 빌드와 업데이트 목록으로 먼저 본다.',
                'SCA는 설정만 본다. 업데이트와 서명 날짜는 따로 본다.',
                '앞 장의 조사에 필요한 기록을 남기는 항목부터 고른다.',
                '고친 결과는 새 기록과 재검사로 확인한다.',
                'SCA 경보는 결과가 바뀐 항목에서만 난다.')],
        ],
        'missions': [
            {'id': 'win-sca-rank', 'title': '우선순위 정하기', 'pages': [1],
             'instruction': '8.5의 표에 없는 실패 항목 하나를 대시보드에서 골라 지금 상태 · 고치면 · 비용 · 순위를 같은 형식으로 쓰세요.',
             'response_field': 'interpretation', 'response_label': '우선순위 판단'},
            {'id': 'win-sca-restore', 'title': '되돌리기와 경보 확인', 'pages': [2, 3, 4],
             'instruction': 'C08-12의 출력, 되돌린 뒤 Passed · Failed, Q08-03의 여섯 건(시각 · 규칙 · 수준)을 적고 점검표를 채우세요.',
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
                                           book2_chapter05, book2_chapter06, book2_chapter07)
            for les in mod.LESSONS) + 1)
