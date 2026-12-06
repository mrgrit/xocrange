"""2권 7장(REV02) 강의 페이지와 실습 안내.

강의 페이지는 원고를 줄여 옮긴 것이다. 명령·검색식은 ref('C07-nn')로 원고의 같은 블록을 가져온다.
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

SECTION = '7장 로그 삭제와 보호 기능의 대응'
FIG = 'assets/figures/rev02/chapter07/'
SCR = 'assets/screens/rev02/chapter07/'
RELEASE = 'xocrange-core-20261206-31f7b16'

LESSONS = [
    {
        'id': 'win-log-preserve',
        'title': '기준값과 EVTX 보존',
        'sections': ['7장', '7.1', '7.2'],
        'slides': [
            [t('7장에서 하는 일'),
             p('침입자는 일을 마치면 이벤트 로그를 비우고, 백신이 방해되면 끄거나 예외를 만든다. '
               '이 장은 로그를 실제로 지우고 EICAR 시험 파일로 Defender의 탐지와 조치를 만든다.'),
             ol('지우기 전에 EVTX 사본과 SHA-256을 남긴다.',
                'Application · Security 로그를 지우고 1102 · 104와 지운 프로세스를 찾는다.',
                'Defender 1116 · 1117 · 5007을 읽고 Wazuh 경보와 맞춘다.'),
             img(FIG + 'roadmap.png', '도식 7-1. 7장 학습 순서.'),
             table(['항목', '내용'], [
                 ['실행 위치', 'Windows 실습 PC의 관리자 PowerShell과 이벤트 뷰어, siem 컨테이너 셸, 독자 PC의 Discover'],
                 ['선행 조건', '6장 완료. Core가 ' + RELEASE + ' 이상'],
                 ['소요 시간', '약 40분']]),
             box('field', '실습 PC의 Application · Security 로그를 실제로 지운다. 되돌릴 수 없으므로 7.2의 보존을 먼저 한다. '
                          'EICAR는 백신 시험용 문자열이다. Defender는 끄지 않는다.')],
            [t('로그 크기와 수집 채널'),
             ref('C07-01'),
             table(['LogName', 'LogMode', '최대 크기', '기록 수(책)'], [
                 ['Security', 'Circular', '20MB', '3776'],
                 ['System', 'Circular', '20MB', '633'],
                 ['Application', 'Circular', '20MB', '367'],
                 ['Defender/Operational', 'Circular', '1MB', '340']]),
             ref('C07-02'),
             p('네 로그를 모두 에이전트가 읽는다. Defender 로그는 1MB라 하루 남짓만 담긴다. 오래된 기록은 Core에서 찾는다.')],
            [t('Defender 상태와 실습 폴더'),
             ref('C07-03'),
             p('실시간 보호와 변조 방지가 True인지 확인한다. $start는 이후 기록을 고를 때, $dir은 사본과 시험 파일을 둘 때 쓴다.')],
            [t('EVTX로 내보내고 해시 남기기'),
             ref('C07-04'),
             ref('C07-05'),
             code('D260495440ECC6F6729F08C3C8174CFF1C4573EF1DC6713473ACD228B8D03181 …\\Security.evtx\n'
                  'B4C98FEACFBDB3900D3ECDDC9A7586605F5F33BE5EA30D15F098E958CE926CE7 …\\Application.evtx'),
             p('해시 값과 계산 시각을 사건 노트에 적는다. 값은 PC마다 다르다.')],
            [t('사본 확인'),
             ref('C07-06'),
             code('3776\n\nMinimum : 1\nMaximum : 3776'),
             p('사본은 원본과 별개의 파일이다. 원본을 지워도 그대로이고, 이벤트 뷰어의 저장된 로그 열기로도 볼 수 있다.')],
        ],
        'missions': [
            {'id': 'win-log-baseline', 'title': '기준값 기록', 'pages': [2, 3],
             'instruction': 'C07-01의 네 로그 RecordCount · MaximumSizeInBytes와 C07-03의 Defender 두 값을 노트에 적으세요. '
                            'Defender 로그가 다른 로그보다 빨리 사라지는 이유를 한 줄로 쓰세요.',
             'response_field': 'output', 'response_label': '기준값'},
            {'id': 'win-log-evtx', 'title': 'EVTX 사본과 해시', 'pages': [4, 5],
             'instruction': 'C07-05의 SHA-256 두 개와 C07-06의 기록 수 · 최솟값 · 최댓값을 붙이세요. '
                            '로그를 지우기 전에 사본과 해시를 남기는 이유를 쓰세요.',
             'response_field': 'output', 'response_label': '사본과 해시'},
        ],
    },
    {
        'id': 'win-log-clear',
        'title': '로그 삭제와 남는 기록',
        'sections': ['7.3'],
        'slides': [
            [t('로그 지우기'),
             box('predict', 'Security를 지우면 0건이 될까? Application을 지운 기록은 어느 로그에 남을까?'),
             ref('C07-07'),
             ref('C07-08'),
             code('TimeCreated            Id RecordId\n12/7/2026 3:23:15 AM 1102     3777\n\n'
                  'RecordId    : 634\nMessage     : The Application log file was cleared.')],
            [t('1102와 104'),
             img(SCR + 'ev-1102.png', '화면 7-1. Security 1102 · 감사 로그 삭제.'),
             img(SCR + 'ev-104.png', '화면 7-2. System 104 · Application 로그 삭제.'),
             p('Security에는 1102 한 건이 새로 남고 기록 번호는 3777로 이어진다. 다른 로그를 지운 기록은 System 104이다.')],
            [t('누가 지웠는가'),
             ref('C07-09'),
             code('<SubjectUserName>Docker</SubjectUserName>\n<SubjectLogonId>0x38eb0</SubjectLogonId>\n<ClientProcessId>4476</ClientProcessId>'),
             ref('C07-10'),
             code('25137 6328 8688 "C:\\WINDOWS\\system32\\wevtutil.exe" cl Application\n'
                  '25138 4476 8688 "C:\\WINDOWS\\system32\\wevtutil.exe" cl Security'),
             img(FIG + 'clear.png', '도식 7-2. Security 로그를 지운 프로세스 찾기.')],
            [t('Discover에서 확인'),
             ref('Q07-01'),
             img(SCR + 'discover-63103-fields.png', '화면 7-4. 63103 · 1102 3777의 필드.'),
             p('63103 · 63104는 수준 5, Indicator Removal이다. message에 계정은 있지만 ClientProcessId는 없다.'),
             box('blind', '이벤트 뷰어 · Clear-EventLog · API로 지워도 1102 · 104가 남는다. '
                          'EventLog 서비스를 멈추는 방법은 1102를 남기지 않을 수 있다. 서비스 중지 기록과 기록 번호의 공백을 본다.')],
            [t('Core에 남은 기록'),
             ref('C07-11'),
             code('"eventID": "4672",\n"systemTime": "2026-12-06T18:13:09.2158575Z",\n"eventRecordID": "3776",'),
             img(FIG + 'remain.png', '도식 7-3. 지운 뒤 Security 기록이 남은 곳.'),
             p('에이전트가 이미 보낸 기록은 archives에 남는다. 책의 실행에서 Security 1502건(2144~3776번)이 있었다.')],
        ],
        'missions': [
            {'id': 'win-log-who', 'title': '지운 프로세스 찾기', 'pages': [1, 2, 3],
             'instruction': 'C07-08의 1102 · 104 기록 번호, C07-09의 SubjectUserName · ClientProcessId, C07-10의 cl Security 줄을 붙이세요. '
                            '세 기록을 무엇으로 이었는지 쓰세요.',
             'response_field': 'interpretation', 'response_label': '삭제 주체 판단'},
            {'id': 'win-log-central', 'title': '중앙 수집본 확인', 'pages': [4, 5],
             'instruction': 'Q07-01의 두 경보 시각과 C07-11의 세 줄을 붙이세요. '
                            'Windows 원본이 지워졌을 때 지우기 전 기록을 볼 수 있는 곳 두 가지를 쓰세요.',
             'response_field': 'output', 'response_label': '남은 기록'},
        ],
    },
    {
        'id': 'win-defender-response',
        'title': 'Defender 탐지 · 조치 · 설정 변경',
        'sections': ['7.4', '7.5', '7.6', '7.7', '7장 정리'],
        'slides': [
            [t('EICAR 파일 쓰기'),
             box('predict', 'EICAR 파일을 쓰면 Defender는 바로 지울까? 탐지와 조치 기록은 같은 시각일까?'),
             ref('C07-12'),
             p('문자열을 두 변수로 나눈 것은 교재와 명령 파일이 백신에 걸리지 않게 하려는 것이다. 8초 뒤에도 파일은 있었다.')],
            [t('1116 탐지와 1117 조치'),
             ref('C07-13'),
             code('== 1116 12/7/2026 3:23:19 AM\nAction Name  : Not Applicable\n\n== 1117 12/7/2026 3:23:40 AM\nAction Name  : Quarantine\n\nFalse'),
             img(FIG + 'defender.png', '도식 7-4. 탐지에서 격리까지(책의 실행, KST).')],
            [t('이벤트 뷰어와 탐지 내역'),
             img(SCR + 'ev-1117.png', '화면 7-6. Defender 1117 · 격리.'),
             ref('C07-14'),
             p('DetectionID로 1116과 1117을 잇는다. DidThreatExecute 값 하나로 실행 여부를 판단하지 않고 Sysmon 1을 본다.'),
             box('blind', '1116만 보고 "막았다"고 쓰지 않는다. 조치 결과는 1117의 Action Name과 Error Code로 본다. 1118 · 1119도 함께 찾는다.')],
            [t('Discover에서 확인'),
             ref('Q07-02'),
             img(SCR + 'discover-62124-fields.png', '화면 7-8. 62124 · 1117의 필드.'),
             table(['기록', 'Wazuh', '수준'], [
                 ['1116 탐지', '62123', '12'],
                 ['1117 조치', '62124', '3'],
                 ['1118 조치 실패', '62125', '8'],
                 ['1119 심각한 오류', '62126', '14']]),
             p('조치 경보는 수준 3이다. 62123을 보면 같은 detection ID의 62124를 바로 찾는다.')],
            [t('Defender 설정 변경 기록'),
             ref('C07-15'),
             code('Old value: …\\SpyNet\\LastMAPSFailureTimeString = 2026-12-06T18:23:40Z\nNew value: …\\SpyNet\\LastMAPSFailureTimeString = 2026-12-06T18:24:10Z'),
             ref('C07-16'),
             table(['Defender 기록', '뜻', 'Wazuh'], [
                 ['5000', '실시간 보호 켜짐', '62151(3)'],
                 ['5001', '실시간 보호 꺼짐', '62152(5)'],
                 ['5007', '설정 변경', '62154(5)']]),
             box('blind', '이 실습망의 5007은 대부분 MAPS 실패 시각 갱신이다. 62154의 개수가 아니라 Message의 레지스트리 경로를 본다.')],
            [t('경보 한눈에'),
             ref('Q07-03'),
             img(SCR + 'discover-ch7-alerts.png', '화면 7-9. 7장 실습의 경보 아홉 건(시간 범위 03:23~03:25).'),
             p('wevtutil 실행은 경보가 아니었다. 경보는 지운 결과(1102 · 104)와 Defender 기록에서 났다.')],
            [t('원상복구와 7장 정리'),
             ref('C07-17'),
             table(['점검 항목', '직접 기록'], [
                 ['사본의 SHA-256을 사건 노트에 적음', ''],
                 ['1102 · 104 기록 번호와 ClientProcessId를 적음', ''],
                 ['1116 · 1117 시각과 Detection ID를 적음', ''],
                 ['세 서비스 Running · Defender 두 값 True', ''],
                 ['실습 폴더 없음', '']]),
             ul('지우기 전에 EVTX 사본과 SHA-256을 남긴다.',
                'Security 삭제는 1102, 다른 로그 삭제는 System 104로 남는다.',
                '1102의 ClientProcessId와 Sysmon 1로 지운 프로세스를 찾는다.',
                '지운 것은 원본 하나다. Core archives에 기록이 남는다.',
                '1116은 탐지, 1117은 조치이다. 5007은 경로로 판단한다.')],
        ],
        'missions': [
            {'id': 'win-defender-action', 'title': '탐지와 조치 구분', 'pages': [1, 2, 3, 4],
             'instruction': 'C07-13의 두 기록 시각 · Action Name, C07-14의 DetectionID · RemediationTime, Q07-02의 두 경보 수준을 표로 맞추세요. '
                            '62123만 보고 보고서를 쓰면 무엇이 틀릴 수 있는지 쓰세요.',
             'response_field': 'interpretation', 'response_label': 'Defender 판단'},
            {'id': 'win-defender-restore', 'title': '설정 변경과 원상복구', 'pages': [5, 6, 7],
             'instruction': 'C07-15의 바뀐 레지스트리 이름, C07-16의 Count · ExclusionPath, Q07-03의 건수를 적고 원상복구 점검표를 채우세요.',
             'response_field': 'output', 'response_label': '설정 변경과 점검표'},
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
                                           book2_chapter05, book2_chapter06)
            for les in mod.LESSONS) + 1)
