"""2권 부록(REV02) 강의 페이지와 실습 안내.

강의 페이지는 원고 부록을 줄여 옮긴 것이다. Dev Tools 요청은 ref('DA-nn')로 원고의 같은 블록을 가져온다.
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
import book2_chapter09
import book2_chapter10
import book2_chapter11
import book2_chapter12
import book2_chapter13

SECTION = '부록 필드 · 검색 · 점검표'
FIG = 'assets/figures/rev02/appendix/'
SCR = 'assets/screens/rev02/appendix/'

LESSONS = [
    {
        'id': 'appendix-fields',
        'title': '실행 위치 · 이벤트 · 주소 필드',
        'sections': ['부록', 'A', 'B', 'C'],
        'slides': [
            [t('부록에서 하는 일'),
             p('1~13장에서 쓴 필드 · 검색 · 경로 · 점검 항목을 한곳에 모은다. 장을 다시 볼 때 어느 입력을 보면 되는지 찾는 데 쓴다.'),
             table(['장', '조사 대상', '주요 규칙'], [
                 ['1 ~ 3', 'Windows 수집 · 로그온 실패 · 계정', '62154 · 60122 · 60204 · 60115 · 60110'],
                 ['4 ~ 6', '지속화 · PowerShell · LSASS · 외부 통신', '61138 · 60228 · 92057 · 91837 · 119671'],
                 ['7 ~ 9', '로그 삭제 · Defender · SCA · 파일 판정', '63103 · 62123 · 19007 · 513 · 554'],
                 ['10 ~ 11', '수집 장애 · 자동 대응 · 네트워크', '506 · 504 · 503 · 5712 · 110020 · 86601'],
                 ['12 ~ 13', '장기 로그 · 위험도', '5715 · 31115 · 92058']]),
             box('field', '부록의 Dev Tools 요청 두 개는 GET이다. 읽기만 한다.')],
            [t('실행 위치와 주소'),
             table(['주소', '대상'], [
                 ['192.168.0.37', 'Core VM(Dashboard · Core 콘솔)'],
                 ['10.20.30.202', '공격 단말'],
                 ['10.20.30.21', 'Core 콘솔의 웹 터미널'],
                 ['10.20.30.1:2222', 'office-pc01 SSH 입구(10.20.70.21:22로 전달)'],
                 ['10.20.70.21', 'office-pc01(SSH 터널 출구)'],
                 ['10.20.70.10', 'office-win01(게스트 내부 172.30.70.2)'],
                 ['10.20.32.80:8080', 'web 서버'],
                 ['10.20.30.10 · 10.20.30.20 · 192.0.2.10 · 172.18.0.1', 'Core 점검 · 내부 주소']]),
             p('같은 공격 단말이 기록마다 다른 주소로 남는다. office-pc01의 auth.log에는 10.20.30.202, office-win01의 RDP에는 터널 출구 10.20.70.21이다.')],
            [t('office-win01의 채널과 이벤트'),
             ref('DA-01'),
             img(SCR + 'devtools-event-ids.png', '화면 A-1. 열흘간 office-win01의 채널과 이벤트 번호.'),
             table(['채널', '건수', '많은 이벤트'], [
                 ['Sysmon/Operational', '975', '1 · 11 · 13 · 10'],
                 ['Security', '255', '4688 · 4625 · 4624 · 4719'],
                 ['PowerShell/Operational', '206', '4104'],
                 ['Windows Defender/Operational', '195', '2001 · 5007 · 1151'],
                 ['Application · System', '167 · 42', '16384 · 7040']])],
            [t('이벤트 찾아보기'),
             table(['채널 · 번호', 'Wazuh(수준)', '장'], [
                 ['Security 4625 · 4740', '60122(5) · 60204(10) · 60115(9)', '2'],
                 ['Security 4624', '60106(3) · 92657(6) · 92653(3)', '2 · 3'],
                 ['Security 4720 · 4732 · 4738', '60109(8) · 60154(12) · 60110(8)', '3'],
                 ['Security 4648 · 4697', '— (archives에만)', '3 · 4'],
                 ['System 7045 · Security 4698', '61138(5) · 60228(4)', '4'],
                 ['Sysmon 1 · PowerShell 4104', '92057(12) · 91837(4) · 91809(10)', '5'],
                 ['Sysmon 3 · 22', '—', '6'],
                 ['Security 1102 · System 104', '63103(5) · 63104(5)', '7'],
                 ['Defender 1116 · 1117 · 5007', '62123(12) · 62124(3) · 62154(5)', '7']]),
             box('blind', 'rule.id로 찾으면 경보가 된 기록만 나온다. 원본은 data.win.system.eventID로 찾는다.')],
            [t('주소 필드'),
             ref('DA-02'),
             img(SCR + 'devtools-address-fields.png', '화면 A-2. 주소 필드별 문서 수.'),
             table(['필드', '문서', '기록'], [
                 ['data.network.source.ip', '721,850', 'Core 네트워크 센서'],
                 ['data.transaction.remote_address', '154,819', 'ModSecurity'],
                 ['agent.ip', '2,450', '에이전트 자신의 주소(출발지 아님)'],
                 ['data.srcip', '996', '웹 · SSH · WAF'],
                 ['data.src_ip', '77', 'Suricata'],
                 ['data.win.eventdata.ipAddress', '17', 'Windows 로그온'],
                 ['data.parameters.alert.data.srcip', '0', '자동 대응(수집 안 함, 10장)']])],
        ],
        'missions': [
            {'id': 'appendix-events', 'title': '채널과 이벤트 번호', 'pages': [3, 4],
             'instruction': 'DA-01을 실행해 office-win01의 채널별 건수와 많은 이벤트 번호를 적으세요. 이벤트 찾아보기 표에서 '
                            '자신이 실습한 장의 이벤트가 몇 건 있는지 확인하고, 경보가 없는 이벤트는 어디서 찾는지 쓰세요.',
             'response_field': 'output', 'response_label': '채널 · 이벤트 표'},
            {'id': 'appendix-address', 'title': '주소 필드', 'pages': [2, 5],
             'instruction': 'DA-02를 실행해 주소 필드별 문서 수를 적으세요. 공격 단말 주소를 찾을 때 함께 검색할 필드와 '
                            'agent.ip를 출발지로 쓰면 안 되는 이유를 쓰세요.',
             'response_field': 'interpretation', 'response_label': '주소 필드 정리'},
        ],
    },
    {
        'id': 'appendix-check',
        'title': '검색 · 수집 장애 · 기록 양식',
        'sections': ['D', 'E', 'F', 'G', 'H', 'I'],
        'slides': [
            [t('DQL과 Dev Tools'),
             table(['표현', '뜻'], [
                 ['필드:(A or B)', '필드가 A 또는 B'],
                 ['필드:*', '필드에 값이 있는 문서'],
                 ['rule.level:(10 or 11 or 12)', '수준을 값으로 나열(범위 비교식은 Core WAF가 막는다)']]),
             table(['Dev Tools 부품', '하는 일', '장'], [
                 ['_count · _field_caps', '문서 수 · 자료형', '12'],
                 ['terms · sum_other_doc_count', '값별 건수 · 목록 밖 건수', '12 · 13'],
                 ['filters · exists', '이름 붙인 조건별 건수', '부록'],
                 ['date_histogram · time_zone', '시간 묶음', '12 · 13'],
                 ['sum · script · bucket_sort', '계산 지표와 상위 정렬', '13']]),
             box('blind', 'date_histogram에 time_zone을 넣지 않으면 시간 묶음이 UTC 기준이 된다.')],
            [t('로그 · 설정 위치'),
             table(['위치', '경로'], [
                 ['siem 컨테이너', '/var/ossec/etc/ossec.conf · /var/ossec/logs/archives/'],
                 ['siem 컨테이너', '/var/ossec/ruleset/rules/ · /var/ossec/etc/xoc-rules/'],
                 ['ips 컨테이너', '/var/log/suricata/eve.json'],
                 ['office-pc01 컨테이너', '/var/ossec/logs/active-responses.log'],
                 ['Windows 실습 PC', 'C:\\Program Files (x86)\\ossec-agent\\ossec.conf · ossec.log']]),
             p('Core의 설정은 xoc update로만 바꾼다. 컨테이너 안의 파일은 읽기만 한다.')],
            [t('수집 장애 점검표'),
             img(FIG + 'check-path.png', '도식 A-1. 기록이 사라진 곳을 앞에서부터 찾는다.'),
             table(['지점', '이 책의 예'], [
                 ['원본', '6장 Sysmon 22 없음(DNS 캐시)'],
                 ['에이전트', '10장 506 · 504 사이 4046 없음'],
                 ['Manager', '3장 4648 · 6장 Sysmon 3은 archives에만'],
                 ['인덱서', '12장 11-30 ~ 12-04 수집 없음'],
                 ['화면', '13장 31115의 두 시각']])],
            [t('조사 기록과 원상복구'),
             table(['항목', '적을 값'], [
                 ['범위', '시작 · 끝 · 시간대, 데이터 보기, 대상'],
                 ['원본 · 경보 식별', '채널 · eventID · eventRecordID / rule.id · _index · _id'],
                 ['연결 근거', '직접 · 연결 · 후보 · 미귀속과 근거'],
                 ['미확인 · 종결', '수집 공백 · 재조회 · 원상복구']]),
             p('원상복구는 이번에 만든 대상에만 한다. 이벤트 로그는 조사 근거이므로 지우지 않는다. 각 장 끝에서 WazuhSvc · Sysmon64 Running, '
               'Defender 실시간 보호 · 변조 방지 True, 감사 정책이 기준값과 같은지 확인한다.'),
             box('field', '양식은 examples/rev02/appendix/investigation-template.md에 있다.')],
        ],
        'missions': [
            {'id': 'appendix-gap', 'title': '수집 장애 찾기', 'pages': [3],
             'instruction': '앞 장에서 Discover에 없던 기록 하나를 골라 원본 · 에이전트 · Manager · 인덱서 · 화면 순서로 확인한 결과를 적으세요. '
                            '기록이 처음 사라진 지점과 근거를 쓰세요.',
             'response_field': 'interpretation', 'response_label': '점검 결과'},
            {'id': 'appendix-record', 'title': '조사 기록 한 장', 'pages': [4],
             'instruction': '1~13장의 사건 하나를 골라 조사 기록 양식을 채우세요. 연결 근거 등급과 원상복구 확인을 포함하세요.',
             'response_field': 'output', 'response_label': '조사 기록'},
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
                                           book2_chapter05, book2_chapter06, book2_chapter07, book2_chapter08,
                                           book2_chapter09, book2_chapter10, book2_chapter11, book2_chapter12,
                                           book2_chapter13)
            for les in mod.LESSONS) + 1)
