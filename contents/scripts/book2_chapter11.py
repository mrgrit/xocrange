"""2권 11장(REV02) 강의 페이지와 실습 안내.

강의 페이지는 원고를 줄여 옮긴 것이다. 명령·검색식은 ref('C11-nn')로 원고의 같은 블록을 가져온다.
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
import book2_chapter09
import book2_chapter10

SECTION = '11장 네트워크 경보와 일일 관제'
FIG = 'assets/figures/rev02/chapter11/'
SCR = 'assets/screens/rev02/chapter11/'
RELEASE = 'xocrange-core-20261206-54bb7b2'

LESSONS = [
    {
        'id': 'net-sensor-path',
        'title': '네트워크 센서와 요청 세 개',
        'sections': ['11장', '11.1', '11.2'],
        'slides': [
            [t('11장에서 하는 일'),
             p('공격은 PC에 닿기 전에 네트워크를 지난다. 그 길의 방화벽, IPS, 웹 방화벽(WAF), 웹 서버가 각자 기록을 남긴다. '
               '요청 하나가 남긴 기록을 Wazuh에서 이어 보고, 하루치 고위험 경보를 원인별로 나눈다.'),
             ol('센서의 위치와 Suricata 실행 방식을 확인한다.',
                '정상 · IPS 표식 · SQL 삽입 요청을 보낸다.',
                '한 주소를 센서마다 다른 필드로 찾는다.',
                'ATT&CK 태그와 하루치 수준 10 이상 경보를 읽는다.'),
             img(FIG + 'roadmap.png', '도식 11-1. 11장 학습 순서.'),
             table(['항목', '내용'], [
                 ['실행 위치', 'Core VM 터미널, ips 컨테이너 셸, 공격 단말, Discover, MITRE ATT&CK 화면'],
                 ['선행 조건', '10장 완료. Core가 ' + RELEASE + ' 이상'],
                 ['소요 시간', '약 50분']]),
             box('field', '요청 세 개는 실습망의 web 서버(10.20.32.80)로만 보낸다. 업무망이나 인터넷의 서버에 보내지 않는다.')],
            [t('센서의 위치'),
             table(['순서', '장비', '하는 일', 'Wazuh에 오는 기록'], [
                 ['1', 'fw(방화벽)', '연결 허용 · 차단', '110001'],
                 ['2', 'ips(Suricata)', '규칙과 맞는 패킷을 경보하거나 버린다', '110020 · 86601'],
                 ['3', 'web(ModSecurity)', '웹 요청 검사, 경고 또는 403', '110003 · 110020, 119670~119672'],
                 ['4', 'web(Apache)', '요청 처리, 접근 · 오류 로그', '110007 · 110008, 31100번대']]),
             img(FIG + 'sensors.png', '도식 11-2. 공격 단말에서 web 서버까지의 센서.'),
             p('Core는 센서 기록을 xOC 이벤트(110000번대, xoc-c1)와 원본 로그(xoc-native, Wazuh 기본 규칙) 두 가지로 보낸다. 요청 하나에 경보가 여러 건 붙는다.')],
            [t('Suricata는 인라인이다'),
             ref('C11-01'),
             ref('C11-02'),
             code('This is Suricata version 8.0.3 RELEASE\n1 suricata -c /run/xoc-suricata.yaml -q 0 --runmode workers'),
             p('-q 0은 방화벽이 넘긴 큐의 패킷을 받아 판정한다(IPS). 버린 패킷은 web 서버에 가지 않는다.'),
             ref('C11-03'),
             p('규칙은 X-Xoc-Probe: ips-block 머리글을 버리는 표식 규칙 하나이다. 일반 공격 규칙은 없다.'),
             ref('C11-04'),
             code('10')],
            [t('요청 세 개'),
             box('predict', '정상 · IPS 표식 · SQL 삽입 요청을 보낸다. web 서버의 접근 로그에는 몇 번 남을까?'),
             ref('C11-05'),
             code('200 0.002280'),
             ref('C11-06'),
             code('000 5.003122'),
             ref('C11-07'),
             code('403 0.001816'),
             p('000은 응답을 받지 못했다는 뜻이고, 403은 web 서버가 받고 거절했다는 뜻이다.')],
        ],
        'missions': [
            {'id': 'net-sensor-baseline', 'title': '센서와 요청 기록', 'pages': [2, 3, 4],
             'instruction': 'C11-02~C11-04의 출력과 C11-05~C11-07의 결과(상태 코드 · 시간)를 붙이세요. '
                            '두 번째 요청이 000인 이유와 세 번째 요청이 403인 이유를 장비 이름으로 쓰세요.',
             'response_field': 'output', 'response_label': '요청 결과'},
        ],
    },
    {
        'id': 'net-sensor-trace',
        'title': '한 주소를 센서마다 찾기',
        'sections': ['11.3'],
        'slides': [
            [t('IPS의 기록'),
             ref('C11-08'),
             code('2'),
             ref('C11-09'),
             code('"timestamp":"2026-12-07T12:18:46.017624+0000\n"src_ip":"10.20.30.202\n"dest_port":8080\n"action":"blocked\n"signature":"xOC inline verification marker'),
             p('eve.json은 경보만 남긴다. 정상 요청과 SQL 삽입은 규칙과 맞지 않아 줄이 없다.')],
            [t('네 필드로 찾기'),
             table(['기록', '출발지 필드'], [
                 ['xOC 이벤트(110000번대)', 'data.network.source.ip'],
                 ['Suricata 원본(86601)', 'data.src_ip'],
                 ['Apache 원본 로그(31164 · 30411)', 'data.srcip'],
                 ['ModSecurity JSON 감사(1196xx)', 'data.transaction.remote_address']]),
             ref('Q11-01'),
             img(SCR + 'discover-ip-all.png', '화면 11-1. 공격 단말 주소의 경보 26건.'),
             p('21:18:39에 7건, 21:18:50에 4건, 21:19:06에 15건이다. Wazuh 시각은 요청보다 3~5초 늦다.')],
            [t('요청이 멈춘 곳'),
             table(['요청(KST)', '응답', 'IPS', 'WAF', 'Apache'], [
                 ['1 정상 21:18:34', '200', '기록 없음', '119671 경고(920350)', '110007 200'],
                 ['2 IPS 표식 21:18:46', '000', '110020 · 86601 blocked', '기록 없음', '기록 없음'],
                 ['3 SQL 삽입 21:19:03', '403', '기록 없음', '119672 · 110020 차단(942100)', '110007 403 · 31164 · 30411']]),
             ref('Q11-02'),
             img(SCR + 'discover-block.png', '화면 11-2. 차단 · 공격 판정 경보 7건.'),
             img(FIG + 'trace.png', '도식 11-3. 요청 세 개가 멈춘 곳.'),
             box('blind', 'IPS가 막은 요청은 web 서버의 어느 로그에도 없다. IPS 규칙에 없는 공격은 IPS 기록에 없다. 한쪽 기록이 비어 있다고 일이 없었던 것은 아니다.')],
        ],
        'missions': [
            {'id': 'net-sensor-fields', 'title': '센서별 기록 대조', 'pages': [1, 2, 3],
             'instruction': 'C11-09의 출력, Q11-01과 Q11-02의 건수를 적으세요. 세 요청 각각에 대해 IPS · WAF · Apache 기록이 있는지 표로 채우고, '
                            '두 번째 요청이 web 서버 로그에 없는 이유를 쓰세요.',
             'response_field': 'interpretation', 'response_label': '센서 대조'},
        ],
    },
    {
        'id': 'net-daily-review',
        'title': 'ATT&CK 태그와 일일 고위험 경보',
        'sections': ['11.4', '11.5', '11.6', '11장 정리'],
        'slides': [
            [t('ATT&CK 태그 읽기'),
             ref('Q11-03'),
             img(SCR + 'discover-mitre.png', '화면 11-3. 31164 · 30411의 ATT&CK 태그.'),
             table(['경보', '기법', '이 요청과 맞는가'], [
                 ['31164 SQL injection attempt.', 'T1190', '맞다. 공개된 웹을 노린 시도'],
                 ['', 'T1055 Process Injection', '아니다. 프로세스 주입의 증거가 없다'],
                 ['30411 ModSecurity: Rejected a query', 'T1083', '아니다. 파일 탐색이 아니다']]),
             p('태그는 규칙 작성자의 분류이다. 보고서에는 증거로 확인한 기법만 적는다.')],
            [t('하루의 분포'),
             img(SCR + 'mitre-overview.png', '화면 11-4. MITRE ATT&CK 대시보드 · 하루.'),
             p('태그가 붙은 경보는 하루 670건이다. Discovery 215, Execution 212, Command and Control 168 순이다. '
               '대부분 앞 장 실습의 PowerShell 경보와 Core 내부 점검이 만든 30411(99건)이다. 전술 순위가 공격의 진행을 뜻하지 않는다.')],
            [t('수준 10 이상 474건'),
             box('field', 'rule.level >= 10 같은 범위 검색은 Core의 Dashboard 앞 WAF가 막는다(1권 3.8). 수준 값을 or로 나열한다.'),
             ref('Q11-04'),
             img(SCR + 'discover-high-day.png', '화면 11-5. 수준 10 이상 474건.'),
             p('474건 중 420건이 80710(promiscuous mode)이다. 장치 이름은 qemu · veth, 52건씩 묶여 났다. Core가 실습망을 점검한 시각과 같다.'),
             ref('Q11-05'),
             img(SCR + 'discover-high-day2.png', '화면 11-6. 80710을 뺀 54건.')],
            [t('원인별로 나누기'),
             table(['규칙', '건수', '확인한 내용', '분류'], [
                 ['80710', '420', 'qemu · veth 장치, 52건씩 묶음', 'Core 환경'],
                 ['92058', '21', '매시 30분 svchost.exe → sdbinst.exe', 'Windows 계획 동작'],
                 ['31151 · 31163', '8 · 5', '172.18.0.1의 400, 독자 PC의 503', '운영 트래픽'],
                 ['92213 외 6개', '20', '앞 장 실습 시각의 PowerShell · Defender · 그룹 변경', '실습 기록'],
                 ['5712 · 2502', '1 · 1', '10장 무차별 대입', '실습 기록']]),
             table(['분류', '담당', '기한', '다음 조치'], [
                 ['Core 환경', '실습망 관리자', '이번 주', '예외 조건을 12장에서 정한다'],
                 ['Windows 계획 동작', 'Windows 담당', '이번 주', '계획 작업 이름 확인 후 예외 여부'],
                 ['운영 트래픽', '관제 담당', '오늘', 'Core 상태와 맞춰 보고 닫는다'],
                 ['실습 기록', '관제 담당', '오늘', '실습 노트와 맞춰 닫는다']]),
             img(FIG + 'daily.png', '도식 11-4. 하루치 고위험 경보를 나누는 순서.'),
             box('blind', '수준 10 이상만 보면 IPS · WAF가 막은 시도(수준 7 이하)는 하나도 없다. 차단 경보를 출발지별로 세는 일도 넣는다.')],
            [t('11장 정리'),
             table(['시각(KST)', 'Wazuh', '수준', '내용'], [
                 ['21:18:39', '119671', '5', '요청 1 · WAF 경고(통과)'],
                 ['21:18:50', '110020 · 86601', '7 · 3', '요청 2 · Suricata drop'],
                 ['21:19:06', '110020 × 2 · 119672', '7', '요청 3 · WAF 차단'],
                 ['21:19:06', '31164 · 30411', '6 · 7', '요청 3 · SQL 삽입 판정']]),
             ul('요청은 fw → IPS → WAF → 웹 서버 순서로 지나며 장비마다 따로 기록된다.',
                'IPS가 버린 요청은 웹 서버에 기록이 없다.',
                '같은 출발지라도 센서마다 필드 이름이 다르다.',
                'ATT&CK 태그는 분류이지 증거가 아니다.',
                '하루치 고위험 경보는 규칙 · 시각으로 묶어 원인 · 담당 · 다음 조치를 붙인다.')],
        ],
        'missions': [
            {'id': 'net-mitre-check', 'title': 'ATT&CK 태그 검증', 'pages': [1, 2],
             'instruction': 'Q11-03의 두 경보에 붙은 기법을 적고, 각 기법이 세 번째 요청의 증거와 맞는지 판단해 쓰세요. '
                            'MITRE ATT&CK 대시보드의 상위 전술 셋과 그 숫자를 만든 규칙을 적으세요.',
             'response_field': 'interpretation', 'response_label': '태그 판단'},
            {'id': 'net-daily-triage', 'title': '일일 고위험 경보 분류', 'pages': [3, 4, 5],
             'instruction': 'Q11-04 · Q11-05의 건수와 상위 rule.id를 적으세요. 자기 실습망의 하루치 경보를 원인별로 나누고 '
                            '각 분류에 담당 · 기한 · 다음 조치를 붙이세요.',
             'response_field': 'output', 'response_label': '일일 관제 기록'},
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
                                           book2_chapter09, book2_chapter10)
            for les in mod.LESSONS) + 1)
