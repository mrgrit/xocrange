"""2권 12장(REV02) 강의 페이지와 실습 안내.

강의 페이지는 원고를 줄여 옮긴 것이다. 검색식·Dev Tools 요청은 ref('Q12-nn'), ref('D12-nn')로 원고의 같은 블록을 가져온다.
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
import book2_chapter11

SECTION = '12장 장기 로그의 피벗과 집계'
FIG = 'assets/figures/rev02/chapter12/'
SCR = 'assets/screens/rev02/chapter12/'
RELEASE = 'xocrange-core-20261207-619ddfd'

LESSONS = [
    {
        'id': 'long-scope-ip',
        'title': '기간 고정과 한 주소 찾기',
        'sections': ['12장', '12.1', '12.2'],
        'slides': [
            [t('12장에서 하는 일'),
             p('실제 조사는 며칠 · 몇 주의 기록에서 시작한다. Core에 쌓인 열흘치 경보에서 공격 단말 한 대의 기록을 찾고(피벗), '
               'Dev Tools로 규칙과 시간별로 센다(집계).'),
             ol('조사 기간과 전체 건수(모집단)를 고정한다.',
                '한 주소를 네 필드로 찾고 Discover와 Dev Tools의 건수를 맞춘다.',
                '주소가 바뀌는 곳에서 계정 · 시각 · 이름으로 피벗한다.',
                'terms · cardinality · date_histogram을 읽는다.'),
             img(FIG + 'roadmap.png', '도식 12-1. 12장 학습 순서.'),
             table(['항목', '내용'], [
                 ['실행 위치', '독자 PC의 Discover와 Dev Tools 콘솔'],
                 ['선행 조건', '11장 완료. 1~11장 실습의 경보가 Core에 남아 있다. Core가 ' + RELEASE + ' 이상'],
                 ['소요 시간', '약 50분']]),
             box('field', '이 장은 읽기만 한다. Dev Tools 요청은 모두 GET이다. PUT · POST · DELETE는 보내지 않는다.')],
            [t('기간과 모집단'),
             p('기간은 2026-11-28 00:00 ~ 2026-12-07 22:00(KST)이다. Discover의 시간 선택에서 Absolute로 넣고 검색창은 비운다.'),
             img(SCR + 'discover-all.png', '화면 12-1. 열흘 기간의 전체 경보 2,684,294건.'),
             table(['날짜(KST)', '경보', '비고'], [
                 ['11-28 · 11-29', '20,756 · 39,807', 'Core 설치 직후'],
                 ['11-30 ~ 12-04', '0', 'Core 꺼짐(수집 없음)'],
                 ['12-05', '307,512', '2권 실습 준비'],
                 ['12-06 · 12-07', '1,156,659 · 1,159,560', '1~11장 실습']]),
             p('경보가 없는 날은 일이 없었던 날이 아니라 수집하지 않은 날이다. 건수의 99.9%는 xoc-manager의 센서 기록이다.')],
            [t('필드의 자료형'),
             ref('D12-01'),
             img(SCR + 'devtools-fieldcaps.png', '화면 12-2. _field_caps 응답.'),
             p('timestamp는 date, rule.level은 long, data.srcip는 keyword이다. 인덱스 이름의 날짜는 색인한 날이다. 기간은 timestamp로 정한다.')],
            [t('한 주소를 열흘치에서 찾기'),
             box('predict', '공격 단말(10.20.30.202)은 열흘치 경보에서 몇 건일까?'),
             ref('Q12-01'),
             img(SCR + 'discover-ip.png', '화면 12-3. 공격 단말 주소의 경보 152건.'),
             ref('D12-02'),
             img(SCR + 'devtools-count.png', '화면 12-4. _count 응답 152.'),
             p('2,684,294건 중 152건이다. Discover와 _count의 건수가 같으면 두 도구가 같은 문서를 보고 있다.')],
        ],
        'missions': [
            {'id': 'long-scope-count', 'title': '기간 · 모집단 · 한 주소', 'pages': [2, 3, 4],
             'instruction': '자기 실습망에서 기간을 정하고 전체 건수와 날짜별 건수를 적으세요. 경보가 0건인 날이 있으면 이유를 쓰세요. '
                            'Q12-01과 D12-02의 건수를 붙이고 두 값이 같은지 확인하세요.',
             'response_field': 'output', 'response_label': '기간과 건수'},
        ],
    },
    {
        'id': 'long-pivot',
        'title': '주소가 없는 기록으로 피벗',
        'sections': ['12.3'],
        'slides': [
            [t('office-pc01로 들어간 기록'),
             p('152건에는 Windows 기록이 없다. 2장에서 Windows가 본 주소는 터널 출구 office-pc01(10.20.70.21)이었다.'),
             ref('Q12-02'),
             img(SCR + 'discover-pc01.png', '화면 12-5. office-pc01의 공격 단말 기록 14건.'),
             code('Accepted password for student from 10.20.30.202 port 51290 ssh2'),
             p('12-06 17:14의 5715이다. 공격 단말이 student 계정으로 SSH 접속했다. 2장의 터널이다.')],
            [t('터널 출구 주소로 Windows 찾기'),
             ref('Q12-03'),
             img(SCR + 'discover-win.png', '화면 12-6. 터널 출구 주소의 Windows 기록 14건.'),
             p('17:15 ~ 17:47 사이 14건이다. 13건의 workstationName이 attacker이다.'),
             img(FIG + 'pivot.png', '도식 12-2. 공격 단말에서 Windows 기록까지의 피벗.'),
             table(['단계', '찾은 값', '다음에 쓴 값', '근거'], [
                 ['1', '10.20.30.202 152건', 'agent.name office-pc01', '같은 출발지'],
                 ['2', '5715 student 17:14', '10.20.70.21', '시각 · 계정'],
                 ['3', 'ipAddress 10.20.70.21 14건', 'workstationName attacker', '17:15부터'],
                 ['4', 'attacker 13건', '—', '2장 실습 기록']]),
             box('blind', '주소로 찾은 기록이 전부가 아니다. 터널 · 프록시 · NAT를 지나면 주소가 바뀐다. 바뀐 주소로 찾을 때는 시각과 계정이 앞 단계와 맞는지 확인한다.')],
        ],
        'missions': [
            {'id': 'long-pivot-chain', 'title': '피벗 표 만들기', 'pages': [1, 2],
             'instruction': 'Q12-02와 Q12-03의 건수, 5715의 시각과 계정을 적으세요. 공격 단말에서 Windows 기록까지 '
                            '단계 · 찾은 값 · 다음에 쓴 값 · 근거를 표로 채우세요.',
             'response_field': 'interpretation', 'response_label': '피벗 표'},
        ],
    },
    {
        'id': 'long-aggs',
        'title': 'Dev Tools로 세고 시간으로 나누기',
        'sections': ['12.4', '12.5', '12.6', '12장 정리'],
        'slides': [
            [t('terms와 cardinality'),
             img(FIG + 'aggs.png', '도식 12-3. 필터와 집계.'),
             ref('D12-03'),
             img(SCR + 'devtools-terms.png', '화면 12-7. terms · cardinality 응답.'),
             table(['응답 값', '값', '뜻'], [
                 ['buckets', '110001 53 · 110005 21 · …', '상위 10개 규칙'],
                 ['sum_other_doc_count', '10', '상위 10개에 들지 못한 문서 수'],
                 ['rule_count', '17', '규칙 종류의 수(근삿값)']]),
             p('나머지 7종 10건에 5712(수준 10)와 5715(로그인 성공)가 있다. 상위 10개만 보면 가장 중요한 두 규칙을 놓친다.')],
            [t('모집단 전체의 terms'),
             ref('D12-04'),
             img(SCR + 'devtools-all-terms.png', '화면 12-8. 기간 전체의 terms 응답.'),
             p('상위 다섯 규칙이 2,067,377건, sum_other_doc_count 616,917, doc_count_error_upper_bound 340이다. '
               '샤드별 상위 값을 합치기 때문에 최대 340건까지 적게 셌을 수 있다. 모두 수준 3의 Core 내부 동작이다.'),
             box('field', '"track_total_hits": true가 없으면 hits.total은 10000에서 멈추고 relation이 gte가 된다.')],
            [t('1시간 묶음'),
             ref('D12-05'),
             img(SCR + 'devtools-hours.png', '화면 12-9. 1시간 묶음 응답.'),
             table(['묶음(KST)', '건수', '실습'], [
                 ['12-06(일) 15시', '6', 'WAF 차단(실습 준비)'],
                 ['12-06(일) 17시', '10', '2장 터널'],
                 ['12-07(월) 05시', '60', '10장 무차별 대입'],
                 ['12-07(월) 21시', '76', '11장 요청 세 개']]),
             p('업무 외(주말, 평일 09시 이전 · 18시 이후)는 152/152이다. time_zone을 빼면 UTC로 묶여 요일이 바뀔 수 있다.')],
            [t('무차별 대입의 간격'),
             ref('D12-06'),
             img(SCR + 'devtools-brute.png', '화면 12-10. 5710 · 5712 문서 응답.'),
             p('05:41:48 ~ 05:42:06(KST), 18초 동안 10건, 간격은 0 · 2 · 4초이다. 간격은 반복의 실마리이지 도구나 의도의 증거가 아니다.')],
            [t('12장 정리'),
             table(['항목', '내용'], [
                 ['기간', '2026-11-28 00:00 ~ 12-07 22:00(KST), 11-30 ~ 12-04 수집 없음'],
                 ['모집단', '2,684,294건, 규칙 132종, 에이전트 3'],
                 ['결과', '152건, 규칙 17종, 수준 10 한 건(5712)'],
                 ['피벗', 'student(5715) → 10.20.70.21 → attacker 13건'],
                 ['누락', 'terms size 10의 나머지 10건, Core 꺼진 5일']]),
             ul('집계 전에 기간과 모집단을 고정한다.',
                '같은 조건을 Discover와 _count로 세어 맞춘다.',
                '주소가 바뀌는 곳에서는 계정 · 시각 · 이름으로 피벗한다.',
                'sum_other_doc_count와 doc_count_error_upper_bound를 함께 적는다.',
                '시간 집계는 time_zone을 정한다.')],
        ],
        'missions': [
            {'id': 'long-aggs-terms', 'title': '규칙 집계와 누락', 'pages': [1, 2],
             'instruction': 'D12-03의 buckets · sum_other_doc_count · rule_count를 적으세요. size를 20으로 바꿔 나머지 규칙을 모두 찾고, '
                            '상위 10개에 없던 규칙 중 조사에 중요한 것을 고르세요.',
             'response_field': 'output', 'response_label': '집계 결과'},
            {'id': 'long-aggs-time', 'title': '시간 분포와 기록 한 장', 'pages': [3, 4, 5],
             'instruction': 'D12-05의 묶음과 업무 외 비율, D12-06의 간격을 적으세요. 기간 · 모집단 · 조건 · 결과 · 피벗 · 시간 · 누락을 '
                            '한 장의 표로 정리하세요.',
             'response_field': 'interpretation', 'response_label': '조사 기록'},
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
                                           book2_chapter09, book2_chapter10, book2_chapter11)
            for les in mod.LESSONS) + 1)
