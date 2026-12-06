"""2권 10장(REV02) 강의 페이지와 실습 안내.

강의 페이지는 원고를 줄여 옮긴 것이다. 명령·검색식은 ref('C10-nn')로 원고의 같은 블록을 가져온다.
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

SECTION = '10장 수집 장애와 자동 대응'
FIG = 'assets/figures/rev02/chapter10/'
SCR = 'assets/screens/rev02/chapter10/'
RELEASE = 'xocrange-core-20261206-e35bea5'

LESSONS = [
    {
        'id': 'win-agent-stop',
        'title': '연결 설정과 정상 중지',
        'sections': ['10장', '10.1', '10.2'],
        'slides': [
            [t('10장에서 하는 일'),
             p('지금까지는 경보가 온다는 것을 전제로 조사했다. 이 장은 에이전트가 멈추면 무엇이 사라지는지, '
               'Wazuh가 경보를 보고 직접 조치하는 자동 대응(Active Response)이 무엇을 바꾸는지 확인한다.'),
             ol('정상 중지(Stop-Service)에서 506 · 503과 멈춘 동안의 기록을 본다.',
                '비정상 종료(Stop-Process)에서 504까지의 시간을 잰다.',
                'SSH 무차별 대입으로 firewall-drop을 일으키고 대상 PC에서 확인한다.'),
             img(FIG + 'roadmap.png', '도식 10-1. 10장 학습 순서.'),
             table(['항목', '내용'], [
                 ['실행 위치', 'Windows 실습 PC의 관리자 PowerShell, Core VM 터미널, siem · office-pc01 컨테이너 셸, 공격 단말, Discover'],
                 ['선행 조건', '9장 완료. Core가 ' + RELEASE + ' 이상'],
                 ['소요 시간', '약 70분(10.3에서 약 30분을 기다린다)']]),
             box('field', '10.4에서 공격 단말의 주소가 3분 동안 office-pc01에서 차단된다. 그동안 2장의 SSH 터널도 끊긴다.')],
            [t('기준값'),
             ref('C10-01'),
             ref('C10-02'),
             code('21:  <command><name>firewall-drop</name>...<timeout_allowed>yes</timeout_allowed></command>\n'
                  '22:  <active-response><command>firewall-drop</command><location>local</location><rules_id>5712,5763</rules_id><timeout>180</timeout></active-response>'),
             p('끊김 판정 설정이 없다. 기본값을 쓴다. 5712 · 5763이 나면 경보를 낸 에이전트에서 firewall-drop을 실행하고 180초 뒤 되돌린다.')],
            [t('에이전트 쪽 설정'),
             ref('C10-03'),
             code('<notify_time>20</notify_time>\n<time-reconnect>60</time-reconnect>\n<auto_restart>yes</auto_restart>'),
             ref('C10-04'),
             p('서비스 복구 동작이 없다. 에이전트 프로세스가 죽으면 누가 다시 시작하기 전까지 멈춰 있다.')],
            [t('정상 중지와 멈춘 동안의 기록'),
             box('predict', '에이전트를 멈춘 동안 생긴 보안 기록은 다시 시작한 뒤 Wazuh에 들어올까?'),
             ref('C10-05'),
             ref('C10-06'),
             code('   Status:     Disconnected'),
             ref('C10-07'),
             code('RecordId TimeCreated\n    4046 12/7/2026 5:39:59 AM'),
             ref('C10-08')],
            [t('506 · 503과 빈칸'),
             ref('Q10-01'),
             img(SCR + 'discover-agent-stop.png', '화면 10-1. 506 · 503 에이전트 중지와 시작.'),
             ref('Q10-02'),
             img(SCR + 'discover-gap.png', '화면 10-2. 4046이 없다 · 4047부터 수집.'),
             p('4046은 Discover에도 archives.json에도 없다. 에이전트는 다시 시작한 뒤에 생긴 4047부터 읽었다.'),
             box('blind', '에이전트를 멈추고 감사 정책을 바꾼 뒤 다시 시작하면 Wazuh에는 506 · 503만 보인다. 그 사이는 Windows 원본 기록으로 메운다.'),
             ref('C10-09')],
        ],
        'missions': [
            {'id': 'win-outage-baseline', 'title': '연결 · 대응 설정 기록', 'pages': [2, 3],
             'instruction': 'C10-01~C10-04의 출력을 붙이세요. 프로세스가 죽었을 때 자동으로 다시 시작되는지, '
                            '어떤 경보가 나면 자동 차단이 실행되는지 쓰세요.',
             'response_field': 'output', 'response_label': '기준값'},
            {'id': 'win-outage-gap', 'title': '멈춘 동안의 기록 찾기', 'pages': [4, 5],
             'instruction': 'C10-07의 RecordId, Q10-01의 506 · 503 시각, Q10-02의 결과를 적으세요. '
                            '멈춘 동안 생긴 기록이 Wazuh에 있는지, 없다면 어디서 찾는지 쓰세요.',
             'response_field': 'interpretation', 'response_label': '수집 빈칸'},
        ],
    },
    {
        'id': 'win-agent-kill',
        'title': '비정상 종료와 504',
        'sections': ['10.3'],
        'slides': [
            [t('프로세스 강제 종료'),
             ref('C10-10'),
             code('WazuhSvc Stopped\n\n7034      637 12/7/2026 5:41:28 AM The Wazuh service terminated unexpectedly.  It has done this 1 time(s).'),
             ref('C10-11'),
             code('   Status:     Active\n   Last keep alive:     1796589683'),
             p('에이전트가 죽었는데도 Manager는 Active라고 한다. 책의 실행에서는 06:06까지 30초마다 확인한 결과가 모두 Active였다.')],
            [t('504 · 약 28분 뒤'),
             img(SCR + 'agents-disconnected.png', '화면 10-3. 에이전트 목록 · office-win01 Disconnected.'),
             ref('Q10-03'),
             img(SCR + 'discover-504.png', '화면 10-4. 504 · Wazuh agent disconnected.'),
             p('504는 06:09:59에 났다. 죽은 지 약 28분 30초이다. 수준 3이라 눈에 띄지 않는다.')],
            [t('정상 중지와 비정상 종료'),
             img(FIG + 'outage.png', '도식 10-2. 정상 중지와 비정상 종료.'),
             table(['항목', '정상 중지', '비정상 종료'], [
                 ['방법', 'Stop-Service', 'Stop-Process -Force'],
                 ['System 로그', '남지 않음(7036 없음)', '7034'],
                 ['Wazuh 경보', '506 · 2초 뒤', '504 · 약 28분 뒤'],
                 ['Manager 상태', '바로 Disconnected', '그동안 Active'],
                 ['멈춘 동안 기록', '수집 안 됨', '수집 안 됨']]),
             ref('C10-12')],
        ],
        'missions': [
            {'id': 'win-outage-kill', 'title': '504까지의 시간', 'pages': [1, 2, 3],
             'instruction': 'C10-10의 7034 한 줄, C10-11을 반복한 시각과 상태, Q10-03의 504 시각을 적으세요. '
                            '프로세스가 죽은 시각부터 504까지 몇 분인지 계산하고, 그 시간 동안 놓칠 수 있는 것을 쓰세요.',
             'response_field': 'output', 'response_label': '비정상 종료 기록'},
        ],
    },
    {
        'id': 'win-active-response',
        'title': '자동 대응과 그 위험',
        'sections': ['10.4', '10.5', '10.6', '10장 정리'],
        'slides': [
            [t('차단 전'),
             ref('C10-13'),
             ref('C10-14'),
             code('-P INPUT ACCEPT'),
             box('predict', '없는 계정으로 열 번 로그인하면 몇 번째에 차단될까? 차단되면 Hydra는 어떻게 보일까?'),
             ref('C10-15'),
             code('[STATUS] 6.00 tries/min, 6 tries in 00:01h, 4 to do in 00:01h, 1 active\nThe session file ./hydra.restore was written.')],
            [t('차단 확인'),
             ref('C10-16'),
             code('124'),
             ref('C10-17'),
             code('-P INPUT ACCEPT\n-A INPUT -s 10.20.30.202/32 -j DROP\n2026/12/06 20:42:02 add\n2026/12/06 20:42:02 check_keys\n2026/12/06 20:42:02 continue'),
             p('공격 단말의 주소 10.20.30.202가 막혔다. 시각은 UTC이며 05:42:02(KST)이다.')],
            [t('차단을 일으킨 경보'),
             ref('Q10-04'),
             img(SCR + 'discover-ssh-ar.png', '화면 10-5. 5710 × 9 · 5712 · 5758(office-pc01).'),
             p('5712는 같은 주소에서 2분 안에 5710이 8번일 때 난다(수준 10). 같은 초에 firewall-drop이 실행됐다.'),
             img(FIG + 'ar.png', '도식 10-3. 5712에서 차단까지.')],
            [t('풀림과 보이지 않는 차단'),
             ref('C10-18'),
             code('0'),
             p('180초 뒤 delete(20:45:03)가 실행되고 DROP 규칙이 지워졌다. add부터 181초이다.'),
             box('blind', 'office-pc01은 active-responses.log를 수집하지 않아 651 · 652 경보가 없다. 차단은 대상 PC의 iptables와 실행 기록으로 확인한다.')],
            [t('자동 대응의 위험'),
             table(['항목', '이 실습망', '점검'], [
                 ['white_list', '없음', '막으면 안 되는 주소를 넣는다'],
                 ['location', 'local', 'all · defined-agent와 비교한다'],
                 ['timeout', '180초', '반복되면 사람이 판단한다'],
                 ['출발지 주소', 'fw가 바꾸지 않음', 'NAT 뒤라면 누가 쓰는지 확인한다'],
                 ['기록', 'active-responses.log 수집 안 함', 'localfile을 추가하면 651 · 652']]),
             box('field', '자동 대응은 규칙 하나와 대상 하나부터 시작하고, 차단 기록을 수집해 경보로 남긴다.')],
            [t('되돌리기와 경보 한눈에'),
             ref('C10-19'),
             ref('C10-20'),
             ref('Q10-05'),
             img(SCR + 'discover-ch10-alerts.png', '화면 10-6. 10장 실습의 경보.'),
             table(['시각(KST)', 'Wazuh', '수준', '내용'], [
                 ['05:40:00', '506', '3', '정상 중지'],
                 ['05:40:22', '503', '3', '다시 시작(4046 수집 안 됨)'],
                 ['05:42:02', '5712', '10', 'SSH 무차별 대입 → firewall-drop'],
                 ['05:42:06', '5758', '8', '인증 횟수 초과'],
                 ['06:09:59', '504', '3', '끊김(약 28분 뒤)'],
                 ['07:52:42', '503', '3', '다시 시작(C10-12)']])],
            [t('10장 정리'),
             table(['점검 항목', '직접 기록'], [
                 ['506 · 503 · 504의 시각을 적음', ''],
                 ['4046이 Discover에 없음을 확인', ''],
                 ['firewall-drop add · delete 시각과 DROP 규칙을 적음', ''],
                 ['공격 단말에서 0(연결됨)', ''],
                 ['WazuhSvc · Sysmon64 · WinDefend Running, 감사 No Auditing', '']]),
             ul('정상 중지는 506이 바로 난다.',
                '비정상 종료는 504가 늦게 나고 그동안 Active로 보인다.',
                '멈춘 동안의 Windows 기록은 기록 번호의 빈칸으로 찾는다.',
                '차단은 경보가 아니다. 대상 PC에서 확인한다.',
                '자동 대응 전에 white_list · location · timeout · 출발지 주소를 점검한다.')],
        ],
        'missions': [
            {'id': 'win-ar-block', 'title': '차단 확인', 'pages': [1, 2, 3, 4],
             'instruction': 'C10-15의 [STATUS] 줄, C10-16 · C10-18의 결과, C10-17의 DROP 규칙과 add 시각, Q10-04의 5712 시각을 적으세요. '
                            '차단이 일어났다는 것을 Wazuh 경보만으로 알 수 없는 이유를 쓰세요.',
             'response_field': 'output', 'response_label': '자동 대응 기록'},
            {'id': 'win-ar-risk', 'title': '자동 대응 점검', 'pages': [5, 6, 7],
             'instruction': '10.5의 표에서 업무망에 바로 적용할 점검 두 가지를 고르고 이유를 쓰세요. '
                            'Q10-05의 경보 표와 점검표를 채우세요.',
             'response_field': 'interpretation', 'response_label': '자동 대응 판단'},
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
                                           book2_chapter09)
            for les in mod.LESSONS) + 1)
