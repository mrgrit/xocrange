"""2권 4장(REV02) 강의 페이지와 실습 안내.

강의 페이지는 원고를 줄여 옮긴 것이다. 명령·검색식은 ref('C04-nn')로 원고의 같은 블록을 가져온다.
그림은 원고 저장소 기준 경로로 적는다. 해설(explanation)은 원고의 절을 그대로 쓴다.
실습 안내의 쪽은 차시 안의 페이지 순서(1부터)로 적고, 아래 _number()가 강좌 전체 쪽 번호로 바꾼다.
"""
from book2_chapter01 import t, p, ul, ol, table, img, code, box, ref
import book2_chapter01
import book2_chapter02
import book2_chapter03

SECTION = '4장 서비스와 작업을 이용한 지속화'
FIG = 'assets/figures/rev02/chapter04/'
SCR = 'assets/screens/rev02/chapter04/'
RELEASE = 'xocrange-core-20261206-36d6347'

LESSONS = [
    {
        'id': 'win-persist-service',
        'title': '서비스 등록과 7045 · 4697',
        'sections': ['4장', '4.1', '4.2'],
        'slides': [
            [t('4장에서 하는 일'),
             p('침입자는 PC가 다시 켜지거나 사용자가 다시 로그온해도 자기 프로그램이 실행되기를 바란다. 이것을 지속화라고 한다. '
               'Windows에서 흔한 자리는 서비스, 예약 작업, 레지스트리 Run 값이다.'),
             ol('세 자리에 실습용 항목을 하나씩 등록한다.',
                '등록 기록, 실행 기록, 현재 상태를 나눠서 본다.',
                '등록한 항목과 감사 정책을 원래대로 되돌린다.'),
             img(FIG + 'roadmap.png', '도식 4-1. 4장 학습 순서.'),
             table(['항목', '내용'], [
                 ['실행 위치', 'Windows 실습 PC의 관리자 PowerShell과 이벤트 뷰어, siem 컨테이너 셸, 독자 PC의 Discover'],
                 ['선행 조건', '3장 완료. Core가 ' + RELEASE + ' 이상'],
                 ['소요 시간', '약 50분']]),
             box('field', '이 장의 서비스와 Run 값은 없는 파일을 가리킨다. 서비스를 시작하거나 그 파일을 만들지 않는다.')],
            [t('기준값과 감사 정책'),
             ref('C04-01'),
             ref('C04-02'),
             table(['감사 하위 범주', '남기는 이벤트', '이 PC의 기본값'], [
                 ['Security System Extension', '4697 서비스 설치', '감사 안 함'],
                 ['Other Object Access Events', '4698 작업 생성 · 4699 작업 삭제', '감사 안 함'],
                 ['(감사 정책과 무관)', 'System 7045 서비스 설치', '항상 남음']])],
            [t('이름 확인과 감사 켜기'),
             ref('C04-03'),
             p('이미 같은 이름이 있으면 지우지 않는다. 그 내용을 사건 노트에 적고 다른 이름으로 진행한다.'),
             ref('C04-04'),
             p('감사 정책을 바꿨으므로 4719 두 건과 경보 60112(수준 8) 두 건이 남는다. 이 장 실습이 남긴 기록이다.')],
            [t('서비스 등록'),
             box('predict', 'LocalSystem으로 등록한 서비스이다. 등록만 하고 시작하지 않으면 SYSTEM 권한으로 실행된 것일까?'),
             ref('C04-05'),
             ref('C04-06'),
             code('START_TYPE         : 3   DEMAND_START\nBINARY_PATH_NAME   : C:\\Windows\\Temp\\book2_ch04_missing.exe\n'
                  'SERVICE_START_NAME : LocalSystem\nSTATE              : 1  STOPPED\nWIN32_EXIT_CODE    : 1077  (0x435)'),
             p('LocalSystem은 시작되면 쓸 계정이다. 1077은 등록 뒤 한 번도 시작한 적이 없다는 뜻이다. 실행 근거는 따로 있어야 한다.')],
            [t('7045 · 4697 읽기'),
             img(SCR + 'ev-7045.png', '화면 4-1. 7045 · 서비스 설치(System 로그).'),
             img(SCR + 'ev-4697.png', '화면 4-2. 4697 · 서비스 설치(Security 로그).'),
             table(['기록', '감사 정책', '등록한 계정', '경보'], [
                 ['System 7045', '무관', '머리글 User 칸', '61138 · 수준 5'],
                 ['Security 4697', '필요', 'Subject · Logon ID 0x38EB0', '없음']]),
             ref('C04-07')],
            [t('Discover와 archives'),
             ref('Q04-01'),
             img(SCR + 'discover-7045-fields.png', '화면 4-4. 7045 경보의 필드.'),
             ref('Q04-02'),
             p('4697은 규칙이 없어 경보가 되지 않는다. C01-02로 siem 컨테이너에 들어가 archives에서 찾는다.'),
             ref('C04-08'),
             p('clientProcessId 1768은 서비스를 등록한 프로세스이다. Sysmon 1에서 ProcessId 1768을 찾으면 sc.exe create 명령 줄이 나온다.')],
        ],
        'missions': [
            {'id': 'win-persist-baseline', 'title': '기준값', 'pages': [2, 3],
             'instruction': 'C04-01 · C04-02 · C04-03의 출력에서 세 서비스 상태, 두 감사 하위 범주의 값, Run 키의 값 목록을 노트에 적으세요. '
                            '4.6 원상복구에서 이 값과 비교합니다.',
             'response_field': 'output', 'response_label': '기준값'},
            {'id': 'win-persist-service-events', 'title': '7045와 4697', 'pages': [4, 5, 6],
             'instruction': 'C04-06의 START_TYPE · SERVICE_START_NAME · STATE와 C04-07의 RecordId 두 줄을 붙이세요. '
                            '실행할 계정과 등록한 계정을 각각 어느 기록의 어느 칸에서 읽었는지 적고, 4697이 Discover에 없는 이유를 적으세요.',
             'response_field': 'interpretation', 'response_label': '서비스 기록과 판단'},
        ],
    },
    {
        'id': 'win-persist-task',
        'title': '예약 작업과 4698 · Sysmon 1',
        'sections': ['4.3'],
        'slides': [
            [t('예약 작업 등록'),
             p('작업 하나는 이름, 트리거, 실행 계정, 실행할 명령과 인자로 이루어진다. 이름이 같아도 트리거와 명령이 다르면 다른 작업이다.'),
             ref('C04-09'),
             ref('C04-10'),
             code('<Author>OFFICE-WIN01\\Docker</Author>\n<UserId>S-1-5-18</UserId>\n<LogonTrigger> … </LogonTrigger>\n'
                  '<Command>powershell.exe</Command>\n<Arguments>-NoProfile -Command Write-Output book2-ch04-task</Arguments>'),
             p('Author는 등록한 계정, UserId S-1-5-18은 실행할 계정(SYSTEM)이다.')],
            [t('지금 실행하기'),
             ref('C04-11'),
             table(['LastTaskResult', '뜻'], [['267009 (0x41301)', '작업이 실행 중'], ['0', '정상 종료']]),
             p('작업은 SYSTEM 세션 0에서 실행되므로 출력이 지금 PowerShell 창에 보이지 않는다. 창에 아무것도 없다고 실행되지 않은 것이 아니다.')],
            [t('4698과 실행 기록'),
             img(SCR + 'ev-4698.png', '화면 4-6. 4698 · 예약 작업 생성.'),
             p('4698은 등록 기록이다. 실행은 Sysmon 1로 확인한다.'),
             img(SCR + 'ev-sysmon1-task.png', '화면 4-7. Sysmon 1 · 작업이 실행한 PowerShell.'),
             table(['필드', '값'], [
                 ['User', 'NT AUTHORITY\\SYSTEM'],
                 ['ParentCommandLine', 'svchost.exe -k netsvcs -p -s Schedule']]),
             ref('C04-12')],
            [t('Discover의 4698'),
             ref('Q04-03'),
             img(SCR + 'discover-4698-fields.png', '화면 4-9. 4698 경보의 필드.'),
             p('규칙은 60228(수준 4)이다. taskContent에 작업 XML 전체가 있다. &lt;는 화면 표시용으로 바뀐 < 기호이다.')],
            [t('같은 시각의 92205'),
             ref('Q04-04'),
             img(SCR + 'discover-92205-fields.png', '화면 4-10. C04-11 직후의 92205 · SYSTEM PowerShell이 만든 임시 스크립트.'),
             p('92205(수준 9)는 3.5의 92213과 원인이 같다. PowerShell이 시작할 때 실행 정책 확인용 임시 스크립트를 만든다. '
               'SYSTEM의 임시 폴더는 C:\\Windows\\SystemTemp라서 "Windows 루트 폴더" 규칙에 걸렸다.'),
             box('blind', '이 PC에서는 하루 30건쯤 난다. 작업이 실제로 무엇을 했는지는 이 경보로 알 수 없다. Sysmon 1의 CommandLine을 본다.')],
        ],
        'missions': [
            {'id': 'win-persist-task-xml', 'title': '작업 XML', 'pages': [1, 2],
             'instruction': 'C04-10 출력에서 Author · UserId · 트리거 · Command · Arguments를 표로 적으세요. '
                            'C04-11의 LastTaskResult 두 값과 그 뜻을 적으세요.',
             'response_field': 'output', 'response_label': '작업 정의와 실행 결과'},
            {'id': 'win-persist-task-run', 'title': '등록과 실행 구분', 'pages': [3, 4, 5],
             'instruction': '4698의 RecordId와 작업이 실행한 PowerShell의 Sysmon 1 RecordId · User · ParentCommandLine을 적으세요. '
                            '등록 근거와 실행 근거가 각각 무엇인지, 92205가 실행 근거가 될 수 없는 이유를 적으세요.',
             'response_field': 'interpretation', 'response_label': '등록 · 실행 판단'},
        ],
    },
    {
        'id': 'win-persist-runkey',
        'title': 'Run 값과 Sysmon 13',
        'sections': ['4.4'],
        'slides': [
            [t('Run 값 추가'),
             p('HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run 아래의 값은 그 사용자가 로그온할 때 실행할 명령이다. '
               'OneDrive와 Edge도 이 자리를 쓰므로 침입자의 값이 섞여도 눈에 잘 띄지 않는다.'),
             ref('C04-13'),
             ref('C04-14'),
             p('이 값은 Docker가 다음에 로그온할 때 실행된다. 이 실습에서는 로그오프하지 않으므로 실행되지 않는다.')],
            [t('Sysmon 13 읽기'),
             img(SCR + 'ev-sysmon13-run.png', '화면 4-11. Sysmon 13 · Run 값 설정.'),
             img(FIG + 'registry.png', '도식 4-2. Sysmon 13의 세 필드.'),
             table(['필드', '읽는 법'], [
                 ['Image', '값을 쓴 프로세스(reg.exe)'],
                 ['TargetObject', 'HKU\\<사용자 SID>\\…\\Run\\book2_ch04_run. HKCU는 HKU\\SID로 남는다'],
                 ['Details', '저장된 명령. 실행되었다는 뜻이 아니다']]),
             ref('C04-15')],
            [t('Discover의 두 경보'),
             ref('Q04-05'),
             img(SCR + 'discover-run.png', '화면 4-12. Run 값 추가 때의 두 경보.'),
             table(['규칙', '수준', '근거 기록', '내용'], [
                 ['92302', '6', 'Sysmon 13', 'reg.exe로 다음 로그온 실행 항목 변경'],
                 ['92041', '10', 'Sysmon 1', '명령 줄에 Base64 비슷한 값']])],
            [t('수준보다 필드'),
             img(SCR + 'discover-92041-fields.png', '화면 4-14. 92041 · Sysmon 1의 필드.'),
             p('92041이 더 높지만 오탐이다. 규칙은 reg.exe add 명령 줄의 경로 모양만 보고 Base64라고 판단했다. '
               '92302가 무엇을 했는지 정확히 설명한다. 3.5와 같이 수준보다 필드를 본다.'),
             p('Sysmon 13의 ProcessGuid로 같은 프로세스의 Sysmon 1을 찾으면 부모 프로세스와 전체 명령 줄이 나온다.')],
        ],
        'missions': [
            {'id': 'win-persist-run-fields', 'title': 'Sysmon 13 세 필드', 'pages': [1, 2],
             'instruction': 'C04-14 출력과 C04-15로 찾은 Sysmon 13의 Image · TargetObject · Details를 적으세요. '
                            'TargetObject의 SID 끝 번호가 어느 계정의 것인지 적으세요.',
             'response_field': 'output', 'response_label': 'Run 값 기록'},
            {'id': 'win-persist-run-alerts', 'title': '92302와 92041', 'pages': [3, 4],
             'instruction': 'Q04-05 결과의 두 경보에서 rule.id · rule.level · 근거 이벤트를 적으세요. '
                            '어느 경보가 실제로 일어난 일을 설명하는지, 수준이 높은 쪽을 어떻게 판단했는지 근거를 쓰세요.',
             'response_field': 'interpretation', 'response_label': '경보 판단'},
        ],
    },
    {
        'id': 'win-persist-state-restore',
        'title': '현재 상태와 원상복구',
        'sections': ['4.5', '4.6', '4장 정리'],
        'slides': [
            [t('osquery 대신 PowerShell'),
             p('이벤트는 바뀐 순간의 기록이다. 지금 남아 있는지는 따로 조회해야 한다. Core의 Windows 실습 PC에는 osquery가 없다.'),
             ref('C04-16'),
             ref('C04-17'),
             ref('C04-18'),
             ref('C04-19')],
            [t('등록 · 실행 · 현재 상태'),
             img(FIG + 'layers.png', '도식 4-3. 세 항목의 등록 기록, 실행 기록, 현재 상태.'),
             table(['항목', '등록 기록', '실행 기록', '현재 상태'], [
                 ['서비스', '7045 · 4697', '없음(시작 안 함)', 'Stopped · Manual'],
                 ['예약 작업', '4698', 'Sysmon 1 · LastTaskResult 0', 'Ready'],
                 ['Run 값', 'Sysmon 13', '없음(다음 로그온)', '값 있음']])],
            [t('경보 한눈에 보기'),
             ref('Q04-06'),
             img(SCR + 'discover-ch4-alerts.png', '화면 4-15. 4장 실습의 경보 여섯 건(시간 범위 22:50~23:00).'),
             p('시간 범위를 실습한 10분으로 좁힌다. 범위를 고르는 칸에서 Absolute를 쓴다. 24시간으로 두면 92205가 섞여 수십 건이 된다.')],
            [t('원상복구'),
             ref('C04-20'),
             ref('C04-21'),
             ref('C04-22'),
             ref('C04-23'),
             p('서비스 삭제는 System · Security에 기록이 없다. Sysmon 12 DeleteKey가 근거이다. 작업 삭제는 4699(경보 없음)로 남는다.')],
            [t('감사 정책 되돌리기와 점검표'),
             ref('C04-24'),
             ref('C04-25'),
             table(['점검 항목', '직접 기록'], [
                 ['book2_ch04_svc 없음(1060)', ''],
                 ['book2_ch04_task 없음', ''],
                 ['Run 값 book2_ch04_run 없음', ''],
                 ['두 감사 하위 범주 No Auditing', ''],
                 ['WazuhSvc · Sysmon64 Running', ''],
                 ['Defender 실시간 보호 · 변조 방지 True', '']])],
            [t('4장 정리'),
             ul('7045는 항상 남고 61138 경보가 된다. 4697은 감사 정책이 켜져야 남고 경보가 되지 않는다.',
                '7045의 Service Account와 4698의 UserId는 실행할 계정이다. 등록한 계정은 Subject에 있다.',
                '예약 작업의 실행은 4698이 아니라 Sysmon 1(부모 Schedule 서비스)로 확인한다.',
                'Sysmon 13은 누가 · 어디에 · 무엇을 썼는지 보여 준다. 실행되었다는 뜻이 아니다.',
                '92205 · 92041은 정상 동작에도 났다. 수준이 아니라 필드로 판단한다.',
                '등록 기록, 실행 기록, 현재 상태는 다른 사실이다.')],
        ],
        'missions': [
            {'id': 'win-persist-state', 'title': '현재 상태 표', 'pages': [1, 2, 3],
             'instruction': 'C04-17 · C04-18 · C04-19의 출력을 붙이고, 세 항목의 등록 기록 · 실행 기록 · 현재 상태를 표로 적으세요. '
                            'Q04-06 결과의 규칙 번호를 표의 어느 칸에 넣을지 함께 적으세요.',
             'response_field': 'interpretation', 'response_label': '조사 메모'},
            {'id': 'win-persist-restore-check', 'title': '원상복구', 'pages': [4, 5],
             'instruction': '원상복구 점검표의 여섯 항목을 채우고 C04-22 · C04-25의 출력을 4.1 기준값과 비교해 다른 점이 없는지 적으세요.',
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


_number(sum(len(les['slides']) for mod in (book2_chapter01, book2_chapter02, book2_chapter03) for les in mod.LESSONS) + 1)
