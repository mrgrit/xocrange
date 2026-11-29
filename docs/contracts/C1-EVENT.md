# C1 이벤트 계약 v0.1 / v0.2

상태: K03 기반 + K06의 v0.2 확장. 새 정규화 출력은 `xoc.event/0.2.0`이며 기존 v0.1 이벤트 검증을 유지한다. 버전이 식별 입력에 포함되므로 v0.1→v0.2 재변환은 새 event ID를 만든다. [정식 스키마](../../src/xocrange/contracts/c1-event.json), [정규화기](../../src/xocrange/events.py), [합성 fixture](../../tests/fixtures/events/).

## 범위와 신뢰 경계

한 번에 최대 1 MiB의 소스 레코드 하나를 입력받아 C1 이벤트 배열을 반환한다. Suricata EVE alert, ModSecurity **2.x JSON audit**, kt66/xoc 접두사의 nftables 커널 로그를 지원한다. v0.2는 osquery 결과·Sysmon XML·auditd 이벤트 묶음·Apache access/error도 지원한다. EVE의 다른 유형과 ModSecurity 3.x/native audit는 현재 수집 프로필의 지원 범위 밖이다. 파일 수집·재시도·보관은 [SIEM 구현](../development/SIEM.md)을 따른다. fixture는 예약된 문서용 IP를 사용한 합성 자료이며 실제 고객 트래픽을 포함하지 않는다.

`tenant_id`, `range_id`, `source_id`는 호출자의 Context에서만 가져온다. 원본 로그의 동일 이름 필드를 신뢰하지 않는다. CLI 인수 자체가 인증 수단은 아니다. 실제 수집기는 인증된 source 등록과 Context를 결합해야 한다. 로그 접두사·producer 표식도 출처 인증을 대신하지 않는다. ID 필드만으로 다중 사용자 격리가 완성되지 않는다.

## 필드와 식별

| 필드 | 의미 |
|---|---|
| `schema_version` | `xoc.event/0.1.0` |
| `event_id` | 아래 식별 입력의 canonical JSON에 대한 SHA-256 |
| `tenant_id`, `range_id`, `source_id` | 수집 컨텍스트가 정한 범위·생성원 |
| `timestamp` | 원본 발생 시각을 UTC로 변환; 없으면 수집 시각 |
| `observed_at` | 호출자가 제공한 실제 수집 시각, UTC |
| `time_basis` | 발생 시각 출처: `source` 또는 `observed` |
| `event` | 유형·동작·결과·0~100 severity |
| `network` | IP·port·protocol의 제한된 메타데이터 |
| `rule` | 소스 rule ID와 원래 severity |
| `correlation` | transaction, 부모 event ID, 메시지 순번 |
| `evidence` | 비밀값 없는 원본 참조와 입력 바이트 SHA-256 |

식별 입력은 `[schema_version, tenant_id, range_id, source_id, producer, evidence_ref, raw_sha256, discriminator]`이다. JSON은 UTF-8, 키 정렬, 공백 없는 구분자로 직렬화한다. `discriminator`는 EVE의 `alert`, nftables의 `packet`, ModSecurity의 `transaction` 또는 `message:<0부터 시작하는 순번>`이다.

같은 레코드 참조·원본 바이트·범위를 재처리하면 수집 시각이 달라도 ID가 같다. 별개 레코드는 내용이 같더라도 다른 `evidence_ref`를 사용해야 한다. 추후 수집기는 파일 세대/offset 또는 메시지 offset 등으로 안정된 참조를 발급하고, 중복 재처리 시 최초 관측 시각을 보존해야 한다. 현재 정규화기는 보관·중복 제거 상태를 갖지 않는다.

UTC offset 없는 시각과 잘못된 날짜는 거부한다. EVE의 `+0900`, ISO의 `+09:00`·`Z`를 지원한다. 원본 시각이 없거나 연도/시간대가 없는 BSD syslog이면 `time_basis=observed`를 명시한다. 빈 문자열이나 잘못된 원본 시각을 임의로 교정하지 않는다. 윤초 표기는 v0.1 지원 범위에 없다.

## 소스별 의미

| 소스 | 결과 판단 | severity 변환 |
|---|---|---|
| Suricata alert | `alert.action=blocked`일 때만 `blocked`; 나머지는 `observed` | 1→80, 2→50, 3→20 |
| ModSecurity transaction | engine `ENABLED`이며 audit message가 `Access denied`로 시작할 때 `blocked` | 차단 transaction=70, 그 외=0 |
| ModSecurity rule message | 해당 message의 차단 여부를 따로 판단; transaction 부모에 연결 | EMERGENCY=100, ALERT=90, CRITICAL=80, ERROR=65, WARNING=50, NOTICE=30, INFO=10, DEBUG=0; 미기재/미인식=0 |
| nftables kernel log | DROP/REJECT→`blocked`, ACCEPT→`allowed` | 차단=50, 허용=0 |

HTTP 403 응답이나 HTML 본문에 등장한 ModSecurity 문자열만으로 WAF 차단을 만들지 않는다. 탐지 전용 모드도 차단으로 기록하지 않는다. Suricata 탐지는 최종 경로 통과를 입증하지 않으므로 `observed`를 사용한다.

ModSecurity는 transaction 1개와 audit message별 자식 이벤트를 만든다. 집계기는 `event.type=transaction`과 `event.type=alert`를 구분해야 요청/탐지 건수를 중복 계산하지 않는다. severity 변환은 v0.1의 명시적인 매핑이며 위험도 평가나 플랫폼 채점이 아니다.

## 데이터 최소화와 검증

본문·URL query·쿠키·Authorization·원본 메시지를 정규화 이벤트에 복사하지 않는다. IP, transaction ID, rule ID, evidence ref 등 남는 메타데이터도 보관 정책 대상이다. `evidence_ref`는 접근 토큰을 담지 않는 참조를 사용한다. 원본 보관, 접근 제어, TTL은 K06/K07 후속 범위다.

중복 JSON 키, NaN/무한대, 잘못된 endpoint, 범위를 벗어난 port, 알 수 없는 출력 필드는 거부한다. 스키마 오류는 입력 값을 포함하지 않는 오류 코드로 반환한다. 스키마는 패키지 안에서 읽으며 외부 참조를 조회하지 않는다.

계약 버전은 `schema_version`으로 구분한다. 필수 필드·식별 알고리즘·의미가 변경되면 버전을 올리고 fixture 및 호환 계획을 함께 변경한다.

## v0.2 추가 필드

`process`(PID·부모 PID·실행 파일·이름·GUID), `user.id`, `host.name`, `file.path`, `http`(method·status_code·bytes), `log`(level·module·AH code), `osquery`(query·row_index·row_count·허용 목록 columns), `sysmon.event_id`, `audit`(serial·record_types·complete·arch·syscall·key)를 선택 필드로 추가했다. 프로세스 명령행·환경·URL query·임의 osquery 컬럼은 정규화 출력에 복사하지 않는다.

이벤트 category에 host/process/file, type에 observation/audit/diagnostic, outcome에 success/failure를 추가했다. syscall 실패나 HTTP 오류는 `failure`이고, 실제 보안 장비 차단 판정인 `blocked`와 구분한다. auditd EOE가 없는 묶음은 idle timeout 후 `audit.complete=false`로 저장한다. XML DTD/외부 엔티티는 거부한다. ENRICHED audit의 ASCII GS는 줄바꿈이 아니다.

이 문서 앞부분의 v0.1 식별·시간·최소화 규칙은 유지되며 새 출력의 schema_version만 v0.2로 대체한다. 원본 전체에는 민감한 내용이 있을 수 있다. 수집 저장소는 0700, DB는 0600이며 관리자만 접근한다. 정규화·원본 보존의 기본 기간은 7일이고, 미분석 outbox는 기간만으로 폐기하지 않는다.

Sysmon의 9자리 소수 초는 원본에 그대로 보관하고 정규화 시 마이크로초 6자리로 절삭한다. Python 3.10과 3.14에서 동일한 결과를 보장한다.

## v0.3 — 에이전트 활동(`xoc-agent`)

생성 주체 `xoc-agent`, category `agent`, 선택 필드 `agent`(role·tool·decision·mode·code·skill·receipt·
arguments_sha256·result_sha256·module)를 추가했다. 기존 생성 주체는 계속 `xoc.event/0.2.0`을 내보내고
`xoc-agent` 이벤트만 `xoc.event/0.3.0`이다. 그래서 v0.2만 아는 소비자는 기존 이벤트를 그대로 읽는다.

- 원천: 증거 조회 권한이 있는 유료 모듈(예: Joint Force 운영자)마다 쓰기 가능한 활동 볼륨
  `activity-<모듈>`이 `/run/xoc-activity`에 붙는다. 모듈은 도구 호출마다 `xoc.agent-activity/0.1.0` JSON 한 줄을
  `activity.jsonl`에 쓴다. 볼륨 소유자는 증거 서비스가 모듈 사용자로 맞춘다(0700).
- 수집: 호스트 수집기가 수집원 `agent-<모듈>`로 읽어 정규화한다. tenant_id/range_id는 수집기의 서버 측
  식별에서만 온다(기록 안의 값은 무시).
- 내용: 정책이 허용한 호출(`outcome: allowed`)과 거부한 호출(`blocked`, severity 30) 모두 남는다. 인자와
  결과는 해시만 남고 내용은 남지 않는다. 식별 discriminator는 `receipt`.
- Wazuh 원본 입력으로 보내지 않는다(디코더 없음). 네트워크 출발지가 없으므로 출발지별 집계에 주소로 나타나지 않는다.
- Wazuh C1 경로: 전달 큐는 `xoc.event/0.2.0`과 `0.3.0`(v0.4부터 `0.4.0`, v0.5부터 `0.5.0`도)을 받고, 규칙 110000이 이 버전들을 묶으며 110009가
  `xoc-agent`를 확인한다(Wazuh 정규식에는 `[23]` 같은 문자 묶음이 없어 `|`로 쓴다).
- SIEM UI 인덱스 매핑에 `agent.*`(keyword)를 더했다. 매핑이 바뀌면 원래는 기존 이벤트 전체를 다시 내보내는데, 큰
  저장소에서는 이 갱신이 서비스 시작 제한(600초)을 넘었다(2026-11-16 데모 Core). 그래서 저장된 매핑 digest가
  "새 매핑에서 `agent`만 뺀 것"과 같으면 `xoc-agent` 이벤트만 다시 내보낸다(`indexer.SCOPED_FIELDS`). 그 밖의 매핑
  변경은 전과 같이 전체를 다시 내보낸다.
- Core는 기록만 저장한다. 에이전트 실행·모델 호출은 유료 모듈 쪽에 있다.

## v0.4 — 시설 사건(`xoc-facility`)

생성 주체 `xoc-facility`, category `facility`, 선택 필드 `facility`(kind·level·alarm·asset_id·fault·target·
requested_by·message)를 추가했다. 기존 생성 주체는 그대로 `0.2.0`, `xoc-agent`는 `0.3.0`이고 `xoc-facility`
이벤트만 `xoc.event/0.4.0`이다.

- 원천: 시설 시뮬레이터 모듈(Live Fire M4, [ADR 0014](../adr/0014-facility-module-channel.md))이 자기 상태 볼륨의
  `events.jsonl`에 사건마다 `xoc.facility-event/0.1.0` JSON 한 줄을 쓴다. 사건 종류(`kind`)는 경보 발생
  `alarm`, 경보 해제 등 `info`, 장애 넣기 `inject`, 되돌리기 `clear`, 자동 복구 `recover`, 운영 조작 `action`.
  모듈 0.2.0부터 같은 종류로 더 남긴다: 운영 조치 시작·완료 `action`(`target`·`requested_by`), 학생이 시작한
  훈련 시작 `inject`·중지/종료 `clear`(이름만, 장애 이름·대상 없음), 연쇄 장애 발생 `inject`·운영자 조치로 해소
  `recover`(`fault`·`target`). 원인을 숨긴 장애(학생 훈련, 원인 숨김 강사 반 전체 장애와 그 안에서 번진 연쇄
  장애)는 `fault`·`target`과 장애 이름을 남기지 않는다.
  파일이 4 MiB를 넘으면 모듈이 `events.jsonl.xoc-<시각>`으로 바꿔 두고(수집기가 끝까지 읽는다) 최근 2세대만 남긴다.
- 수집: 호스트 수집기가 수집원 `facility-events`로 읽어 필드를 하나씩 검사한다(`<`·`>`·제어 문자 금지, 길이·형식
  제한, 모르는 필드는 버림). tenant_id/range_id는 수집기의 서버 측 식별에서만 온다.
- 심각도: 경보는 `critical` 80, `warning` 50. 장애 넣기 30, 그 밖은 10~20. event.type은 경보 `alert`, 넣기·
  되돌리기·조작 `audit`, 복구·해제 `observation`.
- Wazuh: 원본 입력으로는 보내지 않는다(디코더 없음). C1 경로에서 규칙 110010(시설 사건, 수준 3),
  110011(장애 넣기, 5), 110012(주의 경보, 7), 110013(위험 경보, 12)이 확인한다. 실제 엔진 확인은
  `tests/integration/c1_rules.py`(일회용 Manager 컨테이너).
- SIEM UI 인덱스 매핑에 `facility.*`(keyword)를 더했다. `agent`와 같이 범위가 정해진 추가라서
  (`indexer.SCOPED_FIELDS`) 기존 이벤트 전체를 다시 내보내지 않는다.
- Core는 기록만 저장한다. 시뮬레이터와 장애 주입은 유료 모듈 쪽에 있다.

## v0.5 — 실습 클라우드 감사 기록(`xoc-cloud`)

생성 주체 `xoc-cloud`, category `cloud`, 선택 필드 `cloud`를 추가했다([ADR 0015](../adr/0015-cloud-practice-module.md) 4번).
기존 생성 주체의 버전은 그대로이고 `xoc-cloud` 이벤트만 `xoc.event/0.5.0`이다.

- 원천: 실습 클라우드(M20)는 반 공용 서버에서 돌고, 감사 기록을 CloudTrail 레코드 형식으로 쌓는다. Core는 등록된
  Range Control의 `/v1/range/cloud/events`(계약 `xoc.range-cloud-events/0.1.0`)를 range 인증서로 호출해 **자기 학습자의
  계정 기록만** 끌어온다(`cloud_pull.py`, 수집원 `cloud-audit`). 밀어 넣는 통로는 없다. Range Control은 직원이 이 Core에
  배정한 학습자(`/admin/ranges/<id>/assign`)의 계정만 준다.
- 주기와 표시: 30초마다 끌어오고, 한 번에 최대 4회 응답(응답당 500건)까지 받는다. Range Control이 응답하지 않으면
  120초 뒤 다시 시도한다. 수집원 상태는 다음과 같다.
  - `ready`: 정상.
  - `awaiting-file`: 배정된 계정이 없거나 학교에 실습 클라우드가 없다.
  - `offline`: Range Control에 닿지 않는다. 반 서버가 꺼진 것은 이 Core의 고장이 아니므로 SIEM 전체 상태를
    `degraded`로 만들지 않는다.
  - 등록하지 않은 Core에는 이 수집원이 없다.
- 입력 검사: 응답 모양을 먼저 검사하고, 레코드는 필드를 하나씩 검사한다.
  - 필수 필드(`eventSource`, `eventName`, `eventType`, `eventID`, 계정 ID)가 형식에 맞지 않으면 그 레코드는 격리된 근거로 남는다.
  - 형식에 맞지 않는 선택 필드는 이벤트에 넣지 않는다.
  - 요청·응답 본문(`requestParameters`·`responseElements`)은 이벤트에 복사하지 않고, 보관되는 원본 근거에만 남는다.
  - 512 KiB를 넘는 레코드는 두 본문을 뺀 채로 보관한다(`xocBodiesOmitted`).
  - tenant_id/range_id는 수집기의 서버 측 식별에서만 오고, 레코드 안의 계정 ID는 `cloud.account_id`에 데이터로만 담긴다.
- `cloud` 필드: `service`(이벤트 소스에서 `.amazonaws.com`을 뗀 것), `action`, `event_type`, `account_id`, `event_id`,
  `request_id`, `region`, `principal`, `principal_type`, `access_key_id`, `source`(출발 주소 또는 서비스 이름),
  `user_agent`, `read_only`, `error_code`, `resources`(최대 8개). 출발지가 IP이면 `network.source.ip`에도 넣고,
  `user.id`는 `principal`이다.
- 결과와 심각도: `errorCode`가 있거나 콘솔 로그인 실패면 `failure`. 읽기 호출 10, 쓰기 호출 30, 실패 40, 권한 거부·
  로그인 실패 50, 기록·권한·노출·보호 설정을 바꾸는 호출(`cloud_events.SENSITIVE`) 성공 60. 표시용 가중치이고
  채점이 아니다. event.type은 읽기 `access`, 나머지 `audit`.
- Wazuh: 원본 입력으로는 보내지 않는다(디코더 없음). C1 경로 규칙은 다음과 같다. 실제 엔진 확인은
  `tests/integration/c1_rules.py`(2026-11-29, 16건 통과).
  - 110030: 클라우드 호출, 수준 3
  - 110031: 호출 실패, 5
  - 110032: 권한 거부, 8
  - 110033: 콘솔 로그인 실패, 8
  - 110034: 120초 안에 로그인 실패 5회, 10
  - 110035: 감사 기록 설정 변경, 10
  - 110036: 사용자·권한 변경, 9
  - 110037: 노출 설정 변경, 9
  - 110038: 보호 설정 변경, 9
- SIEM UI 인덱스 매핑에 `cloud.*`를 더했다. 범위가 정해진 추가(`indexer.SCOPED_FIELDS`)라서 기존 이벤트 전체를 다시
  내보내지 않는다.
- Core는 기록만 저장한다. 클라우드 본체와 계정 발급·오설정 주입은 모듈과 Range Control 쪽에 있다.
- 아직 없는 것: WAF 로그·S3 데이터 이벤트, Core 화면의 "클라우드 실습" 메뉴와 접속 안내, 실습 PC의 클라이언트
  도구 설치(ADR 0015 3번).

### v0.5 보강(2026-11-29) — VPC 플로우 로그와 Network Firewall 경보

v0.5가 설치본에 나가기 전에 `cloud`의 선택 필드를 더했다. 버전은 `xoc.event/0.5.0` 그대로이고, 감사 기록 이벤트의
모양은 바뀌지 않았다.

- 원천: 같은 통로(`/v1/range/cloud/events`)다. Core가 `kinds=vpc-flow,network-firewall-alert`로 자기가 아는 종류를
  말하면 Range Control이 감사 기록 뒤에 그 레코드를 이어 준다(계약 `xoc.range-cloud-events/0.2.0`). `kinds`를
  모르는 예전 Range Control은 감사 기록만 준다(0.1.0). Core는 두 응답을 모두 받는다.
- **학습자가 클라우드에서 켠 것만 온다.** 플로우 로그를 만든 VPC·서브넷·인터페이스의 레코드, 경보 로깅을 구성한
  방화벽의 경보다. 켜지 않으면 SIEM에 아무것도 오지 않는다.
- 항목 모양: `{"account_id", "kind", "region", "record"}`. 모르는 `kind`는 격리된 근거로 남고 이벤트가 되지 않는다.
- 플로우 로그 레코드(`kind: vpc-flow`)
  - event: category `cloud`, type `transaction`, action `accept`/`reject`, outcome `allowed`/`blocked`, 심각도 0/40.
  - 시각은 레코드가 덮는 1분의 끝(`end`)이다.
  - `network.source`/`destination`(주소와 포트), `network.protocol`(tcp·udp·icmp, 그 밖은 번호).
  - `cloud`: `service`=`vpc-flow-logs`, `action`=`ACCEPT`/`REJECT`, `event_type`=`VpcFlowLog`, `interface_id`, `vpc_id`,
    `subnet_id`, `instance_id`, `direction`(`ingress`/`egress`), `packets`, `bytes`.
  - 필수: `action`, 두 주소와 포트, `protocol`, `packets`, `bytes`, `end`. 맞지 않으면 격리된다.
- Network Firewall 경보(`kind: network-firewall-alert`)
  - event: category `cloud`, type `alert`, action `rule-match`, outcome `blocked`(차단) 또는 `observed`, 심각도는
    Core의 IPS와 같은 기준(엔진 심각도 1→80, 2→50, 3→20).
  - `rule.id`는 규칙의 sid, `network.*`는 연결의 양 끝.
  - `cloud`: `service`=`network-firewall`, `action`=`alert`, `event_type`=`NetworkFirewallAlert`, `firewall_name`,
    `availability_zone`, `signature`, `app_protocol`, `hostname`(HTTP Host 또는 TLS SNI).
- 이 레코드에는 자기 식별자가 없어서 `cloud.event_id`는 원본의 SHA-256 앞 32자다. 같은 레코드가 다시 와도 한 번만 들어간다.
- 종류는 `cloud.event_type`으로 가린다(`VpcFlowLog`, `NetworkFirewallAlert`). `cloud.service`만으로는 가릴 수 없다:
  Network Firewall API 호출의 감사 기록도 `service`가 `network-firewall`이다.
- Wazuh 규칙(실제 엔진 확인: `tests/integration/c1_rules.py`, 2026-11-29, 21건 통과)
  - 110040: 플로우 레코드, 수준 3
  - 110041: 보안 그룹·네트워크 ACL이 거부한 플로우, 5
  - 110042: 120초 안에 거부 12회, 8
  - 110043: 클라우드 방화벽 경보, 6
  - 110044: 클라우드 방화벽 차단, 8
- 양: 플로우 로그는 인터페이스·연결마다 1분에 한 건이다. 한 번 끌어올 때 최대 2,000건(30초마다)이므로 그보다 많이
  쌓이면 뒤로 밀린다. 클라우드는 넘겨주기 전 레코드를 7일까지만 보관한다(`XOC_CLOUD_FEED_DAYS`).
- 실행 검증과 코드 존재의 구분은 `docs/development/ROADMAP-STATUS.md`를 본다.

