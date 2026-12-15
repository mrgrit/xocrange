# ADR 0023: 조작 이름과 세부 화면 주소

상태: 채택(2026-12-15). 구현: `components/platform/control/acts.js`, `app.js`(정책 창 주소), `datacenter.js`(층·랙·장비 주소).

## 배경

- 화면 점검(Joint Force `docs/development/JF-SCREEN-AUDIT.md` 7·8번): 조작 요소의 `id`·`data-*`가 규칙 없이 붙어 있었고, 이름 없는 링크가 있었다. 화면 단위 주소(`#fw/policies`)는 있었지만 정책 추가 창, 장비 상세, 층·랙 선택에는 주소가 없었다.
- 화면을 대신 조작하는 도구(시험 스크립트, 화면 안내, Joint Force 모듈의 에이전트)는 글자나 화면 위치가 아니라 고정된 이름으로 요소를 찾아야 한다. 글자를 고치거나 배치를 바꿔도 깨지지 않아야 한다.
- 소유자(2026-12-15): 다음 작업은 "추천대로" — 조작 이름과 세부 화면 주소부터.
- Core에는 에이전트를 넣지 않는다. 이 ADR은 이름과 주소만 정한다. 이름을 읽고 누르는 쪽은 Core 밖이다.

## 결정

1. **모든 조작 요소는 `data-act` 이름을 가진다.** 버튼, 링크, 입력 칸, 탭, 펼침 요소. 사람에게는 보이지 않는다.
2. **이름은 이미 있는 고정 속성에서 정한다.** 템플릿마다 손으로 붙이지 않고 `acts.js`가 규칙으로 붙인다(새로 그려진 요소도 바로). 위에서 먼저 맞는 규칙을 쓴다.
   - 템플릿에 적은 `data-act`는 그대로 둔다(예: `place.console-fw`, `pane.close.siem`).
   - `data-nav="x"` → `nav.x`
   - `data-dc-floor|rack|asset|mode|zoom|…="x"` → `dc.floor.2F`, `dc.rack.R-2F-01`, `dc.asset.<장비 id>` …
   - `data-tab="x"` → `<화면>.tab.x`
   - `data-action="x"`(+`data-id="n"`) → `<범위>.x(.n)`(예: `fw.edit.7`, `fw.new`)
   - `id="x"` → `<범위>.x`, 입력 칸 `name="x"` → `<폼 id>.field.x`
   - 그 밖의 `data-키="값"` → `<범위>.키.값`(예: `noc.asset.<id>`, `access.permission.fw`)
   - `href="#a/b"`·`"/core/#a/b"` → `<범위>.go.a.b`, 다른 주소 → `<범위>.link.…`
   - 범위: 대화창 안이면 대화창 id(`editor`, `review`), 화면 본문 안이면 지금 화면(`fw`, `portal` …), 나머지(메뉴, 윗줄)는 `ui`.
   - 값의 대소문자는 그대로 둔다. 이름이 주소와 맞는다(`dc.floor.2F` ↔ `#datacenter/2F`).
   - 같은 일을 하는 요소는 같은 이름일 수 있다(장면의 랙과 랙 목록의 랙).
3. **어느 규칙에도 맞지 않는 요소는 `data-act-missing`이 붙는다.** 화면 점검은 이 수가 0인지 센다. 0이 아니면 그 요소에 고정 속성을 더한다.
4. **지금 화면에서 할 수 있는 일 목록.** `Acts.list()`는 보이는 조작마다 `{act, label, kind, disabled, reversible}`를 돌려준다. `reversible: false`는 사람이 먼저 승인해야 하는 조작이다(Joint Force ADR 0005의 "되돌리기 어려운 것"). 지금 목록: 삭제·복원·취소(`delete`, `rollback`, `revoke`), 설정 적용(`review.apply`), 쓰기 허용(`access.permission.*`), 비밀번호 변경(`password-form.*`), 로그아웃(`ui.logout`). 화면 이동, 확대, 초안 작성, 검토는 여기에 들지 않는다.
5. **세부 화면 주소.** 주소로 열면 그 자리가 열리고, 화면에서 옮겨 다니면 주소가 따라간다(새로 불러오지 않고 `history.replaceState`).
   - 데이터센터: `#datacenter/2F`, `#datacenter/2F/R-2F-01`, `#datacenter/2F/R-2F-01/<장비 id>`, 다른 층 `#datacenter/4F`, 설비 층 `#datacenter/<층>/<설비 id>`.
   - 장비 정책: `#fw/policies/new`(추가 창), `#fw/policies/<정책 id>`(그 정책의 편집 창). 객체·NAT 탭도 같다. 창을 닫으면 주소에서 그 부분이 빠진다. 변경 권한이 없으면 창은 열리지 않는다.
   - 칸 나누기(ADR 0022)는 이 주소로 칸을 연다.

## 남은 것

- 아카데미 차시 안의 단계, 실습 환경의 대상별 상세, 감사 기록의 필터에는 아직 세부 주소가 없다.
- 이름 목록을 릴리스마다 비교해 바뀐 이름을 알려 주는 검사(Joint Force 연결표가 깨지지 않게).
