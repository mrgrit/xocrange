# 릴리스 파일 배포

소스 저장소(`mrgrit/xocrange`)는 비공개다. 교재 독자는 `git clone`·`git pull`을 할 수 없으므로 Core 업데이트를 릴리스 파일로 받는다(소유자 결정 2026-12-05 "릴리스 파일 배포"). 독자 절차는 [사용자 안내 6절](../USER-GUIDE.md#릴리스-파일로-업데이트-git-저장소-접근이-없을-때)에 있다.

어느 릴리스가 현재 표준인지, 설치본이 어느 릴리스인지 보는 법, 릴리스 대장은 [CORE-STANDARD.md](CORE-STANDARD.md)에 있다.

## 결정

| 항목 | 결정 | 근거 |
|---|---|---|
| 공개 위치 | 코드 없는 공개 저장소 `mrgrit/hack_ir_release`(교재 독자 공유 파일)의 GitHub Releases. 태그 `core-<날짜>-<커밋7>` | 소유자 선택 "새 공개 저장소 Releases". 소유자가 저장소를 만들고 이름을 `hack_ir_release`로 정했다(2026-12-06). 주소가 고정되어 책에 `curl` 명령을 인쇄할 수 있다 |
| 무결성 | SHA-256 파일만(`sha256sum -c`). 서명 없음 | 소유자 선택 "SHA-256만". C7은 Core에 기본 신뢰 키를 두지 않으므로([C7](../contracts/C7-ENTITLEMENTS.md)) 기존 공개키로 서명할 수 없다. SHA-256은 전송 중 손상만 잡고, 같은 곳에 놓인 파일의 위조는 막지 못한다 |
| 내용 | 설치기가 스냅숏하는 파일만(`scripts/install-support.py`의 `FILES`·`DIRECTORIES`, `contents/` 포함) + `RELEASE.json` | 업데이트(`lifecycle.copy_source`)도 같은 목록만 복사한다. 문서·테스트 대부분·작업 폴더 파일은 들어가지 않는다 |
| 라이선스 | 그대로(xOC Range Core 라이선스(임시, 2026-12-30). 2026-12-29까지는 PolyForm Noncommercial + `LICENSE-EDUCATION.md`). 파일에 `LICENSE`·`NOTICE` 포함 | 릴리스 파일을 공개하면 Core 소스가 공개된다. 소유자가 이를 알고 공개 위치를 골랐다 |

## 만들기

```bash
python3 scripts/build-release.py --commit <커밋|태그> --out dist/
```

- 작업 폴더가 아니라 커밋에서 만든다. `git archive` 출력을 메모리에서 읽고 디스크에 풀지 않는다. 그래서 작업 폴더의 `.venv`·`__pycache__`·`.browser-*`·`.env`·지운 파일(예: Defender가 격리한 `contents/.../case-07/lesson.json`)은 결과에 영향을 주지 않는다. 커밋에 있는 파일은 들어간다.
- 거부 조건: 일반 파일이 아닌 항목(심볼릭 링크 등), 내용에 `-----BEGIN ... PRIVATE KEY-----`가 있는 파일, 설치기 필수 파일 누락, `contents/module.json` 누락.
- 재현성: 항목 정렬, 소유자 0/0, 모드 0644/0755(실행 비트만 커밋에서), 시각은 커밋 시각, gzip 헤더 시각 0. 같은 커밋·같은 Python(zlib)이면 같은 바이트가 나온다.
- 결과: `xocrange-core-<날짜>-<커밋7>.tar.gz`, `.tar.gz.sha256`. 압축 안 최상위 폴더 이름이 파일 이름과 같다.
- `RELEASE.json`의 `source_digest`는 `install-support.py snapshot`과 같은 계산이다. 설치된 릴리스 폴더 이름(`/opt/xocrange/releases/<digest>`)과 비교할 수 있다. 이름 표시가 들어간 릴리스(`26b5034` 이후)부터는 설치본이 `RELEASE.json`을 함께 보관해 폴더 이름이 달라지므로, `sudo xoc --version`으로 확인한다([CORE-STANDARD.md](CORE-STANDARD.md)).

## 올리기 (소유자)

GitHub 로그인과 업로드는 소유자가 한다.

1. 공개 저장소 `mrgrit/hack_ir_release`(README 한 장. 코드는 넣지 않는다).
2. Releases → 새 릴리스, 태그 `core-<날짜>-<커밋7>`, 두 파일(`.tar.gz`, `.tar.gz.sha256`)을 첨부한다.
3. 본문에 SHA-256 값과 포함 커밋·변경 요약을 적는다.
4. 내려받아 `sha256sum -c`로 확인한다.

## 검증 기록

### 실행 검증

- 2026-12-05, Windows 작업 PC: 커밋 `27b13c4`로 세 번 빌드(스크립트 수정 전 두 번, 수정 뒤 한 번), 세 결과의 SHA-256이 모두 `5801b6c559a4d655a7d4a6bcc1c2edefbea7c19f26efab1bb786b8a08ddf9300`. 697개 파일, 17,789,129바이트. `contents/` 파일 447개 포함. `__pycache__`·`.venv`·`.browser-`·`.env`·`.git/`·`.pyc` 항목 0개.
- 같은 빌드의 `source_digest` `b2cc3daa…0b94081`이 같은 커밋으로 설치된 테스트 Core(192.168.0.37)의 `/opt/xocrange/current`와 같다.
- 테스트 Core(Ubuntu 26.04, OpenSSL 3.5.5)에 파일을 복사해 `sha256sum -c` → `OK`, `tar xzf` → 폴더 하나.
- 2026-12-06, 커밋 `6625b74`: 릴리스 `core-20261205-6625b74`를 `mrgrit/hack_ir_release`에 올렸다(파일 17,791,354바이트, SHA-256 `f7fe7ea6…66773`). 테스트 Core에서 사용자 안내 6절의 `curl` 주소로 두 파일을 받아 `sha256sum -c` → `OK`, 올린 파일과 바이트가 같다(`cmp`). 같은 릴리스로 `sudo xoc update --source` → 종료 코드 0, `"status": "installed"`, `/opt/xocrange/current`가 `RELEASE.json`의 `source_digest`(`b52490c4…`)를 가리킨다. Windows 컨테이너는 업데이트 중 계속 실행되었다.
- 같은 Core에서 `sudo xoc update --source "$HOME/xoc-release-test/xocrange-core-20261205-27b13c4"`(압축을 푼 폴더, `.git` 없음) → 종료 코드 0, `"status": "installed"`, 단계 `source-snapshot`~`image-build`~`acceptance`~`siem-ui-acceptance`~`release-inventory` 통과. `/opt/xocrange/current`가 `RELEASE.json`의 `source_digest`(`b2cc3daa…`)를 가리킨다. 선택 구성 16개(`target-dvwa`·`office-pc` 포함)가 전후 같다. `xocrange-core`·`xocrange-collector` active.
- Windows 컨테이너 `xoc-windows01`(라벨 `io.xocrange.optional=windows`)은 업데이트 중 계속 실행되었다. 시작 시각이 전후 모두 `2026-12-05T12:13:19Z`로 같다(재시작 없음).

### 코드 존재(실행하지 않음)

- (2026-12-06 확인됨: 개발 VM의 Ubuntu 26.04·zlib 1.3.1에서 `6625b74`를 빌드해 공개 파일과 같은 SHA-256 `f7fe7ea6…66773`을 얻었다. 다른 zlib 버전은 확인하지 않았다.)
- 1권 시점의 이전 Core(다른 커밋)에서 이 릴리스로 올리는 업데이트. 테스트 Core는 이미 같은 커밋이라 같은 릴리스로 다시 설치하는 경로만 실행했다.
- 릴리스 파일로 새로 설치(`tar xzf` 뒤 `sudo bash install.sh`). `install.sh`는 폴더에 `src/xocrange/planner.py`가 있으면 내려받지 않고 그 폴더를 쓰지만, 이 경로는 실행하지 않았다.
