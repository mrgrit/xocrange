# 운영자 설정 파일 (`/etc/xocrange/settings.toml`)

운영자가 바꿀 만한 한도를 코드에서 빼서 설정 파일 하나로 관리한다. 구현은 `src/xocrange/settings.py`다.

## 동작 원칙

- 파일이 없거나 키가 없으면 기본값을 쓴다. 기본값은 이 변경 전 코드에 있던 값과 같다. Community는 파일 없이 동작한다.
- 설치(`install.sh`)는 파일이 없을 때만 모든 키를 기본값으로 적어 만든다. 운영자가 고친 파일은 덮어쓰지 않는다.
- 다음 경우에는 거부한다. 값을 범위 안으로 맞춰 넣지 않는다.
  - 모르는 키
  - 정수가 아닌 값
  - 허용 범위를 벗어난 값
  - 심볼릭 링크인 파일
  - root가 아닌 사용자가 소유한 파일
  - 그룹이나 다른 사용자가 쓸 수 있는 파일
- 파일이 잘못되어 있으면 설치·업데이트가 시작 단계(`settings init`)에서 멈춘다. 아무것도 바꾸기 전에 멈춘다.
- 보안 경계값은 설정으로 빼지 않고 코드에 그대로 둔다. 요청 본문 상한, 세션과 로그인 제한, 프로토콜 프레임 크기, 계약 최대값이 여기에 속한다.

## 명령

| 명령 | 하는 일 |
|---|---|
| `sudo xoc settings show` | 키마다 현재값, 기본값, 단위, 범위, 출처(file/default), 적용 방법을 보여 준다 |
| `sudo xoc settings check` | 파일을 검사한다 |
| `sudo xoc settings init` | 파일이 없으면 기본값으로 만든다 |
| `sudo xoc settings apply` | `platform`·`collector` 항목을 반영한다. 플랫폼 설정을 다시 쓰고 플랫폼 컨테이너와 수집기를 재시작한다 |

적용 방법(`applies`)은 네 가지다.
- `immediate`: 다음 작업부터 바로 쓴다.
- `collector`: `systemctl restart xocrange-collector`를 하거나 `xoc settings apply`를 실행한다.
- `platform`: `xoc settings apply`를 실행한다.
- `install`: 다음 설치·업데이트 때 쓴다.

어느 경우든 `xoc update`가 필요 없다.

## 1차 키 (구현, 단위 테스트 `tests/test_settings.py`)

| 키 | 기본값 | 범위 | 적용 | 이전 위치 |
|---|---|---|---|---|
| `content.course_package_max_mib` | 512 | 16–8192 | immediate | `academy_content.py` |
| `content.course_asset_max_mib` | 8 | 1–256 | immediate | `academy_content.py` (스크린샷 1장) |
| `content.content_module_max_mib` | 512 | 16–8192 | immediate | `content_module.py` `MAX_EXPANDED` |
| `content.content_file_max_mib` | 8 | 1–256 | immediate | `content_module.py` `MAX_FILE` |
| `content.module_install_max_mib` | 512 | 16–8192 | immediate | `lifecycle.py` (`xoc module add`) |
| `siem.days` / `archive_days` / `index_days` | 1 / 2 / 7 | 1–90 / 1–90 / 1–365 | collector | `retention.py` `DEFAULT` |
| `siem.ingest_gib` / `database_gib` / `reserve_mib` | 24 / 32 / 2048 | 1–1023 / 2–1024 / 256–65536 | collector | `retention.py` `DEFAULT` |
| `academy.image_quota_mib` | 512 | 64–16384 | platform | `components/platform/control/academy.py` |
| `academy.revision_storage_mib` | 256 | 64–16384 | platform | 같은 파일 |
| `academy.records_per_user` | 2000 | 100–100000 | platform | 같은 파일 |
| `install.siem_backlog_stall_minutes` | 15 | 5–240 | install | `scripts/verify-siem.py`, `verify-siem-ui.py` |
| `install.siem_backlog_max_hours` | 4 | 1–24 | install | `scripts/verify-siem.py` |

보존 정책 우선순위:
- 예전 설치본의 `/var/lib/xocrange/siem/retention.json`이 있으면 그 파일이 `siem.*`보다 우선한다. `xoc settings show`가 이 사실을 알려 준다.
- 설정 파일은 설치된 저장소(`/var/lib/xocrange/siem`)에만 적용된다. 테스트용 저장소나 복사본은 기본값을 쓴다.

플랫폼 한도는 플랫폼 설정(`config.json`)의 `limits`로 컨테이너에 전달된다. `config.json`에 `limits`가 없으면 컨테이너는 예전 값(512 MiB, 256 MiB, 2000)을 쓴다.

교재 작성 도구 `contents/scripts/content-module.py`와 `replace-asset.py`는 스크린샷 8 MiB 검사를 따로 갖고 있다. `content.course_asset_max_mib`를 올리면 이 두 도구도 같이 고쳐야 한다.

## 2차 후보 (코드에 남아 있음, 아직 설정 아님)

미니PC(N95, 16 GB, NVMe) 기준으로 우선순위를 매겼다.

1. **OpenSearch 힙 `-Xms2g -Xmx2g`**: `components/siem-ui/compose.yaml:16`. 계약 조각 `contracts/siem-ui-compose-fragment.json:24`에도 고정되어 있어서, 계약 버전과 함께 바꿔야 한다. 16 GB 장비에서 메모리를 정하는 가장 큰 값이다.
2. **업데이트 복구 지점 범위**: 2026-11-29 `.100` 기준 복구 지점 16 GB 가운데 11.7 GB가 인덱서 데이터였다. SIEM DB는 1일만 보존하고 인덱스는 7일을 보존하므로, 인덱스는 DB에서 다시 만들 수 없다. 복구 지점에서 인덱스를 빼려면 정책 결정이 필요하다.
3. **수집기 한 주기의 Sysmon 읽기 예산(5초, 4096건)**: `collector.py:411-415`. 밀린 기록을 처리하는 속도를 정한다.
4. **gunicorn `--workers 2 --threads 2 --timeout 30`**: `components/platform/start.py:26`. 이 타임아웃은 Apache 30초, RPC 25초, 브로커 30초, 장비 명령 20초와 한 줄로 이어져 있어서 같이 바꿔야 한다.
5. **Wazuh `ossec.conf`**: syscheck 43200초, syscollector 1시간, 로그 회전 10M, 대기열 131072. 이미지에 들어가 있어서, 바꾸려면 템플릿으로 만들어야 한다.
6. **osquery 스케줄**(60초/30초)과 로그 회전 크기(8 MiB × 3).
7. **화면 갱신 주기**: 대시보드 15초, 시설 5초. 브라우저 JS에 있다.
8. **보안 민감 항목(설정으로 빼려면 별도 결정 필요)**: 세션 유휴 15분·최대 8시간, 로그인 실패 제한, 비밀번호 최소 14자, 요청 본문 750000 바이트. 750000은 ModSecurity와 플랫폼이 같은 값을 가져야 한다.

9. **장비 로그 회전 32 MiB / 24시간**: `log_maintenance.py` `LIMIT`, `MAX_AGE`. 디스크 사용량에 영향이 있다.
10. **주기 타이머**: 로그 정리 1분(`install-operations.sh`), 운영 점검 2분(`install.sh`), 레지스트리 관찰 15초(`install-registry.sh`).
11. **TLS 인증서 갱신 시점**: 만료 30일 전(`ui_setup.py`).
12. **`/etc/xocrange/osquery.conf`, `sysmon.xml`**: 2026-11-29부터 dpkg conffile처럼 동작한다(`scripts/install-telemetry.sh` `install_conffile`). 운영자가 고친 파일은 업데이트에서 보존하고, 새로 배포되는 버전은 옆에 `.dist`로 둔다. 고치지 않은 파일만 새 버전으로 바뀐다. 기록이 없는 예전 설치본은 첫 업데이트 때 한 번 교체하고, 이전 파일을 `.previous`로 남긴다. 샌드박스에서 함수만 확인했고, 실제 설치에서는 아직 확인하지 않았다.

auditd 재개 여유 공간(`log_maintenance.py`)은 원래 SIEM 여유 공간과 같은 값이라는 주석이 있었는데도 2 GiB로 따로 고정되어 있었다. 이번에 `siem.reserve_mib`를 따르도록 고쳤다.

설정으로 빼지 않는 값:
- 계약값: 증거 조회 한도 `evidence.py` `MAX_*`(C5/M15 계약), `documents.py` 1 MiB, 프로토콜 프레임 크기.
- 화면 표시 한도: `network_view.py` 64.
- 라이선스 정책: `entitlements.py` 유예 14일(ADR 0011).
- 업데이트 여유 공간 계산식: `operations.py`. 복원에 필요한 안전 여유다.

컨테이너 쪽 전체 목록은 2026-11-29 조사 결과(이 문서 작성 시점)로, 약 90곳이다. 2차 작업 때 이 목록에서 고른다.
