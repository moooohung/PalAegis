# PalAegis

ARM64 Linux 환경(Box64)에서 실행되는 Palworld 전용 서버용 서버 측 안티치트 엔진입니다.

- **비공식 프로젝트**: Pocketpair 및 Palworld 공식 팀과 무관한 비공식 프로젝트입니다.
- **유지보수 상태**: 소유자가 운영하던 서버는 현재 종료된 상태이며, 상시 유지보수되지 않습니다.
- **라이선스**: 아직 라이선스를 정하지 않았습니다. 정해질 때까지 사용·복제·배포를 허락하지 않습니다.

## 구조: 훅(Hook)과 판정(Judge)의 분리

PalAegis는 저수준 인터셉트 계층과 판정/정책 계층을 분리해 동작합니다.

1. **훅 계층 (`pal_aegis_shim.c` -> `libpal_aegis_shim.so`)**
   - `BOX64_LD_PRELOAD`로 `PalServer-Linux-Shipping`(x86_64) 프로세스에 주입됩니다.
   - AOB 패턴 및 오프셋 기반으로 RPC/이벤트 진입점과 `sendto`(Steam/A2S 쿼리) 등을 후킹합니다.
   - 이벤트 메타데이터를 추출해 Unix Domain Socket(UDS)과 링 버퍼를 통해 Go 데몬으로 전달하고, 고위험 액션은 정책에 따라 차단/통과합니다.
2. **판정 계층 (`palaegis-go/`)**
   - UDS IPC 서버로 훅 이벤트를 수신합니다.
   - 전투/이동/컨테이너/가판대/길드/채팅/세이브 감사를 수행하고, REST API 및 Discord 웹훅으로 알림·조치를 실행합니다.
   - `palaegis_status.json` 상태를 기록하고, 레이드 디렉터(`raid_director.go`)로 방어 스냅샷을 동기화합니다.

## 주요 검사 항목

- **전투/데미지 (`combat.go`)**: 비정상 과도 데미지, 연사(최소 공격 간격), 킬오라(100ms당 최대 타겟), 비정상 즉사 RPC 호출 탐지
- **이동 (`movement.go`)**: 비정상 이동 속도/텔레포트(패스트 트래블·리스폰 유예 구간 반영)
- **컨테이너/상호작용 (`container.go`)**: 길드 격리 위반, 상자·드롭·보물 상호작용 거리 초과
- **가판대/드롭 (`booth.go`)**: 적정가 미만 거래 등록 차단, 팰 바닥 드롭 차단
- **세이브 감사 (`save_auditor.go`)**: 아이템 스택 초과/급증, 재화(골드·도그코인) 급증, 팰 스탯(레벨/랭크/IV/영혼 강화/타워 보스/금지 패시브) 규칙 검사
- **채팅/닉네임 (`ipc/server.go`, `pal_aegis_shim.c`)**: 관리자 비밀번호 채팅 유출 방지, 메시지 길이 제한, 사칭 닉네임 차단
- **기지/월드 (`pal_aegis_shim.c`)**: 오브젝트 해체 속도 제한, 벌목/맵 오브젝트 파괴 속도 제한

## 빌드 방법

### 1. Go 판정 엔진 (ARM64 Linux)

```bash
cd palaegis-go
GOOS=linux GOARCH=arm64 go build -o palaegis-arm64 ./cmd/palaegis
```

### 2. C 심 (`libpal_aegis_shim.so`, x86_64 Linux)

ARM64 Linux 호스트에서 x86_64 크로스 컴파일러가 필요합니다.

```bash
sudo apt-get update && sudo apt-get install -y gcc-x86-64-linux-gnu libc6-dev-amd64-cross
./build_shim.sh
```

`scripts/PalServer-arm64.sh`는 심 주입 시 `PalServer-Linux-Shipping`의 SHA-256 해시를 검증한 뒤 실행합니다. 게임 서버 버전이 바뀌면 `pal_aegis_shim.c`의 오프셋/AOB 패턴과 스크립트의 해시값을 함께 갱신해야 합니다.

## 설정 방법 (`config.example.json`)

1. `config.example.json`을 `config.json`으로 복사합니다.
   ```bash
   cp config.example.json config.json
   ```
2. 다음 항목을 환경에 맞게 채웁니다.
   - `rest_api.password`: Palworld REST API 관리자 비밀번호 (또는 환경 변수 `PALAEGIS_REST_PASSWORD` / `ADMIN_PASSWORD` 사용)
   - `discord.webhook_url`: 알림용 Discord 웹훅 URL (또는 환경 변수 `PALAEGIS_DISCORD_WEBHOOK` / `DISCORD_WEBHOOK_URL` 사용)
   - `admin_whitelist`: 예외 처리할 관리자 Steam ID 목록 (예: "steam_00000000000000000")
   - `save_audit.save_watch_dir`: 감시할 월드 세이브 디렉터리 경로
   - `ipc.uds_socket_path`: UDS 소켓 경로 (기본값: `/palworld/security/pal_aegis.sock`)
   - `welcome_announcement.messages`: 접속 환영 문구
3. `docker-compose.yml` 사용 시 `SERVER_NAME`, `SERVER_DESCRIPTION`, `ADMIN_PASSWORD`, `PUBLIC_IP`를 본인 서버 값으로 교체합니다.
4. `palworld-security.service` 사용 시 `User`, `WorkingDirectory`, `ExecStart`를 설치 경로에 맞게 수정합니다.

## 공개 저장소에서 제외된 항목 및 외부 의존성

- **`cmd/palsav-extractor`**: Oodle Kraken 압축 해제를 외부 라이브러리(`libooz`)에서 링크해야 하지만, 저장소에 해당 소스나 라이선스 고지가 없어 제외했습니다. 세이브 압축 해제가 필요하면 사용자가 적법한 라이선스의 `libooz` 호환 구현 또는 zlib(`PlZ`) 경로를 직접 연결해야 합니다.
- **`cmd/palrecall`, `cmd/palrestore`**: 레거시 코드 및 외부 `libooz` 링크 의존성이 있어 제외했습니다. `save_auditor.go`는 선택적으로 `PATH`의 `palaegis-recall` 바이너리를 호출할 수 있으나, 없어도 기본 감시 기능은 동작합니다.
- **자동 격리 몰수 스크립트**: `coordinator.go`는 서버 정지 시 `docker exec palworld-server-tool ... /game/scripts/purge_quarantine.py`를 호출하며, `PalServer-arm64.sh`는 `security/palaegis-preboot.sh`가 존재할 경우 실행합니다. 해당 보조 스크립트들은 이 저장소에 포함되어 있지 않습니다.
- **`Discord/`**, **`pal_chat/`**, **`cmd/palaegis-a2s/`**, **`palaegis-a2s.service`**, 빌드된 바이너리, 기존 `config.json` 및 개발용 테스트 스크립트는 공개 대상에서 제외했습니다.
