# Kestrel v3.2.6 — единый аудит и вердикт выпуска

> Сводный документ для релиза **v3.2.6 / Wire v4**. Он объединяет release/QA
> review, crypto/system review и краткую историю проверок v3.0.1 и v3.1.0.
> Статусы и метрики относятся к текущему рабочему дереву; исходники Rust в
> рамках уборки не менялись.

## 1. Паспорт релиза и вердикт

### 1.1. Паспорт

| Поле | Значение |
|---|---|
| Релиз | `v3.2.6`, Wire v4 |
| Версия workspace | `3.2.6`, edition 2024, Rust 1.100.0 |
| Совместимость | v3.2.0–v3.2.5 в обеих ролях; Wire v3 (`v3.1.x`) требует обновления обоих концов |
| Production Rust LoC | **5178 / 5200** |
| Test Rust LoC + fuzz | **2250 / 2250** |
| Тесты workspace | **115 / 115**, ошибок нет |
| Fuzz targets | 11, все цели компилируются |
| `WIRE_VERSION` | 4; сохранены 13 меток `Kestrel-v4/*` |
| `unsafe` в коде проекта | 0; действует `#![forbid(unsafe_code)]` |
| Production convenience panics | 0 `.unwrap()`, `.expect()`, `todo!()`, `unimplemented!()` |
| Решение | **GO для проверенного Linux/netns сценария; готово к подготовке commit/push** |

### 1.2. Сводная матрица

| Группа | Количество | Состояние в v3.2.6 |
|---|---:|---|
| CRITICAL | 0 | Не обнаружено в текущем срезе |
| HIGH-01 | 1 | Исправлено ограничением admission и фазированным maintenance |
| MED-01…05 | 5 | Исправлены; подтверждены тестами и проверкой кода |
| LOW-01…10 | 10 | 8 исправлены; `LOW-01` и `LOW-08` намеренно отложены в Wire v5 |
| MEDIUM-01…04 | 4 | Исправлены в скриптах, CI и QA |
| LOW-01…06 (сборка/QA) | 6 | Исправлены или закрыты документированием |
| INFO-01…06 | 6 | Учтены в документации, шаблонах и упаковке |

**Вердикт.** Wire v4 не менялся: формула начального stealth-тега сохранена
для совместимости, а `ek_id` связывается полным transcript hash. Локальный
приёмочный прогон дал `FAIL_COUNT=0`, 115 тестов и значения LoC выше. Не следует
выдавать этот результат за независимый human-аудит или WAN/DPI-кампанию: такие
ограничения перечислены в [`docs/VERIFICATION.md`](docs/VERIFICATION.md) и
[`docs/TECH_DEBT.md`](docs/TECH_DEBT.md).

## 2. Карта связей, сборки и доверия

### 2.1. Граф сборки

Прямые зависимости workspace и отдельного fuzz workspace:

```mermaid
flowchart LR
    CLI["kestrel-cli: kestrel / kestreld / proxy"] --> T[kestrel-transport]
    CLI --> U[kestrel-tun]
    CLI --> S[kestrel-stealth]
    CLI --> K[kestrel-crypto]
    T --> S
    T --> K
    S --> K
    U --> K
    T -. test-support .-> U
    F["fuzz workspace"] --> T
    F --> S
    F --> K
    F --> U
```

Основной workspace исключает `fuzz/`; у fuzz есть собственный `Cargo.toml` и
`Cargo.lock`. CI форматирует и компилирует оба графа с `--locked`. Пакет аудита
собирается [`scripts/create_audit_package.sh`](scripts/create_audit_package.sh)
и содержит исходники, lock-файлы, документацию, проверки и нормализованный SBOM.

### 2.2. Data plane

```text
TUN / SOCKS5 / HTTP CONNECT
  -> OsTun::recv_packet или proxy::Network::recv
  -> valid_packet_in -> extract_addrs -> AllowedIps::route_out
  -> ClientTransport::send
       -> Session::seal (directional AEAD, replay-safe sequence)
       -> masked UDP header -> key_hint -> FecEncoder -> pacer -> UDP
  -> ServerTransport::receive_datagram
       -> key lookup -> unmask -> AEAD/FEC -> AllowedIps::allows_in
       -> OsTun::send_packet или userspace TCP/IP stack
```

Серверный UDP-приём использует восемь буферов по 2048 байт, отбрасывает
`MSG_TRUNC`, ограничивает один FEC-декодер 16 группами и 256 KiB полезных
буферов. TCP fallback использует TLS-shaped records, bounded reader и отдельную
эпоху; TCP и UDP не делят необработанные буферы.

### 2.3. Control и state plane

```text
TCP listener -> StealthServer::handle
  -> bounded ClientHello -> PSK tag / replay filter / quotas
  -> X25519 + ML-KEM -> transcript confirmation -> assign frame
  -> Server::register -> IpPool + AllowedIps + transport peer

UDP/TCP data -> Session (check -> AEAD -> commit)
  -> rekey 0x52 / authenticated ACK 0x09 -> current + grace epoch
  -> migration 0x4D -> old-master proof -> owner/lease transfer
  -> maintenance/reap -> bounded polling and stale cleanup
```

Клиентские состояния: `Config → Handshake → Assigned → UDP_ACTIVE`, переход в
`TCP_FALLBACK` при деградации UDP, возврат через authenticated Pong, затем
`Reconnect` или `Stopping`. Реконнект является отдельным retry-состоянием и не
останавливает обработку forwarding, probes и signals.

### 2.4. Границы доверия

| Граница | Защита | Остаток |
|---|---|---|
| Сеть → TCP parser | лимит записи, таймаут, bounded fallback, PSK-tag до decapsulation | длины, timing и endpoint видимы пассивному наблюдателю |
| UDP header → peer | `key_hint`, masking, replay check, AEAD | стабильный 8-байтовый hint коррелирует эпоху |
| Plaintext → TUN | `extract_addrs`, `AllowedIps`, forbidden destinations | extension headers намеренно fail-closed; общая PSK-модель остаётся риском |
| Config/URI → процесс | `0600`, non-symlink, `O_NOFOLLOW`, descriptor check, redacted Debug | parent directories должны быть защищены оператором |
| Process → OS | RouteGuard, nft kill-switch, sysctl/DNS rollback, systemd cleanup | SIGKILL/OOM требует внешнего cleanup hook |
| Artifact → recipient | lock-файлы, SHA-256, cosign, SBOM, target-specific provenance | публикация и независимая проверка остаются действиями владельца релиза |

## 3. Единый реестр находок

Статус каждой строки выражен явно. Одинаковые номера `LOW-*` в двух исходных
аудитах помечены областью (`crypto/system` и `build/QA`), чтобы не терять
источник и не объединять разные дефекты.

### 3.1. Crypto/system audit

| ID | Находка | Статус v3.2.6 | Файл или доказательство |
|---|---|---|---|
| `HIGH-01` | Агрегатное исчерпание памяти/CPU валидированным клиентом | **ИСПРАВЛЕНО в v3.2.6** | `crates/kestrel-cli/src/bin/kestreld.rs`, `crates/kestrel-transport/src/lib.rs`: лимит 1024 записей до выделения и 8 фаз maintenance |
| `MED-01` | Три replay подряд вызывали reconnect | **ИСПРАВЛЕНО в v3.2.6** | `crates/kestrel-cli/src/bin/kestrel.rs`: Replay не входит в AEAD retry counter |
| `MED-02` | Истёкшая old-эпоха оставляла pending rekey | **ИСПРАВЛЕНО в v3.2.6** | `crates/kestrel-transport/src/lib.rs`: pending очищается после grace; новый rekey возможен |
| `MED-03` | Производные ключи и PQ-временные буферы не очищались явно | **ИСПРАВЛЕНО в v3.2.6** | `crates/kestrel-crypto/src/lib.rs`: zeroizing session builder, KDF и ML-KEM buffers |
| `MED-04` | PSK клиента оставался в `ClientConfig` после drop | **ИСПРАВЛЕНО в v3.2.6** | `crates/kestrel-cli/src/lib.rs`: cleanup PSK и redacted Debug |
| `MED-05` | `reconnect().await` блокировал select/forwarding | **ИСПРАВЛЕНО в v3.2.6** | `crates/kestrel-cli/src/bin/kestrel.rs`: retry/backoff обслуживается как отдельное состояние |
| `LOW-01` | `ek_id` не включён в начальный Wire v4 stealth-tag | **ОТЛОЖЕНО в Wire v5** | `crates/kestrel-stealth/src/lib.rs`; v4 formula сохранена для v3.2.0–v3.2.5, план в `docs/TECH_DEBT.md` |
| `LOW-02` | Data flags не должны приниматься как неаутентифицированный вариант | **ИСПРАВЛЕНО в v3.2.6** | `crates/kestrel-transport/src/lib.rs`: recovery получает `flags: 0`, nonzero data flags дают `Format` |
| `LOW-03` | Replay TCP control закрывал peer | **ИСПРАВЛЕНО в v3.2.6** | `crates/kestrel-cli/src/bin/kestreld.rs`: replay-control non-fatal |
| `LOW-04` | Окно mode socket и проверка только UID | **ИСПРАВЛЕНО в v3.2.6** | `crates/kestrel-cli/src/bin/kestreld.rs`: mode до публикации, UID+GID peer credentials |
| `LOW-05` | TOCTOU между проверкой и чтением конфига | **ИСПРАВЛЕНО в v3.2.6** | `crates/kestrel-cli/src/lib.rs`: `O_NOFOLLOW`, metadata открытого descriptor и чтение из него |
| `LOW-06` | IPv6 extension headers и IPv4-compatible destination обходили ACL | **ИСПРАВЛЕНО в v3.2.6** | `crates/kestrel-tun/src/lib.rs`, `crates/kestrel-cli/src/lib.rs`: whitelist `next_header` `6 | 17 | 58`, `to_ipv4()` для ACL |
| `LOW-07` | Внешний proxy bind и UDP ASSOCIATE без достаточной привязки | **ИСПРАВЛЕНО в v3.2.6** | `crates/kestrel-cli/src/proxy.rs`: loopback default, explicit `KESTREL_PROXY_EXTERNAL=1`, peer IP/port pin |
| `LOW-08` | Открытый стабильный `key_hint` коррелирует сессию | **ОТЛОЖЕНО в Wire v5** | `crates/kestrel-transport/src/lib.rs`; новый lookup/ephemeral hint требует версии провода |
| `LOW-09` | PSK до валидации мог попасть в `sed`-подстановку URI | **ИСПРАВЛЕНО в v3.2.6** | `scripts/install.sh`: hex validation до replacement |
| `LOW-10` | `adopt()` мог терять временный IP TCP link | **ИСПРАВЛЕНО в v3.2.6** | `crates/kestrel-cli/src/bin/kestreld.rs`: owner transfer, lease release и pool accounting |

Положительные свойства этого аудита: transcript binding, directional AEAD/FEC,
`check → AEAD → commit`, bounded relay, replay window, отсутствие собственного
`unsafe`, redacted secrets, signed installer, SBOM/provenance и документированный
shared-PSK residual.

### 3.2. Build/QA audit

| ID | Находка | Статус v3.2.6 | Файл или доказательство |
|---|---|---|---|
| `MEDIUM-01` | Один `recv()` мог получить неполный SOCKS5 reply | **ИСПРАВЛЕНО в v3.2.6** | `scripts/test_proxy.py`: дочитывание до полного размера с общим deadline, EOF и timeout |
| `MEDIUM-02` | Две архитектуры перезаписывали provenance | **ИСПРАВЛЕНО в v3.2.6** | `.github/workflows/release.yml`: `<artifact>.provenance.json`, четыре subjects и SHA-256 |
| `MEDIUM-03` | Тест status был привязан к literal версии | **ИСПРАВЛЕНО в v3.2.6** | `crates/kestrel-cli/src/bin/kestreld.rs`: `env!("CARGO_PKG_VERSION")`; оба binary имеют `--version` |
| `MEDIUM-04` | `child.kill()` обрывал LLVM profile клиента | **ИСПРАВЛЕНО в v3.2.6** | `crates/kestrel-cli/tests/proxy.rs`: SIGTERM и успешный `wait()` |
| `LOW-01` (QA) | `KESTREL_MBPS` не задаёт client pacing | **ИСПРАВЛЕНО в v3.2.6** | `README.md`, `server.toml.example`, `scripts/install.sh`: legacy server field явно описан |
| `LOW-02` (QA) | Отдельный fuzz workspace расходился с fmt и budget | **ИСПРАВЛЕНО в v3.2.6** | `fuzz/`, `CONTRIBUTING.md`, workflow: отдельный fmt и общий test budget |
| `LOW-03` (QA) | Lock-файлы имели разные версии общих зависимостей | **ИСПРАВЛЕНО в v3.2.6** | `Cargo.lock`, `fuzz/Cargo.lock`: согласованные Linux package versions |
| `LOW-04` (QA) | `test_netns.sh` удалял namespace раньше ручной команды | **ИСПРАВЛЕНО в v3.2.6** | `scripts/test_netns.sh`: команда выполняется внутри lifetime namespace |
| `LOW-05` (QA) | `MULTI_ASSIGN` парсил старый формат лога | **ИСПРАВЛЕНО в v3.2.6** | `scripts/combat_test.sh`: IPv4 берётся из `ip -j -4 addr` второго TUN |
| `LOW-06` (QA) | Audit package был неполным и ссылался на exact commit неверно | **ИСПРАВЛЕНО в v3.2.6** | `scripts/create_audit_package.sh`, `.github/workflows/release.yml`: полный tracked source set и commit links |
| `INFO-01` | Feature-gated test support не был описан в split accounting | **ИСПРАВЛЕНО в v3.2.6** | `CONTRIBUTING.md`: зафиксирована граница первого `#[cfg(test)]` |
| `INFO-02` | Binary version нельзя было получить без config | **ИСПРАВЛЕНО в v3.2.6** | `crates/kestrel-cli/src/bin/kestrel.rs`, `kestreld.rs`: `#[command(version)]` |
| `INFO-03` | Generated и packaged systemd units отличались | **ИСПРАВЛЕНО в v3.2.6** | `scripts/install.sh`, `deploy/kestreld.service`: согласованы `ExecStartPre` и `KillSignal` |
| `INFO-04` | Inventory package не включал служебные исходные файлы | **ИСПРАВЛЕНО в v3.2.6** | `scripts/create_audit_package.sh`: `.gitignore`, `.tokei.toml`, audit и verification docs |
| `INFO-05` | SBOM root name зависел от каталога checkout | **ИСПРАВЛЕНО в v3.2.6** | `scripts/create_audit_package.sh`: нормализованное имя компонента `kestrel` |
| `INFO-06` | Issue/PR templates содержали устаревшие бюджеты | **ИСПРАВЛЕНО в v3.2.6** | `.github/ISSUE_TEMPLATE/feature_request.yml`, `.github/PULL_REQUEST_TEMPLATE.md`, `CONTRIBUTING.md` |

## 4. Жизненный цикл, Wire v4 и асинхронность

### 4.1. Клиент/сервер

| Фаза | Клиент | Сервер |
|---|---|---|
| Handshake | ClientHello, confirm, ServerHello, assign, создание transport | bounded listener, PSK/replay/quota, decapsulation, регистрация peer |
| Assigned | TUN/proxy, ACL, UDP send/receive, probes | UDP batch, FEC, ACL и outbound к TUN |
| Failover | quality monitor → TCP handshake → migration proof | проверка old-master proof, owner/lease transfer, TCP reader |
| Rekey | `0x52`, retries, ACK, current/grace epochs | symmetric control, hint index, expiry pending state |
| Reconnect | backoff в отдельном retry state, новая assignment | старый peer/lease cleanup и новый CID |
| Stop | SIGINT/SIGTERM, RouteGuard/drop, cleanup hook | socket unlink, forwarding/nft cleanup, stale peer reap |

### 4.2. Симметрия Wire v4

| Параметр | Отправитель | Получатель | Итог |
|---|---|---|---|
| Directional keys/salts | `initiator=true/false` | зеркальная роль | PASS |
| Nonce/sequence | `Session::seal` | replay check → open → commit | PASS |
| UDP hint/header | old/current epoch lookup | unmask и candidate collision handling | PASS; `LOW-08` — Wire v5 |
| Data AAD | `flags=0`, CID, sequence | восстановленный header с `flags=0` | PASS; nonzero flags reject |
| FEC | 8 data + parity, directional key | `on_data`/`on_fec`, recovered sequence | PASS в обеих ролях |
| Migration | new-session AEAD + old-master proof | constant-time proof и ownership | PASS |
| Rekey | `0x52` + authenticated `0x09` | retry/overlap/current+grace | PASS; total loss может потребовать reconnect |

### 4.3. Асинхронность и владение

- write locks peer registry освобождаются перед AEAD и I/O;
- `OsTun` reader/writer разделены, TCP writer сериализуется отдельным mutex;
- blocking `ip`/`nft`/`sysctl`/`resolvectl` выполняются через `spawn_blocking` и
  GNU `timeout`;
- reconnect/backoff, probes, forwarding и signal futures не блокируют друг друга;
- FEC и TCP record buffers имеют bounded ownership, а старые epochs и секреты
  очищаются при переходе или drop.

## 5. Инструментальный анализ

| Инструмент | Результат v3.2.6 |
|---|---|
| `bash scripts/check_loc.sh` | **5178 / 5200 production**, **2250 / 2250 test** |
| `cargo test --workspace --locked` | **115 / 115**, 0 failed, 0 ignored |
| `cargo fmt --all -- --check` | PASS |
| `cargo fmt --manifest-path fuzz/Cargo.toml --all --check` | PASS |
| `cargo audit` | 0 известных уязвимостей |
| `cargo deny check` | advisories, bans, licenses, sources PASS |
| `shellcheck scripts/*.sh` | PASS |
| `cargo llvm-cov` | **84,20% line coverage** по workspace Rust sources |
| Fuzz compile | 11/11 targets |
| Wire/network QA | `FAIL_COUNT=0`, mixed Wire v4 и rootless proxy PASS |

Метрика LoC использует неизменённый `scripts/check_loc.sh`; запас production
составляет 22 строки, test budget исчерпан. Ни один временный capture, log или
PoC не является частью репозитория.

## 6. Непокрытые стыки и cargo-fuzz

| Стык | Почему важен | Предложение |
|---|---|---|
| FEC × old epoch | reorder и rekey могут пересекаться | `fuzz_rekey_transport_interleave`: data/FEC/ACK/grace operations |
| replay admission × concurrent handshake | read-before-insert может дать гонку | `fuzz_quota_generation_race`: 256 concurrent ClientHello |
| adopt × kick/remove/reap | ownership и lease должны оставаться согласованными | `fuzz_pool_lifecycle`: register/adopt/disconnect/kick/reap |
| RouteGuard × panic/cancellation | rollback зависит от порядка OS-команд | stateful harness с injected command failures |
| IPv6 ACL × extension chain | whitelist сейчас fail-closed, будущие расширения опасны | `fuzz_acl_extension_headers`: effective destination invariant |
| proxy parser × forbidden destination | hostname, IPv4/IPv6 и partial reads | `fuzz_proxy_request`: no forbidden connect, bounded bytes |
| control JSON × unknown command | ответ и размер должны быть bounded | `fuzz_control_json`: ≤4096 bytes, no panic |
| config drop × secret lifetime | zeroization трудно наблюдать обычным тестом | allocator/canary test и проверка `Drop` contracts |

Кампании следует запускать на всех 11 существующих целях и новых stateful
targets с corpus для `0x1A`, `0x4D`, `0x52`, FEC lens/sequence, IPv6 headers и
4096-байтовых control messages. Длительный WAN, ARM и независимый human-аудит
остаются отдельными задачами.

## 7. История ранних аудитов

| Срез | Wire | Метрики | Главное решение |
|---|---:|---|---|
| v3.0.1 (`ed5ed9b`, 2026-12-10) | 3 | 71 тест, 4979 / 1968 LoC | NOT PRODUCTION READY: migration, FEC, reconnect ownership, Bloom и release metadata имели блокирующие замечания |
| v3.0.2 (`c03dc65`, 2026-12-11) | 3 | 76 тестов, 4998 / 1972 LoC | P0 wave: закрыты основные V304 defects, добавлены PoC и bounded cleanup; остатки перенесены в следующий цикл |
| v3.1.0 | 3 | 94 теста, 5161 / 2247 LoC | Закрыты семь подтверждённых V304 P0/P1; combat `FAIL_COUNT=0` |
| v3.1.1 | 3 | 99 тестов, 4925 / 1999 LoC | Дефрагментация, FEC/resource limits, IHL, config permissions, bounded system commands |
| v3.2.0 | 4 | 107 тестов, 5112 / 2149 LoC | Wire v4, migration proof, TCP/UDP rekey ACK, IPv6 outer endpoint |
| v3.2.2 | 4 | 109 тестов, 4815 / 2199 LoC | Batch UDP, borrowed buffers, FEC/fuzz/Miri и asymmetric traffic |
| v3.2.4 | 4 | 114 тестов, 5011 / 2220 LoC | Unix control socket, live KEM/PSK rotation, metrics, `/16` pool |
| v3.2.5 | 4 | 115 тестов, 5180 / 2238 LoC | Rootless SOCKS5/HTTP, Docker, OpenWrt и audit package |
| **v3.2.6** | **4** | **115 тестов, 5178 / 2250 LoC** | Исправления release/crypto/system/QA; два Wire v5 residuals явно зарегистрированы |

Подробный приёмочный протокол и компактные summaries всех промежуточных
релизов находятся в [`docs/VERIFICATION.md`](docs/VERIFICATION.md). Коммит и
push не выполнялись; после финальных команд рабочее дерево можно передать на
обычный review/commit/push процесс.
