# Приёмка Этапа 1 — Kestrel v3.2.0

Дата: **2026-12-13**. Основание: [Этап 1 утверждённого плана](ROADMAP_V325.md#этап-1--v320--протокольный-апгрейд-и-криптографическое-закрытие-долгов-wire-v4).
База изменений: `ebc8e5ec817e3d54bf2d1856f9a0386b58094e42` — завершённый Этап 0,
v3.1.1. Проверено локальное незакоммиченное состояние на Linux с Rust/Cargo
**1.100.0**.

Реализован **Wire v4**, несовместимый с Wire v3 (`v3.1.x`): клиент и сервер
нужно обновлять одновременно. Итоговые Rust-проверки: **107 passed, 0 failed,
0 ignored**, **5112 production / 2149 test LoC**. Combat на release-бинарниках
завершился с **`FAIL_COUNT=0`, exit 0**.

## Размер и сохранение базового покрытия

| Состояние | Production LoC | Test LoC | Тесты |
| :--- | ---: | ---: | ---: |
| База v3.1.1 | 4925 | 1999 | 99 |
| Итог v3.2.0 | **5112** | **2149** | **107** |
| Изменение | +187 | +150 | +8 |

| Бюджет | Предел production / test | Остаток production / test |
| :--- | ---: | ---: |
| Приёмка Этапа 1 | 5120 / 2150 | **8 / 1** |
| `scripts/check_loc.sh` | 5200 / 2250 | **88 / 101** |

`scripts/check_loc.sh` не изменён; переменные переопределения лимитов не
использовались. Сокращены повторяющиеся фикстуры, генераторы входных данных и
однотипные assertions: проверки равенства нескольких полей и отдельные случаи
переведены на кортежи, таблицы и общие сценарии. Покрываемые отрицательные случаи
не отключены.

Из 99 базовых тестов **97 сохранили имена**. Два теста заменены в связи с
обязательным изменением поведения Wire v4:

- `slowloris_connection_times_out` → `incomplete_tls_timeout_relays_prefix`:
  вместо закрытия неполного TLS header проверяется bounded relay уже прочитанных
  байтов; дополнительно проверяется неполное тело TLS-записи.
- `rekey_in_tcp_is_deferred` → `rekey_in_tcp_preserves_fallback`: вместо запрета
  рекея проверяется TLS-wrapped обмен запросом/ACK и дальнейшая передача данных
  внутри TCP fallback при инициации с обеих сторон.

Исторические имена `wire_v2_*` и `wire_v3_server_hello_and_app_data` сохранены
для сопоставления с базой; эти тесты используют текущие Wire v4 helpers и KDF.
Сохранение покрытия подтверждено сверкой сценариев и assertions с базой;
отдельный процент line/branch coverage не измерялся.

| Набор | v3.1.1 | v3.2.0 |
| :--- | ---: | ---: |
| CLI library | 10 | 11 |
| Клиентский бинарник | 0 | 0 |
| Серверный бинарник | 1 | 3 |
| CLI integration | 11 | 11 |
| Crypto | 15 | 15 |
| Stealth | 14 | 16 |
| Transport unit | 39 | 42 |
| Transport security integration | 3 | 3 |
| TUN | 6 | 6 |
| **Всего** | **99** | **107** |

## Протокольные изменения и регрессии

| Пункт | Реализация и проверка |
| :--- | :--- |
| `TRP-07` | AAD `old_conn_id[8] || new_conn_id[8] || seq[8]`; body `old_conn_id[8] || proof[16]`; proof `BLAKE3-keyed(old_master, "Kestrel-v4/migrate" || old_conn_id || new_conn_id || seq)[0..16]`. Сначала new-session AEAD, затем активность старой сессии в пределах `PEER_TTL=180 s` и constant-time proof. Clear old ID перед ciphertext нужен для построения AAD. Равенство source IP удалено из авторизации. |
| `HIGH-05` residual / `MED-11` | Общая машина эпох для UDP/TCP: `0x52` внутри `0x17`, ACK `0x09`, AAD `conn_id || epoch_seq`, одинаковый запрос до ACK, RTT-adaptive retry/overlap, current/grace hint indexing и очистка. При пересечении запросов побеждает клиентский. |
| `CRIT-03` residual | Defaultable `client_id: [u8; 4]`, URI/TOML identity, обязательное расширение `0x4B47 = version || client_id`, PSK-authenticated tag. Необязательные server quotas/allowlist, персональные попытки до KEM и глобальные ограничения admission/Bloom. |
| `LOW-15` | Случайные длина и байты padding через `getrandom`; TLS-shaped record ≤1440 байт. Ошибки RNG и oversize возвращаются вызывающему коду. |
| `B-022` / `LOW-04` | Таймаут неполного `0x16` переводит уже прочитанные header/body bytes в `fallback()`, сохраняя лимиты relay. |
| `MED-12` | Bracketed IPv6 URI/config, IPv6 UDP pools/rebind, оригинальный IPv6 gateway и `/128` exception, `ip6 daddr` allowance, neighbor solicitation/advertisement с code 0 и hop limit 255, очистка маршрута. |

Новые или заменяющие Rust-регрессии:

- `cgnat_client_cannot_migrate_another_session`: клиент с собственной новой
  сессией за тем же IP не может присвоить чужую старую сессию; путь проходит
  через production `read_peer` и `PeerOwner`.
- `migration_accepts_changed_source_ip`: знание old master разрешает миграцию
  при отличающемся исходном IP; завершение TCP возвращает UDP ownership.
- `rekey_in_tcp_preserves_fallback`: рекей инициируется клиентом и сервером,
  данные после рекея расшифровываются, TCP fallback остаётся активным.
- `rekey_retries_lost_requests_and_ack`: в обоих направлениях теряются три
  запроса и первый ACK, поддельный ACK не завершает ожидание, повторный
  аутентифицированный ACK завершает его и UDP-данные восстанавливаются. Проверены
  UDP framing, `handle_datagram`, client `process_payload` и hint lookup.
- `simultaneous_rekey_converges_and_expires`: пересекающиеся предложения,
  ранний/поздний losing request, его дубликаты, сходимость ключей и данных,
  удаление grace и timeout при отсутствии ACK.
- `client_quota_exhaustion_is_isolated`: A исчерпывает личную квоту и получает
  decoy, B после этого успешно проходит handshake.
- `client_identity_and_wire_version_are_authenticated`: подмена ID и Wire v3
  вместо Wire v4 отклоняются.
- `incomplete_tls_timeout_relays_prefix`: неполный header и неполное тело
  доходят до decoy после read timeout.
- `ipv6_uri_and_route_guard_rules`: bracketed URI, client ID, `/128` replace/del,
  IPv6 kill-switch allowance и ограниченное разрешение NDP; URI без обязательных
  скобок отклоняется.
- `ipv6_outer_udp_pool_and_rebind`: IPv6 socket family, UDP обмен и rebind.

Дополнены существующие проверки ServerHello/random padding, MTU framing,
migration body/AAD, grace data и удаления старого hint. FEC разных эпох не
смешивается: старый FEC отбрасывается, старые authenticated data не попадают в
новые группы, а смена эпохи сбрасывает оба накопителя.

## Обязательная последовательность проверок

Выполнена в указанном порядке на окончательном Rust-коде после исправления NDP,
**08:02:09–08:02:59 UTC+07:00**:

| Команда | Результат |
| :--- | :--- |
| `cargo fmt --all` | PASS, exit 0 |
| `cargo fmt --all -- --check` | PASS, exit 0 |
| `cargo clippy --workspace --all-targets --locked -- -D warnings` | PASS, exit 0 |
| `cargo test --workspace --all-targets --locked` | **107 passed, 0 failed, 0 ignored**, exit 0 |
| `bash scripts/check_loc.sh` | **5112 / 5200 production; 2149 / 2250 test**, exit 0 |
| `cargo audit` | PASS, 153 dependencies, уязвимости не найдены, exit 0 |
| `cargo deny check` | PASS: advisories, bans, licenses, sources; exit 0 |
| `cargo check --manifest-path fuzz/Cargo.toml --bins --locked` | PASS, все **7** targets, exit 0 |
| `bash scripts/test_install.sh` | PASS: standalone stdin, default/override версии, диапазон портов; exit 0 |
| `bash scripts/test_combat_loss.sh` | PASS, все fixtures; exit 0 |
| `shellcheck scripts/*.sh` | PASS, exit 0 |
| `cargo build --release --workspace --bins --locked` | PASS, оба бинарника; exit 0 |

`cargo deny` сообщает два `license-not-encountered` для разрешённых
`BSD-2-Clause` и `Zlib`: их нет в текущем графе зависимостей. Нарушений политики
и ошибок нет. Проверка fuzz подтверждает компиляцию, а не длительную кампанию.
Первый полный прогон до NDP-исправления также прошёл все проверки; его журнал
сохранён отдельно с суффиксом `-initial`.
Финальная сверка не обнаружила рассогласования версий, сломанных локальных
ссылок в изменённой документации или переопределений LoC-лимитов. После полной
последовательности проверок Rust-код и Cargo-файлы не менялись.

## Combat QA

Root и netns/veth доступны: отдельная проверочная namespace с veth успешно
создана и удалена. Перед запуском не обнаружены активные Kestrel/tcpdump
процессы и оставшиеся combat namespaces. Выполнено
`sudo -n bash scripts/combat_test.sh` на release-бинарниках v3.2.0 с исходными
параметрами harness после исправления NDP, **08:03:30–08:08:37 UTC+07:00**, включая
cleanup. Итог:
**`FAIL_COUNT=0`, exit 0**. После cleanup не осталось namespaces и
Kestrel/tcpdump-процессов.

| Сценарий | Результат |
| :--- | :--- |
| Active probing → decoy | PASS |
| IPv4/IPv6 внутри туннеля, 15% loss и 10% reorder | PASS |
| 60 секунд блокировки UDP → TCP failover | PASS для IPv4/IPv6 |
| Возврат UDP → failback | PASS для IPv4/IPv6 |
| ACL metadata и CGNAT canary | PASS |
| Keepalive после 125 секунд простоя | PASS: одна keepalive-sized UDP-датаграмма; ping после простоя прошёл |
| FEC, 12% loss, 200 ping | PASS: **186/200 ответов, 7% потерь** |
| Slowloris, 10 соединений | PASS |
| Два клиента | PASS: assignment и оба ping |
| UDP key hint | PASS по harness |
| SIGTERM rollback | PASS: клиентские маршруты и проверка отсутствия hop nft table |

Границы и сообщения этого прогона: port hopping отключён штатным combat config;
loopback canary — SKIP из-за ответа client-local netns; ServerHello — WARN
как непроверяемый внутри harness. Структурный тест
`wire_v3_server_hello_and_app_data` отдельно прошёл в общем наборе.
`conntrack` отсутствовал, поэтому необязательная очистка его состояния пропущена.
В клиентском журнале есть ожидаемые `Operation not permitted` / `UDP EPERM after
backoff` при блокировке UDP. После снятия блока IPv4/IPv6 ping и failback прошли.
FEC-результат — наблюдаемая потеря ping при заданном netem, без отдельного
измерения количества восстановленных пакетов и без сравнения с режимом без FEC.

Combat использует фиксированный UDP-порт и `--no-auto-route`. Поэтому
полноценный port hopping, IPv6 outer endpoint с host gateway, DNS/sysctl
rollback всех вариантов окружения и реальный WAN требуют отдельных
эксплуатационных проверок. IPv6 URI/route rules/socket family проверены Rust
регрессиями. VPS/DPI, бенчмарки и длительные fuzz-кампании в эту приёмку не входят.

Отдельная проверка IPv6 в двух netns использовала правила из production
`kill_rules`: после очистки neighbor cache исходные правила блокировали сервер,
а исправленные разрешают соединение. Посторонний IPv6-адрес остаётся заблокирован
и снова доступен после удаления kill-switch. Установка и удаление `/128` route
exception через исходный gateway также прошли. Это ограниченная проверка
маршрута и nft rules, без handshake Kestrel через IPv6 gateway.

## Инварианты, остаточные ограничения и состав изменений

Проверены все **16** Rust-файлов целей проекта: библиотеки, бинарники,
интеграционные тесты и семь fuzz targets содержат `#![forbid(unsafe_code)]`.
В production-частях `crates/*/src/**` нет `.unwrap()`, `.expect()`, `todo!()`
и `unimplemented!()`. AEAD и блокирующий I/O выполняются вне peer registry
write lock; направленные ключи, nonce counters и `replay check → AEAD → commit`
сохранены. Старые `Session`/AEAD keys, header keys и FEC salts удаляются с
zeroization; rekey seed и decrypted seed buffer также очищаются.

Identity quotas изолируют учёт попыток при оставшейся глобальной ёмкости.
Все клиенты по-прежнему используют общий stealth PSK: его владелец может выбрать
чужой разрешённый ID. Опциональный personal `client_psk` не реализован.
Глобальный предел 2048 admission/insertion за поколение остаётся предохранителем,
а не гарантией доступности. Это отражено в SPEC, threat model и technical debt.

| Категория | Файлы |
| :--- | :--- |
| Rust (8) | `crates/kestrel-cli/src/lib.rs`, `crates/kestrel-cli/src/bin/kestrel.rs`, `crates/kestrel-cli/src/bin/kestreld.rs`, `crates/kestrel-cli/tests/audit_v301.rs`, `crates/kestrel-crypto/src/lib.rs`, `crates/kestrel-stealth/src/lib.rs`, `crates/kestrel-transport/src/lib.rs`, `crates/kestrel-tun/src/lib.rs` |
| Cargo (8) | `Cargo.toml`, `Cargo.lock`, `crates/kestrel-cli/Cargo.toml`, `crates/kestrel-stealth/Cargo.toml`, `crates/kestrel-transport/Cargo.toml`, `crates/kestrel-tun/Cargo.toml`, `fuzz/Cargo.toml`, `fuzz/Cargo.lock` |
| Основная документация (8) | `README.md`, `SPEC.md`, `THREAT_MODEL.md`, `CHANGELOG.md`, `CONTRIBUTING.md`, `RELEASE.md`, `docs/TECH_DEBT.md`, `docs/VERIFICATION_V320.md` |
| GitHub-документация (2) | `.github/SECURITY.md`, `.github/PULL_REQUEST_TEMPLATE.md` |
| Shell (2) | `scripts/install.sh`, `scripts/combat_test.sh` |
| Example configs (2) | `client.toml.example`, `server.toml.example` |
| **Всего** | **30** |

Версии workspace/local/fuzz manifests, workspace/fuzz lockfiles, installer и
актуальная документация согласованы с **3.2.0**. Исторические аудит-отчёты,
Этап 0 и roadmap сохранены. Изменения остаются незакоммиченными; tag и публикация
релиза не выполнялись.

Локальные артефакты:

- `/tmp/opencode/kestrel-v3.2.0-validation.log` и `.json` — вывод и exit status
  обязательных проверок;
- `/tmp/opencode/kestrel-v3.2.0-invariants.json` — safety scan и сравнение
  имён тестов с 99-test baseline;
- `/tmp/opencode/kestrel-v3.2.0-test-inventory.json` — полный список 107 тестов;
- `/tmp/opencode/kestrel-v3.2.0-acceptance.json` — сводка 12 проверок, итогов
  тестов и LoC с рассчитанным запасом бюджета;
- `/tmp/opencode/kestrel-v3.2.0-release-review.json` — версии, локальные ссылки,
  неизменность LoC-гейта и полный список изменённых файлов;
- `/tmp/opencode/kestrel-v3.2.0-combat.log` и `.json` — журнал, результаты
  combat, размеры capture-файлов и SHA-256 проверенных бинарников;
- Артефакты `validation-initial` и `combat-initial` — первые успешные прогоны
  до NDP-исправления; итоговые значения выше относятся к повторным прогонам;
- `/tmp/opencode/kestrel-v3.2.0-ipv6-ndp.py` и `.json` — воспроизводимая netns
  проверка IPv6 neighbor cache, ограничений kill-switch и cleanup;
- `diagnostics/cli.pcap`, `diagnostics/srv.pcap`, `diagnostics/keepalive.pcap`
  и диагностические журналы — артефакты combat harness.
