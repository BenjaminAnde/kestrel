# Приёмка Этапа 0 — Kestrel v3.1.1

Дата: **2026-12-13**. Основание: [Этап 0 утверждённого плана](ROADMAP_V325.md#этап-0--v311--дефрагментация-loc-и-эксплуатационная-полировка-wire-v3).
Изменения подготовлены относительно `49fcc1c65576dbfea6c0ac416e1ed48bb33f984f`.
Проверены локальные незакоммиченные изменения на Linux с Rust/Cargo **1.100.0**.

Этап 0 выполнен: **Wire v3**, **99 тестов**, **4925 production / 1999 test LoC**,
combat **`FAIL_COUNT=0`**, exit **0**. Лимиты `scripts/check_loc.sh` не изменены,
переопределения лимитов через окружение не применялись.

## Контрольные точки LoC

| Состояние | Production LoC | Test LoC | Тесты | Критерий |
| :--- | ---: | ---: | ---: | :--- |
| Исходный v3.1.0 | 5161 | 2247 | 94 | Базовый прогон прошёл |
| Фаза A: до функциональных исправлений | 4897 | 1949 | 94 | Выполнено ≤ 4900 / ≤ 1950 |
| Итог v3.1.1 | **4925** | **1999** | **99** | Выполнено ≤ 4980 / ≤ 2000 |
| Сокращение на фазе A | 264 | 298 | Все исходные сохранены | Дедупликация кода и фикстур |
| Итоговое сокращение от v3.1.0 | **236** | **248** | **+5 регрессий** | Исправления учтены в размере |

| Бюджет | Предел production / test | Остаток production / test |
| :--- | ---: | ---: |
| Приёмка Этапа 0 | 4980 / 2000 | **55 / 1** |
| Стандартный `scripts/check_loc.sh` | 5200 / 2250 | **275 / 251** |

Фаза A была измерена и проверена до изменения поведения. В итоговой версии
сохранены все 94 исходных имени тестов. Повторяющиеся проверки переведены на
таблицы и общие фикстуры с сохранением проверяемых случаев и отрицательных
ожиданий; assertions не отключались.

## Оптимизации и исправления

| Пункт | Результат |
| :--- | :--- |
| `OPT-C9` | Табличные сценарии ReplayWindow с новым состоянием для каждого сценария проверены и сохранены |
| `OPT-S7` / `OPT-S8` | Общие фикстуры handshake, replay и decoy relay, табличные проверки адресов |
| `OPT-T20` / `OPT-X9` | Общие сетевые/FEC-фикстуры, таблицы QualityMonitor и аргументов RouteGuard undo |
| `OPT-S1` | Ранние возвраты при разборе handshake и admission/probe-путей |
| `OPT-T2` / `OPT-T5` | Общие `data_aad`, `finish_udp`, `mask_datagram` и функции шифрования payload |
| `OPT-T8` / `OPT-T9` / `OPT-X5` | Общие биты префиксов и настройка адресов интерфейса, кэшированный лог-тег соединения |
| Standalone installer | Встроенный `VERSION_DEFAULT=v3.1.1`; версия переопределяется через `KESTREL_VERSION`; локальный Cargo.toml не требуется |
| Диапазон портов | Installer, URI и оба example config используют `[58300, 58399]` |
| FEC-квота | `MAX_FEC_BYTES_PER_PEER = 256 * 1024` дополнительно к 16 группам; вытеснение старых незавершённых групп до копирования payload, освобождение буферов после подтверждённого восстановления |
| TCP allocation | `rec_len > 16_384` отклоняется до выделения тела записи |
| `LOW-13` | Общий `validate_tun_packet` и обратный `blocked_packet`; IPv4 IHL != 5 и короткие IPv4/IPv6 заголовки отклоняются на TUN/ACL-путях |
| Системные команды | `ip`, `nft`, `sysctl`, `resolvectl` выполняются в `spawn_blocking` через GNU `timeout --signal=KILL 8s` |
| Rollback | `Drop` и panic undo используют тот же ограниченный синхронный исполнитель и игнорируют ошибки команд |
| `CON-11` | Неразделённый TCP-поток принадлежит операции записи migration до её завершения; ошибка, таймаут и отмена закрывают поток |
| `LOW-14` | Пустой UDP-пул и переполнение фиксированных портов отклоняются до выделения сокетов; ephemeral-порты различаются |
| Config permissions | `symlink_metadata`, регулярный файл без symlink, `mode & 0o777 == 0o600`, владелец — effective UID или root |
| Версии и воспроизводимость | Workspace, локальные зависимости, fuzz и оба lockfile согласованы с 3.1.1; fuzz lockfile включён в исходники, CI использует `--locked`; сборка релизных артефактов зависит от installer gate |

## Тесты и проверки

| Набор | Было | Стало |
| :--- | ---: | ---: |
| CLI library | 10 | 10 |
| Серверный бинарник | 1 | 1 |
| CLI integration | 11 | 11 |
| Crypto | 15 | 15 |
| Stealth | 14 | 14 |
| Transport unit | 35 | 39 |
| Transport security integration | 3 | 3 |
| TUN | 5 | 6 |
| **Всего** | **94** | **99** |

Новые Rust-регрессии:

- `fec_byte_quota_evicts_and_releases_buffers`: лимит, вытеснение, дубликаты,
  освобождение после `confirm` и `prune`.
- `tcp_reader_rejects_oversized_record_before_body`: границы 16 384, 16 385 и
  65 535 без отправки тела oversized-записи.
- `failover_write_error_timeout_and_cancellation_close_stream`: частичная
  запись, внутренний таймаут, внешняя отмена, ошибка I/O и EOF.
- `socket_pool_rejects_port_overflow`: переполнение около 65 535, пустой пул,
  разные ephemeral-порты.
- `system_commands_are_bounded_without_stalling_runtime`: зависший дочерний
  процесс завершается в пределах 10 секунд, однопоточный Tokio остаётся отзывчивым.

Существующие регрессии дополнены IHL=6, короткими заголовками, `0700`, symlink
и явной проверкой двух аутентифицированных пакетов для подтверждения roaming.

Обязательная последовательность выполнена в указанном порядке:

| Команда | Результат |
| :--- | :--- |
| `cargo fmt --all` | PASS |
| `cargo fmt --all -- --check` | PASS |
| `cargo clippy --workspace --all-targets --locked -- -D warnings` | PASS |
| `cargo test --workspace --all-targets --locked` | **99 passed, 0 failed, 0 ignored** |
| `bash scripts/check_loc.sh` | **4925 / 5200 production; 1999 / 2250 test** |
| `cargo audit` | PASS, уязвимости не обнаружены |
| `cargo deny check` | PASS: advisories, bans, licenses, sources |
| `cargo check --manifest-path fuzz/Cargo.toml --bins --locked` | PASS, все **7** targets |
| `shellcheck scripts/*.sh` | PASS |
| `cargo build --release --workspace --bins --locked` | PASS, оба бинарника |
| `bash scripts/test_install.sh` | PASS: standalone stdin без checkout, default/override версии, диапазон портов |
| `bash scripts/test_combat_loss.sh` | PASS, все fixtures |
| `git diff --check` | PASS |

`cargo deny` сообщает два предупреждения `license-not-encountered` для разрешений
`BSD-2-Clause` и `Zlib`, отсутствующих в текущем графе зависимостей. Нарушений
политики и ошибок нет.

## Combat QA

Выполнено `sudo -n bash scripts/combat_test.sh` на release-бинарниках v3.1.1,
с исходными параметрами harness. В журнале: **06:53:34–06:58:36, UTC+07:00**.
Итог: **`FAIL_COUNT=0`**, exit **0**.

| Сценарий | Результат |
| :--- | :--- |
| Active probing → decoy | PASS |
| IPv4/IPv6, 15% loss и 10% reorder | PASS |
| 60 секунд блокировки UDP → TCP failover | PASS для IPv4/IPv6 |
| Возврат UDP → failback | PASS для IPv4/IPv6 |
| ACL metadata и CGNAT canary | PASS |
| Keepalive после 125 секунд простоя | PASS, одна keepalive-sized UDP-датаграмма |
| FEC, 12% loss, 200 ping | PASS: **180/200 ответов, 10% потерь** |
| Slowloris, 10 соединений | PASS |
| Два клиента | PASS: assignment и оба ping |
| UDP key hint | PASS по harness |
| SIGTERM rollback | PASS: клиентские маршруты и проверка nft |

Границы этого прогона: port hopping отключён штатным combat config; loopback
canary помечен harness как SKIP из-за ответа локального netns; ServerHello
помечен WARN как непроверяемый внутри этого запуска. Структурный тест
`wire_v3_server_hello_and_app_data` отдельно прошёл в общем наборе. Combat
использует `--no-auto-route` и не подтверждает все варианты host DNS/sysctl
rollback. VPS/WAN, нагрузочные бенчмарки и длительные fuzz-кампании не входят
в результат этой приёмки.

Локальные артефакты: `/tmp/opencode/kestrel-v3.1.1-combat.log`,
`/tmp/opencode/kestrel-v3.1.1-validation.log`, `diagnostics/cli.pcap`,
`diagnostics/srv.pcap`, `diagnostics/keepalive.pcap` и диагностические журналы.

## Инварианты и состав изменений

Проверены `#![forbid(unsafe_code)]` во всех **16** Rust-файлах целей проекта
(библиотеки, бинарники, интеграционные тесты и fuzz). В production-частях
`crates/*/src/**` нет `.unwrap()`, `.expect()`, `todo!()` и `unimplemented!()`.
Production-код crypto совпадает с v3.1.0; KDF-метки сохранены. Заголовки,
handshake, направленные ключи и AAD Wire v3 сохранены, включая исторические
crypto `WIRE_VERSION=2` и строки `Kestrel-v2`. AEAD и блокирующий I/O выполняются
вне write-блокировки пиров, порядок `replay check → AEAD → commit` сохранён.

| Категория | Изменённых / новых файлов |
| :--- | ---: |
| Rust, включая 7 fuzz targets | 16 |
| Cargo manifests и lockfiles | 8 |
| Документация, включая этот отчёт | 9 |
| Shell scripts | 2 |
| Example configs | 2 |
| CI и `.gitignore` | 2 |
| **Всего по задаче** | **39** |

Изначально untracked `docs/ROADMAP_V325.md` сохранён без изменений и включён
в коммит дополнительно к 39 файлам задачи. Исторические `docs/audits/` и
`AUDIT.md` не изменены. Tag и публикация в рамках приёмки не выполнялись.
