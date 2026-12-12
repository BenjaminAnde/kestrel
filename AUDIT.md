# Kestrel v3.1.0 — code review и проверка корректности

Дата итоговой проверки: **2026-12-13**. Релиз сохраняет **Wire v3**.
Этот отчёт ранее назывался `AUDIT_v304.md`; идентификаторы `V304-*`
сохранены для сопоставления с коммитами и регрессионными тестами.

| Итоговая метрика v3.1.0 | Результат |
|---|---|
| Production Rust LoC | **5161 / 5200** — резерв 39 строк |
| Test Rust LoC | **2247 / 2250** — резерв 3 строки |
| Workspace tests | **94 passed, 0 failed, 0 ignored** |
| Combat QA в netns/veth | **FAIL_COUNT=0**, exit 0 |
| Подтверждённые P0/P1 V304 | Все семь закрыты |

Проект прошёл **четыре аудита с использованием ИИ**; независимого аудита
человеком не было. Итоговые команды и результаты приведены в
[финальной проверке](#итоговая-проверка-v310--2026-12-13).
Предыдущие отчёты: [2026-12-11](docs/audits/AUDIT.md) и
[2026-12-10](docs/audits/AUDIT2026.md). Оставшиеся ограничения перечислены
в [TECH_DEBT.md](docs/TECH_DEBT.md), планы — в [ROADMAP.md](ROADMAP.md).

## История проверки и промежуточные снимки

Следующие разделы сохраняют исходные версии, измерения и неуспешные прогоны
как историю исправлений; они не заменяют итоговые метрики v3.1.0 выше.
База: `361d20c698faec08bc0045e874860823ff1b8d20`, ветка `main`,
рабочая копия `/home/thomas/kestrel` (на момент проверки — v3.0.3).
Пути `/tmp/...` ниже — локальные артефакты исходной проверки, не файлы
репозитория и не общедоступные свидетельства.

## Область проверки

Инвентаризация `git ls-files`: 60 tracked-файлов. Прочитаны Rust-модули,
интеграционные тесты, manifests, lockfile, семь fuzz targets, scripts, deploy,
CI и документация. Утверждения старых отчётов проверяются по текущему коду.
Исходные незакоммиченные регрессии сохранены в
`/tmp/opencode/kestrel-initial.patch`; прежний черновик этого отчёта сохранён
в `/tmp/opencode/kestrel-original-audit-v304.md`.

## Измеренный baseline

Release-бинарники базы скопированы до production-правок в
`/tmp/opencode/kestrel-baseline/`. Полный combat с этими бинарниками:
`03:33:59–03:39:28`, `FAIL_COUNT=3`:

| Проверка | Наблюдение |
|---|---|
| `FEC_RECOVERY` | 200 pings, 18 ответов, 91% потерь при netem 12% |
| `SLOWLORIS` | Ping существующего туннеля не прошёл |
| `MULTI_CLIENT1_PING` | Первый клиент не получил ответы; второй прошёл |
| IPv4/IPv6 до блокировки, на TCP и после снятия блокировки | Прошли; задержки IPv6 доходили до 4,6 с |
| ACL canaries, keepalive, SIGTERM rollback | Прошли |

Лог: `/tmp/opencode/kestrel-baseline/combat.log`; диагностика сохранена в
`/tmp/opencode/kestrel-baseline/diagnostics/`. Эти три падения не доказывают
три независимых корня. Успешный ping после снятия блокировки также не
доказывает завершение TCP→UDP failback.

Исходный LoC без новых регрессий: `5131 prod / 2239 test`.
Три входные регрессии увеличивали тестовый объём до `2265`, выше потолка 2250.
Дедупликация setup пяти TCP-тестов сохраняет проверки и освобождает бюджет.

## Подтверждённые bugs

| ID | Корень и ожидаемое поведение | Регрессионный тест | Статус |
|---|---|---|---|
| V304-UDP | Успешный UDP send устанавливал паузу 3 с перед следующим пакетом. Активный UDP должен отправлять следующий пакет без backoff. | `active_udp_second_send_is_prompt`: timeout 500 мс и получение обоих пакетов сервером | Закрыт `aa042d9`; отдельный combat `FAIL_COUNT=0` |
| V304-TLS | `unwrap_app_data` читал TLS version `1..3` как длину записи; MTU-кадр 1340 байт отвергался. Длина находится в `3..5`. | `app_data_roundtrip_preserves_mtu_frame`: 0, 768, 769, 770, 1340, 1379, 1400 байт и усечённые записи | Закрыт `d73e018`; полный набор прошёл |
| V304-PONG | Production `build_probe_reply` возвращал Pong без 8-байтного hint; helper `reply_probe` добавлял его отдельно. Оба пути должны выдавать один полный datagram. | `production_probe_reply_includes_key_hint`: прямой вызов builder, hint и AEAD; `two_clients_isolation_and_full_failback` сохранён | Закрыт `7a212ea`; полный набор прошёл; combat выявил открытый failback-путь |
| V304-OWNER | Migration переносит assigned owner с UDP cid на TCP cid. TCP reader cleanup удаляет writer, но не возвращает IPv4/IPv6 owner сохранённой UDP-сессии. | `failback_completes_without_failover_cycle`: production TCP reader, прямой builder Pong, IPv4/IPv6, второй клиент, новый UDP-порт, stale cleanup | Закрыт `a5f3a88`; целевой тест и полный набор прошли; combat `FAIL_COUNT=4`, UDP failback IPv4/IPv6 прошёл |
| V304-FEC | Uplink parity уходит до восьмого data; `on_data` не запускает recovery после ранней parity. Receive-код при таком recovery подменил бы текущий пакет восстановленным. | `fec_reorder_and_burst_loss` падает до фикса; оба существующих FEC-теста расширены: каждая потеря, обе стороны, early/late parity, доставка всех plaintext и неверный recovery AEAD | Закрыт `4ec7527`; целевые тесты и полный набор прошли; combat `FAIL_COUNT=3`, FEC stage остаётся FAIL до QualityMonitor |
| V304-QUALITY | `degraded` считает sent/recv до завершения FEC-группы; первая незавершённая отправка уже даёт 100% loss. | `failover_not_triggered_by_fec_recoverable_loss`: две группы, пропуск data, задержанная parity и граница окна; проверки blackhole/local block сохранены | Закрыт `cc2ca0a`; целевой тест и полный набор прошли; combat `FAIL_COUNT=1`, фактический FEC loss 5.5%, ложный FAIL parser |
| V304-LOSS-PARSER | Integer-only sed теряет дробные проценты и подставляет 100. | `bash scripts/test_combat_loss.sh`: целые, дробные, отсутствующие/неверные значения, последний summary и строгий порог | Закрыт `a9220d3`; целевой тест и полный набор прошли; итоговый release combat приведён ниже |

## Сверка прежних ID

| ID | Фактическое состояние базы |
|---|---|
| CRIT-01 | AAD `new_cid || seq`, old cid читается из plaintext. Регрессия `migration_with_distinct_cids_works` сохранена. Проверка владения старой сессией по source IP остаётся слабой за общим NAT. |
| CRIT-02 | `resync_allowed` вызывается в начале клиентского цикла; утверждение прежнего черновика об отсутствии resync неверно. Серверный owner при failback — отдельный V304-OWNER. |
| CRIT-03 | Бюджет Bloom 2048 вставок/45 с и penalty реализованы; `bloom_budget_prevents_saturation` сохранён. Общий PSK и глобальный бюджет остаются ограничением. |
| HIGH-04 | Подтверждение FEC-группы выполняется после AEAD recovery; `server_fec_recovers_one_lost_packet` сохранён. Ordering и доставка позднего data требуют V304-FEC. |
| HIGH-05 | TCP rekey отложен до UDP; regression `rekey_in_tcp_is_deferred` сохранена. Полного TCP rekey нет. |
| HIGH-06 | Debug конфигураций редактирует секреты; соответствующая регрессия сохранена. |
| HIGH-07 | На базе installer default соответствовал v3.0.3; итоговый default — v3.1.0, версия сверяется в CI. |
| MED-08 | Hint reindex реализован; `server_rekey_reindex_hint` сохранён. |
| OPT-X22 / HIGH-01 | Оба `die()` вызывают `run_panic_undo()`. Повторный фикс не требуется. |

## Что НЕ подтвердилось

- `resync_allowed` уже вызывается в начале каждой итерации клиентского цикла;
  его отсутствие после reconnect кодом не подтверждается.
- Оба `die()` вызывают `run_panic_undo()` перед `process::exit`.
- Idle TCP сам по себе не порождает `TcpDisconnected`: живой fallback остаётся
  активным до Pong, ошибки записи или закрытия TCP reader. Проверки
  `idle_tcp_fallback_does_not_emit_disconnect` и
  `udp_eperm_does_not_reconnect_while_tcp_alive` сохранены.
- На baseline падения `SLOWLORIS` и `MULTI_CLIENT1_PING` не были изолированы от
  предшествующей деградации FEC. После QualityMonitor оба этапа прошли;
  финальный release-прогон оценивается отдельно по назначенному критерию.

## Ход исправлений

Owner/cid alias сохранён отдельным коммитом; затем завершены late-data FEC recovery
с доставкой обоих пакетов и AEAD до `confirm` и QualityMonitor с окном
восстановления FEC. Setup компактизирован без удаления assertions. Для релиза
v3.1.0 пользователь назначил один итоговый combat-прогон с критерием
`FAIL_COUNT=0` или `1`; три последовательных прогона не входят в эту проверку.

Выполнена отдельная компакция handshake setup двух transport-тестов:
`2250 → 2208 test LoC` (−42). Все 10 assertions двух тестов сохранены;
общий setup читает ClientHello полностью до разбора.
Оба целевых теста и полный обязательный набор прошли; результаты в
`/tmp/opencode/kestrel-v304-compact-final/`. Combat компакции завершён отдельно:
пять наблюдаемых ping FAIL, FATAL стабилизации, финального FAIL_COUNT нет.
Лог и diagnostics: `/tmp/opencode/kestrel-v304-compact/`.

## Проверки и ограничения результата

Для отдельного снимка V304-UDP выполнены workspace/all-targets tests, clippy с
`-D warnings`, fmt, LoC и release build: все прошли, LoC `5131 / 2231`.
Fuzz `--locked` также прошёл после копирования существующего игнорируемого
`fuzz/Cargo.lock` в снимок. Lockfile не изменён.
Отдельная UDP-регрессия прошла за 20 мс. Combat на копии соответствующих
release-бинарников завершён `03:40:00–03:44:56`: `FAIL_COUNT=0`. FEC,
SLOWLORIS и оба клиента прошли. Production Pong ещё не исправлен в этом
снимке: прохождение FEC ping stage может использовать TCP и не доказывает
корректность XOR-FEC на UDP.

**FAIL_COUNT=0 на aa042d9 достигнут без production Pong; клиент мог оставаться
на TCP; FEC-путь этим прогоном НЕ подтверждён.**

После рабочих исправлений V304-TLS/V304-PONG полный workspace suite,
clippy, fmt, fuzz и release build прошли. Последний LoC — `5131 / 2250`.
Результаты отдельных combat приведены ниже; счётчик сам по себе не доказывает
работу UDP FEC.

Отдельный TLS-снимок относительно `aa042d9` прошёл целевой тест и полный набор:
workspace/all-targets tests, clippy, fmt, LoC `5131 / 2240`, fuzz `--locked`,
release build. Результаты: `/tmp/opencode/kestrel-v304-tls-final/`.
Combat «TLS без Pong» (`d73e018`) завершён `03:49:44–03:54:41`:
`FAIL_COUNT=0`; лог, release-бинарники и diagnostics сохранены в
`/tmp/opencode/kestrel-v304-tls/`. FEC-путь этим прогоном НЕ подтверждён.

Отдельный Pong-снимок прошёл прямую регрессию и полный набор:
workspace/all-targets tests, clippy, fmt, LoC `5131 / 2250`, fuzz `--locked`,
release build. Логи: `/tmp/opencode/kestrel-v304-pong-final/`.
Combat с Pong сравнивается с TLS-снимком; возможный рост анализируется как
ожидаемое включение ранее не покрытого пути (`/tmp/combat-analysis.md`).

Pong combat `03:55:37–04:02:03` остановился до итогового FAIL_COUNT:
пять наблюдаемых ping FAIL и FATAL стабилизации туннеля. Client log содержит
повторные успешные Pong/failback, server log — новые cid и назначения.
Это ожидаемое включение ранее не покрытого пути; Pong сохраняется.
Лог и diagnostics: `/tmp/opencode/kestrel-v304-pong/`. FEC/slowloris/multi
stages не выполнены. Компакция `2e17d3c` `04:02:45–04:09:12` дала тот же
незавершённый результат.

Owner-регрессия проходит через production reader и прямой `build_probe_reply`,
без нового failover/reconnect после Pong. Проверяются IPv4/IPv6, сохранённый UDP
cid, освобождение временного TCP IP, второй клиент, stale cleanup и новый
UDP-порт. Начальная AEAD-ошибка относится к тестовой обработке оставшихся probe
через data receive; rekey не выполнялся. Owner-снимок прошёл полный набор при
`5156 prod / 2248 test`; логи: `/tmp/opencode/kestrel-v304-owner-final/`.
Та же регрессия с прежним удалением alias и без возврата owner падает на UDP ACL.

Owner combat `04:23:49–04:28:52`: `FAIL_COUNT=4` — IPv6 на TCP, FEC_RECOVERY,
SLOWLORIS, MULTI_CLIENT1_PING. IPv4 на TCP и оба семейства после failback
прошли. FEC: 1/200 ответов, 99.5% потерь; parser округлил результат до fallback
100, что не изменило FAIL. Diagnostics: `/tmp/opencode/kestrel-v304-owner/`.
До multi-client stage — 8 Pong/failback и 10 назначений; преждевременный
QualityMonitor остаётся открытым корнем. Сначала проверяется отдельный FEC.

FEC-снимок поверх owner прошёл workspace/all-targets tests, clippy `-D warnings`,
fmt, fuzz `--locked`, release и LoC `5150 prod / 2249 test`; результаты:
`/tmp/opencode/kestrel-v304-fec-owner-final/`. Повторы, включая восстановленный
пакет, проходят session replay check, после чего completed-группа подавляет
повторную доставку. Дополнительных ранних bypass-проверок completed нет.

FEC combat `04:30:47–04:35:47`: `FAIL_COUNT=3` — IPv6 на TCP, FEC_RECOVERY,
SLOWLORIS. Оба multi-client ping прошли. FEC stage: 52/200, 74% потерь;
client log — 9 Pong без Crypto errors; server — 12 назначений за прогон.
Артефакты: `/tmp/opencode/kestrel-v304-fec/`. QualityMonitor ещё не исправлен
в этом коммите; стабильный UDP FEC по этому combat не подтверждён.

QualityMonitor резервирует одну группу в оценке потерь и сохраняет незавершённую
группу на границе двухсекундного окна. Оценка завершённого окна и время ожидания
ответа переживают rollover. CLI проверяет монитор на каждом tick, локальный
EPERM передаётся сразу; пустые keepalive не ожидают ответного IP-пакета.
Регрессия проверяет две группы с потерей слота и задержанной parity, доставку
всех plaintext и отсутствие TCP. Blackhole при непрерывной отправке, idle,
local block и reset проверены отдельно. Workspace/all-targets tests, clippy,
fmt, fuzz, release и LoC `5165 prod / 2247 test` прошли; логи:
`/tmp/opencode/kestrel-v304-quality-final/`.

QualityMonitor combat `04:39:24–04:44:25`: `FAIL_COUNT=1`. Единственный FAIL:
старый parser подставляет 100 для фактических 5.5% (189/200). Все L3 IPv4/IPv6,
SLOWLORIS и multi-client checks прошли. Pcap на FEC stage: 413 UDP datagrams,
0 TCP/SYN; UDP FEC подтверждён. На остальных stages 4 Pong и 6 назначений;
handshake на старте, при блокировке UDP, после ACL canaries, в idle и второй
клиент. Резкое повторное открытие TCP внутри FEC stage отсутствует. Проверка
позднего FEC/TCP owner не завершена. Логи: `/tmp/opencode/kestrel-v304-quality/`.

Parser-only снимок прошёл fixtures, shell syntax, workspace/all-targets,
clippy, fmt, LoC `5165/2247`, fuzz `--locked` и release. Логи:
`/tmp/opencode/kestrel-v304-parser-final/`. Порог FEC не изменён. По команде
пользователя работа остановлена после parser-коммита: его combat и три
последовательных прогона не выполнялись; owner/timing остаётся открытым долгом.

Оптимизации допустимы после зелёного P0/P1, с измерениями до/после.
Потолки остаются `5200/2250`, цель — `5000/2000`.
`OPT-T17` и `OPT-X15..X20` исключены из обычной чистки; причины и исходные
ID сохранены в [ROADMAP.md](ROADMAP.md#planned-optimizations-loc-reduction).
Числа из старого отчёта для другого worktree не являются результатами
этой рабочей копии.

## Итоговая проверка v3.1.0 — 2026-12-13

Все семь подтверждённых P0/P1 пунктов V304 закрыты коммитами `aa042d9`–`a9220d3`;
отдельный коммит `2e17d3c` уплотняет тестовый setup с сохранением всех assertions.
Версия workspace, пяти крейтов и отдельного fuzz-крейта — `3.1.0`.
Внутренние зависимости и оба локальных lockfile синхронизированы без обновления
сторонних зависимостей; `fuzz/Cargo.lock` сохраняет прежний ignored-статус.

Удалены отладочные сообщения Pong/probe и устаревшая временная пометка.
Production-код проверен на `dbg!`, отладочные принты и временные комментарии;
оставшийся CLI-вывод относится к командам, статусу работы и обработке ошибок.
Тесты и assertions при подготовке релиза не менялись. Финальный объём:
`5161 prod / 2247 test` при лимитах `5200 / 2250`.

| Проверка | Результат |
|---|---|
| `cargo test --workspace --all-targets --locked` | PASS: 94 passed, 0 failed, 0 ignored |
| `cargo clippy --workspace --all-targets --locked -- -D warnings` | PASS |
| `cargo fmt --all -- --check` | PASS |
| `./scripts/check_loc.sh` | PASS: 5161/5200 production, 2247/2250 test |
| `cargo check --manifest-path fuzz/Cargo.toml --bins --locked` | PASS: все семь targets |
| `cargo build --release --workspace --bins --locked` | PASS: release-бинарники для итогового combat |
| `bash scripts/test_combat_loss.sh`, shell syntax, согласованность installer/docs | PASS |
| `sudo bash scripts/combat_test.sh 2>&1 \| tee /tmp/final_combat.log` | PASS: FAIL_COUNT=0, exit 0 |

Логи пяти проверок и release build: `/tmp/opencode/kestrel-v310-*.log`.
Итоговый combat завершён в `05:02:30` с обычными параметрами:
`FAIL_COUNT=0`, exit 0. Текущий [release checklist](RELEASE.md) требует
нулевой счётчик; этот прогон удовлетворяет ему без допуска на flake.
Полный лог: `/tmp/final_combat.log`. Итоговая проверка подтверждает закрытие
P0/P1 набора V304 для релиза v3.1.0; прежние результаты отдельных снимков
сохранены выше как история проверки.
