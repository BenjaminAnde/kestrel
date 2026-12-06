# Kestrel v1.1.1 — Deep Line-by-Line Audit

> **Ревизия:** рабочее дерево `966a354` (v1.1.1-аудит поверх v1.1.0 в `Cargo.toml`).
> **Дата:** 2026-12-06. **Toolchain:** rustc 1.100.0 (0ef1bc386), edition 2024.
> **Объём:** 5 крейтов + 3 fuzz-таргета; tokei: **4 983 physical / 4 429 code** (11 Rust-файлов, включая 107 строк вложенного doc-comment Markdown).
> **Что реально проверено в этой сессии:** построчное чтение всех 11 файлов исходников и тестов; `cargo test --workspace` (52 теста, все зелёные); `cargo clippy --workspace --all-targets` (чисто); `tokei` для LoC; сверка заявлений README/SPEC с кодом.
> **Что НЕ проверено:** `combat_test.sh` и netns/TUN-сценарии (нужен root/CAP_NET_ADMIN), fuzz-кампании, soak-тесты, реальные JA3/JA4-замеры, живой DNS-rebinding, отладка на aarch64. Всё, что требует физического запуска, помечено `[THEORETICAL]` или вынесено в §7.

## 1. Executive Summary

**Вердикт:** криптографическое ядро дисциплинировано, но система в целом **не готова к multi-tenant/cloud-эксплуатации** без правок liveness-машины состояний и изоляции клиентов.

- **CRITICAL: 0.** Не найдено удалённого неаутентифицированного RCE, извлечения ключа, обхода AEAD, повторного nonce или паники на невалидном вводе. `#![forbid(unsafe_code)]` во всех крейтах, все парсеры используют `get()`/`checked_*`, а не индексацию.
- **HIGH: 12.** Главные темы:
  1. **Liveness State Machine.** Сервер выкидывает живого клиента по 180-секундному TTL (keepalive отсутствует, probe/Pong не обновляют `last_seen`), а `TCP_FALLBACK` не имеет выхода, кроме валидного Pong: после потери UDP-пира клиент навсегда застревает в TCP-режиме.
  2. **Ресурсное истощение.** Неограниченные per-connection задачи (unauth slowloris до 300 с), O(N) unmask на каждый UDP-датаграмм, ~9 MiB FEC на пира, резервирование нового IP на каждый failover (пул всего 253 адреса).
  3. **Глобальный TCP-write stall.** Одна задача outbound держит writer-мьютекс пира через `write_all().await` без таймаута: клиент, переставший читать TCP, останавливает доставку **всем** пирам.
  4. **Граница доверия на сервере.** Нет ACL для трафика из VPN: клиент достаёт локальные сервисы, LAN и `169.254.169.254` (в unit-файле `ip_forward=1` включён всегда). Миграция UDP→TCP принимается по `conn_id` + IP-адресу источника, что при on-path/общем CGNAT позволяет угнать чужой тоннельный IP.
  5. **Stealth-форма.** Структура ClientHello действительно Chrome-подобная, но побайтово есть отклонения: GREASE не по RFC 8701; `session_id` без length-prefix; у `supported_groups`, `key_share` и `supported_versions` отсутствуют обязательные vector-length; `status_request` усечён; `compress_certificate` содержит несуществующий алгоритм `0x0202`. ServerHello — заведомо невалидный TLS 1.3 (нулевой random, не возвращён session_id), а сразу после него идёт не-TLS ASSIGN-фрейм `0x1A`.
- **Криптовывод:** одноразовость nonce доказуема (монотонный `tx_seq`, отсутствие clone/reset/сериализации, раздельные ключи направлений, guard на `u64::MAX`). `ReplayWindow` нельзя «отравить»: `check()` read-only, `commit()` только после успешного AEAD. Обе зависимости `stealth_secret`/`hop_secret` от публичного EK отсутствуют.

**Оценка архитектуры:** чистое разделение крейтов, аккуратные zero-panic парсеры, хорошая гигиена `Result` в критичных путях. Слабое место — неявная распределённая state machine: состояние клиента размазано по `tcp_write`/`udp_session`/`session`/`conn_id`/`udp_blocked`, состояние сервера — по четырём независимым структурам (`peers`, `writers_tcp`, `assigned`, `dynamic`), которые обновляются неатомарно. Большинство HIGH/MEDIUM прямо следуют из рассинхронизации этих структур.

**LoC-бюджет:** CI считает **code** (`tokei --type Rust`, `v["code"]`) = 4 429, то есть 571 строка запаса до 5 000. README/постановка задачи говорят о 5 000 **физических** строк: 4 983, запас 17. Ниже (§6) предложен набор обязательных фиксов ровно на +17 физических строк и «funding»-удаления мёртвого кода на −58.

## 2. Findings Table

| ID | Severity | Category | File:Line | Summary | Attack Cost |
|---|---|---|---|---|---|
| CON-01 | HIGH | state-machine | transport:620-643,677-688,727-786; kestrel.rs:169-185 | `TCP_FALLBACK` не имеет выхода по EOF/ошибке записи/таймауту; только валидный Pong | 1 сетевой сбой или 180 с простоя; без аутентификации |
| CON-02 | HIGH | liveness | kestreld.rs:29,141-154,239-261; transport:957-1002 | 180-секундный TTL удаляет живого пира; probe и Pong не обновляют `last_seen`; keepalive нет | Подождать >180 с |
| CON-03 | HIGH | logic | kestrel.rs:216-225; transport:280-307 | Устаревшие счётчики `QualityMonitor` и отсутствие сброса при смене состояния → failover-flapping после failback; каждый цикл резервирует IP на сервере | Штатный клиент в простое/асимметричном трафике |
| CON-04 | HIGH | concurrency | kestrel.rs:194-204,216-225 | Глобальный mutex транспорта удерживается весь 8-секундный failover; reader/prober/сигналы голодают | 1 медленный/висящий TCP endpoint |
| CON-05 | HIGH | concurrency | kestrel.rs:193-204; transport:556-568 | `send()` без таймаута (TCP write + pacer sleep) под тем же mutex; SIGINT и откат маршрутов блокируются | Сервер/пир, переставший читать TCP |
| CON-07 | HIGH | resource | kestreld.rs:272-285; stealth:619-661,682 | Неограниченные задачи на каждое TCP-соединение; unauth slowloris держит 300 с и ~16 KiB до срабатывания rate limit | N TCP-соединений, 1 байт / 4 с |
| TRP-01 | HIGH | perf-dos | transport:886-895,901-927,951-971; kestreld:141-155,183 | O(N) BLAKE3-unmask дважды на датаграмм + O(N) скан inactive на каждый пакет | Unauth UDP; N зарегистрированных пиров |
| TRP-04 | HIGH | concurrency | kestreld.rs:204-237 (225-226) | Единственная outbound-задача держит writer-мьютекс пира через `write_all().await` без таймаута: один нечитающий TCP-клиент останавливает доставку всем | Валидный клиент в TCP-fallback, переставший читать |
| TRP-07 | HIGH | authn/logic | kestreld.rs:323-354; assign/TCP header | Миграция принимает чужой IP только по `conn_id` + IP источника; `conn_id` идёт открытым текстом в ASSIGN/TCP-заголовках | Валидные client creds + чужой conn_id + on-path или общий CGNAT |
| CLT-03 | HIGH | logic | cli/lib.rs:168-185; kestrel.rs:108-117 | URI-режим (`auto_route=false`) + `0.0.0.0/0` заменяет default route: внешние пакеты самого тоннеля уходят в TUN → петля/фрагментная амплификация | Запуск `kestrel --uri ...` без `--auto-route` |
| CLT-08 | HIGH | isolation | kestreld.rs:248-258; tun:301-306 | Старый UDP-пир удаляется через 180 с, пока TCP-клиент ещё использует IP; IP выдаётся новому → два клиента на адрес, outbound уходит не тому | Fallback >180 с + новый клиент |
| CLT-09 | HIGH | design-acl | kestreld.rs (нет input/forward filter); deploy/kestreld.service | VPN-клиент достаёт localhost-сервисы сервера, LAN и cloud-metadata; forwarding включён unit-файлом всегда | Валидный VPN-клиент |
| STL-01 | MEDIUM | stealth | stealth:194-198 | GREASE-значения не RFC 8701 (`0x?a?a`): байты генерируются независимо, например `0x3A7A` | 1 наблюдённый ClientHello |
| STL-04 | MEDIUM | stealth | stealth:469-490; transport:744-745; kestrel.rs:81-82 | ServerHello: нулевой random, не возвращён session_id, key_share 48 B; `confirm`-тег вычисляется, но клиент его никогда не проверяет | 1 TCP-проба |
| STL-05 | MEDIUM | stealth | stealth:489; cli/lib.rs:219-224; transport:433-451 | После ServerHello поток не-TLS: ASSIGN `0x1A`, затем DATA/MIGRATION `0x18`/`0x4D`; DPI отличает мгновенно | 1 TCP-проба |
| STL-08 | MEDIUM | ssrf-abuse | stealth:677-712 | При `fallback_sni` (режим `auto`) сервер — открытый TCP-релей на любой публичный `host:443` до 300 с | 1 TCP-соединение; IP rate limit 8/10 с |
| STL-16 | MEDIUM | resource | stealth:683-684,708 | 64 relay-пермита удерживаются до 300 с; 8 IP × 8 соединений истощают decoy-путь | 8 IP + 64 соединения |
| TRP-02 | MEDIUM | memory-dos | transport:647-663 | Неаутентифицированный FEC-мусор наполняет `FecDecoder` клиента до ~1 MiB и вытесняет легитимные группы (FEC обрабатывается до AEAD) | Off-path UDP на порт клиента |
| TRP-03 | MEDIUM | memory | transport:163-254 | До ~9 MiB FEC-состояния на пира; лимит per-peer, глобального нет | Аутентифицированный клиент, 253 соединения |
| TRP-06 | MEDIUM | memory | transport:405-431 | До 64 KiB аллоцируется на кадр до аутентификации; idle deadline у reader-задачи отсутствует | Аутентифицированный клиент |
| TRP-08 | MEDIUM | race | transport:928-948 | On-path гонка: первый валидный пакет с подменённым source обновляет `peer.addr`; replay-window не спасает от «первым пришёл» | On-path + UDP source spoofing |
| CON-06 | MEDIUM | leak | kestreld.rs:322-372 | TCP-reader задача живёт после удаления пира (TTL проверяется только после кадра); fd/task/session удерживаются | Аутентифицированный клиент с полудержащим TCP |
| CON-10 | MEDIUM | timeout | transport:727-786 | У `maybe_failover` нет внутреннего таймаута: только вызывающие в kestrel.rs оборачивают в 8 с; публичный API/тесты висят вечно | Медленный TCP endpoint |
| CLT-01 | MEDIUM | ops/security | kestreld.rs:271-276; deploy/kestreld.service; Cargo.toml | `kestreld` ловит SIGTERM, но service шлёт SIGINT → Drop не выполняется; release `panic=abort` и SIGKILL также обходят guard | `systemctl stop` / паника / SIGKILL |
| CLT-02 | MEDIUM | ops | kestreld.rs:109-114,263-268; kestrel.rs:141-145 | `die()` = `process::exit`, обходящий `Drop`: nft-redirect/частичные маршруты остаются после ошибки | Ошибка bind/TUN/route |
| CLT-04 | MEDIUM | privacy | cli/lib.rs:178 | URI-конфиг содержит только `0.0.0.0/0`, без `::/0` → IPv6-трафик идёт мимо VPN | Штатное использование URI |
| CLT-05 | MEDIUM | logic | kestrel.rs:90-95; kestreld.rs:290-298 | `assign_ip_from_server=false`: сервер авторизует только выданный IP, а клиент шлёт с локального; `tun_ip6` по умолчанию совпадает с серверным | Конфиг с `assign_ip_from_server=false` |
| CLT-06 | MEDIUM | memory | kestreld.rs:290-316 | Бронь IP/AllowedIps/host-route утекает на ранних return между `used.insert` и `register` | Редкая ошибка/обрыв в этом окне |
| CLT-07 | MEDIUM | resource | kestreld.rs:290-296 | Каждый failover резервирует новый IP, старый не освобождается до TTL; 253 failover'а исчерпывают пул | Валидный клиент, частое flapping |
| CLT-10 | MEDIUM | logic | kestreld.rs:80-87 | `alloc_ip` не исключает собственный `tun_ip` сервера, если последний октет ∈ 2..254 | Конфиг `tun_ip=10.0.0.2` |
| TUN-06 | MEDIUM | memory | tun:242-306; kestreld.rs:248-258 | Мигрировавшие `conn_id` никогда не удаляются из `owners` динамической карты: Vec растёт с каждым failover, stale-авторизация | Каждый failover |
| CRY-01 | LOW | crypto-hygiene | crypto:224-234 | `#[derive(Debug)] Session` печатает master secret (Zeroizing Debug раскрывает содержимое) | Нужен лог-сайт с `{:?}` |
| CRY-02 | LOW | crypto-hygiene | crypto:308-309,325-326,357-369 | Промежуточные `[u8;32]` ключи/соли на стеке не зануляются | Утечка памяти/core dump |
| CRY-03 | LOW | api-footgun | crypto:138-173 | При провале тега `open()` оставляет в буфере расшифрованный, но неаутентифицированный plaintext; текущие вызовы его отбрасывают | Будущий вызов может использовать буфер |
| CRY-04 | LOW | robustness | crypto:52-56 | `HEADROOM + len + TAG_LEN` без проверки переполнения `usize` | [THEORETICAL] огромный `len` |
| CRY-05 | LOW | crypto-hw | crypto:29-36 | На aarch64 проверяется AES, но не PMULL (GHASH) | Платформа без PMULL |
| CRY-06 | LOW | api | crypto:260-291 | `master_secret()` и `KemKeypair::seed()` расширяют поверхность утечки; `seed()` мёртв | Нужен вызов из кода |
| CRY-07 | LOW | api-footgun | crypto:217-221 | Публичный `ReplayWindow::accept()` мутирует окно до проверки тега, если использовать его в обход `Session` | Только при неверном использовании API |
| CRY-08 | LOW | crypto | crypto:315-334 | Low-order X25519 public key не отвергается (`was_contributory` не проверяется); PQ-слой всё ещё защищает | [THEORETICAL] |
| STL-02 | MEDIUM | stealth | stealth:232-234,248,261-269,273-274,289 | Нарушена TLS-кодировка: `session_id` без 1-байтного length-prefix; `supported_groups`/`key_share`/`supported_versions` без обязательного vector-length; `status_request` усечён до 2 B; `compress_certificate` = невалидный `0x0202` | 1 наблюдение или строгий TLS-парсер |
| STL-06 | LOW | rng | stealth:286-288 | `let _ = getrandom::fill(&mut random)`: при отказе RNG ClientHello random = 32 нуля | Отказ RNG |
| STL-07 | LOW | robustness | stealth:117-130,223-227,244-245,299 | Приведения длин к `u16` без проверки: огромные SNI/ALPN/padding дают битый CH | Конфиг с очень длинным SNI |
| STL-09 | LOW | memory | stealth:594,607-617 | `clients` чистится только при новом fallback; без вызовов старые IP живут | Долгий простой |
| STL-10 | LOW | replay | stealth:21-23,380-434 | `CACHE_TTL=90 < 2*WINDOW=120`: при сдвиге часов до 60 с остаётся 30-секундное окно для replay; повторная вставка истёкшего хэша плодит дубликаты в `order` | On-path + сдвиг часов |
| STL-11 | LOW | ratelimit | stealth:607-617 | Лимит per exact IP: IPv6-атакующий ротирует адреса внутри /64 | IPv6 /64 |
| STL-12 | LOW | perf | stealth:188,360 | `ClientHelloInfo.raw = bytes.to_vec()` нигде не читается | Каждый handshake |
| STL-13 | LOW | robustness | stealth:511-527 | `parse_server_hello` требует `0x11EC` первым key_share; GREASE-first/реальный сервер будет отвергнут | Совместимость |
| STL-14 | LOW | stealth | stealth:250-253,290-295 | Отличия от Chrome: порядок cipher suites (`1302,1303,1301` вместо `1301,...`), предложены SHA-1 sigalgs `0x0201/0x0203` | 1 наблюдение |
| STL-15 | LOW | stealth | stealth:635-661 | Молчащий пробер получает закрытие через 5 с; decoy не отдаётся | 1 TCP-соединение |
| STL-17 | LOW | ratelimit | stealth:682 | `allow_peer` только после чтения до 16 KiB: slowloris обходит per-IP лимит | TCP + медленная отправка |
| TRP-05 | LOW | robustness | transport:433-442 | `ct.len() as u16` без проверки: >65 535 → рассинхронизация TCP-потока | [THEORETICAL] при MTU >65k |
| TRP-09 | LOW | race | transport:877-882; kestreld:289 | `register` перезаписывает conn_id без проверки; check-then-act между `contains` и `register` | [THEORETICAL] коллизия 2^-64 |
| TRP-10 | LOW | memory | transport:863,991-1004,1039-1044 | `probe_replies` живёт до следующего probe; `remove()` его не чистит | Долгий простой после probe |
| TRP-11 | LOW | fec | transport:205-220 | Повторный FEC для той же base перезаписывает предыдущий xor; легитимная группа теряет восстановление | Тот же пир |
| TRP-12 | LOW | fec | transport:125-127 | Payload >2048 молча отключает FEC для группы, не сбрасывая счётчик | [THEORETICAL] |
| TRP-13 | LOW | logic | transport:499,782-783 | `hdr_key` не обновляется при смене сессии; сейчас корректно только потому, что UDP всегда остаётся старой сессией | Будущий рефакторинг |
| TRP-14 | LOW | logic | transport:604-614,642 | `udp_blocked` липкий: сбрасывается только Pong'ом, не успешной отправкой | Транзиентная ошибка send_to |
| TRP-16 | LOW | liveness | transport:677-701 | TCP-очередь приоритетнее UDP: при непрерывном TCP-трафике Pong не обрабатывается | Нагруженный fallback |
| TRP-17 | LOW | log-dos | transport:664-672; kestrel.rs:213 | Любой мусорный UDP-пакет, прошедший `parse_header`, даёт `Err` → лог на пакет | UDP-флуд |
| TRP-18 | LOW | design | transport:323-388,574,691; kestrel.rs:218 | Прыжки портов декоративны: send/recv всегда socket 0; 3 сокета и 3 буфера мертвы; RTT всегда 50 мс | — |
| TRP-19 | LOW | reliability | transport:376-385; kestrel.rs:103-105 | Hop-порт зависит от системных часов (45 с слот) и от совпадения конфигов client/server (`nft` redirect); рассинхрон ломает связь | Сдвиг часов / разный range |
| CON-08 | LOW | async | kestrel.rs:150,216-226 | `interval` с Burst: после 8-секундного failover накопленные тики выполняются пачкой, повторяя попытки | Долгая ветка |
| CON-09 | LOW | busy-loop | kestrel.rs:131-137; kestreld.rs:195-200; tun:148-158 | `Ok(0)` трактуется как «продолжить», а не EOF → 100% CPU при закрытом/пустом источнике | Закрытый TUN/пустой MemoryIo |
| CON-11 | LOW | cancel-safety | transport:727-786 | Отмена `maybe_failover` на произвольном await оставляет частичное TCP/серверное состояние; self-heal только при следующем UDP-пакете | Таймаут 8 с / shutdown |
| CLT-11 | LOW | ops | cli/lib.rs:293-297,354-364 | `replace` → `del` не восстанавливает ранее существовавший маршрут; nft-таблицы с глобальными именами конфликтуют между инстансами | Рестарт с уже существующими правилами |
| CLT-12 | LOW | ipv6 | cli/lib.rs:320-331; kestrel.rs:71,99-102 | IPv6-адрес сервера парсится, но `apply_client` не использует `-6`, а ClientTransport всегда bind `0.0.0.0` | IPv6-only сервер |
| CLT-13 | LOW | validation | cli/lib.rs:78-100 | `validate_server` принимает любой `fallback_addr` с `':'`; `sni`, `tun_ip6`, `allowed_ips`, `udp_port_range` не валидируются; часть ошибок отложена до runtime | Плохой конфиг |
| CLT-14 | LOW | hygiene | cli/lib.rs:22-53 | `Debug`/`Clone` для конфигов печатает/копирует `stealth_psk`, `server_seed_hex` | Лог конфига |
| CLT-15 | LOW | parsing | cli/lib.rs:140-166 | URI: невалидный `mbps` молча игнорируется, host/SNI не валидируются, SNI не ограничен | Мусорный URI |
| CLT-16 | LOW | spec-drift | cli/lib.rs:206-238; transport:433-451 | ASSIGN-заголовок 11 байт, а не общие 19; AAD TCP-данных — только `seq`, а не `seq\|\|conn_id`; migration payload 24 B, а не 8 | 1 наблюдение протокола |
| TUN-01 | LOW | perf | tun:223-232,281-293 | `Vec<bool>` (32/128 байт) на каждый пакет в trie-lookup | Data plane |
| TUN-02 | LOW | perf | tun:35-43 | `recv_into` читает в offset 0 и делает `copy_within` в headroom вместо чтения сразу по смещению | Каждый пакет |
| TUN-03 | LOW | blocking | tun:117-134; kestreld.rs:299,350 | `std::process::Command` (`ip route`) синхронно блокирует worker async-runtime | Каждый connect/migration |
| TUN-04 | LOW | injection | tun:127-134 | `ip`-аргументы из конфига: имя/префикс, начинающиеся с `-`, интерпретируются как опции | [THEORETICAL] доверенный конфиг |
| TUN-05 | LOW | validation | tun:56-84; kestreld.rs:100-101 | `validate_*` допускает IPv6 `tun_ip`, но `kestreld` парсит его как `Ipv4Addr` и падает |

## 3. Detailed Breakdown

### 3.1. Cryptography & Stealth

#### 3.1.1. `kestrel-crypto` — построчный разбор

Файл: `crates/kestrel-crypto/src/lib.rs` (533 строки).

**Строки 19-24, константы и `CryptoError`.** `HEADROOM=64`, `TAG_LEN=16`. Ошибки не содержат секретов. OK.

**Строки 27, `ct_eq`.** `bool::from(a.ct_eq(b))` из `subtle`. Для `&[u8]` разной длины `subtle` возвращает `Choice(0)` без сравнения содержимого: утечка только факта длины, которая у stealth-тега фиксирована (16 B). Используется для session_id-тега. OK.

**Строки 29-36, `hw_aes`.**
- x86: `aes && pclmulqdq` — корректно для AES-GCM (AES-NI + CLMUL).
- aarch64: проверяется только `aes`, без `pmull`. GHASH на ARM без PMULL уходит в soft-реализацию `polyval`; она constant-time, поэтому это **не** уязвимость, но выбор AEAD неоптимален/непоследователен. **CRY-05 (LOW).**
- Прочие архитектуры: ChaCha. OK.

**Строки 41-49, `Cipher::new`.** `new_from_slice(key)` на `&[u8;32]` не может дать ошибку длины; `.map_err(Aead)` корректен. `Box<Aes256Gcm>` уменьшает размер enum. OK.

**Строки 52-56, `alloc`.**
```rust
let mut b = BytesMut::with_capacity(HEADROOM + len + TAG_LEN);
b.resize(HEADROOM + len, 0);
```
- `len` приходит из локального TUN (≤ MTU 1340) или из ограниченных TCP-кадров (≤ 65 535). Переполнение `usize` возможно только при `len > usize::MAX-80`, недостижимо из сети. **CRY-04 (LOW, `[THEORETICAL]`).**
- `resize` заполняет нулями только payload-часть; headroom остаётся неинициализированным (безопасно: не читается до записи).
- Память не утечёт: `BytesMut` владеет ей, drop освобождает.

**Строки 58-70, `aes_nonce`/`chacha_nonce`.**
- AES-GCM: 4 байта соли + 8 байт `seq`. 32-битная соль допустима, потому что ключ уникален на сессию, а `seq` не повторяется внутри неё.
- XChaCha: полные 16 байт соли + 8 байт `seq`.
- `to_be_bytes` детерминирован. OK.

**Строки 72-96, `seal`.**
- Строка 76: `buf.len() < HEADROOM` и `buf.capacity() < buf.len()+TAG_LEN` → `Length`. Проверка capacity гарантирует, что `extend_from_slice(tag)` не реаллоцирует буфер (иначе возможен был бы перенос и потеря in-place гарантий).
- Строки 78-93: `split_at_mut(HEADROOM)` даёт ровно payload; `InOutBuf::from(body)` шифрует in-place; detached tag возвращается.
- Строка 94: тег добавляется в конец.
- Паники нет: длины проверены, nonce фиксированной длины, `try_from` обрабатывается.
- Ошибка `encrypt_inout_detached` (теоретически длина in/out) маппится в `Aead`, буфер остаётся в неопределённом, но неопасном состоянии (вызывающий не должен его использовать).

**Строки 98-135, `open0` (ciphertext с индекса 0).**
- Строка 102: проверка `buf.len() < TAG_LEN`.
- Строки 103-108: тег копируется в стек.
- Строка 109: `ct.to_vec()` + строка 110 `vec![0u8; split]` — **две аллокации и копия на каждый пакет**. Это hot path UDP на клиенте (`process_payload` → `Session::open_raw`) и probe-путь на сервере. См. §5.
- Строки 111-131: тег проверяется RustCrypto; при ошибке `buf` остаётся ciphertext'ом (plaintext лежит в отдельном `plain`, который дропается). Это лучше, чем у `open`.
- Строки 132-133: при успехе `buf` очищается и заполняется plaintext'ом.
- Паники на коротком вводе нет.

**Строки 137-173, `open` (in-place с headroom).**
```rust
if buf.len() < HEADROOM + TAG_LEN { return Err(Length); }
let split = buf.len() - TAG_LEN;
...
let (_, body) = buf.split_at_mut(HEADROOM);
let ct = body.get_mut(..split - HEADROOM)?;
```
- `split >= HEADROOM` следует из проверки, `split - HEADROOM` не подползает под 0.
- Тег копируется до mutable-заимствования. OK.
- Строки 171-172: `truncate(split)` только после успеха.
- **CRY-03 (LOW):** при провале тега RustCrypto уже расшифровал (и, возможно, изменил) `ct` in-place, а функция возвращает `Err`, не очищая буфер. Все текущие вызовы (`open_data`, TCP-цикл) отбрасывают буфер, но это footgun: будущий вызывающий может случайно использовать неаутентифицированные данные. Фикс: `buf.clear()` на error или документация `/// # Safety`-стиля.
- **CRY-02:** ключ в `Cipher` не зануляется при drop (типы RustCrypto не ZeroizeOnDrop в текущей конфигурации). См. ниже.

**Строки 175-222, `ReplayWindow` (2048 бит).**
Доказательство корректности:
- `check(seq)` read-only. Если `seq > last` → `true` (новая вершина). Иначе `diff = last - seq` без underflow; `diff >= 2048` → `false`; иначе бит `d%64` слова `d/64` (32 слова) проверяется через `get(...).unwrap_or(0)`.
- `commit(seq)`:
  - при `seq > last`: `diff=seq-last`.
    - `diff >= 2048`: `bits.fill(0)` (все старые вне окна).
    - иначе сдвиг массива влево на `d` бит. Для `b==0`: `w = d/64 ≥ 1` (так как `d>0` и `d%64==0` ⇒ `d≥64`), цикл `i` от 31 до `w`, `bits[i]=bits[i-w]`, младшие `w` слов зануляются. Для `b!=0`: `bits[i] = bits[i-w]<<b | bits[i-w-1]>>(64-b)` для `i` от 31 до `w+1`, затем `bits[w]<<=b`, затем `bits[..w]=0`. Индексы `i-w-1 ≥ 0`; максимальный `i-w = 31-w ≤ 31`. Underflow нет.
    - `last=seq`.
  - Бит `diff=0` (или остаточный) ставится через `get_mut`.
- `accept` = `check` + `commit`; в продакшене не используется, только тесты.
- Границы покрыты тестами: 0, 2047/2048, 2049, большие прыжки.
- **Уязвимость «сдвига окна» без ключа невозможна:** `commit` вызывается только из `Session::open/open_raw` после успешного AEAD (строки 247-248, 255-256) либо из тестового `accept`. Отравление окна подделкой исключено; это подтверждает `security.rs::forged_replay_seq_does_not_poison_the_session` (seq=`u64::MAX`, мусорный тег → `Err`, затем легитимный пакет проходит).
- **CRY-07 (LOW):** публичный `accept()` мутирует окно без проверки тега. Если его использовать в обход `Session`, можно отравить окно. Сейчас только тесты.

**Строки 224-263, `Session`.**
- Поля: `master: Zeroizing<[u8;32]>`, два `Cipher`, две `Zeroizing<[u8;16]>` соли, `tx_seq`, `rx`.
- `seal` (237-243): guard `tx_seq == u64::MAX` → `Nonce`; seal; `checked_add`. Максимально используемый seq = `u64::MAX-1`, затем ошибка. Nonce не повторяется.
- `open` (245-250): `rx.check` → `open` → `rx.commit`. При ошибке AEAD commit не происходит.
- `open_raw` (252-258): то же через `open0`.
- `tx_seq`/`master_secret` (260-262): `master_secret` отдаёт ссылку на master. Используется для `header_key`/hop. **CRY-06 (LOW):** любой вызывающий может вывести/залогировать master; `KemKeypair::seed()` также отдаёт долгосрочный seed и нигде не используется.
- **CRY-01 (LOW):** `#[derive(Debug)]` на `Session`. `Zeroizing<T>` реализует `Debug` через внутренний `T`, поэтому `format!("{:?}", session)` напечатает master secret (и поля Cipher). В текущем коде `Session` в `{:?}` не логируется, но это готовый канал утечки при добавлении отладочного лога.
- **CRY-02 (LOW):** `tx`/`rx` ключи не зануляются; `master` и соли зануляются.

**Строки 265-292, `KemKeypair`.**
- `generate` (271-274): `ek.to_bytes().as_slice().to_vec()`; длина 1184.
- `from_seed` (276-280): `Seed::from([u8;64])`; ml-kem валидирует.
- `seed` (282-291): `to_seed()` → `Option`; `copy_from_slice` безопасен, так как `s.as_slice()` — ровно 64 байта; но это долгосрочный секрет (CRY-06).

**Строки 294-311, `Offer`/`client_offer`.**
- `server_ek.is_empty()` проверяется; реальная длина валидируется `EncapsulationKey::new_from_slice`.
- `EphemeralSecret::random()` + `EncapsulationKey::encapsulate()`; `ct` и `ss`.
- Строка 308-309: `pq.copy_from_slice(ss.as_slice())` — shared secret ML-KEM-768 ровно 32 байта; паники нет. `pq` (стек) не зануляется, копия уходит в `Zeroizing` (CRY-02).
- `Offer` не реализует Debug; `EphemeralSecret` зануляется на drop (feature `zeroize`).

**Строки 313-334, `server_accept`.**
- Строка 318: `client_x_pk.len() != 32 || kem_ct.is_empty()` → `Length`.
- `es.diffie_hellman(&PublicKey::from(cx))`: **CRY-08 (LOW)** — low-order public key даст нулевой shared secret, но `pqss` всё ещё секретен, так что сессия не компрометируется; `was_contributory()` не проверяется.
- `decapsulate_slice(kem_ct)`: неверная длина → `Kem`; неверный ciphertext того же размера → implicit rejection (псевдослучайный ss), что приведёт к рассинхрону сессии и провалу ASSIGN, а не к панике.
- Транскрипт: `client_x_pk || server_x_pk || kem_ct`; хэш BLAKE3. OK.
- `pq` (строка 325-326) не зануляется (CRY-02).

**Строки 336-347, `client_finish`.**
- `server_x_pk.len() == 32`; `diffie_hellman`; тот же транскрипт в том же порядке; `derive(..., initiator=true)`.
- Симметрия с `server_accept` подтверждена тестом `hybrid_exchange_both_directions`. OK.

**Строки 349-377, `derive`.**
```rust
let master = Zeroizing::new(derive_key(KDF_CTX, &input));
let k_c2s = derive_key("Kestrel-v1/c2s", &master[..]);
...
```
- `input = ss_x(32) || pqss(32) || transcript_hash(32)` = 96 байт, `Zeroizing<Vec<u8>>`; capacity ровно 96, реаллокации нет → зануление покрывает весь буфер.
- Контексты доменно разделены: `Kestrel-v1`, `/c2s`, `/s2c`, `/salt-c2s`, `/salt-s2c`.
- Направления: initiator (клиент) tx=`k_c2s`, rx=`k_s2c`; сервер наоборот. Коллизий ключей нет.
- Строки 357-369: `k_c2s`, `k_s2c`, `s_c2s`, `s_s2c`, `st`, `sr` — обычные массивы, не зануляются (**CRY-02**).
- `master` копируется в `Session` (строка 371) и зануляется в обеих копиях.

**Итог по nonce (доказательство).**
1. Ключ и соль направления создаются в `derive` из свежего гибридного секрета: `X25519` эфемерный клиентский секрет генерируется заново в каждом `client_offer`, ML-KEM encapsulation рандомизирован, серверный X25519 эфемерный. Даже при компрометации одного KEM мастер-секрет не детерминирован.
2. `tx_seq` инициализируется 0, инкрементируется ровно один раз на каждый успешный `seal`, под `Mutex`, без `Clone`, `Serialize`, `reset` или `set`-API.
3. `u64::MAX` запрещён guard'ом; nonce = f(seq), f инъективна (BE-байты; для AES ещё и фиксированная соль).
4. Направления используют разные ключи, ASSIGN/MIGRATION/Pong/данные делят один seq-пространство внутри сессии, поэтому даже control-фреймы не повторяют nonce.
5. Паника/рестарт: процесс не переиспользует сессию (нет персистентности), новый handshake → новые ключи. Форк после handshake теоретически скопировал бы состояние, но `fork()` в коде отсутствует.
Вывод: **повтор nonce не найден**, в том числе на границе `u64::MAX`.

---

#### 3.1.2. `kestrel-stealth` — построчный разбор

Файл: `crates/kestrel-stealth/src/lib.rs` (1015 строк). Основная часть после 715 — тесты.

**Строки 71-73, `now_secs`.** `unwrap_or_default` при часах до эпохи даст 0 → все handshake уйдут в fallback. Терминальное состояние, не атака.

**Строки 75-79, `random_u16`.** Ошибка RNG → `StealthError::Random`. OK.

**Строки 81-104, `Cur`.** Все чтения через `get(..n)` и `get(n..)`; `take` сначала проверяет head, потом tail. `u24` собирает из `get`. Паники на коротком вводе нет. Это правильный паттерн для сетевых парсеров.

**Строки 106-108, `be_u16`.** Проверены оба байта. OK.

**Строки 110-115, `push_ext`.** Молча пропускает data >65535. Это защищает от truncation длины, но скрывает ошибку конфигурации (STL-07). OK для доверенных входов.

**Строки 117-130, `record`.**
- handshake length пишется 3 байтами вручную: `(len>>16) as u8`, `(len>>8)`, `len`.
- record length: `hs.len() as u16` — **усечение при hs.len()>65535** (STL-07).
- Для штатных размеров (<1600) всё корректно.

**Строки 132-137, `stealth_key`.** `derive_key("Kestrel-stealth/v1.1", psk)`. Публичный EK не участвует. Требование выполнено.

**Строки 139-165, `is_public_ip`/`valid_dns_name`.**
- V4: loopback/private/link-local/unspecified/broadcast/doc/multicast/0/8/≥224 и 100.64/10 исключены.
- V6: mapped→рекурсия, loopback/unspecified/multicast/link-local/ULA/2001:db8/2001:2/2002 исключены.
- Пробелы: `198.18.0.0/15` (benchmark), `100::/64` (discard), `fec0::/10` (deprecated site-local), `3fff::/20` (doc) не исключены. Это ослабляет SSRF-фильтр, но не даёт доступа к типичным внутренним сетям. **Замечание в §7.**
- `valid_dns_name`: длина ≤253, метки 1..63, alnum/`-`, без `-` на краях. Не пропускает IP-литералы (там точки и цифры могут быть валидными метками, но `safe_fallback_target` сначала пробует `parse::<IpAddr>`).

**Строки 167-181, `safe_fallback_target`.**
- IP-литерал или невалидное имя → decoy.
- `lookup_host((host,443))` асинхронно; ошибка → decoy.
- Требуется, чтобы **все** resolved-адреса были public; connect идёт на строку `first` (`IP:443`), а не на имя → DNS-rebinding гонка исключена. Это сделано правильно.
- Остаток: если `first` недоступен по семейству (A-first при v6-only), connect упадёт; happy-eyeballs нет. Мелочь.
- `fallback_host` (явный конфиг) не проходит allowlist — это админ-намерение.

**Строки 183-189, `ClientHelloInfo`.** Поле `raw` нигде не читается (STL-12).

**Строки 194-198, `grease`.** [STL-01]
```rust
Ok(u16::from_be_bytes([(b[0] & 0xF0) | 0x0A, (b[1] & 0xF0) | 0x0A]))
```
RFC 8701 определяет GREASE как `0x0A0A, 0x1A1A, ..., 0xFAFA` — **оба байта равны**. Здесь байты независимы: например, `0x3A7A`. Chrome/Edge/Firefox всегда шлют `0x?a?a`. DPI, валидирующий GREASE-инвариант (а такие есть в fingerprint-наборах), отличает Kestrel от браузера. Встречается 7 раз за handshake. Вектор атаки: пассивное наблюдение → пометка «не браузер». Стоимость: 1 ClientHello. Фикс: `let g=(b[0]&0xF0)|0x0A; Ok(u16::from_be_bytes([g,g]))` — 0 LoC.

**Строки 200-302, `build_client_hello`.** Побайтовая карта:

| Поле | Код | Значение | Оценка |
|---|---|---|---|
| record type/ver/len | 301 | `16 03 01 len16` | корректно |
| hs type + u24 len | 301 | `01` + 3 B | корректно |
| legacy_version | 285 | `03 03` | корректно |
| random | 286-288 | 32 B, RNG error ignored | STL-06 |
| session_id | 289 | 32 B stealth tag | **STL-02: отсутствует 1-байтный length-prefix** (TLS: `legacy_session_id<0..32>`) |
| cipher_suites | 290-296 | len 8: GREASE, `1302,1303,1301` | порядок отличается от Chrome (STL-14) |
| compression | 297-298 | `01 00` | корректно |
| extensions len | 299 | `exts.len() as u16` | усечение (STL-07) |
| ext GREASE(g1) | 217 | empty | валидный тип, но GREASE-значение кривого вида |
| 0x0000 SNI | 219-228 | list len, type 0, host len, host | host len as u16 без проверки |
| 0x0017 EMS | 229 | empty | Chrome обычно не шлёт EMS в TLS1.3 CH — минорное отклонение |
| 0xff01 renegotiation | 230 | `00` | корректно |
| 0x000a groups | 232-234 | GREASE(g2), 0x11EC, 0x001D | **STL-02: отсутствует 2-байтная длина `named_group_list`**; g2 кривой |
| 0x000b point formats | 235 | `01 00` | корректно |
| 0x0023 session_ticket | 236 | empty | корректно |
| 0x0010 ALPN | 238-246 | len16 + список | длина u16 без проверки |
| 0x0005 status_request | 248 | `[1,0]` | **STL-02: минимум 5 байт по RFC 6066** |
| 0x000d sigalgs | 250-258 | 12 алгоритмов, включая SHA-1 `0201/0203` | STL-14 |
| 0x0012 SCT | 259 | empty | корректно |
| 0x0033 key_share | 261-269 | GREASE entry (len 1, `00`) + `11EC` + len1120 + X25519\|\|MLKEM ct | **STL-02: отсутствует 2-байтная длина `client_shares`** |
| 0x002d psk_modes | 271 | `01 00` | корректно |
| 0x002b supported_versions | 273 | GREASE(g5) + `03 04` | **STL-02: отсутствует 1-байтная длина списка версий**; g5 кривой |
| 0x001b compress_cert | 274 | `[2, 0x02, 0x02]` | **STL-02: алгоритм 0x0202 невалиден (brotli=0x0002)** |
| 0x4469 ALPS | 275 | empty | Chrome шлёт непустые settings; минор |
| 0x0015 padding | 277-281 | до `target_ch_len`, cap 4096 | корректно |
| trailing GREASE | 282 | empty | кривой GREASE |

- Длины `u16` для SNI/ALPN/extensions/record не проверяются на `> u16::MAX` (**STL-07**). При типичном SNI это не проблема; при конфиге `sni` в десятки килобайт CH станет битым.
- Padding: `pad = target - overhead(82) - exts.len() - 4`; фактический overhead 81+suites(8), поэтому итоговая длина ≈ target+7. Косметика.
- **STL-06:** строка 287 `let _ = getrandom::fill(&mut random);` — при отказе RNG random останется нулевым. Это не ключевой материал (ключи идут из x25519-dalek/ml-kem, где RNG-ошибка обрабатывается иначе), но это устойчивый fingerprint.

**Строки 304-362, `parse_client_hello`.**
- Строка 306: жёсткий cap 16 384.
- Проверяет content type `0x16`, record version `0x0301|0x0303`, record length через `take`, handshake type `0x01`, u24 length, legacy_version `0x0303`.
- `random` 32, `session_id` читается как ровно 32 B без length-prefix (в реальном TLS это `legacy_session_id<0..32>` с 1-байтным префиксом; парсер согласован с билдером, но не с RFC 8446; для пробера с 0-байтным sid парсинг вернёт None → fallback; не паника).
- cipher suites/compression пропускаются через `take`.
- extensions: `ext_total` берётся из `take`, все чтения через `Cur`.
- key_share: итерация по записям, GREASE пропускается; для `0x11EC` требуется `kd.len() >= 48`, `x_pk=first32`, `kem_ct=rest`.
- SNI: `String::from_utf8_lossy(...).into_owned()` — аллокация, но вход ограничен 16 KiB.
- Возвращает `Some` только если найден и x_pk, и kem_ct (`x_pk?`, `kem_ct?`), иначе None → fallback.
- Дубликаты key_share: побеждает последний `0x11EC`; тег привязан к key_share, так что злоумышленник не может подменить без PSK.
- Хвост после record игнорируется (`handle_inner` уже прочитал его в `first` и отбросит). Для сервера это безопасно; для TCP-потока после handshake хвост не должен попадать в reader (см. §3.2).
- Паники нет: проверено фаззингом формы + `property_10k_mutated_packets`.

**Строки 364-378, `make_session_id`.**
```
timestamp(8) || nonce(8) || tag(16)
tag = BLAKE3-keyed(stealth_key, timestamp||nonce||key_share)[..16]
```
`getrandom` для nonce обрабатывается (`?`). `tag.as_bytes().get(..16)` проверен. Тег не зависит от EK. OK.

**Строки 380-392, `verify_session_id`.**
- `|ts - now| > 60` → false; `abs_diff` безопасен.
- Тег сравнивается через `ct_eq` (constant-time).
- Порядок проверок раскрывает только валидность timestamp, не секрет.
- Не привязаны SNI/ALPN/padding; см. STL-10 (это не даёт обхода, так как сервер игнорирует SNI в authentic-ветке).

**Строки 394-400, `be_u64`.** Zero-pad через `get`; для 8-байтного входа точен. OK.

**Строки 402-434, `ReplayCache`.**
- `HashMap<[u8;32], Instant>` + `VecDeque` порядка. Все операции под одним `std::sync::Mutex`, удерживается только синхронно (нет await) → не блокирует runtime.
- `insert_if_new`: `lock().ok()` при отравлении → `false` (fail-closed, handshake уйдёт в fallback).
- TTL 90 с; cap 16 384; при переполнении вытесняется самый старый.
- **STL-10 (LOW):** (a) окно timestamp ±60 с, а TTL 90 с: при клиентских часах, ушедших вперёд на 60 с, запись может истечь за 30 с до конца окна принятия → replay возможен в этом зазоре (нужен on-path захват и точный тайминг); (b) если истёкший hash вставлен снова, `order` получает дубликат, а cap-loop может сначала выкинуть только что вставленную запись. Фикс: `CACHE_TTL=150` (0 LoC) и удаление истёкшей записи из `order` перед вставкой (+2 LoC).
- Ёмкость и TTL защищают от неограниченного роста.

**Строки 436-457, `inspect_first_bytes`.**
- `parse` → None ⇒ Fallback.
- key_share собирается из `x_pk||kem_ct` — ровно как в билдере.
- `verify_session_id` → Fallback.
- `hash = BLAKE3(session_id)`, `insert_if_new` → Fallback при повторе.
- Кэш вставляется **до** `server_accept`; при ошибке decap тег уже сожжён (не security, но клиент должен повторить с новым hello).
- Паники на любом вводе нет (fuzz-target).

**Строки 459-467, `server_confirm`.** `BLAKE3-keyed(secret, session_id||server_x_pk)[..16]`. Не содержит секрета сессии и **никем не проверяется** (STL-04). `copy_from_slice` защищён `if let Some(v)=...get(..16)`, но хэш всегда 32 B → безопасно.

**Строки 469-490, `build_server_hello`.** [STL-04]
```rust
body.extend_from_slice(&[0u8; 32]);   // random
body.extend_from_slice(&[0u8; 32]);   // legacy_session_id_echo
...
kd = server_x_pk(32) || confirm(16)   // key_share len 48
```
- RFC 8446 §4.1.3 требует `legacy_session_id_echo` (с 1-байтным length-prefix) = session_id клиента (здесь всегда 32-байтный тег) и случайный `random`. Здесь 32 нулевых байта **без** length-prefix и нулевой `random`.
- `key_share` для X25519MLKEM768 в реальном TLS = server X25519 pk (32) + ML-KEM ciphertext (1088) = 1120, а не 48.
- Нет `ChangeCipherSpec`, `EncryptedExtensions`, `Certificate`, `CertificateVerify`, `Finished`.
- Клиент (`parse_server_hello`) читает это как свой формат и не проверяет `confirm` (transport:744-745, kestrel.rs:81-82) → тег не выполняет функцию аутентификации. Реальная аутентификация сервера — AEAD ASSIGN-фрейма.
- Вектор: 1 TCP-проба с TLS ClientHello; DPI видит нарушение формы. Стоимость: 1 соединение.
- Фикс (полный) требует настоящего TLS-стека или эмуляции ~50+ строк и выходит за бюджет; минимум: echo session_id, случайный random, проверить confirm на клиенте (+4..6 LoC). Задокументировано в SPEC §4 как осознанный компромисс.

**Строки 494-529, `parse_server_hello`.**
- Все чтения через `Cur`; cap длины record задаётся вызывающим (read_tls_record ≤16 384; `maybe_failover` читает u16 без cap → до 65 535, но проверка `take(rec)` и память ограничены).
- Возвращает None, если первый key_share-extension не `0x11EC` (STL-13), если `kd.len() != 48`, и т.д.
- Не проверяет `confirm` (не его задача, но клиент тоже не проверяет).

**Строки 531-557, `frame_packet` (в продакшене не используется).**
- Строка 534 проверяет `HEADROOM+TAG_LEN`.
- `pad = t - ct_len - 10` при `t > ct_len+10`; `pad > 4096` → ошибка.
- Строки 542-543 мутируют буфер (`resize`/`extend`), и только потом строка 547 проверяет `total` на `u16`. При ошибке буфер уже изменён (STL-18, LOW; dead code).
- `off = HEADROOM-13 = 51`; запись 13-байтного TLS-заголовка + seq через `get_mut`, затем `advance(51)`.
- `pad as u16` безопасен из-за cap 4096.
- Зеркально `parse_frame` (562-577): `checked_add`, `checked_sub`, все срезы через `get`.

**Строки 580-584, `vision_target`.** RNG error → None (без padding). В продакшене не используется.

**Строки 586-713, `StealthServer`.**
- `new` (598-605): `secret=stealth_key(psk)`, cache, permits 64, clients map.
- `allow_peer` (607-617): под std Mutex; `retain` 60 с; окно 10 с; 8 попыток. Ошибка lock → false (fail-closed). Вызывается только из fallback (хорошо: authentic handshakes не расходуют бюджет). STL-11 (IPv6) и STL-09 (очистка только при вызове).
- `handle` (620-625): `timeout(300s, handle_inner)`. Это общий дедлайн на handshake+relay.
- `handle_inner` (629-675):
  - читает первый фрагмент в `first` (cap 16 KiB + chunk), с `read_timeout` на каждый read;
  - решение принимается сразу после полного record или явно не-TLS байта;
  - `n==0` при пустом first → Length;
  - если первый байт `0x16`, ждёт полный record (len ≤16 384), иначе relay;
  - `inspect_first_bytes` → Authentic/Fallback;
  - Authentic: `server_accept`; ошибка → fallback (прозрачно); иначе `server_confirm`, `build_server_hello`, `write_all`, вернуть `(Some(...), stream)`.
  - **STL-15:** если клиент молчит, через 5 с закрываем без decoy.
  - **STL-17/CON-07:** до этой точки per-IP rate limit не применяется; slowloris может держать задачу до 300 с, отправляя 1 байт раз в <5 с.
- `fallback` (677-712):
  - `allow_peer(peer ip)`;
  - `relay_permits.acquire()` с таймаутом 10 с; permit держится до конца relay;
  - SNI из неаутентифицированного CH; `safe_fallback_target` при auto; иначе decoy/явный хост;
  - `TcpStream::connect` с `connect_timeout`;
  - `write_all(&first)` с таймаутом; `flush` с таймаутом, но результат игнорируется;
  - `copy_bidirectional` с `relay_timeout`, без ограничения полосы;
  - **STL-08:** при auto это открытый релей на любой публичный `:443`; **STL-16:** permit можно держать 300 с;
  - ошибки возвращаются, но kestreld их молча отбрасывает (`Err(_) => return`), клиент видит закрытие.
- **STL-09:** `clients` очищается только при следующем fallback. Ограничено числом уникальных IP; при отсутствии fallback живёт вечно. Небольшой, но реальный рост.

### 3.2. Transport & State Machine

Файл: `crates/kestrel-transport/src/lib.rs` (1629 строк; тесты с 1106).

#### 3.2.1. Форматы на проводе (байт за байтом)

**UDP data / probe / pong / FEC** (17-байтный маскированный заголовок):

```
offset  size  field
0       1     flags_clear  (0x00 data, 0x40 FEC, 0x20 probe, 0x21 pong)
1       8     conn_id (BE)
9       8     seq (BE; для FEC = base_seq)
17      ..    AEAD ciphertext+tag (data/probe/pong) | lens[8] || xor (FEC)

wire[i] = clear[i] XOR BLAKE3(K || "kestrel-hdr-mask" || ciphertext[0..16])[i], i<17
K = BLAKE3-derive_key("Kestrel-v1.1/hdr", master_secret)
AAD(data)  = clear header (flags||conn_id||seq)
AAD(probe) = clear header с flags=0x20 (reply тоже 0x20 в AAD!)
```

- Минимальный размер датаграмма для обработки: 33 B (`unmask_header`, строка 101). Probe/Pong ровно 33 B.
- FEC не имеет AEAD: 16 B длин + XOR до 2048 B.
- Маска не является MAC, но без `K` нельзя целенаправленно выбрать unmasked-заголовок.

**TCP-кадры** (`kestreld`/`kestrel-cli`):

```
ASSIGN   (11 B header): magic 0x1A | conn_id(8) | len(2) | ct
                       ct = AEAD(ipv4[4] || ipv6[16]) + tag(16), AAD = conn_id, seq = 0
DATA     (19 B header): magic 0x18 | conn_id(8) | len(2) | seq(8) | ct
                       AAD = seq(8)  ← SPEC §6 заявляет seq || conn_id
MIGRATE  (19 B header): magic 0x4D | conn_id(8) | len(2) | seq(8) | ct
                       AAD = conn_id || seq, payload = old_cid(8) || seq(8) || seq(8)
                       ← SPEC §6 заявляет только old_conn_id[8]
```

Замечания:
- ASSIGN не использует общий 19-байтный заголовок (нет seq) и не проходит через `spawn_tcp_reader` (тот знает только `0x18`/`0x4D`). Это spec-drift **CLT-16**, но не баг: assign читается отдельным exact-read.
- `conn_id` в ASSIGN/DATA/MIGRATE идёт **открытым текстом**. Это важно для TRP-07.
- `write_tcp_hdr` (433-442) пишет `ct.len() as u16` без проверки (**TRP-05**).

#### 3.2.2. Заголовки и маска

**Строки 43-50, `parse_header`.** Требует ≥17 B; `flags & 0x80 != 0` → None (QUIC short-header форма); `conn_id`/`seq` через `get(..).try_into().ok()?`. Zero-panic.

**Строки 52-58, `write_header`.** Проверяет длину; все копирования через `get_mut`. Ветки `else` недостижимы после проверки, но корректны.

**Строки 60-77, `data_aad`/`migrate_aad`.** `data_aad` аллоцирует `Vec` на 17 B на каждый пакет; `migrate_aad` — 16 B. Perf (§5). AAD не включает `SocketAddr` осознанно (NAT/roaming) — это же открывает TRP-08.

**Строки 79-98, `header_key`/`header_mask`/`apply_mask`.**
- `header_key` = derive от master, не от EK. Требование выполнено.
- `header_mask`: BLAKE3 (не keyed mode, но ключ идёт первым вводом; length-extension не применим), `ct[..16]` (или весь ct, если короче), 17 байт выхода.
- `apply_mask` через `zip` не паникует при коротком hdr.

**Строки 100-107, `unmask_header`.** Требует ≥33 B; `split_at(17)`; маска по payload[..16]; XOR в стек; `parse_header`. Корректно.

**Строки 109-112, `u16_at`.** `at+2` может переполниться только при `at ≈ usize::MAX`; все вызовы имеют малые константы (§7, `[THEORETICAL]`).

#### 3.2.3. FEC

**Строки 114-161, `FecEncoder::push`.**
- `MAX_PAYLOAD=2048`; payload больше → `None` **без обновления состояния** группы (**TRP-12**, `[THEORETICAL]` при MTU 1340).
- `base = (seq/8)*8`; смена base сбрасывает слоты.
- `slot = seq%8`; `count` увеличивается при первом заполнении.
- При `count==8`: `lens[i]=p.len() as u16` (≤2048, безопасно), XOR по байтам через `get_mut(j)` (короткие пакеты дополняются нулями), `xor.truncate(max)`, заголовок пишется с `conn_id=0` (потом вызывающий подставляет свой), выход, сброс слотов и `count`, но `base` остаётся.
- Аллокации: `vec![0;2048]` на каждую группу + `payload.to_vec()` на **каждый** пакет (даже когда группа неполная) + `Vec` выхода. Это заметная цена в data plane (§5).

**Строки 163-254, `FecDecoder`.**
- Структуры: `data: HashMap<base,[Option<Vec<u8>>;8]>`, `lens`, `fec`, `order: VecDeque`, `completed: HashSet`.
- `slot/base` (174-175): `seq - seq%8`, underflow невозможен (`slot ≤ seq`).
- `touch` (179-190): `retain` O(512) на каждый пакет, затем push; при `order.len()>512` вытесняются старейшие из всех карт. Это даёт жёсткий cap 512 групп.
- `on_data` (192-203): `payload.len()>2048` → None. Если группа `completed` → None (вызывающий затем попробует прямой путь). Заполняет слот и длину, `touch`, `try_recover`. **Данные попадают в декодер до AEAD.**
- `on_fec` (205-220): `xor.len()>2048` или `lens[i]>2048` → None. Не перезаписывает уже известные ненулевые длины данных. Вставляет `xor.to_vec()`, `touch`, `try_recover`.
- `try_recover` (222-245):
  - нужен ровно один missing слот;
  - `len = lens[idx]` (≤2048), `out=vec![0;len]`;
  - XOR всех полученных слотов и xor с проверками `j<len`, `get_mut`;
  - сохраняет восстановленный пакет, помечает `completed`, удаляет FEC, возвращает `(base+idx, out)`.
  - **Overflow `base+idx`:** `base` кратен 8 и ≤ `u64::MAX-7`, `idx<8` ⇒ результат ≤ `u64::MAX`. Переполнения нет даже при `seq=u64::MAX`.
- `prune` (247-253): retain по всем картам.
- **TRP-02:** на клиенте `on_data`/`on_fec` вызываются для любого датаграмма, у которого после unmask-а `parse_header` дал валидную форму; ключ здесь не нужен. Мусор может заполнить 512 групп (~1 MiB: 512×(2048+16+…) только `fec`+`lens`) и вытеснить легитимные.
- **TRP-03:** максимум на пира ≈ 512 × (8×2048 + 2048) ≈ 9.4 MiB + overhead; глобального лимита нет.
- **TRP-11:** повторный `on_fec` для той же base перезаписывает xor; легитимная группа может потерять восстановление (в пределах одного пира).
- **Память не переполняется:** все длины проверены, все индексы через `get`, cap 512.

#### 3.2.4. Pacer и QualityMonitor

**Строки 256-278, `Pacer`.**
- `rate: Option<f64>`; `inner: std::sync::Mutex<(tokens, Instant)>`.
- В цикле: lock, пополнение по elapsed, если хватает — вычитание и return; иначе вычисление задержки; guard дропается до `sleep`. **Мьютекс не удерживается через await** — правильно.
- Нет cap на накопленные токены → после простоя разрешён неограниченный burst (**TRP-20**, LOW policy, не security).
- Отравленный мьютекс → `return` без pacing (fail-open, но процесс уже в плохом состоянии).
- `f64` NaN: `r > 0.0` ложно → без pacing. Бесконечность → без реальных задержек.

**Строки 280-307, `QualityMonitor`.**
- `on_sent`: если окно ≥2 с, обнуляет `sent/recv` и переставляет окно; затем `sent+=1`.
- `on_recv`: `recv+=1`, `last_rx=now`.
- `note_blocked`: `sent=max(1)`, `recv=0`, окно=now.
- `degraded`: при `sent>0` — silence (`last_rx>1.5s`) **или** loss >20%.
- **TRP-15/CON-03:** `sent` и `recv` не парные (это счётчики отправленных и принятых пакетов, а не доставленных), окно сбрасывается только при следующей отправке, и нет `reset()` при failover/failback. Асимметричный трафик (upload) или простой дают ложный `degraded`; после failback состояние не сбрасывается → немедленный повторный failover каждые ~5 с.

#### 3.2.5. Прыжки портов

**Строки 309-321, `derive_hop_port`.** `H=BLAKE3(secret||"kestrel-hop-v1"||slot_be)`, `lo + u32_be(H[..4]) % span`. При `hi<=lo` возвращает `range[0]`. Переполнения/деления на 0 нет. Секрет — per-session master-derived (§3.1), не EK.

**Строки 323-388, `PortHopper`.**
- `new(bind,count)`: `count` сокетов, `SO_RCVBUF/SNDBUF=4 MiB`, порт `bind.port()+i` через `saturating_add`. При порте 65533..65535 несколько сокетов получат один и тот же порт → `EADDRINUSE` (TECH_DEBT B-021).
- `socks: Vec<Arc<RwLock<Arc<UdpSocket>>>>`; `load` клонирует Arc под read-lock (guard не пересекает await); `store` под write-lock.
- `hop` меняет `active` и `last_hop`; `maybe_hop(rtt)` крутит при 45 с или `rtt > 2*baseline`.
- `refresh_slot` использует **системные часы** и 45-секундный слот; всегда пересчитывает.
- **TRP-18:** `send`/`recv_once`/probes всегда используют `load(0)`; `active` читает только `active_port()` (тесты). Три из четырёх сокетов и три из четырёх буферов не используются. `maybe_hop` в kestrel.rs вызывается с константой 50 мс, поэтому RTT-ветка никогда не срабатывает.
- **TRP-19:** hop-порт зависит от часов; сервер принимает весь диапазон только при наличии `nft` redirect (CONFIG). Разные `udp_port_range` у клиента и сервера → потеря связи.

#### 3.2.6. TCP-фрейминг

**Строки 394-403, `read_exact_checked`.** Цикл `read` в `b[off..]`; при `0` → `Length`. Аллокация `vec![0;n]` до чтения. Нет таймаута (TRP-06).

**Строки 405-431, `spawn_tcp_reader`.**
- Канал 64.
- Заголовок 19 B; `magic`, `cid`, `len=u16`.
- `0x4D`: читает `len` байт, `mseq` из `head[11..19]`, отправляет `Migration(cid,mseq,ct)`.
- `0x18`: `seq` из `head[11..19]`, отправляет `Frame`.
- Любой другой magic → break (закрывает соединение).
- `head.get(...).unwrap_or(...)` не паникует (заголовок ровно 19).
- **TRP-06:** `vec![0; len]` до аутентификации (до 64 KiB на кадр, канал 64 → до 4 MiB на соединение) и нет deadline на частичный кадр.

**Строки 433-442, `write_tcp_hdr`.** `head[0]=magic`; копирования через `get_mut`; `ct.len() as u16` — **TRP-05**.

**Строки 444-452.** Обёртки DATA/MIGRATION.

#### 3.2.7. `ClientTransport`

**Поля (454-474).** `tcp_write`, `tcp_rx`, `udp_session`, `session`, `conn_id`, `udp_conn_id`, `udp_blocked`, `hdr_key`, `hopper`, `fec_enc/dec`, `pacer`, `quality`, `buffers` (4×2048, используется только [0]), `hop_base`.

**Строки 476-494, `new`.** `PortHopper::new(bind,4)`; 4 буфера; `hdr_key=header_key(master)`; `udp_conn_id=conn_id`.
- 3 сокета и 3 буфера лишние (TRP-18).

**Строки 496-532, accessors.** `session()`, `on_tcp()`, `udp_blocked()`, `set_header_key` (мёртв), `set_verbose`, `probe_source_port`, `rebind_primary_socket`, `install_tcp_fallback`, `refresh_slot_now`, `note_sent`.
- `rebind_primary_socket` (506-519): молча возвращает при любой ошибке; уведомляет `socket_changed`.
- `install_tcp_fallback` (521-525): тестовый вход в TCP-состояние; `udp_session=Some(session.clone())` (та же сессия), `conn_id` не меняется. Это нарушает боевой инвариант «TCP-сессия ≠ UDP-сессия», но тест корректен.
- `refresh_slot_now`: если расписание есть, обновляет `server_udp`.

**Строки 535-548, `send_junk`.** `junk_sent=true` до отправки; RNG-ошибки игнорируются → возможны нулевые junk (LOW). Три датаграмма 64..512 B с socket 0.

**Строки 556-618, `send`.**
- TCP-ветка (557-569): locks `session`, `seq=tx_seq`, `aad=seq`, `alloc(plain.len())`, seal, `ct.to_vec()`, `write_tcp_frame(w,...).await`. Всё это выполняется под внешним transport-mutex (в kestrel.rs) и без таймаута (**CON-05**). При ошибке записи `tcp_write` остаётся `Some` → состояние не меняется.
- UDP-ветка:
  - socket 0;
  - lock session, seq, AAD data_aad, alloc, seal, разблокировка;
  - заголовок пишется в headroom (`off=47`), `advance(47)`, маска по ciphertext;
  - `fec_enc.push(seq, payload)` может аллоцировать и вернуть FEC; FEC-заголовок переписывается с реальным `conn_id` и маскируется;
  - `pacer.wait(fec.len()).await` и `send_to(fec)`; ошибка → `udp_blocked=true`, `note_blocked` при EPERM, `Err`;
  - `pacer.wait(buf.len()).await`, `quality.on_sent()`, `send_to(buf)`; ошибка → аналогично.
  - **Важно:** `pacer.wait` может спать долго под внешним mutex (CON-04/CON-05).
  - FEC отправляется раньше data; если data-send упадёт, пакет всё ещё может быть восстановлен получателем из FEC.
  - `udp_blocked` не сбрасывается при успехе (**TRP-14**).

**Строки 620-673, `process_payload`.**
- Probe reply (621-645):
  - если flags содержат `PROBE_REPLY` и `udp_session` есть:
    - AAD строится с `flags=FLAG_PROBE` (не `PROBE_REPLY`) и `conn_id/seq` из заголовка;
    - `open_raw(seq,...)` на UDP-сессии: replay-check → open0 → commit;
    - при успехе: `session=udp`, `conn_id=udp_conn_id`, `refresh_slot_now`, `udp_session=None`, `tcp_write.shutdown().await` (ошибка игнорируется), `tcp_write=None`, `tcp_rx=None`, `udp_blocked=false`; логируется «TCP_FALLBACK -> UDP_ACTIVE».
    - при неуспехе/`udp_session=None` — просто `Ok(None)`, **без потребления replay-seq** (см. ниже «отложенный replay»).
  - `conn_id` не сравнивается с `udp_conn_id` явно, но он входит в AAD, а сессия уникальна для conn_id → подмена невозможна без ключа.
- FEC/data (647-663):
  - FEC: `payload.len()<16` → None; длины через `u16_at`; xor=`payload[16..]`; `on_fec`; результат или прямой путь.
  - data: `on_data`; если восстановлен `Some((seq,ct))`, используется он; иначе прямой `(hdr.seq,payload.to_vec())`.
  - **До AEAD** декодер уже изменён (TRP-02/TRP-03).
- AEAD (664-672): `data_aad`, `BytesMut::from(ct)`, lock session, `open_raw`, `quality.on_recv()`, `plain.to_vec()`.
  - При ошибке возвращается `Err` → на клиенте main loop только логирует (TRP-17).
- **Отложенный replay Pong:** если Pong пришёл вне TCP-состояния (`udp_session=None`), его seq не коммитится. Если позже клиент снова войдёт в TCP-fallback с той же UDP-сессией, захваченный/задержанный Pong можно повторить (если seq ещё в окне) и принудительно вернуть клиент в UDP. Влияние низкое (state confusion), но это реальный нюанс.

**Строки 676-719, `recv_once`.**
- TCP-ветка (677-688): `rx.try_recv()`; обрабатывается только `Ok(TcpMsg::Frame)`; `Migration` в клиентском читателе молча теряется; `Disconnected` игнорируется → **CON-01** (состояние не меняется). AEAD под session-lock, `quality.on_recv`, `buf.to_vec`.
- UDP-цикл (690-718):
  - reload socket 0 каждый цикл;
  - `select! { timeout(50ms, sock.recv_from(b)), socket_changed.notified() => continue }`;
  - `recv_from` cancel-safe (потеря датаграмма при отмене не происходит);
  - `notified()` cancel-safe; lost wakeup возможен в теории, но 50-мс таймаут гарантирует перечитывание socket 0 (**CON-12**);
  - `raw.to_vec()` — аллокация;
  - `unmask_header` с `hdr_key`;
  - `process_payload`;
  - `Ok(Some)` → вернуть;
  - `Ok(None)` и «были в TCP, TCP исчез» → вернуть пустой sentinel (Pong);
  - `Err` → вернуть;
- **TRP-16:** TCP-очередь проверяется раньше UDP; при непрерывном TCP-трафике Pong не обрабатывается.
- **TRP-17:** мусор с валидной формой заголовка после unmask даёт `Err`.
- Таймаут 50 мс ⇒ 20 пробуждений/с на клиента даже в простое (CPU).

**Строки 721-725, `recv`.** Цикл до `Some`.

**Строки 727-786, `maybe_failover`.** Пошагово:
1. `if tcp_write.is_some() || !quality.degraded() { return Ok(false) }`.
2. `TcpStream::connect(server_tcp).await?` — **без таймаута внутри** (CON-10); вызывающие оборачивают в 8 с.
3. `set_nodelay(true)?`.
4. `build_client_hello(server_ek,cfg,now)?`.
5. `write_all(ch).await?`.
6. Читает ровно 5 байт record-заголовка, проверяет `0x16`, `rec_len`, читает body; `parse_server_hello`.
7. `client_finish(offer, &hello.x_pk)?` — **`hello.confirm` не проверяется** (STL-04).
8. Читает 11-байтный ASSIGN-заголовок, `new_cid`, `alen`, ciphertext; строит `full` с headroom; `sess.open(0, &new_cid.to_be_bytes(), &mut full)?`; `body.len()<20` → Length.
9. Формирует migration payload: `old_cid || migrate_seq || migrate_seq` (24 B), AAD `migrate_aad(new_cid, migrate_seq)`, seal.
10. `into_split`, `write_migration_frame(w,new_cid,seq_used,&sig).await?`.
11. Устанавливает `tcp_rx`, `tcp_write`, `udp_session=Some(old session)`, `conn_id=new_cid`, `session=new`.
12. Возвращает true.
- **CON-11:** отмена на любом await оставляет частичное состояние на сервере (новый peer/IP, возможно принятая миграция) и не откатывает клиент; следующий UDP-пакет обычно восстанавливает primary owner, но IP резервируется.
- **TRP-13:** `hdr_key` не пересчитывается (сейчас это нужно для probe-ов на старый conn_id).
- Серверу клиент не сообщает об успехе/неуспехе миграции (CON-01).

**Строки 788-796, hop-обёртки.** `set_hop_schedule` сразу пересчитывает слот; `maybe_hop` передаёт rtt в hopper и обновляет `server_udp`.

**Строки 799-840, `send_probes`.**
- Требует `udp_session`; иначе Ok.
- `refresh_slot_now()`.
- 3 раза: socket 0; `alloc(0)`; lock UDP-сессию, seq, AAD probe, seal; заголовок probe; маска по `hdr_key` (старому); `send_to(server_udp)`.
- Ошибка отправки → `udp_blocked=true` и `Err` (PROBER логирует и переподключает сокет).
- **Не обновляет** `quality`, не проверяет ответ.
- SERVER: Pong потребляет server tx_seq; probes потребляют client tx_seq.

**Строки 843, `failback_done`.** `tcp_write.is_none() && udp_session.is_none()`. В чистом UDP_ACTIVE возвращает true (это и был старый баг A-001, когда условие failover использовало `!failback_done()`; сейчас исправлено на `!on_tcp()`).

#### 3.2.8. `ServerTransport`

**Строки 867-876, `new`.** Один UDP-сокет, 4 MiB буферы, nonblocking. `hdr_key` глобальный мёртвый (set_header_key/header_key не используются). `probe_replies` — std Mutex.

**Строки 877-882, `register`.** `header_key(session.master_secret())`; `peers.insert(conn_id, PeerState)` **перезаписывает** существующий conn_id без проверки (**TRP-09**, `[THEORETICAL]`).

**Строки 886-895, `unmask_peer`.** Перебирает **все** пиры под read-lock и для каждого считает BLAKE3-маску. Это O(N) на каждый датаграмм. Вместе с двойным вызовом и `inactive_since` — **TRP-01**.

**Строки 896-899, `session`.** Read-lock + clone Arc.

**Строки 901-927, `handle_datagram`.**
- `unmask_peer` → None → Ok(None) (drop).
- write-lock на peers: FEC-обработка под ним; `prune` при `fec.len()>512`; FEC/data через `u16_at`/`get`; guard дропается.
- `Some((seq,p))` → `open_data(conn_id, seq, &p, from)`; иначе прямой `open_data(conn_id, hdr.seq, payload, from)`.
- FEC-путь не аутентифицирован в момент вставки, но итоговый пакет проверяется AEAD в `open_data`.
- **Порядок блокировок:** peers.write (кратковременно) → peers.read (clone session) → session std Mutex → peers.write (update addr). Нет пути с обратным порядком; дедлока нет.

**Строки 928-948, `open_data`.**
- AAD = data_aad(header с flags=0).
- `full = headroom + ct`.
- session clone, lock, `s.open(seq,...)`; при ошибке → Err, `addr` не меняется.
- Затем peers.write: `peer.addr = from` (roaming), `last_seen=now`, `plain.to_vec`.
- **TRP-08:** обновление addr после первого валидного пакета. On-path гонка: переслать захваченный пакет со spoofed source раньше оригинала → addr переключается, оригинал отбрасывается replay-window. Это не «отравление окна» (окно как раз легитимно продвигается первым пакетом), а гонка доставки.
- `plain.to_vec()` — ещё аллокация.

**Строки 951-954, `is_probe`.** Unmask с ключом, проверка flags: probe и не reply. Без AEAD — только классификация.

**Строки 957-1002, `check_probe`.**
- `unmask_peer` (O(N)) → key; если нет, drop.
- `is_probe(raw,&key)` → повторный unmask (O(N) второй раз).
- `session(conn_id)` → clone.
- `BytesMut::from(payload)`; AAD с flags=FLAG_PROBE; `open_raw` под lock; при ошибке drop.
- `probe_replies` lock; retain 30 с; окно 30 с; лимит 4; `entry.1+=1` (**TRP-10**: записи живут до следующего probe, `remove()` их не чистит; при отсутствии probe карта не стареет).
- **CON-02:** `last_seen` не обновляется ни здесь, ни в `build_probe_reply`, ни в `reply_probe`, ни в kestreld-ветке probe.
- **Замечание:** `open_raw` коммитит seq даже если затем сработал rate limit. Каждый probe использует новый seq, так что вреда нет.
- Паники нет; все `?` в Option-функции.

**Строки 1005-1025, `build_probe_reply`.**
- peers.read → (session, hdr_key).
- lock session, `pong_seq=tx_seq`, AAD `flags=FLAG_PROBE, conn_id, seq=pong_seq`, seal `alloc(0)`.
- Заголовок `FLAG_PROBE|PROBE_REPLY`, маска по `hdr_key`.
- Возвращает Vec.
- `let _ = s.seal(...).ok()?;` — при ошибке seal (исчерпание seq) возвращает None, Pong не отправляется (клиент останется на TCP до следующего probe).

**Строки 1028-1033, `reply_probe`.** `send_to(&dg, from)`; ошибка возвращается, kestreld её игнорирует.

**Строки 1035-1064, `touch/remove/inactive_since/addr_of`.**
- `touch` обновляет last_seen под write-lock.
- `remove` prune(u64::MAX) (бессмысленно, но безвредно) и удаляет peer.
- `inactive_since` под read-lock собирает Vec всех просроченных — вызывается в kestreld **на каждый датаграмм** (лишний O(N) скан, TRP-01).
- `addr_of` read-lock.

**Строки 1068-1089, `prepare_send`.** peers.read → (addr, session, hdr_key) → release; alloc+seal под session lock; header; advance; mask; `(socket.clone(), b.to_vec(), addr)`. `send_to` делает вызывающий уже без transport-lock (B-006 исправлен для этого пути).

**Строки 1092-1096, `send`.** prepare + send_to.

**Строки 1098-1103, `recv_from`.** `buf.resize(2048,0)`; recv; truncate. При переиспользовании буфера resize каждый раз заново заливает нулями хвост (§5).

#### 3.2.9. State Machine карта

**ClientTransport** (неявная машина из 4 полей):

| Состояние | tcp_write | udp_session | session | conn_id | Вход | Выход |
|---|---|---|---|---|---|---|
| `UDP_ACTIVE` | None | None | UDP | udp | старт / Pong | failover |
| `UDP_BLOCKED` (подсостояние) | None | None | UDP | udp | send_to error / EPERM | только Pong (то есть сначала failover) |
| `TCP_FALLBACK` | Some | Some(UDP) | TCP | new | maybe_failover | Pong → UDP_ACTIVE |
| `TCP_DEAD` (не моделируется) | Some | Some | TCP | new | TCP EOF / write error | **нет выхода** (CON-01) |
| `TCP_ORPHANED` (не моделируется) | Some | Some | TCP | new | сервер удалил старый UDP-пир | **нет выхода** (CON-02) |

Инварианты:
- `tcp_write.is_some() ⇒ udp_session.is_some()` (в боевом коде; `install_tcp_fallback` тоже).
- `conn_id == udp_conn_id` всегда, когда `tcp_write.is_none()`.
- `hdr_key` соответствует UDP-сессии (`udp_conn_id`).
- `failback_done() == UDP_ACTIVE` (в боевом коде).

Нарушения:
- `TCP_DEAD`/`TCP_ORPHANED` не имеют представления и обработчика.
- `udp_blocked` не сбрасывается на успехе.
- `QualityMonitor` не сбрасывается при переходах.
- `install_tcp_fallback` нарушает «TCP-сессия ≠ UDP-сессия» (тест).

**Server peer** (неявная машина из четырёх структур):

```
peers:      {conn_id -> (addr, session, hdr_key, fec, last_seen)}
writers_tcp:{conn_id -> TcpWriteHalf}
assigned:   {ipv4 -> conn_id}
dynamic:    {ip -> Vec<conn_id>}
```

| Событие | peers | writers_tcp | assigned | dynamic |
|---|---|---|---|---|
| TCP handshake | +cid | +cid | +ip | +ip,+ip6 (cid) |
| UDP data | addr/last_seen | — | — | — |
| probe/Pong | **—** | — | — | — |
| migration | — | — | **—** | +oldip (cid) |
| failback data | addr/last_seen | remove(oldcid) — **no-op** | — | +ip (oldcid) |
| idle reap | −cid | −cid | −ip (только владелец) | −ip (только владелец) |
| TCP reader end | — | −cid | — | — |

Именно неатомарность этой таблицы порождает CLT-07, CLT-08 и TUN-06.

#### 3.2.10. Конкретные вопросы задания

**Q: Валидный Pong при уже наступившем `TCP_FALLBACK` — ломает ли очередь отправки?**
Нет. Все отправки идут через внешний `transport` Mutex, а обработка Pong происходит в reader-задаче под тем же Mutex. Переключение (`process_payload`, 633-643) выполняется целиком в критической секции: `session=udp`, `conn_id=udp`, `udp_session=None`, `tcp_write=None`, `tcp_rx=None`. Поэтому ни один `send` не может наблюдать половинчатое состояние.
Но есть цена:
- `tcp_write.shutdown().await` и последующий drop закрывают TCP; всё, что ещё летело по TCP, теряется (для IP-трафика допустимо).
- `tcp_rx=None` отбрасывает уже полученные, но не обработанные TCP-кадры.
- Pong обрабатывается только в UDP-ветке, а TCP-очередь имеет приоритет → при непрерывном TCP-трафике failback откладывается (TRP-16).
- Повтор Pong: если Pong был получен в `UDP_ACTIVE` (где `udp_session=None`), его seq не коммитится и может быть повторён позже (см. §3.2.7).
- Подделка Pong без ключа невозможна (AEAD + AAD с conn_id/seq), повтор после коммита отсекает ReplayWindow.

**Q: Жизненный цикл conn_id и переиспользование злоумышленником.**
- Генерация: `random_conn_id()` — 64 случайных бита, `|1`; проверка `contains(v)` под transport-lock; регистрация позже.
- Использование: маскированный UDP-заголовок; открытый текст в ASSIGN и TCP-кадрах.
- Освобождение: idle-reaper через 180 с; удаляются peer и writer; assigned IP освобождается.
- Переиспользование: коллизия 2^-64; `register` перезаписывает без повторной проверки (TRP-09) → чисто теоретически можно заменить живого пира.
- Старые UDP-пакеты под новым conn_id не расшифруются: другой ключ → другая маска, а `h.conn_id==cid` проверяется после unmask.
- Старые TCP-сегменты принадлежат старому TCP-соединению; новый reader их не увидит. Даже если бы увидел, внешний `cid` и сессия периодические, а `fr.conn_id` игнорируется.
- **Реальная проблема conn_id** не в переиспользовании, а в том, что conn_id не является секретом (ASSIGN/TCP-заголовки открыты) и в TRP-07 используется как единственный «токен» миграции вместе со слабой привязкой к IP.

**Q: Гонка idle-reaper и обработки пакетов.**
- UDP-путь и reaper в kestreld сериализуются глобальным tokio Mutex → гонки между `handle_datagram` и `remove` нет.
- TCP-путь не держит transport-lock во время AEAD/TUN; reaper может удалить peer между `allows_in` и `send_packet`: один лишний пакет после TTL, затем потеря.
- Pong: reaper может удалить peer сразу после успешного Pong, потому что Pong не обновляет `last_seen` → failback в мёртвый UDP-путь (CON-02).
- Migration: если reaper удалил old_cid до `addr_of`, bound=false → TCP закрывается → клиент застревает (CON-01 + TRP-07).
- Reaper удаляет assigned IP, пока TCP-клиент ещё использует его → CLT-08.
- Reaper удаляет writer из map, но outbound может держать Arc и продолжать писать в мёртвый сокет (TRP-04).
- Reaper не прерывает TCP-reader задачу (CON-06).
- TTL-проверка `elapsed() > ttl` + период 30 с ⇒ фактический TTL до 210 с.

### 3.3. Concurrency & Async (Tokio)

#### 3.3.1. Инвентаризация блокировок

| Блокировка | Тип | Где | Через `.await`? | Вердикт |
|---|---|---|---|---|
| `transport` (client) | `tokio::sync::Mutex<ClientTransport>` | kestrel.rs:107 | **Да**: `send`, `pacer.wait`, TCP `write_all`, `maybe_failover`, `shutdown` Pong | **CON-04, CON-05** |
| `transport` (server) | `tokio::sync::Mutex<ServerTransport>` | kestreld.rs:108 | Нет: все удержания вокруг синхронных вызовов; `send_to` вне guard | OK |
| `tcp_writers` | `std::sync::Mutex<HashMap<.., Arc<tokio::Mutex<OwnedWriteHalf>>>>` | kestreld.rs:120 | Нет (только clone/insert/remove) | OK |
| `tcp_writers[cid]` | `tokio::sync::Mutex<OwnedWriteHalf>` | kestreld.rs:225-226 | **Да**: `write_tcp_frame(...).await` без таймаута | **TRP-04** |
| `assigned` | `std::sync::Mutex<HashMap<Ipv4Addr,u64>>` | kestreld.rs:118 | Нет | OK (но CLT-06/07/08) |
| `peers` | `std::sync::RwLock<HashMap<u64,PeerState>>` | transport:860 | Нет | OK; read-lock удерживается весь O(N) unmask (TRP-01) |
| `probe_replies` | `std::sync::Mutex<HashMap<u64,(Instant,u32)>>` | transport:863 | Нет | OK |
| `session` | `std::sync::Mutex<Session>` (в Arc) | crypto/transport | Нет (AEAD синхронный) | OK |
| `Pacer.inner` | `std::sync::Mutex<(f64,Instant)>` | transport:257 | Нет: guard дропается до sleep | OK |
| `PortHopper.socks[i]` | `std::sync::RwLock<Arc<UdpSocket>>` | transport:325 | Нет: clone под guard | OK |
| `StealthServer.clients` | `std::sync::Mutex<HashMap<IpAddr,(Instant,u32)>>` | stealth:594 | Нет | OK |
| `ReplayCache.inner` | `std::sync::Mutex<CacheInner>` | stealth:405 | Нет | OK |
| `AllowedIps.dynamic` | `std::sync::RwLock<HashMap<..>>` | tun:236 | Нет | OK |
| `OsTun.reader`/`writer` | `tokio::sync::Mutex` (два разных) | tun:48-49 | **Да**: TUN read/write | Cancel-safe guard; нет вложенности; OK |

**Вывод:** нет std-мьютекса, удерживаемого через await. Единственные проблемные удержания — tokio-мьютексы `transport` (клиент) и writer-а (сервер), они дают stall/DoS, но не дедлок: граф блокировок ацикличен.

#### 3.3.2. `select!` и cancel safety

| Сайт | Ветки | Cancel-safe? | Комментарий |
|---|---|---|---|
| kestrel.rs:190-227 | ctrl_c, SIGTERM, `rx.recv`, `net_rx.recv`, `tick.tick` | Да для всех futures (mpsc/interval/signal) | **Тела веток не отменяются**: блокирующий `send` внутри ветки не прерывается сигналом (CON-05) |
| transport:694-700 | `timeout(50ms, recv_from)`, `notified()` | Да (`recv_from` и `Notify::notified` cancel-safe) | Отмена не теряет UDP-датаграмм |
| kestreld:273-276 | `listener.accept`, `terminated()` | Да | `Signal::recv` cancel-safe |

Не найдено `select!`, где отмена ветки приводит к потере уже принятого пакета или полузаписанного кадра. Единственная не-cancel-safe операция — `ClientTransport::maybe_failover` (CON-11), но она вызывается не как ветка select, а как тело; отменяется только внешним `timeout`/shutdown.

#### 3.3.3. `Notify` и потерянные пробуждения

`PortHopper::socket_changed: Notify`. `rebind_primary_socket` вызывает `notify_waiters()`, который **не хранит permit**: если `notified()` ещё не зарегистрирован, сигнал теряется. В реальном коде rebind и `recv_once` сериализуются одним и тем же клиентским `transport` Mutex, поэтому окно отсутствует. Даже при потере 50-мс таймаут `recv_once` заставляет перечитать socket 0. **CON-12 (LOW, документированное ограничение).** Более надёжно: `notify_one()` (хранит permit) или generation-counter.

#### 3.3.4. Жизненный цикл задач

- **kestreld**: main spawn'ит UDP-loop, TUN-reader, outbound, reaper и по задаче на каждое TCP-соединение; внутри peer-задачи — TCP-reader. `JoinHandle` не сохраняются. На SIGTERM main выходит, guard'ы дропаются, runtime уничтожает задачи. На SIGINT процесс умирает без Drop (CLT-01). На panic в задаче release-профиль абортит весь процесс (`panic="abort"`).
- **kestrel**: main spawn'ит TUN-reader, net-reader, prober. На ctrl_c/SIGTERM main выходит и дропает RouteGuard. Если main заблокирован в `send`, сигнал не обрабатывается (CON-05).
- Нет graceful join: частичные записи в TUN/TCP при shutdown возможны, но процесс завершается.

#### 3.3.5. `RouteGuard`, `NftGuard` и гарантии `Drop`

| Условие | RouteGuard/NftGuard откат? | Почему |
|---|---|---|
| Нормальный выход | Да | Rust drop | 
| `return`/break по SIGTERM | Да | kestreld/kestrel ловят SIGTERM |
| SIGINT | **kestreld: Нет**; kestrel: Да | kestreld слушает только SIGTERM; service шлёт SIGINT (CLT-01) |
| Паника | **Нет в release** | `panic = "abort"` |
| SIGKILL | Нет | Ядро |
| `process::exit` (`die`) | Нет | CLT-02 |
| Ошибка команды отката | Молча | `let _ = Command...` в Drop |
| Зависание main в await | Нет | CON-05 |

Кроме того, `replace` + `del` не восстанавливает ранее существовавший маршрут, а `nft delete table inet <name>` удаляет таблицу с глобальным именем, возможно чужую (CLT-11).

#### 3.3.6. `Arc`/`Weak` и циклы

`Weak` не используется. Граф владения:
`StealthServer ← задачи` (нет обратных ссылок), `PeerState.session: Arc<Mutex<Session>> ← peers/peer-task/outbound` (нет обратной ссылки на PeerState), `tcp_writers: Arc<HashMap<.., Arc<Mutex<OwnedWriteHalf>>>>` (map → writer, writer не ссылается на map), `PortHopper.socks: Vec<Arc<RwLock<Arc<UdpSocket>>>>` (сокет не ссылается на hopper).
**Циклических ссылок нет.** Утечки происходят не из-за циклов, а из-за задач, удерживающих Arc после удаления логического владельца (CON-06, TRP-04, CLT-08).

#### 3.3.7. Находки

**[CON-01] HIGH — `TCP_FALLBACK` не имеет выхода, кроме Pong.**
`transport:677-688` (`try_recv`, `Disconnected` игнорируется), `transport:727-786`, `kestrel.rs:169-185`.
Последовательность:
1. Клиент в `TCP_FALLBACK` (`tcp_write=Some`, `udp_session=Some`).
2. Сервер закрывает TCP (idle-reap старого UDP-пира → миграция отклонена; или сетевой reset).
3. `spawn_tcp_reader` получает EOF, канал закрывается.
4. `recv_once` видит `Disconnected`, но ветка `Ok(TcpMsg::Frame)` не совпадает → уходит в UDP-цикл; `tcp_write` остаётся `Some`.
5. `send()` продолжает писать в мёртвый сокет; ошибка логируется, но `!t.on_tcp()` ложно → failover не повторяется.
6. Probe'ы шлются на старый UDP-cid; если сервер его удалил, Pong невозможен → клиент навсегда в TCP.
Вектор: сетевой сбой или >180 с простоя. Стоимость: без аутентификации, просто время/сбой. Фикс: обрабатывать EOF/ошибку writer'а как переход состояния: очистить TCP-поля, восстановить UDP-сессию или инициировать новый handshake с backoff; добавить дедлайн TCP-режима (например, 30 с без Pong). +6 LoC.

**[CON-02] HIGH — 180-секундный TTL удаляет живую сессию; probe/Pong не продлевают жизнь.**
`kestreld.rs:29` (`PEER_TTL=180s`), `kestreld.rs:141-154` (probe-ветка), `transport:957-1002` (`check_probe`), `transport:1005-1025` (`build_probe_reply`), `kestreld.rs:239-261` (reaper).
`last_seen` обновляется только в `open_data` (data) и `touch` после data. Probe и Pong не трогают. Keepalive в `UDP_ACTIVE` отсутствует. Через 180-210 с без трафика reaper удаляет peer, writer, assigned IP. Следующий UDP-пакет клиента дропается; клиент уходит в failover; миграция не находит old_cid → сервер закрывает TCP → CON-01.
Дополнительно: чисто download-сессия (клиент почти не отправляет) тоже может быть удалена, хотя данные идут.
Вектор: подождать. Стоимость: 3 минуты. Фикс: `touch` после успешного probe-AEAD (+1), и keepalive-пакет/ probe каждые 60 с в UDP-режиме (+1..2). Либо TTL существенно больше.

**[CON-03] HIGH — failover-flapping из-за устаревших счётчиков качества.**
`transport:280-307`, `kestrel.rs:216-225`.
`QualityMonitor` не имеет `reset`. После любого трафика `sent>0`, `last_rx` стареет; через 1.5 с `degraded()` истинно навсегда (окно сбрасывается только при следующем `on_sent`). После failback состояние не сбрасывается, поэтому следующий 250-мс тик снова вызывает `maybe_failover`. Каждый failover на сервере резервирует новый IP (CLT-07). За 180 с это ~36 циклов на клиента; 7 простаивающих клиентов исчерпывают пул 253, после чего Pong перестаёт приходить и клиент застревает по CON-01.
Вектор: штатный клиент в простое или upload-heavy трафике (`recv` не парный `sent`). Стоимость: без аутентификации сверх обычного клиента. Фикс: `reset()` качества при переходах + учитывать только «недавние» отправки (track `last_tx`) + парная оценка loss (по seq/ACK-подобным данным, а не по абсолютным счётчикам). +2..4 LoC.

**[CON-04] HIGH — глобальный Mutex удерживается весь 8-секундный failover.**
`kestrel.rs:194-204` и `216-225`: `let mut t = transport.lock().await;` живёт до конца ветки, включая `timeout(8s, t.maybe_failover(...))`.
Пока идёт handshake: reader не может принять UDP (буфер сокета заполняется), prober не может отправить probe, TUN-канал (64) заполняется, а `select!` не может обработать ctrl_c/SIGTERM, потому что мы внутри тела уже выбранной ветки. Максимум 8 с (если не считать `send`/pacer до этого). Вектор: медленный/висящий TCP endpoint. Стоимость: 1 endpoint. Фикс: выполнять handshake без удержания transport-lock (взять нужные поля, отпустить guard), либо отдельная failover-задача. +8..15 LoC (или перестройка).

**[CON-05] HIGH — `send()` без таймаута под тем же Mutex блокирует сигналы и откат маршрутов.**
`kestrel.rs:193-204`, `transport:556-568` (TCP `write_all`), `transport:262-278` (`pacer.wait`).
`write_all` на TCP может ждать бесконечно, если получатель не читает (нулевое окно). Ветка select-а не отменяется сигналом. Следствие: `ctrl_c` не обрабатывается, RouteGuard не дропается, клиент замирает. На сервере обратная сторона — TRP-04.
Вектор: сервер/пир, переставший читать TCP (или blackhole с полным send-буфером). Стоимость: 1 соединение. Фикс: `timeout(2..5s, t.send(...))` и при таймауте разорвать TCP-состояние (не переиспользовать поток после частичной записи!); не держать transport-lock во время записи. +2 LoC для таймаута, но обязательна очистка состояния (+3).

**[CON-06] MEDIUM — TCP-reader задача переживает пира.**
`kestreld.rs:322-372`: `while let Some(msg) = rx.recv().await` без таймаута; `started.elapsed() > PEER_TTL` проверяется только после `TcpMsg::Frame` (строка 370). Если клиент держит TCP полудержащим и молчит, задача блокируется навсегда. Reaper удаляет peer/writer, но не задачу; она держит read-half, `shared: Arc<Mutex<Session>>`, `tcp_writers`-Arc и т.д. Повторяя, аутентифицированный клиент накапливает fd/задачи.
Вектор: валидная сессия + полудержащий TCP. Стоимость: 1 соединение на утечку. Фикс: `timeout(PEER_TTL, rx.recv())` в цикле или отмена задачи по reaper (JoinHandle/AbortHandle/CancellationToken). +2..4 LoC.

**[CON-07] HIGH (вместе со STL-17) — неограниченные TCP-соединения и slowloris.**
`kestreld.rs:272-285` spawn'ит задачу на каждое принятое соединение без семафора. `stealth:619-661` читает первый record с 5-секундным таймаутом на каждый read и 300-секундным общим дедлайном; per-IP rate limit применяется только в `fallback` (682). Атакующий открывает N соединений, шлёт `0x16` + длину 16384 и затем по 1 байту каждые 4 с: каждая задача живёт до 300 с, держит до ~16 KiB и fd.
Вектор: N TCP-соединений. Стоимость: N соединений, без ключей. Фикс: глобальный `Semaphore` (например, 1024) на handshake-задачи (+2), ранний per-IP лимит (+2), более короткий общий handshake-дедлайн (+0), не читать больше необходимого. Учесть `LimitNOFILE=1048576`.

**[CON-08] LOW.** `interval` (kestrel.rs:150) с дефолтным Burst: после долгой ветки накопленные тики выполняются пачкой, повторяя failover-попытки. Фикс: `set_missed_tick_behavior(MissedTickBehavior::Skip)`.

**[CON-09] LOW.** TUN-reader задачи трактуют `Ok(0)` как «продолжить» (`kestrel.rs:131-137`, `kestreld.rs:195-200`, `tun:148-158`). При EOF это busy-loop на 100% CPU. Фикс: `Ok(0) => break`.

**[CON-10] MEDIUM.** `maybe_failover` (transport:727-786) не имеет внутреннего таймаута; только `kestrel.rs` оборачивает вызовы в 8 с. Публичный API и тесты (`security.rs`, unit-тесты) могут висеть вечно на принятом-но-молчащем TCP. Фикс: внутренний `timeout` на весь handshake (или на connect/read отдельно). +2 LoC.

**[CON-11] LOW.** Отмена `maybe_failover` не-cancel-safe: сервер мог зарегистрировать нового пира и применить миграцию, а клиент остался в UDP. Состояние самоисправляется следующим UDP-пакетом (сервер переставит старого владельца), но резервируется IP и возможен частичный TCP-кадр. Фикс: guard-структура для отката/закрытия или явный cleanup.

**[CON-12] LOW.** `Notify::notify_waiters` не хранит permit; потерянное пробуждение возможно в теории, но сериализация через transport-mutex и 50-мс таймаут делают его безвредным. Фикс: `notify_one` или generation counter.

### 3.4. CLI & TUN (Memory & Leaks)

#### 3.4.1. `kestrel-cli/src/lib.rs` (582 строки)

**Строки 17-20, `ConfigError`.** Содержит `CryptoError` и `TunError`; секретов не печатает.

**Строки 22-53, `ServerConfig`/`ClientConfig`.** `Clone + Debug + Deserialize + Serialize`.
- `Debug` печатает `stealth_psk`, `server_seed_hex`, `server_ek_b64` (**CLT-14**, LOW). Любой `eprintln!("{cfg:?}")` раскроет долгосрочные секреты.
- `Clone` копирует секреты без zeroize.
- `server_ek_b64` — публичный ключ, не секрет; `stealth_psk` и seed — секреты.

**Строки 55, `default_tun_ip6`.** `fd00:6b65:7374::1` — совпадает с серверным адресом по умолчанию. Используется как клиентский адрес, если `assign_ip_from_server=false` → конфликт (**CLT-05**).

**Строки 57-68, `decode_ek`/`decode_psk`.** `decode_ek` пробует URL-safe без pad, затем STANDARD; длина проверяется вызывающим. `decode_psk`: hex, ровно 32 байта, все нули отвергаются. Хорошо.

**Строки 70-76, `seed_from_hex`.** 64 байта. Не проверяет энтропию: all-zero seed пройдёт (LOW, конфиг).

**Строки 78-91, `validate_server`.**
- `listen` парсится как SocketAddr.
- `fallback_addr`: `"auto"` или парсится как SocketAddr, или содержит `':'` (иначе ошибка). Строка вида `"http://evil"` пройдёт (есть `:`), но connect позже упадёт.
- seed, psk, `tun_ip` (как IpAddr) проверяются; `allowed_ips` непуст.
- **Не проверяются**: `sni` (длина/валидность), `tun_ip6`, `tun_name`, `allowed_ips` (синтаксис CIDR), `udp_port_range`, `listen.port()==0` при hop-range, `brutal_mbps` (**CLT-13**).

**Строки 93-100, `validate_client`.** `server` SocketAddr, EK ровно 1184, psk, tun_ip, allowed nonempty. Не проверяются `fallback_addr`, `sni`, `tun_ip6`, `assign_ip_from_server`-совместимость.

**Строки 102-114, `load_server`/`load_client`.** Читают файл по пути, TOML, validate. Нет проверки прав доступа к файлу (секреты должны быть 0600; install.sh делает umask 077, deploy.example — нет).

**Строки 116-128, `KeyMaterial`/`genkey`.**
- RNG-ошибки обрабатываются.
- URI: `kestrel://<ek>:<psk>@<host>:<port>?sni=...#kestrel`.
- `ek` в base64url не содержит `:`; `host` не оборачивается в `[]` для IPv6 (LOW).
- Печатает seed и psk в stdout — ожидаемо, но требует предупреждения.

**Строки 130-186, `ConnectionUri`.**
- `parse`: `strip_prefix`, `split_once('@')`, `split_once(':')` для ek:psk; psk валидируется; `#name`; `?query`; `rsplit_once(':')` для host:port; port u16; EK length 1184.
- `host` не валидируется, `sni` по умолчанию cloudflare.com, `mbps` при ошибке парсинга молча None (**CLT-15**).
- `into_client_config` (**CLT-03/CLT-04**):
```rust
allowed_ips: vec!["0.0.0.0/0".into()],   // нет "::/0"
auto_route: false,                       // при 0.0.0.0/0 это routing loop
udp_port_range: Some([58300, 58399]),     // не совпадает с server.toml.example
```

**Строки 188-198, `stealth_config`.** `"auto"` → `fallback_sni=true`; SocketAddr → `fallback_addr`; иначе `fallback_host`. Для клиента fallback-поля не используются.

**Строки 200-204, `build_allowed`.** Просто `t.add(p, conn_id)`; ошибки всплывают.

**Строки 206-225, `make_assign_frame`.** `alloc(20)`, ipv4[4] + ipv6[16], `session.seal(&conn_id.to_be_bytes())`, затем 11-байтный заголовок `1A | cid(8) | len(2)`. `ct.len() as u16` безопасен (36). `seq` неявно 0.

**Строки 227-238, `parse_assign_frame`.** Строит буфер с headroom, `session.open(0, &conn_id.to_be_bytes())`, извлекает 4+16 байт через `get(..).try_into().ok().ok_or(Length)`. Публичная функция не ограничивает `ct.len()` (256 — только в `read_assign_frame`) (**CLT-16/TUN-замечание**, `[THEORETICAL]`).

**Строки 240-253, `read_exact_timeout`.**
- Цикл чтения в `out[off..]` (get_mut), `0` → ошибка «connection closed».
- Один `timeout(5s)` на всю операцию, не на чтение → нельзя растянуть trickle'ом. Правильно.

**Строки 255-269, `read_tls_record`.** Читает 5 байт, проверяет `0x16`, `len ≤ 16384`, затем ровно `len`. Не перечитывает лишнее (assign не теряется). Хорошо.

**Строки 271-288, `read_assign_frame`.** 11 байт, magic, cid, `len ≤ 256`, ct, `parse_assign_frame`. Хорошо.

**Строки 290-364, `RouteGuard`.** [CLT-01, CLT-02, CLT-11]
- `undo: Vec<Vec<String>>`, `sysctl`, `nft`.
- `undo_args`: заменяет первое `"replace"` на `"del"`, сохраняя остальные атрибуты.
- `run`: `Command::output`, ошибки в строку.
- `add`: выполняет, затем пушит undo.
- `apply_client`: находит default gw/dev; `add server/32 via gw dev`; `add 0.0.0.0/1 dev tun`; `add 128.0.0.0/1 dev tun`; IPv6 `/1` и `8000::/1` добавляются с `let _` (ошибки игнорируются, CLT-12).
- `apply_server`: сохраняет старые sysctl-значения (если чтение удалось), ставит `=1` (ошибка игнорируется), строит nft `kestrel_nat` masquerade, `nft -f -`; ошибка записи stdin игнорируется, но статус проверяется; `self.nft=true` только при успехе.
- `Drop`: обратный порядок undo, restore sysctl, `nft delete table inet kestrel_nat`; все ошибки игнорируются.
- Семантика `replace`→`del`: если маршрут уже существовал, `replace` его изменил, а `del` удалит, не восстановив оригинал (CLT-11).
- `process::exit` в вызывающем коде обходит Drop (CLT-02).
- В kestreld `NftGuard` (bin:31-53) — отдельная таблица `kestrel_hop`, тоже глобальное имя.

#### 3.4.2. `kestrel-cli/src/bin/kestrel.rs` (230 строк)

**Строки 44-58, genkey-ветка.** Печатает секреты; выходит.

**Строки 60-74, конфиг.** `load_client`/URI, `validate_client`, `server` SocketAddr, EK, stealth config/psk.

**Строки 76-96, стартовый TCP-handshake.**
- `TcpStream::connect(server)` без таймаута (LOW; ОС-таймаут).
- CH → `write_all`.
- `read_tls_record` (5 с на заголовок и 5 с на тело).
- `parse_server_hello`; **`shi.confirm` не проверяется** (STL-04).
- `client_finish(offer, &shi.x_pk)`.
- `read_assign_frame` (5 с × 2) открывает seq 0 и возвращает cid/ip/ip6.
- `tunnel_ip`: assign или cfg.tun_ip; `tunnel_ip6` аналогично (**CLT-05** при assign=false).
- `drop(stream)` закрывает TCP; серверный peer остаётся с TCP-адресом, пока не придёт валидный UDP-пакет.

**Строки 98-107.** `hop_secret = derive_key("Kestrel-v1.1/hop", master)`, `ClientTransport::new("0.0.0.0:0", server, server, cid, session, mbps)`, `set_hop_schedule` если range задан. Заметить: bind всегда IPv4 (**CLT-12**).

**Строки 108-121, TUN.**
- `OsTun::create_with_addr(tun_name, tunnel_ip)`.
- `reconfigure_v4`, `reconfigure_v6`.
- `add_routes(&cfg.allowed_ips)`.
- повторные reconfigure.
- **CLT-03:** при `auto_route=false` и `allowed_ips=["0.0.0.0/0"]` команда `ip route replace 0.0.0.0/0 dev tun` заменяет default route. Внешний UDP-пакет к серверу уходит в TUN → TUN-reader инкапсулирует его → снова в TUN → фрагментация/рост пакета до переполнения буфера. Клиент теряет связь с сервером. При `auto_route=true` RouteGuard добавляет `/32` сервера и `/1`-маршруты, поэтому петли нет.
- **CLT-04:** URI не добавляет `::/0`; IPv6-трафик уходит через физический интерфейс, хотя TUN получает IPv6-адрес.

**Строки 125-139, TUN-reader.** `recv_packet` в 2048-буфер, `p.to_vec()`, канал 64. `Ok(0)` → busy-loop (CON-09).

**Строки 141-145, RouteGuard.** `apply_client` при ошибке вызывает `die` → `process::exit` → частичные маршруты не откатываются (**CLT-02**). При успехе guard живёт в `_route_guard`.

**Строки 146-149, junk.** Ошибка логируется, не фатальна.

**Строки 150-164.** `interval(250ms)`; канал `net_tx/net_rx` (64); reader-задача:
```rust
let next = { let mut t = reader.lock().await; t.recv_once().await };
let keep = match next { Some(v) => net_tx.send(v).await.is_ok(), None => true };
```
`recv_once` под тем же Mutex; при `None` (50-мс поллинг) цикл повторяется. При заполнении `net_tx` reader блокируется, удерживая? Нет: `send` вне lock, но `recv_once` уже вернул. Fine.

**Строки 168-185, prober.** Каждые 5 с: если `!on_tcp` → continue; если `retry_with_new_socket` → `rebind_primary_socket`; `send_probes`. Успех отправки фиксирует сокет (`retry=false`). Ошибка → retry. Весь блок под transport-Mutex (`let mut t = prober.lock().await`), включая `send_probes().await` (UDP send_to; обычно быстро). Не проверяет Pong; это делает reader.
- Замечание: после успешной отправки при недоступном сервере сокет больше не меняется, но это и не нужно.
- `rebind_primary_socket` ошибки молчат.

**Строки 189-228, main select.**
- ctrl_c/SIGTERM → break → RouteGuard drop.
- `rx.recv()` (TUN → сеть): lock, `t.send(&p).await`; при ошибке лог и, если `udp_blocked && !on_tcp`, `timeout(8s, maybe_failover)`.
- `net_rx.recv()` (сеть → TUN): пустой sentinel → лог; данные → `tun.send_packet`; Err → лог (без смены состояния).
- `tick.tick()`: lock, `maybe_hop(50ms)`, при loss/blocked и `!on_tcp` → `timeout(8s, maybe_failover)`.
- Все три тяжёлых пути держат Mutex (CON-04/05).

#### 3.4.3. `kestrel-cli/src/bin/kestreld.rs` (376 строк)

**Строки 29, 62-87, вспомогательное.** `PEER_TTL=180s`; `cid_tag` (BLAKE3(cid)[..4]); `random_conn_id` (RNG error → Err, `|1`); `assign_v6(ip)` (последний октет); `alloc_ip(base, used)`:
```rust
for last in 2..=254 { let ip = ...last; if !used.contains_key(&ip) { return Some(ip); } }
```
- **CLT-10:** `base` не исключается. При `tun_ip=10.0.0.2` первый клиент получит 10.0.0.2 = адрес сервера.

**Строки 89-120, инициализация.** Конфиг, seed→kp, base_ip/base_ip6, stealth server, ServerTransport, transport Arc<Mutex>, NftGuard hop (ошибка → лог, продолжаем), статический AllowedIps (conn 0), TUN, reconfigure_v6, add_routes, assigned map, tcp_writers map.
- `NftGuard::hop` при `listen.port()==0` редиректит на `:0` (LOW).
- TUN-ошибка после NftGuard → `die` → nft не откатывается (CLT-02).

**Строки 122-185, UDP-loop.**
- `sock = transport.socket()` клон; `recv_from` вне lock.
- `raw = b[..n].to_vec()` (аллокация).
- verbose печатает сырые flags (до маски!) — это может ввести в заблуждение, но не секрет.
- `check_probe` под кратким lock; probe-ветка:
  - находит assigned IP по conn_id;
  - `add_host` для v4/v6 (переставляет владельца вперёд);
  - `build_probe_reply` под lock;
  - `send_to` вне lock, ошибка игнорируется;
  - **нет `touch`** (CON-02).
- `handle_datagram` под lock; при успехе:
  - `touch`, удаление writer'а по cid (при failback cid=old, writer key=new → no-op), re-add hosts, `allows_in`, TUN write (ошибка игнорируется).
- `inactive_since(PEER_TTL)` и возможный sleep 5 мс на каждый пакет при >64 неактивных (TRP-01).

**Строки 187-203, TUN-reader.** `recv_packet` в переиспользуемый 2048-буфер, `p.to_vec()`, канал 64. `Ok(0)` → continue (CON-09). `Err` → break (канал закрывается; main продолжает жить).

**Строки 204-237, outbound.**
- `route_out(&p)` по destination; None → drop.
- writer clone под std lock.
- TCP-ветка: `t_out.lock().await.session(cid)` (кратко), session lock seal, `w.lock().await`, `write_tcp_frame(...).await` **под writer-lock без таймаута** (TRP-04). Одна задача на всех → глобальный stall.
- UDP-ветка: `prepare_send` под transport-lock (синхронно), затем `send_to(...).await` вне lock.

**Строки 239-261, reaper.** Каждые 30 с: `inactive_since`, для каждого cid `remove`, writers remove, assigned entries с owner==cid удаляются, `remove_host(v4/v6, cid)`.
- Не трогает `owners` мигрировавших cid (TUN-06).
- Не отменяет reader-задачу (CON-06).
- Удаляет IP, который может быть нужен TCP-клиенту (CLT-08).

**Строки 263-268, guards + listener.** RouteGuard (auto_route), затем `TcpListener::bind`; ошибка → `die` (CLT-02).

**Строки 269-376, handshake/accept + per-connection.**
- `assigned_tcp` клон; сигнал SIGTERM; select accept/terminated.
- spawn per connection:
  - `h.handle(stream).await` (300 с bound);
  - None → return (fallback уже отдан);
  - `random_conn_id`, проверка `contains` под transport-lock (между проверкой и register окно);
  - `alloc_ip` под assigned-lock, insert;
  - `add_host` v4/v6;
  - `tun_route.add_routes(/32)` — блокирующий `ip` в async-задаче;
  - `make_assign_frame`;
  - `register` до `write_all` (исправление A-003);
  - `write_all`/`flush`; ошибка → return (reaper уберёт);
  - `session(cid)` клон;
  - `bound_addr = peer_addr.ip()`;
  - split, writer в map, `spawn_tcp_reader`;
  - reader-loop:
    - Migration: `open_raw(mseq, migrate_aad(mcid,mseq))`; при ошибке break; `old_cid = mbuf[..8]`; bound-check `bound_addr == addr_of(old_cid).ip()`; при успехе `add_host(old_ip, cid)` + `tun_route`, но **assigned не обновляется** (CLT-07/TUN-06);
    - Data: `open`, `allows_in(plain,cid)`, TUN write (ошибка игнорируется), `touch`, TTL-break;
  - по выходу `writers.remove(cid)`.

#### 3.4.4. `kestrel-tun/src/lib.rs` (420 строк)

**Строки 19, `TUN_MTU=1340`.** С запасом под 17+16+padding; IPv6 минимум 1280 соблюдён.

**Строки 29-43, `PacketIo`/`recv_into`.**
- `buf.resize(HEADROOM+2048,0)`;
- `dev.recv_packet(buf)` пишет в offset 0;
- `n > 2048` → Length;
- `copy_within(0..n, HEADROOM)` (memmove) затем `truncate`;
- **TUN-02:** можно читать сразу в `buf[HEADROOM..]` (для OsTun — `read` в `buf.as_mut()[HEADROOM..]`), избежав копии.

**Строки 47-135, `OsTun`.**
- Два независимых `Arc<tokio::Mutex<...>>` на reader/writer; блокирующий read не держит writer-lock. Хорошо.
- `create_with_addr`: `tun::Configuration` с `address(addr)`, v4-netmask, MTU, up; `tun::create`; `enabled(true)`, `set_mtu`; для v4 `apply_v4` + `set_netmask`; для v6 — `ip -6 addr/route/link`.
- `apply_v4`: `ip addr replace <v4>/24 dev`, `link set mtu 1340 up`, `ip -4 route replace <net>/24 dev`.
- `reconfigure_v4/v6`: повторяют.
- `add_routes`: для каждого prefix `add_route`; family по `:`.
- `run_ip`: `Command::new("ip").args(args).output()`; ошибка статуса → Format.
- **TUN-03:** синхронный `Command` в async-контексте (kestreld outbound/handler) блокирует worker.
- **TUN-04:** строки из конфига идут аргументами `ip`; префикс/имя, начинающиеся с `-`, могут интерпретироваться как опции (`[THEORETICAL]`, конфиг root-owned).
- **TUN-05:** `validate_*` принимает IPv6 `tun_ip`, но `kestreld` парсит его как Ipv4Addr и падает.

**Строки 137-163, `MemoryIo`.** `mpsc` тестовый; `recv_packet` при пустом/отключённом канале возвращает `Ok(0)` → вызывающие могут busy-loop (правильнее различать Empty/Disconnected и EOF).

**Строки 165-221, `Trie`.**
- `insert(bits,value)`: рекурсия по префиксу; Empty+bits создаёт Branch и вставляет; Leaf+bits превращается в Branch с `here=Some(old)`; Branch+empty обновляет `here`.
- `lookup(bits)`: `best` из here на пути, спуск по битам; Leaf перекрывает; Branch возвращает `here.or(best)`; Empty → best. Longest-prefix корректен (проверено тестами /0,/8,/16,/128).
- Глубина ≤128, рекурсия безопасна. Box-аллокации только при построении.

**Строки 223-232, `bits_v4/v6`.** `Vec<bool>` (1 байт на бит) на каждый lookup — 32/128-байтные аллокации в data plane (**TUN-01**). Лучше `u128` + длина или фиксированный массив.

**Строки 234-307, `AllowedIps`.**
- `add_host(ip,cid)`: под write-lock `owners.retain(!=cid); owners.insert(0,cid)`.
- `remove_host`: retain; если пусто — удалить ключ.
- `owners`: read-lock + clone Vec (в продакшене не используется).
- `add(cidr,cid)`: `split_once('/')`, `plen: usize`, `ip: IpAddr`; v4 plen≤32, v6 plen≤128; `bits.truncate(plen)`; insert. Иначе Format.
- `longest_match`: dynamic exact IP (первый владелец) → static trie.
- `route_out(packet)`: extract src/dst, игнорирует src, возвращает `longest_match(dst)`.
- `allows_in(packet,cid)`: extract src; если dynamic содержит src, вернуть `owners.contains(cid)` (dynamic полностью затеняет static); иначе `static_match(src)==Some(cid)`.
- **TUN-06:** `owners` пополняется при миграции новыми cid, но reaper удаляет только cid, записанный в `assigned` для этого IP. Мигрировавшие cid остаются навсегда: Vec растёт с каждым failover, `contains`/clone замедляются, stale-cid сохраняет «авторизацию» (сам по себе не даёт доступа без сессии, но 2^-64 при переиспользовании). Фикс: метод `remove_conn(cid)`, сканирующий dynamic, вызывать в reaper (+5..6 LoC).

**Строки 309-332, `extract_addrs`.** Version nibble; v4 требует ≥20 и читает 12/16; v6 ≥40 и читает 8/24; все чтения через `get`. IHL/Total Length не проверяются (ядро отбракует), но паники нет. **Проверено chaos-тестом 5k мутаций.**

#### 3.4.5. Находки CLI/TUN

**[CLT-01] MEDIUM — SIGINT/паника/SIGKILL обходят `Drop` guard'ов.**
`kestreld.rs:271-276` регистрирует только `SignalKind::terminate()`. `deploy/kestreld.service` задаёт `KillSignal=SIGINT`: `systemctl stop` → SIGINT → дефолтное завершение процесса без unwinding → `NftGuard::drop` и `RouteGuard::drop` не выполняются; nft-redirect и маршруты остаются. Дополнительно `Cargo.toml` release `panic="abort"`: паника не разматывает стек, Drop пропускается. SIGKILL очевиден. Установщик `scripts/install.sh` генерирует unit без `KillSignal` (SIGTERM) и потому от этой конкретной проблемы защищён.
Фикс: добавить `ctrl_c()` в select kestreld (+2 LoC) или исправить unit на SIGTERM (0 Rust LoC); для паники — `panic="unwind"` или `catch_unwind` в задачах (ценой размера/LoC).

**[CLT-02] MEDIUM — `process::exit` обходит guard'ы.**
`die()` (kestreld:62, kestrel:37) вызывает `std::process::exit(1)`. Пути после создания guard'ов:
- kestreld: TUN-ошибка (109-114) после `_hop_nft`; `TcpListener::bind` (268) после `_hop_nft` и `_route_guard`.
- kestrel: `apply_client` ошибка (141-145) при живом `g`.
При exit деструкторы не запускаются: nft-таблица/частичные маршруты остаются. Фикс: возвращать `Result` из main и дать guard'ам дропнуться, либо явно `drop(guard)` перед exit (+2..4 LoC).

**[CLT-03] HIGH — URI-режим без `auto_route` создаёт routing loop.**
`cli/lib.rs:168-185` (`auto_route: false`, `allowed_ips: ["0.0.0.0/0"]`), `kestrel.rs:108-117` (`add_routes`).
Последовательность:
1. TUN создан, `ip -4 route replace 0.0.0.0/0 dev kestrel0`.
2. Любой `sendto(server)` (junk, data, probe) маршрутизируется в TUN.
3. TUN-reader читает этот внешний IP-пакет, `send()` его инкапсулирует, снова `sendto(server)` → снова TUN.
4. Размер растёт на ~33 B за итерацию; при превышении MTU 1340 включается IPv4-фрагментация → число пакетов растёт экспоненциально; канал TUN↔сеть забивается, память/CPU растут.
Вектор: пользователь запускает `kestrel --uri ...` без `--auto-route` (а `install.sh` хотя бы советует `--auto-route`, но не все следуют). Стоимость: 1 запуск. Фикс: в `into_client_config` поставить `auto_route: true` (0 LoC) или всегда добавлять `/32` сервера перед `add_routes` (+2 LoC).

**[CLT-04] MEDIUM — URI не маршрутизирует IPv6 в туннель.**
`cli/lib.rs:178` содержит только `0.0.0.0/0`. Клиент создаёт IPv6-адрес на TUN и добавляет маршруты только v4. Весь IPv6-трафик уходит через физический интерфейс в открытом виде (при `auto_route=false` нет и kill-switch). Privacy leak. Фикс: `vec!["0.0.0.0/0".into(), "::/0".into()]` (0 LoC).

**[CLT-05] MEDIUM — `assign_ip_from_server=false` ломает multi-peer и создаёт v6-конфликт.**
`kestrel.rs:90-95`: клиент использует `cfg.tun_ip`/`cfg.tun_ip6`, но сервер выдал другой IP и авторизует только его (`allows_in`). Пакеты клиента с чужим source отбрасываются сервером; первый клиент может случайно совпасть с выданным `.2`. `tun_ip6` по умолчанию `fd00:...::1` совпадает с серверным адресом. Фикс: удалить опцию (всегда использовать assign) или серверу согласовывать клиентский source (нет); net-negative при удалении.

**[CLT-06] MEDIUM — утечка брони IP на ранних return.**
`kestreld.rs:290-316`: после `used.insert(v,cid)` возможны `return` до `register`:
- `make_assign_frame` Err;
- `stream.peer_addr()` Err (register пропускается);
- `t.lock().await.session(cid)` None.
Тогда assigned-entry, `add_host` v4/v6 и host-route остаются навсегда (reaper видит только зарегистрированных). 253 таких обрыва исчерпывают пул.
Фикс: единая cleanup-функция/guard на assigned-entry (+2..4 LoC) или регистрировать до всех fallible-шагов (частично сделано).

**[CLT-07] MEDIUM — каждый failover резервирует новый IP, пул 253.**
`kestreld.rs:290-296`: TCP-failover-соединение проходит тот же путь, что новый клиент: `alloc_ip` + `assigned.insert(new_ip, new_cid)`. Миграция добавляет old_ip как владельца new_cid, но **не освобождает new_ip** и не переписывает assigned. Старый пир живёт до TTL. Быстрый flap (CON-03) или злонамеренный клиент исчерпывают пул за <180 с, после чего `alloc_ip=None` → новые соединения молча закрываются. Фикс: при миграции освободить выданный new_ip и закрепить old_ip за new_cid (+5 LoC), либо не выдавать новый IP fallback-соединению (сервер пока не знает, что это fallback до миграции).

**[CLT-08] HIGH — IP освобождается по TTL, пока TCP-клиент ещё им пользуется.**
`kestreld.rs:248-258`: reaper удаляет assigned-entry old_ip (owner old_cid) и `remove_host(old_ip, old_cid)`. Но new_cid (TCP) уже добавлен владельцем old_ip и продолжает использовать его как TUN-адрес. `alloc_ip` больше не видит old_ip занятым и выдаёт его новому клиенту. После этого `owners(old_ip)` содержит `[new_client, old_tcp_cid]`: `allows_in` принимает обоих (spoofing между клиентами), а `route_out` возвращает new_client (primary) → пакеты, адресованные старому клиенту, уходят новому.
Последовательность: fallback >180 с без TCP-данных (или вообще >TTL) + новый клиент. Вектор: обычная сеть + время. Стоимость: 1 новый клиент. Фикс: не удалять IP, пока им владеет живой cid; вести единый реестр владения (см. TUN-06) или не добавлять new_cid владельцем old_ip, а ассоциировать миграцию с old_cid (одна идентичность).

**[CLT-09] HIGH (design/ACL) — VPN-клиент не изолирован от сервера/LAN/metadata.**
`kestreld` пишет расшифрованные пакеты в TUN, не фильтруя destination. Любой клиент может обратиться к любому сервису на `10.0.0.1` (SSH, API) и, при включённом forwarding, к внутренней сети сервера и `169.254.169.254`. `deploy/kestreld.service` явно делает `sysctl -w net.ipv4.ip_forward=1` перед запуском (безусловно), а `auto_route` добавляет masquerade. `allowed_ips` — это таблица маршрутов, а не ACL.
Вектор: валидный VPN-клиент (плюс знание адресов). Стоимость: 1 клиентский конфиг. Фикс: nftables `forward`/`input` цепочка: разрешить только нужные направления, дропнуть RFC1918/link-local/metadata из tun; +3..5 строк в конфиге nft (не Rust LoC).

**[CLT-10] MEDIUM.** `alloc_ip` (kestreld:80-87) не исключает `base` (адрес сервера). При `tun_ip` с последним октетом 2..254 клиент получит адрес сервера: дубликат on-link адреса, `route_out` на server-IP начнёт выбирать клиента, возможны петли/потеря управления. Дефолт `.1` не попадает в диапазон, поэтому не проявляется. Фикс: `if ip != base && !used.contains_key(&ip)` (+1 LoC).

**[CLT-11] LOW.** `replace`→`del` не восстанавливает ранее существовавший маршрут; глобальные nft-таблицы `kestrel_nat`/`kestrel_hop` удаляются целиком при остановке одного инстанса. Фикс: сохранять `ip route show` до установки и восстанавливать; включать PID/имя в имя таблицы.

**[CLT-12] LOW.** IPv6-адрес сервера парсится, но `apply_client` добавляет `/32` без `-6`, а `ClientTransport` всегда bind `0.0.0.0:0` (IPv4). IPv6-only сервер не поддерживается. Фикс: поддержать семейство адреса во всех путях или явно отвергать v6-сервер при валидации.

**[CLT-13] LOW.** `validate_server` принимает fallback с `':'` без проверки хоста/порта; `sni` (длина/валидность), `tun_ip6`, `allowed_ips`, `udp_port_range` (включая port 0), `brutal_mbps` не валидируются; часть ошибок отложена до runtime (`die`). Фикс: +5..8 строк проверок в validate.

**[CLT-14] LOW.** `Debug`/`Clone` конфигов с секретами: `stealth_psk`, `server_seed_hex`. Фикс: ручной Debug с `[REDACTED]` или убрать derive.

**[CLT-15] LOW.** URI: невалидный `mbps` молча игнорируется; host/SNI не валидируются; SNI не ограничен по длине; IPv6-host без скобок. Фикс: возвращать ошибку на неверный `mbps` и валидировать host.

**[CLT-16] LOW (spec drift).** SPEC §6: «All application records after the handshake share one 19-byte header»; фактически ASSIGN 11 байт. SPEC: `aad = seq || conn_id` для data; фактически только `seq`. SPEC: migration payload `old_conn_id[8]`; фактически 24 байта. Код внутренне согласован, но SPEC/README вводят в заблуждение аудитора/клиента.

**[TUN-01] LOW.** `bits_v4/v6` возвращают `Vec<bool>` на каждый `route_out/allows_in`: 2 аллокации и до 128 байт на пакет в data plane. Фикс: `[u64;2]` + длина или `u128` с маской (+2 LoC).

**[TUN-02] LOW.** `recv_into` читает пакет в offset 0 и делает `copy_within(.., HEADROOM)`. Фикс: читать сразу в `buf[HEADROOM..]` для OsTun/MemoryIo (нужен API с offset) — экономит memmove на каждый пакет.

**[TUN-03] LOW.** `add_routes`/`run_ip` выполняют `Command::output()` синхронно внутри async-задач (kestreld: connect/migration; kestrel: main). Форк процесса блокирует worker потока. Фикс: `tokio::process::Command` или `spawn_blocking` (+1 LoC).

**[TUN-04] LOW `[THEORETICAL]`.** Аргументы `ip` из конфига (`allowed_ips`, `tun_name`) не проверяются на ведущий `-`. Конфиг root-owned, но при компромиссации конфига возможна инъекция опций `ip` (не shell). Фикс: валидировать имена/префиксы.

**[TUN-05] LOW.** `validate_server`/`validate_client` допускают IPv6 `tun_ip`, но `kestreld.rs:100` парсит `Ipv4Addr` и падает через `die`, а клиент при `assign=false` тоже. `OsTun` умеет v6-ветку, но она недостижима через бинарники. Фикс: согласовать типы/валидацию.

**[TUN-06] MEDIUM.** Динамическая карта `AllowedIps.dynamic` течёт владельцами: миграция добавляет new_cid к old_ip, но reaper удаляет только cid, записанный в `assigned` для этого IP. Каждый failover оставляет один Vec-элемент навсегда: рост памяти и замедление `longest_match` (clone Vec) / `allows_in` (contains). Stale cid формально остаётся авторизованным источником. Фикс: `remove_conn(&self, cid)` с проходом по dynamic и вызовом из reaper (+5..6 LoC) или пер-conn множество IP.

## 4. Error Swallowing ("Троянские кони")

Проанализированы все `let _ = ...`, `.ok()`, `if let Ok(_)` в production-путях (тесты исключены). Классификация: `fail-closed` = ошибка ведёт к отказу в обслуживании/дропу; `fail-open` = операция продолжается без защиты; `benign` = ошибка не влияет на безопасность; `loss` = тихая потеря данных.

| Location | Выражение | Что происходит | Оценка |
|---|---|---|---|
| stealth:287 | `let _ = getrandom::fill(&mut random)` | CH random = нули при отказе RNG | fingerprint, не ключ. LOW (STL-06) |
| transport:541,544 | `let _ = getrandom::fill(...)` | junk = нули | benign/loss |
| transport:639 | `let _ = w.shutdown().await` | ошибка shutdown игнорируется, write-half всё равно дропается | benign |
| transport:1014 | `let _ = s.seal(...).ok()?` | ошибка seal → нет Pong, клиент остаётся на TCP | fail-closed; повторится на следующем probe |
| kestreld:152 | `let _ = sock.send_to(&dg, from)` | Pong не отправлен | fail-closed, retry |
| kestreld:173,368 | `let _ = io.send_packet(&plain)` | пакет тихо потерян (TUN-ошибка) | loss, не накапливается |
| kestreld:163 | `if let Ok(mut m) = writers.lock() { m.remove(...) }` | при отравлении stale writer остаётся | leak, `[THEORETICAL]` |
| kestreld:211 | `writers_out.lock().ok()` | при отравлении outbound идёт по UDP | fail-open-ish, потеря |
| kestreld:299 | `tun route: {e:?}` | /32 не добавлен; /24 обычно покрывает | benign |
| kestreld:310-311 | assign `write_all/flush` → return | peer/IP убирает reaper позже | cleanup lag (CLT-06/07) |
| kestreld:52 | `NftGuard::drop` → `let _ = Command...` | nft-таблица может остаться | **ops/security** (CLT-01/02/11) |
| cli:328-329 | `let _ = self.add(v6 ...)` | IPv6 split routes могут отсутствовать → v6 leak | MEDIUM (CLT-12) |
| cli:339 | `let _ = sysctl -qw key=1` | forwarding не включён, сервер продолжает | benign/ops |
| cli:347 | `let _ = stdin.write_all(cfg)` | статус nft проверяется ниже | benign |
| cli:357-362 | Drop: `ip/sysctl/nft` → `let _ = status` | откат может не сработать молча | **MEDIUM** (CLT-11) |
| tun:144,160 | `let _ = self.tx.send(...)` | тихая потеря в MemoryIo | test API |
| transport:351,887,897,933,1006,1063 | `lock().ok()?` | отравленный lock → дроп пакета/нет сессии | fail-closed |
| transport:992 | `probe_replies.lock().ok()?` | нет Pong | fail-closed |
| stealth:416 | `self.inner.lock()` Err → `false` | handshake уходит в fallback | fail-closed |
| stealth:609 | `clients.lock()` Err → `false` | fallback отклонён | fail-closed |
| transport:266 | `Pacer.inner.lock()` Err → return | pacing отключён | fail-open, LOW |
| kestrel:22 | `let _ = s.recv().await` | ошибка сигнала трактуется как завершение | fail-safe |
| kestrel:188 | `signal(...).ok()` | нет SIGTERM-обработчика при ошибке | ctrl_c остаётся |
| kestrel:212-213 | `tun write`/`recv` → лог | ошибка не меняет состояние | CON-01 риск |
| kestrel:196-203 | `send`/`failover` → лог | нет backoff/смены состояния | CON-03/05 |
| cli:162 | `v.parse::<f64>().ok()` | неверный `mbps` молча игнорируется | LOW (CLT-15) |

**Вывод:** большинство ошибок замалчиваются fail-closed (дроп/fallback), что для криптографии правильно. Опасны не «тихие дропы», а замалчивание в **управляющих** путях: `Drop`-команды отката, `sysctl/nft`, assign-write и состояние TCP-клиента. Именно там ошибка не видна, а состояние остаётся неконсистентным.

## 5. Performance & Allocations

Hot path UDP (data plane) на каждый пакет:

| ID | Location | Аллокации/копии | Предложение |
|---|---|---|---|
| P-01 | transport:66-70,73-77 | `data_aad()` → `Vec<u8>` 17 B на каждый пакет (sent + received); `migrate_aad` 16 B | вернуть `[u8;17]`/`impl AsRef<[u8]>`; AAD передаётся срезом |
| P-02 | crypto:99-135 | `open0`: `ct.to_vec()` + `vec![0; split]` + копия plaintext обратно | использовать `open()` с временным headroom (BytesMut уже с запасом) или decrypt in-place с сохранением тега в стеке |
| P-03 | kestreld:134, transport:930-932, 947 | `raw.to_vec()`; `BytesMut` headroom+ct; `plain.to_vec()` | принимать `&[u8]`, открывать в переиспользуемом буфере, отдавать срез до TUN-write |
| P-04 | transport:626,665,672 | `BytesMut::from(ct)`, `plain.to_vec()` в `process_payload` | открывать в буфере с headroom и возвращать срез/`Bytes` |
| P-05 | transport:137,141 | FEC encoder: `payload.to_vec()` на **каждый** пакет + `vec![0;2048]` на группу | хранить копию только недостающих слотов или XOR прямо в накопительный буфер; избежать 2 KiB zero-fill |
| P-06 | transport:198,217,223,230,241 | FEC decoder: `payload.to_vec()`, `xor.clone()`, `out.clone()`; `touch` retain O(512) | заимствование/`Bytes`, `VecDeque` с индексом вместо retain, вернуть `out` без clone |
| P-07 | transport:886-895 | O(N peers) BLAKE3-масок на датаграмм, дважды (check_probe + handle_datagram); плюс `inactive_since` O(N) | один unmask на пакет, передавать результат в обе функции; убрать per-packet inactive-scan; ограничить peers |
| P-08 | tun:223-232,281-293 | `Vec<bool>` 32/128 B на каждый `route_out`/`allows_in` | `[u64;2]` + длина, без аллокаций |
| P-09 | tun:35-43 | `copy_within` пакета в headroom после чтения | читать сразу в `buf[HEADROOM..]` |
| P-10 | transport:1098-1103; kestreld:130-131 | `resize(2048,0)` заливает нулями хвост после каждого `truncate` | отслеживать длину или использовать `recv_from` в срез фиксированного буфера |
| P-11 | transport:335-346,479-483 | 4 UDP-сокета и 4 буфера, используются 1 и 1 | `PortHopper::new(bind,1)`, один буфер (−7..−10 LoC) |
| P-12 | stealth:188,360 | `ClientHelloInfo.raw = bytes.to_vec()` нигде не читается | удалить поле (−1 LoC) |
| P-13 | transport:565; 410-424 | TCP `ct.to_vec()`; reader `vec![0; len]` на кадр | писать из буфера без копии; переиспользовать буфер чтения |
| P-14 | transport:256-278 | Pacer без cap токенов: после простоя неограниченный burst | ограничить `g.0` до `rate * 100ms` (+1 LoC) |
| P-15 | stealth:533-577 | `frame_packet`/`parse_frame` не используются в production (только тесты); vision padding не реализован | удалить вместе с тестами (−~50 LoC, §6) |
| P-16 | stealth:402-434; transport:179-190 | `retain` по VecDeque длиной 512/16k на каждый пакет | индексированный ring-buffer |

Оценка: на каждый UDP-пакет в каждую сторону приходится **4-6 heap-аллокаций и несколько копий** полного payload. Для VPN это ощутимо (аллокатор + память), хотя не является уязвимостью. Самые дешёвые победы: P-01, P-08, P-11, P-12 (суммарно net-negative LoC).

## 6. LoC Budget Impact

**Фактические цифры (tokei, этот коммит):**

```
Rust: 4876 lines = 4429 code + 77 comments + 370 blanks
  └─ embedded Markdown (doc-comments): 107 lines
Total physical (Rust + embedded Markdown): 4983
```

- **Постановка задачи/README:** лимит 5 000 **физических** строк ⇒ запас **17**.
- **CI (`.github/workflows/release.yml`):** лимит 5 000 **code** строк ⇒ запас **571**.
- README:118-119 устарел: там 4 971 / 4 374 и «29 headroom»; фактически 4 983 / 4 429.

**Обязательный набор, влезающий в 17 физических строк:**

| # | Finding | Δ physical |
|---|---|---|
| 1 | STL-06: проверить `getrandom` в CH random | +1 |
| 2 | CLT-10: `alloc_ip` исключает `base` | +1 |
| 3 | CON-02: `touch(last_seen)` после валидного probe | +1 |
| 4 | CON-02 (stopgap): `PEER_TTL` 180→600 с | 0 (правка константы) |
| 5 | CON-03: `QualityMonitor::reset()` + вызовы при failover/failback | +2 |
| 6 | CON-01: обработка EOF/ошибки TCP → восстановить UDP или re-handshake | +6 |
| 7 | CON-05: `timeout` вокруг `send` + разрыв TCP при таймауте | +2 |
| 8 | TRP-04: `timeout` вокруг `write_tcp_frame` + удаление writer'а | +2 |
| 9 | CON-07: глобальный `Semaphore` на handshake-задачи | +2 |
| | **Итого** | **+17 → ровно 5 000** |

**Funded removals (освобождают бюджет для остальных фиксов):**

| Удаление | Δ physical |
|---|---|
| `frame_packet`/`parse_frame` + связанные тесты (P-15, vision padding не реализован) | −41 production, ~−10 тестов |
| `KemKeypair::seed()` (не используется) | −10 |
| `AllowedIps::owners()` (не используется) | −2 |
| `ClientTransport::set_header_key` / `ServerTransport::set_header_key`, `header_key`, `active_ids` | −8 |
| `PortHopper`: 3 лишних сокета и hop-логика (P-11) | −7..−10 |
| ClientHelloInfo.raw (P-12) | −1 |
| 5 verbose-строк probe-логов | −5 |
| **Минимум** | **−58** |

**Итоговая арифметика:**

- Жёсткий минимум: `4983 + 17 = 5000`.
- После funding-удалений: `4983 − 58 + 17 = 4942`, остаётся 58 строк на остальные важные фиксы.
- Следующая волна: CLT-08/TUN-06 (единый реестр владения, +6..8), CLT-07 (освобождение new_ip при миграции, +5), CLT-09 (nft ACL — не Rust LoC), CLT-03/04 (0..2), TRP-07 (proof-of-possession вместо IP-binding, +8..12), TRP-01 (одинарный unmask + удаление inactive-scan, +2..4 или −3).
- Всё вместе: ~`4942 + 25..35` = **4967..4977 физических**, то есть в 5 000 влезает.
- По CI-метрике (**code**) запас 571 строка: любые варианты проходят с большим запасом.

**Предупреждение:** счётчик «физических» строк включает doc-comment Markdown. Новые `///`-абзацы расходуют бюджет так же, как код. Приоритет — короткие комментарии и net-negative удаления.

## 7. Unresolved / Theoretical Risks

Ниже — то, что нельзя честно объявить исправленным или эксплуатируемым в текущих условиях.

### 7.1. Проверено и признано корректным

- **Nonce/tx_seq:** доказательство в §3.1.1; повтор невозможен в рамках текущего API, включая `u64::MAX`.
- **ReplayWindow:** не отравляется подделкой; commit только после AEAD; границы 2048 покрыты тестами.
- **Парсеры:** все сетевые парсеры (`parse_header`, `unmask_header`, `parse_client_hello`, `parse_server_hello`, `parse_frame`, `Cur`, `extract_addrs`) не паникуют на произвольном вводе; подтверждено property/fuzz-shaped тестами.
- **Trie:** longest-prefix корректен для /0,/8,/16,/128 (тесты).
- **Граф блокировок:** ациклический, std-мьютексы не удерживаются через await; нет дедлоков.
- **select! cancel safety:** все futures в select! — cancel-safe; потери пакетов при отмене нет.
- **Arc/Weak:** циклов нет.
- **Unsafe:** `#![forbid(unsafe_code)]` во всех крейтах и тестах.

### 7.2. Архитектурные компромиссы

- **TLS-shape (A-010/STL-04/STL-05).** ServerHello не является валидным TLS 1.3, а после него идёт не-TLS framing. Полное исправление требует реального TLS-стека или эмуляции Certificate/CertificateVerify/Finished и зашифрованных записей; это далеко за пределами 17 строк и меняет протокол. Документировано в SPEC §4.
- **Stealth PSK глобальный.** Один `stealth_psk` на всех клиентов; утечка конфига одного клиента позволяет активное зондирование/детект сервера. Per-client identity/revocation отсутствуют.
- **`conn_id` не секрет.** ASSIGN и TCP-заголовки открыты; маска UDP скрывает его только на data plane. Это питает TRP-07 и метаданные TCP-fallback.
- **Roaming без валидации адреса (TRP-08).** AAD намеренно не включает `SocketAddr` (NAT). Правильное решение — address-validation cookie/подтверждение смены адреса, а не отказ от roaming.
- **Clock assumptions.** Session-id (±60 с) и hop-slot (45 с) зависят от часов; при рассинхроне handshake уходит в fallback, hop-порт меняется. Нужен NTP/монотонный слот.
- **`panic = "abort"`.** Снижает размер, но одна паника в любой задаче убивает весь VPN-процесс. Компромисс release-профиля.
- **Kernel forwarding/hairpin.** Поведение client-to-client маршрутизации и `rp_filter` не проверено в этой среде; требует netns.
- **Dockerfile.** Runtime-образ не ставит `nftables` и не прокидывает `/dev/net/tun`; при `auto_route`/hop-range соответствующие фичи деградируют. `install.sh` source-fallback может клонировать default branch, если тег недоступен (TECH_DEBT A-013).
- **deploy/kestreld.service** использует `KillSignal=SIGINT`, который kestreld не обрабатывает (CLT-01); установщик генерирует unit без этого.
- **Конфиг доверенный.** `server.toml` содержит seed/PSK; предполагается root-owned. Код не проверяет права файла.

### 7.3. Теоретические / неподтверждённые

- **CRY-04** `alloc` overflow: нужен `len ≈ usize::MAX-80` от локального кода, не из сети.
- **CRY-08** low-order X25519: при сломанном ML-KEM остаётся нулевой DH; сейчас PQ-слой защищает.
- **TRP-05** TCP length truncation: TUN MTU 1340 делает недостижимым; публичный API допускает.
- **TRP-09** conn_id overwrite: коллизия 2^-64 между `contains` и `register`.
- **TUN-04** option injection через конфиг: конфиг root-owned.
- **STL-10** replay cache gap при сдвиге часов + eviction при >16k валидных handshake за 60 с.
- **u16_at overflow** только при `at ≈ usize::MAX`; все вызовы с константами.
- **IPv6 allowlist gaps** (`198.18.0.0/15`, `100::/64`, `fec0::/10`, `3fff::/20`): SSRF-фильтр не покрывает эти не-глобальные диапазоны; в обычных сетях они не ведут к внутренним сервисам.
- **Replay окна при прыжке >2048:** будущие seq принимаются всегда, старые вне окна дропаются; это by design, но при длительной потере >2048 пакетов возможна потеря переупорядоченных.
- **FEC memory cap** 512 групп на пира; глобального лимита нет (TRP-03).
- **ML-KEM/X25519/BLAKE3/AES-GCM** — предположения о стойкости примитивов и корректности RustCrypto; этот аудит не проверял их реализацию.

### 7.4. Не проверено в этой сессии

- `scripts/combat_test.sh` и любые netns/veth/tc/nft сценарии (нужен root/CAP_NET_ADMIN).
- Fuzz-кампании (таргеты компилируются, но не запускались); нет corpus/crash-анализа.
- Soak/долгие сессии: рост `owners`, FEC, `probe_replies`, `clients`, fd/task leak.
- Реальный JA3/JA4-фингерпринт и поведение DPI.
- aarch64-сборка и AES/PMULL детект на железе.
- `cargo audit`/`cargo deny` вживую (нет сети/инструмента в сессии); конфиг `deny.toml` проверен.
- Бенчмарки: оценки аллокаций статические, не измеренные.

### 7.5. Итог

Аудит не нашёл CRITICAL и не нашёл способа обойти AEAD/KEM/ReplayWindow. Найденные HIGH-проблемы — это доступность, ресурсы и границы доверия: liveness-машина, O(N)-демультиплексор, глобальный writer-stall, пул IP, отсутствие ACL и слабая привязка миграции. Криптография сама по себе выглядит дисциплинированной; системная интеграция вокруг неё — нет.

Отсутствие CRITICAL не является доказательством их отсутствия: полноценные fuzz- и soak-кампании остаются обязательными перед v1.2.
