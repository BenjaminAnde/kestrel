# Kestrel v1.1.1 — Deep Line-by-Line Audit

> **Снимок репозитория:** `/home/thomas/Kestrel`, ветка рабочего дерева v1.1.2 (Cargo.toml: `version = "1.1.2"`), при этом задача и поле предыдущего отчёта — v1.1.1. Крипто/транспортный код соответствует v1.1.1-семантике, все v1.1.2-правки (Waves 1-4) присутствуют.
> **Toolchain:** rustc 1.100.0, edition 2024, `#![forbid(unsafe_code)]` во всех пяти крейтах.
> **Объём (tokei, `crates/`):** 12 Rust-файлов, **4970 physical / 4509 code** (88 комментариев, 373 пустых). Это на ~30 физических строк меньше лимита 5000; code-запас ~491.
> **Что реально проверено в этой сессии:** построчное чтение всех продакшн-файлов (`kestrel-crypto`, `kestrel-stealth`, `kestrel-transport`, `kestrel-tun`, `kestrel-cli/lib`, оба бинаря), `cargo test --workspace` (56 тестов, все зелёные), `cargo clippy --workspace --all-targets` (чисто), `tokei`, а также временные adversarial/property-тесты (написанные и удалённые в ходе аудита): **экспериментально подтверждены** DEEP-001 (`ReplayWindow` против наивной модели), DEEP-005 (`FecDecoder`), DEEP-013 (мутация SNI в authentic hello) и DEEP-002 (ACL-предикат), проверен LPM-свойством `Trie`.
> **Что НЕ проверено:** `combat_test.sh`, netns/TUN-сценарии и работа с `ip`/`nft` требуют root/CAP_NET_ADMIN и здесь не запускались (DEEP-004, DEEP-017 помечены `[THEORETICAL]` там, где нужен реальный запуск); долгие fuzz-кампании; измерения JA3/JA4 живым DPI; aarch64-сборка; DNS-rebinding в реальной сети.

---

## 1. Executive Summary

**Вердикт:** ядро не содержит удалённого неаутентифицированного RCE, извлечения ключей, обхода AEAD, повторного nonce или паники на недоверенном вводе. `unsafe` запрещён на уровне крейтов, парсеры построены на `get()`/`checked_*`, а `unwrap/expect/todo` в продакшн-коде отсутствуют. Однако два аудита не были финальными: в этом проходе **экспериментально доказаны** два ранее пропущенных логических бага (ReplayWindow и FEC) и найдены системные дыры в ACL и жизненном цикле состояния.

- **CRITICAL: 0.** Нет пути «неаутентифицированный пакет → паника/утечка ключа/обход AEAD».
- **HIGH: 4.**
  1. **DEEP-001 (crypto/replay).** `ReplayWindow::commit` при скачке `diff = w*64 + b` (`w ≥ 1`, `b ≠ 0`) теряет слово 0: последние до 64 принятых seq становятся видимыми как «новые». Доказано property-тестом против наивной модели: после `accept(0); accept(65)` повторный `accept(0)` возвращает `true`. Требует on-path (перехват пакета) + разрыв/потерю последовательности.
  2. **DEEP-002 (ACL).** Серверный фильтр расшифрованных пакетов `is_forbidden_dst` для IPv6 блокирует только `::1`: достижимы `fd00:ec2::254` (AWS IMDSv2 по IPv6), `fe80::/10`, `fc00::/7`, v4-mapped формы; для IPv4 не блокируются `0.0.0.0/8`, `100.64/10`, `198.18/15`. Клиент с валидными учётными данными достаёт внутренние сервисы сервера.
  3. **DEEP-003 (state/memory).** После UDP→TCP миграции динамический владелец IP в `AllowedIps` не снимается: при удалении нового `conn_id` старый owner остаётся навсегда, `lookup_out` возвращает мёртвый `conn_id` → исходящий маршрут в чёрную дыру, а `owners: Vec` растёт при каждом failover.
  4. **DEEP-004 (routing).** `add_routes(&cfg.allowed_ips)` ставит `0.0.0.0/0 dev tun` **до** `RouteGuard::apply_client`, который парсит текущий default route как источник шлюза/девайса. При `auto_route=true` и `allowed_ips=["0.0.0.0/0"]` (дефолт URI-режима) это либо фатал «no default gateway», либо установка исключения `via <gw> dev <tun>`, либо потеря исходного default route после выхода. `[THEORETICAL: требует root/netns для воспроизведения]`.
- **MEDIUM: 13, LOW: 20** (всего 37 находок; полный список — §2). Главные темы MEDIUM: FEC теряет пакет, инициировавший восстановление (доказано); TOCTOU idle-reaper против активного пакета; жёсткие TCP-дедлайны 30 с/180 с; утечка IP на каждый failover (пул 253); отсутствие inbound-ACL на клиенте; PSK в argv; установщик/README пинят v1.1.0 вместо v1.1.2; SSRF-обход через NAT64 в fallback-релее; частичная привязка session-tag к ClientHello; O(N)-unmask на каждый датаграмм.

**Криптовывод.** Одноразовость nonce доказуема: `Session` не `Clone`, `tx_seq` приватно и монотонно растёт под `&mut` (Mutex), есть guard на `u64::MAX` и `checked_add`; каждый handshake содержит свежий X25519 `EphemeralSecret` и свежую ML-KEM-инкапсуляцию, поэтому master уникален и через рестарт. `stealth_secret = derive_key(PSK)` и `hop_secret = derive_key(master)` **не** зависят от публичного EK. `ReplayWindow::check` read-only, `commit` только после AEAD — «отравление окна» фальшивым seq невозможно; но битовое окно само по себе имеет баг DEEP-001.

**Оценка архитектуры.** Чистое разделение крейтов, аккуратные zero-panic парсеры, хорошая доменная сепарация KDF. Слабое место — распределённое состояние сервера, размазанное по `peers`, `tcp_writers`, `assigned`, `dynamic` (четыре независимые структуры с неатомарными переходами), и неполные ACL на границе доверия.

---

## 2. Findings Table

| ID | Severity | Category | File:Line | Summary | Attack Cost |
|---|---|---|---|---|---|
| DEEP-001 | HIGH | crypto/replay | kestrel-crypto/src/lib.rs:190-215 (205) | Потеря слова 0 при сдвиге окна `w≥1, b≠0` → повторная доставка до 64 последних пакетов | On-path + 1 перехваченный пакет + разрыв ≥65 seq |
| DEEP-002 | HIGH | acl/isolation | kestrel-cli/src/lib.rs:23-32 | IPv6 ACL блокирует только `::1`; IPv4 не блокирует `0.0.0.0/8`, CGNAT, bench | Валидный VPN-клиент, 1 пакет |
| DEEP-003 | HIGH | state/leak | kestrel-tun/src/lib.rs:241-254; kestreld.rs:334-342,229-247 | Stale owners после миграции → исходящий blackhole и рост Vec | 1 миграция + отключение |
| DEEP-004 | HIGH [THEORETICAL] | routing | kestrel.rs:104,132-136; kestrel-cli/src/lib.rs:354-365 | `0/0 dev tun` ставится до парсинга default route в RouteGuard | Локальный запуск `auto_route=true` + `0.0.0.0/0` |
| DEEP-005 | MEDIUM | protocol/fec | kestrel-transport/src/lib.rs:192-203,222-245,694-699 | Пакет, инициировавший recovery, никогда не доставляется; FEC-группа «пинится» | Реордеринг/потеря, без атакующего |
| DEEP-006 | MEDIUM | race | kestrel-cli/src/bin/kestreld.rs:229-247 | Idle-reaper удаляет пира, обновлённого после скана (TOCTOU) | Пакет у границы TTL |
| DEEP-007 | MEDIUM | liveness | kestreld.rs:311-312,361; transport:713-717 | TCP fallback убивается через 180 с даже под нагрузкой; клиент бросает TCP после 30 с одностороннего трафика | 180 с fallback или 30 с one-way |
| DEEP-008 | MEDIUM | resource/authz | kestreld.rs:279-296,313-344 | Новый IP на каждый failover (пул 253); миграция не обновляет `assigned`; residual hijack при общем CGNAT-IP | Валидный клиент, частые failover |
| DEEP-009 | MEDIUM | trust-boundary | kestrel.rs:111-112,207-218 | На клиенте нет inbound-ACL: вредоносный сервер инжектит произвольные IP-пакеты в TUN клиента | Скомпрометированный сервер |
| DEEP-010 | MEDIUM | secrets/ops | kestrel.rs:24,53-55; README:87 | Stealth PSK передаётся в argv (`--uri`) → `/proc/*/cmdline`, `ps`, history; `--genkey` печатает PSK | Локальный доступ к процессу/истории |
| DEEP-011 | MEDIUM | supply-chain/ops | scripts/install.sh:4,11; README:62 | Установщик и README пинят v1.1.0, т.е. доставляют сборку без v1.1.1/v1.1.2 security-фиксов | Оператор следует README |
| DEEP-012 | MEDIUM [THEORETICAL] | ssrf | kestrel-stealth/src/lib.rs:129-147,159-171 | `is_public_ip` пропускает `::/96` (v4-compatible) и `64:ff9b::/96` (NAT64) → metadata через fallback `auto` | Контроль SNI-DNS + NAT64-сеть |
| DEEP-013 | MEDIUM | stealth/authn | kestrel-stealth/src/lib.rs:354-381 | Session-tag покрывает только `ts‖nonce‖key_share`, не SNI/прочие поля; мутация SNI в authentic hello принимается | On-path, 1 authentic ClientHello |
| DEEP-014 | MEDIUM | resource/dos | transport:163-254,399-431,943-952; kestreld:128,141 | ~9 MiB FEC/пира; O(N) BLAKE3-unmask 2× на датаграмм; 64 KiB до аутентификации на TCP-кадр | Unauth UDP-флуд; 1 клиент |
| DEEP-015 | MEDIUM | concurrency | kestrel.rs:220-230; transport:636-649,783-844 | Глобальный Mutex держится до 8 с через failover; sticky `udp_blocked` → retry каждые 250 мс | Фильтруемый TCP-endpoint |
| DEEP-016 | MEDIUM | resource | stealth:553-559,617-618; kestreld.rs:274 | Slowloris до 300 с; 64 relay-пермита на 300 с; 256 handshake-пермитов | 256 TCP-соединений |
| DEEP-017 | MEDIUM | lifecycle/ops | cli/lib.rs:388-398; kestreld.rs:254,258-263 | `Drop`-гарантии не работают при `die()`/`process::exit`, `panic=abort`, SIGKILL и SIGINT (kestreld не ловит SIGINT); конкретно: bind-ошибка после `NftGuard::hop` оставляет nft-redirect навсегда | Ошибка bind/маршрута, сигнал |
| DEEP-018 | LOW | leak | transport:920,1044-1051 | `probe_replies` чистится только при новом probe: записи по мёртвым conn_id живут вечно | Много conn_id за время жизни процесса |
| DEEP-019 | LOW | rng | stealth:275-276 | `let _ = getrandom::fill(&mut random)` → нулевой random ClientHello при сбое RNG (фингерпринт), джанк-пакеты тоже могут быть нулевыми | Сбой RNG |
| DEEP-020 | LOW | encoding | stealth:107-120,209-217; transport:442 | `as u16`/`as u8` без проверки: record length, SNI length, TCP frame length (для реальных пакетов недостижимо) | Конфиг/огромный буфер |
| DEEP-021 | LOW | memory | crypto:52-56 | `HEADROOM + len + TAG_LEN` без `checked_add`: overflow в release → молчаливое усечение/ошибка Length | Недостижимо через текущие вызовы |
| DEEP-022 | LOW | api | crypto:217-221,262 | Публичные `ReplayWindow::accept` (commit без AEAD) и `master_secret()` — footgun для будущих вызовов | Ошибка будущего кода |
| DEEP-023 | LOW | memory-hygiene | crypto:99-135,148-173,338-366 | `open0` копирует ct+plain; `open` оставляет plaintext в буфере при неверном теге; стековые копии направленных ключей не затираются | Локальный дамп памяти |
| DEEP-024 | LOW | crypto/hw | crypto:32-33 | aarch64 проверяет только `aes`, но не `pmull`; выбор AES-GCM может дать software-GHASH (медленнее, не слабее) | Нет |
| DEEP-025 | LOW | crypto | crypto:290-300,304-323 | Low-order X25519 pk не отвергается (`was_contributory` не проверяется); компенсируется ML-KEM-секретом | Нет (нужен второй секрет) |
| DEEP-026 | LOW | perf | crypto:99-135 | `open0`: 2 heap-аллокации + 2 копии на каждый TCP-кадр/probe | Нет |
| DEEP-027 | LOW | panic | transport:244 | `base + idx as u64` без checked_add: debug-panic при seq ≈ u64::MAX от пира с валидным ключом | Нужен ключ сессии |
| DEEP-028 | LOW | dead-code/design | transport:328-388,512-525,745-751 | 4 UDP-сокета, но I/O всегда через `load(0)`; `hop()` декоративен; `Notify`-ветка недостижима под Mutex; rebind теряет SOCK_BUF | Нет |
| DEEP-029 | LOW | fail-open | transport:266 | Poisoned Mutex пейсера → пейсинг отключается (fail-open) | Нужна паника под локом |
| DEEP-030 | LOW | test-only | tun:146-157 | `MemoryIo` возвращает `Ok(0)` на пустой канал → busy-loop в тестовом цикле | Нет |
| DEEP-031 | LOW | ops | cli/lib.rs:362-363,373,388-398 | Ошибки IPv6-маршрутов и sysctl при установке игнорируются; ошибки откатa в Drop игнорируются | Ошибка команды |
| DEEP-032 | LOW | routing | kestreld.rs:72-79 | `alloc_ip` может выдать собственный `tun_ip` сервера, если он заканчивается на 2..254 | Конфиг `tun_ip=10.0.0.2` |
| DEEP-033 | LOW | logic | kestrel.rs:81-86; kestreld.rs:290-298 | `assign_ip_from_server=false`: клиент шлёт со своего IP, сервер авторизует выданный → весь inbound дропается | Такой конфиг |
| DEEP-034 | LOW | stealth | stealth:191-291,470-478,490-518 | ClientHello/ServerHello структурно отклоняются от RFC 8446 (session_id без длины, нет vector-length у supported_groups/key_share/supported_versions, `status_request` усечён, `compress_certificate=0x0202`, SH random=0, `confirm` не проверяется) | 1 наблюдение/проба |
| DEEP-035 | LOW | stealth | stealth:486-518; transport:410-451 | После ServerHello поток не-TLS: ASSIGN `0x1A` / DATA `0x18` / MIGRATE `0x4D` | 1 TCP-проба |
| DEEP-036 | LOW | secrets-hygiene | .combat/*.toml; cli/lib.rs:56-87 | В репозитории лежат рабочие seed/PSK тестовой конфигурации; `ServerConfig/ClientConfig` derive Debug (секреты при логировании) | Доступ к репо |
| DEEP-037 | LOW | cancel-safety | transport:659-679; kestrel.rs:186-205 | Pong-путь делает `shutdown().await` под transport-Mutex; отмена в этот момент оставляет `tcp_write/tcp_rx` в промежуточном состоянии (восстановимо `leave_tcp_fallback`); отмена TCP-записи рвёт кадр (поток затем закрывается) | Отмена future/таймаут |

---

## 3. Detailed Breakdown

### 3.1. Cryptography & Stealth

#### 3.1.1. `kestrel-crypto` (522 строки, все функции)

**Константы и типы (L19-24).** `HEADROOM=64`, `TAG_LEN=16`, `KDF_CTX="Kestrel-v1"`; `CryptoError` покрывает Length/Aead/Kem/Nonce/Replay. Нет `thiserror`, но это не дефект.

**`ct_eq` (L27).** `bool::from(a.ct_eq(b))` — сравнение через `subtle`; длина сравнивается непостоянно, но длины публичны. ✔

**`hw_aes` (L29-36).** x86: `aes && pclmulqdq` (оба нужны для AES-GCM) ✔; aarch64: только `aes`, без `pmull` → DEEP-024; прочие арх.: false → ChaCha ✔. `#[cfg]`-ветки корректно взаимоисключающи.

**`Cipher::new` (L42-48).** `new_from_slice` для 32-байтового ключа не может вернуть ошибку, but map_err присутствует; AES упакован в `Box` (одна аллокация на сессию, не на пакет). Ключи внутри cipher не затираются при drop (DEEP-023).

**`alloc` (L52-56).** `BytesMut::with_capacity(HEADROOM+len+TAG_LEN)` + `resize` (нулевой fill). Три способа сломать: (1) `len` около `usize::MAX` → overflow (DEEP-021, недостижимо); (2) каждый пакет платит zero-fill 64+len байт; (3) `resize` может аллоцировать больше, чем нужно, но `capacity` проверяется в `seal`. Функционально корректно.

**`aes_nonce`/`chacha_nonce` (L58-70).** AES-GCM: 4 байта соли + 8 байт seq; ChaCha: 16+8. Соль фиксирована на направление, seq уникален (§ nonce-proof), поэтому nonce не повторяется. 12-байтовый GCM-nonce стандартен.

**`seal` (L73-96).** L76: guard `len ≥ HEADROOM` и `capacity ≥ len+TAG_LEN` — защита от реаллокации и OOB; L77-93: `split_at_mut(HEADROOM)`, in-place `encrypt_inout_detached` с AAD; L94: append тега. Паник нет: `split_at_mut` безопасен после guard, `InOutBuf::from` не паникует, nonce `try_from` обработан. Три способа сломать: (1) повтор nonce (невозможен, §proof); (2) AAD-подмена (AEAD отвергнет); (3) `buf.len()+TAG_LEN` overflow (недостижимо).

**`open0` (L99-135).** Для буферов без headroom (TCP-кадры, probe/Pong). L102 guard, L104-108 копия тега, L109 `ct.to_vec()`, L110 `plain`, L116/L125 `InOutBuf::new(&ct,&mut plain)` (проверяет равенство длин), L131 при ошибке возвращается без `buf.clear()` (буфер остаётся шифртекстом, plaintext лежит в локальном `plain` и дропается). L132-133 при успехе перезаписывает buf. Корректно и zero-panic; цена — 2 аллокации и 2 копии на вызов (DEEP-026).

**`open` (L138-173).** L141 guard `HEADROOM+TAG_LEN`; L142 `split`; L144-147 тег через `get`; L148-153 `body.get_mut(..split-HEADROOM)`; L154-169 in-place decrypt; L171 truncate. Три способа сломать: (1) короткий буфер — Length ✔; (2) подмена тега — Aead, окно не двигается; (3) после неуспеха RustCrypto оставляет расшифрованный plaintext в body; все текущие вызовы дропают буфер, но API это не гарантирует (DEEP-023).

**`ReplayWindow` (L176-222) — DEEP-001.** `check` (L181-187) read-only и корректен: seq>last → true; `diff ≥ 2048` → false; иначе бит. `commit` (L190-215): при `seq > last` и `diff < 2048`:
```rust
let w = d / 64; let b = d % 64;
if b == 0 { for i in (w..32).rev() { self.bits[i] = self.bits[i - w]; } }
else {
    for i in (w + 1..32).rev() {
        self.bits[i] = (self.bits[i - w] << b) | (self.bits[i - w - 1] >> (64 - b));
    }
    self.bits[w] <<= b;          // ← L205: должно быть self.bits[w] = self.bits[0] << b;
}
```
Правильное отображение старой дистанции `x` в `x+diff`: слово `i` нового окна получает `old[i-w] << b | old[i-w-1] >> (64-b)`, а **слово `w` должно получить `old[0] << b`**. Код же сдвигает уже существующее `bits[w]`, которое цикл не трогал, а `old[0]` теряется. Для `w=0` строка случайно верна. Ветка `b==0` корректна (`bits[w]=bits[0]` получается на первой итерации). Последствия: после скачка ≥64 с ненулевым остатком биты для последних до 64 seq исчезают; повторный `accept` этих seq возвращает true. Доказано:
```
accept(0) = true; accept(65) = true;   // diff=65 → w=1,b=1
check(0)  = true;                       // BUG: 0 в окне, но «не виден»
accept(0) = true;                      // BUG: replay принят
```
Также property-тест на 300k последовательностей против наивной модели дал первое расхождение именно здесь (seq 4747 при last 5999). `accept` (L217-221) дополнительно публичный footgun: commit без AEAD (DEEP-022). Фикс: одна строка `self.bits[w] = self.bits[0] << b;` + regression-тест.

**`Session` (L226-263).** `master/salts: Zeroizing`; `tx_seq` приватный; `seal` (L237-243): guard `== u64::MAX`, seal, затем `checked_add`; `open`/`open_raw` (L245-258): `check` → AEAD → `commit`. `#[derive(Debug)]` безопасен: `Zeroizing` печатается как `{..}`, а `AesGcm/ChaChaPoly1305` имеют redacted Debug (проверено по исходникам зависимостей). `master_secret()` (L262) отдаёт мастер наружу — footgun (DEEP-022).

**Nonce/tx_seq proof (полностью).**
1. `Session` не реализует `Clone`/`Serialize`, `tx_seq` приватно; единственный мутатор — `seal(&mut self)`.
2. Все продакшн-вызовы идут через `Mutex<Session>` (`ClientTransport.session`, `PeerState.session`, `udp_session`), т.е. `&mut` эксклюзивен; Rust-алиасинг не даёт двум потокам один seq.
3. `tx_seq` начинается с 0 и только инкрементируется; при `u64::MAX` возвращается `Nonce` без шифрования.
4. Каждый `Session` происходит из `derive(...)` со свежим `EphemeralSecret` (X25519) и свежей ML-KEM-инкапсуляцией; `Offer.secret` потребляется `diffie_hellman`, повторно использовать его нельзя. Даже рестарт с тем же seed сервера даёт новый клиентский ephemeral и новую инкапсуляцию → новый master.
5. Направления разделены (`c2s`/`s2c`, соль тоже), поэтому один seq в двух направлениях не даёт одинаковый (key, nonce).
6. UDP и TCP для одного conn_id используют одну и ту же `Session` (TCP-writer, UDP-send, Pong делят Mutex) → один счётчик.
7. Исключение: `#[cfg(test)]` тесты пишут в приватное поле напрямую; продакшн-кода это не касается.

**`KemKeypair` (L265-281).** `generate` случаен; `from_seed` детерминирован (seed — секрет, 64 байта); `ek` публичен по дизайну; `dk` zeroize-on-drop включён фичей `ml-kem/zeroize`. `from_seed` не может вернуть Err (Result декоративен), но это API-косметика.

**`Offer`/`client_offer` (L283-300).** Проверка `server_ek.is_empty()` избыточна (ниже `new_from_slice` валидирует длину 1184), `pqss` в `Zeroizing`, `kem_ct` 1088 байт. ✔

**`Accepted`/`server_accept` (L302-323).** L307 проверяет ровно 32 байта x_pk и непустой kem_ct; `decapsulate_slice` валидирует длину 1088; transcript = `client_x‖server_x‖kem_ct`; `derive(..., initiator=false)`. ✔

**`client_finish` (L325-336).** Те же проверки; transcript в том же порядке; `initiator=true`. ✔ Симметрия подтверждена тестом `hybrid_exchange_both_directions`.

**`derive` (L338-366).** `input: Zeroizing<Vec>` = ss_x‖pqss‖transcript; `master = derive_key("Kestrel-v1", input)`; четыре направления через `derive_key`; выбор tx/rx по initiator; соли 16 байт. Доменная сепарация полная, `Zeroizing` на master/input; стековые копии `k_c2s` и т.д. не затираются (DEEP-023).

**Три способа сломать handshake (сводка):** (1) подсунуть low-order X25519 pk — ss_x=0, но pqss неизвестен атакующему без EK-декапсуляции, поэтому третий участник ключ не получит (DEEP-025 — компромисс, не эксплуатируемо); (2) неверная длина EK/KEM-CT — обработано Length/Kem; (3) несовпадение transcript порядка — обе стороны используют один порядок, тесты подтверждают.

#### 3.1.2. `kestrel-stealth` (934 строки)

**`Cur`/`be_u16` (L72-98).** Курсор на `get()`, все чтения Option; `u24` собирает по байтам без overflow (три байта). ✔

**`push_ext` (L100-105).** Молча ничего не делает для `data.len() > u16::MAX`; вызывающий не узнает. Для текущих размеров недостижимо (padding ≤4096).

**`record` (L107-120).** Handshake length `u24` и record length `u16` через `as`-касты без проверки (DEEP-020). Для ClientHello ~1.4 КБ корректно; для конфига с гигантским SNI/ALPN — усечение.

**`stealth_key` (L125-127).** `derive_key("Kestrel-stealth/v1.1", psk)`; от EK не зависит ✔ (подтверждено тестом `stealth_tag_is_bound_to_psk_not_to_public_ek`).

**`is_public_ip` (L129-147) — DEEP-012.** V4: исключены loopback/private/link-local/unspecified/broadcast/documentation/multicast/`0/8`/`≥224`/CGNAT — хорошо, но нет `198.18/15`, `192.0.0/24` и т.п. V6: mapped → рекурсия; исключены loopback/unspecified/multicast/link-local/ULA/`2001:db8`/`2001:2::/48`/`2002::/16`; **не исключены `::/96` (deprecated IPv4-compatible) и `64:ff9b::/96` (NAT64 well-known prefix)**. На хосте с NAT64 `64:ff9b::a9fe:a9fe` = `169.254.169.254`. Вектор: `fallback_sni="auto"`, атакующий контролирует SNI-хост → AAAA-запись `64:ff9b::a9fe:a9fe` → проверка «public» проходит → сервер коннектится к metadata. Требуется NAT64-сеть; помечено `[THEORETICAL]`, но фикс дешёвый (2 строки).

**`valid_dns_name` (L149-155).** Пустой/≤253, метки ≤63, `[a-z0-9-]`, без ведущих/хвостовых дефисов. Односоставные имена разрешены (например `localhost`), но резолв в приватный IP отсекается `is_public_ip`. ✔

**`safe_fallback_target` (L159-171).** IP-литералы → decoy; DNS-резолв; **все** адреса должны быть публичными, коннект идёт по первому зафиксированному `ip:443` (анти-rebinding) ✔. Ошибка резолва → decoy. Три способа сломать: (1) NAT64/`::/96` (DEEP-012); (2) DNS-ответ с публичным первым и приватным вторым — отсекается проверкой всех; (3) DNS-rebinding между resolve и connect — нейтрализован пиннингом.

**`grease` (L183-187).** `(b & 0xF0) | 0x0A` в оба байта → форма `0x?a?a`; два байта независимы (стиль BoringSSL), но не совпадают с классическим набором Chrome `0x?a?a` с одинаковыми nibble (DEEP-034, косметика). Ошибка RNG пробрасывается ✔.

**`build_client_hello` (L191-291) — DEEP-034.** Побайтово:
- L194 `client_offer`; L195-197 key_share = `x_pk(32) ‖ kem_ct(1088)` = 1120 ✔ (TLS group 0x11EC).
- L198 session_id = тег (32 байта) — **без uint8 length**, хотя RFC 8446 требует `legacy_session_id<0..32>`.
- L205-217: GREASE-расширение первым; SNI с корректными длинами; `0x0017`, `0xff01` ✔.
- L221-223 `supported_groups`: список групп **без 2-байтовой vector length** (RFC требует).
- L227-235 ALPN с длиной ✔; L237 status_request = `[1,0]` вместо 5 байт `[1,0,0,0,0]`; L238-247 sigalgs с длиной ✔; L250-258 key_share: GREASE-запись + 0x11EC, **без client_shares length** (RFC требует).
- L260 psk_key_exchange_modes `[1,0]` — mode 0 (psk_ke); Chrome использует psk_dhe_ke(1).
- L261-262 supported_versions: `[g5hi,g5lo,3,4]` **без 1-байтовой длины**.
- L263-264 compress_certificate `[2,0x02,0x02]` — алгоритм `0x0202` не существует (brotli = 0x0002).
- L266-270 padding: `overhead=82`, фактический фиксированный overhead = 89 (5 record + 4 hs + 2 ver + 32 random + 32 sid + 2 cs-len + 8 suites + 1 + 1 + 2), поэтому итоговая длина ≈ `target+11`; всё равно 1300-1600 ✔. Padding капнут 4096.
- L271 trailing GREASE; L273-290: body version 0x0303, random, sid, suites, compression, ext-length; record `0x16,0x0301`.
- Итог: синтаксически это **не** валидный TLS 1.3 ClientHello (session_id без длины ломает парсер сразу), но Chrome-подобный по порядку расширений/GREASE/размеру. Для DPI это отличимо; для собственного парсера — самосогласовано.

**`parse_client_hello` (L294-351).** Zero-panic ✔: лимит 16 KiB, все чтения `?`. L308 `take(32)` для session_id (без length-байта) — намеренно под свой формат; реальный браузерный hello не распарсится (для fallback SNI это означает использование `cfg.sni`). key_share: перебирает записи, берёт первую 0x11EC, требует `kd.len() ≥ 48`, `x_pk = kd[..32]`, `kem_ct = kd[32..]` (любой длины; длина проверится в ML-KEM decap). SNI: `take(nl)` с `from_utf8_lossy`. Три способа сломать: дублирующая 0x11EC (берётся первая), `ext_total` меньше фактических данных (хвост игнорируется), вложенные длины → `take` вернёт None. Паник нет.

**`make_session_id` (L354-367) / `verify_session_id` (L369-381) — DEEP-013.** Формат `ts(8) ‖ nonce(8) ‖ tag(16)`, tag = keyed-BLAKE3(secret, prefix‖key_share)[..16], сравнение constant-time. Проверка окна `abs_diff ≤ 60` до тега. Тег покрывает только timestamp+nonce+key_share: SNI, cipher suites, прочие расширения не связаны. Доказано: hello с заменой `cloudflare.com` → `cloudflar3.com` (та же длина) остаётся `Verdict::Authentic`. Практический эффект ограничен (в authentic-пути SNI не используется), но это нарушение целостности «аутентифицированного» сообщения. Также `key_share` реконструируется из распарсенных полей, а не из исходных байтов — это хорошо для устойчивости к перестановке расширений.

**`ReplayCache` (L391-423).** `Mutex<HashMap + VecDeque>`, TTL 90 с > окна 60 с, cap 16384, FIFO-эвикция, очистка expired с головы. Poisoned lock → false (fail-closed) ✔. Три способа сломать: (1) легитимный клиент с PSK может заполнить кэш 16k валидными уникальными session_id за 90 с и вытеснить чужие (но replay не даёт ключей); (2) TTL vs окно: 90>60 ✔; (3) `map.len() >= CACHE_CAP` цикл опирается на `order`; если `order` рассинхронизирован с `map` (невозможно в текущем коде), `break`. 

**`inspect_first_bytes` (L427-446).** parse → verify tag → `BLAKE3(session_id)` в кэш → Authentic/Fallback. Порядок правильный: кэш только после тега. ✔

**`server_confirm` (L448-456) / `build_server_hello` (L458-479).** confirm = keyed-BLAKE3(secret, session_id‖server_x_pk)[..16]. ServerHello: version 0x0303, **random = 32 нуля**, **session_id = 32 нуля (не echo клиентского)**, cipher 0x1302, compression 0, supported_versions `[3,4]` (для SH это корректно), key_share `group=0x11EC, len=48, server_x_pk(32)‖confirm(16)` (для X25519MLKEM768 серверный share должен быть 32-байтовым X25519 pk; 48 байт — кастом). `confirm` клиентом **никогда не проверяется** (`parse_server_hello` возвращает, но `client_finish` использует только x_pk) → тег не даёт аутентификации. DEEP-034.

**`parse_server_hello` (L483-518).** Zero-panic; требует 0x16, тип 0x02, версия 0x0303, пропускает random/sid/cipher/compression, ищет 0x0033, строго `group==0x11EC`, `kd.len()==48`, возвращает первый. Если key_share окажется не первым расширением с другим group до него — вернёт None (строго, но свой SH всегда один). ✔

**`StealthServer`/`new` (L522-539).** `kp`, `secret`, `cache`, `cfg`, `relay_permits=64`, `clients: Mutex<HashMap<Ip,(Instant,u32)>>`.

**`allow_peer` (L541-551).** None → false; retain записей <60 с; окно 10 с / лимит 8; poisoned → false. Три способа сломать: (1) распределённый ботнет с многими IP обходит per-IP; (2) IPv6 privacy-адреса дают много ключей; (3) память `clients` ограничена только числом IP за 60 с. Всё это ожидаемо для per-IP лимита.

**`handle` (L553-559).** Один `timeout(300s)` на весь handshake+relay; по истечении future дропается, сокеты закрываются. ✔ Но 300 с удерживают permit (DEEP-016).

**`handle_inner` (L563-609).** Инкрементальное чтение до 5+record_len или явно не-TLS; лимит 16 KiB; per-read timeout 5 с. Затем `inspect_first_bytes`. Authentic → `server_accept` (при ошибке — fallback), confirm, write ServerHello, вернуть `(Some, stream)`. Fallback → relay. Три способа сломать: (1) slowloris: по байту каждые <5 с до 300 с (DEEP-016); (2) record_len=0 → parse None → relay; (3) >16 KiB → relay. Паник нет: `first.first()` Option, `get(3..5)` Option, `checked_add` для need.

**`fallback` (L611-646) — DEEP-016.** Rate limit только здесь (authentic probe не лимитируется — правильно); permit с 10-с таймаутом; SNI из уже прочитанного; `auto` → `safe_fallback_target`; connect с 5-с таймаутом; `first` пишется upstream **до** `copy_bidirectional` (иначе decoy не увидит probe) ✔; flush-ошибка игнорируется; relay с 300-с таймаутом; permit держится всё время. 8 IP × 8 соединений = 64 permit'а на 300 с → decoy-путь недоступен другим (DEEP-016).

### 3.2. Transport & State Machine

#### 3.2.1. Формат и крипто-обвязка UDP

**`parse_header` (L43-50).** `len ≥ 17`, bit7 flags = 0 (QUIC short header), conn_id/seq через `get(..).try_into().ok()`. Zero-panic ✔.

**`write_header` (L52-58).** Проверка длины, затем `get_mut(..).copy_from_slice` с else-ветками; паник нет (длины фиксированы 8).

**`data_aad`/`migrate_aad` (L66-77).** AAD = cleartext header (flags‖conn_id‖seq) без SocketAddr (NAT/hopping-совместимость) ✔; аллокация Vec на каждый пакет (PERF).

**`header_key`/`header_mask`/`apply_mask` (L80-98).** `derive_key("Kestrel-v1.1/hdr", master)`; mask = BLAKE3(key‖"kestrel-hdr-mask"‖ct[..16])[..17]; `ct.get(..16).unwrap_or(ct)`. Криптографически это PRF, не MAC; целостность заголовка данных обеспечивает AEAD AAD, probe — тоже AAD. Для FEC AAD нет (DEEP-035). Три способа сломать: (1) пассивный наблюдатель без master не снимет маску; (2) подмена байта заголовка меняет unmasked-header → AAD mismatch, AEAD отвергнет; (3) для FEC подмена seq/flags проходит без AEAD (DEEP-035).

**`unmask_header` (L100-107).** Требует `len ≥ 33` (17+16) → пакеты короче отбрасываются; split_at, mask по payload, XOR, parse. Zero-panic через `?`. ✔

**`u16_at` (L109-112).** `get(at..at+2)`; overflow `at+2` возможен только для at≈usize::MAX, все вызовы at ≤16 (безопасно).

#### 3.2.2. XOR-FEC

**`FecEncoder` (L115-161).** Группа выравнивается по `seq/8*8`; смена base сбрасывает слоты; `payload ≤ 2048`; lens u16 (безопасно, т.к. ≤2048); xor по слотам; `max` вычисляется; заголовок с `conn_id=0` перезаписывается вызывающим; после эмита группа очищается. Три способа сломать: (1) payload >2048 → None, группа не эмитится; (2) seq вне порядка → сброс частичной группы (потеря FEC, не данных); (3) дубликат seq перезаписывает слот и не увеличивает count (`if s.is_none()`), ок. Замечание: FEC генерирует **только клиент** (`ServerTransport` не имеет encoder) → FEC односторонний (uplink), хотя README/SPEC говорят о «sender» в обе стороны.

**`FecDecoder` (L165-254) — DEEP-005.** `base = seq - seq%8` (не underflow). `on_data` (L192-203): `payload > 2048` → None; completed → None; **перезаписывает слот** (`*s = Some(...)`) и lens; touch; `try_recover`. `on_fec` (L205-220): лимиты 2048, completed → None, lens заполняет только нули (данные авторитетнее), fec перезаписывается, touch, recover. `try_recover` (L222-245): требует fec+slots, ровно один missing, `len = lens[idx]`, XOR присутствующих и fec, записывает recovered в слот, `completed.insert`, удаляет fec, возвращает `(base+idx, out)`.
- **Баг:** если `on_data` завершает группу и триггерит recovery, возвращается *восстановленный* пакет, а сам принятый пакет теряется: группа помечена completed, и `on_data` для него больше не вернёт данные. Доказано тестом: 6 data → FEC (2 missing) → data 6 (возвращает recovered 7) → data 7 возвращает None. Пакет 6 молча потерян, хотя пришёл. При отправке FEC стоит *перед* 8-м data-пакетом, поэтому при реордеринге сценарий регулярен. Восстановленный пакет ещё и коммитится в replay-window, из-за чего оригинал позже отвергается как Replay. Минимальный фикс (−1 строка): убрать `try_recover` из `on_data` (recovery только по FEC); при этом в редком сценарии «FEC пришёл раньше, один data потерян» восстановления не будет, но ни один пришедший пакет не потеряется. Полный фикс — очередь `pending` (+~20 строк).
- `touch` (L179-190): LRU `order.retain` O(512) на каждый пакет; cap 512 групп; одна группа ≤ 8×2048 data + 2048 fec + lens ≈ 18 KiB → ~9 MiB на пира (DEEP-014).
- `prune` (L247-253): retain по всем пяти структурам; в сервере вызывается при `fec.len() > 512` (L969), на клиенте — никогда; cap через touch всё равно работает.
- Три способа сломать: (1) FEC-заголовок без AEAD: on-path может подменить seq и завести bogus-группу (DEEP-035); (2) злонамеренный peer с ключом может заставить `len=0` → recovered пустой → AEAD Length, группа completed (pin); (3) `base + idx` overflow (DEEP-027).

#### 3.2.3. Качество, хоппинг, сокеты

**`Pacer` (L257-278).** Token bucket под std Mutex; лок держится только в синхронном блоке, `sleep` снаружи ✔ (await-while-locked отсутствует). Poisoned → return (пейсинг отключается, DEEP-029). Три способа сломать: rate≤0 отключает; при очень большом burst g.0 растёт, но f64; sleep с `max(0.001)` предотвращает busy-loop.

**`QualityMonitor` (L281-311).** `on_sent` сбрасывает окно раз в 2 с; `on_recv` обновляет last_rx; `note_blocked` даёт loss=1; `degraded = silence(>1.5s) || loss>20%`; `loss_ratio` без silence. Замечание: `degraded()` может сработать на silence при одностороннем трафике, но CLI вызывает `maybe_failover` только при `loss_ratio>0.2 || udp_blocked` — поэтому silence-ветка из CLI недостижима (DEEP-007-связанное). `recv` не сбрасывается при смене окна, если нет send.

**`derive_hop_port` (L314-325).** BLAKE3(secret‖"kestrel-hop-v1"‖slot_be), диапазон нормализуется, `span=hi-lo+1 ≤ 65536` в u32, modulo. `unwrap_or`-ветки недостижимы (32-байтовый хэш). ✔

**`PortHopper` (L328-388) — DEEP-028.** Создаёт `count` сокетов на `port+i` (saturating_add → коллизия у 65535, B-021), 4 MiB буферы. `load/store` через `RwLock<Arc<UdpSocket>>`. `hop`/`maybe_hop` меняют `active`, но **все I/O-пути используют `load(0)`** (`send` L608, `recv_once` L742, `send_probes` L869) → смена active декоративна; реально работает только сокет 0. `refresh_slot` использует системные часы и диапазон; сервер время не проверяет (nft redirect всего диапазона), т.е. hop_secret — только обфускация. `socket_changed: Notify` — `notify_waiters` не хранит permit; ветка в `select!` (L750) недостижима, пока Mutex держится вызывающим, но потерянное пробуждение безвредно: цикл заново делает `load(0)`.

**`rebind_primary_socket` (L512-525).** Новый сокет на `ip:0` без `SOCK_BUF`, store(0), notify. Не обновляет active/hop_base.

#### 3.2.4. TCP-фрейминг

**`read_exact_checked` (L399-408).** Zero-panic: `read` в `&mut b[off..]`, EOF → Length. Аллокация `vec![0; n]` до чтения: n из u16-заголовка ≤65535 (DEEP-014, TRP-06).

**`spawn_tcp_reader` (L410-436).** 19-байтовый заголовок с 180-с таймаутом на каждое чтение; magic 0x4D/0x18; len u16; seq для обоих; канал 64. Неизвестный magic → break. Три способа сломать: (1) peer шлёт кадры раз в <180 с, держа задачу вечно; (2) `tx.send` блокируется при заполненном канале, но receiver жив; (3) при дропе receiver send вернёт Err → break. Утечки fd после leave_tcp_fallback до 180 с (задача держит read-half).

**`write_tcp_hdr` (L438-447).** `ct.len() as u16` без проверки (DEEP-020); две записи (`head`, `ct`) не атомарны для внешнего отменяющего кода (DEEP-037).

#### 3.2.5. `ClientTransport` — State Machine и функции

**Карта состояний (поля `tcp_write`, `udp_session`, `session`, `conn_id`, `udp_blocked`):**

| Состояние | tcp_write | udp_session | session | conn_id | udp_blocked |
|---|---|---|---|---|---|
| `UDP_ACTIVE` | None | None | `S_udp` | `cid_udp` | обычно false |
| `TCP_FALLBACK` | Some(W) | Some(`S_udp`) | `S_tcp` | `cid_tcp` | значение с момента ошибки |
| transient после Pong | None | None | `S_udp` | `cid_udp` | false |

Переходы:
- `UDP_ACTIVE → TCP_FALLBACK`: `maybe_failover` (L783). Вызывается из main tick при `loss>20% || udp_blocked` (kestrel.rs L223), внутри ещё проверка `degraded()` и `!on_tcp`. Все мутации `self` — в конце функции после всех await; при ошибке/отмене состояние не меняется (cancel-safe, CON-11 закрыт).
- `TCP_FALLBACK → UDP_ACTIVE`: валидный Pong в `process_payload` (L655-681): `session=udp_session`, `conn_id=udp_conn_id`, refresh slot, `udp_session=None`, `shutdown().await` TCP-writer, `tcp_*=None`, `udp_blocked=false`, `quality.reset()`.
- `TCP_FALLBACK → UDP_ACTIVE` (аварийно): `leave_tcp_fallback` (L534-545) при ошибке/таймауте TCP-записи, 30-с idle, `rx` disconnected.
- `TCP_FALLBACK → TCP_FALLBACK`: ошибка записи → leave, затем следующий tick может снова сделать failover.
- `UDP_ACTIVE → TCP_FALLBACK` неуспешный: Err без мутаций.

**Проверка вопроса «Pong в TCP_FALLBACK»:** Pong обрабатывается внутри `recv_once` до очереди отправки; очереди отправки нет (запись синхронна под Mutex). Pong использует сохранённую `udp_session`, а не текущую TCP-сессию, и атомарно (под локом) переключает поля. Дубликат Pong после переключения: `udp_session` уже None → игнорируется. Replay-окно старой сессии отвергает повтор. Очередь не ломается. ✔

**`new` (L484-501).** `PortHopper::new(bind,4)`, 4 буфера по 2048 (используется только первый), hdr_key из master, `hop_base=server_udp`.

**`send` (L582-652).** TCP-ветка: сессия под Mutex, AAD = seq(8), seal, кадр `conn_id, seq`; запись с 5-с таймаутом; ошибка/таймаут → `leave_tcp_fallback`. UDP-ветка: одна и та же `session`, AAD = 17-байтовый заголовок, затем вставка заголовка в headroom, маска, FEC-emit (FEC отправляется **до** 8-го data-пакета), пейсер, send. Три способа сломать: (1) send_to EPERM → udp_blocked=true навсегда (сбрасывается только leave/Pong) → retry-шторм (DEEP-015); (2) pacer sleep под transport-Mutex (DEEP-015); (3) FEC send error возвращает Err до отправки data-пакета, хотя seq уже потрачен (пакет данных не уйдёт вовсе) — потеря данных при ошибке UDP, приемлемо.

**`process_payload` (L654-709) — DEEP-005.** Probe-reply: AAD flags=0x20, conn_id, pong_seq, `open_raw` на udp_session; успех → переключение (см. выше); иначе Ok(None). Probe без reply → None. FEC: payload ≥16, 8×u16 lens, xor, on_fec; None → return. Data: on_data; Some → recovered, None → (seq,payload). Затем `open_raw` под Mutex, `quality.on_recv`, `plain.to_vec()`. Замечание: при FEC None (не восстановлено) код пытается AEAD-открыть сам FEC-payload как data с seq=base — гарантированная Aead-ошибка, лишняя работа. Три способа сломать: (1) trigger-loss (DEEP-005); (2) FEC lens с len=0 → Length; (3) повтор recovered seq → Replay (окно). Паник нет.

**`recv_once` (L712-770).** L713-717: 30-с idle deadline для TCP (DEEP-007). TCP-кадр: `open_raw(fr.seq, aad=seq)`, ошибка → Some(Err), успех → refresh tcp_since, quality, Data. Migration игнорируется. Disconnected → leave + TcpDisconnected. Затем UDP-цикл: `load(0)`, `select!` 50 мс recv / notify, unmask, process; Pong детектируется как `was_tcp && tcp_write.is_none()`. Cancel safety: `recv_from` и `notified` дропаются безопасно; буфер переиспользуется; пакет не теряется, т.к. recv_from либо завершился, либо нет. Три способа сломать: (1) garbage-флуд → бесконечный цикл CPU; (2) `buffers.first_mut()` всегда Some; (3) 50-мс timeout на каждом цикле даёт latency, но не потерю.

**`recv` (L772-781).** Цикл до Data; Pong/TcpDisconnected → пустой Vec (семантика «событие, не данные»). ✔

**`maybe_failover` (L783-844) — DEEP-008/015.** TCP connect → ClientHello → точное чтение TLS-record (5+len, len ≤ u16) → parse SH → client_finish → 11-байтовый ASSIGN → open(seq 0, aad=conn_id) → проверка body ≥20 → запись migration-кадра (24-байтовый plaintext: old_cid‖seq‖seq; последние 16 байт не используются) → `tcp_*` установка. **Выданный новый IP из assign-фрейма игнорируется** (body не используется), клиент продолжает со старым TUN IP; сервер вынужден принять migration, чтобы ACL сошёлся. Если migration отвергнута (stale/bound), TCP-данные клиента будут дропаться, пока он не вернётся на UDP. Пул IP: каждый failover резервирует новый IP на 180 с (DEEP-008). Три способа сломать: (1) медленный TCP-endpoint — 8-с таймаут вызывающего под Mutex; (2) ASSIGN с alen>... читается целиком (alloc по u16); (3) подмена ServerHello (без проверки confirm) → session, которую сервер не сможет продолжить.

**`set_hop_schedule`/`maybe_hop` (L846-854).** Пересчёт server_udp по слоту; hop активного сокета декоративен.

**`send_probes` (L857-898).** Только при udp_session Some; refresh slot; 3 probe: seq из старой сессии, AAD flags=0x20/conn_id/seq, seal, заголовок, маска, send с сокета 0. Ошибка send → Err (и udp_blocked). Три способа сломать: (1) rebind между probe'ами меняет source port (prober делает rebind до отправки, под тем же локом); (2) Pong приходит на сокет 0 — reader его читает; (3) отправка 3 probe потребляет 3 seq старой сессии (окно на сервере обновляется).

**`failback_done` (L901).** `tcp_write.is_none() && udp_session.is_none()`.

#### 3.2.6. `ServerTransport`

**`PeerState` (L909-915).** addr, session, hdr_key, fec, last_seen.

**`ServerTransport::new/register` (L925-939).** Один UDP-сокет, 4 MiB буферы; `register` вставляет peer (перезапись при коллизии cid — но cid проверяется при создании).

**`unmask_peer` (L943-952) — DEEP-014.** Перебирает **все** peer'ы и для каждого считает BLAKE3-mask: O(N) на каждый датаграмм, включая неаутентифицированный мусор. Ложное совпадение требует `conn_id == cid` (2^-64) и корректной маски. Три способа сломать: (1) CPU-флуд при N пирах; (2) рост N до сотен; (3) read-lock на время обхода блокирует register/remove. Фикс: индекс по unmasked conn_id или ограничение N.

**`session/contains/addr_of/touch/remove/inactive_since` (L953-1102).** Все через RwLock, без await под std-локом. `remove` чистит FEC. `inactive_since` O(N) на вызов (в UDP-цикле — на каждый датаграмм, kestreld L165).

**`handle_datagram` (L958-984).** unmask → peer write-lock → prune при >512 → FEC/data → drop lock → open_data/recovered. Три способа сломать: (1) FEC без AEAD заполняет состояние (DEEP-035); (2) replay → Err(Crypto(Replay)) (тест ожидает); (3) bogus FEC seq создаёт группы.

**`open_data` (L985-1005).** Clone session под read-lock, `open` под session-lock, затем write-lock: `peer.addr = from` после успешного AEAD (roaming) ✔; last_seen; plaintext. Три способа сломать: (1) on-path гонка первого валидного пакета с подменённым source (TRP-08, `[THEORETICAL]`); (2) replay не обновляет addr (окно проверено тестом); (3) утечка `full`/plain копии.

**`is_probe/check_probe` (L1008-1054).** `is_probe` unmask+flags. `check_probe`: unmask_peer → is_probe (повторный unmask) → session → open_raw с AAD flags=0x20 → rate-limit 4/30 с/conn_id → touch. Три способа сломать: (1) rate-limit обходится сменой conn_id (нужен ключ); (2) `probe_replies` растёт (DEEP-018); (3) double-unmask O(N) (DEEP-014).

**`build_probe_reply/reply_probe` (L1057-1085).** Seals empty plaintext с AAD flags=0x20, conn_id, pong_seq; заголовок flags=0x21; маска; send в `from`. Три способа сломать: (1) send_to ошибка игнорируется в kestreld (L138) → Pong потерян, клиент повторит через 5 с; (2) tx_seq расходуется даже при ошибке (безопасно); (3) rate-limit уже применён до вызова.

**`prepare_send/send/recv_from` (L1115-1150).** `prepare_send` клонирует socket и сессию под read-lock, затем seal под session-lock, маску вне лока, возвращает `(socket,datagram,addr)` — глобальный Mutex не держится через `send_to` ✔ (B-006). `recv_from` resize/truncate ✔. Три способа сломать: (1) `send_to` ошибка → Err; (2) session-lock poison → Lock; (3) addr устарел (roaming) до следующего пакета.

### 3.3. Concurrency & Async (Tokio)

**Инвентаризация локов:**

| Лок | Тип | Где | Держится через `.await`? |
|---|---|---|---|
| `ClientTransport` (в `Arc<tokio::sync::Mutex>`) | async Mutex | kestrel.rs:98,151,170,187,221,232 | **Да**: `send` (pacer sleep + send_to), `recv_once` (50 мс recv + shutdown), `maybe_failover` (TCP connect/read до 8 с), `send_probes` |
| `transport` сервера | async Mutex | kestreld.rs:99,123,128,137,141,144,165,196,214,233,235,278,306,326,330,360 | Да, но коротко: `handle_datagram`/`check_probe`/`prepare_send` синхронны; `session` клонирует Arc; `remove` синхронен; `inactive_since` синхронен |
| `Session` | std Mutex | crypto/transport | Нет (только синхронные AEAD) |
| `peers` | std RwLock | transport | Нет |
| `probe_replies` | std Mutex | transport | Нет |
| `clients` | std Mutex | stealth | Нет |
| `ReplayCache` | std Mutex | stealth | Нет |
| `Pacer` | std Mutex | transport | Нет (sleep снаружи) |
| `assigned` | std Mutex | kestreld | Нет |
| `tcp_writers` | std Mutex | kestreld | Нет (клон Arc) |
| writer (`OwnedWriteHalf`) | async Mutex | kestreld:207-212 | Да, но с 5-с таймаутом |
| `OsTun` reader/writer | async Mutex | tun | Да, но это сами I/O-половины (независимые) |

**Доказательство отсутствия вечного удержания:** ни один std-лок не держится через await (все guard'ы в синхронных блоках; проверено глазами по каждому `lock()`); async-локи либо короткие (сервер), либо ограничены таймаутами (5 с TCP-write, 8 с failover-вызов, 50 мс recv). Единственное «долгое» удержание — `maybe_failover` до 8 с (DEEP-015) и `recv_once`'s 50 мс (латентность, не deadlock). Взаимного deadlock'а не видно: порядок захвата никогда не циклится (transport → peers → session; assigned → allowed; writers клонируются и отпускаются до transport).

**`select!` инвентаризация и cancel safety:**
1. `kestrel.rs:183-235`: `ctrl_c` (cancel-safe), `terminated` (`Signal::recv` документирован cancel-safe, проверено по tokio 1.54.1), `rx.recv`/`net_rx.recv` (mpsc cancel-safe), `tick.tick` (cancel-safe). Ветки `Some(p) = rx.recv()` при закрытом канале отключаются — корректно. Потери пакета из TUN при отмене ветки нет: `rx.recv` не изымает сообщение, пока future не завершится.
2. `transport:745-751`: `timeout(50ms, recv_from)` vs `notified()`. `UdpSocket::recv_from` cancel-safe (tokio гарантирует: при отмене датаграмма не теряется). При отмене по notify буфер `b` не содержит валидных данных (recv_from не завершился). ✔
3. `kestreld.rs:260-263`: `listener.accept` cancel-safe; `terminated` cancel-safe. При проигрыше accept'а future accept дропается без потери соединения (соединение останется в backlog). ✔

**Notify / lost wakeup.** `socket_changed.notified()` создаётся в select и регистрируется при первом poll. `notify_waiters` (L523) не хранит permit: если rebind произойдёт между итерациями, уведомление потеряется. Но `recv_once` в начале каждой итерации делает `hopper.load(0)`, поэтому новый сокет будет виден и без уведомления. Кроме того, `rebind_primary_socket` вызывается под тем же async-Mutex, который держит `recv_once`, поэтому во время ожидания в select rebind невозможен. Итог: lost wakeup не эксплуатируется; механизм избыточен (DEEP-028).

**`RouteGuard`/`NftGuard` и `Drop` (DEEP-017).** `impl Drop` вызывается при: нормальном возврате из main (включая break по SIGINT/SIGTERM в select), панике с unwind. НЕ вызывается при: `process::exit` (`die()`), `panic=abort` (release-профиль), SIGKILL, SIGINT в kestreld (обрабатывается только SIGTERM), SIGTERM при неудачной регистрации signal-handler. Конкретный эксплойт-пример: `kestreld` создаёт `NftGuard::hop` (L100-103) до `TcpListener::bind` (L254); если bind упадёт (порт занят) → `die` → nft-таблица `kestrel_hop` остаётся навсегда и редиректит UDP 30000-40000 в мёртвый порт. Клиент: `apply_client` при ошибке → `die` → частичные маршруты остаются. Это не RCE, но устойчивая поломка сети/деплоя.

### 3.4. CLI & TUN (Memory & Leaks)

#### 3.4.1. `kestrel-tun`

**`PacketIo` trait (L29-32).** Синхронный интерфейс; MemoryIo для тестов, OsTun для реального TUN.

**`recv_into` (L35-43).** `resize(HEADROOM+2048)`, чтение, проверка `n > SLOT`, `copy_within(0..n, HEADROOM)`, truncate. Не настоящий zero-copy (один memmove), но без аллокации на пакет. Три способа сломать: (1) `n > SLOT` → Length (TUN MTU 1340, недостижимо); (2) переполнение `HEADROOM+SLOT` невозможно; (3) `recv_packet` может вернуть n больше, чем записал (MemoryIo ограничен buf.len()).

**`OsTun` (L47-135).** Раздельные reader/writer под собственными async-Mutex: блокирующийся reader не держит лок writer'а ✔. `create_with_addr`: tun crate + `ip` команды (`apply_v4` / v6 ветка). `run_ip` без shell-инъекций (args). Три способа сломать: (1) отсутствие `ip` в PATH → Io; (2) частичное применение при ошибке `run_ip` (устройство дропнется, маршруты могут остаться); (3) `tun::AsyncDevice::new`/`split` ошибки пробрасываются.

**`MemoryIo` (L137-162) — DEEP-030.** `try_recv` Empty/Disconnected → `Ok(0)`; вызывающие циклы трактуют 0 как continue → busy-loop (только тесты).

**`Trie` (L164-220).** Рекурсивная вставка/поиск по битам; `lookup` хранит best из `here` предков и доходит до листа. Property-тест (150 случайных префиксов, 20k запросов) против наивного LPM **прошёл** — логика верна, включая ties (поздняя вставка перезаписывает Leaf). Три способа сломать: (1) глубина ≤128, рекурсия не переполнит стек; (2) дубликат префикса перезаписывает; (3) `Branch` с `here` и Leaf обрабатываются.

**`AllowedIps` (L234-303) — DEEP-003.** `dynamic: RwLock<HashMap<IpAddr, Vec<u64>>>`; `add_host` вставляет cid в начало (последний добавленный — primary), `remove_host` убирает и удаляет ключ при пустоте; `longest_match` сначала dynamic exact, затем static trie; `allows_in` если dynamic содержит src → `owners.contains(cid)`, иначе static == cid. Проблема: после миграции IP имеет owners `[new_cid, old_cid]`, но `assigned` map по-прежнему `ip → old_cid`. При удалении `new_cid` reaper чистит только IP из `assigned` с owner==new_cid (т.е. свежий IP, а не мигрировавший) → `remove_host(adopted_ip, new_cid)` не вызывается, и `new_cid` навсегда остаётся owner'ом. `lookup_out` возвращает мёртвый cid → `prepare_send` → Length → исходящий трафик к этому IP дропается. `owners` также растёт на каждой миграции. `from_v4`/`from_v6` через `read_v4/read_v6` с get ✔.

**`extract_addrs` (L305-328).** ver=4 требует ≥20, ver=6 ≥40, иначе None; IHL/extension headers не нужны для фиксированных смещений src/dst. Zero-panic ✔. Не валидирует total length/IHL: для routing достаточно. Chaos-тест 5k мутаций проходит.

#### 3.4.2. `kestrel-cli` lib

**`cid_tag` (L17-20).** BLAKE3(conn_id)[..4] hex — логи не раскрывают cid ✔.

**`is_forbidden_dst`/`blocked_packet` (L23-41) — DEEP-002.** V4: 127/8, 169.254/16, 10/8 кроме 10.0.0.0/24, 172.16/12, 192.168/16. V6: только `::1`. `blocked_packet` извлекает dst по фиксированным смещениям (get) и не блокирует при ошибке парсинга (`unwrap_or(false)`) — короткий пакет проходит дальше, но `allows_in` уже отфильтровал по src; запись в TUN короткого мусора может быть ошибкой ядра, не паникой. Три способа сломать: (1) IPv6 ULA/link-local/mapped/metadata (DEEP-002); (2) IPv4 0/8, CGNAT, benchmark; (3) v6-пакет с ver=4? `first >> 4` определяет версию.

**`IpReservation` (L43-45).** Drop при `!committed`: удаляет IP из used и оба host entry. При committed чистит reaper. ✔ (CLT-06 закрыт в v1.1.2).

**`terminated` (L47-49).** None → pending навсегда; если регистрация сигнала не удалась, SIGTERM убьёт процесс без Drop (DEEP-017).

**Config (L56-148).** `ServerConfig/ClientConfig` derive Debug (секреты печатаемы, DEEP-036); `validate_server` проверяет listen, fallback-формат, seed (64 байта), PSK (32 ненулевых), tun_ip, allowed_ips; `validate_client`: server SocketAddr, EK ровно 1184, PSK, tun_ip, allowed_ips. Не валидируются `tun_ip6`, `fallback_addr` клиента, sni, udp_port_range (lo/hi), brutal_mbps. `load_*` читают файл без проверки прав.

**`genkey` (L152-162).** 64-байтовый seed, 32-байтовый PSK через getrandom (ошибки обработаны), EK base64url, URI `kestrel://ek:psk@host:port?sni=...#kestrel`. SNI не URL-кодируется: `@`, `#`, `?` в sni сломают URI (конфиг).

**`ConnectionUri` (L164-220).** `split_once('@')`, `split_once(':')`, `rsplit_once(':')` для host:port, `#name`, `?query`; валидация PSK и EK-длины; `sni` по умолчанию cloudflare.com; `mbps` парсится мягко (`.ok()`). IPv6-хост без скобок не поддержан. `into_client_config`: allowed 0/0 и ::/0, auto_route=true, assign=true, hop range 58300-58399. ✔

**`stealth_config` (L222-232).** `auto` → fallback_sni; иначе SocketAddr или host. ✔

**`build_allowed` (L234-238).** Все префиксы получают один cid (на сервере 0).

**ASSIGN-фрейм (L240-272).** `make_assign_frame`: 20 байт plaintext (v4‖v6), seal с AAD=conn_id, seq 0; 11-байтовый заголовок cleartext. `parse_assign_frame`: open(seq 0) → v4/v6 через get. Три способа сломать: (1) ct короче 20+16 → Length; (2) подмена conn_id в заголовке → AAD mismatch; (3) повтор assign seq 0 → Replay. ✔

**`read_exact_timeout`/`read_tls_record`/`read_assign_frame` (L274-322).** 5-с таймаут на всё чтение; record len ≤16384; assign len ≤256; exact reads (не перечитывают лишнее) ✔. `head.first() != 0x16` → ошибка.

**`RouteGuard` (L325-398) — DEEP-004/017/031.** `apply_client`: парсит **плоский** вывод `ip route show default`; требует "via" и "dev". Затем `add` для server/32 via gw dev dev, 0/1, 128/1 (с undo), IPv6 0/1, 8000/1 с игнорированием ошибок (`let _`). `add` пушит undo только после успеха. `apply_server`: сохраняет sysctl, ставит 1 (ошибки игнорируются), nft masquerade на default dev. `Drop`: обратные команды (ошибки игнорируются), sysctl restore, `nft delete table`. Гарантии Drop см. DEEP-017. Дополнительно: `undo_args` заменяет "replace" на "del" — корректная откатка. `apply_client` вызывается **после** `add_routes` (DEEP-004).

#### 3.4.3. Бинарники

**`kestrel` main (238 строк).** Handshake по TCP → assign → `drop(stream)` → UDP `ClientTransport` с той же сессией и cid (roaming без migration, сервер обновит addr после первого AEAD-пакета) → TUN → RouteGuard → junk → ридер/проубер/select-loop. Замечено: (1) `udp_blocked` sticky → retry каждые 250 мс (DEEP-015); (2) failover под transport-Mutex до 8 с (DEEP-015); (3) нет inbound-ACL (DEEP-009); (4) `add_routes` before RouteGuard (DEEP-004); (5) `--uri` PSK в argv (DEEP-010); (6) пакеты из `net_rx` пишутся в TUN без проверки src/dst (DEEP-009).

**`kestreld` main (367 строк).** UDP-loop (probe → reply, data → TUN с ACL), TUN→mpsc→outbound (TCP-writer приоритет, иначе UDP prepare_send), idle-reaper 30 с, TCP-accept loop с 256-permit и per-connection задачей (handshake → cid/IP → assign → reader-loop → migration/data). Замечено: (1) reaper TOCTOU (DEEP-006); (2) `started.elapsed() > PEER_TTL` убивает активный TCP (DEEP-007); (3) миграция без обновления `assigned` (DEEP-003/008); (4) `die()` после NftGuard (DEEP-017); (5) SIGTERM ловится, SIGINT нет; (6) `alloc_ip` может выдать tun_ip сервера (DEEP-032); (7) пул 253 IP с утечкой на failover (DEEP-008); (8) `let _ = io.send_packet` глотает ошибки TUN (см. §4); (9) `contains`/`addr_of`/`inactive_since` под локом на каждое событие.

#### 3.4.4. Скрипты

**`scripts/combat_test.sh` (322).** Чистит namespaces/процессы, генерирует ключи, поднимает veth/netns, decoy, сервер, активную пробу, netem 15% loss/10% reorder, UDP-блокаду, failback, SIGTERM-откат. Хорошо изолирован (`trap cleanup EXIT`, kill stale). Замечания: использует `tc netem reorder` без `gap`; `: > /tmp/cli.log` и общие `/tmp`-файлы могут конфликтовать между запусками; проверка `PORT_HOP_REDIRECT` зависит от `nft` в netns. К безопасности продукта прямого отношения не имеет.

**`scripts/install.sh` (165) — DEEP-011.** `VERSION=v1.1.0` жёстко зашит (L11), README ссылается на v1.1.0 (L62) при том, что дерево v1.1.2 содержит security-фиксы. Пользователь, следуя README, получает старую уязвимую сборку. Проверка SHA256 берётся с того же GitHub-источника (TOFU, задокументировано). Source-fallback может клонировать default branch (не пиннится). PSK/seed пишутся в /etc/kestrel с umask 077 ✔, но URI с PSK печатается в stdout.

---

## 4. Error Swallowing («Троянские кони»)

| Место | Что проглочено | Эксплуатация |
|---|---|---|
| `kestrel-stealth:276` `let _ = getrandom::fill(&mut random)` | 32 байта ClientHello random | При сбое RNG random = нули → отличимый фингерпринт; ключи не затронуты (DEEP-019) |
| `kestrel-transport:567,570` `let _ = getrandom::fill(...)` (junk) | джанк-пакеты могут быть нулевыми | Снижает обфускацию перед первым пакетом; ключи не затронуты |
| `kestrel-cli/lib:362-363` `let _ = self.add(ip -6 route ...)` | Ошибки установки IPv6-маршрутов | IPv6-трафик уйдёт мимо TUN, при этом на выходе откатится только то, что записалось; DEEP-031 |
| `kestrel-cli/lib:373` `let _ = Self::run(sysctl ...=1)` | Ошибка включения forwarding | Сервер не форвардит, но продолжает работать; тихая деградация |
| `kestrel-cli/lib:391,394,396` (`Drop`) | Ошибки отката маршрутов/sysctl/nft | Невосстановленное состояние сети после выхода; не эксплуатируется удалённо |
| `kestreld:138` `let _ = sock.send_to(&dg, from)` | Ошибка отправки Pong | Pong потерян; клиент повторит через 5 с |
| `kestreld:159,359` `let _ = io.send_packet(&plain)` | Ошибки записи в TUN | Пакеты молча дропаются (backpressure/удалённый TUN); клиент не узнает |
| `kestreld:276` `let _ = stream.set_nodelay(true)` | Ошибка setsockopt | Только латентность |
| `kestreld:49` `Drop NftGuard` | Ошибка удаления nft-таблицы | Остаточные правила; при SIGKILL/Drop-skip (DEEP-017) — навсегда |
| `stealth:632` `let _ = up.set_nodelay(true)` | Ошибка setsockopt | Латентность relay'я |
| `stealth:641` `let _ = timeout(connect_timeout, up.flush())` | Ошибка/таймаут flush | Данные могли не уйти в decoy до `copy_bidirectional`; следующая запись вернёт ошибку |
| `transport:591` `let _ = s.seal(...)?` (на самом деле `?`) | — | Ошибка не глотается (проверено) |
| `crypto:479,494` в тестах | Ошибки тестовых seal | Только тесты |

Класс «накопление скрытого состояния»: `Drop`-ошибки RouteGuard/NftGuard и `process::exit` (DEEP-017) — единственный путь, где тишина приводит к устойчивому состоянию (оставшиеся nft/маршруты). Остальные — деградация качества, не security bypass.

---

## 5. Performance & Allocations

**Hot path (на каждый UDP data-пакет, клиент):**
- `alloc()`: `BytesMut` (1 аллокация + zero-fill 64+len);
- `data_aad()`: `Vec` 17 байт (B-011);
- `header_mask()`: BLAKE3-хэш (без аллокации, но CPU);
- FEC encoder: `payload.to_vec()` на каждый пакет + `xor vec![0;2048]` при эмите;
- `recv`: копия каждого датаграмма в `Vec` ещё до unmask — включая неаутентифицированный мусор;
- `process_payload`: `payload.to_vec()` → `BytesMut::from(&ct)` → `open0`: `ct.to_vec()` + `vec![0; split]` → `plain.to_vec()` ≈ 5 копий;
- `quality.on_recv`.

**Сервер:** `handle_datagram` unmask O(N) (дважды при check_probe + handle), `FecDecoder::touch` O(512) `retain`, `open_data` копия в `BytesMut` + `plain.to_vec`, `inactive_since` O(N) на каждый датаграмм в UDP-цикле (L165), `unmask_peer` O(N).

**Предложения (без изменения семантики):**
1. `recv_once`: использовать `&b[..n]` вместо `to_vec()` (одна копия меньше; borrow заканчивается до следующего recv).
2. `data_aad`: возвращать `[u8;17]` (стек) вместо `Vec` (−1 аллокация/пакет, +0 строк при замене типа).
3. `open0`: разбить буфер на tag через `split_off`, дешифровать in place (убирает 2 аллокации/копии).
4. `process_payload`: открывать `BytesMut` напрямую из `payload`, не делать `to_vec()`+`from`.
5. FEC: не хранить `data`-копии пакетов, которые уже доставлены; хранить только метаданные группы и xor (или `Bytes` с refcount).
6. `FecDecoder::touch`: заменить `VecDeque::retain` на `HashMap` с эпохами/O(1) LRU.
7. `unmask_peer`: индекс `BLAKE3`/conn_id невозможен без ключа; вместо этого кэшировать результат unmask по (raw hash) или ограничить число пиров; как минимум не делать двойной unmask в `check_probe`.
8. `PortHopper`: либо реально использовать 4 сокета (round-robin в `load` для send), либо не создавать их (память ядра 4×4 MiB на клиента).
9. `ClientTransport.buffers`: 4 буфера → 1.
10. `ServerTransport::recv_from`: `buf.resize(BUF_SIZE)` на каждый вызов — использовать `BytesMut::with_capacity` один раз.

---

## 6. LoC Budget Impact

Текущее: **4970 physical / 4509 code** (tokei), лимит 5000 physical → запас **30 строк**, по code — 491.

| Фикс | Строк (+/−) |
|---|---|
| DEEP-001: `bits[w] = bits[0] << b` + regression-тест | +13 / −1 |
| DEEP-005: убрать `try_recover` из `on_data` + тест | +11 / −1 |
| DEEP-002: IPv6/v4 диапазоны в `is_forbidden_dst` | +4 / −0 |
| DEEP-003: обновлять `assigned` при миграции и снимать host при удалении | +6 / −2 |
| DEEP-004: переставить `add_routes` после RouteGuard | +0 / −0 (перестановка 2 строк) |
| DEEP-006: compare-and-remove в reaper | +3 / −2 |
| DEEP-007: убрать абсолютный `started`-дедлайн; оставить idle | +0 / −1 |
| DEEP-013: включить полный hello в тег | +3 / −1 |
| DEEP-012: исключить `::/96` и `64:ff9b::/96` | +2 / −0 |
| DEEP-019: `?` на getrandom | +1 / −1 |
| DEEP-028: убрать Notify-ветку и лишние буферы | +1 / −6 |
| Итого минимальный security-набор (001,002,003,005,006,012,019) | **+39 / −7 → net +32** |

**Вывод:** даже минимальный набор с двумя регрессионными тестами (+32) **не влезает** в оставшиеся 30 физических строк без «финансирования». Реалистичный план: (a) убрать избыточный Notify/буферы (−6), (b) сжать дублирующие проверки в `open0` (−3), (c) оставить 1 тест вместо 2 (−11) → net **+12**, влезает (4970+12=4982). Полный набор фиксов без тестов: +18 → 4988, влезает; тесты на остальные фиксы придётся либо не добавлять, либо поднять лимит на v1.2. `AUDIT.md` не учитывается tokei (не Rust).

---

## 7. Unresolved / Theoretical Risks

1. **DEEP-004 [THEORETICAL]** — требует root/netns, чтобы воспроизвести реальный порядок default-маршрутов и метрики; логика подтверждена чтением, но точное поведение `ip route replace` зависит от метрики существующего default.
2. **DEEP-012 [THEORETICAL]** — NAT64/`::/96` SSRF требует, чтобы сеть сервера действительно имела NAT64-маршрут; на обычном dual-stack хосте вектор не сработает.
3. **DEEP-008 residual hijack [THEORETICAL]** — требует общего CGNAT-IP (или on-path) и знания чужого conn_id; conn_id передаётся в cleartext ASSIGN/TCP-заголовков, поэтому on-path его знает, но IP-привязка блокирует чужие адреса.
4. **DEEP-014 O(N) unmask** — это архитектурный компромисс дизайна «conn_id неизвестен до маски»; полноценный фикс требует индекса или отдельного предзаголовка (v1.2 wire change).
5. **DEEP-016** — 300-с stealth-deadline и 64 relay-слота: защита от probing ценой сопротивляемости slowloris; архитектурный компромисс.
6. **ServerHello/пост-handshake форма (DEEP-034/035)** — осознанно задокументированы в SPEC §4/§6/§12 as custom; DPI может отличить. Это вопрос модели угроз, не баг.
7. **X25519 низкого порядка (DEEP-025)** — не эксплуатируется благодаря ML-KEM-секрету; полноценный фикс (`was_contributory`) добавил бы +2 строки.
8. **`panic=abort` в release** делает любые Drop-гарантии маршрутов/nft невозможными при панике; это ограничение платформы, а не кода.
9. **Пул из 253 IP (DEEP-008)** — при большом числе клиентов/частых failover исчерпывается; расширение требует /16 или пересмотра схемы адресации (v1.2).
10. **FEC без аутентификации (DEEP-035)** и **односторонний FEC** (только клиент) — дизайн v1.1; AEAD всё равно проверяет восстановленный пакет.
11. **ReplayCache eviction** под нагрузкой 16k authentic handshake/90 с возможна только с PSK; влияние ограничено (replay не даёт ключей).
12. **`probe_replies` (DEEP-018)** растёт по conn_id; глобального лимита нет.
