# Historical audit — Kestrel v3.0.2 (2026-12-11)

> **Архивный отчёт.** Версии, метрики, пути и статусы ниже относятся к
> проверенному снимку и сохранены как история. Актуальные результаты v3.1.0:
> [AUDIT.md](../../AUDIT.md). Текущие ограничения:
> [TECH_DEBT.md](../TECH_DEBT.md).

> **Объект:** `BenjaminAnde/kestrel`, коммит `c03dc65d7beda47a49a86e497b304abfb9ba94a4`
> **Версия:** `3.0.2` (`Cargo.toml:8`), wire-метки в коде/документации смешаны v2/v3
> **Дата аудита:** 2026-12-11
> **Метод:** 100% инвентаризация `git ls-files` (54 файла), построчное чтение всех `.rs`,
> `Cargo.toml`/`Cargo.lock`, `fuzz/`, `scripts/`, `deploy/`, `.github/`, сквозной трассинг
> состояния между крейтами, динамические PoC-тесты (временно добавлены и откачены через
> `git checkout -- .`), инструментальный прогон `cargo test/clippy/audit/deny/fmt`,
> `./scripts/check_loc.sh`.
> **Исходный код проекта не изменён.** Изменён только этот отчёт.

---

## 1. Паспорт и Executive Summary

### 1.1 Инструментальный паспорт

| Проверка | Результат |
|---|---|
| `git rev-parse HEAD` | `c03dc65d7beda47a49a86e497b304abfb9ba94a4` (рабочее дерево чистое) |
| `cargo test --workspace --locked` | **76 тестов, 0 failures** (cli 10+5, crypto 15, stealth 13, transport 25+3, tun 5) |
| `cargo clippy --workspace --all-targets --locked -- -D warnings` | **чисто** |
| `cargo clippy ... -W clippy::pedantic -W clippy::nursery` | ~500 предупреждений, преимущественно стилистика; значимые — 14 × `usize→u16`, 8 × `u64→usize`, 5 × unchecked `Duration` (все 5 — только в тестах) |
| `cargo fmt --all -- --check` | **чисто** |
| `cargo audit` | **0 уязвимостей** в 151 зависимости |
| `cargo deny check` | advisories/bans/licenses/sources — **ok** (2 неиспользуемых license-разрешения) |
| `./scripts/check_loc.sh` | Production **4998 / 5000** (headroom 2), Tests **1972 / 2000** (headroom 28) |

### 1.2 LoC-профиль (физические строки `git ls-files | wc -l`)

| Файл | Строк | Примечание |
|---|---:|---|
| `crates/kestrel-transport/src/lib.rs` | 2912 | largest attack surface; 845 строк тестов внутри |
| `crates/kestrel-stealth/src/lib.rs` | 1272 | handshake, replay filter, fallback |
| `crates/kestrel-cli/src/lib.rs` | 1018 | config, URI, RouteGuard, tests |
| `crates/kestrel-crypto/src/lib.rs` | 846 | crypto core, 253 строки тестов |
| `crates/kestrel-cli/src/bin/kestreld.rs` | 542 | сервер |
| `crates/kestrel-cli/src/bin/kestrel.rs` | 411 | клиент |
| `crates/kestrel-tun/src/lib.rs` | 496 | TUN + AllowedIps |
| `Cargo.lock` | 1390 | 151 зависимость |
| `Cargo.toml`, `fuzz/Cargo.toml`, crate-манифесты | 159 | workspace v3.0.2, edition 2024, rust 1.100 |
| `scripts/` (8 файлов) | 1186 | install/combat/bench/audit package |
| `.github/` (9 файлов) | 427 | SHA-pinned actions, cosign, SBOM, fuzz 60 s/target |
| `docs/`, `*.md`, deploy, примеры, лицензия | 1443 | SPEC/THREAT_MODEL/TECH_DEBT/CHANGELOG и т.д. |
| `fuzz/fuzz_targets/` (7) | 50 | все «однострочные» таргеты |
| **Итого** | **12451** | production budget почти исчерпан |

### 1.3 Матрица находок

| Компонент | CRITICAL | HIGH | MEDIUM | LOW | INFO |
|---|---:|---:|---:|---:|---:|
| `kestrel-crypto` | 0 | 0 | 0 | 0 | 1 |
| `kestrel-stealth` | 1 | 0 | 1 | 0 | 1 |
| `kestrel-transport` | 1 | 2 | 2 | 1 | 0 |
| `kestrel-tun` | 0 | 0 | 0 | 1 | 0 |
| `kestrel-cli` (клиент) | 1 | 1 | 1 | 0 | 0 |
| `kestrel-cli` (сервер) | 0 | 0 | 1 | 0 | 0 |
| `scripts/` + CI/CD | 0 | 1 | 0 | 0 | 0 |
| **ИТОГО** | **3** | **4** | **5** | **3** | **2** |

### 1.4 Вердикт

**NOT PRODUCTION READY.**

Криптографическое ядро и pre-auth stealth-слой в целом спроектированы грамотно
(полный transcript binding, константное время, zeroizing, направленные ключи,
ограничение ресурсов до дексуляции), но **сквозные состояния сломаны в трёх местах**:

1. `0x4D`-миграция всегда отвергается сервером из-за несовпадения AAD (PoC-1);
2. после реконнекта клиент продолжает фильтровать даунлинк по устаревшему `conn_id` (PoC-6);
3. глобальный Bloom-фильтр повторных хендшейков насыщается легитимным PSK (PoC-4: 970/1000 FP).

Кроме того, восстановление аплинк-FEC не работает из-за преждевременного `confirm()`
(PoC-2), а `rekey` по TCP отправляет кадр в не том формате и закрывает соединение (PoC-5/5b).
Все перечисленные дефекты **не покрыты текущими тестами** — 76 зелёных тестов создают
ложное ощущение готовности. До устранения P0-пунктов релиз пригоден только для лабораторных стендов.

---

## 2. Карта связей и модель угроз

### 2.1 Data Plane (сквозной поток)

```text
OsTun::recv_packet (tokio::Mutex<DeviceReader>)
  → buf[HEADROOM..] (recv_into / прямой read в kestrel.rs:228-244)
  → AllowedIps::route_out → extract_addrs(p) → longest_match(dst)      [tun/lib.rs:359]
  → ClientTransport::send                                              [transport:1134]
      → maybe_rekey_send (0x52, 3×)                                    [transport:1043]
      → Session::seal(aad = data_aad(flags=0,cid,seq))                 [crypto:290]
      → write_header(clear) → header_mask(H(ct[0..16])) → XOR          [transport:1180-1189]
      → FecEncoder::push(seq, ct+tag) → seal_fec_dg(AEAD+FEC)           [transport:1191]
      → pacer.wait → send_udp_rebind → prepend_hint(BLAKE3(hdr)[0..8])  [transport:1201]
  ==== UDP (45 s port hop, nft redirect) ====
  → ServerTransport::recv_from → unmask_peer(hint → hdr_key)           [transport:1633]
  → unmask_header → UdpHeader{flags,cid,seq}
  → open_fec(FEC RX key) / FecDecoder::on_fec / on_data                 [transport:1718-1744]
  → Session::open(seq, data_aad, buf)  [check → AEAD → commit]          [crypto:300]
  → AllowedIps::allows_in(src, cid) + blocked_packet(dst)               [kestreld:221-226]
  → OsTun::send_packet → IP сеть
```

**Обратный путь (даунлинк):** `ServerTransport::prepare_send_with_fec` → `Session::seal`
→ `header_mask` → `prepend_hint` → `socket.send_to` → `ClientTransport::recv_once`
→ `unmask_header` → `process_payload` → `Session::open_raw` → `FecDecoder::confirm`
→ `RecvEvent::Data` → **`allowed.allows_in(&p, cid)`** (`kestrel.rs:372`) → TUN.

### 2.2 Control & State (сквозной поток)

```text
StealthServer::handle_inner ( read_timeout=5s, jitter 40–80мс )
  → inspect_first_bytes_for_server (PSK-keyed sid, ±60s)
  → allow_handshake (16/10s/IP) + cache.seen                   [stealth:853-860]
  → server_offer → build_server_hello(0x4B46 confirm)
  → server_accept(ek_id, X25519, ML-KEM, transcript)
  → cache.insert_if_new                                        [stealth:874]
  → client: verify_confirm → client_finish                     [kestrel.rs:68-74]
  → 0x1A assign (AEAD aad=cid) → validate 10.0.0.X / ULA       [cli/lib.rs:430]
  → ServerTransport::register(cid, addr, session) + key_index  [transport:1601]

rekey: needs_rekey(tx_seq ≥ 2^20)
  → make_rekey_frame(seed, aad=cid||seq) → 0x52 (UDP: masked)   [crypto:375]
  → OldEpoch::capture (2 s) → Session::rekey(tx_seq=0, rx reset)
  → KeyMaterial::new(master) → hdr_key/hdr_hint/FEC keys
  → peer.hdr_key/hint развёрнуты, key_index ОБНОВЛЁН (только в handle_datagram!)

failover 0x4D: QualityMonitor::degraded → TCP connect
  → новый handshake → 0x1A new_cid → migrate_aad(old,new,seq)
  → 0x4D frame → kestreld: claimed_old ← КУСОК ШИФРОТЕКСТА  ← разрыв (CRIT-01)
  → AllowedIps::add_host(ip,new_cid), writers_tcp[new_cid]

reconnect (SIGUSR1 / TcpDisconnected / 3× Aead|Replay / loss>90% 30s):
  → establish() → новый cid/сессия → *transport.lock()=t
  → device.reconfigure_v4/v6
  → НО `cid`/`allowed` в main() остаются старыми             ← разрыв (CRIT-02)

teardown: SIGINT/SIGTERM → break → Drop RouteGuard/NftGuard
          panic → install_panic_hook → run_panic_undo
          die() → run_panic_undo + process::exit
          SIGKILL/OOM → ExecStopPost → kestrel --cleanup-tun / kestreld --cleanup
```

### 2.3 Границы доверия

| Граница | Механизм | Остаточный риск |
|---|---|---|
| Сеть → TCP listener | курсоры `Cur`, 16 КБ лимит, verdict `Authentic|Fallback` | timing-различия (документировано) |
| Сеть → UDP | `key_hint` → `unmask_header` → AEAD до изменения `peer.addr` | 8-байтный hint открытым текстом; CPU на BLAKE3 |
| PSK → handshake | `BLAKE3-keyed(secret, ts‖nonce‖key_share)`, ct_eq | PSK серверный, не пери-client (CRIT-03) |
| `0x1A` → конфиг клиента | валидация `10.0.0.2..254` и ULA-префикса | нет привязки к ожидаемому cid (нет запроса) |
| `AllowedIps` → TUN | LPM trie + dynamic host ownership | stale owner после reconnect (CRIT-02) |
| Релиз → инсталлер | cosign/SHA256/SBOM/provenance | README/install.sh тянутся с тега v3.0.0 (HIGH-07) |

### 2.4 Матрица нарушителей

| Нарушитель | Возможности | Что удержано | Что ломается в этом HEAD |
|---|---|---|---|
| **A1** пассивный наблюдатель | чтение пакетов | маска заголовка, hop-порты, junk, AEAD | длина кадра >1380 не падится (LOW-15) |
| **A2** активный пробер | инъекция/replay TCP/UDP | PSK-tag, Bloom, decoy, 64 семафора | насыщение Bloom при известном PSK (CRIT-03) |
| **A3** злонамеренный/скомпрометированный клиент | валидный PSK + EK, полный контроль над своими кадрами | направленные ключи, replay window | DoS хендшейков (CRIT-03), рост `key_index` недоступен напрямую |
| **A4** on-path с UDP-блокировкой | дроп/задержка | TCP failover, probes/Pong | 0x4D отвергается, reconnect → чёрный даунлинк (CRIT-01/02) |
| **A5** локальный пользователь | чтение конфигов, сигналы | `0600`, `forbid(unsafe_code)`, hashed log | `Debug` конфигов печатает seed/PSK (HIGH-06) |
| **A6** supply-chain | подмена артефакта | keyless cosign + SHA | устаревший тег v3.0.0 в one-liner (HIGH-07) |

---

## 3. Реестр уязвимостей и багов

### [CRIT-01] Миграция `0x4D` всегда отклоняется: AAD строится из шифротекста

- **Сторона / Файл:строки:** сервер `crates/kestrel-cli/src/bin/kestreld.rs:461-471`; клиент `crates/kestrel-transport/src/lib.rs:1466-1485`; контракт `SPEC.md` §6.
- **Связь (откуда → куда):** `ClientTransport::maybe_failover` → `migrate_aad(old_cid,new_cid,seq)` → `Session::seal` → `write_migration_frame` → `spawn_tcp_reader` → `kestreld` task → `Session::open_raw`.
- **Суть и сценарий эксплуатации (результат PoC-проверки):** клиент кладёт `old_cid` в **plaintext** полезной нагрузки и включает его в AAD. Сервер до дешифрования берёт первые 8 байт **шифротекста** (`mct`) как `claimed_old` и строит AAD с ними. Поскольку `mct[0..8] ≠ old_cid` (случайные байты AEAD), `open_raw` всегда возвращает `Aead`, сервер делает `break`, закрывает TCP-задачу и удаляет writer. Результат — failover UDP→TCP никогда не завершается успешно. **PoC-1** (временный интеграционный тест): при `old_cid=0x1111222233334444` серверный AAD дал `claimed_old=0x6691bdeca90de4fa` и отказ; с корректным `old_cid` тот же кадр открылся и вернул plaintext `old_cid`. **PoC-5b** подтвердил, что после этого `TcpMsg`-канал закрывается.
- **Проблемный код:**
```rust
// kestreld.rs:463-470
let claimed_old = mct.get(..8).and_then(|v| v.try_into().ok()).map(u64::from_be_bytes).unwrap_or(0);
let maad = migrate_aad(claimed_old, mcid, mseq);
let ok = match shared.lock() { Ok(mut s) => s.open_raw(mseq, &maad, &mut mbuf).is_ok(), Err(_) => false };
if !ok { break; }
let old_cid = mbuf.get(..8).and_then(|v| v.try_into().ok()).map(u64::from_be_bytes); // ← настоящий old_cid здесь
```
- **Готовый патч:** убрать циклическую зависимость — AAD не может зависеть от данных внутри шифротекста. Привести код к `SPEC.md §6`:
```rust
// crypto: AAD миграции = new_conn_id || seq (без old_cid)
pub fn migrate_aad(conn_id: u64, seq: u64) -> Vec<u8> {
    let mut out = conn_id.to_be_bytes().to_vec();
    out.extend_from_slice(&seq.to_be_bytes());
    out
}
// клиент: let aad = migrate_aad(new_cid, migrate_seq);
// сервер: let maad = migrate_aad(mcid, mseq); if ok { let old_cid = /* из mbuf */; ... }
```
  Альтернатива без смены wire-формата: перебирать кандидатов `old_cid` из `assigned` под `Aead` — хуже (утечка по времени, O(peers)). Обязательны регресс-тесты с **разными** `old_cid`/`new_cid` (нынешние тесты используют `cid == cid`, поэтому баг не ловился).

### [CRIT-02] Устаревший `conn_id` в клиенте после reconnect/failover → даунлинк дропается навсегда

- **Сторона / Файл:строки:** `crates/kestrel-cli/src/bin/kestrel.rs:88-114` (`reconnect`), `:324-328` (`cid`, `allowed`), `:338`, `:368-373`; `crates/kestrel-transport/src/lib.rs:1494`.
- **Связь (откуда → куда):** `reconnect()`/`maybe_failover()` меняет `transport.conn_id` → `RecvEvent::Data` → `allowed.allows_in(&p, cid)` (старый cid) → `drop spoofed downlink packet` → TUN молчит. Kill-switch при этом активен: пользовательский трафик уходит в мёртвый туннель.
- **Суть и сценарий эксплуатации (результат PoC-проверки):** `cid` и `AllowedIps` создаются один раз до `loop`; `reconnect` подменяет `Arc<Mutex<ClientTransport>>`, но не обновляет локальные переменные. Сервер при каждом хендшейке генерирует новый случайный cid (`kestreld.rs:398`). После любого reconnect (в том числе спровоцированного CRIT-01) все легитимные даунлинк-пакеты с source `10.0.0.X` не проходят `allows_in(p, old_cid)`. **PoC-6:** `build_allowed(["10.0.0.0/24"], old)` даёт `allows_in=true` для `old_cid` и `false` для `new_cid`.
- **Проблемный код:**
```rust
let cid = transport.lock().await.conn_id;                 // kestrel.rs:324 — один раз
let allowed = build_allowed(&["10.0.0.0/24".into(), "fd00:6b65:7374::/64".into()], cid)?;
...
Ok(RecvEvent::TcpDisconnected) => reconnect(&transport, ...).await, // cid не обновлён
Ok(RecvEvent::Data(p)) => {
    if !allowed.allows_in(&p, cid) || blocked_packet(&p) { eprintln!("drop spoofed downlink packet"); }
```
- **Готовый патч:** сделать пару `(cid, AllowedIps)` пересоздаваемой и синхронизировать в цикле; минимально — пересчитывать `cid`/`allowed` после каждого места, меняющего транспорт:
```rust
let mut cid = transport.lock().await.conn_id;
let mut allowed = build_allowed(&["10.0.0.0/24".into(), "fd00:6b65:7374::/64".into()], cid)?;
let mut resync = |t: &ClientTransport, cid: &mut u64, allowed: &mut AllowedIps| {
    if t.conn_id != *cid {
        *cid = t.conn_id;
        *allowed = build_allowed(&["10.0.0.0/24".into(), "fd00:6b65:7374::/64".into()], *cid)
            .expect("static prefixes");
    }
};
```
  Вызывать `resync` сразу после `reconnect()` и после `maybe_failover()`/failback; либо просто пересчитывать `cid` в начале каждой итерации `loop` под коротким `transport.lock()`. Добавить интеграционный тест «reconnect → downlink ACCEPTED».

### [CRIT-03] PSK на весь сервер + глобальный Bloom → DoS аутентификации любым легитимным клиентом

- **Сторона / Файл:строки:** `crates/kestrel-stealth/src/lib.rs:26-32` (`BLOOM_WORDS=16384`, 4 хеша, 45/90 s), `:462-543` (`ReplayFilter`), `:775-792` (`allow_handshake`, 16/10 s на IP), `:853-876`.
- **Связь (откуда → куда):** `build_client_hello` (PSK из общего `kestrel://` URI) → `inspect_first_bytes_for_server` → `session_id_hash` → `cache.insert_if_new` → при FP `Verdict::Fallback` → legit-клиент получает decoy вместо `0x1A` → `establish()` падает по `bad assign frame` → reconnect/backoff.
- **Суть и сценарий эксплуатации (результат PoC-проверки):** replay-защита — **одна на всех клиентов сервера**, а PSK — общий для всех выданных URI. Любой клиент (или обладатель URI) может за 45-секундную генерацию исчерпать фильтр валидными хендшейками: 16/10 s на IP легко масштабируется набором IP. **PoC-4:** после 20 000 вставок `insert_if_new` доля ложных срабатываний на свежие хеши составила **970/1000 (97%)**; уже при ~7200 вставок FP ≈ 47%. Ограничение по IP не помогает при распределённом ботнете. Результат: все новые подключения уходят на decoy, сервис недоступен, при этом дешёвая проверка `cache.seen()` не требует даже KEM.
- **Проблемный код:**
```rust
// stealth/lib.rs:537-541
if self.seen_in(cur, &pos) || self.seen_in(prev, &pos) { return false; }
self.insert_in(cur, &pos);
true
// kestreld.rs:398 и cli/lib.rs:287 — PSK один на сервер, выдаётся всем клиентам
```
- **Готовый патч:** (1) делать replay-защиту **пери-клиентской**:include в `session_id_hash` Хэш эфемерного `x_pk`/nonce клиента и хранить по ключу (например, `blake3(psk‖x_pk)`), чтобы один клиент не мог отравить чужие слоты; (2) добавить глобальный бюджет вставок за генерацию (например, 2048) с fail-closed + метрикой и отказом в `allow_handshake`; (3) добавить PoW/капчу на authentic-ветку или персональные PSK на клиент; (4) минимум — мониторить `insert_if_new` и height FP и ротировать PSK. Это меняет wire-совместимость — требуется новая версия протокола.

### [HIGH-04] Восстановление аплинк-FEC убивается преждевременным `confirm(base)`

- **Сторона / Файл:строки:** `crates/kestrel-transport/src/lib.rs:1745-1757` (`peer.fec.confirm(hdr.seq)` для **любого** успешного датаграма), `:429-448` (`on_data` проверяет `completed`), `:511-514` (`confirm`).
- **Связь (откуда → куда):** клиент `FecEncoder::push` → UDP FEC → `ServerTransport::handle_datagram` → `peer.fec.on_data(seq=base,…)` → `open_data` OK → `peer.fec.confirm(base)` → последующие `on_data(base+1..7)` и `on_fec(base)` возвращают `None`.
- **Суть и сценарий эксплуатации (результат PoC-проверки):** на 첫 же пакете группы (`seq % 8 == 0`) сервер помечает группу завершённой, поэтому `on_data` перестаёт сохранять остальные 7 пакетов, а `on_fec` отказывается восстанавливать потерянный. FEC в направлении client→server **никогда не восстанавливает потери** (в даунлинке клиент делает `confirm` только при `recovered`, `:1303-1305` — там логика верная). **PoC-2:** с `confirm(0)` `on_fec` вернул `None`; без `confirm` контрольная группа успешно восстановила пакет.
- **Проблемный код:**
```rust
// transport/lib.rs:1749-1757
if out.as_ref().is_ok_and(|v| v.is_some())
    && let Ok(mut peers) = self.peers.write()
    && let Some(peer) = peers.get_mut(&hdr.conn_id)
{
    peer.fec.confirm(hdr.seq);   // ← seq обычного пакета, а не base FEC-группы
```
- **Готовый патч:** подтверждать группу только после реально удачной FEC-рековери:
```rust
let recovered_group = hdr.flags & FLAG_FEC != 0 && out.as_ref().is_ok_and(|v| v.is_some());
if out.as_ref().is_ok_and(|v| v.is_some()) {
    if let Ok(mut peers) = self.peers.write()
        && let Some(peer) = peers.get_mut(&hdr.conn_id) {
        if recovered_group { peer.fec.confirm(hdr.seq); }   // hdr.seq == base
        if !use_old { peer.old_epoch = None; }
    }
}
```
  Добавить интеграционный тест «8 пакетов, 1 потерян, FEC восстанавливает на сервере» (аналог `fec_recovers_one_lost_packet`, но через `ServerTransport::handle_datagram`).

### [HIGH-05] `rekey` по TCP пишет сырой `0x52`, ломается `-reader

- **Сторона / Файл:строки:** `crates/kestrel-transport/src/lib.rs:1051-1068` (TCP-ветка `maybe_rekey_send`), `:768-819` (`spawn_tcp_reader`), `:787-790` (`unwrap_app_data`), `:647-658` (`wrap_app_data`).
- **Связь (откуда → куда):** `Session::needs_rekey` → `make_rekey_frame` → `write.write_all(&wire)` (сырые байты) → `spawn_tcp_reader` читает 5 байт как TLS-запись → `unwrap_app_data` → `None` → `break` → `TcpDisconnected` → reconnect.
- **Суть и сценарий эксплуатации (результат PoC-проверки):** TCP-ветка отправляет `0x52 | cid | len | seq | ct` без обёртки `wrap_app_data()` (в отличие от `write_tcp_frame`). Reader ожидает запись `0x17 03 03 len…` и обрывается. После 2^20 пакетов в TCP-фолбэке соединение гарантированно умирает. **PoC-5:** `make_rekey_frame` → `wire[0]==0x52`, `unwrap_app_data(&wire)==None`; **PoC-5b:** реальный `spawn_tcp_reader` закрыл channel в течение 500 мс после подачи кадра. Отдельно: сервер не имеет обработчика rekey в TCP (`spawn_tcp_reader` различает только `0x18`/`0x4D`).
- **Проблемный код:**
```rust
if on_tcp {
    let write = self.tcp_write.as_mut().ok_or(TransportError::Length)?;
    write.write_all(&wire).await...         // нет wrap_app_data()
}
```
- **Готовый патч:** минимальный безопасный вариант — **не rekey в TCP**: при `needs_rekey() && on_tcp` сразу инициировать reconnect до порога (например, при `tx_seq >= REKEY_THRESHOLD/2`), тем самым обойдя незавершённый серверный handler. Полный вариант: обернуть `wire` в `wrap_app_data`, добавить `TcpMsg::Rekey(cid, seq, ct)`, распознать `0x52` в `spawn_tcp_reader`, и в `kestreld` обработать его через `parse_rekey_frame` + `OldEpoch::capture` + обновление `hdr_key/hint/FEC/key_index`. Полный вариант стоит ~60–80 prod-LoC, а бюджет — **2 строки** (см. §7).

### [HIGH-06] `Debug` конфигов печатает ML-KEM seed и stealth PSK

- **Сторона / Файл:строки:** `crates/kestrel-cli/src/lib.rs:113-133` (`ServerConfig`), `:155-174` (`ClientConfig`), `crates/kestrel-stealth/src/lib.rs:54-69` (`StealthConfig`, поле `stealth_psk: [u8;32]`). CHANGELOG 3.0.1 заявляет «masked config debug» как исправленное.
- **Связь (откуда → куда):** `ServerConfig`/`ClientConfig` → `#[derive(Debug)]` → любой `eprintln!("{cfg:?}")` / паника с отладочной печатью / дамп состояния → утечка `server_seed_hex`, `stealth_psk`.
- **Суть и сценарий эксплуатации (результат PoC-проверки):** **PoC-3** подтвердил: `format!("{cfg:?}")` содержит подстроки `DEADBEEF` (PSK) и `AAAAAAAA` (KEM seed) в открытом виде. Важная корректировка: `Cipher` и `Session` **не** утекают — `zeroize::Zeroizing` имеет redacted `Debug` (`Zeroizing { .. }`), PoC это проверил. Прямого sink'а, который печатал бы конфиг в текущем HEAD, не найдено (логи содержат только `cid_tag`), поэтому это **латентный** риск, но с критическим активом.
- **Проблемный код:**
```rust
#[derive(Clone, Debug, Deserialize, Serialize)] // ServerConfig
pub struct ServerConfig { pub stealth_psk: String, pub server_seed_hex: String, ... }
#[derive(Clone, Debug)] pub struct StealthConfig { pub stealth_psk: [u8; 32], ... }
```
- **Готовый патч:** заменить derive на ручной `Debug` с маскировкой:
```rust
impl std::fmt::Debug for ServerConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ServerConfig")
            .field("listen", &self.listen)
            .field("stealth_psk", &"<redacted>")
            .field("server_seed_hex", &"<redacted>")
            .field("tun_name", &self.tun_name)
            .finish_non_exhaustive()
    }
}
```
  Аналогично для `ClientConfig` и `StealthConfig`; добавить тест, что `format!("{cfg:?}")` не содержит секрет.

### [HIGH-07] One-liner установки и `install.sh` по умолчанию ставят уязвимый v3.0.0

- **Сторона / Файл:строки:** `scripts/install.sh:12` (`VERSION="${KESTREL_VERSION:-v3.0.0}"`), `README.md:97` (`curl …/v3.0.0/scripts/install.sh | sudo bash`); `Cargo.toml:8` — `3.0.2`.
- **Связь (откуда → куда):** README → install.sh → cosign identity `refs/tags/v3.0.0` → tarball v3.0.0 → systemd →early\prod. Подпись корректна, но подписана **старая** версия.
- **Суть и сценарий эксплуатации:** пользователь, следующий «быстрому старту», получает сборку v3.0.0, в которой, согласно `CHANGELOG.md`, не исправлены CRIT-01 (FEC direction), HIGH-01..09 и MED-01..08 v3.0.1, а также все пункты v3.0.2. Индикатор версии в логах/релизе не совпадает с фактически установленным бинарником. Эксплуатация — не «взлом», а системное развёртываниеknown-vulnerable кода с валидной подписью.
- **Проблемный код:** `VERSION="${KESTREL_VERSION:-v3.0.0}"` и `curl …/${…}/v3.0.0/scripts/install.sh`.
- **Готовый патч:** выводить версию из манифеста (`v$(sed -n 's/^version = "\([^"]*\)"/\1/p' Cargo.toml | head -1)`), обновить README до `v3.0.2/scripts/install.sh`, добавить проверку в CI, что `install.sh` default == `Cargo.toml` version.

### [MED-08] Серверный rekey оставляет устаревший `key_hint` в индексе навсегда

- **Сторона / Файл:строки:** `crates/kestrel-transport/src/lib.rs:1945-1986` (`prepare_rekey`, `:1980-1982`), сравнить `:1686-1703` (`handle_datagram` корректно вызывает `reindex_hint`).
- **Связь (откуда → куда):** `needs_rekey` (s2c) → `prepare_rekey` → смена `p.hdr_hint` → `key_index.entry(new).push(cid)` без удаления old → `unmask_peer` будет перебирать мёртвый hint до завершения процесса.
- **Суть и сценарий эксплуатации (результат PoC-проверки):** PoC-7 показал: после server-initiated rekey `key_index` содержит и старый, и новый hint; старый остаётся даже после истечения `OldEpoch` (2 с). При каждом rekey (раз в 2^20 пакетов) накапливается по одной мёртвой записи; каждое входящий датаграм сmanship-совпадением 8 байт вызывает лишние BLAKE3-унмаски. Для долгоживущего сервера — неограниченный рост и вычислительный мусор.
- **Проблемный код:**
```rust
if let Ok(mut idx) = self.key_index.write() {
    idx.entry(key_hint(&new_key)).or_default().push(conn_id); // old не удалён
}
```
- **Готовый патч:** `self.reindex_hint(conn_id, hdr_hint, key_hint(&new_key));` (использовать уже существующий `:1893`), затем удалить дублирующий `key_index.write()`.

### [MED-09] Миграция блокируется для всех клиентов за общим CGNAT

- **Сторона / Файл:строки:** `crates/kestrel-cli/src/bin/kestreld.rs:485-491`.
- **Связь:** `migrate_aad` (после исправления CRIT-01) → проверка `shared_ip_peers > 1` → `break`.
- **Суть:** проверка «один IP = один пир» отсекает легитимный failback/миграцию для всех клиентов за CGNAT, хотя `bound_addr == old_addr.ip()` и `fresh` уже доказали принадлежность old_cid тому же TCP-соединению. После починки CRIT-01 это станет основным блокером failover для мобильных операторов.
- **Готовый патч:** удалить условие `shared_ip_peers > 1`, оставив `bound && fresh`, и добавить `a.remove_host(ip, old_cid)` при адопции, чтобы старый владелец не перехватывал outbound после миграции.

### [MED-10] O(N²) в per-IP rate limiter до аутентификации

- **Сторона / Файл:строки:** `crates/kestrel-stealth/src/lib.rs:757-792` (`allow_peer`, `allow_handshake`).
- **Связь:** каждый TCP accept → `g.retain(|_, (t,_)| …)` по `HashMap<IpAddr,…>`.
- **Суть:** при N уникальных source IP каждый вызов сканирует всю карту; SYN-flood с случайными source IP даёт O(N²) CPU до какой-либо криптографии. Карта очищается только при следующем вызове с тем же префиксом. Семафор на 64 и лимит 300 s не ограничивают число вызовов `retain`.
- **Готовый патч:** заменить `HashMap` на сегментированную (bucketed) структуру (например, 256 ведёр по `hash(ip) % 256` с TTL) или использовать `DashMap` с периодической фоновой уборкой; добавить глобальный счётчик входящих соединений с отказом при превышении.

### [MED-11] Потеря всех ретрансмитов rekey ведёт к рассинхрону эпох без подтверждения

- **Сторона / Файл:строки:** `crates/kestrel-transport/src/lib.rs:202-223` (`REKEY_GRACE=2s`), `:1059-1074` и `:2043-2049` (3 ретрансмита 100/200/400 мс), `:1075-1087`, `:1677-1704`.
- **Связь:** `0x52` → две стороны независимо вызывают `Session::rekey` → если получатель не принял ни одного кадра, его `rx`/`tx` остаются в старой эпохе → `Aead`/`Replay` → клиент после 3 ошибок делает reconnect.
- **Суть:** 3 ретрансмита в 700 мс и grace 2 с покрывают обычный RTT, но при потере всех копий или RTT>2 с состояние расходится. Восстановление только через полный reconnect (новый handshake, новый PSK-тег, новый cid → плюс CRIT-02). Нет ACK rekey и повторной отправки по таймеру.
- **Готовый патч:** хранить `PendingRekey { frame, input, old_epoch, sent_at, attempts }` и повторять кадр до явного подтверждения (первый data-кадр новой эпохи с seq=0 или отдельный `0x52`-ACK), с ограничением числа попыток и fallback в reconnect. Увеличить grace до 5 с или делать его адаптивным от RTT. Тест: потерять 3 ретрансмита + задержать data на 2.5 с.

### [MED-12] IPv6-сервер не поддерживается, kill-switch не имеет `ip6 daddr` исключения

- **Сторона / Файл:строки:** `crates/kestrel-cli/src/lib.rs:339-343` (`rsplit_once(':')` ломается на `[::1]:port`), `crates/kestrel-cli/src/bin/kestrel.rs:80` (`ClientTransport::new(..., server, server, …)`), `crates/kestrel-cli/src/lib.rs:602` (`ip route replace {server_ip}/32` — всегда IPv4), `:622-624` (nft: только `ip daddr`), `:109` (`ip -6 route` добавление).
- **Связь:** URI → `ConnectionUri::parse` → `server: SocketAddr` → `RouteGuard::apply_client` → `ip route`/`nft`.
- **Суть:** IPv6-адрес сервера не разбирается (`host` остаётся в квадратных скобках), либо `ip route` (без `-6`) падает → `die()`. В nft-правиле исключение для сервера задано только для IPv4, поэтому при IPv6-сервере keepalive-пакеты к серверу будут дропаться собственным kill-switch'ом (deadlock: туннель не может восстановиться).
- **Готовый патч:** парсить host через `SocketAddr::from_str` с поддержкой `[v6]:port`, выбирать `-4`/`-6` для `/128` или `/32`, добавить в nft `ip6 daddr {server_ip6} accept` (в mutate-форме с обоими адресами) и обновить тесты `uri_validates_sni_and_mbps` на IPv6.

### [LOW-13] Пакеты IPv4 с опциями (IHL>5) молча дропаются; `blocked_packet` сам по себе fail-open

- **Сторона / Файл:строки:** `crates/kestrel-tun/src/lib.rs:391-399` (`first & 0x0F == 5`), `crates/kestrel-cli/src/lib.rs:61-63`, `crates/kestrel-cli/tests/audit_v301.rs:70-78`.
- **Связь:** `extract_addrs` → `route_out`/`allows_in`/`blocked_packet`.
- **Суть:** `extract_addrs` возвращает `None` для любого IHL≠5 (это сделано намеренно против обхода ACL через опции), но `blocked_packet(None) == false`. Оба реальных вызова (`kestrel.rs:372`, `kestreld.rs:221,527`) дополнительно проверяют `allows_in`, которое тоже fail-closed, — текущая цепочка безопасна. Однако гостевые вызовы `blocked_packet` без `allows_in` будут пропускать неразбираемые пакеты; тест в `audit_v301.rs:77` явно фиксирует это поведение.
- **Готовый патч:** минимум — переименовать в `is_forbidden_dst_if_parsed` и документировать контракт; лучше — вернуть `Result` и требовать явного `Err → drop` у всех вызывающих.

### [LOW-14] `PortHopper::active` не используется путями I/O

- **Сторона / Файл:строки:** `crates/kestrel-transport/src/lib.rs:660-714` (`active`, `hop`, `maybe_hop`), `:1346` (`recv_once` → `load(0)`), `:1109`/`:1069`/`:1526` (все send → `load(0)`).
- **Связь:** `maybe_hop` меняет индекс → `active_port()` (только диагностика/тесты), но реальные сокеты остаются на 0.
- **Суть:** повторное использование сокетов 1–3 не происходит; комментарий `:683-684` («каждый send/receive вызывает load») не соответствует коду. Destination port hopping работает через `refresh_slot`, так что это не утечка, а неэффективность и расхождение документации.
- **Готовый патч:** либо использовать `hopper.active()` в `send`/`recv_once` с осторожностью relative Pong source port, либо удалить `active`/`hop` и оставить только `refresh_slot`.

### [LOW-15] `wrap_app_data` не скрывает длину крупных кадров

- **Сторона / Файл:строки:** `crates/kestrel-stealth/src/lib.rs:647-658`.
- **Суть:** `target = max(900 + frame.len() % 481, frame.len()+2)`. Для кадров >~1379 байт padding исчезает и длина TLS-записиequals длине полезной нагрузки. Пассивный наблюдатель получает точный размер IP-пакета.
- **Готовый патч:** квантовать длину записи по фиксированной сетке (например, 1024/1280/1500) и добавлять выравнивающий padding, сохраняя upper bound 16 КБ.

### [INFO-16] Расхождение wire-версий в метаданных

- **Сторона / Файл:строки:** `crates/kestrel-crypto/src/lib.rs:25` (`WIRE_VERSION = 2`, нигде не используется), `Cargo.toml:1` («Wire v3»), `SPEC.md:7` («описывает v2 wire»), `docs/TECH_DEBT.md` (Custom ServerHello как ограничение v3.0.0, хотя `build_server_hello` уже реальный TLS SH).
- **Суть:** документация описывает состояние, не соответствующее коду. Риска для рантайма нет (константа не читается), но аудитору/оператору легко сделать неверный вывод о совместимости.
- **Готовый патч:** удалить мёртвую константу, привести SPEC/TECH_DEBT к v3.0.2 и явно зафиксировать, что AAD миграции метится в §6 (см. CRIT-01).

### [INFO-17] Отсутствие внешней human-аудиторской проверки и combat-подтверждения

- **Сторона / Файл:строки:** `.github/SECURITY.md` («5 AI-assisted audits, no formal third-party»), `BENCHMARKS.md` (все значения `TBD`), `scripts/combat_test.sh` (требует `FAIL_COUNT=0`, но артефакты `diagnostics/` датированы предыдущим прогоном).
- **Суть:** автоматические проверки зелёные, но интеграционные сценарии (ACL, keepalive, FEC, slowloris, multi-tenancy, UDP blockade → failover → failback) в рамках этого аудита не запускались: требуют root/netns. Следовательно, CRIT-01/02/04/05 не были пойманы ни CI, ни combat-test'ом.
- **Готовый патч:** добавить в CI headed/netns job с `FAIL_COUNT=0`, превратить PoC-1..7 в constant regression tests и только после зелёного прогона считать релиз кандидатом.

---

## 4. Клиентский аудит (жизненный цикл)

| Сценарий | Поведение в коде | Статус | Связанная находка |
|---|---|---|---|
| Стартовые дефолты | `auto_route=true` по умолчанию (`default_true`, CLI `--no-auto-route` явно предупреждает); `assign_ip_from_server` обязателен | ✅ | — |
| Валидация `0x1A` от сервера | `verify_confirm` до `client_finish`, `shi.kem_ct == offer.kem_ct`, `parse_assign_frame` проверяет `10.0.0.2..254` и `fd00:6b65:7374::X` | ✅ | — |
| Маскировка AMI/DNS | `resolvectl dns/domain ~.` на TUN, nft kill-switch на выход, `safe_fallback_target` блокирует IP-literals/резервные сети и DNS-rebinding (pin IP) | ✅ (IPv4) | MED-12 (IPv6) |
| IPv6 | маршруты `::/1`, `8000::/1`, `accept_ra=0` с snapshot и rollback; адресная проверка ULA корректна | ⚠️ | MED-12 |
| Роуминг (порт/адрес) | `refresh_slot` по 45 s, `PortHopper` 4 сокета, EPERM → rebind + backoff, `pending_addr` 5 s подтверждения на сервере | ⚠️ | LOW-14 |
| Таймауты/зависание сети | `read_tls_record` 5 s, TCP connect 8 s, `recv_once` 50 ms, `maybe_failover` 8 s, `send` 15 s, Silent 1.5 s + loss 20% | ✅ | — |
| Смерть TCP | `TcpMsg::Disconnected` → `leave_tcp_fallback` → Pong/UDP; `TcpDisconnected` → `reconnect` с backoff 1→60 s | ❌ | CRIT-02 |
| Сигналы | SIGINT/SIGTERM/SIGUSR1 обработаны; `_route_guard` живой до выхода из `main`; panic hook + `run_panic_undo`; SIGKILL/OOM через `ExecStopPost` | ✅ | — |
| Права файлов | `check_config_mode` требует `mode & 0o077 == 0`; `install.sh` пишет конфиг под `umask 077` | ✅ | HIGH-06 (при утечке через Debug) |
| Проверка даунлинка | `allowed.allows_in(p,cid)` + `blocked_packet(p)` ( Lan/loopback/CGNAT/ULA) | ❌ | CRIT-02, LOW-13 |
| Откат ОС | `RouteGuard::drop` (undo, sysctl, nft, stamp), `cleanup_kill_switch` для SIGKILL, `NftGuard::drop` на сервере | ✅ | — |

---

## 5. Инструментальный анализ

- **`unsafe`:** ни одного. Все пять крейтов содержат `#![forbid(unsafe_code)]`; fuzz-таргеты тоже. Проверено `grep`.
- **`unwrap()/expect()`:** в production-коде отсутствуют (все вхождение — в `#[cfg(test)]`); паники возможны только из индексации с `.get()`-guard'ами и арифметики — `alloc` использует `checked_add`, `read_*` — курсорный разбор.
- **`clippy -D warnings`:** чисто. Pedantic/nursery дают ~500 стилистических предупреждений; значимые:
  - 14 × `cast_possible_truncation` (`usize→u16` в `push_ext`/`build_*` и `lens`), все защищены проверками `≤2048`/`u16::try_from`, но в `stealth/lib.rs:253,256` длина SNI берётся из локального (всё же пользовательского) `cfg.sni` без проверки — потенциально malformed ClientHello при строке >65535 байт (INFO).
  - 8 × `cast_possible_truncation` `u64→usize` (ReplayWindow, safe на 64-bit; 32-bit target не поддерживается MSRV-профилем).
  - 5 × `unchecked_time_subtraction` — только в тестах (`Instant::now() - 200s`).
  - 25 × `significant_drop_tightening` — часть является осознанной защитой от deadlock (комментарии в `kestreld.rs:186`, `kestreld.rs:477`).
- **`cargo audit`/`cargo deny`:** 0 advisory, все лицензии разрешены; `deny.toml` имеет 2 незадействованных разрешения (`BSD-2-Clause`, `Zlib`) — косметика.
- **`cargo fmt`:** проходит; `rustfmt.toml` использует «compact» профиль (`max_width=200`), что объясняет плотность строк и почти нулевой LoC-headroom.
- **Профиль сборки:** `lto=thin`, `codegen-units=1`, `strip=true`, `panic="abort"` **удалён** намеренно — Drop-базированный откат маршрутов требует unwinding. Это корректное решение, но оно делает обязательным ручной `run_panic_undo()` в `die()` (реализовано в обоих бинарах).
- **`Cargo.lock`:** зафиксирован, `--locked` в CI; rust-version 1.100.0 совпадает с toolchain и Docker `rust:1.100-alpine`.

---

## 6. Покрытие тестами и фаззинг

### 6.1 Что покрыто хорошо

- Крипто: двунаправленные seal/open, tamper/truncation, replay window (100 000 итераций против naive-модели), nonce exhaustion, transcript binding, key rotation, low-order X25519, zero-panic on junk.
- Transport: `fec_recovers_one_lost_packet` (только даунлинк!), roaming, per-peer FEC isolation, probe auth/rate, NAT address confirmation, replay→address hijack, two clients + failback, TCP failover roundtrip.
- Stealth: Chrome-форма ClientHello, replay filter, active-probe → decoy, slowloris timeout, DNS allowlist.
- CLI: invalid assign IP, rekey loss, backoff, ACL canary, coalesced TCP record, e2e memory full stack.

### 6.2 Непокрытые стыки (стали находками)

| Стык | Почему не пойман | Находка |
|---|---|---|
| `make_rekey_frame` → `spawn_tcp_reader` | Тесты rekey только для UDP; TCP-mock использует один и тот же cid и не подаёт `0x52` | HIGH-05 |
| `FecDecoder::on_data` → `confirm` в `handle_datagram` | Тест `fec_recovers_one_lost_packet` проверяет клиентский `process_payload`, но не серверный `handle_datagram` | HIGH-04 |
| `migrate_aad(old,new,seq)` → server validation | Все mock'и ставят `old_cid == new_cid`, а серверный код берёт AAD из шифротекста | CRIT-01 |
| `reconnect` → `allowed`/`cid` | Нет интеграционного теста с обновлением conn_id | CRIT-02 |
| `insert_if_new` под нагрузкой | `bloom_uses_full_bit_space` проверяет 1000 вставок, не насыщение | CRIT-03 |
| `prepare_rekey` → `key_index` | Тест меняет hdr_key, но не проверяет индекс | MED-08 |
| Поле `Debug` конфигов | Нет теста на отсутствие секретов в Debug | HIGH-06 |

### 6.3 Рекомендуемые фuzz-таргеты

Существующие 7 таргетов — фактически «вызвать одну функцию на `--bytes`». Для stateful-стыков нужны новые:

1. `fuzz_migration_state`: генерировать `(old_cid, new_cid, seq, ct)` и проверять, что сервер принимает ровно кадры, сгенерированные клиентским `maybe_failover`, — ловит CRIT-01.
2. `fuzz_fec_sequence`: случайная последовательность `on_data/on_fec/confirm/prune` с инвариантом «подтверждённая группа не перезаписывается» и «одиночная потеря восстанавливается» — поймает HIGH-04.
3. `fuzz_rekey_alignment`: два `Session`, случайные эпохи, потери/перестановки `0x52` и data — инвариант: обе стороны имеют одинаковый `master_secret` либо корректно переходят к reconnect.
4. `fuzz_tcp_records`: случайные комбинации `0x16/0x17/0x18/0x1A/0x4D/0x52` во `wrap_app_data` и напрямую — проверить, что reader никогда не висит и не принимает неаутентифицированный кадр.
5. `fuzz_routing_lifecycle`: случайные `add_host/remove_cid/route_out/allows_in` с проверкой, что после `remove_cid` нет stale owner.
6. `fuzz_replay_saturation`: кормить `ReplayFilter` до насыщения, проверять поведение `seen()` и наличие метрики отказа.

CI запускает каждый таргет 60 с (`release.yml:47-60`) — этого мало для stateful-таргетов; поднять до 300 с на nightly.

---

## 7. Дорожная карта исправлений (с учётом лимитов LoC)

> **Бюджет:** production 4998/5000 (2 строки!), tests 1972/2000 (28 строк). Любой патч, добавляющий код, требует одновременного удаления эквивалентного количества строк или пересмотра лимита. Рекомендуется временно поднять production limit до 5150 на время P0 и вернуться к 5000 после рефакторинга.

### P0 — Блокеры (до любого продакшена)

- [ ] **CRIT-01** —_spec-align AAD миграции + регресс с разными cid. ~+15/-10 prod, +25 test.
- [ ] **CRIT-02** — синхронизация `(cid, AllowedIps)` после reconnect/failover. ~+8 prod, +20 test.
- [ ] **CRIT-03** — пери-клиентский replay-ключ + глобальный бюджет вставок + метрика. ~+25 prod, +15 test.
- [ ] **HIGH-04** — `confirm` только после удачной FEC-рековери. ~+4/-3 prod, +20 test.
- [ ] **HIGH-05** — запрет rekey в TCP с принудительным reconnect **или** полный `0x52`-handler. Минимум ~+5 prod; полный ~+70 prod (вне бюджета).
- [ ] **PoC-1..7** превратить в постоянные regression-тесты (уже написаны во временном файле). ~+120 test → потребует лимит 2100 или оптимизацию тестов (в `OPT.md` есть −153 test-строк без изменения semantics).

### P1 — Важное (следующий патч-релиз)

- [ ] **HIGH-06** — ручной `Debug` для `ServerConfig`/`ClientConfig`/`StealthConfig`. ~+20/-3 prod.
- [ ] **HIGH-07** — версия install.sh/README из `Cargo.toml`. 0 Rust LoC.
- [ ] **MED-08** — `reindex_hint` в `prepare_rekey`. ~+1/-3 prod.
- [ ] **MED-09** — снять `shared_ip_peers > 1`, добавить `remove_host(old)`. ~+2 prod.
- [ ] **MED-10** — bucketed rate limiter. ~+20 prod.
- [ ] **MED-11** — `PendingRekey` + ACK/retx + adaptive grace. ~+40 prod (нужен рефакторинг).
- [ ] **MED-12** — IPv6 server URI/route/nft. ~+20 prod.

### P2 — Полировка

- [ ] **LOW-13..15**, **INFO-16/17**;Updated docs/SPEC/TECH_DEBT; fuzz-таргеты §6.3; combat-test в CI; добавить метрики (§AUDIT.md старый пункт 23).
- [ ] Рефакторинг «акторная модель» (старый §AUDIT.md п.16) — только после снятия hard-лимита; сейчас 4998/5000 делает любой архитектурный сдвиг невозможным.

### Порядок верификации после каждого батча

```bash
cargo test --workspace --locked
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo fmt --all -- --check
./scripts/check_loc.sh
cargo audit && cargo deny check
sudo bash scripts/combat_test.sh   # FAIL_COUNT=0, в одноразовом netns
```

---

## Приложение A — Подтверждённые PoC (все поверх временных тестов, откачены)

| ID | Проверка | Результат |
|---|---|---|
| PoC-1 | Migration AAD: real `old_cid` vs `ct[0..8]` | Отказ при серверной логике, успех при корректном AAD |
| PoC-2 | FEC `confirm(0)` перед recovery | `on_fec` → `None`; контрольная группа → `Some` |
| PoC-3 | `Debug` конфигов/сессий | `ServerConfig` печатает PSK/seed; `Cipher`/`Session` redacted |
| PoC-4 | Bloom: 20 000 вставок | 970/1000 ложных срабатываний |
| PoC-5/5b | TCP rekey `0x52` | `unwrap_app_data == None`; `spawn_tcp_reader` закрыл канал |
| PoC-6 | `allows_in(p, old_cid)` после смены cid | `true` для old, `false` для new |
| PoC-7 | `prepare_rekey` → `key_index` | stale hint остаётся после смены эпохи |

**Итог:** 3 CRITICAL, 4 HIGH, 5 MEDIUM, 3 LOW, 2 INFO. Статус: **NOT PRODUCTION READY**.
