# AUDIT2026 — исчерпывающий аудит Kestrel (проверено: коммит `ed5ed9b`, рабочее дерево v3.0.1 / заявлено v3.0.0)

> **Архивный отчёт (2026-12-10).** Версии, метрики, пути и статусы ниже
> относятся к проверенному снимку и сохранены как история. Актуальные
> результаты v3.1.0: [AUDIT.md](../../AUDIT.md). Текущие ограничения:
> [TECH_DEBT.md](../TECH_DEBT.md).

> Дата аудита: 2026-12-10. Инструменты: `rustc 1.100.0 (0ef1bc386)`, `cargo 1.100.0`, `clippy 0.1.100`, `cargo-audit 0.23.0`, `cargo-deny 0.22.3`, `tokei 15.0.0`.
> Метод: построчное чтение **100 % отслеживаемых файлов** (60 файлов, 12 392 физические строки), затем statically/dynamically проверено: `cargo test --workspace --all-targets --locked`, `cargo clippy --workspace --all-targets --locked -- -D warnings`, `cargo clippy ... -W clippy::all -W clippy::pedantic -W clippy::nursery`, `cargo audit`, `cargo deny check`, `cargo fmt --all -- --check`, `bash scripts/check_loc.sh`.
> Никакие утверждения ниже не основаны на документации проекта: при расхождении кода и документации источником истины является код, а расхождение зафиксировано как находка.

---

## 1. Паспорт аудита и Executive Summary

### 1.1. Паспорт

| Параметр | Значение |
|---|---|
| Объект | `BenjaminAnde/kestrel`, workspace `kestrel-crypto`, `kestrel-stealth`, `kestrel-transport`, `kestrel-tun`, `kestrel-cli` |
| Проверенный коммит | `ed5ed9b822fc976d864c470a04f48753b0217080` |
| Версия в `Cargo.toml:8` | `3.0.1` (в `README.md:19`, `SPEC.md:1`, `THREAT_MODEL.md:1`, `CHANGELOG.md` — `3.0.0`; в `CHANGELOG.md:9` — нерелизнутый `3.0.2`; `rust-toolchain.toml` — 1.100.0) |
| Крейты | 5 библиотек/бинарников + исключённый из workspace `fuzz` |
| Физические строки (всего) | 12 392 |
| Production Rust LoC (`check_loc.sh`) | **4 979 / 5 000** |
| Test Rust LoC (`check_loc.sh`) | **1 968 / 2 000** |
| Тесты | **71 тест, 0 падений** (`cargo test --workspace --all-targets --locked`) |
| Clippy (CI-профиль, `-D warnings`) | **0 ошибок** |
| Clippy (pedantic+nursery) | **527 предупреждений**, из них 2 потенциально значимых `significant_drop_in_scrutinee` в production |
| `cargo audit` | exit 0, 151 зависимость, 0 уязвимостей |
| `cargo deny check` | `advisories ok, bans ok, licenses ok, sources ok` (2 предупреждения о неиспользуемых записях лицензий) |
| `cargo fmt --all -- --check` | **падает** (diff, например `crates/kestrel-cli/src/lib.rs:260`), хотя `CONTRIBUTING.md:16` и `.github/PULL_REQUEST_TEMPLATE.md:15` требуют прохождения, а `release.yml` проверку fmt не запускает |
| `unsafe` | 0 блоков: все 6 Rust-файлов начинаются с `#![forbid(unsafe_code)]` |
| Вердикт | **NOT PRODUCTION READY** |

### 1.2. Полный список проверенных файлов

| Файл | Строк |
|---|---:|
| `.github/CODEOWNERS` | 4 |
| `.github/ISSUE_TEMPLATE/bug_report.yml` | 74 |
| `.github/ISSUE_TEMPLATE/config.yml` | 8 |
| `.github/ISSUE_TEMPLATE/feature_request.yml` | 33 |
| `.github/PULL_REQUEST_TEMPLATE.md` | 25 |
| `.github/SECURITY.md` | 49 |
| `.github/dependabot.yml` | 12 |
| `.github/workflows/release.yml` | 202 |
| `.gitignore` | 43 |
| `.tokei.toml` | 14 |
| `AUDIT.md` | 175 |
| `BENCHMARKS.md` | 38 |
| `CHANGELOG.md` | 110 |
| `CONTRIBUTING.md` | 51 |
| `Cargo.lock` | 1 390 |
| `Cargo.toml` | 18 |
| `Dockerfile` | 15 |
| `LICENSE` | 21 |
| `OPT.md` | 153 |
| `README.md` | 182 |
| `RELEASE.md` | 23 |
| `SPEC.md` | 309 |
| `THREAT_MODEL.md` | 100 |
| `client.toml.example` | 13 |
| `crates/kestrel-cli/Cargo.toml` | 39 |
| `crates/kestrel-cli/src/bin/kestrel.rs` | 398 |
| `crates/kestrel-cli/src/bin/kestreld.rs` | 526 |
| `crates/kestrel-cli/src/lib.rs` | 975 |
| `crates/kestrel-cli/tests/audit_v301.rs` | 82 |
| `crates/kestrel-crypto/Cargo.toml` | 20 |
| `crates/kestrel-crypto/src/lib.rs` | 867 |
| `crates/kestrel-stealth/Cargo.toml` | 14 |
| `crates/kestrel-stealth/src/lib.rs` | 1 258 |
| `crates/kestrel-transport/Cargo.toml` | 20 |
| `crates/kestrel-transport/src/lib.rs` | 2 935 |
| `crates/kestrel-transport/tests/security.rs` | 158 |
| `crates/kestrel-tun/Cargo.toml` | 14 |
| `crates/kestrel-tun/src/lib.rs` | 503 |
| `deny.toml` | 28 |
| `deploy/kestrel@.service` | 25 |
| `deploy/kestreld.service` | 24 |
| `docs/TECH_DEBT.md` | 226 |
| `fuzz/Cargo.toml` | 46 |
| `fuzz/fuzz_targets/fuzz_acl.rs` | 3 |
| `fuzz/fuzz_targets/fuzz_client_hello.rs` | 14 |
| `fuzz/fuzz_targets/fuzz_data_frame.rs` | 17 |
| `fuzz/fuzz_targets/fuzz_fec_frame.rs` | 3 |
| `fuzz/fuzz_targets/fuzz_rekey.rs` | 3 |
| `fuzz/fuzz_targets/fuzz_udp_packet.rs` | 3 |
| `fuzz/fuzz_targets/fuzz_wire_frames.rs` | 3 |
| `rust-toolchain.toml` | 4 |
| `rustfmt.toml` | 6 |
| `scripts/bench.sh` | 81 |
| `scripts/check_loc.sh` | 77 |
| `scripts/combat_test.sh` | 604 |
| `scripts/create_audit_package.sh` | 68 |
| `scripts/install.sh` | 194 |
| `scripts/kill_switch_abort.sh` | 46 |
| `scripts/test_netns.sh` | 34 |
| `server.toml.example` | 12 |
| **ИТОГО (60 файлов)** | **12 392** |

### 1.3. Матрица находок

| ID |Criticalность| Компонент(ы) | Категория |
|---|---|---|---|
| [CRIT-01] | CRITICAL | Transport (клиент+сервер) | Crypto / Availability |
| [HIGH-01] | HIGH | Transport (клиент) | Reliability / Crypto |
| [HIGH-02] | HIGH | Server / TUN / Client | Routing / Spoofing |
| [HIGH-03] | HIGH | Client | Client Leak |
| [HIGH-04] | HIGH | Client (OS-интеграция) | Routing / Persistence |
| [HIGH-05] | HIGH | Server | Multi-Tenant Isolation |
| [HIGH-06] | HIGH | Stealth | DoS / Anti-DPI |
| [MED-01] | MEDIUM | Server / Transport | Routing / Replay |
| [MED-02] | MEDIUM | Client | Reliability / Hang |
| [MED-03] | MEDIUM | Server (deploy) | Kill-switch / Persistence |
| [MED-04] | MEDIUM | Client | Kill-switch / Persistence |
| [MED-05] | MEDIUM | Server | DoS / IP exhaustion |
| [MED-06] | MEDIUM | Server / Transport | Memory / DoS |
| [MED-07] | MEDIUM | Client | Reliability / Reconnect |
| [MED-08] | MEDIUM | Server / Transport | DoS / Memory |
| [LOW-01] | LOW | Client / Stealth | Secret handling |
| [LOW-02] | LOW | Client | Local security |
| [LOW-03] | LOW | Build/CI | Build hygiene |
| [LOW-04] | LOW | Stealth | Anti-DPI / Timing |
| [LOW-05] | LOW | Stealth | Anti-DPI / Profile |
| [LOW-06] | LOW | Stealth / Client | SSRF (config) |
| [INFO-01] | INFO | Build/Docs | Versioning |
| [INFO-02] | INFO | Build/Deps | Dependencies |
| [INFO-03] | INFO | Build/CI | Static analysis |
| [INFO-04] | INFO | Fuzzing | Coverage |
| [INFO-05] | INFO | Docs | Docs vs code |

Сводка по критичности: **1 CRITICAL, 6 HIGH, 8 MEDIUM, 6 LOW, 5 INFO**.
Сводка по компонентам (находки с несколькими компонентами учтены в каждом): Client — 9, Server — 8, Crypto — 2 (обе CRIT/HIGH в transport, криптографическое ядро `kestrel-crypto` отдельных дефектов не имеет), Stealth — 5, Transport/TUN — 4, Build/Deps/CI — 7.

### 1.4. Вердикт

**NOT PRODUCTION READY.** Блокеры релиза: [CRIT-01] (серверный рекей не доставляется — туннель гарантированно умирает после 2²⁰ нисходящих пакетов), [HIGH-01] (нисходящий FEC не восстанавливает пакеты из-за неверного seq), [HIGH-02] (спуфинг внутренних IP клиентов через IPv4 options), [HIGH-03] (небезопасный дефолт `auto_route=false` — полная утечка трафика при запуске с `--config`), [HIGH-04] (необратимая порча `accept_ra` на клиентской машине), [HIGH-05] (перехват адреса при CGNAT). Криптографическое ядро и парсинг провода в целом спроектированы корректно (domain separation, константное время, zeroize, `check → AEAD → commit`), однако две критические ошибки находятся на стыке криптографии и транспорта.

---

## 2. Архитектура, модель угроз и границы доверия

### 2.1. Поток пакета (DATA PLANE)

```
Клиент: приложение
   → kernel IPv4/IPv6 → TUN (kestrel0, MTU 1340)
   → OsTun::recv_packet / MemoryIo::recv_packet
   → kestrel_tun::extract_addrs (только адреса; IHL не проверяется — HIGH-02)
   → ClientTransport::send: alloc(HEADROOM) → Session::seal(AAD=clear hdr)
   → write_header(flags=0, conn_id, seq) → header_mask(K_hdr, ct[0..16])
   → prepend_hint(BLAKE3(K_hdr)[0..8]) → FecEncoder (каждые 8 пакетов)
   → Bbr::wait → UDP send_to (port hop каждые 45 с)
   ── сеть ──
Сервер: ServerTransport::recv_from → unmask_peer(key_index[hint])
   → unmask_header → handle_datagram → FecDecoder::on_data/on_fec
   → open_data: Session::open(seq, AAD=clear hdr) → peer.addr = from
   → AllowedIps::allows_in(src, cid) → blocked_packet(dst)
   → OsTun::send_packet → kernel → Internet (nft kestrel_nat masquerade)

Обратно: ServerTransport::prepare_send_with_fec → UDP →
   ClientTransport::recv_once (hint → unmask → process_payload)
   → FecDecoder::on_fec (seq-баг HIGH-01) → Session::open_raw
   → AllowedIps::allows_in + blocked_packet → OsTun::send_packet → приложение.
```

CONTROL PLANE: TCP :58321 → `StealthServer::handle_inner` (чтение первого TLS-записи, `phase_jitter`, `inspect_first_bytes_for_server`) → при `Authentic`: per-IP budget + Bloom `seen` → `server_offer`/`server_confirm`/`build_server_hello` → `server_accept` (X25519 + ML-KEM-768 + transcript) → Bloom `insert_if_new` → `0x1A` assign → либопрозрачный relay на decoy. Клиент проверяет `verify_confirm`, `parse_server_hello`, `client_finish`, `parse_assign_frame`.

### 2.2. Нарушители

| Модель | Возможности | Реализованная защита | Остаточный риск |
|---|---|---|---|
| A1 Пассивный DPI | чтение всех пакетов | Chrome-подобный ClientHello,GREASE, маскировка 17-байтового заголовка, 8-байтовый key_hint, junk, hop-порты, AEAD | key_hint — стабильный идентификатор сессии; детерминированный padding [LOW-05]; корреляция по размерам |
| A2 Активный зондировщик | инъекция, replay, HTTP/TLS-пробы | PSK-ключевой 16-байт тег, ±60 с, Bloom-фильтр, decoy relay, 64 семафора, `phase_jitter` | фильтр работает на 256 эффективных битах [HIGH-06]; timing-оракул незавершённой TLS-записи [LOW-04] |
| A3 Вредоносный клиент | валидный PSK и сессия | ACL `allows_in`, `blocked_packet`, 253-IP пул, per-peer FEC | обход ACL через IHL [HIGH-02]; exhaustion пула [MED-05]; подмена миграции [HIGH-05] |
| A4 Скомпрометированный сервер | знает PSK, seed, ключи | клиент проверяет `confirm` и assign-адреса | сервер всё равно может послать любой AED-зашифрованный IP-пакет; клиентский ACL не предотвращает это полностью |
| A5 Локальный злоумышленник | чтение конфигов, сигналы | `umask 077` в инсталляторе, `check_config_mode`, `RouteGuard` | дефолт `auto_route=false` [HIGH-03], `accept_ra` не восстанавливается [HIGH-04], `Debug`-структуры с секретами [LOW-01] |
| A6 On-path активный | перехват и реплей валидного пакета | replay window 8192, AEAD | AAD не включает адрес → гонка за `peer.addr` [MED-01] |

### 2.3. Границы доверия

1. **TCP listener** (`kestrel-stealth/src/lib.rs:806-879`): байты недоверенны; `Cur` использует только `get()`. Verdict: `Authentic` | `Fallback`.
2. **UDP socket** (`kestrel-transport/src/lib.rs:1663-1684`): unmask по key_hint; до AEAD пакет не считается аутентичным.
3. **TUN → transport** (`kestrel-tun/src/lib.rs:39-55`, `kestrel-cli/src/bin/kestreld.rs:247-311`): локальный траст, но `route_out` использует `extract_addrs` без проверки IHL.
4. **Config/URI → процесс** (`kestrel-cli/src/lib.rs:232-389`): длины ключей, non-zero PSK, SNI, mbps проверяются; `auto_route` — нет.
5. **Сервер → клиент (assign frame)**: адреса валидируются (`valid_tunnel_ip*`) — **CORRECT**.
6. **Хост ОС → процесс**: `ip`, `nft`, `sysctl` через `Command`; откат через `RouteGuard::drop` и `PANIC_UNDO`.

---

## 3. Реестр уязвимостей и багов

### [CRIT-01] Серверный рекей отправляется с ключом-подсказкой НОВОЙ эпохи при маскировании СТАРОЙ — клиент отбрасывает кадр, туннель умирает

- **Сторона / Компонент:** Оба; `crates/kestrel-transport/src/lib.rs:1952-1991` (отправитель), `crates/kestrel-transport/src/lib.rs:1385-1393` (получатель), `crates/kestrel-transport/src/lib.rs:274-295` (маскирование).
- **Категория:** Crypto / Availability.

**Детальный разбор.** `ServerTransport::prepare_rekey()` берёт из `PeerState` текущие `hdr_key`/`hdr_hint` (ещё старой эпохи), вызывает `rekey_datagram(&mut s, conn_id, &hdr_key)`, который маскирует 17-байтовый UDP-заголовок **старым** ключом. Затем сервер меняет epoch (`s.rekey`, `KeyMaterial::new`), обновляет `peer.hdr_key = new_key` и — ошибочно — вызывает `prepend_hint(&mut datagram, &new_key)`. Клиент в `recv_once()` ищет совпадение 8-байтовой подсказки только со своим `self.hdr_hint` (старой) и `old_epoch.hdr_hint` (у клиента `None`), поэтому **ни один из трёх ретрансмитов серверного `0x52` не проходит фильтр**. Сервер уже переключил TX-ключи на новую эпоху; клиент продолжает слать старым ключом, сервер держит `OldEpoch` только 2 с (`REKEY_GRACE`, `transport/lib.rs:201`), после чего все нисходящие и восходящие кадры дают `Crypto(Aead)`. Клиентский таймер рекея работает от своего `tx_seq`, поэтому при асимметричном трафике (загрузка >> отдача) сервер достигает `REKEY_THRESHOLD = 2^20` первым. Порог — 1 048 576 пакетов × MTU 1340 ≈ 1,3 ГБ нисходящего трафика: обычный сценарий загрузки/стриминга.

Дополнительно: даже при исправленной подсказке сервер не должен сам обрабатывать свой кадр как `use_old` — `handle_datagram():1697-1700` намеренно игнорирует `FLAG_REKEY` из `use_old`, что корректно для клиентских повторов.

**Вектор атаки / сценарий воспроизведения.** Легитимный сценарий, без злоумышленника: (1) клиент качает 1,3 ГБ; (2) `prepare_send_with_fec()` на сервере вызывает `prepare_rekey()`, три датаграма уходят с подсказкой `new_key`; (3) `ClientTransport::recv_once()` не находит совпадения hint; (4) через 2 с `OldEpoch::valid()` false; (5) `Session::open_raw()` клиента и сервера возвращают `Aead`; (6) main loop после трёх ошибок делает `reconnect()` (`kestrel.rs:371-377`) — соединение рвётся. Looks like "рандомный обрыв раз в 1,3 ГБ".

**Проблемный фрагмент кода.**
```rust
// crates/kestrel-transport/src/lib.rs:1966-1990
        let (mut datagram, input, new_key, new_fec_tx, new_fec_rx, new_salt_tx, new_salt_rx) = {
            let mut s = shared.lock().map_err(|_| TransportError::Lock)?;
            let (dg, input) = rekey_datagram(&mut s, conn_id, &hdr_key)?;
            s.rekey(&input)?;
            let m = s.master_secret();
            let km = KeyMaterial::new(m, false)?;
            (dg, input, km.hdr, km.fec_tx, km.fec_rx, km.salt_tx, km.salt_rx)
        };
        ...
        prepend_hint(&mut datagram, &new_key);   // <-- несовпадение с ключом маскировки
        Ok(Some(vec![(self.socket.clone(), datagram.clone(), addr); 3]))
```
```rust
// crates/kestrel-transport/src/lib.rs:1385-1393
        let matched = if raw.get(..KEY_HINT_LEN).map(|h| h == self.hdr_hint).unwrap_or(false) {
            strip_hint(&raw).and_then(|body| unmask_header(body, &self.hdr_key)).map(|(h, p)| (h, p, false))
        } else if let Some(old) = self.old_epoch.as_ref()
            && raw.get(..KEY_HINT_LEN).map(|h| h == old.hdr_hint).unwrap_or(false)
        { ... } else { None };
```

**Патч (исправление).**
```rust
// crates/kestrel-transport/src/lib.rs:1989 — подсказка должна соответствовать ключу,
// которым rekey_datagram() замаскировал заголовок (this is `hdr_key`, старая эпоха).
-        prepend_hint(&mut datagram, &new_key);
+        // `rekey_datagram()` masked the header with `hdr_key` (old epoch).
+        // The peer's hint lookup must therefore advertise the OLD key.
+        prepend_hint(&mut datagram, &hdr_key);
```
Регрессионный тест (обязателен): собрать `ServerTransport`, зарегистрировать пира, вызвать `prepare_rekey(cid)` и скормить полученный датаграм в `ClientTransport::recv_once()`; ожидать `RecvEvent::...`/отсутствие `hdr_hint`-miss и совпадение новых `master_secret()` у обеих сторон.

---

### [HIGH-01] Нисходящий FEC восстанавливает пакет, но проверяет его с seq базовой группы — AEAD всегда отвергает восстановление

- **Сторона / Компонент:** Клиент; `crates/kestrel-transport/src/lib.rs:1289-1325` (серверная ветка корректна: `:1752-1775`).
- **Категория:** Reliability / Crypto.

**Детальный разбор.** `FecDecoder::try_recover()` возвращает `(base + missing_idx, reconstructed_bytes)` (`transport/lib.rs:513`). Отправитель запечатывает каждый исходный пакет с `seq = base + idx` и кладёт этот seq в AAD. Клиентский `process_payload()` в ветке `recovered` выбрасывает восстановленный seq (`Some((_, v)) => v`) и использует `hdr.seq` — номер **FEC-пакета** (`base`) — и для `open_raw()`, и для AAD. Nonce и AAD оба неверны → `CryptoError::Aead` → `Ok(None)`, пакет молча теряется. Серверная ветка `handle_datagram()` делает наоборот (`Some((seq, p)) => self.open_data(..., seq, ...)`) и работает. Итог: `prepare_send_with_fec()` генерирует downlink-FEC, но клиент не может им воспользоваться; вся заявленная «bidirectional FEC» (`SPEC.md:259`)в одну сторону работает только client→server. Combat-тест FEC (`scripts/combat_test.sh:456-467`) измеряет потери `ping`, а не реальное восстановление, поэтому баг не ловится.

**Вектор атаки / сценарий воспроизведения.** netem 12 % потерь на нисходящем направлении → 8 данных + 1 FEC; даже когда 7/8 дошли и FEC дошёл, восстановленный пакет отклоняется; прикладной трафик (TCP ACK, DNS-ответы, голос) получает потери как без FEC.

**Проблемный фрагмент кода.**
```rust
// crates/kestrel-transport/src/lib.rs:1299-1303
            owned = match self.fec_dec.on_fec(hdr.seq, lens, &xor) {
                Some((_, v)) => v,
                None => return Ok(None),
            };
            (hdr.seq, owned.as_slice())
```

**Патч (исправление).**
```rust
// crates/kestrel-transport/src/lib.rs:1299-1304
-            owned = match self.fec_dec.on_fec(hdr.seq, lens, &xor) {
-                Some((_, v)) => v,
-                None => return Ok(None),
-            };
-            (hdr.seq, owned.as_slice())
+            let (recovered_seq, v) = match self.fec_dec.on_fec(hdr.seq, lens, &xor) {
+                Some(v) => v,
+                None => return Ok(None),
+            };
+            owned = v;
+            (recovered_seq, owned.as_slice())
```
Тест: в `fec_recovers_one_lost_packet` добавить реальный round-trip `client.seal(seq=3)` → `FecEncoder` → `FecDecoder::on_fec` → `process_payload` и ожидать `RecvEvent::Data` с исходным plaintext.

---

### [HIGH-02] IPv4 IHL не проверяется: спуфинг внутреннего IP клиента и обход ACL через options

- **Сторона / Компонент:** Оба; `crates/kestrel-tun/src/lib.rs:390-406`, `crates/kestrel-cli/src/lib.rs:34-68`, `crates/kestrel-cli/src/bin/kestreld.rs:206-212` и `:509-514`.
- **Категория:** Routing / Spoofing / Memory-bound parsing.

**Детальный разбор.** `extract_addrs()` читает source/destination по фиксированным смещениям 12 и 16 (IPv4) и 8/24 (IPv6), не проверяя `IHL`. `blocked_packet()` тоже читает dst по смещению 16. В kernel IPv4 source/destination находятся по смещениям `IHL*4-8` и `IHL*4-4`. При `IHL=6` (24 байта) настоящий source лежит по смещению 16, а `extract_addrs` видит байты 12..15 (options). Атакуемый клиент кладёт туда **свой** назначенный IP (`10.0.0.X`) → `AllowedIps::allows_in()` возвращает true (сервер `:206` / `:510`), а kernel получает пакет с source = байты 16..19 = **чужой** IP (`10.0.0.Y`). Аналогично `blocked_packet()` видит подставной «dst» по смещению 16 и пропускает пакет, у которого реальный dst по смещению 20 — `169.254.169.254` или `100.100.100.200`. Это нарушает multi-tenant изоляцию и обходит metadata-ACL. Тест `chaos_5k_mutated_ip_packets` (`tun/lib.rs:452-473`) проверяет только отсутствие паники, не семантику.

**Вектор атаки / сценарий воспроизведения.** Клиент A (PSK есть, IP `10.0.0.2`) шлёт через туннель IPv4-пакет: `0x45→0x46`, options[4] = `10,0,0,2`, source[16..20] = `10,0,0,3`, dst[20..24] = `169.254.169.254`. Сервер: `allows_in` = true, `blocked_packet` = false, `send_packet` в TUN → kernel видит пакет от `10.0.0.3` в metadata. Второй вариант — ICMP/TCP от имени клиента B с подменённым source.

**Пробblemный фрагмент кода.**
```rust
// crates/kestrel-tun/src/lib.rs:391-406
pub fn extract_addrs(packet: &[u8]) -> Option<(IpAddr, IpAddr)> {
    let ver = packet.first().copied()? >> 4;
    if ver == 4 {
        if packet.len() < 20 {
            return None;
        }
        Some((IpAddr::V4(read_v4(packet, 12)?), IpAddr::V4(read_v4(packet, 16)?)))
    } else if ver == 6 {
```

**Патч (исправление).**
```rust
// crates/kestrel-tun/src/lib.rs:391-406 — полная замена функции
pub fn extract_addrs(packet: &[u8]) -> Option<(IpAddr, IpAddr)> {
    let first = *packet.first()?;
    match first >> 4 {
        4 => {
            let ihl = (first & 0x0F) as usize;
            // IPv4 options in a tunnel packet are not supported: accepting them
            // makes fixed-offset ACL checks bypassable.
            if ihl != 5 || packet.len() < 20 {
                return None;
            }
            Some((IpAddr::V4(read_v4(packet, 12)?), IpAddr::V4(read_v4(packet, 16)?)))
        }
        6 => {
            if packet.len() < 40 {
                return None;
            }
            Some((IpAddr::V6(read_v6(packet, 8)?), IpAddr::V6(read_v6(packet, 24)?)))
        }
        _ => None,
    }
}
```
```rust
// crates/kestrel-cli/src/lib.rs:61-68 — использовать единый валидирующий парсер
pub fn blocked_packet(p: &[u8]) -> bool {
    match kestrel_tun::extract_addrs(p) {
        Some((_, dst)) => is_forbidden_dst(dst),
        None => false, // как и раньше: невалидный пакет блокируется вызывающим кодом
    }
}
```
Добавить тест: пакет с `0x46` и подставными адресами → `extract_addrs(...) == None`, `allows_in` false.

---

### [HIGH-03] `auto_route` по умолчанию `false` для конфиг-файла: полная утечка трафика, DNS и IPv6

- **Сторона / Компонент:** Клиент; `crates/kestrel-cli/src/lib.rs:173-179` (`#[serde(default)] pub auto_route: bool`), `:232-241` (`validate_client`), `crates/kestrel-cli/src/bin/kestrel.rs:241-249`.
- **Категория:** Client Leak / Insecure default / Ergonomics.

**Детальный разбор.** `ClientConfig::auto_route` помечен `#[serde(default)]`, то есть при отсутствии поля в TOML он становится `false`. `validate_client()` проверяет `assign_ip_from_server`, длину EK, PSK, tun_ip и `allowed_ips`, но **не проверяет `auto_route`**. В `kestrel.rs:241` `RouteGuard::apply_client()` вызывается только `if cfg.auto_route`. Следовательно, при запуске `kestrel --config client.toml` без явной строки `auto_route = true` (или без флага `--auto-route`):
- не устанавливаются split-маршруты `0.0.0.0/1`, `128.0.0.0/1`, `::/1`, `8000::/1`;
- не включается `inet kestrel_kill` (policy drop);
- не фиксируется `accept_ra=0`;
- не вызывается `resolvectl dns/domain`;
- остаётся физический default gateway и его DNS.

TUN поднимается только с `/24` маршрутом туннельной подсети; весь остальной IPv4/IPv6-трафик, включая DNS-запросы к системному резолверу и WebRTC-кандидаты, уходит мимо туннеля. Это классический полный leak. `client.toml.example:12` содержит `auto_route = true`, и URI-путь (`ConnectionUri::into_client_config`, `cli/lib.rs:375`) тоже включает его, поэтому уязвимы именно пользователи, создающие конфиг вручную или копирующие пример без последней строки. В `README.md:125` флаг `--auto-route` подан как опция, а не обязательный минимум.

**Вектор атаки / сценарий воспроизведения.** Пользователь пишет минимальный `client.toml` из четырёх полей, запускает `sudo kestrel --config client.toml`, видит «kestrel connected», открывает `https://ifconfig.me` — IP остаётся провайдерским; `dnsleaktest.com` показывает локальный DNS. Kill-switch отсутствует, при обрыве соединения трафик продолжает идти напрямую.

**Проблемный фрагмент кода.**
```rust
// crates/kestrel-cli/src/lib.rs:173-179
    pub fallback_addr: String,
    #[serde(default)]
    pub assign_ip_from_server: bool,
    #[serde(default)]
    pub udp_port_range: Option<[u16; 2]>,
    #[serde(default)]
    pub auto_route: bool,
```
```rust
// crates/kestrel-cli/src/bin/kestrel.rs:241-249
    let _route_guard = if cfg.auto_route {
        let mut g = RouteGuard::empty();
        if let Err(e) = g.apply_client(&server.ip().to_string(), &cfg.tun_name) {
            die(e);
        }
        Some(g)
    } else {
        None
    };
```

**Патч (исправление).** Инверсия дефолта с явным, осознанным opt-out:
```rust
// crates/kestrel-cli/src/lib.rs
    /// Kill-switch is mandatory by default; disabling it is an explicit,
    /// unsafe opt-in (`--no-auto-route`) that must be acknowledged.
    #[serde(default = "default_true")]
    pub auto_route: bool,

fn default_true() -> bool { true }
```
```rust
// crates/kestrel-cli/src/lib.rs: validate_client
    if !c.auto_route {
        return Err(ConfigError::Format(
            "auto_route=false disables the kill-switch; use --no-auto-route explicitly".into(),
        ));
    }
```
```rust
// crates/kestrel-cli/src/bin/kestrel.rs: Args
    #[arg(long, conflicts_with = "auto_route")]
    no_auto_route: bool,
// сразу после загрузки cfg:
    if args.no_auto_route {
        cfg.auto_route = false;
        eprintln!("WARNING: kill-switch disabled — traffic may leak on tunnel failure");
    }
```
Обновить `client.toml.example` комментарий и `README.md:123-130`, чтобы `--auto-route` не выглядел необязательным.

---

### [HIGH-04] Восстановление `accept_ra` записано неверно: sysctl навсегда остаётся отключённым на клиентской машине

- **Сторона / Компонент:** Клиент; `crates/kestrel-cli/src/lib.rs:592-602`, `:664-681`, `:646-662`.
- **Категория:** Routing / OS integration / Persistence.

**Детальный разбор.** `Self::run(&["sysctl", "-q", key])` возвращает **полную строку** вида `net.ipv6.conf.wlan0.accept_ra = 1` (проверено на хосте: `sysctl -q net.ipv6.conf.all.accept_ra` → `net.ipv6.conf.all.accept_ra = 1`). Код сохраняет её как `old` и затем формирует команду `sysctl -qw {key}={old}`, то есть `sysctl -qw net.ipv6.conf.wlan0.accept_ra=net.ipv6.conf.wlan0.accept_ra = 1`. Это некорректное присваивание: `sysctl` его отвергает. Аналогично:
- `register_panic_undo(&sysctl_set(&key, &old))` (`cli/lib.rs:595`) сохраняет ту же невалидную команду;
- `Drop` (`cli/lib.rs:669-671`) повторяет `format!("{key}={old}")`;
- stamp `/run/kestrel/{tun}.accept_ra` (`cli/lib.rs:599-600`) содержит ту же строку, и `cleanup_kill_switch()` (`cli/lib.rs:658-660`) выполняет `sysctl -qw <мусор>` — тоже безуспешно.

В серверной ветке `apply_server():622` значение извлекается правильно (`.split('=').nth(1)`), что подтверждает: клиентская ветка — ошибка, а не намеренный формат. Последствие: после выхода/паники/SIGKILL `accept_ra` остаётся `0`, IPv6 SLAAC/R A перестаёт работать на сетевом интерфейсе пользователя до перезагрузки —постоянное изменение состояния ОС, не откатываемое ни одним из четырёх механизмов.

**Вектор атаки / сценарий воспроизведения.** Запустить клиента с `--auto-route`, дождаться `accept_ra=0`, выйти через SIGINT, проверить `sysctl net.ipv6.conf.<dev>.accept_ra` — значение остаётся 0;/systemd `ExecStopPost` и `--cleanup-tun` тоже не помогают.

**Проблемный фрагмент кода.**
```rust
// crates/kestrel-cli/src/lib.rs:592-602
        let key = format!("net.ipv6.conf.{dev}.accept_ra");
        let old = Self::run(&["sysctl", "-q", &key]).unwrap_or_else(|_| "1".into());
        Self::run(&["sysctl", "-qw", &format!("{key}=0")])?;
        register_panic_undo(&sysctl_set(&key, &old));
        let _ = std::fs::create_dir_all("/run/kestrel");
        let stamp = format!("/run/kestrel/{tun}.accept_ra");
        let _ = std::fs::write(&stamp, format!("{key}={old}\n"));
```

**Патч (исправление).**
```rust
// crates/kestrel-cli/src/lib.rs — добавить хелпер и использовать в apply_client/apply_server
    fn sysctl_value(key: &str, default: &str) -> String {
        Self::run(&["sysctl", "-q", key])
            .ok()
            .and_then(|line| line.rsplit_once('=').map(|(_, v)| v.trim().to_string()))
            .unwrap_or_else(|| default.to_string())
    }

// apply_client:592-602
        let key = format!("net.ipv6.conf.{dev}.accept_ra");
        let old = Self::sysctl_value(&key, "1"); // только значение, без имени ключа
        Self::run(&["sysctl", "-qw", &format!("{key}=0")])?;
        ...
        let _ = std::fs::write(&stamp, format!("{key}={old}\n"));
```
После этого `sysctl -qw <kv.trim()>` в `cleanup_kill_switch()` и `format!("{key}={old}")` в `Drop` станут корректными. Добавить регрессионный тест с мок-выводом sysctl.

---

### [HIGH-05] Миграция `0x4D` привязана только к source IP TCP: client за CGNAT может захватить адрес другого клиента

- **Сторона / Компонент:** Сервер; `crates/kestrel-cli/src/bin/kestreld.rs:450-495`, `crates/kestrel-transport/src/lib.rs:110-115`, `:1490-1509`.
- **Категория:** Multi-Tenant Isolation / Spoofing.

**Детальный разбор.** Клиент при failover seals `Migration` новым session-ключом с `aad = migrate_aad(new_cid, seq)` — в AAD **нет `old_cid`**, нет адреса и нет подтверждения ключом старой сессии. Сервер проверяет только: (1) AEAD новым cid (`kestreld.rs:453-459`), (2) `old_cid` не в inactive list, (3) `addr_of(old_cid).ip() == bound_addr` — IP источника TCP-соединения (`:466-475`). Если два клиента находятся за одним NAT/CGNAT (мобильные операторы, офис), IP совпадает, и любой из них может указать `old_cid` жертвы. После этого сервер перепривязывает `assigned` IP и `AllowedIps::add_host` от старого cid к атакующему (`:476-494`), то есть нисходящий трафик жертвы и её туннельный адрес переходят к злоумышленнику. В `docs/TECH_DEBT.md:139-141` риск признан («weak behind shared CGNAT»), но не устранён.

**Вектор атаки / сценарий воспроизведения.** Клиенты A и B за одним NAT. B открывает TCP-failover со своим валидным PSK/сессией, но в `0x4D` указывает `old_cid = cid_A`. Проверка IP проходит (оба `203.0.113.10`). Сервер удаляет запись `10.0.0.2 → cid_A` и вставляет `10.0.0.2 → cid_B`. Traffic A направляется в сессию B; A теряет-connectivity.

**Проблемный фрагмент кода.**
```rust
// crates/kestrel-cli/src/bin/kestreld.rs:466-475
                        let old_addr = t.lock().await.addr_of(old_cid);
                        let stale = t.lock().await.inactive_since(PEER_TTL).contains(&old_cid);
                        let bound = match (bound_addr, old_addr) {
                            (Some(a), Some(b)) => a == b.ip(),
                            _ => false,
                        };
                        let fresh = !stale;
                        if !bound || !fresh {
                            break;
                        }
```
```rust
// crates/kestrel-transport/src/lib.rs:111-115
pub fn migrate_aad(conn_id: u64, seq: u64) -> Vec<u8> {
    let mut out = conn_id.to_be_bytes().to_vec();
    out.extend_from_slice(&seq.to_be_bytes());
    out
}
```

**Патч (исправление).** Краткосрочный безопасный фильтр (запрещает усыновление при разделённом IP; ломает только миграцию за общим NAT, но убирает уязвимость):
```rust
// kestreld.rs, сразу после b/check `fresh`
                        let shared_ip_peers = {
                            let guard = match t.lock().await.peers.read() { Ok(v) => v, Err(_) => break };
                            guard.values()
                                .filter(|p| p.addr.ip() == bound_addr.unwrap_or_else(|| "0.0.0.0".parse().unwrap()))
                                .count()
                        };
                        if shared_ip_peers > 1 {
                            // More than one live peer behind this source IP:
                            // source-IP binding cannot identify the owner.
                            break;
                        }
```
Полное решение (рекомендуется до релиза): включить `old_cid` в AAD и потребовать второе доказательство, запечатанное ключом **старой** сессии: `migrate_aad(old_cid, new_cid, seq_old, seq_new)` с проверкой `old_session.open_raw()` на сервере; клиент добавляет это доказательство в `maybe_failover()` до замены `self.session` (`transport/lib.rs:1519`). Также ввести уникальный random nonce в кадр, чтобы replay старой миграции не работала.

---

### [HIGH-06] Bloom-фильтр реплеев использует 256 бит вместо 16 384: легитимные хендшейки падают в decoy при обычной нагрузке

- **Сторона / Компонент:** Stealth (сервер); `crates/kestrel-stealth/src/lib.rs:449-536`, особенно `:476-499`.
- **Категория:** DoS / Anti-DPI / Availability.

**Детальный разбор.** Проектная документация (`stealth/lib.rs:26-28`, `README.md:60-61`) обещает «два поколения по 16 384 бита». Фактически `positions()` computes word индекс `p = u32(hash[4i..]) % BLOOM_WORDS` (0..255), а `seen_in()/insert_in()` используют бит `p & 63`. То есть для каждого word-индекса ровно **один** бит (`p % 64` детерминированно равен индексу), и суммарно доступно 256 various (word,bit) пар, а не 16 384. Проверено перебором 100 000 хешей: 256 уникальных word-индексов, 256 уникальных пар. При 4 хешах на запись대로 вероятность ложного срабатывания после n authentic-handshake в 45-секундном поколении: `(1 - e^{-4n/256})^4`; при n=16 ≈ 1,3 %, n=32 ≈ 7 %, n=64 ≈ 40 %. `handle_inner():851-873` при `cache.seen(hash)` или проигрыше `insert_if_new` уходит в `fallback()` → легитимный клиент получает decoy-сертификат вместо VPN. Практический триггер: 30–60 клиентов за одним NAT, одновременно переподключившихся после смены сети, или роящийся реконнект. Дополнительно: из-за коллизий механизм «replay protection» работает за счёт ложных срабатываний, а не по заявленной ёмкости.

**Вектор атаки / сценарий воспроизведения.** Легитимный сценарий без злоумышленника: 40 клиентов одного офиса за NAT переподключаются в течение 45 с → ~40 % из них направляются на `1.1.1.1:443`/decoy и не могут установить туннель; в логах — обычный `fallback`, без явной ошибки.

**Проблемный фрагмент кода.**
```rust
// crates/kestrel-stealth/src/lib.rs:476-499
    fn positions(hash: &[u8; 32]) -> [usize; BLOOM_HASHES] {
        let mut out = [0usize; BLOOM_HASHES];
        for (i, p) in out.iter_mut().enumerate() {
            let off = i * 4;
            let word =
                u32::from_be_bytes([hash.get(off).copied().unwrap_or(0), hash.get(off + 1).copied().unwrap_or(0), hash.get(off + 2).copied().unwrap_or(0), hash.get(off + 3).copied().unwrap_or(0)])
                    as usize;
            *p = word % BLOOM_WORDS;
        }
        out
    }

    fn seen_in(&self, generation: usize, pos: &[usize; BLOOM_HASHES]) -> bool {
        pos.iter().all(|p| self.words.get(generation * BLOOM_WORDS + p).map(|w| w.load(Ordering::Acquire) & (1u64 << (p & 63)) != 0).unwrap_or(false))
    }
```

**Патч (исправление).**
```rust
// crates/kestrel-stealth/src/lib.rs:476-499 — независимые word и bit из разных 32-битных слов
    fn positions(hash: &[u8; 32]) -> [usize; BLOOM_HASHES] {
        let mut out = [0usize; BLOOM_HASHES];
        for (i, p) in out.iter_mut().enumerate() {
            let off = i * 8;
            let word = u32::from_be_bytes([
                hash.get(off).copied().unwrap_or(0),
                hash.get(off + 1).copied().unwrap_or(0),
                hash.get(off + 2).copied().unwrap_or(0),
                hash.get(off + 3).copied().unwrap_or(0),
            ]) as usize % BLOOM_WORDS;
            let bit = u32::from_be_bytes([
                hash.get(off + 4).copied().unwrap_or(0),
                hash.get(off + 5).copied().unwrap_or(0),
                hash.get(off + 6).copied().unwrap_or(0),
                hash.get(off + 7).copied().unwrap_or(0),
            ]) as usize & 63;
            *p = word * 64 + bit; // 16 384 уникальных позиций в поколении
        }
        out
    }

    fn seen_in(&self, generation: usize, pos: &[usize; BLOOM_HASHES]) -> bool {
        pos.iter().all(|p| {
            self.words
                .get(generation * BLOOM_WORDS + p / 64)
                .map(|w| w.load(Ordering::Acquire) & (1u64 << (p % 64)) != 0)
                .unwrap_or(false)
        })
    }

    fn insert_in(&self, generation: usize, pos: &[usize; BLOOM_HASHES]) {
        for p in pos {
            if let Some(w) = self.words.get(generation * BLOOM_WORDS + p / 64) {
                w.fetch_or(1u64 << (p % 64), Ordering::AcqRel);
            }
        }
    }
```
Тест: 16 384 уникальных вставок с уникальными хешами → `seen` должен давать < 1 % FP, а не насыщение после ~64.

---

### [MED-01] AAD не включает адрес: on-path replay может перехватить `peer.addr` и направить нисходящий трафик злоумышленнику

- **Сторона / Компонент:** Сервер / Transport; `crates/kestrel-transport/src/lib.rs:98-108` (комментарий), `:1787-1816`.
- **Категория:** Routing / Replay / Session hijack.

**Детальный разбор.** `data_aad()` намеренно содержит только `flags||conn_id||seq`, чтобы NAT и port-hopping не ломали проверку. `open_data()` после успешного AEAD безусловно делает `if peer.addr != from { peer.addr = from; }`. On-path злоумышленник, перехвативший один валидный датаграм, может отправить его раньше легитимного получателя со своего IP: replay-окно ещё чистое, AEAD проходит, `peer.addr` переписывается. Дальнейшие ответы сервера идут не туда.Конфиденциальность не ломается (трафик зашифрован), но доступность и направление канала нарушаются. В `docs/TECH_DEBT.md:139-141` зафиксировано как известный остаточный риск.

**Вектор атаки / сценарий воспроизведения.** Перехватить пакет seq=N, мгновенно ретранслировать с IP атакующего → сервер обновляет `peer.addr`; оригинальный пакет приходит вторым и получает `Replay`. Нижний канал мёртв до реконнекта/failback.

**Проблемный фрагмент кода.**
```rust
// crates/kestrel-transport/src/lib.rs:1806-1816
        let mut peers = self.peers.write().map_err(|_| TransportError::Lock)?;
        let peer = match peers.get_mut(&conn_id) {
            Some(v) => v,
            None => return Ok(None),
        };
        if peer.addr != from {
            peer.addr = from;
        }
        peer.last_seen = Instant::now();
```

**Патч (исправление).** Требовать подтверждения нового адреса вторым независимым кадром (или Pong-челленджем) до смены `peer.addr`:
```rust
// PeerState: добавить поля
//   pending_addr: Option<(SocketAddr, Instant)>,
//   addr_confirmations: u8,
// в open_data():
        if peer.addr != from {
            let now = Instant::now();
            match peer.pending_addr {
                Some((addr, at)) if addr == from && now.duration_since(at) < Duration::from_secs(5) => {
                    peer.addr_confirmations += 1;
                    if peer.addr_confirmations >= 2 {
                        peer.addr = from;
                        peer.pending_addr = None;
                        peer.addr_confirmations = 0;
                    }
                }
                _ => {
                    peer.pending_addr = Some((from, now));
                    peer.addr_confirmations = 1;
                }
            }
        }
```
Более сильное решение — включить IP-адрес в AAD с NAT-aware exception (отдельный `migrate`-челлендж).

---

### [MED-02] `establish()` и `maybe_failover()` не имеют внутреннего таймаута: клиент может зависнуть навсегда

- **Сторона / Компонент:** Клиент; `crates/kestrel-cli/src/bin/kestrel.rs:62`, `crates/kestrel-cli/src/lib.rs:439-453`, `crates/kestrel-transport/src/lib.rs:1432-1460`.
- **Категория:** Reliability / Hang.

**Детальный разбор.** `TcpStream::connect(server)` в `establish()` вызывается без `tokio::time::timeout`; `read_exact_timeout()` даёт 5 с на каждое чтение, но `read_tls_record` + `read_assign_frame` — до 4 чтений (20 с) плюс неограниченный connect. `ClientTransport::maybe_failover()` (`transport/lib.rs:1436`) тоже делает `TcpStream::connect(self.server_tcp).await` без дедлайна и четыре `read_exact_checked()` без таймаута. Вызывающие оборачивают его в 8-секундный `timeout` (`kestrel.rs:344,384`), но это отменяет future, оставляя полуоткрытый TCP-сокет и частично обновлённое состояние (`CON-11` в `docs/TECH_DEBT.md:134-135`). При SYN-blackhole (DPI, который дропает, а не RST) `reconnect()` (`kestrel.rs:86-112`) может никогда не вернуться — переподключение встаёт.

**Вектор атаки / сценарий воспроизведения.** Цензор дропает SYN на TCP :58321; перезапуск клиента или смерть TCP-fallback → `establish()` висит в connect, kill-switch остаётся включённым, но туннель не восстанавливается.

**Проблемный фрагмент кода.**
```rust
// crates/kestrel-cli/src/bin/kestrel.rs:62
    let mut stream = TcpStream::connect(server).await.map_err(|e| e.to_string())?;
```
```rust
// crates/kestrel-transport/src/lib.rs:1436-1443
        let stream = TcpStream::connect(self.server_tcp).await?;
        stream.set_nodelay(true)?;
        let (ch, offer) = build_client_hello(server_ek, cfg, kestrel_stealth_now())?;
        let mut s = stream;
        s.write_all(&ch).await?;
        let head = read_exact_checked(&mut s, 5).await?;
```

**Патч (исправление).**
```rust
// kestrel.rs:62
    let mut stream = tokio::time::timeout(Duration::from_secs(8), TcpStream::connect(server))
        .await
        .map_err(|_| "TCP connect timeout".to_string())?
        .map_err(|e| e.to_string())?;
```
```rust
// transport/lib.rs:1436 —.internal deadline на весь failover
    let connect = tokio::time::timeout(Duration::from_secs(8), TcpStream::connect(self.server_tcp)).await;
    let stream = match connect {
        Ok(Ok(v)) => v,
        Ok(Err(e)) => return Err(TransportError::Io(e)),
        Err(_) => return Err(TransportError::Timeout),
    };
    // обернуть последующие read_exact_checked в tokio::time::timeout(Duration::from_secs(8), ...)
```

---

### [MED-03] Серверный systemd-unit не имеет rollback-хука для SIGKILL/OOM

- **Сторона / Компонент:** Сервер / deploy; `deploy/kestreld.service` (24 строки), `scripts/install.sh:143-165` (генерируемый unit), `crates/kestrel-cli/src/lib.rs:620-636` (`apply_server`).
- **Категория:** Kill-switch / Persistence.

**Детальный разбор.** Клиентский unit содержит `ExecStopPost=/usr/local/bin/kestrel --cleanup-tun kestrel0`, а серверный — нет. `RouteGuard::apply_server()` включает `net.ipv4.ip_forward=1`, `net.ipv6.conf.all.forwarding=1` и создаёт `table inet kestrel_nat`. При SIGTERM/SIGINT `Drop` откатывает всё, но при SIGKILL/OOM/панике до установки hook (`install_panic_hook` стоит в `main:89`, а `apply_server` вызывается позже — hook есть, но SIGKILL его не exec'ует) состояние остаётся: сервер продолжает форвардить и NAT'ить трафик после смерти демона. `RELEASE.md:12` требует rollback-дрилля, но покрывает только SIGTERM/SIGINT.

**Проблемный фрагмент кода.**
```ini
# deploy/kestreld.service
[Service]
Type=simple
KillSignal=SIGINT
User=root
Group=root
ExecStart=/usr/local/bin/kestreld --config /etc/kestrel/server.toml
...
# ExecStopPost отсутствует
```

**Патч (исправление).** Добавить в `kestreld` подкоманду очистки и хуки в оба unit-файла:
```rust
// crates/kestrel-cli/src/bin/kestreld.rs: Args
    #[arg(long)]
    cleanup: bool,
// в main сразу после parse:
    if args.cleanup {
        let _ = Command::new("nft").args(["delete", "table", "inet", "kestrel_nat"]).status();
        if let Ok(v) = std::fs::read_to_string("/run/kestrel/server.forwarding") {
            for line in v.lines() {
                let _ = Command::new("sysctl").args(["-qw", line]).status();
            }
            let _ = std::fs::remove_file("/run/kestrel/server.forwarding");
        }
        return;
    }
// в apply_server(): записать старые значения в /run/kestrel/server.forwarding
```
```ini
ExecStopPost=/usr/local/bin/kestreld --cleanup
```
(в `scripts/install.sh` — такой же `ExecStopPost` с `${PREFIX}/bin/kestreld --cleanup`).

---

### [MED-04] `cleanup_kill_switch()` не удаляет маршрут `/32` к серверу и не откатывает `resolvectl`

- **Сторона / Компонент:** Клиент; `crates/kestrel-cli/src/lib.rs:579-617`, `:646-662`.
- **Категория:** Kill-switch / Persistence.

**Детальный разбор.** `apply_client()` добавляет `ip route replace {server_ip}/32 via {gw} dev {dev}` (`:585`) и `resolvectl dns/domain` (`:610-615`). `Drop`/panic-undo эти изменения откатывают, но аварийный путь `cleanup_kill_switch()` (предназначенный именно для SIGKILL/OOM, `:639-641`) удаляет только 4 split-маршрута и таблицу `kestrel_kill` и восстанавливает `accept_ra`. Остаются: статический host-route `/32` и постоянная DNS-конфигурация `systemd-resolved` для интерфейса `kestrel0`. Это не прямая утечка (удалённый TUN не маршрутизирует), но нарушает обещание «idempotent kill-switch rollback» и может сломать последующее подключение к тому же серверу через другой интерфейс.

**Проблемный фрагмент кода.**
```rust
// crates/kestrel-cli/src/lib.rs:646-662
pub fn cleanup_kill_switch(tun: &str) {
    let routes = vec![
        vec!["ip", "route", "del", "0.0.0.0/1", "dev", tun],
        vec!["ip", "route", "del", "128.0.0.0/1", "dev", tun],
        vec!["ip", "-6", "route", "del", "::/1", "dev", tun],
        vec!["ip", "-6", "route", "del", "8000::/1", "dev", tun],
    ];
    ...
    let _ = Command::new("nft").args(["delete", "table", "inet", "kestrel_kill"]).status();
    ...
}
```

**Патч (исправление).** Писать снимок в `/run/kestrel/{tun}.state` при применении (server_ip + флаг resolvectl) и читать его в cleanup:
```rust
pub fn cleanup_kill_switch(tun: &str) {
    let state_path = format!("/run/kestrel/{tun}.state");
    if let Ok(state) = std::fs::read_to_string(&state_path) {
        for line in state.lines() {
            if let Some(ip) = line.strip_prefix("server=") {
                let _ = Command::new("ip")
                    .args(["route", "del", &format!("{ip}/32")])
                    .status();
            }
        }
        let _ = Command::new("resolvectl").args(["revert", tun]).status();
        let _ = std::fs::remove_file(&state_path);
    }
    // ... существующая очистка ...
}
```

---

### [MED-05] Пул из 253 адресов исчерпывается, а `alloc_ip()` может выдать серверу его собственный адрес

- **Сторона / Компонент:** Сервер; `crates/kestrel-cli/src/bin/kestreld.rs:69-83`, `:387-399`.
- **Категория:** DoS / IP exhaustion / Config pitfall.

**Детальный разбор.** `alloc_ip()` перебирает `2..=254` и не исключает `base_ip`. При стандартном `tun_ip = 10.0.0.1` это безопасно, но если оператор поставит `tun_ip = 10.0.0.5`, пятый клиент получит `10.0.0.5` — адрес самого сервера (дубликат в том же /24), что ломает маршрутизацию и обход ACL. При 253 одновременных сессиях `alloc_ip()` возвращает `None`, хендшейк молча обрывается (`return` на `:397`) — аутентифицированный клиент может держать 253 сессий 180 с (`PEER_TTL`) и блокировать всех новых. `hs_sem=256` не помогает: лимит адресов жёстче.

**Пробblemный фрагмент кода.**
```rust
// crates/kestrel-cli/src/bin/kestreld.rs:74-83
fn alloc_ip(base: Ipv4Addr, used: &HashMap<Ipv4Addr, u64>) -> Option<Ipv4Addr> {
    let oct = base.octets();
    for last in 2u8..=254 {
        let ip = Ipv4Addr::new(oct[0], oct[1], oct[2], last);
        if !used.contains_key(&ip) {
            return Some(ip);
        }
    }
    None
}
```

**Патч (исправление).**
```rust
fn alloc_ip(base: Ipv4Addr, used: &HashMap<Ipv4Addr, u64>) -> Option<Ipv4Addr> {
    if base.octets()[3] == 0 || base.octets()[3] > 254 {
        return None;
    }
    let oct = base.octets();
    for last in 2u8..=254 {
        if last == oct[3] {
            continue; // never hand out the server's own address
        }
        let ip = Ipv4Addr::new(oct[0], oct[1], oct[2], last);
        if !used.contains_key(&ip) {
            return Some(ip);
        }
    }
    None
}
```
Плюс: добавить per-IP/per-PSK лимит активных сессий и явный лог/счётчик при исчерпании, чтобы оператор видел причину отказа.

---

### [MED-06] `key_index` накапливает устаревшие hint'ы при каждом рекее и не очищается при удалении пира

- **Сторона / Компонент:** Сервер / Transport; `crates/kestrel-transport/src/lib.rs:1633-1638`, `:1728-1730`, `:1924-1931`, `:1986-1988`.
- **Категория:** Memory / DoS / Performance.

**Детальный разбор.** `register()` добавляет `hdr_hint → cid` в `key_index`. Каждый `handle_datagram()` рекей и `prepare_rekey()` добавляют **новый** hint (`idx.entry(key_hint(&new_key)).or_default().push(cid)`), но старый hint не удаляется. `remove_if_inactive()` удаляет только `key_hint(&v.hdr_key)` текущей эпохи. После N рекеев за одним cid в индексе висят N записей; `unmask_peer()` для каждого совпавшего/hint'а перебирает кандидатов и делает по две BLAKE3-проверки. При долгоживущих сессиях (2²⁰ пакетов на эпоху) это медленно растёт, но при частых переподключениях с разными master-секретами (каждый хендшейк — новый hint) и 253 пирах индекс содержит историю всех когда-либо зарегистрированных сессий: неограниченный рост памяти и O(история) работу на каждый входящий датаграм.

**Пробblemный фрагмент кода.**
```rust
// crates/kestrel-transport/src/lib.rs:1728-1730
            if let Ok(mut idx) = self.key_index.write() {
                idx.entry(key_hint(&new_key)).or_default().push(hdr.conn_id);
            }
```
```rust
// crates/kestrel-transport/src/lib.rs:1924-1931
        if let (Some(hint), Ok(mut idx)) = (hint, self.key_index.write())
            && let Some(ids) = idx.get_mut(&hint)
        {
            ids.retain(|id| *id != conn_id);
            if ids.is_empty() {
                idx.remove(&hint);
            }
        }
```

**Патч (исправление).** Хранить в `PeerState` все активные hint'ы эпохи и удалять все при rekey/teardown:
```rust
// PeerState: добавить `pub hints: Vec<[u8; KEY_HINT_LEN]>`
// register: hints = vec![hdr_hint]
// при каждом rekey (handle_datagram, prepare_rekey):
        if let Ok(mut idx) = self.key_index.write()
            && let Ok(mut peers) = self.peers.write()
            && let Some(p) = peers.get_mut(&hdr.conn_id)
        {
            for old_hint in p.hints.drain(..) {
                if let Some(ids) = idx.get_mut(&old_hint) {
                    ids.retain(|id| *id != hdr.conn_id);
                    if ids.is_empty() { idx.remove(&old_hint); }
                }
            }
            p.hints.push(key_hint(&new_key));
            idx.entry(key_hint(&new_key)).or_default().push(hdr.conn_id);
        }
// remove_if_inactive: удалять все p.hints, а не только текущий
```

---

### [MED-07] Не реализованы два триггера реконнекта: устойчивые потери >90 % и `SIGUSR1`

- **Сторона / Компонент:** Клиент; `crates/kestrel-cli/src/bin/kestrel.rs:269-395`; остаточный пункт `AUDIT.md:128-137`.
- **Категория:** Reliability / Reconnect.

**Детальный разбор.** Реализованы только `TcpDisconnected` и три подряд `Crypto(Aead|Replay)` (`kestrel.rs:363-377`). В `tick` (`kestrel.rs:380-390`) `loss_ratio() > 0.20` вызывает **failover в TCP**, но не reconnect. Если оба транспорта деградируют (UDP 100 % loss, TCP тоже не проходит), клиент остаётся в TCP_FALLBACK до 30-секундного `recv_once` таймера; сценарий «потери >90 % дольше 30 с» из оригинального аудита не покрыт. `SIGUSR1` для ручного реконнекта не обрабатывается (только SIGINT/SIGTERM через `signal`).

**Пробblemный фрагмент кода.**
```rust
// crates/kestrel-cli/src/bin/kestrel.rs:380-390
            _ = tick.tick() => {
                let mut t = transport.lock().await;
                t.maybe_hop(Duration::from_millis(50));
                if (t.loss_ratio() > 0.20 || t.udp_blocked()) && !t.on_tcp() {
                    match tokio::time::timeout(Duration::from_secs(8), t.maybe_failover(&ek, &scfg)).await {
                        Ok(Ok(_)) => {}
                        Ok(Err(e)) => eprintln!("failover: {e:?}"),
                        Err(_) => eprintln!("failover: timed out"),
                    }
                }
            }
```

**Патч (исправление).**
```rust
// добавить рядом с term:
    let mut usr1 = signal(SignalKind::user_defined1()).ok();
    let mut severe_loss_since: Option<Instant> = None;
// в select!:
            _ = terminated(&mut usr1) => {
                reconnect(&transport, server, &ek, &scfg, &cfg, &tun, verbose).await;
            }
            _ = tick.tick() => {
                let mut t = transport.lock().await;
                let loss = t.loss_ratio();
                if loss > 0.90 {
                    let since = *severe_loss_since.get_or_insert_with(Instant::now);
                    if since.elapsed() > Duration::from_secs(30) {
                        drop(t);
                        reconnect(&transport, server, &ek, &scfg, &cfg, &tun, verbose).await;
                        severe_loss_since = None;
                        continue;
                    }
                } else {
                    severe_loss_since = None;
                }
                // ... существующий failover ...
            }
```

---

### [MED-08] Память FEC на пира и 64 КБ аллокация до аутентификации TCP-кадра

- **Сторона / Компонент:** Сервер / Transport; `crates/kestrel-transport/src/lib.rs:20`, `:336-405`, `:757-768`, `:770-821`.
- **Категория:** DoS / Memory.

**Детальный разбор.** `MAX_FEC_GROUPS = 64`, каждая группа — 8 × 2048 B данных + lengths/xor ≈ 16,5 КБ → ~1,05 МБ на пира только в `FecDecoder`. При 253 аутентифицированных клиентах — ~270 МБ. Дополнительно `spawn_tcp_reader()` читает `rec_len` из недоверенного (но post-handshake, т.е. от аутентифицированного пира) TCP-потока и делает `vec![0u8; n]` для `n` до 65 535; 64 слота канала × 64 КБ ≈ 4 МБ на пира. Плюс каждый вызов `prepare_send`/`handle_datagram` копирует `BytesMut(2048)` (`kestreld.rs:162-163`). Аadget: `fuzz`-таргеты не ветвят на эти границы. `docs/TECH_DEBT.md:136-138` упоминает ~9 МБ/пир как «theoretical edge case», но реальный pre-auth surface — 16 КБ TCP чтение (`StealthServer::handle_inner`, `stealth/lib.rs:810-827`) + 64 semaphore.

**Пробblemный фрагмент кода.**
```rust
// crates/kestrel-transport/src/lib.rs:757-768
async fn read_exact_checked<R: AsyncReadExt + Unpin>(r: &mut R, n: usize) -> Result<Vec<u8>, TransportError> {
    let mut b = vec![0u8; n];
    ...
}
```
```rust
// crates/kestrel-transport/src/lib.rs:783-788
            let body = match tokio::time::timeout(Duration::from_secs(180), read_exact_checked(&mut r, rec_len)).await {
```

**Патч (исправление).** Ограничить `rec_len` сверху размером TLS application record (16384 + 5) и снизить FEC-бюджет:
```rust
// spawn_tcp_reader, после rec_len:
            if rec_len > 16_384 {
                break;
            }
```
```rust
// ServerTransport::handle_datagram / ClientTransport::process_payload
    const MAX_FEC_BYTES_PER_PEER: usize = 256 * 1024;
    // в FecDecoder::touch(): удалять старые группы, пока
    //   data.values().map(|slots| slots.iter().filter_map(|s| s.as_ref().map(|v| v.len())).sum::<usize>())
    //   + fec.values().map(Vec::len).sum::<usize>() <= MAX_FEC_BYTES_PER_PEER
```

---

### [LOW-01] Секреты в `#[derive(Debug)]` структур конфигурации

- **Сторона / Компонент:** Клиент / Stealth; `crates/kestrel-stealth/src/lib.rs:54-69`, `crates/kestrel-cli/src/lib.rs:118-179`.
- **Категория:** Secret handling.

**Детальный разбор.** `StealthConfig` (поле `stealth_psk: [u8; 32]`) и `ServerConfig`/`ClientConfig` (`stealth_psk: String`, `server_seed_hex: String`, `server_ek_b64` — публичный) выводят `Debug`. В текущем production-коде `{:?}` применён к `ConfigError`, `PEER_TTL` и `TransportError` (`die()` в обоих bin), но не к конфигурам — прямой утечки нет. Однако это латентный риск: любой будущий `eprintln!("{cfg:?}")` или `map_err(|e| format!("{cfg:?}"))` печатает seed и PSK. Для сравнения: `Zeroizing<T>` в `zeroize 1.9.2` реализует `Debug` как `finish_non_exhaustive()` (проверено в исходниках), поэтому `Session`/`Cipher` здесь безопасны.

**Пробblemный фрагмент кода.**
```rust
// crates/kestrel-stealth/src/lib.rs:54-59
#[derive(Clone, Debug)]
pub struct StealthConfig {
    pub sni: String,
    /// Pre-shared 32-byte secret from the connection URI/config (not the public EK).
    pub stealth_psk: [u8; 32],
```

**Патч (исправление).**
```rust
// скрыть секрет в Debug, оставив Clone/serde как есть
impl std::fmt::Debug for StealthConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StealthConfig")
            .field("sni", &self.sni)
            .field("stealth_psk", &"[REDACTED]")
            .field("alpn", &self.alpn)
            .field("fallback_addr", &self.fallback_addr)
            .finish_non_exhaustive()
    }
}
```
Аналогично для `ServerConfig`/`ClientConfig` (поля `*_psk`, `server_seed_hex` заменить на `"[REDACTED]"`), либо обернуть их в `Zeroizing<String>`.

---

### [LOW-02] `check_config_mode()` сообщает «0600», но принимает 0700 и не проверяет владельца

- **Сторона / Компонент:** Клиент; `crates/kestrel-cli/src/lib.rs:243-253`.
- **Категория:** Local security.

**Детальный разбор.** Условие `mode & 0o077 != 0` разрешает `0700` при тексте ошибки «config must be 0600». Дополнительно: файл с 0700, принадлежащий другому пользователю (в /etc/kestrel с правами 0755-root это невозможно, но при пользовательском конфиге — возможно), будет принят. Проверка `metadata()` следует по symlink.

**Пробblemный фрагмент кода.**
```rust
// crates/kestrel-cli/src/lib.rs:243-253
        let mode = std::fs::metadata(path).map_err(|e| ConfigError::Format(e.to_string()))?.permissions().mode();
        if mode & 0o077 != 0 {
            return Err(ConfigError::Format("config must be 0600 (no group/world access)".into()));
        }
```

**Патч (исправление).**
```rust
        let meta = std::fs::symlink_metadata(path).map_err(|e| ConfigError::Format(e.to_string()))?;
        if meta.file_type().is_symlink() {
            return Err(ConfigError::Format("config must be a regular file, not a symlink".into()));
        }
        let mode = meta.permissions().mode() & 0o777;
        if mode != 0o600 {
            return Err(ConfigError::Format(format!("config must be 0600, got {mode:04o}")));
        }
```

---

### [LOW-03] `cargo fmt --check` падает, хотя документация и PR-шаблон требуют его

- **Сторона / Компонент:** Build/CI; `rustfmt.toml`, `CONTRIBUTING.md:16`, `.github/PULL_REQUEST_TEMPLATE.md:15`, `.github/workflows/release.yml`.
- **Категория:** Build hygiene.

**Детальный разбор.** Прогон `cargo fmt --all -- --check` выдаёт diff (например, `crates/kestrel-cli/src/lib.rs:260`: однострочные `load_server`/`load_client` должны быть многострочными). `release.yml` запускает `cargo test`, `clippy -D warnings`, `check_loc`, fuzz, coverage, shellcheck, tokei — но **не** `cargo fmt --check`. `docs/TECH_DEBT.md:103-106` заявляет, что fmt «намеренно не применяется», а `CONTRIBUTING.md:16` — что «enforced since v3.0.0». Противоречие и невыполняемое требование к контрибьюторам.

**Патч (исправление).** Выполнить `cargo fmt --all` однокоммитом (или убрать требование из CONTRIBUTING/PR-шаблона) и добавить в CI:
```yaml
      - name: rustfmt
        run: cargo fmt --all -- --check
```

---

### [LOW-04] Незавершённая TLS-запись удерживается 5 с и молча закрывается — timing-оракул между путями

- **Сторона / Компонент:** Stealth (сервер); `crates/kestrel-stealth/src/lib.rs:806-845`.
- **Категория:** Anti-DPI / Timing.

**Детальный разбор.** `handle_inner()` для байт, начинающихся с `0x16`, ждёт полную запись `5 + len` до `read_timeout = 5 с`; при таймауте возвращает `StealthError::Timeout` (тихий close). Мусор/HTTP и `0x16` с `len > 16384` релеятся немедленно (`:829-843`). `phase_jitter()` (40–80 мс) применяется к обоим путям (`:845`), но разница 5 с vs ~50 мс остаётся. Реальный TLS-сервер тоже ждёт запись, поэтому это не прямое различение Kestrel от HTTPS,however для «partial TLS» зондирование даёт ответ о том, что сервер разбирает TLS-структуру. В `THREAT_MODEL.md:42-43` риск признан.

**Пробblemный фрагмент кода.**
```rust
// crates/kestrel-stealth/src/lib.rs:812-817
            let n = match tokio::time::timeout(self.cfg.read_timeout, stream.read(&mut chunk)).await {
                Ok(Ok(v)) => v,
                Ok(Err(e)) => return Err(StealthError::Io(e)),
                Err(_) => return Err(StealthError::Timeout),
            };
```

**Патч (исправление).** При таймауте незавершённой TLS-записи переключаться на `fallback()` с уже прочитанными байтами вместо `Err(Timeout)`:
```rust
                Err(_) => {
                    if first.first().copied() == Some(0x16) && !first.is_empty() {
                        return self.fallback(stream, first).await;
                    }
                    return Err(StealthError::Timeout);
                }
```
(с сохранением per-IP лимита и 300-секундного общего дедлайна).

---

### [LOW-05] `wrap_app_data()` детерминированная длина и нулевое заполнение

- **Сторона / Компонент:** Stealth; `crates/kestrel-stealth/src/lib.rs:639-663`.
- **Категория:** Anti-DPI / Wire profile.

**Детальный разбор.** `target = 900 + (frame.len() % 481)`, затем `target.max(frame.len() + 2)`. Длина записи — детерминированная функция длины кадра (не случайный jitter, как заявлено в комментарии `vision padding`), а заполнение — нули. Пассивный наблюдатель может вычислить `frame.len() mod 481` и точно длину для кадров > 1378 B. Для UDP-кадров с MTU 1340 это даёт узкий набор размеров 900–1380 и слабый, но стабильный отпечаток. `unwrap_app_data()` не проверяет `len == record.len()-5`, но `get(5..5+len)` защищает от выхода за границы.

**Пробblemный фрагмент кода.**
```rust
// crates/kestrel-stealth/src/lib.rs:641-650
pub fn wrap_app_data(frame: &[u8]) -> Vec<u8> {
    let mut target = 900usize + (frame.len() % 481);
    target = target.max(frame.len() + 2);
    let mut out = Vec::with_capacity(5 + target);
    out.push(APP_DATA_TYPE);
    out.extend_from_slice(&0x0303u16.to_be_bytes());
    out.extend_from_slice(&u16::try_from(target).unwrap_or(u16::MAX).to_be_bytes());
    out.extend_from_slice(&u16::try_from(frame.len()).unwrap_or(u16::MAX).to_be_bytes());
    out.extend_from_slice(frame);
    out.resize(5 + target, 0);
    out
}
```

**Патч (исправление).**
```rust
pub fn wrap_app_data(frame: &[u8]) -> Vec<u8> {
    let mut jitter = [0u8; 2];
    if getrandom::fill(&mut jitter).is_err() {
        jitter = [0; 2];
    }
    let r = u16::from_be_bytes(jitter) as usize % 481;
    let mut target = 900 + r;
    target = target.max(frame.len() + 2);
    let mut out = Vec::with_capacity(5 + target);
    out.push(APP_DATA_TYPE);
    out.extend_from_slice(&0x0303u16.to_be_bytes());
    out.extend_from_slice(&u16::try_from(target).unwrap_or(u16::MAX).to_be_bytes());
    out.extend_from_slice(&u16::try_from(frame.len()).unwrap_or(u16::MAX).to_be_bytes());
    out.extend_from_slice(frame);
    if getrandom::fill(&mut jitter).is_err() { jitter = [0; 2]; }
    out.resize(5 + target, jitter[0]); // CR/data-заполнение вместо нулей
    out
}
```

---

### [LOW-06] `fallback_host` из конфига не валидируется (потенциальный SSRF при компрометации конфига)

- **Сторона / Компонент:** Stealth / Клиент; `crates/kestrel-stealth/src/lib.rs:888-897`, `crates/kestrel-cli/src/lib.rs:380-389`.
- **Категория:** SSRF / Config.

**Детальный разбор.** Для `fallback_addr`, не являющегося `auto` и не парсящегося как `SocketAddr`, значение сохраняется в `fallback_host` и передаётся напрямую в `TcpStream::connect(target.as_str())`. `safe_fallback_target()` (защита от IP literals/reserved ranges/DNS-rebinding) вызывается **только** в ветке `fallback_sni`. Операторская ошибка (`fallback_addr = "169.254.169.254:80"`) приведёт к релею проб цензора в metadata. Угроза требует доступа к конфигу (локальный злоумышленник/админ), поэтому LOW.

**Пробblemный фрагмент кода.**
```rust
// crates/kestrel-stealth/src/lib.rs:890-897
        let target = if self.cfg.fallback_sni {
            let host = if sni.is_empty() { self.cfg.sni.clone() } else { sni };
            safe_fallback_target(&host, &decoy).await
        } else if let Some(h) = self.cfg.fallback_host.as_ref() {
            h.clone()
        } else {
            decoy
        };
```

**Патч (исправление).** Прогонять и `fallback_host` через ту же проверку:
```rust
        } else if let Some(h) = self.cfg.fallback_host.as_ref() {
            let host = h.rsplit_once(':').map(|(a, _)| a).unwrap_or(h.as_str());
            safe_fallback_target(host, &decoy).await
        } else {
```
и в `validate_server/validate_client` требовать, чтобы `fallback_addr` был `auto`, `ip:port` или валидным DNS `host:port`.

---

### [INFO-01] Расхождение версий и релизных меток

`Cargo.toml:1,8` — `3.0.1`, `README.md:19`/`SPEC.md:1`/`THREAT_MODEL.md:1` — `3.0.0`, `CHANGELOG.md:9` — `3.0.2` (не затагирован). Запрошенный объект аудита «Kestrel v3.0.0» фактически соответствует рабочему дереву 3.0.1 с частью правок 3.0.2 (`OldEpoch`, `run_panic_undo` в `die()` уже присутствуют). Все находки выше относятся к проверенному коммиту `ed5ed9b`.

### [INFO-02] Зависимости и профиль сборки

- `cargo audit`: 151 crate, **0 уязвимостей**; `cargo deny check`: ok (предупреждения о неиспользуемых `BSD-2-Clause`/`Zlib` в allow-list).
- Крипто-стек без дубликатов: `aes 0.9.4`, `aes-gcm 0.11.1`, `chacha20poly1305 0.11.0`, `ml-kem 0.3.4`, `x25519-dalek 3.0.0`, `curve25519-dalek 5.1.0`, `blake3 1.8.9`, `subtle 2.6.1`, `zeroize 1.9.2`, `getrandom 0.4.3`. Дубликаты только транзитивные tooling/target: `syn`, `winnow`, `windows-sys`, `windows-link` — все перечислены в `deny.toml:9-14`.
- `Cargo.toml:14-18`: `lto="thin"`, `codegen-units=1`, `strip=true`, `panic` не задан (unwind) — корректно, т.к. `Drop`-guards kill-switch'а должны работать при панике (комментарий в `:17`). Рекомендуется явно добавить `overflow-checks = true` в release: код в основном использует `checked_*`/`saturating_*`, но `FecEncoder`/`Bbr` содержат обычную арифметику.
- `msrv 1.100.0` совпадает с `rust-toolchain.toml` и `Dockerfile:2`.

### [INFO-03] Статический анализ

- CI-профиль (`-D warnings`, базовые линты) — **чистый**.
- Запрошенный расширенный профиль даёт **527 предупреждений**. Распределение по вершинам: 85 `manual_let_else`, 65 `missing_errors_doc`, 49 `doc_markdown`, 35+23 `must_use_candidate`, 33 `option_if_let_else`, 25 `significant_drop_can_be_early_dropped`, 14 `cast_possible_truncation (usize→u16)`, 9 `cast_possible_truncation (u64→usize)`, 14 `missing_const_fn`, 16 `redundant_closure`, 15 `unreadable_literal`, 5 `duration_subtraction`, 4 `cast_precision_loss`, 4 `too_many_lines`, **2 `significant_drop_in_scrutinee`** (`kestreld.rs:414`, `:438` — `t.lock().await` в scrutinee `if let`/`match`; guard живёт до конца блока, что может усиливать удержание блокировки; реального deadlock'а с `.await` внутри этих блоков нет, но паттерн опасен).
- 14 предупреждений `usize as u16` в FEC/wire-коде в основном безопасны из-за явных проверок `<= 2048`, но один случай — `fuzz/fuzz_targets/fuzz_fec_frame.rs` — написан через `d.len() as u16` без проверки; это fuzz-код, не production.

### [INFO-04] Покрытие тестами и качество fuzz-таргетов

См. раздел 6. Кратко: 71 зелёный тест, но **ни один не проверяет** (а) доставку server-initiated rekey, (б) AEAD-проверку восстановленного FEC-пакета на клиенте, (в) IHL-спуфинг, (г) восстановление `accept_ra`, (д) поведение Bloom при 16+ authentications. Существующие 7 fuzz-таргетов — поверхностные обёртки над парсерами; `fuzz_rekey` и `fuzz_wire_frames` по 3 строки.

### [INFO-05] Документация не соответствует коду

| Утверждение | Факт |
|---|---|
| `SPEC.md:30` — «2048-slot replay window» | `REPLAY_WINDOW = 8192` (`crypto/lib.rs:216`) |
| `README.md:80`, `SPEC.md:132-133` — ring cache на 16 384 записей | двухпоколенческий Bloom с 256 эффективными битами [HIGH-06] |
| `SPEC.md:211` — 4-byte key_hint | `KEY_HINT_LEN = 8` (`transport/lib.rs:17`) |
| `SPEC.md:104-108` — «fresh 32-byte random» в ServerHello | `build_server_hello():609-613` вычисляет random детерминированно как BLAKE3(confirm‖session_id) |
| `SPEC.md:165-167`, `docs/TECH_DEBT.md:72` — vision padding не реализован | реализован, но детерминированный [LOW-05] |
| `OPT.md:47` — zeroize-фичи AES/ChaCha не включены | `Cargo.toml:11,16` фичи включены; `CHANGELOG.md:26` это подтверждает |
| `README.md:165` — «No .unwrap()/.expect() в production» | проверено `awk`-проходом до `#[cfg(test)]`: **true** |

---

## 4. Специальный раздел: клиентский опыт, утечки и отказоустойчивость

| Сценарий | Поведение в коде | Оценка |
|---|---|---|
| **Запуск с `--uri`** | `into_client_config()` ставит `auto_route=true`, `allowed_ips = [0/0, ::/0]`, hop `[58300,58399]` ([`cli/lib.rs:360-377`]) | Безопасно по утечкам; EK/PSK из URI не привязаны к hostname (только длина), но PSK аутентифицирует сервер |
| **Запуск с `--config` без `auto_route`** | дефолт `false`, `RouteGuard` не применяется ([HIGH-03]) | **Полная утечка**: трафик, DNS, IPv6, WebRTC |
| **DNS** | `KESTREL_DNS` (default 1.1.1.1) → `resolvectl dns/domain ~.` только если `resolvectl` есть ([`cli/lib.rs:610-616`]); kill-switch блокирует interface-bound resolver | Утечки нет при `auto_route=true`; при отсутствии `resolvectl` DNS просто не работает (fail-closed); при `auto_route=false` — утечка |
| **IPv6** | `::/1` + `8000::/1`, `accept_ra=0`, nft drop на не-tun интерфейсы ([`cli/lib.rs:588-609`]) | Маршрутизация и kill-switch корректны; **восстановление `accept_ra` сломано** [HIGH-04] |
| **Kill-switch после SIGINT/SIGTERM** | `terminated()` → выход из select → `Drop` `RouteGuard` + `PANIC_UNDO` ([`kestrel.rs:328-398`, `cli/lib.rs:664-681`]) | Корректно (кроме `/32` и resolvectl — [MED-04]) |
| **Kill-switch после SIGKILL/OOM** | `ExecStopPost=kestrel --cleanup-tun` в клиентском unit ([`deploy/kestrel@.service:11`]) | Работает для 4 маршрутов/nft/`accept_ra`; не.clean `/32`/DNS [MED-04]; у сервера хука нет [MED-03] |
| **Смена сети / roaming** | `open_data()` обновляет `peer.addr` после AEAD ([MED-01]); client `PortHopper` rebind при EPERM ([`transport/lib.rs:944-975`, `:1102-1143`]); `send_probes()` каждые 5 с в fallback ([`kestrel.rs:293-318`]) | Механизм есть; gонка за адрес и sticky EPERM создают риски |
| **Обрыв UDP → TCP** | QualityMonitor: silence >1.5 s или loss >20% → `maybe_failover()` ([`kestrel.rs:380-390`]) | Работает, но без внутреннего таймаута [MED-02]; 30 с таймаут `recv_once` → reconnect |
| **Возврат UDP (Pong)** | `check_probe` требует валидный AEAD и ≤4 ответов/30 с ([`transport/lib.rs:1826-1869`]); `process_payload` меняет сессию только после `open_raw` (`:1220-1248`) | Корректно; `udp_session` удерживается, ключи не смешиваются |
| **Бесконечный реконнект** | backoff 1→60 с ([`cli/lib.rs:642-644`], тест `audit_v301.rs:66-72`) | Ограничен; но `establish()` может зависнуть [MED-02], триггеры неполны [MED-07] |
| **Утечка сокетов/FD/TUN** | `reconnect()` заменяет `*transport`, старый `Arc<Mutex<...>>` освобождается; reader/prober зациклены на общем `Arc` | Утечек FD нет в обычном пути; при cancel `maybe_failover` — полуоткрытый TCP [MED-02] |
| **Права конфигов/ключей** | инсталлер `umask 077`; `check_config_mode` требует absence group/world | `seed_hex`/`psk_hex` printятся в stdout при `--genkey` (ожидаемо), но structs `Debug` [LOW-01], проверка прав [LOW-02] |
| **Память секретов** | `Zeroizing`/`ZeroizeOnDrop` в `Session`/`Cipher`; `aes-gcm`/`chacha20poly1305` с `zeroize` | Хорошо; PSK в конфиге — обычный `String`/`[u8;32]` без `mlock` (INFO) |
| **Валидация параметров сервера** | assign IP проверяется `valid_tunnel_ip`/`valid_tunnel_ip6` ([`cli/lib.rs:424-437`]) | Корректно (тест `assign_invalid_ip_rejected`) |
| **UX/диагностика** | `die()` печатает `{e:?}`; `verbose` логируют/rekey/probes; peer — `cid_tag` | При `auto_route=false` нет предупреждения об утечке [HIGH-03]; при `accept_ra` сбое — тишина [HIGH-04] |

---

## 5. Анализ `unsafe`, clippy и зависимостей

### 5.1. `unsafe`

`unsafe`-блоков в репозитории **нет**. Все шесть production Rust-файлов (`kestrel-crypto`, `kestrel-stealth`, `kestrel-transport`, `kestrel-tun`, `kestrel-cli/lib.rs`, оба `bin/*.rs`) содержат `#![forbid(unsafe_code)]`; то же самое в tests (`audit_v301.rs`, `security.rs`). Работа с TUN/FD инкапсулирована в крейт `tun 0.8` (async feature) и `socket2 0.6`; FFI/libc в коде отсутствует. Системные вызовы (`ip`, `nft`, `sysctl`, `resolvectl`) выполняются через `std::process::Command` — без `unsafe`, но с блокирующим `output()/status()` внутри async-задач (`kestrel-cli/src/lib.rs:134-136`, `:554-560`, `kestrel-tun/src/lib.rs:134-137`). Это не deadlock (вызовы короткие и вне `.await`), но при зависшем `ip/nft` может заблокировать воркер Tokio: рекомендуется `spawn_blocking`.

### 5.2. Ключевые замечания clippy

- **Два `significant_drop_in_scrutinee` в production**: `crates/kestrel-cli/src/bin/kestreld.rs:414` и `:438`. Guard `t.lock().await` в `if let`/`match` scrutinee живёт до конца блока; внутри блока `.await` нет, но паттерн опасен при будущих правках. Патч — присвоить результат в локальную переменную перед `match`.
- **25 `significant_drop_can_be_early_dropped`** — в основном lock-guard'ы, которые можно `drop()` раньше; на корректность не влияют, но на горячем пути (`kestreld.rs:188`, `:258`, `:295`) означают лишнее удержание `tokio::sync::Mutex<ServerTransport>`.
- **14 `cast_possible_truncation usize→u16`** — в FEC (`lens` в `FecEncoder::push`, `blocked_packet`), где значения ограничены 2048;рекомендуется в тех местах явно использовать `u16::try_from(...).unwrap_or(u16::MAX)` (как уже сделано в `wrap_app_data`/`write_tcp_hdr`), чтобы исключить будущие регрессии.
- **9 `cast_possible_truncation u64→usize`** — `RANDOM`, `slot` и `seq` превращаются в индексы/счётчики; на 32-bit targets возможна обрезка, но target'ы проекта только x86_64/aarch64.
- **85 `manual_let_else`, 33/9 `option_if_let_else`, 65 `missing_errors_doc`** — стилистика/README-гигиена; 0 ошибок в CI-профиле.
- `clippy::too_many_lines`: `StealthConfig`-хендшейк (`build_client_hello`, 96 строк), `build_server` (`kestreld::main`, 415), `ServerTransport::handle_datagram` (259), `ClientTransport::maybe_failover` (111), `process_payload` (106) — кандидаты на разбиение, но не баги.

### 5.3. Зависимости

- `cargo audit` — 0 advisory; `cargo deny check` — ok; `Cargo.lock` содержит 151 пакет.
- ```
  aes 0.9.4, aes-gcm 0.11.1, chacha20poly1305 0.11.0, ml-kem 0.3.4,
  x25519-dalek 3.0.0, curve25519-dalek 5.1.0, blake3 1.8.9,
  subtle 2.6.1, zeroize 1.9.2, getrandom 0.4.3
  ```
  Дублирование криптопримтивов отсутствует — однако в зависимостях присутствуют `ring`? **Нет**: `grep` по `Cargo.lock` не нашёл `ring`, `rustls`, `sha2`, `hmac`, `hkdf`. KDF/MAC построены только на BLAKE3, что соответствует SPEC.
- `deny.toml` разрешает `MIT/Apache-2.0/BSD/ISC/Unicode-3.0/Zlib/Unlicense/WTFPL`; wildcard'ы и несколько версий запрещены, 4 транзитивных дубля явно разрешены в `skip`. `yanked = "deny"`. Политика адекватна.
- Release-профиль без `overflow-checks` — см. [INFO-02]. `panic = "abort"` намеренно убран (`Cargo.toml:17`), panic hook установлен в обоих бинах, `die()` вызывает `run_panic_undo()` —basis отката корректна (кроме [MED-03]).
- CI (`release.yml`) использует SHA-запиненные action'ы, cosign keyless, SBOM, provenance; `install.sh` требует cosign и SHA-256, отклоняет unpinned source fallback. Это сильная сторона проекта.

---

## 6. Карта покрытия тестами и план фаззинга

### 6.1. Покрытые критические функции

| Функция | Тесты | Комментарий |
|---|---|---|
| `Session::seal/open`, nonce exhaustion, AEAD tamper | `crypto/lib.rs:632-728` | Хорошо |
| `ReplayWindow` (8192, lazy shift, forged seq, naive model) | `crypto/lib.rs:662-712` | Хорошо, 100 000 итераций |
| KEM key rotation / `ek_id` / low-order X25519 | `crypto/lib.rs:809-837` | Хорошо |
| Transcript binding, rekey epoch reset | `crypto/lib.rs:756-806` | Хорошо |
| `parse_client_hello`, `parse_server_hello`, replay commit defer, fallback relay | `stealth/lib.rs:944-1257` | Хорошо |
| FEC encode/decode (chunk, reorder, burst, isolation) | `transport/lib.rs:2135-2174`, `:2478-2522`, `:2210-2227` | Только decoder без AEAD |
| Replay не меняет addr; NAT-roaming; probes | `transport/lib.rs:2524-2632`, `tests/security.rs:49-157` | Хорошо |
| Failover/failback state machine | `transport/lib.rs:2374-2476`, `:2667-2782`, `cli/lib.rs:809-910`, `tests/security.rs:77-122` | Хорошо |
| Assign IP validation, reconnect backoff, ACL canary | `tests/audit_v301.rs:31-82` | Хорошо |
| TUN/Acl/extract_addrs | `tun/lib.rs:426-503` | **Семантика IHL не покрыта** |

### 6.2. Непокрытые критические пути (приоритет для новых тестов)

1. **Server-initiated rekey delivery** — нет теста, где `ServerTransport::prepare_rekey()` → `ClientTransport::recv_once()`; именно здесь [CRIT-01].
2. **Клиентский FEC + AEAD** — все FEC-тесты или decoder-only, или cipher-only (`fec_cross_direction_must_fail`); нет сквозного `seal(data seq 3) → FEC → process_payload` ([HIGH-01]).
3. **IHL/options spoofing** — нет теста с `0x46` и подставными адресами ([HIGH-02]).
4. **Bloom-load** — нет теста с 32–128 уникальных authentic session_id за одно поколение ([HIGH-06]).
5. **Migration с общим source IP** — нет теста с двумя cid за одним IP ([HIGH-05]).
6. **`accept_ra` restore** — `route_guard_undo_uses_route_del` проверяет только `undo_args`, не sysctl ([HIGH-04]).
7. **`auto_route=false` leak** — нет integration-теста, проверяющего, что пользовательский конфиг без поля не проходит валидацию ([HIGH-03]).
8. **`cleanup_kill_switch` после SIGKILL** — `kill_switch_abort.sh` есть, но не проверяет `/32` и `resolvectl` ([MED-04]).

### 6.3. Готовые идеи для `cargo-fuzz` таргетов

```rust
// fuzz/fuzz_targets/fuzz_datagram_e2e.rs (новый)
#![no_main]
use libfuzzer_sys::fuzz_target;
use bytes::BytesMut;
use kestrel_transport::{ServerTransport, UdpHeader, parse_header, write_header};

fuzz_target!(|d: &[u8]| {
    // 1. Разбор masking/hint без паник на любых байтах
    let _ = parse_header(d);
    let mut h = [0u8; kestrel_transport::HEADER_LEN];
    if write_header(&mut h, UdpHeader {
        flags: d.first().copied().unwrap_or(0) & 0x7F,
        conn_id: d.get(1..9).map(|v| u64::from_be_bytes(v.try_into().unwrap_or([0; 8]))).unwrap_or(0),
        seq: d.get(9..17).map(|v| u64::from_be_bytes(v.try_into().unwrap_or([0; 8]))).unwrap_or(0),
    }).is_ok() { let _ = h; }

    // 2. FEC decoder с(lengths, xor) из fuzz-данных — ловит HIGH-01/READ-OOB
    let mut dec = kestrel_transport::FecDecoder::default();
    let base = d.first().copied().unwrap_or(0) as u64;
    let _ = dec.on_data(base, d);
    let lens = core::array::from_fn(|i| {
        d.get(1 + i * 2..3 + i * 2)
            .map(|v| u16::from_be_bytes([v[0], v[1]]))
            .unwrap_or(0)
    });
    let _ = dec.on_fec(base, lens, d);
    dec.prune(base.saturating_sub(4096));

    // 3. TCP-record framing: усечённые/переполненные длины
    let mut b = BytesMut::from(d);
    let _ = kestrel_stealth::unwrap_app_data(&b);
    b.clear();
});
```

Дополнительные таргеты:
- `fuzz_rekey_state_machine`: сгенерировать `(seed, conn_id, seq_flags)` и прогнать `make_rekey_frame → parse_rekey_frame → Session::rekey → open(old)`; проверить инвариант «старая эпоха открывается только в grace».
- `fuzz_bloom_replay`: поток из N `[u8;32]` хешей, проверить, что после 16 384 уникальных записей FP < 1 % (ловит HIGH-06 как property-test).
- `fuzz_ipv4_ihl`: generate `(version_ihl, src[4], dst[4], options)` → `extract_addrs/allows_in/blocked_packet`;.assert, что для `ihl != 5` парсер возвращает None (ловит HIGH-02).
- `fuzz_migration_binding`: два cid, одинаковый IP, сгенерировать `Migration(old_cid, seq, ct)` и проверить, что сервер не усыновляет адрес без доказательства старой сессии (ловит HIGH-05).
- CI уже запускает 7 существующих таргетов по 60 с каждый (`release.yml:41-54`);новые таргеты нужно добавить в список и в `fuzz/Cargo.toml`.

---

## 7. Дорожная карта исправлений перед релизом v3.0.0

### Блокеры релиза (P0 — MUST FIX)

- [ ] **CRIT-01** — `prepend_hint(&mut datagram, &hdr_key)` в `prepare_rekey()` + e2e-тест доставки server-initiated rekey.
- [ ] **HIGH-01** — использовать `(seq, v)` из `FecDecoder::on_fec()` в `ClientTransport::process_payload()` + AEAD round-trip тест.
- [ ] **HIGH-02** — проверять IHL в `extract_addrs()` и перевести `blocked_packet()` на него; тест на `0x46`-спуфинг.
- [ ] **HIGH-03** — инвертировать дефолт `auto_route` и добавить явный `--no-auto-route` с предупреждением.
- [ ] **HIGH-04** — парсить значение `sysctl -q` (`rsplit_once('=')`) во всех трёх местах (apply/panic-undo/stamp); тест восстановления.
- [ ] **HIGH-05** — запретить усыновление при нескольких живых пирах с одним source IP + cryptographic binding `old_cid` в AAD (полный fix).
- [ ] **HIGH-06** — независимые word/bit в `ReplayFilter::positions()`; property-тест на 16 384 вставок.

### Важные улучшения (P1 — SHOULD FIX до GA)

- [ ] **MED-01** — подтверждение смены `peer.addr` вторым пакетом/челленджем.
- [ ] **MED-02** — внутренние таймауты `establish()` / `maybe_failover()`.
- [ ] **MED-03** — `kestreld --cleanup` + `ExecStopPost` в серверных unit'ах.
- [ ] **MED-04** — чистить `/32` и `resolvectl` в `cleanup_kill_switch()`.
- [ ] **MED-05** — не выдавать адрес сервера + лимит сессий на PSK/IP.
- [ ] **MED-06** — удалять все stale hint'ы из `key_index` при rekey/teardown.
- [ ] **MED-07** — 30-секундный счётчик потерь >90 % и `SIGUSR1`.
- [ ] **MED-08** — лимит `rec_len <= 16384` и byte-бюджет FEC на пира.
- [ ] Прогнать `cargo fmt --all` и добавить fmt-гейт в CI ([LOW-03]).

### Полировка (P2)

- [ ] [LOW-01] `Debug`-редактинг секретов; [LOW-02] `symlink_metadata` + exact `0600`; [LOW-04] fallback при незавершённой TLS-записи; [LOW-05] случайный padding; [LOW-06] валидация `fallback_host`.
- [ ] Сверить `SPEC.md`/`README.md`/`THREAT_MODEL.md` с кодом ([INFO-05]); зафиксировать единую версию 3.0.1 или перевыпустить как 3.0.2.
- [ ] Добавить 4 новых fuzz-таргета из раздела 6.3 и поднять время прогона с 60 с.
- [ ] Заменить блокирующие `Command::output/status` в async-контексте на `spawn_blocking`.
- [ ] Включить `overflow-checks = true` в release-профиль и перемерить производительность.
- [ ] Обновить `AUDIT.md`/`docs/TECH_DEBT.md`: статус `HIGH-04-rest` и `HIGH-08-rest` пересмотреть после исправлений; провести `scripts/combat_test.sh` с `FAIL_COUNT=0` на реальном VPS (в netns сценарий признан flaky).

### Критерий выхода

```
cargo test --workspace --all-targets --locked    # 71+ тест, 0 падений
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo fmt --all -- --check
cargo audit && cargo deny check
bash scripts/check_loc.sh                        # <=5000 / <=2000
cargo +nightly fuzz run ... (новые таргеты)
sudo bash scripts/combat_test.sh                  # FAIL_COUNT=0 на VPS
```

**Повторный аудит обязателен после устранения P0:** текущий вердикт — **NOT PRODUCTION READY**.
