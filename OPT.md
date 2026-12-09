# Kestrel v3.0.1 — план оптимизации и чистки кода

> Статус: **разведка завершена, исходные файлы не изменялись.**
> Источник: три параллельных read-only саб-агента (crypto+stealth, transport+tun, CLI+scripts).
> Бюджет: `check_loc.sh` — Production ≤ 5000, Tests ≤ 2000. Текущее состояние: **4991 / 5000** и **1995 / 2000**.
>
> Важно: `tokei` учитывает комментарии отдельно от кода, поэтому удаление `//`-комментариев
> даёт **0 бюджетных строк**. Экономия ниже посчитана только по строкам кода.

---

## 1. Сводка экономии (по метрике `check_loc.sh`)

| Файл | Prod сейчас → после | Test сейчас → после | Экономия |
|---|---:|---:|---:|
| `crates/kestrel-crypto/src/lib.rs` | 526 → 518 | 263 → 234 | −8 / −29 |
| `crates/kestrel-stealth/src/lib.rs` | 796 → 771 | 330 → 307 | −25 / −23 |
| `crates/kestrel-transport/src/lib.rs` | 1829 → 1737 | 841 → 766 | −92 / −75 |
| `crates/kestrel-tun/src/lib.rs` | 367 → 355 | 88 → 88 | −12 / 0 |
| `crates/kestrel-cli/src/lib.rs` | 604 → 584 | 286 → 268 | −20 / −18 |
| `crates/kestrel-cli/src/bin/kestrel.rs` | 369 → 369 | 0 → 0 | 0 |
| `crates/kestrel-cli/src/bin/kestreld.rs` | 500 → 494 | 0 → 0 | −6 / 0 |
| `crates/kestrel-transport/tests/security.rs` | — | 145 → 137 | −8 |
| fuzz-таргеты (`fuzz/fuzz_targets/*.rs`) | — | без изменений | 0 |
| **ИТОГО** | **4991 → 4828** | **1995 → 1842** | **−163 / −153** |

После чистки останется **172 prod** и **158 test** строк резерва.

**Измеренческий разрыв (`OPT-X21`):** корневой `tests/audit_v301.rs` (73 строки кода)
не попадает в `check_loc.sh:52-55`, который считает только `crates/*/tests/*.rs` и
fuzz-таргеты. Реальный тестовый объём сейчас **2068/2000**, то есть уже на 68 строк
выше заявленного лимита. После переноса файла в `crates/kestrel-cli/tests/` и чистки
получится честные **1915/2000**. Лимиты повышать не рекомендуется.

---

## 2. Реестр конкретных правок

### `crates/kestrel-crypto/src/lib.rs`

| ID | Строки | Тип | Суть / Was → Becomes | Эффект | Класс |
|---|---|---|---|---|---|
| `OPT-C1` | L103-116 | Дедупликация | Три последовательные overflow-проверки → одна цепочка: `let Some(total) = len.checked_add(HEADROOM).and_then(\|v\| v.checked_add(TAG_LEN)).filter(\|&v\| v <= isize::MAX as usize) else { return BytesMut::new(); };` | −4 | Safe |
| `OPT-C2` | L315-323 | Дедупликация | После явной проверки `== u64::MAX` вызов `checked_add(1)` мёртв → `self.tx_seq = seq + 1;` | −1 | Safe |
| `OPT-C3` | L162-168 | Hot-path | `open0` → `split_off` создаёт кучевую аллокацию под 16-байт тег. Стать: `let split = buf.len() - TAG_LEN; let mut tag = [0u8; TAG_LEN]; tag.copy_from_slice(buf.get(split..).ok_or(CryptoError::Length)?); buf.truncate(split);` | +2 строки, −1 аллок/входящий кадр | Perf |
| `OPT-C4` | L411-418 | Hot-path | `let ct = …to_vec()` в построении rekey-кадра → заём `&[u8]` + `out.extend_from_slice(ct)` | 0, −1 аллок и копия 48 байт на rekey | Perf |
| `OPT-C5` | L94-99 | Дедупликация | Удалить `impl Drop for Cipher` — поле уже `Zeroizing<[u8;32]>`, двойное обнуление. Оставить `impl ZeroizeOnDrop` | −5 | Safe* (проверить zeroize-тесты) |
| `OPT-C6` | L359, `Cargo.toml:11,16` | Мусор/док | Комментарий «AEAD key schedules are dropped and zeroized» неверен: у `aes-gcm` и `chacha20poly1305` не включён `zeroize`. Исправить текст **или** включить фичи | 0 | Safe (док) / Perf (фичи) |
| `OPT-C7` | L854 | Мусор | `// Expired or unknown key ids are rejected outright.` пересказывает два assert’а | 0 бюджетных | Safe |
| `OPT-C8` | L622-627, 652-656, 684-688, 741-744 | Тесты | Четыре одинаковых handshake-преамбулы → `fn pair() -> (Session, Session)` | −6 | Safe |
| `OPT-C9` | L669-680, 704-716 | Тесты | Два stateful replay-теста → таблица `for cases in [&[(seq,want),…], &[…]]` с двумя свежими окнами | −12 | Safe |
| `OPT-C10` | L758-771, 773-788 | Тесты | Два почти одинаковых `open0` round-trip → `fn open0_roundtrip(plain, aad, seq)` | −11 | Safe |

### `crates/kestrel-stealth/src/lib.rs`

| ID | Строки | Тип | Суть / Was → Becomes | Эффект | Класс |
|---|---|---|---|---|---|
| `OPT-S1` | L429-455 | Дедупликация | Четыре блока `match … { Some(v) => v, None => return false }` → `let Some(v) = … else { return false; };` | −14 | Safe |
| `OPT-S2` | L584-591 | Дедупликация | Копирование `blake3::Hash` в `[u8;32]` → `*blake3::hash(&info.session_id).as_bytes()` | −5 | Safe |
| `OPT-S3` | L873, L893 | Hot-path | `session_id_hash(&info)` считается дважды за хендшейк → переиспользовать `hash` (`[u8;32]: Copy`) | 0, −1 BLAKE3 | Perf |
| `OPT-S4` | L869, L885 | Hot-path | `now_secs()` дважды → `let now = now_secs();` и использовать в обоих местах; окно ±60 с делает это эквивалентным | +1, −1 syscall | Perf |
| `OPT-S5` | L242-246 | Дедупликация | Пять `let gN = grease()?;` → `let [g1,g2,g3,g4,g5] = [grease()?, …];` (порядок RNG тот же) | −4 | Safe |
| `OPT-S6` | L662-675 | Hot-path | `wrap_app_data`: два Vec на кадр → один `Vec::with_capacity(5 + target)`, байтовый вывод тот же | −3, −1 аллок/кадр | Perf |
| `OPT-S7` | L1087-1106 | Тесты | Два теста `is_public_ip` с пересекающимися случаями → одна таблица | −8 | Safe |
| `OPT-S8` | L1183-1251 | Тесты | Ветка `case == 2` дублирует listener/server/client/assert → создать один раз, менять только `first` и replay-вставку | −15 | Safe |
| `OPT-S9` | `Cargo.toml:12` | Дедупликация | `bytes = "1"` не используется (grep не нашёл `bytes::`) | 0 Rust LoC, −1 зависимость | Safe |

### `crates/kestrel-transport/src/lib.rs`, `crates/kestrel-tun/src/lib.rs`, `crates/kestrel-transport/tests/security.rs`

| ID | Строки | Тип | Суть / Was → Becomes | Эффект | Класс |
|---|---|---|---|---|---|
| `OPT-T1` | 16 точек: L1097, 1130, 1218, 1225, 1271, 1504, 1637, 1665, 1683, 1729, 1735, 1886, 1901, 1937, 1949, 1971 | Дедупликация | `match lock() { Ok(v) => v, Err(_) => return Err(TransportError::Lock) }` → `.map_err(\|_\| TransportError::Lock)?`. **Не трогать** swallow-ветки `Err(_) => false` | **−48** | Safe |
| `OPT-T2` | L89-109 | Дедупликация | `write_header` → `*out.get_mut(0).ok_or(Length)? = h.flags;` + два `copy_from_slice` через `get_mut(..).ok_or(Length)?` | −15 | Safe |
| `OPT-T3` | L229-233, 1156-1168, 1983-1995 | Дедупликация | `parse_lens(b, off) -> Option<[u16; FEC_GROUP]>` и `seal_fec_dg(cipher, salt, key, conn_id, raw)`; направление CRIT-01 передаётся аргументом | −11 | Perf/DRY |
| `OPT-T4` | L842-846, 1034-1038, 1230-1234, 1577-1581, 1644, 1908 | Дедупликация | `KeyMaterial { hdr, fec_tx, fec_rx, salt_tx, salt_rx }` вместо 5 перевычислений; клиент `initiator=true`, сервер `false` | −10 | Perf/DRY — **риск CRIT-01**, обязателен тест `fec_cross_direction_must_fail` |
| `OPT-T5` | L269-272 | Дедупликация | `for (i,b) in hdr.iter().enumerate() { clear[i] = *b ^ mask[i]; }` → `clear.copy_from_slice(hdr); apply_mask(&mut clear, &mask);` | −1, −2 индекса | Safe |
| `OPT-T6` | L164-167 | Hot-path | Построение `header_mask` по байтам → `if let Some(v) = h.finalize().as_bytes().get(..HEADER_LEN) { mask.copy_from_slice(v); }` | −3 | Safe |
| `OPT-T7` | L573-579 | Дедупликация | `QualityMonitor::reset()` → `*self = Self::default();` | −4 | Safe |
| `OPT-T8` | tun L261-278 | Дедупликация | `bits_v4()`/`bits_v6()` → один `fn bits(ip: IpAddr) -> Vec<bool>` | −7 | Safe |
| `OPT-T9` | tun L79-84, 108-113 | Дедупликация | `fn configure_v6(name: &str, ip: Ipv6Addr)`, вызовы в `create_with_addr` и `reconfigure_v6` | −5 | Safe |
| `OPT-T10` | L16 | Мусор | Док: «4-byte cleartext key hint» → «8-byte» (фактически `KEY_HINT_LEN = 8`) | 0 | Safe |
| `OPT-T11` | L483, L1928; `security.rs` L3, 64-65, 156 | Мусор | Старые заметки AI-аудитов. **Сохранить** `///`-доки, крипто-инварианты (L111-116, L130, L177-178, L457-458, L824-826, L891-894, L1046-1048, L1339-1342, L1662-1663, L1750-1751, L1757), причины подавления линтеров и системные хаки | 0 бюджетных | Safe |
| `OPT-T12` | L117, 1135, 1268, 1720 | Hot-path | `data_aad(...) -> Vec<u8>` → `-> [u8; HEADER_LEN]` (вызовы уже передают `&aad`) | 0, −1 аллок/пакет в обе стороны | Perf |
| `OPT-T13` | L1263-1266, 1269, 1281-1282 | Hot-path | `None => (hdr.seq, payload.to_vec())` + `BytesMut::from(ct)` + `plain.to_vec()` → заём `payload: &[u8]`, одна копия на выходе | 0, −1 копия/пакет | Perf |
| `OPT-T14` | L1967-1968 | Hot-path | `b.to_vec(); prepend_hint(...)` → `Vec::with_capacity(KEY_HINT_LEN + b.len()); extend_from_slice(key_hint); extend_from_slice(b)` | 0, −2 аллока | Perf |
| `OPT-T15` | L1332, L1177 (+4 rekey-точки) | Hot-path | Кэш `hdr_hint: [u8; KEY_HINT_LEN]` вместо BLAKE3 на каждый пакет; обновлять на всех rekey | +5, −1 BLAKE3/пакет | Perf |
| `OPT-T16` | L428 | Hot-path | `let xor = self.fec.get(&base)?.clone();` → `let xor = self.fec.get(&base)?;` | 0, −1 clone/FEC-пакет | Perf |
| `OPT-T17` | L1662-1663, 1719-1749 | — | **НЕ применять.** Три захвата `peers` на пакет нужны, чтобы AEAD оставался вне write-lock (MED-05). `PortHopper::load` тоже необходим для rebind | 0 | Отвергнут |
| `OPT-T18` | 24 блока L2167-2822 | Тесты | `let srv = match ServerTransport::new(..) { Ok(v)=>v, Err(e)=>panic!("{e:?}") };` → `let srv = ok(ServerTransport::new(..));` (хелпер `ok` уже есть в L2042-2047) | **−75** | Safe |
| `OPT-T19` | `security.rs` L58-61, 71-74, 105-108, 152-155 | Тесты | `fn raw(buf: &BytesMut, n: usize) -> Vec<u8>` вместо четырёх копий | −8 | Safe |
| `OPT-T20` | L2089-2127, 2447-2490, 2144-2685, 2311-2340 | Тесты | Хелперы `build_fec_group()`, `recv_raw()`, таблица QualityMonitor | −27 (вне базовой расчётной таблицы) | Safe |

### `crates/kestrel-cli/src/lib.rs`, `bin/kestrel.rs`, `bin/kestreld.rs`, `scripts/`

| ID | Строки | Тип | Суть / Was → Becomes | Эффект | Класс |
|---|---|---|---|---|---|
| `OPT-X1` | lib L212-244 | Дедупликация | `fn validate_common(tun_ip, psk, allowed)` + по 3 специфичных проверки в `validate_server`/`validate_client` | −9 | Perf/DRY |
| `OPT-X2` | lib L258-272 | Дедупликация | `fn load<T: DeserializeOwned>(p, validator)` + однострочные `load_server`/`load_client` | −3 | Perf/DRY |
| `OPT-X3` | lib L594-600, 622-627; kestreld L30-37 | Дедупликация | `pub fn nft_apply(cfg: &str) -> Result<(), String>` (spawn `nft -f -`, write stdin, wait); сообщения об ошибках на местах сохранить | −8 / −6 | Perf/DRY |
| `OPT-X4` | kestreld L171-173 | Hot-path | Вынести `BytesMut::with_capacity(2048); b.resize(2048, 0);` из цикла приёма датаграм | 0, −1 аллок + 2 КиБ memset/пакет | Perf |
| `OPT-X5` | kestreld L441-443 | Hot-path | `let tag = cid_tag(cid);` один раз вместо двух вызовов BLAKE3+hex | 0, −1 хеш/handshake | Perf |
| `OPT-X6` | lib L718-727 | Тесты | ACL-тест → таблица `(ip, want)` вместо 7 составных assert | −2 | Safe |
| `OPT-X7` | lib L791-794, 812-815, 942-945 | Тесты | `match parse_* { Some(v)=>v, None=>panic! }` → `.expect("…")` — только в тестах, production-инвариант не затрагивает | −9 | Safe |
| `OPT-X8` | lib L761-766, 928-933 | Тесты | `fn setup_handshake()` вместо двух преамбул | −5 | Safe |
| `OPT-X9` | lib L751-757 | Тесты | Две проверки `undo_args` → цикл по `(args, expected)` | −2 | Safe |
| `OPT-X10` | `combat_test.sh` L66-79 | DRY (script) | Один массив файлов вместо двух одинаковых списков | −1 | Safe |
| `OPT-X11` | `combat_test.sh` L17, 209-210, 289, 330 | Мусор (script) | Дублиру заметки про port-hop, неточный коммент, устаревший текст лога; оставить первое объяснение и снимки состояния | −5 | Safe |
| `OPT-X12` | `install.sh` L104-112 | DRY (script) | Убрать недостижимый `else`: первый `if` гарантирует непустой PSK; high-09 пиннинг не трогать | −6 | Safe |
| `OPT-X13` | lib L528-534, 582, 601, 617, 632, 655, 675, 678; kestreld L38 | DRY | `nft_del(t)` / `sysctl_set(k,v)` вместо инлайн `vec![…]` | ~0…−1 | Safe (маргинально) |
| `OPT-X14` | kestrel L116-119; kestreld L95-98 | DRY | Общий `install_panic_hook(bin)`; `run_panic_undo()` сохранить | −1 | Safe (маргинально) |
| `OPT-X15` | lib L447-497 (+ hlp L694-701) | Дедупликация | Общий reader TLS-записи. Нельзя звать `read_tls_record` напрямую — он отвергает `0x17` | −6 prod / −5 test | Behavioral: меняются порядок проверки типа и текст ошибки |
| `OPT-X16` | kestreld L174, 182, 191, 197, 200 | Hot-path | Один короткий `t_udp.lock().await` вместо 5 захватов; **не держать guard через await** | 0, −3 lock/пакет | Behavioral: коммент L180-181 описывает реальный риск дедлока |
| `OPT-X17` | kestreld L207-214 | Hot-path | Кэшировать одинassigned IP на `cid` вместо O(peers) перепривязки на каждый пакет | 0, O(peers)→O(1) | Behavioral: HIGH-06 ACL |
| `OPT-X18` | kestrel L74-75 | DRY | Ветка `else cfg.tun_ip.parse()` недостижима (`validate_client:229-231` запрещает `assign_ip_from_server=false`) | −2 | Behavioral: опирается на инвариант валидации |
| `OPT-X19` | lib L572-576 vs L645-661 | Дедупликация | Один генератор списка маршрутов с глаголом `replace`/`del` | −3 | Behavioral: HIGH-01, порядок команд в свежем процессе должен остаться |
| `OPT-X20` | `combat_test.sh` L122-135, 144-161 | DRY (script) | Объединить `cleanup` и `kill_stale` | −4 | Behavioral: порядок kill/timing в harness |
| `OPT-X21` | `check_loc.sh` L40-45, 52-55; `tests/audit_v301.rs` | Измерение | Считать корневые `tests/*.rs` **или** перенести файл в `crates/kestrel-cli/tests/`; лимиты не повышать | 0 | Safe (измерение); re-baseline лимитов — Behavioral |
| `OPT-X22` | **kestreld.rs L64-67 и L346-358** | **Безопасность** | `die()` делает `std::process::exit(1)` без `run_panic_undo()`, хотя panic hook на L95-98 есть. После `apply_server()` (L346-354) ошибка `TcpListener::bind` (L355-358) оставляет ip_forward/nft. Исправить: `die()` → `run_panic_undo(); exit(1)` и/или удерживать guard до успешного bind | 0 | **P0 Behavioral, остаточный HIGH-01** |

**Не найдено:** TODO/FIXME, закомментированного старого кода, мёртвых функций/импортов
(кроме `OPT-S9` и `OPT-X18`). Все `///`-доки, крипто-инварианты, причины подавления
линтеров и неочевидные системные хаки предлагается сохранить.

---

## 3. Запрос подтверждения

### Safe cleanup (комментарии, синтаксис, табличные тесты; можно одним батчем)

`OPT-C1, C2, C5, C6, C7, C8, C9, C10, S1, S2, S5, S7, S8, S9, T1, T2, T5, T6, T7, T8, T9, T10, T11, T18, T19, T20, X6, X7, X8, X9, X10, X11, X12, X13, X14, X21`

Суммарно: **−145 prod / −153 test**.

### Behavioral / Perf (аллокации, объединение функций, семантика)

`OPT-C3, C4, S3, S4, S6, T3, T4, T12, T13, T14, T15, T16, X1, X2, X3, X4, X5, X15, X16, X17, X18, X19, X20, X22`

Суммарно: **−18 prod / 0 test** плюс аллокационный выигрыш (1–3 аллокации и 1–2 BLAKE3
на каждый проходящий пакет). Обязательные оговорки: `OPT-T4` — прогнать
`fec_cross_direction_must_fail`; `OPT-X22` — приоритетный баг-фикс, а не оптимизация.

### Отвергнуто

`OPT-T17` — трогать захваты `peers` нельзя, это сломает медиацию MED-05.

---

**Вопрос:** какие пункты (или все сразу) применять?

Рекомендация: сначала Safe-батч и отдельным коммитом `fix(HIGH-01)` — `OPT-X22` с полным
прогоном `cargo test`, `cargo clippy -D warnings`, `check_loc.sh`; затем Perf-батч с
замерами до/после. После подтверждения каждый коммит сопровождается теми же проверками,
что и релиз v3.0.1.
