# Приёмка Kestrel v3.2.6

**Дата:** 13 декабря 2026 года. Рабочее дерево подготовлено поверх `v3.2.5`;
commit, tag и push для v3.2.6 в этой проверке не создавались. Этот документ —
единый протокол текущего релиза и компактная история этапов v3.2.5, v3.2.4,
v3.2.2, v3.2.0 и v3.1.1.

## Решение о приёмке

**GO для локального Linux/netns сценария при выполнении обязательных команд.**
Wire v4 сохранён. Единственные намеренно отложенные криптографические различия
зарегистрированы как `LOW-01` и `LOW-08` для Wire v5: включение `ek_id` в
начальный stealth-тег и новый формат/скрытие `key_hint` потребовали бы смены
формулы провода и нарушили бы совместимость v3.2.0–v3.2.5.

Ограничения: это не независимый human-аудит, не WAN/DPI-кампания и не доказательство
безопасности зависимостей. Полный реестр находится в [`AUDIT.md`](../AUDIT.md),
а открытые эксплуатационные ограничения — в [`TECH_DEBT.md`](TECH_DEBT.md).

## 1. Инварианты и размер

| Проверка | v3.2.5 baseline | v3.2.6 final | Требование | Статус |
|---|---:|---:|---:|---|
| Production Rust LoC | 5180 | **5178** | ≤ 5200 | PASS |
| Test Rust LoC + fuzz | 2238 | **2250** | ≤ 2250 | PASS |
| `#[rustfmt::skip]` | 30 | 0 | 0 | PASS |
| `#![forbid(unsafe_code)]` | 21 корневых Rust-файлов | 21 | в project crates/targets | PASS |
| Production `.unwrap()` / `.expect()` / `todo!()` / `unimplemented!()` | 0 | 0 | 0 | PASS |
| Workspace tests | 115 | **115** | 0 failures | PASS |
| Fuzz targets | 11 | 11 | compile | PASS |

Методика LoC не менялась: `bash scripts/check_loc.sh`, без переменных
`KESTREL_PRODUCTION_LOC_MAX` и `KESTREL_TEST_LOC_MAX`. Запас по скрипту —
**22 production / 0 test** строки. Assertions и fuzz targets сохранены; код
Rust в рамках уборки не редактировался.

## 2. Wire v4 и совместимость

- `WIRE_VERSION = 4` сохранён.
- Сохранены все 13 меток `Kestrel-v4/*`: `c2s`, `s2c`, `salt-c2s`,
  `salt-s2c`, `fec-c2s`, `fec-s2c`, `fec-salt-c2s`, `fec-salt-s2c`, `hdr`,
  `hop`, `migrate`, `rekey`, `rekey-seed`.
- Формула `session_id` остаётся прежней: timestamp, nonce, Wire version,
  `client_id` и X25519/ML-KEM key share. `ek_id` публикуется как расширение и
  связывается полным transcript hash, но не добавляется в начальный v4 tag.
- ClientHello v3.2.6 и серверы v3.2.0–v3.2.5 используют одну формулу тега;
  ServerHello, assign, UDP header, FEC, migration и rekey форматы не менялись.
- В FEC recovery обе стороны передают в `decrypt_data`/`open_data`
  `UdpHeader { seq, flags: 0, ..hdr }`. Обычный data path отклоняет любой
  ненулевой флаг. Регрессия проверяет этот отказ.

| Клиент | Сервер | IPv4 | IPv6 | Результат |
|---|---|---:|---:|---|
| v3.2.6 | v3.2.5 | 3/3 | 3/3 | PASS |
| v3.2.5 | v3.2.6 | 3/3 | 3/3 | PASS |

Для таблицы использованы release-бинарники v3.2.6 из `target/release/` и
сохранённые v3.2.5 из `/tmp/opencode/v326-legacy-21iQVO/`. Смешанные пары
v3.2.0/v3.2.2/v3.2.4 ↔ v3.2.5 зафиксированы в историческом разделе ниже.

## 3. Статус находок crypto/system audit

| ID | Статус v3.2.6 | Доказательство / остаток |
|---|---|---|
| `HIGH-01` | **ИСПРАВЛЕНО в v3.2.6** | Атомарный лимит 1024 зарегистрированных транспортных записей до выделения; maintenance обрабатывает одну из 8 фаз за тик. |
| `MED-01` | **ИСПРАВЛЕНО в v3.2.6** | Replay не входит в AEAD-счётчик, повторный UDP не вызывает принудительный reconnect. |
| `MED-02` | **ИСПРАВЛЕНО в v3.2.6** | Истёкший `old` очищает `pending`; новый rekey может начаться после grace. Полная потеря транспорта всё ещё может потребовать handshake. |
| `MED-03` | **ИСПРАВЛЕНО в v3.2.6** | `directional_keys`, rekey KDF, ML-KEM shared keys, transcript input и временные буферы zeroize-ятся. |
| `MED-04` | **ИСПРАВЛЕНО в v3.2.6** | `ClientConfig::drop` очищает PSK, конфигурационный Debug редактирует секреты. |
| `MED-05` | **ИСПРАВЛЕНО в v3.2.6** | Reconnect живёт как отдельное retry-состояние и не блокирует select-цикл forwarding, probes и signals. |
| `LOW-01` | **ОТЛОЖЕНО в Wire v5** | `ek_id` намеренно не добавлен в v4 tag ради совместимости; план — в `TECH_DEBT.md`. |
| `LOW-02` | **ИСПРАВЛЕНО в v3.2.6** | Recovery header явно получает `flags: 0`; nonzero data flags дают `TransportError::Format`. |
| `LOW-03` | **ИСПРАВЛЕНО в v3.2.6** | Replay TCP control игнорируется как non-fatal, остальные ошибки закрывают peer. |
| `LOW-04` | **ИСПРАВЛЕНО в v3.2.6** | Control socket создаётся с mode 0600 до bind-публикации и проверяет UID+GID peer credentials. |
| `LOW-05` | **ИСПРАВЛЕНО в v3.2.6** | Конфиг открывается один раз с `O_NOFOLLOW`, metadata проверяется у открытого descriptor. |
| `LOW-06` | **ИСПРАВЛЕНО в v3.2.6** | `extract_addrs` разрешает только IPv6 `next_header` **`6 | 17 | 58`** (TCP, UDP, ICMPv6); все остальные 253 значения, включая 0, 43, 44, 50, 51, 60 и 135, возвращают `None`. Для `::a.b.c.d` ACL использует `to_ipv4()`. Тест проверяет все 256 значений. |
| `LOW-07` | **ИСПРАВЛЕНО в v3.2.6** | Proxy bind не-loopback требует `KESTREL_PROXY_EXTERNAL=1`; UDP ASSOCIATE сверяет peer IP и pins первый source port. App-level auth по-прежнему нет. |
| `LOW-08` | **ОТЛОЖЕНО в Wire v5** | Clear eight-byte `key_hint` остаётся стабильным в эпохе; correlation и новый lookup format требуют смены wire version. |
| `LOW-09` | **ИСПРАВЛЕНО в v3.2.6** | PSK валидируется до URI replacement, replacement не допускает sed-инъекцию. |
| `LOW-10` | **ИСПРАВЛЕНО в v3.2.6** | Migration переносит owner на старый адрес, освобождает временный TCP lease и сохраняет pool accounting. |

## 4. Статус находок build/QA audit

| ID | Статус v3.2.6 | Результат |
|---|---|---|
| `MEDIUM-01` | **ИСПРАВЛЕНО в v3.2.6** | `scripts/test_proxy.py` дочитывает полный SOCKS5 reply с общим deadline, включая split reads, EOF и timeout fixtures. |
| `MEDIUM-02` | **ИСПРАВЛЕНО в v3.2.6** | Workflow использует target-specific artifact names; provenance проверяется для x86_64/aarch64, четырёх subjects и SHA-256. |
| `MEDIUM-03` | **ИСПРАВЛЕНО в v3.2.6** | Проверки используют `env!("CARGO_PKG_VERSION")`; `kestrel --version` и `kestreld --version` доступны без config. |
| `MEDIUM-04` | **ИСПРАВЛЕНО в v3.2.6** | Proxy child получает SIGTERM, проверяется успешный exit; LLVM coverage сохранён. |
| `LOW-01` (QA) | **ИСПРАВЛЕНО в v3.2.6** | `KESTREL_MBPS` описан как legacy server field; client pacing задаётся TOML/URI `mbps`. |
| `LOW-02` (QA) | **ИСПРАВЛЕНО в v3.2.6** | Отдельный fuzz workspace форматируется и входит в тот же test budget; лимит не поднят. |
| `LOW-03` (QA) | **ИСПРАВЛЕНО в v3.2.6** | `Cargo.lock` и `fuzz/Cargo.lock` согласованы по общим Linux package versions. |
| `LOW-04` (QA) | **ИСПРАВЛЕНО в v3.2.6** | `test_netns.sh` держит namespace для TTY или выполняет переданную команду внутри lifetime. |
| `LOW-05` (QA) | **ИСПРАВЛЕНО в v3.2.6** | `MULTI_ASSIGN` берёт IPv4 непосредственно из `ip -j -4 addr` второго TUN. |
| `LOW-06` (QA) | **ИСПРАВЛЕНО в v3.2.6** | Audit package содержит полный tracked source set; workflow проверяет ссылки относительно exact commit. |
| `INFO-01` | **ИСПРАВЛЕНО в v3.2.6** | `CONTRIBUTING.md` описывает split-marker accounting для feature-gated test support. |
| `INFO-02` | **ИСПРАВЛЕНО в v3.2.6** | Оба бинарника имеют `#[command(version)]`. |
| `INFO-03` | **ИСПРАВЛЕНО в v3.2.6** | Installer unit и `deploy/kestreld.service` согласованы по `ExecStartPre` и `KillSignal`. |
| `INFO-04` | **ИСПРАВЛЕНО в v3.2.6** | Package inventory включает `.gitignore`, `.tokei.toml`, `AUDIT.md` и `docs/VERIFICATION.md`. |
| `INFO-05` | **ИСПРАВЛЕНО в v3.2.6** | Нормализованный SBOM получает стабильное имя `kestrel` независимо от каталога. |
| `INFO-06` | **ИСПРАВЛЕНО в v3.2.6** | Templates ссылаются на актуальный split budget и `CONTRIBUTING.md`. |

## 5. Обязательные проверки

Команды ниже относятся к финальной уборке; длинные логи сохраняются вне
репозитория в `/tmp/opencode/`.

| Команда | Результат v3.2.6 | Код |
|---|---|---:|
| `bash scripts/check_loc.sh` | **5178 / 5200; 2250 / 2250** | 0 |
| `cargo fmt --all -- --check` | PASS | 0 |
| `cargo fmt --manifest-path fuzz/Cargo.toml --all --check` | PASS | 0 |
| `cargo clippy --workspace --all-targets --locked -- -D warnings` | PASS | 0 |
| `cargo test --workspace --locked` | **115 passed, 0 failed, 0 ignored** | 0 |
| `cargo check --manifest-path fuzz/Cargo.toml --bins --locked` | 11 targets | 0 |
| `bash scripts/test_install.sh` | version, override, URI ports and PSK replacement PASS | 0 |
| `bash scripts/test_combat_loss.sh` | parser fixtures PASS | 0 |
| `shellcheck scripts/*.sh` | PASS | 0 |
| `cargo build --release --workspace --bins --locked` | `kestrel`, `kestreld` | 0 |
| `git diff --check` | PASS | 0 |
| Markdown relative-link check | 0 broken files and anchors | 0 |

Ранее записанная инструментальная evidence: `cargo audit` — 0 известных
уязвимостей; `cargo deny check` — advisories, bans, licenses и sources PASS;
`cargo llvm-cov --workspace --all-targets --locked --summary-only` — **84,20%**
line coverage; fuzz compile — 11 targets.

## 6. Сетевые проверки и release evidence

### Combat netns

```text
sudo -n bash scripts/combat_test.sh > /tmp/opencode/combat-v326.log 2>&1
```

Результат: **`FAIL_COUNT=0`, exit 0**. Проверены decoy active probing, IPv4 и
IPv6, netem loss/reorder, UDP block → TCP fallback → UDP failback, ACL canaries,
keepalive, FEC recovery, slowloris, two clients, Wire v4 framing и SIGTERM
rollback. После выхода `ip netns list` и process scan пусты.

### Rootless proxy

```text
sudo -n python3 scripts/test_proxy.py /tmp/opencode/v326-legacy-21iQVO
```

Результат: **PASS, exit 0**. SOCKS5 CONNECT, UDP ASSOCIATE, HTTP CONNECT,
IPv4/IPv6, DNS A/AAAA through the tunnel, half-close, errors, reconnect и
unchanged links/routes/nftables прошли. Proxy child работал без root,
`CapEff=0`, `CapBnd=0`, `NoNewPrivs=1`.

### Mixed Wire v4

```text
v3.2.6 client → v3.2.5 server: IPv4 3/3, IPv6 3/3
v3.2.5 client → v3.2.6 server: IPv4 3/3, IPv6 3/3
```

Сохранённые legacy binaries v3.2.5 использовались из
`/tmp/opencode/v326-legacy-21iQVO/`:

| Binary | SHA-256 |
|---|---|
| `kestrel` | `d7d8a59c86d2795c56418ee77780088cd2482872a036f577e35d40a9dfc92c06` |
| `kestreld` | `06b7a461736c216fffa0049eb0b0afd611ddaa26340c4dbd07e18c2c4a07d911` |

В локальном release acceptance workflow были также проверены два
target-specific provenance файла, четыре distinct subjects и совпадение
SHA-256 с архивами и SBOM. GitHub publication, cosign signing и OpenWrt
cross-builds в этом локальном прогоне не выполнялись.

Release build local and uncommitted; provenance и SBOM остаются частью workflow
и проверяются target-specific именами.

## 7. Очистка и границы результата

- Удалены root-каталоги `diagnostics/` и `.combat/`, а также временные `*.tmp`,
  `*.bak`, `*.orig`, `*.pcap`, `*.log` вне `.git`.
- `diagnostics/` и `.combat/` игнорируются в `.gitignore`.
- В `docs/` остаются только `OPENWRT.md`, `TECH_DEBT.md` и этот файл.
- Commit, tag и push не выполнялись.

## Исторические протоколы

Ниже сохранены компактные summaries отдельных документов. Полные текущие
статусы и общий реестр находятся выше, поэтому старые цифры не следует
интерпретировать как метрики v3.2.6.

### v3.2.5

Wire v4, 115 тестов, 11 fuzz targets, **5180 production / 2238 test LoC**.
Закрыт этап rootless userspace proxy: SOCKS5, HTTP CONNECT, tunneled DNS,
Docker, OpenWrt и audit package. Combat завершился `FAIL_COUNT=0`; смешанные
пары v3.2.0/v3.2.2/v3.2.4 и v3.2.5 дали IPv4/IPv6 ответы. QA выявил split-read
SOCKS5 reply, literal version check и collision provenance; все эти пункты
закрыты в v3.2.6.

### v3.2.4

Wire v4, **114 тестов**, **5011 / 2220 LoC**, 11 fuzz targets. Добавлены
`0600` Unix control socket, live KEM/PSK/quota rotation, Prometheus metrics,
`--log-json` и pool до `/16`. На локальном `/22` после SIGHUP и socket reload
получено **320/320** ping; два combat-прогона дали `FAIL_COUNT=0`.

### v3.2.2

Wire v4, **109 тестов**, **4815 / 2199 LoC**, 11 fuzz targets и **15/15**
выбранных Miri-тестов. Batch UDP, reusable buffers, FEC ordering, asymmetric
quality и stateful fuzz были добавлены в data plane; смешанные combat-пары
завершились `FAIL_COUNT=0`.

### v3.2.0

Первый Wire v4, несовместимый с v3.1.x: **107 тестов**, **5112 / 2149 LoC**.
Введены versioned identity extension, migration old-master proof, TCP/UDP rekey
с ACK, IPv6 outer endpoint и admission quotas. Release combat завершился
`FAIL_COUNT=0`; Wire v3 и Wire v4 не смешиваются.

### v3.1.1

Последний Wire v3 этап: **99 тестов**, **4925 / 1999 LoC**, `FAIL_COUNT=0`.
Общие фикстуры, FEC 16 групп/256 KiB, ограничение TCP records, IHL fail-closed,
bounded system commands, rollback и `0600` config permissions стали базой для
Wire v4. Исторические V304 P0/P1 были закрыты в v3.1.0/v3.1.1.
