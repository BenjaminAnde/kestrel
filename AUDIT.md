Kestrel Audit — 2026-12-06 — N/A (нет .git, commit SHA недоступен)
TL;DR
Проект не готов к v1.0.1: два «секрета» stealth-слоя (stealth_secret, ключ маски заголовка) выводятся из публичного server_ek, поэтому активный зонд обходит гейт аутентификации, а пассивный наблюдатель читает conn_id и коррелирует сессию при port hopping. Второе проблемное ядро — проверки replays/FEC/probe выполняются до AEAD, из-за чего один неаутентифицированный UDP-пакет роняет сессию, отравляет FEC-группу или является рефлектором. Достоинства: #![forbid(unsafe_code)] во всех 7 файлах, отсутствие .unwrap()/.expect() в проде, корректные контексты Kestrel-v1* и разделение c2s/s2c. Бюджет 5 000 LoC формально соблюдён, но事实ически занято 4 258, а не заявленные 2 745; запас ~742 LoC, и предложенные фиксы съедают почти весь остаток.
Сводка
Severity	A (security)	B (perf/quality)	Всего
CRITICAL	2	0	2
HIGH	11	8	19
MEDIUM	8	13	21
LOW	2	5	7
INFO	1	0	1
Итого	24	26	50
После дедупликации 8 пар находок (A-003+B-002, A-004+B-017, A-005+B-003+B-016, A-012+B-004+B-005, A-014+B-023, A-019+B-024, A-020+B-022) — 42 уникальных проблемы. A-002 повышен с HIGH до CRITICAL при консолидации: это обход аутентификации и деанонимизация через активный probing, что попадает под CRITICAL по общей шкале.
Разрешение [BORDER] / [SECURITY?]:
Находка	Решение
A-009 [BORDER] (vision padding)	Оставлена у A: последствие — обход stealth, не стиль
A-011 [BORDER] (confirm)	Оставлена у A: не ''проверка'' → MITM/pinning
A-012 [BORDER] (kill-switch)	Объединена с B-004/B-005, владелец A (неотключаемая утечка)
A-017 [BORDER] (low-order X25519)	Оставлена у A (крипто-hardening)
A-023 [BORDER] (AAD TCP)	Оставлена у A как spec-drift
B-008 [SECURITY?] (nonce race)	Назначена A (HIGH, P0): риск повтора KEY+nonce
B-016, B-017 [SECURITY?]	Назначены A, объединены с A-005 / A-004
B-019 [SECURITY?] (RNG random)	Оставлена у B, оценка A подтверждена: MEDIUM
B-026 [SECURITY?] (AllowedIps на клиенте)	Оставлена у B как корректность/SPEC_DRIFT; у A передано уведомление
Матрица приоритетов: P0 = 14 (2 CRITICAL + 12 HIGH security), P1 = 5 (HIGH correctness/perf + значимые SPEC_DRIFT), P2 = 24, P3 = 7.
P0 — блокеры
[ID] A-001 [A]
[SEVERITY] CRITICAL
[CATEGORY] crypto | protocol | spec-drift
[LOCATION] crates/kestrel-cli/src/bin/kestrel.rs:92; crates/kestrel-cli/src/bin/kestreld.rs:97; crates/kestrel-transport/src/lib.rs:84-107
[EVIDENCE] set_header_key(blake3::derive_key("kestrel-hdr", &ek)); header_mask() хеширует ct[0..16]; unmask_header() XOR-ит 17 байт. SPEC §7:148 требует BLAKE3(server_ek || "kestrel-hdr").
[IMPACT] Наблюдатель с публичным EK из kestrel://-URI восстанавливает flags||conn_id||seq по одному датаграму → корреляция сессии при смене порта/IP, деанонимизация; это открывает A-003/A-004/A-006.
[ATTACK/TRIGGER] Перехватить один UDP-пакет, вычислить derive_key("kestrel-hdr", EK) и маску от ct[0..16].
[FIX] Выводить ключ маски из master_secret сессии, например derive_key("Kestrel-v1/hdr", master); версионировать формат.
[COST] +12 LoC; 4258→4270.
[CROSS-REF] A-003, A-004, A-006, A-015; SPEC.md:148-158; README.md:42-45.
[ID] A-002 [A]  (HIGH → CRITICAL при консолидации)
[SEVERITY] CRITICAL
[CATEGORY] crypto | protocol
[LOCATION] crates/kestrel-stealth/src/lib.rs:128-131,314-342,388-409
[EVIDENCE] stealth_key(server_ek) = derive_key("Kestrel-stealth/v1", server_ek); verify_session_id() проверяет 16-байт тег этим же ключом;_secret==f(публичный EK).
[IMPACT] Stealth-гейт не аутентифицирует: любой, кто знает EK, штампует свежие валидные session_id с новыми nonce; replay-кэш на 16 384 записей обходится. Активный зонд отличает Kestrel от decoy по факту ServerHello → деанонимизация.
[ATTACK/TRIGGER] sid = ts(8)||random(8)||BLAKE3-keyed(stealth_key(EK), ts||nonce||key_share)[0..16] в ClientHello.
[FIX] Выводить stealth_secret из приватного dk/seed сервера; клиенту — аутентифицированный канал/事前 shared secret либо заменить гейт на проверку владения KEM-секретом.
[COST] +8 LoC (требует изменения протокола); ~4278.
[CROSS-REF] A-007, A-008, A-011; SPEC.md:95-107; README.md:39-41.
[ID] A-003+B-002 [A+B]  владелец A
[SEVERITY] HIGH
[CATEGORY] protocol | crypto
[LOCATION] crates/kestrel-transport/src/lib.rs:828-863; crates/kestrel-cli/src/bin/kestreld.rs:126-138
[EVIDENCE] is_probe(raw) вызывает parse_header(raw) по ещё замаскированному буферу, без unmask_header() и без AEAD; build_probe_reply() шлёт Pong на from. Клиент же маскирует probe в send_probes():731-732.
[IMPACT] (a) Легитимный UDP-failback недостижим: сервер ищет 0x20 в случайных битах маски, conn_id при этом XOR-ится — SPEC §10 сломан; зелёный тест обходит баг вручную вызывая unmask_header(). (b) Атакующий шлёт сырой 0x20||conn_id||seq||16 zero → сервер шлёт валидный запечатанный Pong на подставной source (UDP reflection) и тратит tx_seq.
[ATTACK/TRIGGER] (a) combat_test.sh:183; (b) 33-байт датаграм с flags=0x20, чужим conn_id и source=victim.
[FIX] is_probe(raw, key) через unmask_header(); проверять AEAD probe как в process_payload():554-571; per-peer rate limit наreply.
[COST] +25 LoC (плюс правка 1 теста); ~4303.
[CROSS-REF] A-001, A-015; SPEC.md:162-166,209-212; B-002.
[ID] A-004+B-017 [A+B]  владелец A
[SEVERITY] HIGH
[CATEGORY] crypto | concurrency
[LOCATION] crates/kestrel-crypto/src/lib.rs:180-241; crates/kestrel-transport/src/lib.rs:803-815
[EVIDENCE] Session::open():234 `if !self.rx.accept(seq) { return Err(Replay) }` — accept() мутирует bitmap и last ДО open(); то же в open_raw():240.
[IMPACT] Один поддельный пакет сseq = u64::MAX (или last+2048) очищает окно и выставляет новый last → все реальные in-flight пакеты с旧 seq отвергаются. Повтор сseq <= last занимает бит и блокирует легитимный. AEAD не требуется — DoS без ключа.
[ATTACK/TRIGGER] Датаграм с известным conn_id (A-001) и seq=u64::MAX + 16 байт мусора → сессия мертва до нового handshake (rekey отсутствует).
[FIX] Разделить ReplayWindow::check(seq) (read-only) и commit(seq); коммитить только после Ok(open). Либо буферизовать seq и применять при成功 open.
[COST] +20 LoC; ~4323.
[CROSS-REF] A-001, A-003, A-016; SPEC.md:164-166.
[ID] A-005+B-003+B-016 [A+B]  владелец A (память — B)
[SEVERITY] HIGH
[CATEGORY] memory | protocol | crypto
[LOCATION] crates/kestrel-transport/src/lib.rs:163-224,789-801; crates/kestrel-cli/src/bin/kestreld.rs:139
[EVIDENCE] Три HashMap'а FecDecoder; on_data()/on_fec() вставляют до AEAD (188-190); prune() вызывается только в тесте transport:1183.
[IMPACT] Неаутентифицированные пакеты с уникальными seq создают до 8×2048 B на группу → неограниченный рост до OOM. Поддельный FEC подменяет lens/xor и необратимо портит восстановление: настоящий FEC уже не восстановит группу (missing.len()!=1). Один FecDecoder на всех пиров усиливает эффект.
[ATTACK/TRIGGER] Поток UDP с flags=0x40, уникальными base и xor до 2048 B; либо один bogus-FEC на группу легитимного клиента.
[FIX] LRU на 512 групп + prune(seq-512*8) раз в N пакетов; проверять FEC (AAD = flags||conn_id||base||lens) до вставки; не перезаписывать завершённую группу.
[COST] +35 LoC; ~4358.
[CROSS-REF] A-004; SPEC.md:184-200.
[ID] A-006 [A]
[SEVERITY] HIGH
[CATEGORY] protocol | crypto
[LOCATION] crates/kestrel-cli/src/bin/kestreld.rs:285-311; crates/kestrel-transport/src/lib.rs:678-698,77-82
[EVIDENCE] open_raw(mseq, &migrate_aad(mcid, mseq)) — AAD из conn_id кадра; old_cid берётся из payload (294-296) и сразу a.add_host(ip_of_old_cid, cid) (302-305) без cryptographic binding к старой сессии.
[IMPACT] Клиент атакующего (сессия доступна из A-002) шлёт 0x4D со своим новым cid и old_cid жертвы (из A-001) → сервер привязывает IP жертвы к cid атакующего; ответные пакеты идут в TCP-поток атакующего. Перехват трафика/hijack миграции.
[ATTACK/TRIGGER] 1) прочитать conn_id жертвы; 2) своя сессия; 3) migrate_aad(my_cid, seq), payload=peer_cid||seq||seq; 4) отправить 0x4D.
[FIX] Проверять миграцию ключом/токеном СТАРОЙ сессии; требовать совпадения old_cid с текущим пиром соединения и уникальности IP до add_host.
[COST] +30 LoC; ~4388.
[CROSS-REF] A-001, A-002; SPEC.md:136-137,209-212.
[ID] A-007 [A]
[SEVERITY] HIGH
[CATEGORY] protocol | supply-chain
[LOCATION] crates/kestrel-stealth/src/lib.rs:300-306,602-614; crates/kestrel-cli/src/lib.rs:169-178; scripts/install.sh:103
[EVIDENCE] SNI из неаутентифицированного ClientHello → format!("{}:443", host) → TcpStream::connect; инсталлятор по умолчанию fallback_addr="auto".
[IMPACT] SSRF: SNI=169.254.169.254/127.0.0.1/внутренний хост → сервер под root подключается и прозрачно проксирует байты зонда; DNS rebinding при каждом connect, без allowlist/pin.
[ATTACK/TRIGGER] TCP-подключение к kestreld с server_name=169.254.169.254.
[FIX] Разрешать только публичные DNS-имена; отклонять IP-литералы и reserved ranges (is_loopback/is_private/is_link_local/is_unspecified); проверять адрес после резолва; при нарушении — фиксированный decoy.
[COST] +40 LoC; ~4428.
[CROSS-REF] A-008, A-022; SPEC.md:107-114; README.md:36-38.
[ID] A-008 [A]
[SEVERITY] HIGH
[CATEGORY] protocol | error-handling
[LOCATION] crates/kestrel-stealth/src/lib.rs:556-631,60-62; crates/kestrel-cli/src/bin/kestreld.rs:243-254
[EVIDENCE] Каждый невалидный handshake → TcpStream::connect(5s)+write+copy_bidirectional(300s); на accept — tokio::spawn без семафора; read_timeout применяется к каждому read() отдельно.
[IMPACT] Исчерпание FD/памяти/исходящих соединений: 1 зонд/с удерживает outbound-сокет до 300 с; slowloris по 1 байту держит соединение сколь угодно долго.
[ATTACK/TRIGGER] Множество TCP-подключений с битым session_id, не закрывающие write half.
[FIX] Глобальный semaphore на relay (например 64), per-IP rate limit, жёсткий deadline на весь handle(), уменьшить relay_timeout.
[COST] +35 LoC; ~4463.
[CROSS-REF] A-007, A-018, A-022; SPEC.md:105-114.
[ID] A-009 [A] [BORDER]
[SEVERITY] HIGH
[CATEGORY] spec-drift | protocol
[LOCATION] crates/kestrel-transport/src/lib.rs:387-405,486-510; crates/kestrel-stealth/src/lib.rs:486-537; crates/kestrel-cli/src/lib.rs:494-530
[EVIDENCE] write_tcp_frame() пишет 0x18|conn_id|u16 len|seq напрямую в TCP, без записи 0x17; frame_packet()/parse_frame()/vision_target() используются только в тестах и fuzz.
[IMPACT] SPEC §6 обещает vision padding 900-1380 для первых 12 записей и TLS-shaped control plane; в проде длины кадров равны длинам IP-пакетов, в потоке видны константные magic 0x18/0x1A/0x4D. DPI отличает протокол.
[ATTACK/TRIGGER] Пассивно собрать первые 12 TCP-кадров.
[FIX] Интегрировать frame_packet()+vision_target() в TCP-путь и распаковку в spawn_tcp_reader/recv — либо честно убрать обещание из SPEC/README.
[COST] +30 LoC на интеграцию (или −2 LoC на честную правку SPEC); ~4493.
[CROSS-REF] A-010; SPEC.md:116-135; README.md:30-49.
[ID] A-010 [A]
[SEVERITY] HIGH
[CATEGORY] protocol | spec-drift
[LOCATION] crates/kestrel-stealth/src/lib.rs:422-443,595-599; crates/kestrel-cli/src/bin/kestrel.rs:70-71
[EVIDENCE] ServerHello key_share = server_x_pk[32]||confirm[16] = 48 B, random[32]=0, session_id[32]=0, extensions только 0x002B/0x0033. Реальный X25519MLKEM768 SH несёт 1120 B.
[IMPACT] Активный зонд мгновенно отличает Kestrel от гибридного TLS 1.3 по нулевому random и 48-байтовому key share. SPEC §4:86-88 сам фиксирует несовместимость с §12 «TLS 1.3-shaped».
[ATTACK/TRIGGER] Любое TCP-подключение к серверу, осмотр ServerHello.
[FIX] Вариант A: валидный 1120-B SH + confirm в отдельном extension; вариант B (дешевле): честно пометить SH как кастомный в SPEC/README.
[COST] +50 LoC (A) или −2 LoC (B); ~4543 / ~4256.
[CROSS-REF] A-011; SPEC.md:86-91,231-236.
[ID] A-012+B-004+B-005 [A+B]  владелец A
[SEVERITY] HIGH
[CATEGORY] error-handling | spec-drift | concurrency
[LOCATION] crates/kestrel-cli/src/lib.rs:272-334,295-320; crates/kestrel-cli/src/bin/kestrel.rs:142-143; crates/kestrel-cli/src/bin/kestreld.rs:54-57; deploy/kestreld.service:11-19
[EVIDENCE] Drop: Command::new(prog).arg("del") + args из add() = `ip del route replace 0.0.0.0/1 dev tun` — невалидно; ошибка игнорируется; sysctl из apply_server():309-310 не сохраняется/не откатывается; клиент ловит только ctrl_c(); die() вызывает process::exit() внутри spawned task.
[IMPACT] Kill-switch не работает: маршруты 0.0.0.0/1, 128.0.0.0/1, исключение для сервера и nft-правила остаются. При SIGTERM (штатный systemctl stop) Drop не вызывается; при panic=abort тоже. SPEC §11/README:82 обещают rollback «on any exit path».
[ATTACK/TRIGGER] systemctl stop / kill -TERM; ошибка в kestreld:271 → process::exit → утечка hop-nft из 99-102.
[FIX] Хранить полный argv отката (`["ip","route","del",...]`), сохранить старые значения sysctl и возвращать их; ловить SIGINT+SIGTERM; die() в task заменить на return/log.
[COST] +26 LoC + 1 строка юнита; ~4584.
[CROSS-REF] SPEC.md:223-227; README.md:80-82,109-110.
[ID] A-013 [A]
[SEVERITY] HIGH
[CATEGORY] supply-chain
[LOCATION] scripts/install.sh:4,60-81,63-68; README.md:56,59,94-95
[EVIDENCE] `if curl ... "$SHA_URL" ... && command -v sha256sum ...; then ... fi` — при отсутствии checksum/утилиты установка продолжается; fallback: git clone из KESTREL_REPO (переопределяется окружением) + cargo build от root; curl|sudo bash.
[IMPACT] Root-установка без реальной проверки целостности. Подмена артефакта или KESTREL_REPO=attacker/kestrel → произвольный код с root и доступом к seed в /etc/kestrel/server.toml. README называет tarball «verified». Checksum и архив из одного источника — нет независимого trust anchor.
[ATTACK/TRIGGER] MITM/компрометация release/переопределение переменной окружения.
[FIX] Требовать успешной проверки SHA256 (die при отсутствии), фиксировать commit, подписывать релизы (cosign), описать TOFU в README.
[COST] +30 LoC shell (в Rust-бюджет не входит).
[CROSS-REF] A-014; README.md:53-64.
[ID] A-015 [A]
[SEVERITY] HIGH
[CATEGORY] protocol | spec-drift
[LOCATION] crates/kestrel-transport/src/lib.rs:273-284,324-336; crates/kestrel-cli/src/bin/kestrel.rs:93-95; crates/kestrel-cli/src/lib.rs:163; crates/kestrel-cli/src/bin/kestreld.rs:99-102
[EVIDENCE] hop secret = derive_key("kestrel-hop-secret", &ek) — публичный; SPEC §8 требует BLAKE3(server_ek||"kestrel-hop-v1"); into_client_config() ставит udp_port_range: None.
[IMPACT] Расписание портов вычисляется любым наблюдателем → layer 4 не работает. Клиент по --uri вообще не hops, а сервер redirect-ит диапазон только при наличии udp_port_range → десинхронизация.
[ATTACK/TRIGGER] slot=now/45, port=lo+BLAKE3(secret||"kestrel-hop-v1"||slot)[0..4] mod span — известен заранее.
[FIX] Выводить hop_secret из master secret; задавать range в URI/config по умолчанию; привести KDF к SPEC.
[COST] +15 LoC; ~4599.
[CROSS-REF] A-001; SPEC.md:168-182; README.md:24,44-45.
[ID] B-008 [A]  [SECURITY?] → назначено A
[SEVERITY] HIGH
[CATEGORY] crypto | concurrency
[LOCATION] crates/kestrel-transport/src/lib.rs:899-907
[EVIDENCE] `let seq = shared.lock()...tx_seq()` под одним локом; `s.seal(...)` под другим; между ними TCP-reply task (kestreld.rs:202-205) может инкрементировать счётчик.
[IMPACT] AAD/заголовок несут seq=N, а фактический nonce — N+1: пакет отвергается; при двух параллельных send'ах возможен повтор KEY+nonce с разными потоками — нарушение SPEC §3 «KEY+nonce MUST NOT repeat».
[ATTACK/TRIGGER] Одновременный TCP-fallback и UDP-ответ для одного conn_id.
[FIX] Одна критическая секция: один lock → tx_seq → seal → write_header (как в ClientTransport::send():489-495).
[COST] ±2 LoC.
[CROSS-REF] SPEC.md:50; B-006.
P1 — до следующего релиза
[ID] B-001 [B]
[SEVERITY] HIGH
[CATEGORY] concurrency
[LOCATION] crates/kestrel-cli/src/bin/kestrel.rs:141-169
[EVIDENCE] Ветка select! `out = async { let mut t = transport.lock().await; t.recv().await }` держит единственный mutex на весь бесконечный recv(); rx.recv()/tick/probe не могут взять лок.
[IMPACT] Односторонний трафик (UDP в чёрной дыре, сервер молчит) парализует клиент: failover/hop/probe никогда не срабатывают; при переключении ветки select! дропает future с уже извлечённым пакетом из TUN → потеря пакета.
[ATTACK/TRIGGER] Блокировка UDP без TCP-failover; тихий сервер после handshake.
[FIX] Вынести recv() в отдельную задачу с mpsc-каналом; в select! ждатьrecv_rx.recv(), не удерживая transport lock.
[COST] +15/-5 LoC.
[CROSS-REF] B-006, B-009; SPEC.md:202-212.
[ID] B-006 [B]
[SEVERITY] HIGH
[CATEGORY] concurrency | perf
[LOCATION] crates/kestrel-cli/src/bin/kestreld.rs:210-213; crates/kestrel-transport/src/lib.rs:891-915
[EVIDENCE] `let g = t_out.lock().await; g.send(cid,&p).await` — глобальный tokio::Mutex удерживается на время send_to().await; также kestreld:123 берёт лок ради клона Arc<UdpSocket>.
[IMPACT] Один медленный пир с заполненным receive buffer блокирует UDP-ingress, TCP-handshake и idle-task — DOS одного клиента停下来 сервер.
[ATTACK/TRIGGER] tc netem на исходящем интерфейсе + 200 handshake/с.
[FIX] Клонировать Arc<UdpSocket>/Arc<Mutex<Session>> под локом, освободить лок до await; либо сделать send() &self-методом на уже внутреннем Arc<UdpSocket>.
[COST] +10/-4 LoC.
[CROSS-REF] B-001, B-015.
[ID] B-007+B-015 [B]
[SEVERITY] HIGH
[CATEGORY] perf | error-handling
[LOCATION] crates/kestrel-cli/src/bin/kestreld.rs:59,117-125,146-165
[EVIDENCE] note_drop() — no-op, но format! вычисляется до вызова; каждая датаграмма: новая BytesMut(2048)+memset+to_vec(); inactive_since(PEER_TTL) — полный обход HashMap на каждый пакет с инвертированным условием (>64 неактивных).
[IMPACT] На мусорном UDP-флуде heap-аллокации + O(N) обход + до 5 захватов глобального мьютекса на пакет → order-of-magnitude деградация; счётчик d drops мёртв.
[ATTACK/TRIGGER] ≥50k pps датаграмм длиной ≥33 B со случайным conn_id.
[FIX] Переиспользовать буфер вне loop; note_drop инкрементирует AtomicUsize; логировать с rate-limit без format!; inactive_since — раз в 30 с в idle-таске.
[COST] +2/-9 LoC.
[CROSS-REF] B-003, B-006.
[ID] A-011 [A]
[SEVERITY] MEDIUM
[CATEGORY] crypto | spec-drift
[LOCATION] crates/kestrel-stealth/src/lib.rs:412-420,445; crates/kestrel-cli/src/bin/kestrel.rs:70-71; crates/kestrel-transport/src/lib.rs:658-659
[EVIDENCE] shi.confirm нигде в проде не сравнивается (только stealth:699 в тесте); validate_client() проверяет только длину EK=1184; нет TOFU/pinning.
[IMPACT] SPEC §4 «сервер доказывает владение EK» не выполняется; подмена EK в URI даёт MITM без индикации (сама сессия всё же защищена ML-KEM, поэтому не CRITICAL).
[ATTACK/TRIGGER] Подменить server_ek_b64 в конфиге/URI на свой EK.
[FIX] ct_eq(shi.confirm, server_confirm(expected_secret, session_id, shi.x_pk)) + явное подтверждение fingerprint EK.
[COST] +15 LoC.
[CROSS-REF] A-002, A-010; SPEC.md:86-91.
[ID] B-026 [B]
[SEVERITY] MEDIUM
[CATEGORY] correctness | spec-drift
[LOCATION] crates/kestrel-tun/src/lib.rs:238-308; crates/kestrel-cli/src/bin/kestrel.rs:109
[EVIDENCE] static_match() ищет V6(::ffff:10.0.0.2) только в v6-дереве; `let _allowed` на клиенте — AllowedIps построен, но не используется ни в send, ни в recv.
[IMPACT] IPv4-mapped адрес не совпадает с правилом 10.0.0.0/8; SPEC §11 «cryptokey routing» на клиенте не реализован — нет проверки источника входящего пакета.
[ATTACK/TRIGGER] Пакет с IPv4-mapped IPv6 source; долгоживущий peer с частой миграцией.
[FIX] В static_match для V6 с to_ipv4() пробовать v4-дерево; добавить prune_stale(ttl); либо убрать мёртвый _allowed и явно документировать ограничение.
[COST] +12 LoC.
[CROSS-REF] SPEC.md:214-221.
P2 / P3 — бэклог
P2 (MEDIUM): A-014+B-023 (CI без audit/deny/fuzz-check/tokei; actions по плавающим тегам), A-016 (нет rekey до 2^32 AES-GCM; при 1 Mpps предел за ~72 мин), A-017 (нет was_contributory/zero-check X25519), A-018 (tcp reader без timeout; idle-проверка только на кадре), A-019+B-024 (fuzz не покрывает state machine/replay/FEC; 3 таргета только «не падает»), A-021 (логи conn_id/IP), A-022 [PERF-SIDE-CHANNEL] (тайминговый оракул fallback vs authentic), B-009 (4×50 мс последовательный poll recv, нет batching, let _ = idx), B-010 (open0(): 2 аллокации/3 копии на UDP-пакет — опровергает «in-place»), B-011 (data_aad() — Vec на 17 байт на каждый пакет), B-012 (BLAKE3 mask/hop пересчитывается; AES-NI detection_info), B-013 (TOCTOU alloc_ip → два пира с одним IP), B-014 (die()/process::exit в задаче одного соединения), B-018 (один std::Mutex + O(16384) eviction на handshake; poison → всё в fallback), B-019 (игнорируется ошибка getrandom для TLS random — 32 нуля, SPEC §4 нарушён), B-020 (32 MiB захардкоженных socket buffers на клиент).
P3 (LOW/INFO): A-020+B-022 (LoC в README занижены: 2745 vs 4258; нужен tokei как source of truth), A-023 (AAD TCP-кадра не содержит conn_id, SPEC §6:133), B-021 (saturating_add порта → коллизия bind у 65535), B-025 (смешанные RU/FR комментарии, мёртвый код: note_drop, idx, let _allowed, PacketIo с одной реализацией), A-024 INFO [NEEDS CODE] (валидация длины/implicit rejection в ml-kem 0.3.4 и x25519-dalek 3.0.0 не проверена — исходники зависимостей отсутствуют).
LoC-бюджет
Item	LoC
Фактически сейчас (Rust)	4 258 (5 крейтов 4 203 + fuzz 55)
Заявлено в README	2 745 (2 696 + 49) — занижено на 1 513
Hard cap	5 000 → запас 742
Предложенные фиксы A (Rust)	~+505
Предложенные фиксы B (Rust, net)	~+208
Сумма до дедупликации	~+713 → 4 971 (запас 29)
С учётом совпадения fix-ов (8 пар)	~4 860 (запас ~140)
Shell/CI правки (A-013 +30 shell, A-014 +20 YAML) в Rust-кап не входят, но требуют отдельногоاحظения. Влезает, но без запаса. Что резать, чтобы получить ~250 LoC свободными:
1. A-010 — не интегрировать валидный 1120-B ServerHello, а честно править SPEC/README (−50 вместо +50).
2. A-019+B-024 — не 3 новых fuzz-таргета, а 2 точечных на replay и datagram (экономия ~30).
3. B-009/B-010/B-011/B-012 — отложить микрооптимизации hot path до профилировки (экономия ~30).
4. B-020, A-021, A-024 — отложить (экономия ~22).
5. B-025 уже даёт −15.
Итог после резов: ~4 730–4 750 LoC, запас ~250. Единый source of truth — tokei в CI, а не ручная цифра в README.
Не проверено
- Commit SHA: репозиторий не содержит .git; SHA и diff-историю получить невозможно.
- Динамический анализ не запускался по условию: cargo test, cargo clippy, cargo fuzz, cargo audit/deny, tokei, netns combat_test.sh, timing-замеры — не выполнялись.
- Исходники зависимостей: ml-kem 0.3.4, x25519-dalek 3.0.0, subtle 2.6.1, aes-gcm 0.11.1, blake3 1.8.9 не лежат в репозитории; корректность implicit rejection и проверок длины не подтверждена (A-024).
- База уязвимостей: без сети не проверялись RUSTSEC-адайзори и CVE для зафиксированных версий.
- Окружение: TUN, nftables, systemd, CAP_NET_ADMIN — нет рантайма; поведение Drop/SIGTERM/panic=abort не исполнялось, только выведено из кода.
- Релизные артефакты: .tar.gz/.sha256/подписи отсутствуют — целостность installer-пути не проверялась.
- DPI-эквивалентность: сравнение с реальным Chrome JA3/JA4, валидность TLS-структур (supported_groups/supported_versions без length-prefix, GREASE-значения вне канонического набора) не проверялись инструментально.
- Покрытие тестами: 38 тестов посчитаны статически; coverage-отчёт не генерировался; fuzz/Cargo.lock не сверен с workspace-локом.
- Аппаратная детекция AES-NI/ARMv8: поведение hw_aes() на целевых CPU не проверялось.
- Эксплуатация SSRF/DNS rebinding/атак на probing: не воспроизводилась — только статический разбор путей.
Приложения
Полный отчёт Агента A
[ID] AGENT-A-001
[SEVERITY] CRITICAL
[CATEGORY] crypto | protocol
[LOCATION] crates/kestrel-cli/src/bin/kestrel.rs:92; crates/kestrel-cli/src/bin/kestreld.rs:97; crates/kestrel-transport/src/lib.rs:84-107
[EVIDENCE] `transport.set_header_key(blake3::derive_key("kestrel-hdr", &ek));` — ключ маски derives только из `server_ek`, который является публичным (передаётся в `kestrel://`-URI). `header_mask()` берет `ct[0..16]` из открытого датаграма; `unmask_header()` XOR-ит 17 байт. SPEC §7:148 и README:43-45 утверждают, что заголовок скрыт от наблюдателя.
[IMPACT] Любой пассивный наблюдатель с датаграмом вычисляет mask и восстанавливает flags || conn_id || seq. Постоянный conn_id становится открытым, что даёт корреляцию сессии при смене порта/IP (деанонимизация) и делает возможными A-003/A-006. Конструкция кода (`derive_key`) расходится со SPEC §7 (`BLAKE3(server_ek || "kestrel-hdr")`), но обе публично воспроизводимы.
[ATTACK/TRIGGER] Перехватить один UDP-пакет, знать/publish EK из конфигурации клиента; вычислить маску и прочитать conn_id.
[FIX] Выводить ключ маски из секретного сессионного материала (например, `blake3::derive_key("Kestrel-v1/hdr", master_secret)`), недоступного наблюдателю; заменenu `set_header_key` в обоих бинарниках и в `ServerTransport`. Для обратной совместимости — версионировать флаг/хаш в заголовке.
[COST] +12 LoC, бюджет 4258→4270 из 5000; без [BUDGET].
[CROSS-REF] A-003, A-004, A-006, A-015; SPEC.md:148-158; README.md:42-45.
[ID] AGENT-A-002
[SEVERITY] HIGH  (консолидацией повышено до CRITICAL)
[CATEGORY] crypto | protocol
[LOCATION] crates/kestrel-stealth/src/lib.rs:128-131; 314-342; 388-409
[EVIDENCE] `pub fn stealth_key(server_ek: &[u8]) -> [u8; 32] { blake3::derive_key("Kestrel-stealth/v1", server_ek) }` — "секрет" является детерминированной функцией публичного EK. Далее `verify_session_id()` проверяет 16-байтовый тег этим же ключом.
[IMPACT] Stealth-гейт не аутентифицирует клиента: любой, кто знает EK (он публикуется в URI), может сгенерировать неограниченное число свежих валидных `session_id` с новыми `nonce` и обойти и проверку тега, и replay-кэш (16384 записей бесполезны). SPEC §5:99-103 называет тег "keyed", подразумевая секрет.
[ATTACK/TRIGGER] `sid = ts(8) || random(8) || BLAKE3-keyed(stealth_key(EK), ts||nonce||key_share)[0..16]`; отправить как ClientHello — серверную verify пройдёт.
[FIX] Выводить `stealth_secret` из приватного `dk`/seed сервера, известного только серверу (например, `derive_key("Kestrel-stealth/v1", seed)` в `StealthServer::new`), и отдельно публиковать EK. Клиенту для генерации тега нужен будет аутентифицированный канал/事前 shared secret, либо заменить гейт на реальную проверку владения KEM-секретом.
[COST] +8 LoC; требует изменения протокола/конфигурации, бюджет ~4278; без [BUDGET].
[CROSS-REF] A-007, A-008, A-011; SPEC.md:95-107; README.md:39-41.
[ID] AGENT-A-003
[SEVERITY] HIGH
[CATEGORY] protocol
[LOCATION] crates/kestrel-transport/src/lib.rs:828-863; crates/kestrel-cli/src/bin/kestreld.rs:126-137
[EVIDENCE] `pub fn is_probe(raw: &[u8]) -> Option<UdpHeader> { let h = parse_header(raw)?; if h.flags & FLAG_PROBE != 0 { Some(h) } else { None } }` — проверка идёт по ещё ЗАМАСКИРОВАННОМУ буферу, без вызова `unmask_header()` и без AEAD. Далее `build_probe_reply()` шлёт запечатанный Pong на `from`.
[IMPACT] Неаутентифицированный UDP-пакет с `flags=0x20` и чужим `conn_id` заставляет сервер отправить валидный запечатанный ответ на произвольный source address (UDP reflection/amplification) и несанкционированно инкрементировать `tx_seq` сессии (`build_probe_reply`:837-843). Источник `conn_id` доступен из A-001.
[ATTACK/TRIGGER] Подделать 33-байтовый датаграм `0x20 || conn_id || seq || 16 zero bytes`, подставить source=victim, слать в цикле на сервер: victim получает поток Pong-пакетов от сервера.
[FIX] В `handle_datagram()` сначала снимать маску и проверять AEAD probe-сообщения (как это уже делает клиент в `process_payload`:554-571); `is_probe()` перевести на `unmask_header()`; добавить per-peer rate limit на reply.
[COST] +25 LoC, бюджет ~4303; без [BUDGET].
[CROSS-REF] A-001, A-004, A-015; SPEC.md:162-166, 209-212.
[ID] AGENT-A-004
[SEVERITY] HIGH
[CATEGORY] crypto | concurrency
[LOCATION] crates/kestrel-crypto/src/lib.rs:233-241; crates/kestrel-transport/src/lib.rs:803-815
[EVIDENCE] `pub fn open(...) { if !self.rx.accept(seq) { return Err(CryptoError::Replay); } open(...) }` — `ReplayWindow::accept()` (180-211) мутирует состояние ДО проверки тега AEAD.
[IMPACT] Один поддельный пакет с корректным `conn_id` (A-001) и произвольным `seq` отравляет rx-окно: `seq > last + 2048` очищает bitmap и выставляет новый `last`, после чего все реальные ин-flight пакеты с旧 seq отклоняются как replay. Повтор с `seq <= last` тоже может занять бит и заблокировать легитимный пакет. AEAD-аутентификация не требуется — DoS без ключа.
[ATTACK/TRIGGER] Направить на серверованный `conn_id` датаграм с `seq = u64::MAX` (или `last+2048`) и 16 байтами мусора; затем легитимный трафик сессии падает.
[FIX] Разделить `check(seq)` (только чтение) и `commit(seq)` (вызов после успешного `open`); в `Session::open/open_raw` вызывать `commit` только при `Ok`. Либо хранить "кандидатов" и коммитить по хэшу тега.
[COST] +20 LoC, бюджет ~4323; без [BUDGET].
[CROSS-REF] A-001, A-003, A-005; SPEC.md:164-166.
[ID] AGENT-A-005
[SEVERITY] HIGH
[CATEGORY] memory | concurrency
[LOCATION] crates/kestrel-transport/src/lib.rs:165-224; 789-801; crates/kestrel-cli/src/bin/kestreld.rs:139
[EVIDENCE] `FecDecoder` содержит три `HashMap<u64, ...>`; `on_data()`/`on_fec()` вставляют записи до AEAD; `prune()` определена в 219-223, но в production-коде `kestreld.rs` не вызывается (grep: только тест transport:1183).
[IMPACT] Неаутентифицированные UDP-пакеты с уникальными `seq` создают неограниченные записи (~16 КБ на группу из 8 слотов по 2048 B); при высокой скорости — неконтролируемый рост памяти сервера до OOM. Дополнительно поддельный FEC-пакет подменяет `lens`/`xor` для группы, что ломает легитимное восстановление. SPEC §9:200 допускает prune "MAY", но реально его нет.
[ATTACK/TRIGGER] Слать датаграмы с случайными `conn_id`+`seq` и `flags=0x40`, `len(xor)` до 2048; каждый создаёт новую запись в `fec`/`lens`.
[FIX] Ограничить число групп (LRU 512) и вызывать `dec.prune(seq.saturating_sub(512*8))` в `handle_datagram`; проверять FEC AEAD (AAD = `flags||conn_id||base_seq||lens`) перед вставкой.
[COST] +35 LoC, бюджет ~4358; без [BUDGET].
[CROSS-REF] A-004; SPEC.md:184-200.
[ID] AGENT-A-006
[SEVERITY] HIGH
[CATEGORY] protocol | crypto
[LOCATION] crates/kestrel-cli/src/bin/kestreld.rs:285-311; crates/kestrel-transport/src/lib.rs:678-698,77-82
[EVIDENCE] `let ok = ... s.open_raw(mseq, &migrate_aad(mcid, mseq), &mut mbuf)` — AAD строится из `mcid`, взятого из заголовка КАДРА; `old_cid` берётся из расшифрованного payload (294-296), после чего `a.add_host(ip_of_old_cid, cid)` (302-305) без проверки, что `old_cid` принадлежит тому же клиенту/сессии.
[IMPACT] Аутентифицированный клиент (сессия легко получить из A-002) может сгенерировать migration-фрейм под своим новым `cid` с `old_cid` жертвы (которого он узнаёт из A-001). Сервер привязывает IP жертвы к cid атакующего; `AllowedIps::longest_match` и `writers_tcp` направляют ответные пакеты для IP жертвы в TCP-поток атакующего — перехват трафика/хиджак миграции.
[ATTACK/TRIGGER] 1) прочитать conn_id жертвы; 2) установить свою сессию; 3) `migrate_aad(my_new_cid, seq)`, payload = `victim_cid || seq || seq`, запечатать своим ключом; 4) отправить `0x4D`.
[FIX] Проверять миграцию ключом СТАРОЙ сессии или токеном из старого handshake; требовать совпадения `old_cid` с `peer` текущего TCP-соединения и уникальности Source IP; не добавлять `add_host` без Cryptographic binding.
[COST] +30 LoC, бюджет ~4388; без [BUDGET].
[CROSS-REF] A-001, A-002; SPEC.md:136-137, 209-212.
[ID] AGENT-A-007
[SEVERITY] HIGH
[CATEGORY] protocol | supply-chain
[LOCATION] crates/kestrel-stealth/src/lib.rs:300-306; 602-614; crates/kestrel-cli/src/lib.rs:169-178; scripts/install.sh:103
[EVIDENCE] SNI берётся из неаутентифицированного ClientHello (`String::from_utf8_lossy`), затем `target = format!("{}:443", host)` и `TcpStream::connect(target.as_str())`. Инсталлятор по умолчанию пишет `fallback_addr = "auto"`, что включает `fallback_sni = true`.
[IMPACT] SSRF: зонд может указать `SNI = 169.254.169.254`, `127.0.0.1`, внутренний хост или DNS-имя с rebinding-ом (резолв при каждом connect, без PIN/allowlist) — сервер под root подключится и прозрачно проксирует байты зонда во внутренний сервис на :443. Это нарушает "`auto` — take the SNI ... `<sni>:443`" как безопасную политику и README layer 2.
[ATTACK/TRIGGER] TCP-подключение к порту kestreld с `ClientHello` (или даже просто валидным префиксом TLS), содержащим `server_name = 169.254.169.254`; сервер инициирует исходящее соединение.
[FIX] Allowlist: разрешать только публичные DNS-имена, запретить IP-литералы и wildcard/reserved ranges (`IpAddr::is_loopback/is_private/is_link_local/is_unspecified`), резолвить с ограничением и проверять результат перед connect; при нарушении — фиксированный `fallback_addr`.
[COST] +40 LoC, бюджет ~4428; без [BUDGET].
[CROSS-REF] A-008, A-022; SPEC.md:107-114; README.md:36-38.
[ID] AGENT-A-008
[SEVERITY] HIGH
[CATEGORY] protocol
[LOCATION] crates/kestrel-stealth/src/lib.rs:556-631; 60-62; crates/kestrel-cli/src/bin/kestreld.rs:243-254
[EVIDENCE] Каждое unsuccessful/disconnected соединение порождает `TcpStream::connect` (connect_timeout 5 s), `up.write_all(&first)` и `copy_bidirectional` с `relay_timeout = 300 s`; на сервере на каждый accept — `tokio::spawn` без семафора/лимита.
[IMPACT] Исчерпание ресурсов: один зонд в секунду удерживает до 300 с outbound-сокет и задачу; при массовых probe — FD/память/исходящие соединения иссякают. Сюда же: `read_timeout` применяется к каждому `read()` отдельно (565-568), поэтому slowloris, посылающий по байту, удерживает соединение сколь угодно долго.
[ATTACK/TRIGGER] Множество TCP-подключений с невалидным session_id, не закрывающие write half; сервер создаёт по outbound relay на каждое.
[FIX] Глобальный semaphore на fallback-relay (например, 64), per-IP rate limit, жёсткий deadline на весь `handle()` (не на отдельный read), уменьшить `relay_timeout`.
[COST] +35 LoC, бюджет ~4463; без [BUDGET].
[CROSS-REF] A-007, A-018, A-022; SPEC.md:105-114.
[ID] AGENT-A-009
[SEVERITY] HIGH [BORDER]
[CATEGORY] spec-drift | protocol
[LOCATION] crates/kestrel-transport/src/lib.rs:387-405; 486-510; crates/kestrel-stealth/src/lib.rs:486-537; crates/kestrel-cli/src/lib.rs:494-530
[EVIDENCE] Production `write_tcp_frame()` пишет `magic=0x18 | conn_id | u16 len | seq` прямо в TCP, без TLS record `0x17`. Функции `frame_packet()`/`parse_frame()`/`vision_target()` (формируют 0x17-запись с vision padding 900-1380) вызываются только из unit-тестов и fuzz-таргетов.
[IMPACT] SPEC §6:133-135 обещает "первые 12 записей паддинг 900-1380" и TLS-shaped control plane; в реальном трафике первые 12 пакетов имеют точную длину IP-пакета, а в потоке видны константные magic 0x18/0x1A/0x4D. Компетентный DPI отличает протокол по кадрам и размерам — обход stealth-утверждения README:5-9,30-49.
[ATTACK/TRIGGER] Пассивно собрать первые 12 TCP-записей сессии: длины совпадают с длинами IP-пакетов, отсутствует 0x17-обёртка.
[FIX] Включить `frame_packet(&mut buf, seq, vision_target(i))` в TCP-путь `ClientTransport::send` и соответствующую распаковку в `spawn_tcp_reader`/клиентском `recv`, либо явно убрать обещание vision padding из SPEC/README.
[COST] +30 LoC на интеграцию, бюджет ~4493; без [BUDGET]. [BORDER] в отчёте, потому что это spec-drift с прямым security-следствием (stealth).
[CROSS-REF] A-010, A-023; SPEC.md:116-135; README.md:30-49.
[ID] AGENT-A-010
[SEVERITY] HIGH
[CATEGORY] protocol | spec-drift
[LOCATION] crates/kestrel-stealth/src/lib.rs:422-443; 595-599; crates/kestrel-cli/src/bin/kestrel.rs:70-71
[EVIDENCE] `build_server_hello()` кладёт в key_share `server_x_pk[32] || confirm[16]` = 48 B, zero random[32], zero session_id[32], cipher 0x1302 и ONLY extensions 0x002B + 0x0033. Реальный TLS 1.3 X25519MLKEM768 ServerHello несёт 1120 B key share и обычный набор extension.
[IMPACT] ServerHello не является "Chrome-hybrid-PQ-shaped": 48-байтовый keyshare и нулевой random мгновенно отличают Kestrel от легитимного гибридного TLS 1.3 при активном зонде. SPEC §4:86-88 буквально описывает 48 B, значит несовместимость зафиксирована в самой спецификации — расхождение с заявленной "TLS 1.3-shaped" моделью (SPEC §12:231-236).
[ATTACK/TRIGGER] Активный зонд инициирует любое TCP-соединение с сервером и смотрит длину/содержимое ServerHello.
[FIX] Either send syntactically valid hybrid ServerHello (1120 B key share) и перенести `confirm` в отдельный аутентифицированный extension/запечатанное сообщение, либо честно пометить в SPEC, что SH — кастомный.
[COST] +50 LoC на валидный SH, бюджет ~4543; без [BUDGET].
[CROSS-REF] A-011, A-009; SPEC.md:86-91, 231-236.
[ID] AGENT-A-011
[SEVERITY] MEDIUM [BORDER]
[CATEGORY] crypto | spec-drift
[LOCATION] crates/kestrel-stealth/src/lib.rs:412-420; 445; crates/kestrel-cli/src/bin/kestrel.rs:70-71; crates/kestrel-transport/src/lib.rs:658-659
[EVIDENCE] `server_confirm()` вычисляется от `secret = stealth_key(EK)` (публичный, A-002); `parse_server_hello()` возвращает `confirm`, но ни `kestrel.rs:70-71`, ни `maybe_failover()` (transport:658-659) это поле не проверяют — grep показывает `shi.confirm` только в тестах stealth:699.
[IMPACT] Утверждение SPEC §4:89 "сервер доказывает владение долгосрочным ключом инкапсуляции" не выполняется: confirm вычислим любым, кто знает EK, и клиент его игнорирует. Реальная конфиденциальность держится только на ML-KEM; активный MITM, подменивший EK в URI (нет TOFU/pinning), получает полный контроль над сессией без всякой индикации.
[ATTACK/TRIGGER] Подменить `server_ek_b64` в клиентском конфиге/URI на свой EK — `validate_client()` проверяет только длину 1184 (cli lib:84, 138).
[FIX] Проверять `ct_eq(shi.confirm, server_confirm(expected_secret, session_id, shi.x_pk))` и привязать ожидаемый EK/его fingerprint к конфигурации (TOFU с явным подтверждением).
[COST] +15 LoC, бюджет ~4558; без [BUDGET]. [BORDER]: AEAD всё же даёт неявную аутентификацию держателю dk, поэтому не CRITICAL.
[CROSS-REF] A-002, A-010, A-013; SPEC.md:86-91; README.md:59-64.
[ID] AGENT-A-012
[SEVERITY] HIGH [BORDER]
[CATEGORY] error-handling | spec-drift
[LOCATION] crates/kestrel-cli/src/lib.rs:324-334; 295-320; crates/kestrel-cli/src/bin/kestrel.rs:142-143; deploy/kestreld.service:11-19
[EVIDENCE] В `Drop for RouteGuard`: `Command::new(prog).arg("del")` + args из `add()` = `ip route replace ...` → выполняется `ip del route replace ...` (невалидная команда), ошибка игнорируется. Sysctl из `apply_server()` (309-310) не сохраняется и не откатывается. Клиент ловит только `ctrl_c()`; systemd шлёт SIGTERM по умолчанию (`KillSignal` в юните не задан).
[IMPACT] Kill-switch/откат маршрутов не работает: после выхода остаются `0.0.0.0/1`, `128.0.0.0/1`, исключение для сервера и nft-правила; при SIGTERM (штатный `systemctl stop`) `Drop` вообще не вызывается. SPEC §11:225-227 и README:80-82 обещают rollback "on any exit path".
[ATTACK/TRIGGER] `sudo systemctl stop kestrel-client` или `kill -TERM <pid>`; проверить `ip route` — маршруты остались.
[FIX] Хранить исходные значения sysctl и команды отката в виде полного argv (`["ip","route","del",...]`), SET `KillSignal=SIGINT` в юните, ловить `SIGTERM` через `tokio::signal::unix`.
[COST] +26 LoC + 1 строка юнита, бюджет ~4584; без [BUDGET]. [BORDER]: операционная конфигурация, но последствия — неотключаемая утечка/блэкаул трафика.
[CROSS-REF] SPEC.md:223-227; README.md:80-82, 109-110.
[ID] AGENT-A-013
[SEVERITY] HIGH
[CATEGORY] supply-chain
[LOCATION] scripts/install.sh:4; 60-81; 63-68; README.md:56, 59, 94-95
[EVIDENCE] `if curl ... "$SHA_URL" ... && command -v sha256sum ...; then ...` — при отсутствии checksum-файла или утилиты установка ПРОДОЛЖАЕТСЯ без ошибки. Fallback: `git clone --depth 1 --branch "$VERSION" "https://github.com/${REPO}.git"` (REPO переопределяется окружением) и `cargo build` от root. Всё это запускается как `curl ... | sudo bash`.
[IMPACT] Root-установка без реальной проверки целостности: подмена release-артефакта или переопределённого `KESTREL_REPO` даёт произвольный код с root-правами и доступом к `/etc/kestrel/server.toml` с seed. README:59 называет tarball "verified" — несоответствие. Checksum и архив берутся из одного источника, то есть нет независимого trust anchor (TOFU).
[ATTACK/TRIGGER] MITM/compromised release/указать `KESTREL_REPO=attacker/kestrel` при запуске однострочника.
[FIX] Требовать успешной проверки SHA256 (`die` при отсутствии), фиксировать commit в fallback-клоне, подписывать релизы (cosign/sigstore) и публиковать подпись отдельно; в README явно описать TOFU.
[COST] +30 LoC shell (не в Rust-бюджете), бюджет Rust ~4584; без [BUDGET].
[CROSS-REF] A-014; README.md:53-64.
[ID] AGENT-A-014
[SEVERITY] MEDIUM
[CATEGORY] supply-chain | testability
[LOCATION] .github/workflows/release.yml:21-29; 43-51; 79-96; Cargo.lock:146-148, 790-792, 1122-1123, 1170-1171
[EVIDENCE] `dtolnay/rust-toolchain@stable`, `actions/checkout@v4`, `taiki-e/install-action@cross` — плавающие теги; нет `cargo audit`, `cargo deny`, pinning SHA action'ов, нет job'а fuzzing. За.lock зафиксированы ml-kem 0.3.4, blake3 1.8.9, x25519-dalek 3.0.0, subtle 2.6.1, tokio 1.54.1, aes-gcm 0.11.1 (git/patch-зависимостей нет — позитив).
[IMPACT] Нет автоматического обнаружения RUSTSEC-уязвимостей/несвободных лицензий; смена `stable` или action-тега может незаметно изменить toolchain/артефакт. README:94-95 обещает "CI runs tests and clippy on every push/PR" — это верно, но не упоминает отсутствие audit/deny/fuzz.
[ATTACK/TRIGGER] Появление RUSTSEC-адайзори для ml-kem/x25519-dalek не приведёт к провалу CI; компрометация action-тега — к подмене бинарника.
[FIX] Добавить `rustsec/audit-check`, `EmbarkStudios/cargo-deny`, зафиксировать actions по SHA, закрепить toolchain в `rust-toolchain.toml`, добавить `cargo fuzz` smoke-job.
[COST] +20 LoC CI (в Rust-бюджет не входит); без [BUDGET].
[CROSS-REF] A-013, A-019; README.md:84-95.
[ID] AGENT-A-015
[SEVERITY] HIGH
[CATEGORY] protocol | spec-drift
[LOCATION] crates/kestrel-transport/src/lib.rs:273-284; 324-336; crates/kestrel-cli/src/bin/kestrel.rs:93-95; crates/kestrel-cli/src/lib.rs:163; crates/kestrel-cli/src/bin/kestreld.rs:99-102
[EVIDENCE] `derive_hop_port()` использует `secret`, но в клиенте он = `derive_key("kestrel-hop-secret", &ek)` (публичный), а SPEC §8:173-177 требует `hop_secret = BLAKE3(server_ek || "kestrel-hop-v1")`. У `ConnectionUri::into_client_config()` поле `udp_port_range: None`, поэтому URI-клиент из README:76 hopping вообще не включает; сервер включает только при конфиге.
[IMPACT] Расписание портов вычисляется любым наблюдателем (EK публичен) — hops предсказуемы, layer 4 README:44 не работает. Плюс расхождение KDF со SPEC §8 и десинхронизация: клиент по URI шлёт на один порт, сервер redirect-ит диапазон только при наличии `udp_port_range`.
[ATTACK/TRIGGER] Наблюдатель с EK считает `slot = now/45`, `port = lo + BLAKE3(secret||"kestrel-hop-v1"||slot)[0..4] mod span` и знает следующий порт; при `--uri` клиент не hops вовсе.
[FIX] Выводить hop_secret из сессионного/master secret; задавать range по умолчанию в `into_client_config()` или явно требовать его в URI; привести KDF-строку к SPEC.
[COST] +15 LoC, бюджет ~4599; без [BUDGET].
[CROSS-REF] A-001; SPEC.md:168-182; README.md:24, 44-45.
[ID] AGENT-A-016
[SEVERITY] MEDIUM
[CATEGORY] crypto
[LOCATION] crates/kestrel-crypto/src/lib.rs:58-63; 226-231
[EVIDENCE] `aes_nonce()` = `salt[0..4] || seq[8]`; `tx_seq` увеличивается до `u64::MAX` (`checked_add`), rekey в коде отсутствует (grep нет `rekey`/`rotate_key`). SPEC §3:50 говорит только "KEY+nonce MUST NOT repeat".
[IMPACT] AES-GCM имеет предел ~2^32 вызовов на один ключ (NIST SP 800-38D): при 1 Mpps предел достигается ~72 мин, при 10 Gbps и 1500 B — ~1.5 ч. После этого безопасность GCM деградирует (risk of tag forgery). `CryptoError::Nonce` срабатывает только на 2^64.
[ATTACK/TRIGGER] Долгоживущий туннель с высоким throughput; накопление 2^32 кадров без rekey.
[FIX] Ввести рекей по порогу `tx_seq >= 1<<32` (новый handshake или внутренний KDF с контекстом `Kestrel-v1/rekey`), обменять seq/salt; для XChaCha20 порог можно оставить 2^64.
[COST] +40 LoC, бюджет ~4639; без [BUDGET].
[CROSS-REF] SPEC.md:47-50.
[ID] AGENT-A-017
[SEVERITY] MEDIUM [BORDER]
[CATEGORY] crypto
[LOCATION] crates/kestrel-crypto/src/lib.rs:297-306; 318-329
[EVIDENCE] `let ss_x = es.diffie_hellman(&PublicKey::from(cx));` — нет проверки `SharedSecret::was_contributory()` / low-order point для `cx` (client) и `sx` (server). Проверка длины 32 есть, проверки нулевой точки нет.
[IMPACT] Клиент может прислать low-order X25519 публичный ключ (включая все нули): общий X25519 ss становится нулевым. PQ-часть остаётся, поэтому прямого компромата нет, но нарушается свойство гибридного обмена и открывается путь к атакам при будущем ослаблении KEM; рекомендация x25519-dalek — отклонять не-contributory ss.
[ATTACK/TRIGGER] Подставить `client_x_pk = [0;32]` в ClientHello (A-002 позволяет пройти stealth) и наблюдать, что сервер всё равно завершает handshake.
[FIX] После `diffie_hellman` проверять `ct_eq(ss_x.as_bytes(), &[0u8;32])` (или `was_contributory()`) и возвращать `CryptoError::Kem` до decapsulation/derive.
[COST] +6 LoC, бюджет ~4645; без [BUDGET]. [BORDER]: hardening без доказанной эксплуатации в текущем KEM-контуре.
[CROSS-REF] A-002, A-011; SPEC.md:41-50.
[ID] AGENT-A-018
[SEVERITY] MEDIUM
[CATEGORY] concurrency | error-handling
[LOCATION] crates/kestrel-transport/src/lib.rs:345-385; crates/kestrel-cli/src/bin/kestreld.rs:282-335
[EVIDENCE] `spawn_tcp_reader()` вызывает `read_exact_checked()` без timeout; серверный цикл `while let Some(msg) = rx.recv().await` не имеет idle-deadline, проверка `started.elapsed() > PEER_TTL` (334) выполняется только при получении кадра.
[IMPACT] После успешного handshake (доступного любому из A-002) зонд держит TCP-соединение открытым сколь угодно долго, не отправляя кадров: сервер держит задачу, сокет и `tcp_writers` запись. Медленный по байту slowloris также не имеет таймаута.
[ATTACK/TRIGGER] Установить соединение, отправить ClientHello, затем молча удерживать открытым; повторить тысячи раз.
[FIX] Обернуть чтения 19-байтового заголовка и тела в `tokio::time::timeout(PEER_TTL, ...)`; проверять idle в `select!` с `sleep` даже без входящих кадров.
[COST] +20 LoC, бюджет ~4665; без [BUDGET].
[CROSS-REF] A-008; SPEC.md:202-212.
[ID] AGENT-A-019
[SEVERITY] MEDIUM
[CATEGORY] testability
[LOCATION] fuzz/fuzz_targets/fuzz_client_hello.rs:9-16; fuzz_data_frame.rs:8-17; fuzz_udp_packet.rs:7-22
[EVIDENCE] Таргеты покрывают только `parse_client_hello/parse_server_hello/inspect_first_bytes`, `frame_packet/parse_frame/open`, `parse_header/is_probe/extract_addrs/FecDecoder`. Не покрываются `ServerTransport::handle_datagram`, `unmask_header`, `Session::open/open_raw`, `ReplayWindow::accept`, `server_accept/client_finish`, `AllowedIps::add/route_out`, state machine `spawn_tcp_reader`.
[IMPACT] Наиболее опасные парсеры и состояние (A-004/A-005/A-006) не фuzzятся; README:104-105 подаёт наличие fuzz-таргетов как гарантию zero-panic, coverage не проверяется.
[ATTACK/TRIGGER] Не требуется — пробел в тестировании; malformed input в `handle_datagram` может вызвать панику/состояние, которое fuzz не нашёл.
[FIX] Добавить targets `fuzz_datagram.rs` (unmask+handle_datagram с фиктивным peer), `fuzz_session.rs` (ReplayWindow+open_raw), `fuzz_tcp_reader.rs` (fragmented frames) в `fuzz/Cargo.toml`.
[COST] +60 LoC fuzz, бюджет ~4725; без [BUDGET].
[CROSS-REF] A-004, A-005, A-014; README.md:101-105.
[ID] AGENT-A-020
[SEVERITY] LOW
[CATEGORY] spec-drift | doc
[LOCATION] README.md:27; 101-105
[EVIDENCE] Заявлено "2 745 LoC / 2 696 в пяти крейтах + 49 fuzz". Реальный `wc -l`: крейты 4203, fuzz 55, итого 4258; non-blank: 3830+49 = 3879; non-test `wc -l` по крейтам 3100. Ни одна схема подсчёта не даёт 2745/2696 (число 49 совпадает лишь с non-blank LoC трёх fuzz-файлов, но это не "49 targets").
[IMPACT] Заведомо неверная метрика в README:3,27,97-102; создаёт ложное ощущение budgets/аудируемости. Hard cap 5000 при этом соблюдён (4258), но запас ~742 LoC, а не "~2255".
[ATTACK/TRIGGER] `find crates fuzz -name '*.rs' -print0 | xargs -0 wc -l` → 4258.
[FIX] Исправить цифры на 4258 (или явно указать convention, напр. "3100 LoC production code, 1158 tests, 55 fuzz"), уточнить "3 fuzz target'а / 49 non-blank LoC".
[COST] -3/+3 LoC docs; бюджет не меняется.
[CROSS-REF] SPEC.md:27-35; README.md:3.
[ID] AGENT-A-021
[SEVERITY] MEDIUM
[CATEGORY] doc | privacy
[LOCATION] crates/kestrel-cli/src/bin/kestreld.rs:276; crates/kestrel-cli/src/bin/kestrel.rs:140; scripts/install.sh:149-150
[EVIDENCE] `println!("peer {cid:#x} -> {ip}");`, `println!("kestrel connected to {server} (conn_id={cid:#x}, ip={tunnel_ip})");`, installer печатает полный URI в терминал.
[IMPACT] В логи/терминал попадают session-идентификатор, внутренний IP клиента и адрес сервера — метаданные, которые SPEC §12 и README обещают скрывать. При `Restart=always` и systemd journal это постоянная привязка "время ↔ conn_id ↔ client IP". conn_id к тому же восстанавливается пассивно (A-001).
[ATTACK/TRIGGER] Чтение `journalctl -u kestreld` или скриншота терминала даёт активные session ID и IP.
[FIX] Заменить на debug-уровень с хэшированным ID (`blake3(cid)[0..4]`) и отключить по умолчанию; не печатать internal IP в stdout.
[COST] +8 LoC, бюджет ~4733; без [BUDGET].
[CROSS-REF] A-001; SPEC.md:229-239.
[ID] AGENT-A-022
[SEVERITY] MEDIUM [PERF-SIDE-CHANNEL]
[CATEGORY] protocol | error-handling
[LOCATION] crates/kestrel-stealth/src/lib.rs:588-628; 60-62; SPEC.md:113-114
[EVIDENCE] Ветка `Authentic`: `server_accept` + `write_all(ServerHello)` — ответ за микросекунды. Ветка `Fallback`: `TcpStream::connect` (до 5 s) + write + `copy_bidirectional` (до 300 s); при неудаче connect return Err без единого байта в ответ.
[IMPACT] Тайминговый/поведенческий оракул: зонд отличает "узнанный" клиент от "чужого" по времени первого байта и по факту TCP-reset/EOF. SPEC §5:113-114 утверждает "Kestrel emits no protocol-specific error", но разница в поведении observable. Усугубляется A-007/A-008.
[ATTACK/TRIGGER] Отправить два почти одинаковых ClientHello (один с валидным tag, один с битым) и измерить время до первого байта / длину потока.
[FIX] Добавить фиксированную минимальную задержку/общий путь ответа для обеих ветвей, превратить ошибки connect в тот же fallback-to-fixed-decoy path; не завершать соединение сразу при connect error.
[COST] +20 LoC, бюджет ~4753; без [BUDGET]. Помечено [PERF-SIDE-CHANNEL], т.к. причина — разница во времени/ресурсах с security-последствием.
[CROSS-REF] A-007, A-008; SPEC.md:105-114.
[ID] AGENT-A-023
[SEVERITY] LOW [BORDER]
[CATEGORY] spec-drift | crypto
[LOCATION] crates/kestrel-transport/src/lib.rs:486-495; crates/kestrel-cli/src/bin/kestreld.rs:318; crates/kestrel-cli/src/lib.rs:198-206
[EVIDENCE] `let aad = seq.to_be_bytes();` — TCP data-кадры аутентифицируют только seq. SPEC §6:133 требует `aad = seq || conn_id`. Аналогично `sess.open(fr.seq, &fr.seq.to_be_bytes(), ...)` в kestreld.rs:318.
[IMPACT] AAD не привязан к `conn_id` кадра; при миграции/смене cid в рамках одной сессии возможна теоретическая подмена контекста кадра. Практический риск невелик (ключи раздельные), поэтому LOW.
[ATTACK/TRIGGER] Требуется доступ к ключу сессии; без ключа —难以 эксплуатировать.
[FIX] Использовать `migrate_aad(conn_id, seq)` (уже есть в transport:77-82) для TCP data/assign и на клиенте, и на сервере.
[COST] +4 LoC, бюджет ~4757; без [BUDGET]. [BORDER]: только spec-drift без доказанного exploitation.
[CROSS-REF] A-011; SPEC.md:128-137.
[ID] AGENT-A-024
[SEVERITY] INFO
[CATEGORY] crypto | testability
[LOCATION] crates/kestrel-crypto/src/lib.rs:283-292; 297-308; Cargo.lock:790-792; crates/kestrel-crypto/Cargo.toml:15
[EVIDENCE] `client_offer()` проверяет только `server_ek.is_empty()` и delegates `EncapsulationKey::new_from_slice`; `server_accept()` проверяет только `kem_ct.is_empty()` и delegates `decapsulate_slice`. Проверка длины 1184 EK / 1088 ct есть в `validate_client()` (cli lib:84), но внутри crypto-крейта явной нет.
[IMPACT] [NEEDS CODE] Исходники `ml-kem 0.3.4` и `x25519-dalek 3.0.0` в репозитории отсутствуют; не могу подтвердить, что `new_from_slice`/`decapsulate_slice` отклоняют некорректные длины и реализуют implicit rejection (FIPS 203) без паники на злонамеренном вводе. Локальные тесты `untrusted_input_never_panics` (crypto:482-495) покрывают только короткие входы ≤40 B.
[ATTACK/TRIGGER] Не установлен: требуется исходный код зависимостей или их аудит.
[FIX] Добавить явные проверки `server_ek.len() == 1184`, `kem_ct.len() == 1088` до вызовов ml-kem и fuzz-таргет на `server_accept` с mutation ct (см. A-019).
[COST] +6 LoC, бюджет ~4763; без [BUDGET].
[CROSS-REF] A-019; SPEC.md:80-81; README.md:237-238.
Сводка Агента A: 1 CRITICAL / 12 HIGH / 8 MEDIUM / 2 LOW / 1 INFO = 24. Позитивы: #![forbid(unsafe_code)] во всех 7 .rs; .unwrap()/.expect()/todo!/unimplemented!() отсутствуют; git/patch-зависимостей нет; контексты Kestrel-v1* и разделение c2s/s2c (crypto:331-357) соответствуют SPEC §3. Цепочки: A-001 → A-003/A-004/A-006; A-002 → A-007/A-008/A-011.
Полный отчёт Агента B
[ID] AGENT-B-001
[SEVERITY] HIGH
[CATEGORY] concurrency
[LOCATION] crates/kestrel-cli/src/bin/kestrel.rs:141-169
[EVIDENCE] 141: loop { 142: tokio::select! { 143: _ = tokio::signal::ctrl_c() => break, 144: Some(p) = rx.recv() => { let mut t = transport.lock().await; ... } 152: out = async { let mut t = transport.lock().await; t.recv().await } => { ... } 158: _ = tick.tick() => { ... } 164: _ = probe.tick() => { ... }
[IMPACT] Ветка `recv()` удерживает единственный `transport: Arc<tokio::sync::Mutex<...>>` на всё время `t.recv()`, а `recv()` — бесконечный цикл. Пока нет входящего пакета, ветки `rx.recv()`, `tick` (failover/hop) и `probe` не могут взять лок. Если `rx.recv()` сработал, но обработчик завис на локе, `select!` при завершении другой ветки dropping эту future — пакет из TUN теряется. Односторонний трафик парализует клиент: failover никогда не срабатывает.
[ATTACK/TRIGGER] Любая блокировка UDP без TCP-failover; «только исходящий ping»; сервер, который молчит после handshake; FEC-шум без валидных пакетов.
[FIX] Не держать лок через await в select!. Разделить транспорт на Arc<UdpSocket> + Arc<Mutex<Session>> и запустить recv() в отдельной задаче с mpsc-каналом.
[COST] ~+15/-5 LoC.
[CROSS-REF] AGENT-B-009, AGENT-B-006; SPEC.md:§10.
[ID] AGENT-B-002
[SEVERITY] HIGH
[CATEGORY] protocol
[LOCATION] crates/kestrel-transport/src/lib.rs:828-831; crates/kestrel-cli/src/bin/kestreld.rs:126-138
[EVIDENCE] 828: pub fn is_probe(raw: &[u8]) -> Option<UdpHeader> { 829: let h = parse_header(raw)?; // raw ещё ЗАМАСКИРОВАН 830: if h.flags & FLAG_PROBE != 0 { Some(h) } else { None } }
[IMPACT] Клиент маскирует 17-байтовый заголовок (send_probes:731-732), сервер же ищет флаг 0x20 в неразмаскированных байтах. Шанс совпадения conn_id ~2⁻⁶⁴, плюс parse_header отвергает ~50% пакетов по биту 0x80. ProbeReply никогда не отправляется в проде → ветка TCP_FALLBACK → UDP_ACTIVE (SPEC §10) недостижима. Тест two_clients_isolation_and_full_failback (1243-1255) обходит баг, вызывая unmask_header() вручную.
[ATTACK/TRIGGER] Штатный сценарий combat_test.sh:183 («unblock UDP → expect UDP failback within 30s»).
[FIX] Размаскировать перед классификацией: `pub fn is_probe(raw:&[u8], key:&[u8;32]) -> Option<UdpHeader> { let (h,_) = unmask_header(raw,key)?; (h.flags & FLAG_PROBE != 0).then_some(h) }`.
[COST] ~+5/-3 LoC; обновить 1 тест.
[CROSS-REF] SPEC.md:§7,§10; scripts/combat_test.sh:180-183; AGENT-B-016.
[ID] AGENT-B-003
[SEVERITY] HIGH
[CATEGORY] memory
[LOCATION] crates/kestrel-transport/src/lib.rs:163-224 (особ. 179-190, 219-223)
[EVIDENCE] 166: data: HashMap<u64,[Option<Vec<u8>>;FEC_GROUP]>, 167: lens: HashMap<u64,[u16;FEC_GROUP]>, 168: fec: HashMap<u64,Vec<u8>>, 219: pub fn prune(&mut self, before:u64) { ... }
[IMPACT] `prune()` вызывается только в тесте (transport:1183); в ServerTransport/ClientTransport — ни разу. Каждый уникальный base=seq/8 создаёт запись с до 8×2048 B. HashMap'ы растут неограниченно. SPEC §9 допускает prune старше 512 seq, но он не вызывается. [SECURITY?] ключ маски выводится из публичного server_ek → произвольные seq доступны неаутентифицированному отправителю — передано A.
[ATTACK/TRIGGER] Поток UDP-датаграмм с уникальными seq (10k seq/с × ~2 КБ = ~20 МБ/с) при валидной длине ≥17+16.
[FIX] `if self.data.len() > 512 { let floor = base.saturating_sub(512*FEC_GROUP as u64); self.prune(floor); }`.
[COST] ~+6 LoC.
[CROSS-REF] SPEC.md:§9; [SECURITY?] → Agent A; AGENT-B-002.
[ID] AGENT-B-004
[SEVERITY] HIGH
[CATEGORY] error-handling
[LOCATION] crates/kestrel-cli/src/lib.rs:272-334 (особ. 283-286, 308-321, 324-333)
[EVIDENCE] 283: fn add(&mut self,args:&[&str]) -> Result<(),String> { Self::run(args)?; self.added.push((args[0].to_string(),args[1..].iter().map(|s|s.to_string()).collect())); } ... 326: for (prog,args) in self.added.iter().rev() { let mut cmd=Command::new(prog); cmd.arg("del"); for a in args { cmd.arg(a); } let _=cmd.status(); }
[IMPACT] Rollback формирует `ip del route replace 0.0.0.0/1 dev tun` — невалидный синтаксис (`del` и `replace` одновременно). Маршруты 0.0.0.0/1, 128.0.0.0/1, исключение для сервера остаются. sysctl из apply_server (309-310) никогда не восстанавливается в Drop. Утверждение README:82 и SPEC:§11 не выполняется.
[ATTACK/TRIGGER] Любой корректный выход клиента с --auto-route; повторные подключения оставляют дубли; потеря интернета после отключения.
[FIX] Хранить отдельно команду создания и удаления; не использовать `replace` в rollback; сохранить старые значения sysctl.
[COST] ~+25/-8 LoC.
[CROSS-REF] SPEC.md:§11; README.md:82; AGENT-B-005.
[ID] AGENT-B-005
[SEVERITY] HIGH
[CATEGORY] memory
[LOCATION] crates/kestrel-cli/src/bin/kestrel.rs:142-143; crates/kestrel-cli/src/bin/kestreld.rs:81-342; deploy/kestreld.service:6-20
[EVIDENCE] kestrel.rs:143: _ = tokio::signal::ctrl_c() => break, // только SIGINT; kestreld.rs: нет ни signal, ни ctrl_c; deploy/kestreld.service: нет KillSignal=/ExecStop=
[IMPACT] RouteGuard, NftGuard и TUN cleanup зависят от Drop. systemd по умолчанию шлёт SIGTERM → процесс умирает без деструкторов: остаются nft-таблицы kestrel_hop/kestrel_nat, маршруты, sysctl, TUN. die() → process::exit() тоже пропускает Drop. README:82 обещает откат «including SIGINT», но SIGTERM — основной путь остановки сервиса.
[ATTACK/TRIGGER] systemctl stop kestreld; kill -TERM <pid>; любая ошибка конфигурации после создания guard'ов (kestreld:104-106 → die → утечка nft-redirect из 99-102).
[FIX] Установить обработчики SIGINT+SIGTERM до создания guard'ов; tokio::select! на сигнал в kestreld; die() внутри tasks заменить на return Err/log.
[COST] ~+20/-5 LoC.
[CROSS-REF] AGENT-B-004, AGENT-B-014; SPEC.md:§11.
[ID] AGENT-B-006
[SEVERITY] HIGH
[CATEGORY] concurrency
[LOCATION] crates/kestrel-cli/src/bin/kestreld.rs:210-213; crates/kestrel-transport/src/lib.rs:891-915
[EVIDENCE] 211: let g = t_out.lock().await; 212: if let Err(e) = g.send(cid,&p).await { ... } // async I/O под глобальным локом ... 913: self.socket.send_to(&datagram, addr).await?;
[IMPACT] Глобальный tokio::Mutex<ServerTransport> удерживается на время send_to().await. Пока один медленный peer или backlog ядра задерживает send, все UDP-ingress (123-165), TCP-handshake (258,274,278) и idle-task (224-226) стоят в очереди за локом.
[ATTACK/TRIGGER] Медленный/нечитающий клиент + высокая скорость отдачи сервером; tc netem; 1 «медленный» пир при 200 новых handshake/с.
[FIX] Клонировать Arc<UdpSocket> и Arc<Mutex<Session>> под локом, затем освободить его до await; либо вынести send() как &self-метод с внутренним Arc<UdpSocket>.
[COST] ~+10/-4 LoC.
[CROSS-REF] AGENT-B-001, AGENT-B-015.
[ID] AGENT-B-007
[SEVERITY] HIGH
[CATEGORY] perf
[LOCATION] crates/kestrel-cli/src/bin/kestreld.rs:59, 117, 146-162, 165
[EVIDENCE] 59: fn note_drop(_counter:&AtomicUsize,_msg:&str) {} 157: Some(h) if !t_udp.lock().await.contains(h.conn_id) => { 158: note_drop(&d_udp,&format!("unknown conn_id {:#x} flags={:#x}",h.conn_id,h.flags)); } 165: if tr_udp.lock().await.inactive_since(PEER_TTL).len() > 64 { tokio::time::sleep(5ms).await; }
[IMPACT] note_drop — no-op, но аргумент format! вычисляется до вызова: каждый мусорный датаграм вызывает heap-аллокацию String, после чего строка выбрасывается. Счётчик drops ни разу не инкрементируется. Дополнительно inactive_since — полный проход по HashMap на каждый входящий датаграмм, при этом «backpressure» включён только когда >64 неактивных пиров — условие инвертировано относительно нагрузки.
[ATTACK/TRIGGER] Флуд случайными UDP-пакетами длиной ≥33 B с случайным conn_id.
[FIX] Убрать format! из hot path; логировать только с rate-limit; inactive_since — раз в 30с в уже существующем idle-таске.
[COST] ~+2/-3 LoC.
[CROSS-REF] AGENT-B-015; AGENT-B-003.
[ID] AGENT-B-008
[SEVERITY] HIGH
[CATEGORY] concurrency
[LOCATION] crates/kestrel-transport/src/lib.rs:899-907
[EVIDENCE] 899: let seq = match shared.lock() { Ok(v)=>v.tx_seq(), ... }; 900: let aad = data_aad(UdpHeader{flags:0,conn_id,seq}); 902: let mut s = match shared.lock() { Ok(v)=>v, ... }; 903: let _ = s.seal(&aad,&mut b)?; // реальный nonce = s.tx_seq(), может != seq
[IMPACT] tx_seq читается под одним локом, seal вызывается под другим. Между ними другой task (TCP-ответ в kestreld:202-205) может запечатать пакет и инкрементировать счётчик: AAD и заголовок несут seq=N, а реальный nonce — N+1 → получатель отвергает. При двух параллельных send'ах возможен повтор nonce N с разными ключевыми потоками. [SECURITY?] передано A (nonce reuse).
[ATTACK/TRIGGER] Одновременный TCP-fallback и UDP-ответ для одного conn_id; два исходящих пакета в разных task'ах (writers_out vs t_out).
[FIX] Одна критическая секция: `let mut s = shared.lock()?; let seq = s.tx_seq(); let aad = data_aad(...); s.seal(&aad,&mut b)?;` (как в ClientTransport::send:489-495).
[COST] ~-2/+2 LoC.
[CROSS-REF] SPEC.md:§3; [SECURITY?] → Agent A; AGENT-B-006.
[ID] AGENT-B-009
[SEVERITY] MEDIUM
[CATEGORY] perf
[LOCATION] crates/kestrel-transport/src/lib.rs:603-638 (особ. 618-635)
[EVIDENCE] 618: let idx = self.hopper.active_index(); 619: let mut results:Vec<RecvResult> = Vec::with_capacity(4); 623: results.push(Some(tokio::time::timeout(50ms, sock.recv_from(b)).await)); 630: let raw_copy = self.buffers.get(i).and_then(|b|b.get(..*n)).map(|v|v.to_vec()); 636: let _ = idx;
[IMPACT] Четыре recv_from опрашиваются последовательно с таймаутом 50 мс каждый → пустой цикл стоит до 200 мс; первый пакет после простоя и TCP-кадр в fallback добавляют до 200 мс задержки. Vec<RecvResult> и raw_copy=to_vec() — аллокации на каждый проход. Переменная idx мертва. Нет recvmmsg/sendmmsg/batch — 1 syscall на датаграмму; 4 MiB буферы не используются полностью: BUF_SIZE=2048.
[ATTACK/TRIGGER] Низкий трафик, чередование UDP/TCP; замер RTT ping в combat_test.sh.
[FIX] tokio::select! по 4 сокетам с одним общим таймаутом; повторное использование Vec<RecvResult> как поля структуры; чтение сразу в BytesMut без to_vec().
[COST] ~+20/-10 LoC.
[CROSS-REF] AGENT-B-001, AGENT-B-010; README.md:8-9.
[ID] AGENT-B-010
[SEVERITY] MEDIUM
[CATEGORY] perf
[LOCATION] crates/kestrel-crypto/src/lib.rs:98-135 (особ. 109-110, 132-133)
[EVIDENCE] 109: let ct = match buf.get(..split) { Some(v)=>v.to_vec(), None=>... }; 110: let mut plain = vec![0u8;split]; ... 132: buf.clear(); 133: buf.extend_from_slice(&plain);
[IMPACT] `open()` (in-place) используется только для TCP; UDP-приём идёт через `open0()`, который делает две heap-аллокации и три копирования на каждый датаграмм (ct→vec, decrypt в plain, plain→buf). Документация crypto:4 и SPEC:29 заявляют «in-place zero-copy framing» — на receive path это не так. При 100k pps это заметная доля CPU.
[ATTACK/TRIGGER] Любой UDP-трафик; особенно mtu-пакеты 1340 B.
[FIX] Использовать InOutBuf::from(slice) с размаскированным buf по образцу open():149-169; разделить buf на ct/tag, декрипт in-place, truncate(split). open0 оставить только для тестов/probe.
[COST] ~+15/-20 LoC.
[CROSS-REF] README.md:4, SPEC.md:29; AGENT-B-009.
[ID] AGENT-B-011
[SEVERITY] MEDIUM
[CATEGORY] perf
[LOCATION] crates/kestrel-transport/src/lib.rs:71-75; вызовы 507, 590, 804, 900
[EVIDENCE] 71: pub fn data_aad(hdr:UdpHeader) -> Vec<u8> { 72: let mut out=vec![0u8;HEADER_LEN]; 73: let _=write_header(&mut out,hdr); 74: out }
[IMPACT] Vec<u8> на 17 байт аллоцируется на каждый packet и на отправку, и на приём, и в FEC-пути (server:804), и в TCP-failover (client:590). Одна лишняя аллокация + указатель в AEAD на hottest path.
[ATTACK/TRIGGER] Любой трафик; 2 аллокации/пакет только на AAD.
[FIX] Вернуть [u8;HEADER_LEN]: `pub fn data_aad(hdr:UdpHeader)->[u8;HEADER_LEN] { let mut out=[0u8;HEADER_LEN]; write_header(&mut out,hdr).ok(); out }`.
[COST] ~±2 LoC + правки 4 вызовов.
[CROSS-REF] AGENT-B-010.
[ID] AGENT-B-012
[SEVERITY] MEDIUM
[CATEGORY] perf
[LOCATION] crates/kestrel-transport/src/lib.rs:84-94, 327-336, 701-708; crates/kestrel-cli/src/bin/kestrel.rs:159-160; crates/kestrel-crypto/src/lib.rs:29-49
[EVIDENCE] 84: fn header_mask(key:&[u8;32],ct:&[u8])->[u8;HEADER_LEN] { 85: let mut h=blake3::Hasher::new(); 86: h.update(key); h.update(b"kestrel-hdr-mask"); h.update(ct.get(..16)...); ... 334: let port = derive_hop_port(&secret,self.slot,range); // BLAKE3 каждый вызов
[IMPACT] header_mask — 1 BLAKE3 на датаграмму приём + 1 отправка + ещё 2 на каждый 8-й FEC-пакет (521,527). Префикс key||label перехешируется каждый раз; можно Hasher::new_keyed(key) один раз и Clone. refresh_slot пересчитывает derive_hop_port при каждом maybe_hop, а maybe_hop дёргается каждые 250 мс — 4 лишних BLAKE3/с. hw_aes() не кэшируется, но вызывается только в Cipher::new — INFO.
[ATTACK/TRIGGER] Высокая pps; тики 250 мс при стабильном слоте.
[FIX] Хранить подготовленный keyed Hasher в ClientTransport/ServerTransport и клонировать в header_mask; кэшировать (slot, SocketAddr) в refresh_slot.
[COST] ~+12/-4 LoC.
[CROSS-REF] SPEC.md:§7,§8; AGENT-B-010.
[ID] AGENT-B-013
[SEVERITY] MEDIUM
[CATEGORY] concurrency
[LOCATION] crates/kestrel-cli/src/bin/kestreld.rs:258-265
[EVIDENCE] 259: let ip = { 260: let used = match assigned_c.lock() { Ok(v)=>v, Err(_)=>return }; 261: match alloc_ip(base_ip,&used) { Some(v)=>v, None=>return } 262: }; // лок ОСВОБОЖДЁН 263: if let Err(e)=assigned_c.lock() { let _=e; return; } 264: if let Ok(mut used)=assigned_c.lock() { used.insert(ip,cid); }
[IMPACT] Классический TOCTOU: два параллельных handshake'а выбирают один и тот же свободный IP (10.0.0.2), оба вставляют его. Два пира с одним адресом, AllowedIps::add_host даёт «последний победитель», первый теряет маршрутизацию и liveness. Строка 263 — бессмысленный повторный лок.
[ATTACK/TRIGGER] Два одновременных TCP-handshake'а; ≥200 handshake/с на сервере.
[FIX] Держать один write-лок на весь цикл allocate+insert.
[COST] ~+1/-5 LoC.
[CROSS-REF] SPEC.md:§11.
[ID] AGENT-B-014
[SEVERITY] MEDIUM
[CATEGORY] error-handling
[LOCATION] crates/kestrel-cli/src/bin/kestreld.rs:54-57, 269-274
[EVIDENCE] 57: fn die<E:Debug>(e:E) -> ! { eprintln!("kestreld: {e:?}"); std::process::exit(1) } 271: let frame = match make_assign_frame(&mut sess,cid,ip,ip6) { Ok(v)=>v, Err(e)=>die(e) }; // внутри tokio::spawn
[IMPACT] Ошибка в обработчике одного соединения вызывает process::exit(1) всего сервера: обрыв всех туннелей, пропуск Drop у _hop_nft/_route_guard.
[ATTACK/TRIGGER] Истощение nonce в сессии; неожиданный CryptoError при seal assign-фрейма.
[FIX] В task'е заменить die(e) на eprintln!; return; добавить метрику.
[COST] ~+2/-2 LoC.
[CROSS-REF] AGENT-B-005.
[ID] AGENT-B-015
[SEVERITY] MEDIUM
[CATEGORY] perf
[LOCATION] crates/kestrel-cli/src/bin/kestreld.rs:119-167 (особ. 121-125, 135, 139, 142, 156, 165)
[EVIDENCE] 121: let mut b=BytesMut::with_capacity(2048); 122: b.resize(2048,0); // новая аллокация+memset на каждый датаграмм ... 125: let raw = ... map(|v|v.to_vec()) // ещё копия ... 142: { t_udp.lock().await.touch(cid); }
[IMPACT] UDP-ingress: 2 аллокации + zero-fill 2 КБ + до 5 последовательных захватов глобального tokio::Mutex на пакет (socket, probe reply, handle_datagram, touch, contains). При высокой pps — доминирующий источник contention.
[ATTACK/TRIGGER] ≥50k pps входящих; brutal_mbps=50.
[FIX] Вынести b наружу цикла; брать Arc<UdpSocket> один раз до loop; handle_datagram+touch объединить в один вызов под одним локом.
[COST] ~+8/-6 LoC.
[CROSS-REF] AGENT-B-006, AGENT-B-007.
[ID] AGENT-B-016
[SEVERITY] MEDIUM
[CATEGORY] protocol
[LOCATION] crates/kestrel-transport/src/lib.rs:782-801, 186-190, 575-588
[EVIDENCE] 186: pub fn on_fec(&mut self,base:u64,lens:[u16;FEC_GROUP],xor:&[u8]) { 188: self.lens.insert(base,lens); 189: self.fec.insert(base,xor.to_vec()); } // до любой аутентификации ... 797: let rec = self.fec.on_data(hdr.seq,payload);
[IMPACT] Данные и FEC попадают в decoder до session.open(). Поддельный FEC-пакет с тем же base, но другим xor/lens заставляет try_recover восстановить «пропущенный» слот мусором; после этого слот заполнен и настоящий FEC уже не восстановит его (missing.len()!=1). Один такой пакет на группу необратимо портит восстановление. [SECURITY?] ключ маски выводится из публичного EK — передано A.
[ATTACK/TRIGGER] Один UDP-пакет с flags=0x40, корректным conn_id, случайным xor в нужной группе.
[FIX] Кэшировать FEC только после успешной AEAD-проверки или проверять целостность через keyed BLAKE3 (требует SPEC-изменения); не перезаписывать завершённую группу.
[COST] ~+12 LoC.
[CROSS-REF] SPEC.md:§9; [SECURITY?] → Agent A; AGENT-B-003.
[ID] AGENT-B-017
[SEVERITY] MEDIUM
[CATEGORY] protocol
[LOCATION] crates/kestrel-crypto/src/lib.rs:233-241; crates/kestrel-transport/src/lib.rs:100-106
[EVIDENCE] 233: pub fn open(&mut self,seq:u64,...) -> Result<(),CryptoError> { 234: if !self.rx.accept(seq) { return Err(CryptoError::Replay); } 235: open(&self.cipher_rx,...)?; }
[IMPACT] ReplayWindow.accept() мутирует состояние до верификации тега. Невалидный (но структурно корректный) пакет с новым seq сдвигает окно и «съедает» будущий легитимный seq → легитимный пакет отвергается как replay. Усугубляется тем, что seq берётся из маскируемого заголовка. [SECURITY?] передано A.
[ATTACK/TRIGGER] Поток мусорных датаграмм с монотонно возрастающими seq и случайным ciphertext; затем легитимный пакет с одним из «съеденных» seq.
[FIX] Разделить ReplayWindow::check(seq) (без мутации) и commit(seq); вызывать commit только после успешного open/open0.
[COST] ~+10/-4 LoC.
[CROSS-REF] SPEC.md:§3,§7; [SECURITY?] → Agent A; AGENT-B-017.
[ID] AGENT-B-018
[SEVERITY] MEDIUM
[CATEGORY] concurrency
[LOCATION] crates/kestrel-stealth/src/lib.rs:352-384 (особ. 366-379)
[EVIDENCE] 355: pub struct ReplayCache { inner: Mutex<CacheInner> } // std::sync::Mutex ... 370: while let Some(&front)=g.order.front() { ... } // O(N) до 16384 ... 377: while g.map.len() >= CACHE_CAP { ... }
[IMPACT] Один std::sync::Mutex на все handshake'а сервера; внутри — O(N) проход по VecDeque для вычистки TTL и HashMap до 16 384 записей. При флуде handshake'ов критическая секция — узкое место; блокирующий мьютекс внутри async задачи увеличивает tail latency. Отравление мьютекса (Err → false) навсегда переводит все handshake в fallback.
[ATTACK/TRIGGER] ≥1k валидных handshake/с.
[FIX] Заменить на tokio::sync::Mutex (или parking_lot), хранить VecDeque<(Instant,[u8;32])>, удалять по front.older_than(TTL) без HashMap-lookup; poison через into_inner().
[COST] ~+8/-6 LoC.
[CROSS-REF] [SECURITY?] replay → Agent A; AGENT-B-017.
[ID] AGENT-B-019
[SEVERITY] MEDIUM
[CATEGORY] error-handling
[LOCATION] crates/kestrel-stealth/src/lib.rs:236-238
[EVIDENCE] 236: let mut random = [0u8;32]; 237: let _ = getrandom::fill(&mut random); 238: body.extend_from_slice(&random);
[IMPACT] В отличие от grease() и make_session_id(), ошибка RNG здесь игнорируется: при отказе getrandom в ClientHello уходит 32 нулевых байта random. Нарушение SPEC §4 («fresh per connection») и деградация browser-shape. [SECURITY?] передано A.
[ATTACK/TRIGGER] Environment с исчерпанным /dev/urandom (минимальный контейнер, нет getrandom syscall).
[FIX] `getrandom::fill(&mut random).map_err(|_| StealthError::Random)?;`
[COST] +1 LoC.
[CROSS-REF] SPEC.md:§4; [SECURITY?] → Agent A.
[ID] AGENT-B-020
[SEVERITY] MEDIUM
[CATEGORY] memory
[LOCATION] crates/kestrel-transport/src/lib.rs:26-27, 296-303, 762-769
[EVIDENCE] 27: const SOCK_BUF: usize = 4*1024*1024; 300: s.set_recv_buffer_size(SOCK_BUF)?; 301: s.set_send_buffer_size(SOCK_BUF)?;
[IMPACT] 4 сокета × (4 MiB rx + 4 MiB tx) = 32 MiB на каждый клиентский процесс, плюс 8 MiB на сервер, захардкожено, без конфигурации и проверки фактически установленного размера (ядро обычно делит SO_RCVBUF на 2 и ограничивает rmem_max). Полезная нагрузка ограничена BUF_SIZE=2048 — 4 MiB не дают выигрыша при sequential recv_from.
[ATTACK/TRIGGER] 10+ одновременных клиентов на хосте; cgroup memory limit.
[FIX] Сделать размер параметром PortHopper::new(bind,count,sock_buf), читать из конфига, проверять getsockopt, уменьшить дефолт до 512 KiB–1 MiB.
[COST] ~+10/-2 LoC.
[CROSS-REF] README.md:45; SPEC.md:§8.
[ID] AGENT-B-021
[SEVERITY] LOW
[CATEGORY] correctness
[LOCATION] crates/kestrel-transport/src/lib.rs:296-307
[EVIDENCE] 302: let port = if bind.port()==0 { 0 } else { bind.port().saturating_add(i as u16) }; 303: s.bind(&SockAddr::from(SocketAddr::new(bind.ip(),port)))?;
[IMPACT] При bind.port() близком к 65535 saturating_add даёт один и тот же порт для всех 4 сокетов; без SO_REUSEADDR второй bind() падает с AddrInUse → ClientTransport::new/ServerTransport::new возвращают ошибку.
[ATTACK/TRIGGER] server = "1.2.3.4:65533" или порт 65535.
[FIX] Проверять bind.port()+count-1 <= 65535, иначе Err(TransportError::Length).
[COST] ~+4 LoC.
[CROSS-REF] AGENT-B-020.
[ID] AGENT-B-022
[SEVERITY] LOW
[CATEGORY] doc
[LOCATION] README.md:3, 27, 97-105
[EVIDENCE] 3: "under 5 000 lines of code"; 27: | Rust code size | 2 745 LoC |; 101: * 2 745 LoC total (2 696 across the five crates + 49 fuzz targets) — well under 5 000
[IMPACT] Фактические wc -l: kestrel-cli 1051 (lib 537 + bins 342/172), crypto 496, stealth 890, transport 1344, tun 422 → 4203 в крейтах + 55 в fuzz = 4258. README занижает на 1513 строк (55%). Запас до hard cap — 742 строки, а не 2255.
[ATTACK/TRIGGER] Любая проверка бюджета перед релизом; добавление ~750 LoC «по README» приведёт к нарушению капа.
[FIX] Добавить в CI шаг tokei с проверкой ≤5000 и генерировать цифру в README.
[COST] ~+8 LoC CI, −2 строки README. [BUDGET] не нарушает.
[CROSS-REF] AGENT-B-023.
[ID] AGENT-B-023
[SEVERITY] LOW
[CATEGORY] testability
[LOCATION] .github/workflows/release.yml:17-29; crates/kestrel-cli/src/bin/{kestrel,kestreld}.rs (0 тестов)
[EVIDENCE] 26: cargo test --workspace --locked; 28: cargo clippy --workspace --all-targets --locked -- -D warnings
[IMPACT] CI покрывает только test+clippy (38 тестов). Нет cargo-deny/cargo-audit, cargo fmt --check, tokei, miri, cargo fuzz; fuzz-воркспейс исключён (Cargo.toml:4) и никогда не компилируется в CI. Байнарные таргеты (RouteGuard, сигнальная логика, state machine main-loop) не имеют ни одного юнит-теста.
[ATTACK/TRIGGER] Регрессия в fuzz-таргете или в RouteGuard::drop — CI зелёный.
[FIX] Добавить job'ы fmt, deny, audit, fuzz-check (cargo check --manifest-path fuzz/Cargo.toml --bins), tokei; вынести RouteGuard::rollback_commands() в lib.rs и покрыть юнит-тестом без запуска ip.
[COST] ~+20 LoC CI + ~30 LoC тестов. [BUDGET] укладывается.
[CROSS-REF] AGENT-B-022, AGENT-B-024.
[ID] AGENT-B-024
[SEVERITY] LOW
[CATEGORY] testability
[LOCATION] fuzz/fuzz_targets/fuzz_client_hello.rs:9-16; fuzz_data_frame.rs:8-17; fuzz_udp_packet.rs:7-22
[EVIDENCE] fuzz_client_hello:12: let kp=KemKeypair::generate(); // внутри каждой итерации; fuzz_data_frame:13: Cipher::new(&[7u8;32]) // тоже внутри; fuzz_udp_packet: только parse_header/is_probe/extract_addrs/FecDecoder, без инвариантов.
[IMPACT] 49/55 строк fuzz-кода не проверяют инварианты — только «не падает». KemKeypair::generate() и Cipher::new() на каждой итерации снижают пропускную способность фуззера на порядок. Нет таргетов на state machine handshake, TCP frame parser с вариативной длиной, replay-кэш и UDP↔TCP переходы.
[ATTACK/TRIGGER] Фuzz не находит расхождения B-002/B-016/B-017.
[FIX] Переиспользовать kp/cipher через OnceLock; добавить 4 таргета: fuzz_handshake_sequence, fuzz_tcp_frame, fuzz_replay_window (seq принят ровно 1 раз), fuzz_fec_reconstruct (XOR 7+1 == исходный), каждый ~12-18 LoC.
[COST] ~+60/-4 LoC. [BUDGET] ок.
[CROSS-REF] AGENT-B-023, AGENT-B-002, AGENT-B-003.
[ID] AGENT-B-025
[SEVERITY] LOW
[CATEGORY] doc
[LOCATION] crates/kestrel-stealth/src/lib.rs:397,405,408,616-618; crates/kestrel-transport/src/lib.rs:365-366,379,524-525,534,788; crates/kestrel-cli/src/bin/kestreld.rs:84,133,245,286
[EVIDENCE] stealth:616: // Критично: байты ... ДО запуска copy_bidirectional. ... 618: // Иначе decoy jamais не получит HTTP-запрос зонда. transport:402: /// Migration frame uses the SAME 19-byte frame header as data; previously it used 11 bytes ...
[IMPACT] Смешанные RU/FR комментарии, trailing whitespace, комментарии про «previously it used 11 bytes» — устаревшие. Мёртвый код: note_drop счётчик (B-007), `let idx ... let _ = idx` (transport:618/636), PacketIo с единственной реализацией MemoryIo (tun:29-32,139-165) при том, что OsTun дублирует имена методов как inherent async, `let _allowed` в kestrel.rs:109.
[ATTACK/TRIGGER] Редактор/ревью; new contributor.
[FIX] cargo fmt, удалить trailing whitespace, единый язык комментариев, удалить idx, либо реализовать PacketIo для OsTun, либо переименовать трейт в MemoryPacketIo, убрать `let _allowed` или включить allowed.route_out() в клиентские пути.
[COST] ~−20/+5 LoC.
[CROSS-REF] AGENT-B-007; SPEC.md:§11.
[ID] AGENT-B-026
[SEVERITY] LOW
[CATEGORY] correctness
[LOCATION] crates/kestrel-tun/src/lib.rs:238-308; crates/kestrel-cli/src/bin/kestrel.rs:109
[EVIDENCE] 283: pub fn longest_match(&self,ip:IpAddr)->Option<u64> { 284: if let Ok(d)=self.dynamic.read() && let Some(v)=d.get(&ip) && let Some(first)=v.first() { return Some(*first); } ... 290: fn static_match(&self,ip:IpAddr) -> ... match ip { V4 => v4.lookup, V6 => v6.lookup }
[IMPACT] (1) IpAddr::V6(::ffff:10.0.0.2) ищется только в v6-дереве, поэтому IPv4-mapped адрес не совпадёт с правилом 10.0.0.0/8. (2) dynamic не имеет TTL внутри AllowedIps; уборка делегирована серверному idle-таску (kestreld:220-232), а клиент вообще не использует AllowedIps (`let _allowed`, kestrel.rs:109) — SPEC §11 на клиенте не реализован. [SECURITY?] передано A.
[ATTACK/TRIGGER] Пакет с IPv4-mapped IPv6 source; долгоживущий peer с частой миграцией conn_id.
[FIX] В static_match для V6 с to_ipv4() пытаться v4 lookup, если v6 дал None; добавить AllowedIps::prune_stale(ttl); либо явно документировать ограничение и убрать мёртвый _allowed.
[COST] ~+12 LoC.
[CROSS-REF] SPEC.md:§11; [SECURITY?] → Agent A; AGENT-B-025.
Сводка Agent B: HIGH 8, MEDIUM 13, LOW 5 = 26. Метрики: crates 4203, fuzz 55, итого 4258 Rust-строк; production ≈3100, тесты ≈1103 (38 #[test]/#[tokio::test]); README заявляет 2745 — расхождение +1513. Бюджет после всех правок ≈4433 по оценке агента (без учёта дублей с A). Передано A: B-008, B-016, B-017, B-019, B-026; отдельно отмечены непроверенный shi.confirm и публичные hdr_key/hop_secret.
