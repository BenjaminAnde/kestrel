Kestrel v1.1.0 — Audit Report
TL;DR
Главный риск: auto-fallback пропускает IPv4-mapped IPv6-адреса (::ffff:127.0.0.1) — SSRF/обход Decoy-защиты; плюс semaphore на 64 пермитов захватывается до верификации и держится 300 с, поэтому 8 IP кладут весь handshake-путь. Главное достоинство: все находки точечные — 5 P0-багов fixes-summary укладываются в ~+19 LoC, а реальный CI-бюджет (tokei code = 4374) даёт 626 строк запаса, а не 29. Вердикт: v1.1.0 не готов к v1.1.1 без P0-фиксов; 2 из 3 advertised fuzz-таргетов не компилируются, значит предыдущие аудиты не прикрывали парсеры.
Сводка
Severity	A (Security)	B (Perf/Quality)	Всего (сырое)	Уникальных после дедупа
CRITICAL	0	0	0	0
HIGH	6	3	9	8
MEDIUM	2	10	12	11
LOW	4	6	10	9
INFO	1	3	4	4
Итого	13	22	35	32
Сводная таблица (ID | Severity | Category | Crate):
ID	Severity	Category	Crate	Примечание
AGENT-A-001	HIGH	logic	kestrel-cli / transport	приоритет P1
AGENT-A-002	HIGH	concurrency	kestrel-cli / transport	= B-013, P0
AGENT-A-003	HIGH	memory	kestrel-cli / transport	P0
AGENT-A-004	HIGH	logic	kestrel-transport	P0
AGENT-A-005	HIGH	concurrency	kestrel-stealth	P0
AGENT-A-006	HIGH	logic	kestrel-stealth	P0
AGENT-A-007	MEDIUM	testability	fuzz	P1
AGENT-A-008	HIGH	memory	kestrel-stealth	= B-007, P1
AGENT-A-009	LOW	spec-drift	kestrel-stealth / cli	P1 (spec-drift)
AGENT-A-010	INFO	spec-drift	kestrel-cli	P3
AGENT-A-011	LOW	crypto	kestrel-crypto	P2 (потенциал CRITICAL)
AGENT-A-012	LOW	logic	kestrel-cli	P3
AGENT-A-013	LOW	logic	kestrel-transport	снят: покрыт B-006
AGENT-B-001	MEDIUM	perf	kestrel-crypto	P2
AGENT-B-002	MEDIUM	perf	transport / kestrel	P2
AGENT-B-003	MEDIUM	perf	kestreld / transport	P2
AGENT-B-004	MEDIUM	perf	kestreld / transport	P2
AGENT-B-005	INFO	perf	kestrel-transport	P3
AGENT-B-006	MEDIUM	memory	kestrel-transport	P2
AGENT-B-008	HIGH	memory	kestrel-transport	P1
AGENT-B-009	MEDIUM	memory	kestreld / kestrel-tun	P1
AGENT-B-010	HIGH	memory	kestreld	P1
AGENT-B-011	MEDIUM	memory	kestrel-transport	P2
AGENT-B-012	MEDIUM	perf	kestrel-tun	P2
AGENT-B-014	LOW	perf	kestrel-cli	P3
AGENT-B-015	LOW	perf	kestrel-transport	P3
AGENT-B-016	MEDIUM	testability	fuzz	P2
AGENT-B-017	LOW	testability	transport / combat_test	P3
AGENT-B-018	LOW	spec-drift	crypto / stealth / SPEC	P3
AGENT-B-019	LOW	logic	все краты	P3
AGENT-B-020	LOW	logic	все краты	P3
AGENT-B-021	INFO	memory	SPEC	P3
AGENT-B-022	INFO	perf	transport / tun	P3
Разрешённые дубликаты и [BORDER]:
1. A-008 ≡ B-007 — оба про clients: HashMap<IpAddr,…> без prune. Оставляю A-008 как канонический (шире: ещё и лимит на легитимные handshakes за NAT); B-007 — дубль, стоимость +3 (не +4).
2. A-002 ≡ B-013 — один и тот же global mutex, удерживаемый через TCP-handshake. [BORDER] решён в пользу A-002 (DoS + утечка маршрутов важнее латентности); evidence B-013 влит, стоимость +4..+6.
3. A-013 полностью снимается фиксом B-006 (PortHopper::new(bind, 1) убирает переполнение порта), поэтому в бюджет не входит.
4. A-003 и B-009 — не дубли: первая утечка до register(), вторая — только V4 в idle-reaper. Обе оставлены, общий fixes-кластер AllowedIps.
5. B-008/B-009/B-010 помечены [BORDER] — агенты намеренно не анализировали семантику rate-limit/inbound-check; оставлены в P1 как медленные утечки ресурсов. При подтверждении удалённой эксплуатируемости → P0.
P0 — Блокеры
[ID] AGENT-A-006
[SEVERITY] HIGH
[CATEGORY] logic
[LOCATION] crates/kestrel-stealth/src/lib.rs:139-151,163-175
[EVIDENCE] IpAddr::V6(v) => !(v.is_loopback() || v.is_unspecified() || v.is_multicast()
    || v.is_unicast_link_local() || v.is_unique_local()),   // :148-149 — нет to_ipv4_mapped()
    Some(a) if resolved.iter().all(|x| is_public_ip(x.ip())) => a.to_string(),  // :172
[IMPACT] С fallback_addr="auto" (deploy по умолчанию) SNI с AAAA `::ffff:7f00:1`
    проходит валидацию → TcpStream::connect(u"::ffff:127.0.0.1:443"). SSRF в
    loopback/link-local/приватные сети; нарушен SPEC §5 ("every resolved address
    is global unicast"). Принимаются также 2001:db8::/32, 2001:2::/48, 2002::/16.
[FIX] В V6-ветке добавить проверку mapped-адресов через рекурсивный is_public_ip,
    исключить doc/benchmark/6to4-префиксы.
[COST] +3 LoC; компенсация из пула B-019 (dead accessors), НЕ из строк логов.
[ID] AGENT-A-005
[SEVERITY] HIGH
[CATEGORY] concurrency
[LOCATION] crates/kestrel-stealth/src/lib.rs:599,604-613,616-625
[EVIDENCE] let _permit = tokio::time::timeout(Duration::from_secs(10),
    self.relay_permits.acquire()).await...?;   // :621-622 — ДО handle_inner
    tokio::time::timeout(Duration::from_secs(300), self.handle_inner(stream))...  // :623
[IMPACT] Permit берётся до вердикта и держится весь handle_inner (включая 300 c
    relay). 8 исходных IP × 8 handshakes/10s = 64 пермита; один байт на сокет —
    и легитимные клиенты получают Timeout на :621, kestreld.rs:282 возвращает
    без ответа. DoS handshake-пути, SPEC §5 обещал лимит только для relay.
[FIX] Перенести acquire в ветку Verdict::Fallback (:675) перед коннектом к decoy;
    300-секундный дедлайн оставить вокруг handle_inner.
[COST] 0 LoC net (перенос 2 строк).
[ID] AGENT-A-004
[SEVERITY] HIGH
[CATEGORY] logic
[LOCATION] crates/kestrel-transport/src/lib.rs:163-203,881,933-945
[EVIDENCE] pub struct ServerTransport { fec: FecDecoder, ... }  // :881 — один на всех
    let rec = self.fec.on_fec(hdr.seq, lens, xor);   // :938
    let rec = self.fec.on_data(hdr.seq, payload);    // :941
[IMPACT] Ключи FecDecoder — только `base = seq - seq%8`, без conn_id. У двух пиров
    tx_seq стартует с 0 → их пакеты попадают в одну группу. Их XOR даёт шифротекст,
    который open_data() (:939/:943) пытается открыть ключом другого пира; AEAD
    падает, но completed.insert(base) (:242) уже делает группу неизменяемой —
    настоящий FEC игнорируется. Кросс-пирный DoS даже без злого умысла; PSK-holder
    может троить целенаправленно. НЕ A-005: все пакеты هنا аутентичны.
[FIX] Per-peer `FecDecoder` в PeerState (:872-877), вызовы `peer.fec.on_*` по
    уже resolved conn_id (3 сайта), prune тоже на level пира. Wire-формат не меняется.
[COST] +6 LoC; компенсация B-019/B-001 (не логами — они уже переиспользованы).
[ID] AGENT-A-002  (влит AGENT-B-013, [BORDER] решён)
[SEVERITY] HIGH
[CATEGORY] concurrency
[LOCATION] crates/kestrel-cli/src/bin/kestrel.rs:197-201,214-219;
           crates/kestrel-transport/src/lib.rs:396-405,745-805
[EVIDENCE] let mut t = transport.lock().await; ... t.maybe_failover(&ek, &scfg).await  // :215-218
    let stream = TcpStream::connect(...).await?; let head = read_exact_checked(...).await?;  // :748,755
[IMPACT] В maybe_failover нет ни одного timeout (grep: timeout только в :713 и тестах).
    TCP-пир, принявший коннект но не приславший ServerHello, держит global mutex
    вечно: UDP-reader (:160), prober и quality-tick встают, main select! не видит
    SIGINT/SIGTERM → RouteGuard::Drop (cli/lib.rs:354-363) не выполняется,
    split-роуты текут до SIGKILL. Отличается от A-018: нет таймаута в самом
    handshake, а не в post-handshake reader.
[FIX] (1) обернуть вызов в tokio::time::timeout(8s, ...) в обоих местах;
    (2) выпустить guard перед асинхронным handshake (捕获 bool под локом,
        затем новый guard) — это же снимает B-013.
[COST] +4..+6 LoC; компенсация из B-001/B-015 (net-negative), не из 5 verbose-строк.
[ID] AGENT-A-003
[SEVERITY] HIGH
[CATEGORY] memory
[LOCATION] crates/kestrel-cli/src/bin/kestreld.rs:285-305,373-374;
           crates/kestrel-transport/src/lib.rs:1066-1071
[EVIDENCE] used.insert(v, cid) → a.add_host(V4/V6) → write_all/flush →
    if let Ok(addr) = stream.peer_addr() { t.lock().await.register(cid, addr, sess); }  // :305
[IMPACT] Обрыв после ClientHello до :303 оставляет бронь IP, обе записи AllowedIps
    и host-route навсегда: idle-reaper (:244-256) сканирует только зарегистрированные
    пиры. После 253 таких обрывов alloc_ip() → None и новые клиенты молча
    отбрасываются (:290). Устойчивый DoS от аутентифицированного, но нестабильного
    клиента. Отличается от A-006/A-023 (binding адреса, не уборка pre-register).
[FIX] Запечатать assign-фрейм, получить Arc<Mutex<Session>>, зарегистрировать пир
    ДО write_all, убрать дубль register на :305; reaper тогда сам уберёт всё.
[COST] +3 LoC; компенсация B-019 (-8..-12).
P1 — До следующего релиза
[ID] AGENT-A-001
[SEVERITY] HIGH
[CATEGORY] logic
[LOCATION] crates/kestrel-cli/src/bin/kestrel.rs:214-219;
           crates/kestrel-transport/src/lib.rs:490-498,863-865
[EVIDENCE] if (t.loss_ratio() > 0.20 || t.udp_blocked()) && !t.failback_done()
    && let Err(e) = t.maybe_failover(&ek, &scfg).await ...   // kestrel.rs:217-218
    pub fn failback_done(&self) -> bool {
        self.tcp_write.is_none() && self.udp_session.is_none() }   // transport:864
[IMPACT] В нормальном UDP_ACTIVE оба поля None → failback_done()==true →
    условие `!false`...实际上是 `!true == false`: тик НИКОГДА не вызывает failover
    по loss/silence. SPEC §10 (`loss > 20% or silence > 1.5 s → TCP_FALLBACK`)
    нарушен. combat_test.sh:249-257 использует nft `reject` и проверяет только
   分明 ветку ошибки send_to (:200-201), поэтому баг не ловится. После одного
    успешного failback повторный outage тоже пропускается.
[FIX] Заменить `!t.failback_done()` на `!t.on_tcp()` (transport:502) — ровно
    инверсия состояния; после фикса добавить тест на loss без send-errors.
[COST] 0 LoC (замена токена); тест +6 LoC из резерва B-020 (физические строки)
    или B-019 (CI-метрика).
[ID] AGENT-A-007
[SEVERITY] MEDIUM
[CATEGORY] testability
[LOCATION] fuzz/fuzz_targets/fuzz_udp_packet.rs:9; fuzz/fuzz_targets/fuzz_client_hello.rs:13
[EVIDENCE] let _ = ServerTransport::is_probe(data);   // сигналитура :974 — (raw, &key)
    let secret = kestrel_stealth::stealth_key(&kp.ek);  // :135 — (&[u8;32])
[IMPACT] Проверено локально: cargo check fuzz_udp_packet → E0061,
    fuzz_client_hello → E0308; fuzz_data_frame компилируется. Два из трёх
    разрекламированных таргетов (README:121-122) не собираются → mask-парсер
    и ClientHello/tag/replay NEVER не фузились после смены сигнатур. fuzz/
    исключён из workspace (Cargo.toml:5), CI это не ловит.
[FIX] Передать &[0u8;32] в is_probe; в client_hello — фиксированный PSK.
    Добавить `cargo check --manifest-path fuzz/Cargo.toml --bins` в CI.
[COST] 0 LoC net на таргеты; +1 строка CI (не в tokei-Rust-бюджете).
[ID] AGENT-A-008  (= AGENT-B-007)
[SEVERITY] HIGH
[CATEGORY] memory
[LOCATION] crates/kestrel-stealth/src/lib.rs:591,604-613,619-620
[EVIDENCE] clients: Mutex<HashMap<IpAddr,(Instant,u32)>>  // :591
    let e = g.entry(ip).or_insert((now,0)); ... if e.1 >= 8 { return false; }  // :608-611
[IMPACT] Нет remove/retain: каждый уникальный IP (включая неавторизованных
    проберов) остаётся в карте навсегда → неограниченный рост RSS. Плюс
    8/10s бюджeat съедают легитимные handshakes: >8 клиентов за одним NAT
    уходят в fallback, хотя SPEC §5 ограничивает только relays.
[FIX] (1) retain по TTL внутри уже взятого локa в allow_peer; (2) вызывать
    allow_peer не для всех handshake (:620), а только в Verdict::Fallback.
[COST] +3 LoC; компенсация B-019. [BORDER] с B-007 снят как дубль.
[ID] AGENT-B-008
[SEVERITY] HIGH
[CATEGORY] memory
[LOCATION] crates/kestrel-transport/src/lib.rs:884,896,1014-1023
[EVIDENCE] probe_replies: Mutex<HashMap<u64,(Instant,u32)>>  // :884
    let entry = seen.entry(hdr.conn_id).or_insert((now,0));  // :1016
[IMPACT] Каждый conn_id, когда-либо приславший probe, остаётся в карте навсегда.
    random_conn_id() создаёт новый id на каждый handshake → 1M сессий ≈ 32-48 MiB
    мусора. [BORDER]: семантика rate-limit не анализировалась, только удержание.
[FIX] seen.retain(|_, (t,_)| now.duration_since(*t) < 30s) перед entry();
    опционально чистить в ServerTransport::remove (:1063).
[COST] +1..+2 LoC; компенсация B-019.
[ID] AGENT-B-009
[SEVERITY] MEDIUM
[CATEGORY] memory
[LOCATION] crates/kestrel-cli/src/bin/kestreld.rs:244-257,293-294;
           crates/kestrel-tun/src/lib.rs:238-257
[EVIDENCE] a.add_host(V4(ip), cid); a.add_host(V6(assign_v6(ip)), cid);  // :293-294
    for ip in ips { map.remove(&ip); a_idle.remove_host(&IpAddr::V4(ip), cid); }  // :253
[IMPACT] Idle-reaper удаляет только V4-запись. IPv6-запись AllowedIps и stale-owner
    в Vec<u64> живут вечно. Ограничено пулом 10.0.0.2..254, но conn_id безграничны.
    Родственно A-003, но другой корень (неполная уборка, не pre-register).
[FIX] Одна строка: a_idle.remove_host(&IpAddr::V6(assign_v6(ip)), cid) рядом с :253.
[COST] +1 LoC; компенсация B-019.
[ID] AGENT-B-010
[SEVERITY] HIGH
[CATEGORY] memory
[LOCATION] crates/kestrel-cli/src/bin/kestreld.rs:118-120,164,244-257,281-317,373-374
[EVIDENCE] tcp_writers: Arc<Mutex<HashMap<u64,Writer>>>  // :120, вставка :313
    while let Some(msg) = rx.recv().await { ... if started.elapsed() > PEER_TTL { break; } }  // :317,369
[IMPACT] Writer удаляется только по UDP-датаграмме (:164) или выходе task (:373).
    Peer, прекративший слать фреймы, но держащий TCP полуоткрытым, блокируется в
    rx.recv() и НИКОГДА не проверяет TTL → fd + mutex + task живут вечно после
    того, как transport удалил пир. Рост до EMFILE. [BORDER] с A-002: там死лок,
    здесь утечка дескрипторов; фиксы разные.
[FIX] Захватить tcp_writers в idle-task (:244) и writers.remove(&cid) для inactive;
    опционально Notify для пробуждения reader.
[COST] +2..+4 LoC; компенсация B-019.
[ID] AGENT-A-009
[SEVERITY] LOW  → приоритет P1 (spec-drift)
[CATEGORY] spec-drift
[LOCATION] crates/kestrel-stealth/src/lib.rs:440-453,664-674; kestreld.rs:282
[EVIDENCE] if !cache.insert_if_new(h) { return Verdict::Fallback; }  // :448
    let accepted = server_accept(&self.kp, &info.x_pk, &info.kem_ct)?;  // :667
[IMPACT] Тег сжигается в кэше ДО decapsulation. При ошибке server_accept `?`
    доходит до kestreld.rs:282 (`Err(_) => return`) — соединение РВЁТСЯ без decoy,
    хотя SPEC §5 требует transparent relay на любом отказе. Prober с PSK отличает
    Kestrel от настоящего decoy по hard drop (+ сжигает 1 из 16384 слотов).
[FIX] Перенести insert_if_new в ветку Authentic после server_accept (+2/-2)
    или маппить ошибку в Verdict::Fallback (+3).
[COST] 0..+2 LoC net.
P2 / P3 — Бэклог
P2 (MEDIUM + crypto-футган): AGENT-B-001 (open0 не in-place, −6..−8 LoC), AGENT-B-002 (~30–35k аллокаций/с на UDP data plane, +2..+5), AGENT-B-003 (2 KiB zeroing + O(N peers) на каждый server-датаграм, 0..+1), AGENT-B-004 (2×N BLAKE3 demux на пакет, 0 или −20..−30), AGENT-B-006 (3 из 4 сокетов PortHopper мертвы, SPEC §8 врёт, −7..−10), AGENT-B-011 (FEC: retain O(512)/пакет, 2048 B zeroing, ~8 MiB/decoder, +4), AGENT-B-012 (Vec<bool> на каждый IP-пакет, +2..+4), AGENT-B-016 (fuzz keygen на каждый input, +1), AGENT-A-011 (nonce exhaustion оставляет валидный шифротекст в buf, +1).
P3 (LOW/INFO): AGENT-A-010 (client-side AllowedIps отсутствует — SPEC §11), AGENT-A-012 (IPv6 --auto-route ломается; replace+del не восстанавливает старый маршрут), AGENT-A-013 (снят B-006), AGENT-B-005 (sendmmsg/recvmmsg — deferred), AGENT-B-014 (ctrl_c в select! каждый пакет), AGENT-B-015 (−3 LoC, лишние BLAKE3), AGENT-B-017 (пустой пакет/reorder/migration не тестируются), AGENT-B-018 (3 Подписи комментариев SPEC), AGENT-B-019 (−8..−12 мёртвого кода), AGENT-B-020 (−50 пробельных строк), AGENT-B-021 (SPEC §9 не описывает ~8 MiB), AGENT-B-022 (SO_*BUF не проверяется на clamp).
Полные формулировки P2/P3 — в Приложении B.
LoC-бюджет после фиксов
Важная поправка директора. В README:118-119 указано «4971 LoC / 29 headroom», но CI (.github/workflows/release.yml:37-41) считает только v["code"] из tokei = 4374. Реальный enforced-запас — 626 строк, а не 29. Состав 4971: 4374 code + 74 comments + 416 blanks + ~107 doc-comment/Markdown.
Следствие: AGENT-B-020 (−50 whitespace-строк) улучшает физический счётчик, но не влияет на CI-метрику. Компенсацию для CI дают только удаления кода.
Статья	Δ code (CI)	Δ physical
A-002(+B-013) +4, A-003 +3, A-004 +6, A-006 +3, A-008 +3, A-007 0, A-011 +1	+20	+20
B-002 +5, B-003 +1, B-008 +1, B-009 +1, B-010 +4, B-011 +4, B-012 +4, B-016 +1	+21	+21
Обязательные добавления итого	+41 (worst)	+41
B-001 −6..−8, B-006 −7..−10, B-015 −3, B-019 −8..−12	−24..−33	то же
B-020 (только physical)	0	−50
Итого обязательные фиксы	+8..+17	−9..+0
Опционально: A-010 +4, B-005 +2, B-017 +10, B-022 +4; B-018 −16..−50, B-004 −20..−30	+20 / −36..−46	то же
Итог: 4374 → 4382..4391 code (запас 609..618); физические 4971 → ~4962..4971. Влезает с большим запасом. Что резать не нужно, но что взять в первую очередь при желании net-negative: B-001 (−6..−8), B-006 (−7..−10), B-019 (−8..−12), B-018 (−16..−50, т.к. vision padding не используется в production), B-004 (−20..−30 при объединении demux).
Переподписка компенсации: A-002, A-003, A-004, A-006, A-008, A-012 и A-013 предлагают удалить одни и те же verbose-строки transport:984, 991, 995, 999, 1011 — всего 5 уникальных строк на 7 заявок. Дубли не засчитывать; реальная компенсация — только из code-level savings таблицы выше.
CI-наблюдение [DIR-001]: release.yml:37 использует tokei --type Rust; локальный tokei 15.0.0 отвергает этот флаг (--types ожидается), а версия в install-action не зафиксирована. Гейт LoC может падать в CI — проверить в окружении CI.
Топ-5 must fix до v1.1.1
1. A-006 — IPv4-mapped IPv6 обходит allowlist auto-fallback: SSRF в loopback/link-local вместо decoy.
2. A-005 — 64 relay-пермита берутся до верификации и держатся 300 с: 8 source IP выключают handshake для всех.
3. A-004 — общий FecDecoder без conn_id: один пир травит FEC-группы другого и блокирует его восстановление.
4. A-002 — global mutex живёт через TCP-handshake без таймаута: висящий сервер = висящий клиент + неубираемые маршруты.
5. A-003 — 253 оборванных handshakes навсегда исчерпывают пул IP: устойчивый DoS новым клиентам.
(шестым — A-001, однострочный !failback_done() → !on_tcp(), возвращающий ключевую фичу SPEC §10).
Не проверено
- Рантайм: UID 1000, нет root/CAP_NET_ADMIN → scripts/combat_test.sh не запускался; 50 тестов в рамках аудита не перезапускались (принято со слов условия).
- Сетевой.trace: pcap /tmp/cli.pcap, /tmp/srv.pcap не анализировались; tcpdump доступен, но трафика нет.
- Железо/платформа: AES-NI/CLMUL и ARMv8 AES детекты, aarch64-кросc-сборка, реальные veth/netns/tc netem (15% loss, 10% reorder).
- Стеalth-фактинг: реальные JA3/JA4-замеры Chrome-shaped ClientHello, валидность сертификата decoy, живой DNS-rebinding.
- Долгие сессии: soak-тесты роста clients/probe_replies/FEC/AllowedIps и замер реальных RSS/EMFILE.
- Fuzz-кампании: не запускались; 2 из 3 таргетов не компилируются (A-007).
- CI: версия tokei и поведение tokei --type не проверялись в GitHub Actions ([DIR-001]).
- Часть LOW/INFO-находок взята из верифицированных отчётов агентов без повторной независимой сверки директором; все P0/P1 и флаг компиляции fuzz перепроверены лично.
Приложения
Полный отчёт Агента A
[ID] AGENT-A-001
[SEVERITY] HIGH
[CATEGORY] logic
[LOCATION] crates/kestrel-cli/src/bin/kestrel.rs:214-219; crates/kestrel-transport/src/lib.rs:863-865
[EVIDENCE]
crates/kestrel-cli/src/bin/kestrel.rs:217-218:
if (t.loss_ratio() > 0.20 || t.udp_blocked()) && !t.failback_done()
    && let Err(e) = t.maybe_failover(&ek, &scfg).await { eprintln!("failover: {e:?}"); }
crates/kestrel-transport/src/lib.rs:864:
pub fn failback_done(&self) -> bool { self.tcp_write.is_none() && self.udp_session.is_none() }
[IMPACT] In normal UDP_ACTIVE state both tcp_write and udp_session are None
(constructor at transport:490-498), so failback_done() is true and
!t.failback_done() is false. The 250 ms tick can never call maybe_failover()
based on loss_ratio() or silence. SPEC §10 requires failover on loss/silence.
Only the rx.recv() error branch (kestrel.rs:200-201) can failover, and only
when send_to() returns an error; a silent blackhole or shaping never fails over.
combat_test.sh uses nft reject, so it exercises only that error branch.
[FIX] Replace guard with !t.on_tcp() (transport:502).
[COST] 0 LoC (token swap).

[ID] AGENT-A-002
[SEVERITY] HIGH
[CATEGORY] concurrency
[LOCATION] crates/kestrel-cli/src/bin/kestrel.rs:197-201,214-219; crates/kestrel-transport/src/lib.rs:396-405,745-805
[EVIDENCE] transport:748,755,760,766,775: TcpStream::connect(...).await?;
read_exact_checked(&mut s, 5).await?; ... no timeout anywhere in maybe_failover.
Callers hold the global lock: kestrel.rs:215 then :218; reader at :160 waits.
[IMPACT] A TCP endpoint that accepts but never sends ServerHello blocks inside
maybe_failover forever while holding the mutex. All UDP sends/reads stop, the
prober cannot lock, main select! cannot process SIGINT/SIGTERM, so RouteGuard
Drop (cli/lib.rs:354-363) never runs and split routes leak until SIGKILL.
Distinct from A-018: the handshake itself has no timeout.
[FIX] Wrap in tokio::time::timeout(8s, ...) at both call sites; fuller fix drops
the lock before the async handshake.
[COST] +4 LoC; compensate with four redundant verbose probe-drop eprintln! lines.

[ID] AGENT-A-003
[SEVERITY] HIGH
[CATEGORY] memory
[LOCATION] crates/kestrel-cli/src/bin/kestreld.rs:285-305,373-374; crates/kestrel-transport/src/lib.rs:1066-1071
[EVIDENCE] used.insert(v,cid); a.add_host(V4); a.add_host(V6);
if stream.write_all(&frame).await.is_err() { return; } ...
if let Ok(addr) = stream.peer_addr() { t.lock().await.register(cid, addr, sess); }
[IMPACT] Client disconnect after ClientHello before assign flush returns without
register(). assigned entry, both AllowedIps entries and host route stay forever;
idle reaper only sees registered peers. After 253 aborts alloc_ip() returns None
and new clients are silently dropped. Persistent pool exhaustion by a PSK holder.
[FIX] Register peer before write_all (seal first, clone Arc, register, then write);
remove later duplicate.
[COST] +3 LoC if reordered; +6 for explicit cleanup; compensate with verbose logs.

[ID] AGENT-A-004
[SEVERITY] HIGH
[CATEGORY] logic
[LOCATION] crates/kestrel-transport/src/lib.rs:163-203,881,933-945
[EVIDENCE] one ServerTransport::fec: FecDecoder (:881); keys are base=seq-seq%8
only (:174-175); self.fec.on_fec/on_data (:938,:941); no conn_id anywhere.
[IMPACT] Two peers with tx_seq starting at 0 share FEC groups; try_recover XORs
peer A data with peer B FEC, open_data with other key fails, but
completed.insert(base) already freezes the group so genuine FEC is ignored.
Cross-peer DoS even without malice; authenticated peer can poison deliberately.
Distinct from A-005 (untagged FEC): all packets are authenticated here.
[FIX] Per-peer FecDecoder in PeerState, index via resolved conn_id (3 sites).
No wire change.
[COST] +6 LoC; compensate with verbose log deletions.

[ID] AGENT-A-005
[SEVERITY] HIGH
[CATEGORY] concurrency
[LOCATION] crates/kestrel-stealth/src/lib.rs:599,604-613,616-625
[EVIDENCE] let _permit = timeout(10s, relay_permits.acquire()).await...?;
timeout(300s, handle_inner(stream)).await...?; Semaphore::new(64);
if e.1 >= 8 { return false; }
[IMPACT] Permit acquired BEFORE verdict and held through the 300 s relay.
8 source IPs x 8 handshakes/10s pass the rate limit and hold all 64 permits
for 300 s; legitimate clients time out at :621 and kestreld.rs:282 returns
without reply. Distinct from A-022 timing oracle.
[FIX] Move permit acquisition into Verdict::Fallback just before upstream connect.
[COST] 0 LoC net.

[ID] AGENT-A-006
[SEVERITY] HIGH
[CATEGORY] logic
[LOCATION] crates/kestrel-stealth/src/lib.rs:139-151,163-175
[EVIDENCE] IpAddr::V6(v) => !(v.is_loopback() || v.is_unspecified() ||
v.is_multicast() || v.is_unicast_link_local() || v.is_unique_local()),
match resolved.first() { Some(a) if all(is_public_ip) => a.to_string(), _ => decoy }
[IMPACT] IPv6 allowlist never excludes IPv4-mapped addresses:
::ffff:127.0.0.1, ::ffff:169.254.169.254, ::ffff:10.0.0.1 all pass.
With auto fallback attacker-controlled SNI AAAA ::ffff:7f00:1 reaches loopback:443.
2001:db8::/32, 2001:2::/48, 2002::/16 also accepted. Violates SPEC §5.
[FIX] Check v.to_ipv4_mapped() recursively; exclude special prefixes (2-3 lines).
[COST] +3 LoC.

[ID] AGENT-A-007
[SEVERITY] MEDIUM
[CATEGORY] testability
[LOCATION] fuzz/fuzz_targets/fuzz_udp_packet.rs:9; fuzz/fuzz_client_hello.rs:13; transport:974
[EVIDENCE] let _ = ServerTransport::is_probe(data); // signature (raw,&key)
let secret = stealth_key(&kp.ek); // expects &[u8;32]
Verified: cargo check --manifest-path fuzz/Cargo.toml --bin fuzz_udp_packet (E0061),
--bin fuzz_client_hello (E0308); fuzz_data_frame compiles.
[IMPACT] 2 of 3 advertised fuzz targets do not compile; masked UDP parser and
ClientHello/tag/replay paths have no fuzz coverage. fuzz/ excluded from CI.
[FIX] Pass &[0u8;32], fixed PSK constant; add cargo check of fuzz bins to CI.
[COST] +1 CI line, 0 net Rust.

[ID] AGENT-A-008
[SEVERITY] MEDIUM
[CATEGORY] memory
[LOCATION] crates/kestrel-stealth/src/lib.rs:591,604-613,619-620
[EVIDENCE] clients: Mutex<HashMap<IpAddr,(Instant,u32)>>; no remove anywhere;
allow_peer called for all handshakes at :620.
[IMPACT] Every distinct source IP ever seen retained forever; unbounded growth.
8/10s budget consumed by authentic handshakes, so >8 clients behind one NAT are
pushed to fallback contrary to SPEC §5.
[FIX] Prune expired entries inside allow_peer; move allow_peer to Fallback verdict.
[COST] +3 LoC.

[ID] AGENT-A-009
[SEVERITY] LOW
[CATEGORY] spec-drift
[LOCATION] crates/kestrel-stealth/src/lib.rs:440-453,664-674; kestreld.rs:282
[EVIDENCE] cache.insert_if_new at :448 before server_accept at :667; `?` propagates
to kestreld.rs:282 `Err(_) => return` with no decoy relay.
[IMPACT] A PSK holder can distinguish Kestrel from a decoy with valid tag +
malformed key share; hard drop, not just timing. Burns a replay slot per attempt.
[FIX] Move insert to after successful server_accept, or map error to Fallback.
[COST] 0-2 LoC.

[ID] AGENT-A-010
[SEVERITY] INFO
[CATEGORY] spec-drift
[LOCATION] crates/kestrel-cli/src/bin/kestrel.rs:123-124; SPEC.md:236-237
[EVIDENCE] // Client-side AllowedIps enforcement is intentionally absent...
SPEC: inbound decrypted packets accepted only if source matches assigned entry.
[IMPACT] Any authenticated server packet with arbitrary source IP is written to
TUN at kestrel.rs:210; deviation from SPEC §11.
[FIX] Add client-side AllowedIps check (+4 LoC) or document deviation.
[COST] +4 LoC.

[ID] AGENT-A-011
[SEVERITY] LOW
[CATEGORY] crypto
[LOCATION] crates/kestrel-crypto/src/lib.rs:237-242
[EVIDENCE] seal(...)?; self.tx_seq = self.tx_seq.checked_add(1).ok_or(Nonce)?;
[IMPACT] At u64::MAX the buffer is already sealed with that nonce when Err is
returned; a caller that retries/flushes would reuse key+nonce. Test asserts only
the error, not buffer state. Distinct from A-016.
[FIX] Check tx_seq == u64::MAX before seal.
[COST] +1 LoC.

[ID] AGENT-A-012
[SEVERITY] LOW
[CATEGORY] logic
[LOCATION] crates/kestrel-cli/src/lib.rs:320-331,354-363
[EVIDENCE] ip route replace <server_ip>/32 via gw dev dev  // :325
for cmd in self.undo.iter().rev() { ... status() }  // :356-358
[IMPACT] server.ip() may be IPv6; -4 family route replace with /128 fails and
die()s, so URI clients cannot auto-route to IPv6 server. `replace`+`del` also
deletes a pre-existing specific route instead of restoring it.
[FIX] Detect ':' → -6 /128; read `ip route get` before replace and push undo.
[COST] +5 LoC.

[ID] AGENT-A-013
[SEVERITY] LOW
[CATEGORY] logic
[LOCATION] crates/kestrel-transport/src/lib.rs:336-349
[EVIDENCE] bind.port().saturating_add(i as u16)  // :342
[IMPACT] Port near 65535 maps several hopper sockets to 65535; second bind fails
(no SO_REUSEADDR) and PortHopper::new errors, killing client/server.
[FIX] Bind port 0 for overflowing sockets or return clear error.
[COST] +2 LoC.
Полный отчёт Агента B
[ID] AGENT-B-001
[SEVERITY] MEDIUM
[CATEGORY] perf
[LOCATION] crates/kestrel-crypto/src/lib.rs:99-135 (109-110, 132-133); claim :4
[EVIDENCE] let ct = buf.get(..split).to_vec(); let mut plain = vec![0u8; split];
... buf.clear(); buf.extend_from_slice(&plain); // "in-place zero-copy" claim false
[IMPACT] open0() — receive path for every TCP fallback data frame and probe —
2 allocations and 2 full copies per frame; ~8400 allocs/s at 50 Mbps.
[FIX] Use split_at_mut + InOutBuf::from like open() (:148-170), then truncate.
[COST] -6..-8 LoC.

[ID] AGENT-B-002
[SEVERITY] MEDIUM
[CATEGORY] perf
[LOCATION] kestrel.rs:130-142; transport:562-631,633-691,694-737
[EVIDENCE] TUN reader to_vec (:135); data_aad returns Vec (:66-70);
alloc(plain.len()) (:587); to_vec at :714, :677, :690; BytesMut::from (:681).
[IMPACT] ~4 allocs outbound, ~7-8 inbound per datagram, ~30-35k allocs/s at 4200 pps.
[FIX] Bytes-based channels, stack [u8;17] AAD, return Bytes from process_payload.
[COST] +2..+5 LoC.

[ID] AGENT-B-003
[SEVERITY] MEDIUM
[CATEGORY] perf
[LOCATION] kestreld.rs:128-186 (130-134,184); transport:1066-1071
[EVIDENCE] let mut b = BytesMut::with_capacity(2048); b.resize(2048,0); per datagram;
inactive_since(...).len() > 64 collects a fresh Vec<u64> every packet.
[IMPACT] 2 KiB alloc+zero + O(N peers) scan + Vec alloc per datagram; ~420k peer
iterations/s at N=100; duplicated by the 30 s idle task.
[FIX] Hoist buffer; add peer_count(); or move back-pressure into idle task.
[COST] 0..+1 LoC.

[ID] AGENT-B-004
[SEVERITY] MEDIUM
[CATEGORY] perf
[LOCATION] kestreld.rs:141,156; transport:907-916,974-977,980-1024,922-945
[EVIDENCE] check_probe calls unmask_peer (BLAKE3 per peer) then is_probe(raw,&key)
which unmasks again; handle_datagram unmasks a third time.
[IMPACT] 2*N+1 BLAKE3 hashes per datagram (~840k hashes/s at 100 peers).
[FIX] Test flags on already-unmasked hdr; optionally merge classification into
handle_datagram (-20..-30 LoC).
[COST] 0 LoC net (cheap fix).

[ID] AGENT-B-005
[SEVERITY] INFO
[CATEGORY] perf
[LOCATION] transport:615,624,713,854,1054,1115,1121; kestreld.rs:133,153,233; 438-446
[EVIDENCE] send_to/recv_from everywhere; no sendmmsg/recvmmsg; write_tcp_hdr does
two write_all calls with TCP_NODELAY.
[IMPACT] ~10k syscalls/s; 2 segments/frame. Batching needs ~+100 LoC — defer.
[FIX] Concatenate header+ciphertext into one write_all (+2 LoC).
[COST] +2 LoC (batching deferred).

[ID] AGENT-B-006
[SEVERITY] MEDIUM
[CATEGORY] memory
[LOCATION] transport:24,325-349,471-488,558-560,361-374; SPEC.md:195-196
[EVIDENCE] SOCK_BUF=4 MiB; PortHopper::new(bind,4); all I/O uses hopper.load(0);
active_index() never called; active() only test-only.
[IMPACT] 3 of 4 sockets and buffers never used: >=24 MiB kernel buffer accounting,
3 wasted fds; SPEC §8 claim false. [BORDER] resource efficiency only.
[FIX] PortHopper::new(bind,1), buffers 1, delete hop/active_index/len/is_empty;
soften SPEC wording.
[COST] -7..-10 LoC.

[ID] AGENT-B-007
[SEVERITY] HIGH
[CATEGORY] memory
[LOCATION] stealth:591,604-613
[EVIDENCE] clients HashMap never removed/pruned; entry per distinct IP incl. probes.
[IMPACT] Unbounded RSS growth (~40-80 MiB per 1M probes). [BORDER] rate-limit
semantics not analyzed. DUPLICATE OF A-008.
[FIX] g.retain(ttl) before entry() — 1 line.
[COST] +1 LoC.

[ID] AGENT-B-008
[SEVERITY] HIGH
[CATEGORY] memory
[LOCATION] transport:884,896,1014-1023
[EVIDENCE] probe_replies HashMap<u64,(Instant,u32)>; no removal/prune anywhere.
[IMPACT] One entry per session ever created; 1M sessions ~32-48 MiB garbage.
[FIX] seen.retain(ttl) at :1015; optionally clear on remove().
[COST] +1..+2 LoC.

[ID] AGENT-B-009
[SEVERITY] MEDIUM
[CATEGORY] memory
[LOCATION] kestreld.rs:244-257,293-294,343-345; tun:244-257
[EVIDENCE] add_host V4+V6 on connect/migration, remove only V4 in idle reaper.
[IMPACT] IPv6 dynamic entry and stale owners survive forever. [BORDER] retention
only, not inbound check correctness.
[FIX] Add remove_host(V6(assign_v6(ip)), cid) at :253.
[COST] +1 LoC.

[ID] AGENT-B-010
[SEVERITY] HIGH
[CATEGORY] memory
[LOCATION] kestreld.rs:118-120,164,244-257,281-315,373-374
[EVIDENCE] tcp_writers HashMap; writer removed only :164/:373; reader blocks in
rx.recv().await and checks PEER_TTL only after receiving a frame (:369).
[IMPACT] fd + mutex + task retained forever for silent TCP peers → EMFILE.
[BORDER] cleanup gap is resource leak; exploitability is Agent A's call.
[FIX] Capture writers in idle task and remove inactive cids; optional cancel Notify.
[COST] +2..+4 LoC.

[ID] AGENT-B-011
[SEVERITY] MEDIUM
[CATEGORY] memory
[LOCATION] transport:115-161,163-255
[EVIDENCE] xor = vec![0u8;2048] regardless of lens; touch() retain O(512)/packet;
fec.clone() on recovery; 512 groups x 8 x 2048 = ~8 MiB/decoder.
[IMPACT] O(512) scan per packet (~2.1M comparisons/s); 2048 B zeroing per group;
~16 MiB across both decoders.
[FIX] Allocate max(lens); fast-path touch; reuse scratch Vec; document ceiling.
[COST] +4 LoC.

[ID] AGENT-B-012
[SEVERITY] MEDIUM
[CATEGORY] perf
[LOCATION] tun:225-234,283-308
[EVIDENCE] bits_v4/bits_v6 build Vec<bool> on every static_match lookup.
[IMPACT] 32/128 B heap alloc per packet (~8400/s) in cryptokey routing.
[FIX] Return [bool;32]/[bool;128] or iterate octets directly.
[COST] +2..+4 LoC.

[ID] AGENT-B-013
[SEVERITY] MEDIUM
[CATEGORY] perf
[LOCATION] kestrel.rs:196-203,150-152,158-167,171-188,214-219; transport:745-805
[EVIDENCE] global transport mutex held across maybe_failover (TCP connect +
handshake + several awaits); reader/prober/tick contend; pacer.wait() under lock.
[IMPACT] Latency/throughput stall during failover. [BORDER] DoS is Agent A (A-002).
[FIX] Drop guard before failover; split pacing from state.
[COST] +2..+4 LoC. DUPLICATE OF A-002.

[ID] AGENT-B-014
[SEVERITY] LOW
[CATEGORY] perf
[LOCATION] kestrel.rs:192-195
[EVIDENCE] tokio::signal::ctrl_c() constructed in every select! iteration.
[IMPACT] ~8400 registrations/s of the signal future.
[FIX] Hoist `let mut ctrl_c = tokio::signal::ctrl_c();` before loop.
[COST] 0 LoC net.

[ID] AGENT-B-015
[SEVERITY] LOW
[CATEGORY] perf
[LOCATION] transport:378-387,600-611,811-815; kestrel.rs:214-216
[EVIDENCE] refresh_slot recomputes BLAKE3 every call/maybe_hop every 250 ms although
slot changes every 45 s; header mask recomputed for FEC from same payload.
[IMPACT] ~4 redundant hashes/s + 1 per FEC group.
[FIX] Call refresh_slot only on actual hop; reuse hmask.
[COST] -3 LoC.

[ID] AGENT-B-016
[SEVERITY] MEDIUM
[CATEGORY] testability
[LOCATION] fuzz/fuzz_targets/fuzz_client_hello.rs:9-16 (12-13)
[EVIDENCE] KemKeypair::generate() on every fuzz input.
[IMPACT] Keygen dominates fuzz throughput, crippling corpus growth. Distinct from
A-019+B-024 (missing state-machine fuzzing) — throughput only.
[FIX] static LazyLock<KemKeypair>.
[COST] +1 LoC.

[ID] AGENT-B-017
[SEVERITY] LOW
[CATEGORY] testability
[LOCATION] transport:633-691,922-946; tests/security.rs:111-144; combat_test.sh:237-247
[EVIDENCE] No empty-payload test; migration test discards reply without asserting
address adoption; combat test cannot distinguish FEC from TCP failover.
[FIX] Add empty-payload test, 2 migration assertions, FEC frame counter in shell.
[COST] +10 Rust LoC.

[ID] AGENT-B-018
[SEVERITY] LOW
[CATEGORY] spec-drift
[LOCATION] crypto:4; stealth:5,24-26,530-581; SPEC.md:144-146,195-196
[EVIDENCE] "in-place zero-copy" false; "vision padding" helpers test/fuzz-only;
four-socket claim false.
[IMPACT] Docs misdirect review; dead padding code wastes budget.
[FIX] Correct comments; delete vision_target/PAD constants if desired.
[COST] 0 LoC comments; -16..-50 optional code.

[ID] AGENT-B-019
[SEVERITY] LOW
[CATEGORY] logic
[LOCATION] transport:177,388-389,504,558-560,1073-1074,1076,1080-1082;
tun:258-260,262; kestrel.rs:21-23,39-42; kestreld.rs:25-27,64-67
[EVIDENCE] Never-called accessors; terminated/cid_tag duplicated across both bins;
read_exact_checked vs read_exact_timeout near-duplicates.
[IMPACT] ~28 of 29 headroom lines consumed by dead/copy-pasted code.
[FIX] Delete accessors; move helpers into cli/lib.rs; unify exact-read helper.
[COST] -8..-12 LoC net.

[ID] AGENT-B-020
[SEVERITY] LOW
[CATEGORY] logic
[LOCATION] kestreld.rs:150,212,306,314,319,347,353,363,372,374; kestrel.rs:79,82,92;
stealth:441,449,452,662,663,666,670,671; transport:244,245,416,417,430,550,573,574,
597,598,599,612,613,634,635,658,688,689,747,851,852,949,963,968,969,1052,1053;
tun:128,131
[EVIDENCE] grep -nP '^\s+$': 50 whitespace-only lines (verified by director too).
[IMPACT] Refactor residue counted by tokei as blanks; zero-risk headroom source.
[FIX] Delete those lines manually (no cargo fmt — TECH_DEBT:47-50 forbids it).
[COST] -50 physical LoC (0 code-line impact on CI metric).

[ID] AGENT-B-021
[SEVERITY] INFO
[CATEGORY] memory
[LOCATION] transport:222-247,163-171; SPEC.md:214-217
[EVIDENCE] 512-group bound => <= ~8 MiB payload retention per decoder.
[IMPACT] Undocumented but bounded footprint (~16 MiB both decoders).
[FIX] Add one line to SPEC §9.
[COST] 0 LoC.

[ID] AGENT-B-022
[SEVERITY] INFO
[CATEGORY] perf
[LOCATION] transport:339-341,890-892; SPEC.md:195-196; tun:35-43
[EVIDENCE] SO_*BUF set but never read back; recv_into zero-fills 2112 B per packet.
[IMPACT] Kernel clamp to rmem_max makes 4 MiB claim unverifiable; ~8.4 MB/s memset.
[FIX] Read back sizes once, warn; use spare_capacity_mut() where possible.
[COST] +2..+4 LoC.
Конец отчёта.
