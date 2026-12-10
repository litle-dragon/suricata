# Загальна архітектура проєкту

> Високорівневий огляд системи: компоненти, потоки даних, схема БД,
> деплой-топологія. Деталі "що саме робить кожна функція" — `FUNCTIONALITY.md`
> (по коду). Термінологія — `CONTEXT.md`. Покрокова інструкція розгортання —
> `README.md`. Історія проєктних рішень — `PROJECT_HISTORY.md`.
>
> Останнє оновлення: 2026-08-23 (після сесії: message archive/search,
> on-demand звіти, GEO/Spamhaus TOP10, restart-safe стан, фікс кешу
> постійних блоків).

## 1. Що це

Домашня IDS на базі MikroTik-роутера (дзеркалить WAN-трафік) + Suricata
(інспектує копію) + Python-демон (`alert-bridge.py`), який реагує на алерти:
блокує атакуючих на MikroTik і звітує в Telegram. Пасивна система — трафік
ніколи не проходить крізь Suricata inline, перший пакет атаки завжди
проходить до блокування.

## 2. Компоненти й потік даних

```
MikroTik router                              external services
  │ /tool sniffer (TZSP over UDP 37008)         │ iwik.org (geoip.txt)
  ▼                                              │ spamhaus.org (drop.txt)
Linux box:                                       │ api.telegram.org (Bot API)
  tzsp2pcap → tcpreplay → tzsp0 (dummy iface)     │
       │                                          │
   Suricata (IDS + IP Reputation engine) ◀── update_geo_lists.py (cron.daily)
       │ eve.json (alerts only)                   │ writes geo-spamhaus-
       ▼                                          │ reputation.list + .lst
  alert-bridge.py (systemd, singleton) ───────────┘
       │            │              │
       ▼            ▼              ▼
  MikroTik REST   SQLite         Telegram Bot API
  (block/unblock) alert_bridge.db (spike/digest/report/
                       │           lifecycle/on-demand)
                       ▼
              analyze_stats.py (CLI, read-only за замовчуванням,
                                 read-write лише для --sync-mikrotik/
                                 --merge-adjacent/--verify-blocks --fix/
                                 --messages)
```

`update_geo_lists.py` (cron.daily) — незалежний фетч-цикл, описаний у §2
вище, теж не залежить від живого демона напряму (пише файли, тригерить
Suricata reload, не торкається `alert_bridge.db`).

## 3. Три конвеєри блокування

| | Regular (inbound) | GEO | Spamhaus |
|---|---|---|---|
| Джерело рішення | Suricata ET-сигнатури | geo-spamhaus.rules (IP Reputation) | те саме |
| Ескалація | 1-2 спроби → temp (1h), 3+ → permanent | немає — permanent з 1-ї спроби | те саме |
| Агрегація | `/24`/`/64` (`get_subnet`) | `covering_range` (довільний CIDR з geo-списку) | те саме |
| Uniqueness-трекінг | `seen_ips`/`seen_subnets` (all-time) | немає (ADR-0002) | немає |
| MikroTik-список | `suricata-block` | `suricata-geo-block` | `suricata-spamhaus-block` |
| Аудит | `permanent_blocks` (`kind='ip'/'subnet'`) | `permanent_blocks` (`kind='geo-<cc>'`) | `permanent_blocks` (`kind='spamhaus'`) |
| ТОП10 у звіті | `_slot_inbound_subnets` (фільтр "вже заблоковано") | `_slot_geo_spamhaus_subnets` (без фільтра — див. чому нижче) | те саме |

**Чому GEO/Spamhaus ТОП10 без фільтра "вже заблоковано":** регулярний
pipeline ескалює поступово, є вікно часу до permanent-блоку, коли підмережа
ще кандидат на ТОП. GEO/Spamhaus блокує миттєво з 1-ї спроби — фільтр
залишив би ТОП майже завжди пустим.

**Спільна точка:** усі три пишуть у `permanent_blocks` і читають/пишуть той
самий in-memory кеш `_permanently_blocked_ips`/`_permanently_blocked_subnets`
(завантажений при старті з **усіх** `kind`, не тільки `'ip'`/`'subnet'` —
див. §6 "Відомий технічний борг" щодо історії цього багу).

## 4. Схема БД (`/var/log/suricata/alert_bridge.db`, WAL mode)

| Таблиця | Призначення | Час життя |
|---|---|---|
| `seen_ips` / `seen_subnets` | All-time "чи бачили колись" + `first_seen` | назавжди |
| `permanent_blocks` | Аудит кожного permanent-блоку (обидва пайплайни) | назавжди |
| `subnet_active_days` | Multi-day override — дні активності підмережі | назавжди |
| `subnet_daily_ips` | Restart-safe унікальні IP на підмережу за сьогодні | до півночі |
| `daily_stats` / `slot_digests` | Повний архів звітів (структуровані + JSON-колонки для адрес-листів/ТОП) | назавжди |
| `spike_events` | Лог аномальних сплесків | назавжди |
| `service_events` | Повідомлення без іншого структурного сховища (старт/стоп, reconcile-summary, on-demand) | назавжди |
| `hit_log` | Restart-safe обсяг алертів (не блоків), `day+slot_index+pipeline+bucket+ip` | до півночі |

Нові колонки — `_SCHEMA_MIGRATIONS` (ідемпотентний `ALTER TABLE`, ловить
"duplicate column"). Нові таблиці — просто `CREATE TABLE IF NOT EXISTS`,
без міграції.

## 5. Життєвий цикл звіту

```
Алерт (eve.json)
  → record_hit() / geo-spamhaus гілка в main()
      → in-memory _slot_*/_daily_* лічильники (гарячий шлях)
      → record_hit_log() UPSERT у hit_log (restart-safe backing store)
  → MikroTik REST (якщо перетнутий поріг/geo-spamhaus hit)
  → таймерний тригер (check_periodic_tasks(), кожен тік follow()-циклу):
      - межа слоту (6г) → send_6h_slot_digest() → INSERT slot_digests
                        → reconcile_slot_blocks() → archive_send(service_events)
      - північ → snapshot_daily_stats() → INSERT daily_stats
      - 07:00 → send_7am_daily_report() (читає daily_stats, не пам'ять)
      - SIGUSR1/SIGUSR2 → send_*_ondemand() → archive_send(service_events)
  → telegram_send() → sent=1/0 у рядку звіту
  → (при наступному старті) resend_missed_reports() досилає sent=0
```

**При старті процесу** (`main()`, одразу після `db_init()`):
`restore_period_state()` відновлює `_slot_*`/`_daily_*` з трьох джерел
(`hit_log`, `seen_ips`/`seen_subnets.first_seen`, `permanent_blocks.blocked_at`)
— рестарт мід-слот/мід-доба більше не губить частковий прогрес.

**Пошук/показ будь-якого надісланого повідомлення** — `analyze_stats.py
--messages`, рендерить тим самим форматером (`_build_periodic_report_lines`),
що й оригінал, лениво імпортуючи `alert-bridge.py` через `importlib`.

## 6. Відомий технічний борг

Детальний план виправлень — `TODO.md`. Коротко, найважливіше:

- **Stringly-typed `kind`** (`"ip"`/`"subnet"`/`"geo-<cc>"`/`"spamhaus"`) —
  джерело реального бага 2026-08-23 (кеш постійних блоків фільтрував лише
  `'ip'`/`'subnet'`, губив geo/spamhaus після кожного рестарту). Немає
  механізму, що ловить неповний `WHERE kind IN (...)` автоматично.
- **Дублікація трьох "паралельних" пайплайнів** — кожна нова властивість
  (new-block list, TOP-агрегація, hit_log) дописується вручну symmetric
  у 4 місця (`_slot_*`/`_daily_*` × geo/spamhaus).
- **Схема БД синхронізується вручну в 3+ місцях** (CREATE TABLE,
  `_SCHEMA_MIGRATIONS`, кожен SELECT/INSERT column list) — один рядок
  міграції вже губився в правці сьогодні, знайдено випадково.
- **Деплой без CI** — `curl` з GitHub raw CDN кешує старий вміст ~1 хв
  після push; ловиться лише ручною звіркою checksums.
- **`alert-bridge.py`** — hyphenated filename, не імпортується напряму
  (`analyze_stats.py`/тести змушені юзати `importlib.util.spec_from_file_location`).

## 7. Деплой-топологія

- **Suricata-бокс** (`suricata-ids`, SSH-alias) — Debian/Ubuntu, Suricata +
  `tzsp2pcap`/`tcpreplay` (systemd units `tzsp0-iface`/`tzsp-receiver`) +
  `alert-bridge.service` (`/opt/alert-bridge/{alert-bridge.py,
  analyze_stats.py,healthcheck.py,.env,alert-bridge.cfg}`) +
  `suricata-healthcheck.timer` (кожні 5 хв, §8) + `cron.daily/update-geo-lists`.
- **MikroTik router** — `/tool sniffer` (TZSP mirror), REST API (`www-ssl`,
  Basic Auth, IP-обмежений на Suricata-бокс), RAW-правила
  (`suricata-block`/`suricata-geo-block`/`suricata-spamhaus-block`).
- **Секрети** — `/opt/alert-bridge/.env` (Telegram token, MikroTik
  креденшели, WAN IP), права `600`, ніколи в git (`.gitignore`: `.env`,
  `.env.*`, `.envrc`, `*.env`).
- **Деплой** — `git push` → на боксі `sudo curl -o ... raw.githubusercontent.com/...`
  (або напряму `sudo tee` по SSH, коли CDN кешує старе) → `py_compile` →
  `systemctl restart alert-bridge`.
- **Watchdog** — `/opt/alert-bridge/healthcheck.py` + `suricata-healthcheck.timer`
  (кожні 5 хв), стан у `healthcheck_state.json`; навмисно **не** імпортує
  `alert-bridge.py`, щоб баг демона не вимикав того, хто має його помітити.

## 8. Health monitoring (`healthcheck.py`)


**Чому.** Інцидент 2026-10-12: MikroTik `/tool sniffer` мовчки перестав
стрімити TZSP (00:34–19:03, ~18.5 год) — жоден systemd-юніт по обидва боки
не впав, жодного рядка в журналі. 6-годинні Telegram-дайджести коректно
показали "0 алертів" (бо справді нуль пакетів долетіло до Suricata), але
ніхто/ніщо не позначило це як аномалію — `alert-bridge.py` звітує про те,
що бачив, а не про те, що мав побачити. Відновилось само собою після
перезавантаження роутера о 19:03 (`/tool sniffer` не переживає ребут,
README Step 6, scheduler `start-sniffer` запустив його знову при старті).

**Що перевіряє** (`suricata-healthcheck.timer`, кожні 5 хв, незалежно від
`alert-bridge.py` — щоб баг у самому бриджі не вимкнув і вартового):
1. systemd: `suricata`/`tzsp-receiver`/`tzsp0-iface`/`alert-bridge` — усі `active`.
2. MikroTik REST `/tool/sniffer` → `running=true`.
3. Лічильник пакетів інтерфейсу `tzsp0` (`/sys/class/net/tzsp0/statistics/tx_packets`)
   справді зростає — ловить саме сценарій 2026-10-12 (`running=true`, але
   стрім насправді мертвий). Потрібні 2 поспіль нульові проби (~10 хв
   тиші), лічильник після ребуту (менше за попередній) не рахується збоєм.
4. `eve.json` — mtime не старіший 10 хв (будь-яка подія, не лише алерти).
5. geo/spamhaus `.lst`-файли (`update_geo_lists.py`, cron.daily) — не
   старіші 48 год.
6. `capture.kernel_drops` із unix-сокета Suricata (`suricatasc -c dump-counters`,
   `eve.json` — резерв) — приріст за тік (§9, `check_kernel_drops`).
7. диск `/var/log` — FAIL при заповненні ≥ `DISK_WARN_PCT` (90 %). Перевірка
   з'явилась після 2026-12-10 (§10): коли диск став 100 %, цей самий скрипт не
   міг записати навіть власний state-файл, тобто вартовий замовк рівно тоді,
   коли був потрібен. 10 % запасу ≈ 2.7 ГБ.
8. втрати TZSP-датаграм у ядрі (`/proc/net/snmp`, `Udp.RcvbufErrors`) — FAIL
   при прирості > `UDP_LOSS_WARN` за тік (§11). Втрачена датаграма = TCP-сегмент,
   якого Suricata не бачить: і сліпа зона, і фальшиві stream-алерти.

**Повідомлення.** Debounce через `/opt/alert-bridge/healthcheck_state.json`:
миттєво на переході OK→FAIL, нагадування що 30 хв, доки все ще FAIL, одне
"✅ … back to OK" на переході FAIL→OK. Той самий `TG_TOKEN`/`TG_CHAT`/
`TG_THREAD_ID` з `.env`, той самий чат, що й основні дайджести.

## 9. Моніторинг і телеметрія (рішення 2026-11-19)

Рішення (окреме від §8): увімкнути `stats` у Suricata **не як сирі дані**, а як джерело для
однієї нової перевірки watchdog'а. Без споживача лічильники нічого не варті.

- **`suricata.yaml`**: `stats.enabled: yes`, `interval: 8s` (було `no`).
  Дає в `eve.json` подію `event_type: "stats"` (~2–4 МБ/добу проти ~1.5 ГБ
  загального обсягу). `alert-bridge.py` нові події ігнорує — він фільтрує
  `event_type != "alert"` перед будь-якою обробкою, тож БД і звіти не змінюються.
- **`healthcheck.py` → `check_kernel_drops`** (шоста перевірка): бере
  `capture.kernel_drops` **з unix-сокета Suricata** (`suricatasc -c dump-counters`),
  тримає попереднє значення в `healthcheck_state.json`, алертить при прирості
  > `DROP_WARN_PKTS` за тік. Сенс: сервіс може бути `active`, `tzsp0` — рости,
  `eve.json` — свіжим, і все одно ядро вже відкидає частину пакетів. Це єдиний
  клас відмови, який доти не було видно ні з чого, крім ручного `tcpdump`.
  - скидання лічильника (рестарт Suricata) → один тік пропускається, без
    хибного алерту;
  - **eve.json — лише резервне джерело** (`_kernel_drops_from_eve`, вікно 2 МБ).
    Спершу перевірка сканувала фіксовані 256 КБ хвоста `eve.json` і за 9 днів
    дала 36 хибних FAIL: вікно в байтах — це функція від *швидкості* алертів,
    а не від часу, тож під час сплеску 256 КБ вкривали кілька секунд — менше
    за 8-секундний інтервал `stats`, і перевірка повідомляла «no 'stats'
    event», хоча лічильники були живі. Сокет повертає актуальне значення
    O(1) і від обсягу логу не залежить;
  - обидва джерела недоступні → один FAIL із **обома** причинами в тексті
    (щоб було видно, що саме зламалося: демон чи конфіг логування).
- **`top_rules.py` + `cron.daily/suricata-top-rules`**: раз на добу сканує
  `eve.json` і ротовані `.gz` за минулий день, рахує алерти по
  `alert.signature`, дописує топ-10 у `/var/log/alert-bridge/top-rules.log`
  (окремо від `/var/log/suricata/*.log`, бо той logrotate на `postrotate`
  робить `kill -HUP` Suricata — звіт не має викликати reload рушія).
  Призначення — тюнінг правил (які 5 сигнатур дають більшість шуму, які не
  стріляють ніколи). У Telegram не надсилається: це довідковий артефакт, а
  не подія. БД не використовується — у `hit_log` немає поля сигнатури, а
  міняти схему заради звіту не потрібно.

## 10. Інцидент 2026-12-10: диск 100 %, логування мертве ~10 год

**Що сталось.** `/` (27 ГБ) заповнився на 100 %: `eve.json` — 18.4 ГБ,
`fast.log.1` — 2.2 ГБ, `fast.log` — 1 ГБ, `stats.log*` — 1.1 ГБ. О 03:54:30
Suricata перестала писати (ENOSPC), останній рядок `eve.json` обірвався
посеред JSON — саме це й показав алерт «could not parse a trailing JSON
line». Нові алерти не писались, `alert-bridge` нічого не бачив, блокувань не
було ~10 годин (03:54 → 13:48). `logrotate` падав з `No space left on device`
(не міг створити `status.tmp`), `healthcheck` — теж (ENOSPC у state-файлі),
тобто попередження про заповнення не прозвучало взагалі.

**Причина росту.** Шторм службових stream-engine алертів (втрати TZSP-
датаграм на переповненому сокетному буфері, §11 → десятки тисяч
`SURICATA STREAM ... invalid ack` на добу) при політиці ротації «раз на
тиждень, без ліміту розміру»: за 4 доби 18 ГБ.

**Виправлено.**
- `/etc/logrotate.d/suricata`: `daily` + `maxsize 500M` (плюс наявні
  `copytruncate`, `rotate 14`, `compress`). Перевірено `logrotate -f`:
  `eve.json` повернувся до 20 КБ, Suricata жива, HUP-reload проходить.
- `/etc/suricata/threshold.config`: `suppress` для 5 найшумніших
  stream-сигнатур (2210045, 2210029, 2210020, 2210044, 2210010) — детект
  працює, але службовий шум не пишеться. Перевірено: `threshold-config:
  Threshold config parsed: 5 rule(s) found`.
- `healthcheck.py`: перевірка 7 (диск ≥ 90 %), щоб наступного разу алерт
  прийшов за 2.7 ГБ до нуля.
- `eve.json` і старі `*.log.1` обнулено/видалено; диск 20 % (22 ГБ вільно).

**Що лишилось відкритим.** Самі stream-події лише приглушені (suppress);
корінь — втрати TZSP-датаграм — усунено 10.12 (§11): великий сокетний буфер,
`-s 8M`, перевірка 8 у watchdog'у.

## 11. Чому шуміли stream-сигнатури (вимірювання 2026-12-10)

Перше пояснення («асиметричне дзеркало») **вимірюваннями не підтвердилось** і
його замінено. Що показали заміри:

- 30-секундний дамп `tzsp0` (943 пакети, 41 TCP-потік): однонаправлених
  потоків — 2 (по одному пакету), тобто обидва напрямки WAN-потоків долітають.
- «Дублікати» кадрів, які видно в грубому аналізі, — це ACK і наступний
  сегмент із тим самим seq (різні IP-довжини, послідовні IP ID), а не копії.
- **Справжня причина:** `Udp.RcvbufErrors = 563 865` на 127.4 млн датаграм
  (0.44 % за весь час, під сплесками — набагато більше). `tzsp2pcap` за
  замовчуванням просить 64 КБ сокетного буфера (`-s 65535`), а
  `net.core.rmem_max` був 208 КБ — на сплеску буфер переповнюється, ядро тихо
  викидає датаграми, і stream-рушій бачить «стрибки» послідовності
  (`invalid ack`, `packet out of window`), пишучи мільйони алертів.

**Виправлено:** `net.core.rmem_max = 32M` (`/etc/sysctl.d/99-tzsp.conf`),
drop-in `/etc/systemd/system/tzsp-receiver.service.d/buffer.conf` (містить
`-s 8388608`, але фактично працює `rmem_default`, див. поправку нижче), рестарт
`tzsp-receiver`. Контроль: 5 хв після зміни — приріст `RcvbufErrors` 0,
stream-алертів 1 (`excessive retransmissions`, легітимний), `kernel_drops` 0.
Додаткового захисту додає перевірка 8 у watchdog'у.

**Поправка (10.12, 23:45).** `tzsp2pcap -s 8388608` виявився марним: `ss -unapm`
показував `skmem rb212992`, тобто сокет лишався на `rmem_default`, попри
піднятий `rmem_max`. Робочий важіль — **`net.core.rmem_default = 8388608`**
(додано в той самий `/etc/sysctl.d/99-tzsp.conf`): після рестарту
`skmem rb8388608`, 5 хв — приріст втрат 0, `d0` у колонці drops. Перевірка
розміру буфера — тільки через `ss -unapm`, а не з віри в прапорець `-s`.

Інструмент для повтору замірів: `tools/flow_sym.py <pcap>` — рахує потоки,
односторонні потоки й збіги `(ip, seq)` без scapy/tshark (лише stdlib).
