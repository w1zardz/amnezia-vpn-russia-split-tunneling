---
description: "Единые правила публичного репозитория w1zardz/amnezia-vpn-russia-split-tunneling для всех ИИ-агентов: единый кроссплатформенный Rust-бинарник amnezia-route-sync (Windows, macOS, Linux), приватность (privacy-scan), потолок <= 1450 маршрутов, побайтовая сверка dist (verify-dist) и инварианты SMB/WFP/AmneziaWG."
---

# `AGENTS.md` — единые правила `amnezia-split-route-sync` (декабрь 2026)

> Единый источник правил проекта и сборки для всех ИИ-агентов (Codex, Antigravity и др.). При навигации по коду сначала используй MCP `codegraph_explore` / CLI `codegraph explore`. Для AmneziaWG выпускай [отдельный гостевой профиль на каждое устройство](docs/iphone-amneziawg.md). Делегированные воркеры работают только в указанных путях и не выполняют `git commit` / `git push`.

## 1. Публичный статус репозитория и приватность (КРИТИЧНО)

- Это **публичный** open-source репозиторий (`w1zardz/amnezia-vpn-russia-split-tunneling`).
- ⛔ **Никогда не добавлять в файлы репозитория и сообщения коммитов:** приватные IP серверов, внутренние домены, ключи, токены, UUID (`8-4-4-4-12`), URI подписок VPN-протоколов (`vless`, `vmess`, `trojan` и др.), абсолютные домашние пути пользователей в ОС, дампы/логи и локальный `config/protected-ips.json`.
- Любая правка обязана проходить `amnezia-route-sync privacy-scan` (запускается первым шагом в `.github/workflows/validate.yml`). В исходниках Rust GUID задавать структурными литералами `GUID { data1, data2, data3, data4 }`, а не строковыми UUID.

## 2. Архитектура и инварианты единого Rust-крейта (`amnezia-route-sync` v3)

Весь проект реализован как **один нативный кроссплатформенный Rust-бинарник `amnezia-route-sync`** (Edition 2024, pure-Rust TLS `rustls` + `webpki-roots`, без Python/PowerShell/C++/Swift-зоопарка):

- **Сборщики, резолвер, анализатор и сборка (`src/`):**
  - `data/services/*.json` — курируемый каталог российских сервисов; `config/asn-expand.json` и `config/external-sources.json` — правила расширения подсетей и внешних списков.
  - `src/catalog.rs`, `src/ipv4.rs`, `src/dns.rs` (RFC 1035 UDP/53 + Yandex DoT/853 + DoH/443 с российскими ECS-подсетями), `src/resolve.rs`, `src/refresh.rs` (Team Cymru bulk WHOIS + RIPEstat + ленты конкурентов), `src/external.rs`, `src/build.rs`, `src/audit.rs` (`privacy-scan`, `analyze-log`), `src/bootstrap.rs` (`render-bootstrap`).
  - Команда `amnezia-route-sync build` формирует все 9 артефактов в `dist/` (`amnezia-ru-direct.json`, `amnezia-ru-direct-ip.json`, `amnezia-ru-direct-lite.json`, `ru-direct-domains.txt`, `ru-direct-ipv4.txt`, `happ-ru-direct.json`, `wg-allowed-ips.txt`, `manifest.json`, `RELEASE_NOTES.md`).
  - Жёсткий потолок основной сборки — **до 1450 публичных маршрутов**. Закоммиченные файлы в `dist/` хранятся строго с `LF` (`.gitattributes`) и обязаны побайтово совпадать с `amnezia-route-sync verify-dist`.
- **Клиентская синхронизация, установщик и защита (`src/qt.rs`, `src/sync.rs`, `src/platform/`):**
  - `src/qt.rs` — бинарный кодек `QDataStream::Qt_4_0` для `QVariantMap<QString, QStringList>`, обёртка UTF-16LE `@Variant(...)` для реестра Windows (`REG_BINARY`) и INI-кодек `iniEscapedString` + хирургический патчер `[Conf]` для Linux (`AmneziaVPN.conf`).
  - **Windows (`src/platform/windows/`):** прямая работа с реестром `HKCU\Software\AmneziaVPN.ORG\AmneziaVPN\Conf`, Named Mutex `Global\Amnezia-Split-Route-Sync-<SID>`, Named Pipe `\\.\pipe\amneziavpn`, SCM, UIPI-безопасный запуск через `LeastPrivilege`, ядерный WFP-защитник приложений (`guard install|watch|status|probe|uninstall`, `Fwpm*` API), быстрый автозапуск без гонки адаптеров (`startup install|run|uninstall`), проба YouTube RTMPS (`probe youtube` с `IP_UNICAST_IF`) и управление SMB multichannel (`smb status|disable|restore`).
  - **macOS (`src/platform/macos.rs`):** прямой FFI к `CoreFoundation.framework` (`CFPreferencesSetAppValue` / `CFPreferencesSynchronize`, **0 зависимостей от Xcode Command Line Tools и `swiftc`**), инспекция процессов через `libproc` / `sysctl(KERN_PROCARGS2)`, пользовательский `LaunchAgent` и патчер `~/Library/Preferences/nsmb.conf`.
  - **Linux (`src/platform/linux.rs`):** обновление `~/.config/AmneziaVPN.ORG/AmneziaVPN.conf`, проверка `/proc`, Unix-сокет демона `/var/run/amneziavpn/daemon.socket` и пользовательский таймер `systemd --user` (`amnezia-route-sync.service` + `.timer`).
- **Безопасность применения у пользователя:**
  - При открытом окне или активном туннеле AmneziaVPN автообновление откладывается в `deferred-update.json` без разрыва VPN независимо от KillSwitch; ручные записи пользователя вне `managed-*` сохраняются; незавершённые транзакции откатываются/докатываются по журналу.
  - Релизные однофайловые установщики (`install-windows.bat`, `uninstall-windows.bat`, `install-macos.zip`, `install-linux.sh`, `uninstall-linux.sh`) генерируются в CI командой `amnezia-route-sync render-bootstrap` со встроенной проверкой `SHA-256`.

## 3. Обязательные проверки перед коммитом

```bash
cargo fmt --all -- --check
cargo clippy --all-targets -- -D warnings
cargo test --all-targets
cargo run --release -- privacy-scan
cargo run --release -- catalog
cargo run --release -- verify-dist
```

Если менялись `data/`, `config/` или `src/build.rs` — пересобрать `dist/` (`cargo run --release -- build`) и убедиться, что `verify-dist` проходит без расхождений.

## 4. Git и публикация

- Ежедневный workflow `.github/workflows/release.yml` обновляет `data/` и `dist/` напрямую в `origin/master` (переиспользуя закэшированные бинарники из последнего релиза, если исходники Rust не менялись) — перед началом работы на чистом дереве выполнять `git fetch origin && git merge --ff-only origin/master`.
- Работать в ветке `master` (без лишних веток и PR, если не запрошено явно).
- После прохождения проверок сразу выполнять `git commit` и `git push origin master` без вопросов и только по явным своим путям (`git add -- <пути> && git commit -m "Суть изменения" -- <пути> && git push origin master`), автор `w1zardz <28670589+w1zardz@users.noreply.github.com>`, на русском, 0% AI-атрибуции.

---

## 5. Известные технические решения (не откатывать)

### 🐢 ИНЦИДЕНТ 2026-11-09: общая папка ПК копировалась через VPN (~1 МБ/с)

Симптом: Finder копировал 35 ГБ с SMB-шары ПК (`\\192.168.1.133\Videos`) «около 5 часов», хотя раньше всё летало. ПК по кабелю 1 Гбит/с, Mac на Wi-Fi 648 Мбит/с, маршрут ПК → Mac через Ethernet, диск ПК 3–9 ГБ/с.

Как ловили:
- голый TCP ПК → Mac (`TcpClient` → `nc`): **24,9 МБ/с** — сеть цела;
- SMB-чтение той же шары: **0,5–1 МБ/с** — тормозит именно SMB;
- `smbutil multichannel -m` показал активный канал `utun6 → 10.8.1.1` (адрес ПК внутри туннеля Amnezia), а не `en0 → 192.168.1.133`.

Корень: ПК и Mac подключены к одному серверу Amnezia и видят друг друга в подсети туннеля. Windows объявляет адаптер AmneziaVPN (WireGuard) как **100 Гбит/с**, SMB multichannel на Mac выбирает самый быстрый интерфейс → трафик локальной сети уходит на VPN-сервер и обратно.

Фикс (сохранён в `amnezia-route-sync install` / `uninstall` / `smb`, не откатывать):
- macOS (`src/platform/common.rs` + `src/platform/macos.rs`): `mc_on=no` в `~/Library/Preferences/nsmb.conf` (без `sudo`), строки с маркером `# amnezia-route-sync: SMB multichannel off`; заданный пользователем `mc_on` не трогаем; `uninstall` снимает только свои строки.
- Windows (`src/platform/windows/mod.rs`): отключение SMB multichannel на сервере и клиенте с сохранением прежних значений в `smb-multichannel.json` и возвратом при `uninstall`.
- Отвязка `ms_server` от адаптера туннеля НЕ годится: Amnezia пересоздаёт адаптер при каждом подключении, привязка возвращается.
- После изменения сетевые диски нужно подключить заново: настройка действует на новые сессии.

### 🔑 Памятка для ИИ-агентов: «Поделиться» (QR), `ErrorCode: 300` и зависание SSH в AmneziaVPN

Полная публичная инструкция — [docs/share-troubleshooting.md](docs/share-troubleshooting.md). Ключевые инварианты при диагностике у пользователя:

- **Различай этапы.** Ошибка 300 означает отказ SSH. Загрузка «Поделиться» может затянуться при работающем VPN. Дождись ответа, проверь «Пользователи» перед повтором. По индикатору загрузки нельзя установить причину задержки.
- **[iPhone и AmneziaWG](docs/iphone-amneziawg.md).** Каждому устройству нужен свой гостевой профиль. После импорта проверь подключение на самом устройстве. Сверяй `I1` с актуальным экспортом, проверяй рукопожатие, DNS и маршруты. Если вместе изменились ключи, адрес и параметры, не приписывай результат одному `I1`.
- **Безопасная смена пароля в AmneziaVPN 5.x без взлома `AmneziaVPN-Keychain`:** не удалять старый профиль до живой проверки SSH; добавить сервер через **`+` → новые креды → «Пропустить настройку» (*Skip setup*) → Данные → «Проверить сервер на наличие ранее установленных сервисов Amnezia»**; удалять старый дубликат строго через **«Удалить сервер из приложения»** (никогда не «Очистить сервер от Amnezia»).
- **KillSwitch и чистка:** не убивать `AmneziaVPN.exe` без предупреждения при `killSwitchEnabled = true`; при любых ручных операциях в `amnezia-awg2` бэкапить `awg0.conf`/`clientsTable`, добавлять пира через `awg set` без рестарта контейнера и сразу удалять неиспользуемые тестовые пиры и локальные файлы.
- **Публичность:** в этот репозиторий не записывать личные IP, пароли, ключи, тикеты хостеров и названия устройств; проверять `cargo run --release -- privacy-scan`.
