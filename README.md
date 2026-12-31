# 🇷🇺 Amnezia VPN: российские сайты напрямую, остальное через VPN

[![Сборка](https://github.com/w1zardz/amnezia-vpn-russia-split-tunneling/actions/workflows/release.yml/badge.svg)](https://github.com/w1zardz/amnezia-vpn-russia-split-tunneling/actions/workflows/release.yml)
[![Релиз](https://img.shields.io/github/v/release/w1zardz/amnezia-vpn-russia-split-tunneling?label=релиз&color=blue)](https://github.com/w1zardz/amnezia-vpn-russia-split-tunneling/releases/latest)
[![Обновлено](https://img.shields.io/github/last-commit/w1zardz/amnezia-vpn-russia-split-tunneling?label=обновлено&color=brightgreen)](https://github.com/w1zardz/amnezia-vpn-russia-split-tunneling/releases/latest)
[![Звёзды](https://img.shields.io/github/stars/w1zardz/amnezia-vpn-russia-split-tunneling?style=flat)](https://github.com/w1zardz/amnezia-vpn-russia-split-tunneling/stargazers)
[![Лицензия MIT](https://img.shields.io/github/license/w1zardz/amnezia-vpn-russia-split-tunneling?label=лицензия)](LICENSE)

Готовые ежедневно обновляемые списки российских сервисов и сетей IPv4 + **единый нативный кроссплатформенный Rust-клиент (`amnezia-route-sync`)** для **раздельного туннелирования (split tunneling) в AmneziaVPN** и **AmneziaWG / WireGuard** на **Windows, macOS и Linux**.
Банки, СБП, Госуслуги, Ozon, Wildberries, Avito, Яндекс, VK, RuStore и Wi-Fi Calling (VoWiFi) работают напрямую через вашего провайдера; весь остальной интернет идёт через VPN.

- **72 сервиса · 1600+ доменов · ~1320 проверенных сетей IPv4** — ежедневная сборка с проверкой страны, владельца ASN и защитой от утечек зарубежных CDN и публичных DNS ([manifest.json](dist/manifest.json)).
- **Один нативный Rust-бинарник для Windows, macOS и Linux** — установка автообновления в один клик с проверкой `SHA-256`, сохранением ваших ручных правил и нулём внешних зависимостей (не нужны Python, PowerShell-скрипты или Xcode Command Line Tools).
- **Android, iPhone, iPad и роутеры** — компактный и быстрый IPv4-список (~1320 маршрутов), который стабильно поднимается на мобильных клиентах.
- **Подходит для своего сервера (Self-hosted) и Amnezia Premium**, включая AmneziaWG / AmneziaWG 2.0–3.x, Xray и OpenVPN.

> ⭐ **Помогло? Поставьте Star вверху страницы** — так проект найдёт больше пользователей.

<a id="быстрый-старт"></a>
<a id="установка-скрипта-с-автообновлением"></a>

## 📥 Скачать и настроить

| Устройство | Скачать | Что делать |
|---|---|---|
| **Windows 10/11** | [**install-windows.bat**](https://github.com/w1zardz/amnezia-vpn-russia-split-tunneling/releases/latest/download/install-windows.bat) | Запустите двойным кликом → подтвердите запрос администратора. [Пошагово](docs/guide.md#-windows--в-один-клик) |
| **macOS 14+** (Apple Silicon + Intel) | [**install-macos.zip**](https://github.com/w1zardz/amnezia-vpn-russia-split-tunneling/releases/latest/download/install-macos.zip) | Распакуйте → правой кнопкой по `install-macos.command` → «Открыть» (без Xcode CLT!). [Пошагово](docs/guide.md#-macos--в-один-клик) |
| **Linux** (`x86_64` / `aarch64`) | [**install-linux.sh**](https://github.com/w1zardz/amnezia-vpn-russia-split-tunneling/releases/latest/download/install-linux.sh) | `curl -fsSL https://github.com/w1zardz/amnezia-vpn-russia-split-tunneling/releases/latest/download/install-linux.sh \| sh` или [ручной импорт](#ручной-импорт-json) |
| **Android / iPhone / iPad** | [**amnezia-ru-direct-ip.json**](https://github.com/w1zardz/amnezia-vpn-russia-split-tunneling/releases/latest/download/amnezia-ru-direct-ip.json) | [Ручной импорт за 1 минуту — 4 шага ниже](#ручной-импорт-json) |

**Windows, macOS и Linux по умолчанию используют Lite** (59 из 72 сервисов в текущем снимке). Для перехода со старой версии повторите установку. Для полного каталога выполните `amnezia-route-sync install --full`, для переключения обратно — `amnezia-route-sync install --lite`. Свой источник `--source` имеет приоритет.

Установленный на компьютере клиент `amnezia-route-sync` проверяет список **раз в неделю (воскресенье, 12:00)**, сохраняет ваши ручные правила и **не разрывает активный туннель** — если AmneziaVPN открыта или подключена, применение откладывается до закрытия клиента.
[Установка через CLI и прямые бинарники](docs/guide.md#установка-скрипта-с-автообновлением) · [Удаление автообновления](docs/guide.md#отключение-автообновления) · [Ядерная WFP-защита приложений на Windows](docs/app-vpn-guard.md).

<details>
<summary>Подробности безопасности установщика (приложения без VPN и домашние SMB-шары)</summary>

- **Закрытие приложений перед обновлением:** перед реальным применением нового списка клиент штатно закрывает **Claude и ChatGPT/Codex** (чтобы исключить их выход без туннеля во время переподключения); если закрыть их не удалось, применение откладывается. После обновления эти приложения не запускаются автоматически; **Claude CLI** завершайте вручную. Подробнее: [приватность и ограничения](docs/ip-privacy.md) и [WFP-защита приложений](docs/app-vpn-guard.md).
- **Общие папки в домашней сети (SMB):** если ПК и Mac подключены к одному серверу Amnezia, SMB multichannel выбирает адаптер туннеля (Windows объявляет его как 100 Гбит/с), из-за чего копирование по локальной сети падает до ~1 МБ/с через VPN-сервер. Установщик отключает SMB multichannel (Windows: сервер и клиент SMB; macOS: `~/Library/Preferences/nsmb.conf` без `sudo`), а удаление (`amnezia-route-sync uninstall`) возвращает прежние настройки. Уже подключённые сетевые диски нужно переподключить.

</details>

**Постоянные ссылки** (всегда отдают свежую ежедневную сборку — удобно для скриптов, роутеров и ручного скачивания):

```text
https://github.com/w1zardz/amnezia-vpn-russia-split-tunneling/releases/latest/download/amnezia-ru-direct-ip.json
https://github.com/w1zardz/amnezia-vpn-russia-split-tunneling/releases/latest/download/amnezia-ru-direct.json
https://github.com/w1zardz/amnezia-vpn-russia-split-tunneling/releases/latest/download/amnezia-ru-direct-lite.json
```

> 💡 **Почему для ручного импорта лучше `amnezia-ru-direct-ip.json`:** клиент AmneziaVPN не резолвит домены при импорте JSON, а чистый список из ~1320 IPv4-подсетей работает стабильно на всех платформах (включая Android и iOS), не перегружая таблицу маршрутов мобильного туннеля. В доменном файле `amnezia-ru-direct.json` мы также заранее заполняем свежие IPv4-адреса в полях `ips`/`ip`.

## 🚀 Зачем это нужно

Раздельное туннелирование делит трафик на два потока — **российские сервисы идут напрямую**, а **весь остальной интернет остаётся в VPN**:

- 🏦 **Банки и СБП без блокировок** — Сбер, Т-Банк, ВТБ, Альфа и платёжные шлюзы видят ваш обычный IP, без лишних проверок и звонков из службы безопасности.
- 🏛️ **Госуслуги, ФНС, mos.ru и МЭШ открываются сразу** — государственные порталы, режущие зарубежные адреса, работают без отключения VPN.
- ⚡ **Максимальная скорость на локальном видео и загрузках** — Кинопоиск, VK Видео, RuTube и RuStore не делают лишний крюк через Европу.
- 💾 **Экономия трафика и ниже риск блокировки VPS** — тяжёлый российский трафик и обращения к локальным ресурсам не идут через ваш зарубежный сервер.
- 📞 **Работающий Wi-Fi Calling (VoWiFi)** — звонки по Wi-Fi у МТС, МегаФона, Билайна, T2 и Yota не отваливаются при включённом VPN.
- 🔕 **Включил VPN и забыл** — не нужно каждый раз выключать туннель ради перевода в банке или заказа на маркетплейсе.

<a id="ручной-импорт-json"></a>

## 📱 Android, iPhone, iPad и ручной импорт (1 минута)

1. Скачайте [**amnezia-ru-direct-ip.json**](https://github.com/w1zardz/amnezia-vpn-russia-split-tunneling/releases/latest/download/amnezia-ru-direct-ip.json) (на iPhone сохраните в «Файлы» через Safari → «Загрузить»).
2. В AmneziaVPN откройте **Настройки → Подключение → Раздельное туннелирование сайтов**.
3. Выберите режим **«Адреса из списка НЕ должны использовать VPN»**. Нажмите **⋮ → Импорт** и выберите **добавление к существующим** (чтобы сохранить ваши записи; замена списка удалит прежние правила).
4. Включите раздельное туннелирование сайтов и **переподключите VPN вручную**.

✅ **Проверка за 5 секунд:** откройте [yandex.ru/internet](https://yandex.ru/internet) — там должен отображаться ваш обычный IP, а на зарубежных сайтах — IP вашего VPN.

**Важно:** выбранные сайты видят IP вашего обычного подключения (это намеренный обход VPN). Список не создаёт российский IP за границей. Для работы раздельного туннелирования по IP нужен **свой сервер (Self-hosted) или Amnezia Premium** — подключение **Amnezia Free** эту функцию не поддерживает.
[Инструкция по платформам](docs/guide.md#-iphone-ipad-и-android) · [Документация Amnezia](https://docs.amnezia.org/ru/documentation/instructions/vpn-split-tunneling/).

<details>
<summary>Показать анимированную инструкцию по импорту</summary>

![Ручной импорт списка IPv4 в AmneziaVPN: скачать JSON, выбрать исключения, добавить записи и переподключить VPN](docs/media/split-tunneling-demo.gif)

Пошаговая памятка; названия пунктов могут отличаться между версиями клиента. [Видео MP4](docs/media/split-tunneling-demo.mp4).

</details>

### 👨‍👩‍👧 Раздать настройки семье и друзьям (Self-hosted)

**Для каждого устройства создайте отдельное гостевое подключение.** Если телефон и планшет используют один QR AmneziaWG, они могут мешать друг другу.

1. В AmneziaVPN на устройстве с правами управления сервером откройте **«Поделиться» → «Соединение»**.
2. Задайте имя, выберите сервер, протокол и формат **«Для приложения AmneziaVPN»**. Нажмите **«Поделиться»** один раз.
3. На втором устройстве отсканируйте QR внутри AmneziaVPN или импортируйте файл `.vpn`. Проверьте, открываются ли сайты.
4. Проверьте раздельное туннелирование на новом устройстве. Если списка исключений нет, [импортируйте его отдельно](docs/guide.md#-iphone-ipad-и-android).

- [На iPhone QR принят, но висит «Подключение…» или нет интернета](docs/iphone-amneziawg.md)
- [На ПК не появляется QR, зависает «Поделиться» или возникает ошибка 300](docs/share-troubleshooting.md)

## 📦 Что внутри

В каталоге **14 категорий** и **72 проверенных сервиса** (подробный состав с точными числами — в [описании последнего релиза](https://github.com/w1zardz/amnezia-vpn-russia-split-tunneling/releases/latest) и папке [data/services/](data/services/)):

| Категория | Что покрыто |
|---|---|
| 🏦 **Банки, платежи и финансы** | Сбербанк / SberPay, Т-Банк / T-Pay, ВТБ, Альфа-Банк, Газпромбанк, Совкомбанк, Ozon Банк, WB Банк, Мир (НСПК), СБП, 3-D Secure, ЮKassa, PayMaster, брокеры |
| 🏛️ **Госуслуги и госсервисы** | Госуслуги (ЕПГУ, ЕСИА, Госключ, НУЦ Минцифры), ФНС («Мой налог», ЕГРЮЛ), mos.ru, ЕМИАС, МЭШ (`dnevnik.mos.ru`), ГИБДД, ГАС «Правосудие» (`sudrf.ru`), суды (`arbitr.ru`), ФССП, Росреестр |
| 🛒 **Маркетплейсы и магазины** | Wildberries (+ антибот), Ozon (+ 3DS), Avito, Яндекс Маркет, DNS, М.Видео, Ситилинк, X5 (Пятёрочка, Перекрёсток), Магнит, ВкусВилл, ВсеИнструменты, ЦИАН, hh.ru |
| 💬 **VK, MAX, Mail.ru и RuStore** | ВКонтакте, VK Видео / Клипы / Музыка / Play / CDN, мессенджер MAX, Сферум, Почта и Облако Mail.ru, Одноклассники, RuStore (каталог, API, CDN) |
| 🔍 **Яндекс** | Поиск, ID, SmartCaptcha, Почта, Диск, Банк/Пэй, Алиса, Доски, Телемост, Такси/Go, Лавка, Еда, Кинопоиск, Яндекс Музыка, Авто.ру, Yandex Cloud |
| 🎬 **Кино, ТВ и медиа** | Кинопоиск, RuTube, Иви, Okko, Wink, Premier, KION, Start, Смотрим, федеральные ТВ-каналы, РБК, ТАСС, Дзен |
| 📱 **Связь и Wi-Fi Calling (VoWiFi)** | МТС, МегаФон, Билайн, T2 (Tele2), Yota — личные кабинеты, Mobile ID и ePDG-шлюзы Wi-Fi Calling, Ростелеком, Дом.ру, МГТС |
| 🚆 **Транспорт и доставка** | РЖД, Аэрофлот, S7, Победа, Aviasales, Туту.ру, 2ГИС, Почта России, СДЭК, Boxberry, Самокат |
| 🏥 **Медицина и 🎓 образование** | ЕМИАС, Инвитро, Гемотест, ПроДокторов, ЕАптека, Дневник.ру, МЭШ, Учи.ру, Stepik, вузы |
| 🎮 **Игры и игровые сервисы** | VK Play, Леста Игры (Мир Танков, Мир Кораблей, Tanks Blitz), российские серверы Minecraft / GTA RP (Grand Mobile, Hassle Online), витрины доната |
| ☁️ **Облака и anti-DDoS РФ** | Российские подсети DDoS-Guard, Qrator, StormWall, Servicepipe, Variti, Selectel, Timeweb, Beget, REG.RU |

## 🛡️ Чем отличается этот проект

| Преимущество | Как это работает |
|---|---|
| **Один нативный Rust-клиент (Windows / macOS / Linux)** | Единый быстрый бинарник без Python, PowerShell-скриптов и Xcode CLT: сам держит список свежим, проверяет `SHA-256` и **сохраняет ваши личные правила** |
| **Чистые проверенные RU-подсети** | Проверяем страну и владельца ASN, автотесты в CI гарантируют, что в список **не попадают `1.1.1.1`, `8.8.8.8`, Vercel, Telegram и зарубежные CDN** — зарубежные сервисы не ломаются |
| **Без мусора и зависаний клиента** | Отсекаем `.in-addr.arpa`/локальные зоны и держим компактный объём маршрутов (потолок сборки — до 1450 маршрутов), по умолчанию ставим Lite |
| **Точный DNS-снимок из РФ** | Резолв через Yandex DoT и EDNS Client Subnet с российскими подсетями, чтобы балансировщики отдавали именно российские IP, а не зарубежные |
| **Не только AmneziaVPN** | Готовые сборки для **AmneziaWG / WireGuard (`AllowedIPs`)**, **Happ**, **Xray / sing-box / AdGuard / роутеров** |
| **Открыто и проверяемо** | Лицензия MIT, исходный каталог [data/services/](data/services/), чистый Rust-код [src/](src/), контрольные суммы `SHA256SUMS` и кроссплатформенные автотесты в GitHub Actions |

## 🧰 Все файлы и нативные бинарники

| Файл из Releases | Назначение |
|---|---|
| [**amnezia-ru-direct-ip.json**](https://github.com/w1zardz/amnezia-vpn-russia-split-tunneling/releases/latest/download/amnezia-ru-direct-ip.json) | Только проверенные сети IPv4 (~1320) — лучший выбор для **Android, iPhone и iPad**, а также источник `--full` для macOS и Linux |
| [**amnezia-ru-direct.json**](https://github.com/w1zardz/amnezia-vpn-russia-split-tunneling/releases/latest/download/amnezia-ru-direct.json) | Полный список: домены с заполненными IPv4 + сети; источник Windows с `--full` |
| [**amnezia-ru-direct-lite.json**](https://github.com/w1zardz/amnezia-vpn-russia-split-tunneling/releases/latest/download/amnezia-ru-direct-lite.json) | Ключевые сервисы, стандартный список автообновления на всех трёх ОС |
| [**wg-allowed-ips.txt**](https://github.com/w1zardz/amnezia-vpn-russia-split-tunneling/releases/latest/download/wg-allowed-ips.txt) | Готовая строка `AllowedIPs` (весь IPv4 минус RU и LAN) для конфига WireGuard / AmneziaWG; [инструкция](docs/guide.md#-клиент-не-умеет-split-tunneling--правим-allowedips) |
| [**happ-ru-direct.json**](https://github.com/w1zardz/amnezia-vpn-russia-split-tunneling/releases/latest/download/happ-ru-direct.json) | Фрагмент routing-профиля Happ; [как использовать](docs/guide.md#-happ-xray-роутеры) |
| [**ru-direct-domains.txt**](https://github.com/w1zardz/amnezia-vpn-russia-split-tunneling/releases/latest/download/ru-direct-domains.txt) | Домены построчно: Xray, sing-box, AdGuard Home, dnsmasq |
| [**ru-direct-ipv4.txt**](https://github.com/w1zardz/amnezia-vpn-russia-split-tunneling/releases/latest/download/ru-direct-ipv4.txt) | Сети IPv4 в CIDR построчно: роутеры, OpenWrt, Keenetic, ipset |
| [**amnezia-route-sync-windows-x86_64.exe**](https://github.com/w1zardz/amnezia-vpn-russia-split-tunneling/releases/latest/download/amnezia-route-sync-windows-x86_64.exe) | Нативный клиент и WFP-защитник для Windows 10/11 (`x86_64`) |
| [**amnezia-route-sync-macos-universal**](https://github.com/w1zardz/amnezia-vpn-russia-split-tunneling/releases/latest/download/amnezia-route-sync-macos-universal) | Универсальный нативный клиент для macOS 14+ (`arm64` + `x86_64`) |
| [**amnezia-route-sync-linux-x86_64**](https://github.com/w1zardz/amnezia-vpn-russia-split-tunneling/releases/latest/download/amnezia-route-sync-linux-x86_64) | Статический `musl`-бинарник для Linux (`x86_64`, также есть `aarch64`) |

Полные счётчики и контрольные суммы SHA-256 — в [dist/manifest.json](dist/manifest.json) и `SHA256SUMS` релиза.

<a id="совместимость"></a>

## ❓ Частые вопросы

### Нужна ли подписка Amnezia Premium?

Для своего сервера (Self-hosted) — нет. Подключение Amnezia Premium поддерживается. Подключение **Amnezia Free** не поддерживает раздельное туннелирование по IP (клиент и JSON это ограничение не снимают).

### Это работает с AmneziaWG (включая 2.0 / 3.x)?

С протоколом AmneziaWG внутри клиента AmneziaVPN — да. Отдельное приложение AmneziaWG автообновлятор не настраивает, но для его конфига в релизе есть готовая строка [`wg-allowed-ips.txt`](https://github.com/w1zardz/amnezia-vpn-russia-split-tunneling/releases/latest/download/wg-allowed-ips.txt).

### AmneziaVPN на Windows долго подключается или зависает на «Подключение…»?

Попробуйте отключить раздельное туннелирование приложений и оставить исключения по IP-адресам. [Как проверить и сохранить список сайтов](docs/windows-app-split.md).

### Если сайт всё ещё открывается через VPN?

Проверьте: (1) выбран ли режим «Адреса из списка **НЕ** должны использовать VPN», (2) включён ли тумблер раздельного туннелирования, (3) переподключили ли VPN после импорта. Если сайт всё равно идёт в туннель — откройте [Issue](https://github.com/w1zardz/amnezia-vpn-russia-split-tunneling/issues/new) с доменом, ОС и версией клиента. [Подробная диагностика](docs/guide.md#почему-не-работает-раздельное-туннелирование-в-amnezia).

### Что с IPv6 и защитой IP?

AmneziaVPN поддерживает раздельное туннелирование только по IPv4. [Что делать при IPv6](docs/guide.md#у-меня-есть-ipv6--российские-сайты-тормозят-или-не-грузится-оплата-что-делать) · [KillSwitch на Windows](docs/windows-killswitch.md) · [Защита IP](docs/ip-privacy.md) · [WFP-защита приложений](docs/app-vpn-guard.md).

## 🤝 Помочь проекту

- **Поставьте ⭐ Star**, если список пригодился — это главная поддержка проекта.
- **Нет нужного российского сайта или что-то не открывается?** [Создайте Issue](https://github.com/w1zardz/amnezia-vpn-russia-split-tunneling/issues/new): укажите ОС, версию AmneziaVPN, режим и домен. **Не прикладывайте VPN-ключи, конфиги или личные IP.**
- **Хотите добавить сервис или собрать из исходников?** Сборка всего проекта одной командой `cargo build --release`; [формат каталога и CLI-команды](docs/guide.md#свои-домены-и-сети). Вопросы и идеи — в [Discussions](https://github.com/w1zardz/amnezia-vpn-russia-split-tunneling/discussions).

[Объявление и памятка](https://github.com/w1zardz/amnezia-vpn-russia-split-tunneling/discussions/4) · [Подробная инструкция и FAQ](docs/guide.md) · [Источники данных](NOTICE.md) · [Сообщить об уязвимости](SECURITY.md) · [Лицензия MIT](LICENSE).

---

Проект независимый и не связан с командой Amnezia. Результат зависит от версии клиента, сети и текущих адресов сервиса.

<a id="отключение-автообновления"></a>
<a id="windows--полностью-автоматически"></a>
<a id="macos--полностью-автоматически"></a>
<a id="-macos--в-один-клик"></a>

**Ссылки на разделы:** [Windows](docs/guide.md#windows--полностью-автоматически) · [macOS](docs/guide.md#macos--полностью-автоматически) · [Linux](docs/guide.md#-linux) · [Удаление](docs/guide.md#отключение-автообновления).

<sub>Теги поиска: Amnezia VPN раздельное туннелирование, split tunneling Amnezia, список российских сайтов для VPN, исключения VPN Россия, AmneziaWG 2.0 / 3.0 AllowedIPs, Сбербанк и Госуслуги через VPN, Wi-Fi Calling VoWiFi через VPN, Happ / Xray / OpenWrt / Keenetic RU direct, Rust VPN split tunneling.</sub>
