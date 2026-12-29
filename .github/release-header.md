**Российские сайты без VPN — готовый список и нативный Rust-клиент для Amnezia VPN.** Собирается
автоматически каждый день. С этим списком Госуслуги, банки, СБП, Ozon, Wildberries,
Avito, Яндекс, VK, RuStore и другие российские сервисы открываются напрямую, а YouTube,
Instagram и весь остальной интернет — через VPN. Выключать VPN больше не нужно.

📅 **Сборка от {{DATE}}**

### ⚡ Windows, macOS и Linux — установка автообновления в один клик

Подключение в AmneziaVPN должно быть уже настроено. **Если у вас свой сервер
(Self-hosted), подписка Amnezia Premium не нужна.** Нативный клиент `amnezia-route-sync`
не требует установки Python, Xcode Command Line Tools или компиляторов.

| Система | Установщик / бинарник из Assets | Запуск |
|---|---|---|
| 🪟 Windows 10/11 | **install-windows.bat** (`amnezia-route-sync-windows-x86_64.exe`) | Двойной щелчок → «Да» в запросе прав администратора |
| 🍏 macOS 14+ (Apple Silicon + Intel) | **install-macos.zip** (`amnezia-route-sync-macos-universal`) | Распаковать → правой кнопкой по `install-macos.command` → «Открыть» |
| 🐧 Linux (`x86_64` / `aarch64`) | **install-linux.sh** (`amnezia-route-sync-linux-*`) | `curl -fsSL https://github.com/w1zardz/amnezia-vpn-russia-split-tunneling/releases/latest/download/install-linux.sh \| sh` |

Каждый bootstrap-установщик проверяет `SHA-256` скачанного нативного бинарника,
применяет проверенный список в AmneziaVPN и настраивает фоновую проверку раз в
неделю: воскресенье, 12:00 по местному времени (`Scheduled Task` / `LaunchAgent` / `systemd --user`).
**Ваши ручные домены и сети сохраняются.** Если GUI или туннель работают, применение
изменений откладывается без отключения VPN. Сам обновлятор не обеспечивает
постоянную блокировку сети: [защита IP](https://github.com/w1zardz/amnezia-vpn-russia-split-tunneling/blob/master/docs/ip-privacy.md).

Перед реальным применением клиент штатно закрывает Claude и ChatGPT/Codex. Если
приложения не завершились, обновление откладывается. При проверке неизменённого
списка или отсрочке приложения остаются открытыми; после обновления не запускаются.

Отключить автообновление:
- **Windows:** **uninstall-windows.bat** из Assets → двойной щелчок → «Да» (или `amnezia-route-sync uninstall` от администратора).
- **macOS / Linux:** `amnezia-route-sync uninstall` (или `uninstall-macos.sh` / `uninstall-linux.sh` из Assets).

[Подробная установка и команды CLI](https://github.com/w1zardz/amnezia-vpn-russia-split-tunneling#установка-скрипта-с-автообновлением) · [Совместимость](https://github.com/w1zardz/amnezia-vpn-russia-split-tunneling#совместимость).

<details>
<summary>📱 Android, iPhone, iPad и ручной импорт JSON</summary>

| Вариант | Файл из Assets |
|---|---|
| Android · iPhone · iPad · Linux | **amnezia-ru-direct-ip.json** |
| Только ключевые сервисы | **amnezia-ru-direct-lite.json** |

1. Скачайте выбранный файл из раздела **Assets** внизу страницы.
2. Откройте **AmneziaVPN** → **Настройки** → **Раздельное туннелирование сайтов**.
3. Выберите **«Адреса из списка не должны открываться через VPN»**.
4. Нажмите **⋮** → **«Добавить импортированные сайты к существующим»** → выберите файл.
5. Включите раздельное туннелирование и переподключите VPN.

Пункт «Заменить список с сайтами» удаляет прежние записи. Для сохранения своих
доменов и сетей используйте добавление. При ручном импорте автоматического
обновления нет.

✅ **Проверка:** откройте [yandex.ru/internet](https://yandex.ru/internet) — там должен
быть ваш обычный IP, а не адрес VPN-сервера.

</details>

<details>
<summary>🧰 Файлы для роутеров, Xray, Happ, WireGuard и контрольные суммы</summary>

| Файл | Для чего |
|---|---|
| `ru-direct-domains.txt` | домены построчно (AdGuard, Xray, свои скрипты) |
| `ru-direct-ipv4.txt` | сети IPv4 построчно |
| `wg-allowed-ips.txt` | готовая строка `AllowedIPs` для WireGuard/AmneziaWG |
| `happ-ru-direct.json` | правила `DirectSites` / `DirectIp` для Happ |
| `manifest.json` | счётчики и контрольные суммы JSON/TXT-списков |
| `SHA256SUMS` | контрольные суммы SHA-256 нативных бинарников |

</details>

---
