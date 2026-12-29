# KillSwitch на Windows: запуск и обновление маршрутов

Отдельная постоянная защита для каталогов Claude и ChatGPT/Codex —
[защита приложений через WFP (`amnezia-route-sync guard`)](app-vpn-guard.md). Её границы описаны отдельно.

Включённый KillSwitch самой AmneziaVPN нельзя считать постоянным запретом доступа без VPN.
[Документация Amnezia](https://docs.amnezia.org/documentation/instructions/killswitch/)
описывает защиту при неожиданном обрыве уже установленного подключения. Штатное
отключение VPN разрешает обычный интернет.

Это касается и автообновлятора: он отправляет демону ту же штатную команду `{"type":"deactivate"}`
по `\\.\pipe\amneziavpn`, которой пользуется GUI, чтобы чисто удалить старые маршруты, а затем
поднимает VPN снова. Между отключением и восстановлением туннеля незащищённые приложения могут
выйти в сеть напрямую.

## Ограничения клиента AmneziaVPN

В исходниках, использованных при исследовании AmneziaVPN 5.x:

- [WireguardUtilsWindows](https://github.com/amnezia-vpn/amnezia-client/blob/7d4f3e0f5/client/platforms/windows/daemon/wireguardutilswindows.cpp)
  включает фильтры после создания интерфейса и отключает KillSwitch перед удалением
  туннеля. Поэтому включённая настройка не подтверждает наличие фильтров во время
  всего запуска.
- [WindowsFirewall](https://github.com/amnezia-vpn/amnezia-client/blob/7d4f3e0f5/client/platforms/windows/daemon/windowsfirewall.cpp)
  использует динамический сеанс WFP (`FWPM_SESSION_FLAG_DYNAMIC`): его фильтры удаляются при завершении службы.

## Защита в `amnezia-route-sync`

Если список изменился, а GUI или туннель работают, `amnezia-route-sync`
завершает запуск с сообщением «Обновление отложено» **до остановки приложения,
отключения VPN и записи маршрутов**, независимо от значения KillSwitch (включая
выключенную настройку). Последний успешный `status.json` сохраняется, а проверенный
новый снимок записывается в `deferred-update.json` и `deferred-import.json`.

Неизменившийся список подтверждается без перезапуска. Когда GUI и туннель остановлены
(либо до автозапуска AmneziaVPN через `amnezia-route-sync apply-deferred` / `startup run`),
клиент записывает новый список в реестр до старта VPN.

Для подготовленного разового обслуживания предусмотрен флаг `--allow-vpn-reconnect`:

```powershell
amnezia-route-sync install --allow-vpn-reconnect
# или разовое обновление без переустановки задачи:
amnezia-route-sync sync --allow-vpn-reconnect
```

Установщик использует это разрешение только для текущего запуска и **никогда не
сохраняет** `--allow-vpn-reconnect` в расписании фоновой задачи Планировщика.

Если при разовом переподключении нужно оставить открытым окно ChatGPT/Codex Desktop
(например, при уже включённом `amnezia-route-sync guard`), добавьте `--keep-clients-open`
(или алиас `--keep-codex-open`):

```powershell
amnezia-route-sync sync --allow-vpn-reconnect --keep-clients-open
```

Без `--allow-vpn-reconnect` флаг `--keep-clients-open` отклоняется. Проверки Claude CLI,
неизвестных путей установки и ранее отслеженных дочерних процессов остаются активными.
