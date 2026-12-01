# Whitelist RU — Windows-вариант

Нативный инструмент для Windows: та же проверка доменов и IP через белый список
мобильного оператора, но без Docker, macvlan, WSL и Linux-VM.

## Принцип

Linux-версия изолирует проверку через macvlan-контейнер. Здесь вместо этого:

1. PowerShell находит USB-сетевой интерфейс модема/тетеринга, его IPv4 и шлюз.
2. DNS запрашивается **напрямую у шлюза модиема** UDP-сокетом (без `dig` и системного DNS).
3. Все TCP/UDP-сокеты привязываются к IPv4-адресу этого интерфейса (`--interface-ip`).
4. TLS делает `curl_cffi` с отпечатком Chrome; при отсутствии пакета — стандартный `ssl`.
5. HTTP:80 проверяется на портал оператора, второй проход повторяет неоднозначные отказы.

Статусы, TSV, `allow-*.txt` и формат `release/` полностью совпадают с Linux-версией.

> Привязка к исходному IP в Windows обычно заставляет стек отправлять пакет через
> интерфейс, которому принадлежит адрес. Если маршрут отсутствует, соединение
> завершится ошибкой — это даёт ложные `blocked_*`, но **не** ложные `allow`.
> Для полной детерминированности используйте `-PinRoutes` (нужны права.admin).

## Требования

- Windows 8.1+/Server 2012R2+ с PowerShell 5.1 (скрипты рассчитаны на 5.1).
- Python 3.10+ (`py -3` в `PATH` или `-Python C:\Python313\python.exe`).
  Если `python` в `PATH` — это заглушка Microsoft Store, используйте `-Python py`.
- Желательно `py -3 -m pip install -r windows-tools/requirements.txt` (`curl-cffi==0.17.0`, тот же отпечаток, что в `Dockerfile`).
- USB-модем или USB-тетеринг. Wi-Fi не поддерживается (та же причина, что и в Linux-версии).
- `-PinRoutes` и `net-guard.ps1 fix/revert` требуют запуска от администратора.

## Быстрый старт

```powershell
cd windows-tools

.\probe.ps1 -Command doctor -Python py                  # окружение, интерфейс, шлюз
.\probe.ps1 -Command check -DryRun -Python py            # только разбор входных данных
.\probe.ps1 -Command check -Python py                    # ../src/domains -> ../checks/<штамп>_unknown/
.\probe.ps1 -Command check -Python py -Paths ..\src\domains
.\probe.ps1 -Command check -Python py -InterfaceIndex 15 -Gateway 192.168.8.1 -SourceIP 192.168.8.100
.\probe.ps1 -Command check -Python py -PinRoutes -Paths ..\src\domains   # временные /32-маршруты (admin)

.\whitelist-merge.ps1                    # ../checks -> ../release
.\net-guard.ps1 status
.\net-guard.ps1 fix                      # убрать модем из маршрутов хоста (admin)
.\net-guard.ps1 revert
```

## Параметры `probe.ps1`

Основные:

| Параметр | По умолчанию | Смысл |
| --- | --- | --- |
| `-InterfaceIndex`, `-InterfaceAlias` | авто | интерфейс modem-а по `Get-NetAdapter` |
| `-Gateway` | авто |маршрут/arp/DHCP-эвристика `.1`, `.129`, `.254` |
| `-SourceIP` | авто | IPv4 интерфейса, к которому привязываются сокеты |
| `-Kind auto\|domains\|ips` | `auto` | тип входных строк |
| `-Sni`, `-PortalHost` | `gosuslugi.ru`, `access.rt.ru` | Same как в Linux-версии |
| `-Timeout`, `-DnsTimeout`, `-Delay` | `8`, `3`, `0.3` | секунды |
| `-Retries` | `2` | медленные повторы TLS во втором проходе |
| `-MaxIps`, `-MaxCidr` | `0`, `1024` | лимиты адресов |
| `-FirstIp`, `-NoHttp80`, `-NoSecondPass` | — | те же флаги, что и в Linux-версии |
| `-Out FILE`, `-Outdir DIR` | каталог со штампом | куда писать TSV |
| `-AllowOut`, `-DenyOut`, `-DomainsOut`, `-IpsOut` | — | явные файлы; отключают авто-каталог |
| `-Operator NAME` | `WLP_OPERATOR` / `unknown` | имя в имени каталога |
| `-Control NAME`, `-NoControl` | `gosuslugi.ru` | контрольный домен из белого списка, см. ниже |
| `-PinRoutes` | выкл. | временные host-маршруты на найденные IP (admin) |
| `-AllowWireless` | выкл. | разрешить проверку через Wi-Fi (вместо USB-модема) |
| `-Python PATH` | `python` | интерпретатор |

> **PowerShell 5.1:** параметры positional неоднозначны, поэтому команда и пути
> задаются только именованно: `-Command check -Paths ...`.

### Контрольный домен

Перед прогоном `probe.py` открывает контрольный домен (`-Control`, по умолчанию
`gosuslugi.ru`) через интерфейс модема — так же, как обычную цель. Если он
не открылся за три попытки, прогон не запускается и `result.tsv` не создаётся.

Зачем: если канал не пропускает трафик, каждая цель получает `blocked_*`,
и прогон выглядит правдоподобно, хотя врёт. DNS при этом часто работает —
на него отвечает сам модем или телефон. Так бывает, когда у интерфейса
модема нет маршрута (например, после `net-guard.ps1 fix` без `-PinRoutes`)
или когда телефон раздаёт интернет, но отбрасывает ответы (так было с МТС
в режиме белого списка: входящие пакеты приходили с TTL=1, и телефон
не мог переслать их на ПК).

`doctor` делает ту же проверку и пишет строку `контроль:`. Если домен
не входит в белый список вашего оператора, задайте другой `-Control NAME`
или отключите проверку `-NoControl`.

Enter `-` в качестве пути — вход из stdin. Каталог читается рекурсивно, имя файла
попадает в колонку `source`.

## Проверка через Wi-Fi, хост — через провод

Нативный вариант не привязан к USB-модему: проверку можно пустить через Wi-Fi,
а браузер и фоновый трафик оставить на проводном Ethernet.

```powershell
# 1) убрать Wi-Fi из маршрутов хоста, чтобы хост ходил через кабель (admin)
.\net-guard.ps1 fix -InterfaceIndex 13

# 2) проверять через Wi-Fi, DNS — у его шлюза
.\probe.ps1 -Command check -Python py -AllowWireless `
    -InterfaceIndex 13 -Gateway 192.168.43.1 -Paths ..\src\domains
```

Важное условие: **Wi-Fi должен быть сетью самого оператора** (точка доступа
телефона / 4G-роутер / CPE), а не домашним роутером за тем же проводом. Иначе
DNS-шлюз Wi-Fi вернёт другие ответы и прогон не будет отражать белый список
оператора. Если шлюз Wi-Fi не является DNS оператора, укажите его явным
`-Gateway`, чтобы запросы шли на адрес операторского резолвера, доступный
через Wi-Fi.

Проверить разделение можно так:

```powershell
.\probe.ps1 -Command doctor -Python py -InterfaceIndex 13 -AllowWireless
.\net-guard.ps1 status
```

В `status` у Wi-Fi должна быть метрика выше, чем у Ethernet, и статус `[Up]`.

## Отличия от Linux-версии

- Нет `operator` (определение MCC/MNC через HiLink/ModemManager/ADB) — только
  `doctor`. Имя оператора можно задать `-Operator` или `WLP_OPERATOR`.
- Нет Docker-образа и macvlan-сети: не нужно nil и не нужно несколько MAC-адресов на модеме.
- DNS — собственный минимальный UDP-клиент, повторы и классификация `rcode`
  сохранены; `dig` не требуется.
- `net-guard.ps1` меняет **активные** настройки (ActiveStore), а не постоянные
  параметры адаптера. После переподключения маршрут может вернуться; для
  постоянного эффекта отключите «Использовать шлюз по умолчанию» в TCP/IPv4 →
  Дополнительно.
- `-PinRoutes` добавляет по маршруту на каждый IP (domain-цели резолвятся через
  `Resolve-DnsName -Server <gw>`). При ~2000 целях это медленно и требует admin;
  маршруты удаляются в `finally`.

## Файлы

- `probe.py` — ядро: DNS, TLS, HTTP, статусы, TSV.
- `probe.ps1` — discovery интерфейса, входные данные, запуск ядра, выходные файлы.
- `net-guard.ps1` — `status` / `fix` / `revert` для маршрутов хоста.
- `whitelist-merge.ps1` — пересечение прогонов в `release/`.

> Папка `windows-tools/` сейчас добавлена в `.gitignore`. Если нужен контроль
> версий — убедитесь, что она не игнорируется (`git status --short --untracked-files=all`)
> или добавьте файлы вручную: `git add -f windows-tools`.

Лицензия MIT, как и весь проект.
