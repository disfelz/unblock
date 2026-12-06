# UNBLOCK

UNBLOCK помогает проверить роутер по SSH и настроить выборочную IPv4-маршрутизацию через sing-box. Доступны графический мастер для Windows и CLI для Windows, Linux и macOS.

[![Latest Release](https://img.shields.io/github/v/release/disfelz/unblock?include_prereleases&label=Latest%20Release)](https://github.com/disfelz/unblock/releases)
[![CI Build](https://github.com/disfelz/unblock/actions/workflows/build.yml/badge.svg?branch=main)](https://github.com/disfelz/unblock/actions/workflows/build.yml)
[![Go Version](https://img.shields.io/github/go-mod/go-version/disfelz/unblock?label=Go%20Version)](https://github.com/disfelz/unblock/blob/main/go.mod)
[![License MIT](https://img.shields.io/github/license/disfelz/unblock?label=License)](https://github.com/disfelz/unblock/blob/main/LICENSE)

[Скачать v0.1.0-beta.4](https://github.com/disfelz/unblock/releases/tag/v0.1.0-beta.4) · [Совместимость](https://github.com/disfelz/unblock#совместимость) · [Быстрый старт](https://github.com/disfelz/unblock#быстрый-старт) · [Откат](https://github.com/disfelz/unblock#восстановление-по-ssh) · [Отчёт о роутере](https://github.com/disfelz/unblock/issues/new?template=router-report.yml) · [Сборка](https://github.com/disfelz/unblock#сборка-из-исходников)

## Зачем и как это работает

- Диагностика по SSH читает паспорт и оценивает возможности прошивки до изменения сетевых правил.
- Пилот действует 60 секунд на одном IPv4-клиенте. Перед установкой правил UNBLOCK сохраняет диагностический снимок, запускает независимый watchdog на роутере и проверяет его из другого SSH-соединения.
- Если доступен Policy-TUN, в частности на MiWiFi или при обнаружении ECM/SFE, UNBLOCK направляет выбранный трафик в `unblock0` через маркировку `MARK` и перенаправляет DNS. Правила строятся для iptables или nftables без отключения ECM/SFE. На типовом OpenWrt без такого ускорения мастер может выбрать TPROXY, если он доступен на устройстве.
- В режиме **«По списку доменов»** редактор использует начальный [manifests/list-general.txt](https://github.com/disfelz/unblock/blob/main/manifests/list-general.txt). Домены-триггеры подключают IPv4 CIDR для Telegram, Meta (WhatsApp, Instagram, Facebook, Threads), Roblox и X из [app_cidrs.go](https://github.com/disfelz/unblock/blob/main/internal/engines/singbox/app_cidrs.go).
- Поддерживаются VLESS с TLS или REALITY, Vision в TCP-профилях и `alpn` для TLS, а также Hysteria2, Trojan TLS, Shadowsocks AEAD и WireGuard с одним peer и IPv4-маршрутом по умолчанию.

## Совместимость

| Роутер / прошивка | Что известно |
| --- | --- |
| Xiaomi AX6000, RA72, MiWiFi 1.0.122, Linux 4.4.60, WAN `pppoe-wan` | На устройстве проверены SSH-диагностика, запуск временного профиля и отдельные операции ручного восстановления. Полный цикл текущего Policy-TUN, откат при разрыве SSH и автозапуск после перезагрузки требуют аппаратной приёмки. |
| Другие Xiaomi / MiWiFi | Нужны тестеры. Начните с диагностики. |
| OpenWrt 23.05 / 24.10 / SNAPSHOT | Нужны тестеры. Генерация правил проверялась локально. |
| Keenetic (Entware) | Нужны тестеры. Начните с диагностики. |
| Asuswrt-Merlin (JFFS) | Нужны тестеры. Начните с диагностики. |
| Generic Linux (NanoPi / x86 / Armbian) | Нужны тестеры. Начните с диагностики. |

[Открыть форму «Отчёт о проверке роутера»](https://github.com/disfelz/unblock/issues/new?template=router-report.yml).

## Быстрый старт

Скачайте архив для своей системы из [Releases](https://github.com/disfelz/unblock/releases), проверьте его по `SHA256SUMS.txt` и распакуйте. Для GUI Windows нужен Microsoft Edge WebView2 Runtime. Для диагностики и настройки подключитесь по LAN к собственному роутеру с уже настроенным root-доступом по SSH. Независимо проверьте отпечаток ключа. Перед замерами отключите локальный VPN на тестовом ПК, чтобы сравнение маршрутов отражало работу роутера.

В командах ниже замените адрес и отпечаток. В PowerShell используйте `./unblock-cli.exe`, в Linux и macOS — `./unblock-cli`. Пароль и профиль вводятся в скрытом запросе. Для WireGuard в CLI используйте `--stdin --wireguard` и передайте пароль первой строкой, затем полный INI через stdin. В мастере Windows выберите **«Профиль WireGuard»** в расширенных настройках.

### 1. Проверьте условия без изменений

В Windows откройте мастер, укажите параметры SSH в расширенных настройках и нажмите **«Проверить условия»**. В CLI выполните:

```sh
unblock-cli check --host 192.168.31.1 --fingerprint SHA256:ВАШ_ОТПЕЧАТОК
```

Если есть блокирующее условие, сохраните обезличенный JSON и завершите проверку на этом этапе.

### 2. Запустите 60-секундный пилот

Выберите один тестовый ПК и убедитесь, что на роутере нет действующей постоянной установки UNBLOCK. В Windows снимите галочку **«Настроить навсегда на всю сеть»**, заполните профиль и нажмите **«Запустить тест 60с»**.

```sh
unblock-cli wizard --host 192.168.31.1 --fingerprint SHA256:ВАШ_ОТПЕЧАТОК --mode selective --preset blocked-only --test-only
```

Проверьте `pilot_passed`, результат туннельной пробы и `pilot.cleanup.clean`. После таймера с того же ПК проверьте обычный интернет и SSH. Если откат не подтверждён, переходите к восстановлению.

### 3. Настройте список доменов

В режиме **«По списку доменов»** можно добавлять записи, дополнять или заменять список из `.txt`, править его текстом и сбрасывать до начального списка. В CLI с `--preset blocked-only` можно передать `--domains-file domains.txt` или `--domains example.org,example.net`. Повторите пилот после изменения списка.

### 4. Проверьте готовность к постоянной установке

Постоянный режим распространяется на всю локальную сеть и включает автозапуск. Его включает галочка **«Настроить навсегда на всю сеть»** в GUI или `wizard --permanent=true` в CLI. Мастер повторяет пилот перед применением изменений.

Проверяйте этот режим отдельно, в согласованное окно, после успешного пилота и проверки восстановления на конкретной прошивке. Независимый watchdog ограничивает временный пилот. Для постоянного режима восстановление при потере SSH ещё требует аппаратной приёмки. При согласованной проверке перезагрузки выполните `check` после запуска роутера и отдельно проверьте SSH, обычный интернет и маршрутизацию выбранного приложения.

### 5. Удалите установку при необходимости

В Windows нажмите **«Удалить UNBLOCK с роутера»**. В CLI используйте `uninstall` для постоянной установки и `rollback` для временного пилота.

## Обновление доменов на установленном UNBLOCK

Для установки `selective` + `blocked-only` сначала проверьте роутер в GUI, затем откройте **«Обновить список доменов»**. Можно загрузить список с роутера, выбрать встроенный или локальный список и отредактировать его перед применением. Операция использует SSH и сохранённый профиль обхода.

```sh
unblock-cli update-domains --host 192.168.31.1 --fingerprint SHA256:ВАШ_ОТПЕЧАТОК --domains-file domains.txt
```

Для короткого списка используйте `--domains 'example.org,example.net'`, для встроенного списка — `--preset default`. В режиме ipset обновляется набор адресов и перезапускается dnsmasq. В классическом режиме на время применения перезапускается sing-box.

## Восстановление по SSH

При обрыве SSH во время пилота дождитесь watchdog, затем повторите диагностику по LAN. При доступном SSH используйте штатные операции с тем же проверенным ключом:

```sh
unblock-cli rollback --host 192.168.31.1 --fingerprint SHA256:ВАШ_ОТПЕЧАТОК
unblock-cli uninstall --host 192.168.31.1 --fingerprint SHA256:ВАШ_ОТПЕЧАТОК
unblock-cli check --host 192.168.31.1 --fingerprint SHA256:ВАШ_ОТПЕЧАТОК
```

Если CLI недоступен, для **постоянной** установки можно выполнить штатный `uninstall.sh` из SSH-сессии роутера. Сначала сверьте модель, путь `remote_dir` и убедитесь, что установка принадлежит UNBLOCK. Используйте команду только для соответствующей прошивки и её стандартного каталога:

| Прошивка | Команда внутри авторизованной SSH-сессии |
| --- | --- |
| MiWiFi | `test -f /data/unblock/permanent.json && test -x /data/unblock/uninstall.sh && /data/unblock/uninstall.sh` |
| OpenWrt | `test -f /etc/unblock/permanent.json && test -x /etc/unblock/uninstall.sh && /etc/unblock/uninstall.sh` |

После восстановления проверьте доступ с клиента и повторите `check`. Если обнаружены остатки, приложите обезличенный отчёт. Избегайте очистки таблиц маршрутизации и firewall целиком.

## Частые вопросы и известные ограничения

- **Зачем отключать VPN на ПК?** VPN может изменить системный маршрут, DNS и внешний IPv4. Тогда сравнение до и во время теста отражает работу VPN, и результат пилота становится неоднозначным.
- **Почему Telegram Desktop может идти напрямую?** Пилот охватывает IPv4. При доступном IPv6 клиент может выбрать прямое соединение. Для проверки откройте **Настройки → Продвинутые настройки → Тип соединения** и снимите флажок подключения через IPv6, если он есть в вашей версии. После изменения перезапустите клиент и повторите проверку.
- **Почему в Discord работает сайт, но не голос?** Голос использует отдельное UDP-соединение с назначенным сервером. Статический список IPv4-подсетей сам по себе не подтверждает доставку UDP и работу RTC. Проверяйте вход в голосовой канал отдельно. [Документация Discord](https://support.discord.com/hc/en-us/articles/115001310031-Voice-Connection-Errors).
- **Почему SSH не подключается на старом роутере?** Если диагностика подтверждает, что сервер предлагает только старый алгоритм `ssh-rsa`, включите **«Явно использовать ssh-rsa»** или добавьте `--legacy-rsa` для этого роутера. Сверьте ключ до входа.

## Безопасность

При первом подключении UNBLOCK может запомнить предъявленный ключ SSH по TOFU. Более надёжный вариант — сверить SHA-256 независимо и явно указать отпечаток. Смена ранее сохранённого ключа требует подтверждения. Пароль и профиль вводятся скрыто, диагностический бэкап исключает значения учётных данных, а журнал пилота сохраняет категории событий.

Версия и SHA-256 sing-box закреплены в [манифесте](https://github.com/disfelz/unblock/blob/main/manifests/engines.json). Приложение проверяет архив на ПК до передачи. Публичные WAN IPv4 в образце локальных маршрутов заменяются на `redacted-wan`. Перед публикацией всего JSON вручную проверьте остальные поля. Правила подачи отчёта описаны в [CONTRIBUTING.md](https://github.com/disfelz/unblock/blob/main/CONTRIBUTING.md), приватная форма для уязвимостей — в [SECURITY.md](https://github.com/disfelz/unblock/blob/main/SECURITY.md).

## Сборка из исходников

Нужны Go 1.26 или новее и Node.js 24 с npm. Из корня репозитория в PowerShell:

```powershell
go mod download
go mod verify
go vet ./...
go test -count=1 ./...
Push-Location frontend
npm ci
npm run build
Pop-Location
go install github.com/wailsapp/wails/v2/cmd/wails@v2.17.1
wails build -platform windows/amd64 -webview2 error
go build -o build/bin/unblock-cli.exe ./cmd/unblock-cli
```

Если Wails не найден, добавьте каталог `$(go env GOPATH)/bin` в PATH. На Linux и macOS CLI собирается командой `go build -o build/bin/unblock-cli ./cmd/unblock-cli`. Для Linux GUI на Ubuntu 24.04 установите `libgtk-3-dev` и `libwebkit2gtk-4.1-dev`, затем запустите `wails build -tags webkit2_41`. [Руководство Wails v2](https://v2.wails.io/docs/v2.15.0/gettingstarted/building/).

## Скриншоты

<!-- TODO: положить обезличенные снимки мастера и диагностики в docs/images/ и добавить ссылки сюда. -->

Исходный код UNBLOCK распространяется по [лицензии MIT](https://github.com/disfelz/unblock/blob/main/LICENSE). Sing-box загружается отдельно и распространяется по GPL-3.0-or-later.
