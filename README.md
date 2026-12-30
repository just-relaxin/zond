# zond

Набор консольных скриптов (CLI) без внешних зависимостей для Windows и Linux, чтобы проверять чужие сборки (`zapret`, `zapret2`, `ByeDPI`, `v2rayN`, `Hiddify`, `AmneziaWG`, `Clash/Mihomo`), смотреть открытые локальные прокси-порты, ловить обрыв потока на ~16 КБ или длительном удержании и откатывать/чинить сеть после неудачных экспериментов.

## Что есть

- **Проверка папок, файлов и `.zip` без запуска (пункт 3)**: считает SHA-256, проверяет цифровые подписи (Windows), для неподписанных бинарников выводит прямую ссылку на VirusTotal по хэшу (`virustotal.com/gui/file/<sha256>`), безопасно распаковывает `.zip` во временную папку (с защитой от Zip-Slip) и ищет установку Root CA (MitM, включая сертификаты Минцифры / НУЦ — `Russian Trusted Root CA` / `Sub CA`), стиллеры браузеров/Steam/кошельков, Discord-вебхуки, Telegram-ботов, `irm|iex`/`mshta`/LOLBins, опасные вызовы в Lua-стратегиях `zapret2` (`os.execute`, `io.popen`, `package.loadlib`, `ffi.load`), временные хостинги, двойные расширения (`.pdf.exe`), отключение Defender через реестр и подмену адресов в `hosts`.
- **Сводка того, что сейчас включено (пункт 1)**: активные DNS (включая NRPT и `resolvectl`), прокси (WinINET, PAC/`AutoConfigURL`, WinHTTP, env), `zapret` (`winws`/`nfqws`/`WinDivert`), `GoodbyeDPI`, `ByeDPI` и активные VPN/TUN.
- **Проверка включённого VPN-сервера на локальные признаки стиллера/MitM**: путь и SHA-256 запущенного процесса, подпись Authenticode, список удалённых TCP-адресов сервера (`IP:port`), состояние Defender, сторонние Root CA, внешний (не localhost) прокси/PAC и подозрительная автозагрузка / `cron`. (По IP нельзя узнать, ведёт ли чужой VPS логи — скрипт честно напоминает сверять адрес со своим сервером.)
- **Проверка открытых локальных прокси-портов** без пароля и привязки к `0.0.0.0`, плюс split-маршруты (`0.0.0.0/1`, `128.0.0.0/1`), `TUN/TAP/WG`-адаптеры, `ip rule` и `nftables`/`iptables mangle`.
- **Замер потока и протоколов**: `16 КБ → 64 КБ → 2 МБ`, **UDP STUN** (`stun.rtc.yandex.net:3478`, резерв `stun.cloudflare.com:3478`), **утечка UDP/WebRTC** (сверка HTTPS IP и STUN IP), **IPv6-маршрут при активном VPN**, **Discord RTC** (`gateway` HTTPS + TLS 443 `gateway.discord.gg` и `latency.discord.media` + UDP STUN), **QUIC (UDP 443)**, **доступность DoH** (`dns.google` / `cloudflare-dns.com`), **проверка DNS-утечки мимо VPN** (реальный резолвер `whoami.akamai.net`, сверка с IP выхода VPN, DoH/DoT ОС и политик браузеров, риск Smart Multi-Homed на Windows), **сверка системного DNS с DoH** (`ya.ru`, `discord.com`, `github.com`, `youtube.com` — выявление подмены/расхождений провайдера) и доступность 6 сервисов (Яндекс, Госуслуги, Steam, GitHub, Discord API/Media). На Windows и Linux (через `python3`).
- **Тест долгого удержания соединения (входит в глубокую проверку, 3 мин / флаг `--long-stream`)**: держит keep-alive TLS/HTTPS-соединение, проверяя его каждые 20 секунд на `RST` и таймауты.
- **Глубокая проверка системы (пункт 4)**: автоматически создаёт снимок сети (если его ещё нет), проверяет все запущенные процессы (подмена системных имён, файлы, удалённые с диска после запуска, `Temp`/`Public`/`Downloads`/`ProgramData`, битые подписи, LOLBins), внешние `ESTABLISHED`-подключения, открытые в сеть `LISTEN`-порты (`0.0.0.0`/`::`), софт удалённого доступа (AnyDesk/RustDesk/TeamViewer/VNC/ssh/ngrok), точки закрепления (`Run`, `IFEO Debugger`, `Winlogon`, `Startup`, планировщик задач, службы, `WMI`, `cron`, `systemd`, `shell-rc`, `LD_PRELOAD`), скрытые и свежие (≤14 дн.) исполняемые файлы, ADS-потоки, исключения Defender, **расширения браузеров** (Chrome/Edge/Brave/Yandex/Chromium/Firefox — принудительные политики `ExtensionInstallForcelist`/`ExtensionSettings`, сторонние/неподписанные расширения и опасные связки прав `cookies`, `proxy`, `webRequest`, `debugger`, `nativeMessaging`, `clipboardRead`, `<all_urls>`) и принудительно прогоняет 3-минутный тест удержания соединения. Сохраняет отчёт в `zond-deep-report.json`.
- **Снимок сети (пункт 2 — также создаётся автоматически при первом запуске диагностики/глубокой проверки) и единый мастер исправления/отката (пункт 5)**: сравнение «до / после» и интерактивное исправление ошибок по подтверждению (`y/N`): включение Defender и удаление политик отключения, очистка опасных LOLBin-исключений и исключений по путям, снятие блокировок `TaskMgr`/`Regedit`/`CMD`, сброс зомби-прокси/PAC/WinHTTP и правил NRPT, сброс зависшего локального DNS (`127.0.0.1`/Fake-IP) на DHCP, остановка служб `WinDivert`/`zapret`/`GoodbyeDPI`/`nftables`, удаление вредоносных строк или откат `hosts` из снимка, удаление сторонних Root CA, удаление принудительных записей `ExtensionInstallForcelist` (Windows) и (опционально) `netsh winsock reset` + `int ip reset`.

## Запуск

Скрипты лежат в [`scripts/`](./scripts/), без внешних зависимостей. По одному меню `[0–5]` на ОС.

### Windows

Скачай `zond-windows.bat` и `zond-windows.ps1` в одну папку и дважды кликни **`zond-windows.bat`** — откроется меню `[0–5]`.

```powershell
# сверка хэшей
Get-FileHash -Algorithm SHA256 .\scripts\zond-windows.ps1, .\scripts\zond-windows.bat

# запуск без меню (при желании)
.\scripts\zond-windows.ps1 -Mode probe
.\scripts\zond-windows.ps1 -Mode baseline
.\scripts\zond-windows.ps1 -Mode scan -TargetPath "C:\Downloads\zapret.zip"
.\scripts\zond-windows.ps1 -Mode deep
.\scripts\zond-windows.ps1 -Mode fix
.\scripts\zond-windows.ps1 -Mode rollback
.\scripts\zond-windows.ps1 -Mode longstream -DurationSec 180
```

### Linux

Один файл **`zond-linux.sh`** — запусти без флагов, чтобы открыть меню `[0–5]`:

```bash
(cd scripts && sha256sum -c SHA256SUMS.txt)
chmod +x scripts/zond-linux.sh
./scripts/zond-linux.sh
```

Флаги для запуска напрямую: `--probe`, `--save-baseline`, `--scan <путь>`, `--deep`, `--fix`, `--rollback`, `--long-stream [сек]`.

Для честного замера провайдера запускайте диагностику с выключенным VPN/TUN. Разбор и итог выводятся прямо в консоль, а копия `zond-report.json` сохраняется в папку `Загрузки\zond\` (Linux: `~/Downloads/zond/`).

## SHA-256 v1.3 (`scripts/SHA256SUMS.txt`)

```text
dff9aa9d6e4b7275217a84725cd4c451eb2321e5f630e1ccf7871138d31d3736  zond-windows.bat
3672d42e3eaa24d676e46585f7a0b04abd7cda98df50cf84b0475bf416f37a8a  zond-windows.ps1
c7c2a60c46b041d9a442f00f6aa2352088bf4ee1269c170c54a5447e7e415a38  zond-linux.sh
```

## Лицензия

MIT ([`LICENSE`](./LICENSE)).
