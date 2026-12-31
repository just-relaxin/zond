# zond

Консольная утилита для Windows и Linux без внешних зависимостей. Помогает проверить чужую сборку (`zapret`, `zapret2`, `ByeDPI`, `v2rayN`, `Hiddify`, `AmneziaWG`, `Clash/Mihomo`), найти подмены и утечки в сети, провести глубокий аудит системы и безопасно откатить изменения.

---

## Быстрый старт

Скачай файлы из вкладки **[Releases](https://github.com/just-relaxin/zond/releases)** (или папки [`scripts/`](./scripts/)) и сверь их с `SHA256SUMS.txt` из того же релиза.

**Windows** — положи `zond-windows.bat` и `zond-windows.ps1` в одну папку и запусти **`zond-windows.bat`**.

**Linux** — нужен один файл **`zond-linux.sh`**:

```bash
chmod +x scripts/zond-linux.sh
./scripts/zond-linux.sh
```

> При старте меню скрипт проверяет нужные компоненты (`python3`, `curl`, `openssl`, `iproute2`, `procps` на Linux; встроенные утилиты Windows и PowerShell — на Windows; Python на Windows **не нужен**). Если чего-то не хватает, спросит `Установить недостающие компоненты (...)? (y/N)`.  
> Для честного замера провайдера выключай VPN/TUN перед запуском диагностики.  
> Отчёты сохраняются в `Загрузки\zond\` (Windows) и `~/Downloads/zond/` (Linux): JSON (`zond-report.json`, `zond-deep-report.json`, `zond-kernel-report.json`) и анонимизированные сводки **`zond-summary.md`** / **`zond-kernel-summary.md`** (без имени пользователя и домашней папки — можно безопасно кидать в Issues).

### Пример вывода

```text
[Поток, UDP STUN и Discord RTC]
  16 КБ: ok | 64 КБ: ok | 2 МБ: ok (2097152 байт, 106 ms)
  UDP STUN:     OK (133 ms)  [stun.rtc.yandex.net:3478]
  WebRTC/UDP:   OK (HTTPS и UDP STUN выходят с одного IP)
  Discord RTC:  OK  (gateway=True, ws443=True, media443=True, stun=True)
  QUIC UDP 443: НЕТ ОТВЕТА (UDP 443 может быть зарезан)
  DoH (HTTPS):  OK (dns.google)

[DNS и утечка мимо VPN]
  ya.ru -> 5.255.255.242, 77.88.44.242 (OK (совпадает с DoH))
  discord.com -> 162.159.128.233, 162.159.135.232 (OK (совпадает с DoH))
  github.com -> 140.82.121.4 (OK (та же подсеть /16, DoH: cloudflare))
  youtube.com -> 142.251.150.4, 142.251.151.4 (OK (совпадает с DoH))
```

---

## Что внутри меню `[0–6]`

| Пункт | Зачем |
| --- | --- |
| **[1] Полная проверка сети и системы** | Объединяет диагностику сети (DNS, прокси, PAC, WinDivert/zapret, VPN/TUN, утечки DNS/UDP/WebRTC/IPv6, сверка с DoH, поток `16 КБ → 2 МБ`), глубокий аудит системы (процессы, подключения, порты, автозагрузка/службы/WMI/cron/systemd, скрытые и свежие файлы, Defender, расширения браузеров) и 3-минутный тест удержания соединения. |
| **[2] Снимок сети** | Сохраняет эталон («до») для сравнения. При первом запуске пункта 1 создаётся автоматически. |
| **[3] Проверка папки, файла или `.zip`** | Сканирует без запуска: SHA-256, подписи, ссылки на VirusTotal для неподписанных exe, безопасная распаковка `.zip`, поиск стиллеров, Root CA и опасных вызовов в Lua-стратегиях `zapret2`. |
| **[4] Целостность ядра и драйверы / модули** | Проверка только в **user mode** (без собственного kernel-драйвера): Secure Boot, VBS/HVCI, Blocklist, `bcdedit`, подписи и BYOVD-список драйверов, сверка WMI vs SCM (Windows); Secure Boot, lockdown, `kernel.tainted`, sysctl, сверка `/proc/modules` vs `/sys/module` и `modprobe.d` (Linux). |
| **[5] Исправить и откатить** | Пошаговый мастер с подтверждением **`(y/N)`** на каждом действии: Defender, исключения, блокировки реестра, прокси/PAC/NRPT, зависший DNS, `hosts`, Root CA, политики расширений и сброс Winsock/IP. |
| **[6] Офлайн-проверка** | На Windows запускает **Microsoft Defender Offline** (с подтверждением `(y/N)` и перезагрузкой; по желанию `Y/n` добавляет одноразовый `RunOnce` для автовывода отчёта после включения). На Linux (Live USB) проверяет примонтированный диск другой ОС в режиме read-only. |

---

## Подробнее о проверках

### Сеть и утечки
- **Поток и протоколы**: `16 КБ → 64 КБ → 2 МБ`, QUIC (`UDP 443`), доступность DoH, Discord RTC и 6 сервисов (Яндекс, Госуслуги, Steam, GitHub, Discord API/Media).
- **DNS и подмена**: сверка `ya.ru`, `discord.com`, `github.com`, `youtube.com` с Cloudflare/Google DoH, реальный резолвер через `whoami.akamai.net`, политики DoH/DoT и риск Smart Multi-Homed на Windows.
- **VPN и WebRTC**: сверка HTTPS IP с STUN IP, маршрут IPv6, split-маршруты и открытые на `0.0.0.0` локальные прокси-порты.

### Безопасность
- **Проверка файлов (`.zip`, папки, скрипты)**: защита от Zip-Slip, Root CA (включая НУЦ Минцифры), Discord-вебхуки, Telegram-боты, LOLBins, двойные расширения (`.pdf.exe`), признаки SalatStealer/WebRAT и `os.execute`/`ffi.load` в Lua для `zapret2`.
- **Система**: подмена системных имён, процессы с удалённым файлом, программы удалённого доступа (AnyDesk, RustDesk, TeamViewer, VNC, ngrok и др.), `IFEO Debugger`, `Winlogon`, `WMI`, `LD_PRELOAD`, ADS-потоки и исключения Defender.
- **Расширения браузеров** (Chrome, Edge, Brave, Yandex, Chromium, Firefox): принудительные политики `ExtensionInstallForcelist`/`ExtensionSettings`, сторонние или неподписанные расширения и опасные права (`cookies`, `proxy`, `webRequest`, `debugger`, `nativeMessaging`, `clipboardRead`, `<all_urls>`).

### Целостность ядра и драйверы (пункт 4, user mode)
- **Windows**: Secure Boot (`Confirm-SecureBootUEFI`), VBS/HVCI/Credential Guard (`Win32_DeviceGuard`), Microsoft Vulnerable Driver Blocklist, флаги загрузки `bcdedit` (`testsigning`, `nointegritychecks`, `debug`), инвентаризация запущенных драйверов (`Win32_SystemDriver`, пути, цифровые подписи Authenticode, список известных уязвимых BYOVD-драйверов), кросс-проверка **WMI vs SCM (`sc.exe query`) vs реестр `CurrentControlSet\Services` vs свежие `.sys` в `System32\drivers`** и разбор журнала **`Microsoft-Windows-CodeIntegrity/Operational`** за 7 дней.
- **Linux**: Secure Boot (`efivars`), режим `/sys/kernel/security/lockdown`, sysctl (`kptr_restrict`, `dmesg_restrict`, `unprivileged_bpf_disabled`), расшифровка `/proc/sys/kernel/tainted`, флаги taint у модулей (`F`/`E`/`O`/`P`), кросс-проверка **`/proc/modules` vs `/sys/module` vs `lsmod`**, поиск скрытых PID (`/proc` vs `ps`), разбор логов ядра (`journalctl -k` / `dmesg`) и подозрительных `install`-правил в `/etc/modprobe.d/*.conf`.
- Собственный kernel-драйвер сознательно **не используется**, чтобы не рисковать стабильностью ОС. Отсутствие находок в user mode **не является доказательством отсутствия руткита**.

> По одному IP нельзя узнать, ведёт ли чужой VPS логи, а глубокий поиск руткитов уровня ядра лучше выполнять офлайн (пункт 6) или с Live USB.

---

## Куда стучится скрипт (сетевая активность)

Локальные файлы, отчёты и телеметрия **никуда не отправляются**. Внешние запросы делаются только во время проверки сети (пункт 1 / `--probe` / `--full`) и теста удержания (пункт 1 / `--long-stream`):

| Куда | Протокол | Зачем |
| --- | --- | --- |
| `speed.cloudflare.com/__down?bytes=2097152` | HTTPS GET | Замер потока `16 КБ → 64 КБ → 2 МБ` на обрыв |
| `api.ipify.org` | HTTPS GET | Внешний HTTPS IP для сравнения с STUN (утечка WebRTC/UDP) |
| `stun.rtc.yandex.net:3478`, `stun.cloudflare.com:3478` | UDP STUN | Проверка прохождения UDP и реального UDP IP |
| `1.1.1.1:443` | UDP (QUIC) | Пробный пакет QUIC Initial (проверка фильтрации UDP 443) |
| `cloudflare-dns.com/dns-query`, `dns.google/resolve` | HTTPS GET (DoH) | Доступность DoH и сверка DNS-ответов (`ya.ru`, `discord.com`, `github.com`, `youtube.com`) |
| `whoami.akamai.net` | DNS A | Определение IP реального рекурсивного DNS-резолвера |
| `ya.ru`, `www.gosuslugi.ru`, `store.steampowered.com`, `github.com`, `discord.com/api/v10/gateway` | HTTPS HEAD | Проверка доступности и задержки базовых сервисов |
| `gateway.discord.gg:443`, `latency.discord.media:443` | TCP/TLS | Проверка готовности Discord RTC |
| `github.com:443` (`HEAD /robots.txt`) | HTTPS keep-alive | 3-минутный тест удержания соединения (входит в пункт 1) |

Ссылки `virustotal.com/gui/file/<sha256>` в пункте 3 **только печатаются в консоль** — скрипт к VirusTotal не обращается.

---

## Откат, бэкапы и границы ответственности

- **Только чтение вне пункта 5**: пункты 1, 3 и 4 ничего не удаляют, не запускают проверяемые файлы и не меняют настройки ОС.
- **Куда сохраняются копии и отчёты**:
  - Windows: снимок сети и копии `hosts` (`hosts`, `hosts-pre-fix-<дата>`) — `%USERPROFILE%\.zond\backup\`, экспорты изменённых веток реестра (`.reg`) — `%USERPROFILE%\.zond\backup\reg-<дата>\`, отчёты и `zond-summary.md` — `Загрузки\zond\`.
  - Linux: снимок сети и копия `/etc/hosts` — `~/.zond/backup/`, отчёты и `zond-summary.md` — `~/Downloads/zond/`.
- **Изменения в пункте 5 (`fix`)**: каждое действие (включение Defender, удаление исключений, сброс прокси/PAC/NRPT, правка `hosts`, удаление Root CA, удаление записей `ExtensionInstallForcelist`, сброс Winsock/IP) запрашивает явное подтверждение **`(y/N)`**.
- **Бэкап реестра и точка восстановления**: на Windows перед изменением веток реестра скрипт автоматически делает `reg export`, а при запуске от администратора предлагает создать точку восстановления (`Checkpoint-Computer`). Стек Winsock/IP не экспортируется, поэтому при нестандартной корпоративной сети лучше предварительно сохранить точку восстановления.

---

## Запуск без меню

**Windows (PowerShell):**
```powershell
.\scripts\zond-windows.ps1 -Mode full
.\scripts\zond-windows.ps1 -Mode probe
.\scripts\zond-windows.ps1 -Mode baseline
.\scripts\zond-windows.ps1 -Mode scan -TargetPath "C:\Downloads\zapret.zip"
.\scripts\zond-windows.ps1 -Mode deep
.\scripts\zond-windows.ps1 -Mode kernel
.\scripts\zond-windows.ps1 -Mode fix
.\scripts\zond-windows.ps1 -Mode rollback
.\scripts\zond-windows.ps1 -Mode longstream -DurationSec 180
```

**Linux:**
```bash
./scripts/zond-linux.sh --full
./scripts/zond-linux.sh --probe
./scripts/zond-linux.sh --save-baseline
./scripts/zond-linux.sh --scan ~/Downloads/zapret.zip
./scripts/zond-linux.sh --deep
./scripts/zond-linux.sh --kernel
./scripts/zond-linux.sh --fix
./scripts/zond-linux.sh --rollback
./scripts/zond-linux.sh --long-stream 180
```

### Офлайн-проверка (пункт 6)

Доступна как из меню `[6]`, так и отдельным флагом:

- **Windows** — запускает **Microsoft Defender Offline** (`Start-MpWDOScan`). Требуются права администратора и ручное подтверждение `(y/N)`. Компьютер немедленно перезагрузится и просканирует диск **до** загрузки Windows и драйверов. По желанию (`Y/n`) добавляется одноразовый `HKCU\...\RunOnce`, чтобы после включения `zond` открылся сам и сразу вывел отчёт Defender Offline (также покажется при ручном повторном запуске и сохранится в `zond-offline-defender-report.json` / `zond-offline-defender-summary.md`):
  ```powershell
  .\scripts\zond-windows.ps1 -Mode offline-scan
  ```
- **Linux (Live USB)** — read-only проверка примонтированного диска другой ОС (Windows или Linux): свежие драйверы/модули за 14 дней, `etc/ld.so.preload`, `etc/modprobe.d/*.conf`, `hosts`, наличие куста реестра `SYSTEM`. Сохраняет `~/Downloads/zond/zond-offline-report.json`:
  ```bash
  ./scripts/zond-linux.sh --offline-scan /mnt/target
  ```

---

## Проверка целостности

Контрольные суммы прикладываются отдельным файлом **`SHA256SUMS.txt`** в разделе **[Releases](https://github.com/just-relaxin/zond/releases)** (генерируются автоматически через GitHub Actions из исходников тега) и дублируются в [`scripts/SHA256SUMS.txt`](./scripts/SHA256SUMS.txt).

Начиная со следующего релиза файлы также подписываются **GitHub Artifact Attestations** (без ручных GPG-ключей — можно проверить происхождение файла прямо из коммита):

```bash
gh attestation verify zond-windows.ps1 --repo just-relaxin/zond
```

```powershell
# Windows
Get-FileHash -Algorithm SHA256 .\scripts\zond-windows.ps1, .\scripts\zond-windows.bat
```

```bash
# Linux
(cd scripts && sha256sum -c SHA256SUMS.txt)
```

Автотесты (`Zip-Slip`, эвристики Lua/стиллеров, аудит расширений, проверка целостности ядра, анонимизация `zond-summary.md`) запускаются на каждом пуше в GitHub Actions и локально командой:

```bash
python3 tests/run_tests.py
```

## Лицензия

MIT ([`LICENSE`](./LICENSE)).
