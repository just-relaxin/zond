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

> Для честного замера провайдера выключай VPN/TUN перед запуском диагностики.  
> Отчёты сохраняются в `Загрузки\zond\` (Windows) и `~/Downloads/zond/` (Linux).

---

## Что внутри меню `[0–5]`

| Пункт | Зачем |
| --- | --- |
| **[1] Диагностика сети** | Показывает, что реально включено сейчас (DNS, прокси, PAC, WinDivert/zapret, VPN/TUN), проверяет утечки DNS/UDP/WebRTC/IPv6, сверяет DNS с DoH и замеряет поток `16 КБ → 2 МБ`. |
| **[2] Снимок сети** | Сохраняет эталон («до») для сравнения. При первом запуске пункта 1 или 4 создаётся автоматически. |
| **[3] Проверка папки, файла или `.zip`** | Сканирует без запуска: SHA-256, подписи, ссылки на VirusTotal для неподписанных exe, безопасная распаковка `.zip`, поиск стиллеров, Root CA и опасных вызовов в Lua-стратегиях `zapret2`. |
| **[4] Глубокая проверка системы** | Процессы, внешние подключения, открытые порты, автозагрузка/службы/WMI/cron/systemd, скрытые и свежие файлы, Defender, расширения браузеров + 3-минутный тест удержания соединения. |
| **[5] Исправить и откатить** | Пошаговый мастер с подтверждением **`(y/N)`** на каждом действии: Defender, исключения, блокировки реестра, прокси/PAC/NRPT, зависший DNS, `hosts`, Root CA, политики расширений и сброс Winsock/IP. |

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

> По одному IP нельзя узнать, ведёт ли чужой VPS логи, а руткит уровня ядра лучше проверять с Live USB / Defender Offline.

---

## Куда стучится скрипт (сетевая активность)

Локальные файлы, отчёты и телеметрия **никуда не отправляются**. Внешние запросы делаются только во время диагностики сети (пункт 1) и теста удержания (пункт 4 / `--long-stream`):

| Куда | Протокол | Зачем |
| --- | --- | --- |
| `speed.cloudflare.com/__down?bytes=2097152` | HTTPS GET | Замер потока `16 КБ → 64 КБ → 2 МБ` на обрыв |
| `api.ipify.org` | HTTPS GET | Внешний HTTPS IP для сравнения с STUN (утечка WebRTC/UDP) |
| `stun.rtc.yandex.net:3478`, `stun.cloudflare.com:3478` | UDP STUN | Проверка прохождения UDP и реального UDP IP |
| `1.1.1.1:443` | UDP (QUIC) | Пробный пакет QUIC Initial (проверка фильтрации UDP 443) |
| `cloudflare-dns.com/dns-query`, `dns.google/resolve` | HTTPS GET (DoH) | Доступность DoH и сверка DNS-ответов (`ya.ru`, `discord.com`, `github.com`, `youtube.com`) |
| `whoami.akamai.net` | DNS A | Определение IP реального рекурсивного DNS-резолвера |
| `ya.ru`, `www.gosuslugi.ru`, `store.steampowered.com`, `github.com`, `discord.com/api/v10/gateway` | HTTPS GET | Проверка доступности и задержки базовых сервисов |
| `gateway.discord.gg:443`, `latency.discord.media:443` | TCP/TLS | Проверка готовности Discord RTC |
| `github.com:443` (`HEAD /robots.txt`) | HTTPS keep-alive | 3-минутный тест удержания соединения (входит в пункт 4) |

Ссылки `virustotal.com/gui/file/<sha256>` в пункте 3 **только печатаются в консоль** — скрипт к VirusTotal не обращается.

---

## Откат, бэкапы и границы ответственности

- **Только чтение вне пункта 5**: пункты 1, 3 и 4 ничего не удаляют, не запускают проверяемые файлы и не меняют настройки ОС.
- **Куда сохраняются копии и отчёты**:
  - Windows: снимок сети и копия `hosts` — `%USERPROFILE%\.zond\backup\`, отчёты — `Загрузки\zond\`.
  - Linux: снимок сети и копия `/etc/hosts` — `~/.zond/backup/`, отчёты — `~/Downloads/zond/`.
- **Изменения в пункте 5 (`fix`)**: каждое действие (включение Defender, удаление исключений, сброс прокси/PAC/NRPT, правка `hosts`, удаление Root CA, удаление записей `ExtensionInstallForcelist`, сброс Winsock/IP) запрашивает явное подтверждение **`(y/N)`**.
- **Важно**: ветки реестра и стек Winsock автоматически не бэкапятся — если у тебя нестандартная корпоративная или лабораторная конфигурация сети, перед глубоким сбросом сделай точку восстановления Windows или экспорт нужных веток реестра вручную.

---

## Запуск без меню

**Windows (PowerShell):**
```powershell
.\scripts\zond-windows.ps1 -Mode probe
.\scripts\zond-windows.ps1 -Mode baseline
.\scripts\zond-windows.ps1 -Mode scan -TargetPath "C:\Downloads\zapret.zip"
.\scripts\zond-windows.ps1 -Mode deep
.\scripts\zond-windows.ps1 -Mode fix
.\scripts\zond-windows.ps1 -Mode rollback
.\scripts\zond-windows.ps1 -Mode longstream -DurationSec 180
```

**Linux:**
```bash
./scripts/zond-linux.sh --probe
./scripts/zond-linux.sh --save-baseline
./scripts/zond-linux.sh --scan ~/Downloads/zapret.zip
./scripts/zond-linux.sh --deep
./scripts/zond-linux.sh --fix
./scripts/zond-linux.sh --rollback
./scripts/zond-linux.sh --long-stream 180
```

---

## Проверка целостности

Контрольные суммы прикладываются отдельным файлом **`SHA256SUMS.txt`** в разделе **[Releases](https://github.com/just-relaxin/zond/releases)** (генерируются автоматически через GitHub Actions из исходников тега) и дублируются в [`scripts/SHA256SUMS.txt`](./scripts/SHA256SUMS.txt).

```powershell
# Windows
Get-FileHash -Algorithm SHA256 .\scripts\zond-windows.ps1, .\scripts\zond-windows.bat
```

```bash
# Linux
(cd scripts && sha256sum -c SHA256SUMS.txt)
```

## Лицензия

MIT ([`LICENSE`](./LICENSE)).
