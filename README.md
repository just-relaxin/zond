# zond

Консольная утилита для Windows и Linux без внешних зависимостей. Помогает проверить чужую сборку (`zapret`, `zapret2`, `ByeDPI`, `v2rayN`, `Hiddify`, `AmneziaWG`, `Clash/Mihomo`), найти подмены и утечки в сети, провести глубокий аудит системы и безопасно откатить изменения.

---

## Быстрый старт

**Windows** — скачай `zond-windows.bat` и `zond-windows.ps1` из [`scripts/`](./scripts/) в одну папку и запусти **`zond-windows.bat`**.

**Linux** — нужен только один файл **`zond-linux.sh`**:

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

## Проверка целостности (`v1.3`)

```powershell
# Windows
Get-FileHash -Algorithm SHA256 .\scripts\zond-windows.ps1, .\scripts\zond-windows.bat
```

```bash
# Linux
(cd scripts && sha256sum -c SHA256SUMS.txt)
```

```text
dff9aa9d6e4b7275217a84725cd4c451eb2321e5f630e1ccf7871138d31d3736  zond-windows.bat
3672d42e3eaa24d676e46585f7a0b04abd7cda98df50cf84b0475bf416f37a8a  zond-windows.ps1
c7c2a60c46b041d9a442f00f6aa2352088bf4ee1269c170c54a5447e7e415a38  zond-linux.sh
```

## Лицензия

MIT ([`LICENSE`](./LICENSE)).
