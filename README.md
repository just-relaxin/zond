# zond

Набор скриптов и небольшой веб-интерфейс для Windows и Linux, чтобы проверять чужие сборки (`zapret`, `ByeDPI`, `v2rayN`, `Hiddify`, `AmneziaWG`, `Clash/Mihomo`), смотреть открытые локальные прокси-порты, ловить обрыв потока на ~16 КБ и откатывать сеть после неудачных экспериментов.

## Что есть

- Проверка `.zip`, `.bat`, `.ps1`, `.sh` и `hosts` без запуска: считает SHA-256, ищет строки стиллеров, вебхуки, Base64-дропперы, правки Defender и подмену адресов в `hosts`.
- Проверка открытых SOCKS5/HTTP портов (`1080`, `10808`, `10809`, `2080`, `7890`, `7897`, `9050`, `12334`) без пароля и привязки к `0.0.0.0`.
- Замер потока `16 КБ → 64 КБ → 2 МБ` и короткий UDP STUN-запрос (`stun.l.google.com:19302` на Windows). В Linux-скрипте UDP STUN пока не меряется, а Discord RTC и 10-минутный обрыв не измеряются автоматически нигде.
- Снимок и откат `hosts`, системного прокси, DNS и служб WinDivert / nftables.

## Скрипты

Лежат в [`scripts/`](./scripts/), без внешних зависимостей.

### Windows (PowerShell 5.1 / 7+)

```powershell
# сверка хэша
Get-FileHash -Algorithm SHA256 .\scripts\windows\zond-probe.ps1

# снимок сети до правок
powershell -ExecutionPolicy Bypass -File .\scripts\windows\zond-probe.ps1 -SaveBaseline

# диагностика (создаст zond-report.json)
powershell -ExecutionPolicy Bypass -File .\scripts\windows\zond-probe.ps1
```

Рядом есть `zond-probe.bat` под двойной клик.  
Откат: `scripts\windows\zond-rollback.ps1`.  
Проверка папки без запуска: `scripts\windows\zond-scan.ps1 -TargetPath "C:\Downloads\zapret"`.

### Linux

```bash
(cd scripts && sha256sum -c SHA256SUMS.txt)
chmod +x scripts/linux/*.sh
./scripts/linux/zond-probe.sh --save-baseline
./scripts/linux/zond-probe.sh
```

Откат: `bash scripts/linux/zond-rollback.sh`.  
Проверка папки/файла: `bash scripts/linux/zond-scan.sh ~/Downloads/zapret`.

Для честного замера провайдера запускайте скрипт с выключенным VPN/TUN. Полученный `zond-report.json` (не сам `.ps1`/`.sh`) потом загружается во вкладку «Рентген сети».

## Веб-интерфейс локально

Нужен Node.js 20+:

```bash
npm install
npm run dev
```

Сборка:

```bash
npm run build
npm start
```

Загруженные файлы разбираются в памяти и никуда не сохраняются. В отчёте есть «Анонимная сводка» без личных адресов.

## SHA-256 v1.2.1 (`scripts/SHA256SUMS.txt`)

```text
4402ef9f2867898678195f14d088bd2cf3fc2c46c955243fe172ab634e4237ec  windows/zond-probe.ps1
b0f615b428376aa8c2d16010953cc2e78199ca566146a09751c8d9cf9b881f47  windows/zond-probe.bat
c2c9bd47f0bbe77b7fe31fdacee84ccccaf3aa3b1aa284b6e32ccdbe483890a8  windows/zond-scan.ps1
58b7d2bfa8112e733ed108f91ab6a766501b0ce086094595ea363ac2bc2fe0cb  windows/zond-rollback.ps1
258f4210b1eab8cc698c57db00fe9252e7c4aaa2a3cf352370e2c8bc959b9c9e  linux/zond-probe.sh
6c954261109eb37fcc9214fa926716f413dd1aaac9120a1dea8c576110aaf294  linux/zond-scan.sh
672c57aeb2963cf1e8146466464d0d805097b7efa6b1af9ea8bc7145fa58a7c2  linux/zond-rollback.sh
```

## Лицензия

MIT ([`LICENSE`](./LICENSE)).
