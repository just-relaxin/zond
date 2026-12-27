# zond

Набор скриптов и небольшой веб-интерфейс для Windows и Linux, чтобы проверять чужие сборки (`zapret`, `ByeDPI`, `v2rayN`, `Hiddify`, `AmneziaWG`, `Clash/Mihomo`), смотреть открытые локальные прокси-порты, ловить обрыв потока на ~16 КБ и откатывать сеть после неудачных экспериментов.

## Что есть

- Проверка `.zip`, `.bat`, `.ps1`, `.sh` и `hosts` без запуска: считает SHA-256, ищет строки стиллеров, вебхуки, Base64-дропперы, правки Defender и подмену адресов в `hosts`.
- Проверка открытых SOCKS5/HTTP портов (`1080`, `10808`, `10809`, `2080`, `7890`, `7897`, `9050`, `12334`) без пароля и привязки к `0.0.0.0`.
- Замер потока `16 КБ → 64 КБ → 2 МБ` и короткий UDP STUN-запрос (`stun.l.google.com:19302` на Windows). В Linux-скрипте UDP STUN пока не меряется, а Discord RTC и 10-минутный обрыв не измеряются автоматически нигде.
- Снимок и откат `hosts`, системного прокси, DNS и служб WinDivert / nftables.

## Скрипты

Лежат в [`scripts/`](./scripts/), без внешних зависимостей. По одному меню на ОС: диагностика, снимок сети, проверка папок без запуска и откат.

### Windows

Скачай `zond-windows.bat` и `zond-windows.ps1` в одну папку и дважды кликни **`zond-windows.bat`** — откроется меню `[0–4]`.

```powershell
# сверка хэшей
Get-FileHash -Algorithm SHA256 .\scripts\zond-windows.ps1, .\scripts\zond-windows.bat

# запуск без меню (при желании)
.\scripts\zond-windows.ps1 -Mode probe
.\scripts\zond-windows.ps1 -Mode baseline
.\scripts\zond-windows.ps1 -Mode scan -TargetPath "C:\Downloads\zapret"
.\scripts\zond-windows.ps1 -Mode rollback
```

### Linux

Один файл **`zond-linux.sh`** — запусти без флагов, чтобы открыть меню `[0–4]`:

```bash
(cd scripts && sha256sum -c SHA256SUMS.txt)
chmod +x scripts/zond-linux.sh
./scripts/zond-linux.sh
```

Флаги для запуска напрямую: `--probe`, `--save-baseline`, `--scan <путь>`, `--rollback`.

Для честного замера провайдера запускайте диагностику с выключенным VPN/TUN. Разбор и итог выводятся прямо в консоль, а копия `zond-report.json` сохраняется в папку `Загрузки\zond\` (Linux: `~/Downloads/zond/`).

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

## SHA-256 v1.2.3 (`scripts/SHA256SUMS.txt`)

```text
15c1e0b566c6b0c5f503bf5b036f6f1044fecaa27a33a53684cf93b3be67b4b7  zond-windows.ps1
44ce18344b2afe3503fdf6b10094322568d8defa4cd0a728c2b708e0e6768990  zond-windows.bat
50f8121f61c88a3edfc27419408c2d27ba214725860d4d33102e49b4fa685a75  zond-linux.sh
```

## Лицензия

MIT ([`LICENSE`](./LICENSE)).
