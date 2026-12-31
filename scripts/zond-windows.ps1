# zond v1.3 — Windows
# Диагностика зомби-подключений и сети прямо в cmd/PowerShell, снимок, проверка папок и откат.
# Отчёт сохраняется в Загрузки\zond\zond-report.json (+ zond-deep-report.json, zond-kernel-report.json, zond-summary.md).
# Флаги: -Mode probe | full | baseline | scan | rollback | deep | kernel | offline-scan | longstream | fix [-TargetPath "C:\path"] [-DurationSec 180]

param(
  [ValidateSet("menu", "probe", "full", "baseline", "scan", "rollback", "deep", "kernel", "longstream", "fix", "offline-scan")]
  [string]$Mode = "menu",
  [string]$TargetPath = "",
  [int]$DurationSec = 180,
  [switch]$SaveBaseline
)

$ErrorActionPreference = "SilentlyContinue"
$ZondFontOk = $false
if (-not $env:WT_SESSION) {
  try {
    if (-not [Console]::IsOutputRedirected) {
      Add-Type -TypeDefinition @"
using System;
using System.Runtime.InteropServices;
public static class ZondCon {
  [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
  public struct CFI {
    public uint cbSize;
    public uint nFont;
    public short X;
    public short Y;
    public int Family;
    public int Weight;
    [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 32)]
    public string Face;
  }
  [DllImport("kernel32.dll", SetLastError = true)] static extern IntPtr GetStdHandle(int h);
  [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)] static extern bool GetCurrentConsoleFontEx(IntPtr h, bool max, ref CFI f);
  [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)] static extern bool SetCurrentConsoleFontEx(IntPtr h, bool max, ref CFI f);
  [DllImport("kernel32.dll", SetLastError = true)] static extern bool SetConsoleOutputCP(uint cp);
  [DllImport("kernel32.dll", SetLastError = true)] static extern bool SetConsoleCP(uint cp);
  public static bool Fix() {
    IntPtr h = GetStdHandle(-11);
    if (h == IntPtr.Zero || h == new IntPtr(-1)) return false;
    CFI f = new CFI();
    f.cbSize = (uint)Marshal.SizeOf(typeof(CFI));
    if (!GetCurrentConsoleFontEx(h, false, ref f)) return false;
    string fn = (f.Face ?? "").Trim();
    bool good = (f.Family & 4) != 0 && (
      fn.Equals("Consolas", StringComparison.OrdinalIgnoreCase) ||
      fn.Equals("Lucida Console", StringComparison.OrdinalIgnoreCase) ||
      fn.Equals("Cascadia Mono", StringComparison.OrdinalIgnoreCase) ||
      fn.Equals("Cascadia Code", StringComparison.OrdinalIgnoreCase) ||
      fn.Equals("JetBrains Mono", StringComparison.OrdinalIgnoreCase)
    );
    if (!good) {
      f.nFont = 0; f.X = 0; if (f.Y < 14) f.Y = 16; f.Family = 54; f.Weight = 400; f.Face = "Consolas";
      if (!SetCurrentConsoleFontEx(h, false, ref f)) {
        f.Face = "Lucida Console";
        if (!SetCurrentConsoleFontEx(h, false, ref f)) return false;
      }
    }
    SetConsoleOutputCP(65001);
    SetConsoleCP(65001);
    return true;
  }
}
"@ -ErrorAction Stop
      $ZondFontOk = [ZondCon]::Fix()
    }
  } catch {
    $ZondFontOk = $false
  }
}
if ($env:WT_SESSION -or $ZondFontOk) {
  try {
    [Console]::OutputEncoding = [System.Text.Encoding]::UTF8
    [Console]::InputEncoding = [System.Text.Encoding]::UTF8
  } catch {}
} else {
  try {
    chcp.com 866 >$null 2>&1
    [Console]::OutputEncoding = [System.Text.Encoding]::GetEncoding(866)
    [Console]::InputEncoding = [System.Text.Encoding]::GetEncoding(866)
  } catch {}
}

if ($SaveBaseline) { $Mode = "baseline" }

$BackupDir = Join-Path $env:USERPROFILE ".zond\backup"
$HostsPath = Join-Path $env:SystemRoot "System32\drivers\etc\hosts"
$ProxyKey = "HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings"

function Get-ZondOutputDir {
  $Downloads = $null
  try {
    $ShellKey = "HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders"
    $RawDl = (Get-ItemProperty -Path $ShellKey -Name "{374DE290-123F-4565-9164-39C4925E467B}" -ErrorAction SilentlyContinue)."{374DE290-123F-4565-9164-39C4925E467B}"
    if ($RawDl) { $Downloads = [System.Environment]::ExpandEnvironmentVariables($RawDl) }
  } catch {}
  if (-not $Downloads -or -not (Test-Path $Downloads)) {
    $Downloads = Join-Path $env:USERPROFILE "Downloads"
  }
  $OutDir = Join-Path $Downloads "zond"
  New-Item -ItemType Directory -Force -Path $OutDir | Out-Null
  return $OutDir
}

function Hide-ZondUserPath([string]$Text) {
  if (-not $Text) { return "" }
  $Res = $Text
  if ($env:USERPROFILE) { $Res = [Regex]::Replace($Res, [Regex]::Escape($env:USERPROFILE), '<USER_HOME>', 'IgnoreCase') }
  if ($env:USERNAME) {
    $Res = [Regex]::Replace($Res, ('\\' + [Regex]::Escape($env:USERNAME) + '\\'), '\<USER>\', 'IgnoreCase')
    $Res = [Regex]::Replace($Res, ('\\' + [Regex]::Escape($env:USERNAME) + '$'), '\<USER>', 'IgnoreCase')
  }
  if ($env:COMPUTERNAME -and $env:COMPUTERNAME.Length -ge 3) {
    $Res = [Regex]::Replace($Res, ('\b' + [Regex]::Escape($env:COMPUTERNAME) + '\b'), '<HOST>', 'IgnoreCase')
  }
  return $Res
}

# Анимация бегающих точек для шагов [1/5]..[5/5] с итогом ✓ или !
$script:StepCr = [char]13
$script:StepCheck = if ($env:WT_SESSION) { [char]0x2713 } else { [char]0x221A }
function Start-StepDots([string]$Label) {
  $State = [hashtable]::Synchronized(@{ Run = $true; Label = $Label; Cr = $script:StepCr })
  $Ps = $null
  $Handle = $null
  $IsRedirected = $false
  try { $IsRedirected = [Console]::IsOutputRedirected } catch {}
  if (-not $IsRedirected) {
    try {
      [Console]::Write("  $Label   ")
      $Ps = [powershell]::Create()
      [void]$Ps.AddScript({
        param($S)
        $Frames = @(".  ", ".. ", "...", " ..", "  .", "   ")
        $i = 0
        while ($S.Run) {
          try { [Console]::Write($S.Cr + "  " + $S.Label + $Frames[$i % $Frames.Count]) } catch {}
          $i++
          Start-Sleep -Milliseconds 180
        }
      }).AddArgument($State)
      $Handle = $Ps.BeginInvoke()
    } catch {
      try { if ($Ps) { $Ps.Dispose() } } catch {}
      $Ps = $null; $Handle = $null
    }
  }
  return @{ State = $State; Ps = $Ps; Handle = $Handle; Label = $Label; Redirected = $IsRedirected }
}
function Stop-StepDots($Ctx, [bool]$Ok, [string]$Note = "", [string]$FailColor = "Yellow") {
  if ($Ctx -and $Ctx.State) { $Ctx.State.Run = $false }
  if ($Ctx -and $Ctx.Ps -and $Ctx.Handle) {
    try { [void]$Ctx.Handle.AsyncWaitHandle.WaitOne(1200, $false) } catch {}
    try { [void]$Ctx.Ps.EndInvoke($Ctx.Handle) } catch {}
    try { $Ctx.Ps.Dispose() } catch {}
  }
  $Mark = if ($Ok) { $script:StepCheck } else { "!" }
  $Col = if ($Ok) { "Green" } else { $FailColor }
  $Suffix = if ($Note) { " ($Note)" } else { "" }
  $Line = "  $($Ctx.Label) $Mark$Suffix"
  if ($Ctx -and -not $Ctx.Redirected) {
    try { [Console]::Write($script:StepCr) } catch {}
    $Pad = [Math]::Max(0, 74 - $Line.Length)
    Write-Host ($Line + (" " * $Pad)) -ForegroundColor $Col
  } else {
    Write-Host $Line -ForegroundColor $Col
  }
}

function Invoke-ZondBaseline {
  New-Item -ItemType Directory -Force -Path $BackupDir | Out-Null
  $ProxyProps = Get-ItemProperty -Path $ProxyKey
  $ProxyEnabled = [int]($ProxyProps.ProxyEnable)
  $ProxyServer = [string]($ProxyProps.ProxyServer)
  $AutoConfigUrl = [string]($ProxyProps.AutoConfigURL)
  $DnsServers = (Get-DnsClientServerAddress -AddressFamily IPv4 | Where-Object { $_.ServerAddresses.Count -gt 0 } | Select-Object -First 3 -ExpandProperty ServerAddresses) -join ", "
  if (-not $DnsServers) { $DnsServers = "DHCP / auto" }
  $HostsHash = if (Test-Path $HostsPath) { (Get-FileHash -Algorithm SHA256 $HostsPath).Hash.Substring(0, 12) } else { "missing" }
  $HostsLines = if (Test-Path $HostsPath) { (Get-Content $HostsPath | Where-Object { $_ -and -not $_.TrimStart().StartsWith("#") }).Count } else { 0 }
  $WinDivertSvc = Get-Service -Name "WinDivert*","GoodbyeDPI*","zapret*","winws*" -ErrorAction SilentlyContinue
  $WinDivertStatus = if ($WinDivertSvc) { ($WinDivertSvc | ForEach-Object { "$($_.Name)=$($_.Status)" }) -join ", " } else { "none" }

  # Расширенный снимок для точного сравнения «до / после»
  $WinHttpVal = "direct"
  try {
    $WhRaw = (netsh winhttp show proxy 2>&1) -join " "
    if ($WhRaw -and $WhRaw -notmatch "(?i)direct access|прямой доступ") {
      $WinHttpVal = ($WhRaw -replace "\s+", " ").Trim()
    }
  } catch {}
  $EnvList = @()
  foreach ($Ev in @("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY")) {
    $Val = [Environment]::GetEnvironmentVariable($Ev)
    if ($Val) { $EnvList += "$Ev=$Val" }
  }
  $EnvStr = if ($EnvList.Count -gt 0) { $EnvList -join "; " } else { "none" }
  $NrptCount = 0
  try { $NrptCount = @(Get-DnsClientNrptRule -ErrorAction SilentlyContinue).Count } catch {}
  $DefState = "ok"
  try {
    $DefPol = Get-ItemProperty -Path "HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender\Real-Time Protection" -ErrorAction SilentlyContinue
    $DefBasePol = Get-ItemProperty -Path "HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender" -ErrorAction SilentlyContinue
    if (($DefPol -and $DefPol.DisableRealtimeMonitoring -eq 1) -or ($DefBasePol -and $DefBasePol.DisableAntiSpyware -eq 1)) {
      $DefState = "disabled (policy)"
    } else {
      $Mp = Get-MpComputerStatus -ErrorAction SilentlyContinue
      if ($Mp -and -not $Mp.RealTimeProtectionEnabled) { $DefState = "disabled (runtime)" }
    }
  } catch {}
  $SplitCnt = @(Get-NetRoute -AddressFamily IPv4 -ErrorAction SilentlyContinue | Where-Object { $_.DestinationPrefix -in @("0.0.0.0/1", "128.0.0.0/1") }).Count
  $DefGwCnt = @(Get-NetRoute -AddressFamily IPv4 -DestinationPrefix "0.0.0.0/0" -ErrorAction SilentlyContinue).Count
  $RoutesStr = if ($SplitCnt -gt 0) { "split ($SplitCnt), default=$DefGwCnt" } else { "default=$DefGwCnt" }
  $AdaptersStr = (@(Get-NetAdapter -ErrorAction SilentlyContinue | Where-Object { $_.Status -eq "Up" -and ($_.Name -match "(?i)tun|tap|wg|wireguard|amnezia|xray|clash|mihomo|hiddify|nekoray|openvpn|tailscale|zerotier|happ|outline|v2ray" -or $_.InterfaceDescription -match "(?i)wintun|tap-windows|wireguard|tunnel|vpn") } | ForEach-Object { $_.Name }) -join ", ")
  if (-not $AdaptersStr) { $AdaptersStr = "none" }
  $AuthRootTps = @{}
  try { Get-ChildItem "Cert:\LocalMachine\AuthRoot" -ErrorAction SilentlyContinue | ForEach-Object { $AuthRootTps[$_.Thumbprint] = $true } } catch {}
  $RootCertList = @()
  $FlagRe = "(?i)zapret|censor|mitmproxy|fiddler|charles|burp|proxyman|clash|xray|v2ray|stealer|goodbyedpi|russian trusted (root|sub)|mincifry|mincomsvyaz|минкомсвязь|минцифр|нуц|roskazna|казначейство"
  foreach ($Sp in @("Cert:\LocalMachine\Root", "Cert:\CurrentUser\Root")) {
    try {
      Get-ChildItem $Sp -ErrorAction SilentlyContinue | ForEach-Object {
        $Si = "$($_.Subject) $($_.Issuer)"
        if ($Si -match $FlagRe -or ($Sp -eq "Cert:\CurrentUser\Root" -and $AuthRootTps.Count -gt 0 -and -not $AuthRootTps.ContainsKey($_.Thumbprint))) {
          $RootCertList += "$($_.Subject)"
        }
      }
    } catch {}
  }
  $RootCertList = @($RootCertList | Sort-Object -Unique)

  if (Test-Path $HostsPath) { Copy-Item $HostsPath (Join-Path $BackupDir "hosts") -Force }
  $Baseline = [ordered]@{
    savedAt = (Get-Date).ToString("o")
    hostsHash = $HostsHash
    hostsLines = $HostsLines
    proxyEnabled = $ProxyEnabled
    proxyServer = $ProxyServer
    autoConfigUrl = $AutoConfigUrl
    winHttp = $WinHttpVal
    envProxy = $EnvStr
    dnsServers = $DnsServers
    nrptCount = $NrptCount
    winDivert = $WinDivertStatus
    routes = $RoutesStr
    vpnAdapters = $AdaptersStr
    defenderState = $DefState
    rootCerts = $RootCertList
  }
  $BaselineJson = $Baseline | ConvertTo-Json -Depth 4
  [System.IO.File]::WriteAllText((Join-Path $BackupDir "baseline.json"), $BaselineJson, (New-Object System.Text.UTF8Encoding($false)))
  Write-Host ""
  Write-Host "[zond] Снимок сети сохранён: $BackupDir" -ForegroundColor Green
}

function Invoke-ZondProbe {
  $BaseJsonFile = Join-Path $BackupDir "baseline.json"
  if (-not (Test-Path -LiteralPath $BaseJsonFile)) {
    Write-Host "[zond] Снимок сети ещё не создан — сохраняю автоматически..." -ForegroundColor DarkGray
    Invoke-ZondBaseline
  }
  Write-Host ""
  Write-Host "[zond] Проверка сети и зомби-подключений (5-10 сек)..." -ForegroundColor DarkYellow
  New-Item -ItemType Directory -Force -Path $BackupDir | Out-Null

  # 1. hosts + подмена критических доменов
  $HostsHash = if (Test-Path $HostsPath) { (Get-FileHash -Algorithm SHA256 $HostsPath).Hash.Substring(0, 12) } else { "missing" }
  $HostsActiveLines = @()
  if (Test-Path $HostsPath) {
    $HostsActiveLines = @(Get-Content $HostsPath | Where-Object { $_ -and $_.Trim() -and -not $_.TrimStart().StartsWith("#") })
  }
  $HostsLines = $HostsActiveLines.Count
  $HostsHijack = @($HostsActiveLines | Where-Object { $_ -match "\b(sberbank|tbank|tinkoff|gosuslugi|vtb|alfabank|kaspersky|drweb|eset|windowsupdate|virustotal|github\.com|raw\.githubusercontent\.com)\b" })

  # 2. WinINET / PAC AutoConfigURL / ProxyOverride
  $ProxyProps = Get-ItemProperty -Path $ProxyKey
  $ProxyEnabled = [int]($ProxyProps.ProxyEnable)
  $ProxyServer = [string]($ProxyProps.ProxyServer)
  $AutoConfigUrl = [string]($ProxyProps.AutoConfigURL)

  # 3. WinHTTP (невидим в обычных настройках Windows)
  $WinHttpRaw = (netsh winhttp show proxy 2>$null | Out-String)
  $WinHttpDirect = ($WinHttpRaw -match "Direct access|Прямой доступ")
  $WinHttpValue = if ($WinHttpDirect) { "direct" } else { (($WinHttpRaw -split "\r?\n" | Where-Object { $_ -match "Proxy Server|Прокси-сервер" } | Select-Object -First 1) -replace "^[^:]+:\s*", "").Trim() }
  if (-not $WinHttpValue) { $WinHttpValue = "direct" }

  # 4. Переменные окружения прокси (User/Machine/Process)
  $EnvProxies = @()
  foreach ($VarName in @("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY")) {
    foreach ($Scope in @("Process", "User", "Machine")) {
      $Val = [Environment]::GetEnvironmentVariable($VarName, $Scope)
      if ($Val) { $EnvProxies += "$VarName($Scope)=$Val" }
    }
  }
  $EnvProxyText = if ($EnvProxies.Count -gt 0) { ($EnvProxies | Select-Object -Unique) -join "; " } else { "none" }

  # 5. DNS IPv4
  $DnsServers = (Get-DnsClientServerAddress -AddressFamily IPv4 | Where-Object { $_.ServerAddresses.Count -gt 0 } | Select-Object -First 4 -ExpandProperty ServerAddresses) -join ", "
  if (-not $DnsServers) { $DnsServers = "DHCP / auto" }

  # 6. NRPT (правила перехвата DNS от VPN — частая причина ERR_NAME_NOT_RESOLVED)
  $NrptRules = @(Get-DnsClientNrptPolicy -ErrorAction SilentlyContinue)
  $NrptText = if ($NrptRules.Count -gt 0) { "$($NrptRules.Count) правил ($((@($NrptRules | Select-Object -First 2 -ExpandProperty Namespace)) -join ', '))" } else { "none" }

  # 7. Виртуальные адаптеры TUN/TAP/Wintun/WireGuard/VPN
  $VpnAdapters = @(Get-NetAdapter -ErrorAction SilentlyContinue | Where-Object {
    "$($_.Name) $($_.InterfaceDescription)" -match "(?i)tun|tap|wintun|wireguard|amnezia|clash|mihomo|sing-?box|hiddify|v2ray|xray|proton|nekoray|openvpn|tailscale|zerotier|warp|happ"
  })
  $VpnAdapterText = if ($VpnAdapters.Count -gt 0) {
    ($VpnAdapters | ForEach-Object { "$($_.Name) [$($_.Status)]" }) -join ", "
  } else { "none" }

  # 8. Маршруты 0.0.0.0/1, 128.0.0.0/1 и лишние default route
  $SplitRoutes = @(Get-NetRoute -AddressFamily IPv4 -ErrorAction SilentlyContinue | Where-Object {
    $_.DestinationPrefix -eq "0.0.0.0/1" -or $_.DestinationPrefix -eq "128.0.0.0/1"
  })
  $DefaultRoutes = @(Get-NetRoute -AddressFamily IPv4 -DestinationPrefix "0.0.0.0/0" -ErrorAction SilentlyContinue)
  $RouteIssues = @()
  if ($SplitRoutes.Count -gt 0) { $RouteIssues += "split-маршруты ($($SplitRoutes.Count)): $(($SplitRoutes | Select-Object -First 2 | ForEach-Object { $_.DestinationPrefix + '->' + $_.NextHop }) -join ', ')" }
  if ($DefaultRoutes.Count -gt 1) { $RouteIssues += "несколько default-шлюзов ($($DefaultRoutes.Count))" }
  $RouteText = if ($RouteIssues.Count -gt 0) { $RouteIssues -join "; " } else { "ok ($($DefaultRoutes.Count) default)" }

  # 9. Службы обхода и VPN-драйверы
  $BypassSvcs = @(Get-Service -Name "WinDivert*","GoodbyeDPI*","zapret*","winws*","WireGuard*","Amnezia*","Happ*" -ErrorAction SilentlyContinue)
  $WinDivertStatus = if ($BypassSvcs.Count -gt 0) { ($BypassSvcs | ForEach-Object { "$($_.Name)=$($_.Status)" }) -join ", " } else { "none" }
  $WinDivertRunning = [bool]($BypassSvcs | Where-Object { $_.Name -match "WinDivert|GoodbyeDPI|zapret|winws" -and $_.Status -eq "Running" })

  # 10. Активные процессы обхода / VPN + аудит бинарника и удалённого сервера
  $VpnProcs = @(Get-Process -ErrorAction SilentlyContinue | Where-Object {
    $_.ProcessName -match "(?i)^(winws|winws2|goodbyedpi|ciadpi|xray|v2ray|v2rayn|sing-box|hiddify|mihomo|clash|amneziawg|wireguard|nekoray|nekobox|happ|throne|outline|tor|openvpn|ss-local|shadowsocks)"
  })
  $VpnProcNames = if ($VpnProcs.Count -gt 0) { ($VpnProcs | Select-Object -ExpandProperty ProcessName -Unique) -join ", " } else { "none" }

  $ZapretOn = [bool](($VpnProcs | Where-Object { $_.ProcessName -match "(?i)^(winws|winws2)$" }) -or ($BypassSvcs | Where-Object { $_.Name -match "(?i)^(zapret|winws|WinDivert)" -and $_.Status -eq "Running" }))
  $GoodbyeDpiOn = [bool](($VpnProcs | Where-Object { $_.ProcessName -match "(?i)^goodbyedpi$" }) -or ($BypassSvcs | Where-Object { $_.Name -match "(?i)^goodbyedpi" -and $_.Status -eq "Running" }))
  $ByeDpiOn = [bool]($VpnProcs | Where-Object { $_.ProcessName -match "(?i)^ciadpi$" })

  $VpnProcAudit = @()
  $VpnStealerFlags = @()
  $EstablishedAll = @(Get-NetTCPConnection -State Established -ErrorAction SilentlyContinue)

  foreach ($Vp in $VpnProcs) {
    $ExePath = ""
    try { $ExePath = $Vp.Path } catch {}
    if (-not $ExePath) {
      try { $ExePath = (Get-CimInstance Win32_Process -Filter "ProcessId=$($Vp.Id)" -ErrorAction SilentlyContinue).ExecutablePath } catch {}
    }
    $SigStatus = "unknown"
    $ShaShort = "-"
    $InTempPath = $false
    if ($ExePath -and (Test-Path $ExePath)) {
      try {
        $H = (Get-FileHash -Algorithm SHA256 $ExePath -ErrorAction SilentlyContinue).Hash
        if ($H) { $ShaShort = $H.Substring(0, 16) }
      } catch {}
      try {
        $Sig = Get-AuthenticodeSignature -FilePath $ExePath -ErrorAction SilentlyContinue
        if ($Sig) { $SigStatus = [string]$Sig.Status }
      } catch {}
      if ($ExePath -match "(?i)\\(temp|tmp)\\|\\appdata\\local\\temp|\\downloads\\|\\desktop\\") {
        $InTempPath = $true
        $VpnStealerFlags += "Процесс $($Vp.ProcessName) запущен из временной папки/Загрузок ($ExePath)"
      }
      if ($SigStatus -in @("HashMismatch", "UnknownError")) {
        $VpnStealerFlags += "Нарушена цифровая подпись у $($Vp.ProcessName) ($SigStatus)"
      } elseif ($SigStatus -eq "NotSigned" -and $InTempPath) {
        $VpnStealerFlags += "Неподписанный $($Vp.ProcessName) в Temp/Downloads — высокий риск подделки"
      }
    }
    $RemoteEps = @($EstablishedAll | Where-Object {
      $_.OwningProcess -eq $Vp.Id -and $_.RemoteAddress -and $_.RemoteAddress -notin @("127.0.0.1", "::1", "0.0.0.0", "::")
    } | ForEach-Object { "$($_.RemoteAddress):$($_.RemotePort)" } | Select-Object -Unique -First 6)
    $VpnProcAudit += [ordered]@{
      name = $Vp.ProcessName
      pid = $Vp.Id
      path = if ($ExePath) { $ExePath } else { "нет доступа (нужны права админа)" }
      sha256Short = $ShaShort
      signature = $SigStatus
      suspiciousPath = $InTempPath
      remoteEndpoints = $RemoteEps
    }
  }

  # Проверка внешнего (не localhost) прокси/PAC — частый признак MitM / угона трафика
  $ExternalProxyList = @()
  if ($ProxyEnabled -eq 1 -and $ProxyServer) {
    foreach ($Seg in ($ProxyServer -split ";")) {
      $TrimSeg = $Seg.Trim()
      if ($TrimSeg -and ($TrimSeg -notmatch "(?i)(^|=)(127\.0\.0\.1|localhost|\[::1\]|::1)(:|$)")) {
        $ExternalProxyList += "WinINET: $TrimSeg"
      }
    }
  }
  if ($AutoConfigUrl -and ($AutoConfigUrl -notmatch "(?i)^https?://(127\.0\.0\.1|localhost|\[::1\])(:|/)")) {
    $ExternalProxyList += "PAC: $AutoConfigUrl"
  }
  if (-not $WinHttpDirect -and $WinHttpValue -and ($WinHttpValue -notmatch "(?i)(127\.0\.0\.1|localhost|\[::1\])")) {
    $ExternalProxyList += "WinHTTP: $WinHttpValue"
  }
  foreach ($Ep in $EnvProxies) {
    if ($Ep -notmatch "(?i)(127\.0\.0\.1|localhost|\[::1\])") {
      $ExternalProxyList += "Env: $Ep"
    }
  }
  if ($ExternalProxyList.Count -gt 0) {
    $VpnStealerFlags += "Трафик направлен на внешний прокси/PAC: $($ExternalProxyList -join '; ')"
  }

  # Проверка состояния Windows Defender (живой индикатор фейка Zapret 2 GUI)
  $DefenderDisabled = $false
  $DefenderState = "ok"
  try {
    $MpStatus = Get-MpComputerStatus -ErrorAction SilentlyContinue
    if ($MpStatus -and $MpStatus.RealTimeProtectionEnabled -eq $false) {
      $DefenderDisabled = $true
      $DefenderState = "ВЫКЛЮЧЕНА защита в реальном времени"
    }
  } catch {}
  foreach ($DefKey in @("HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender", "HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender\Real-Time Protection")) {
    if (Test-Path $DefKey) {
      $Props = Get-ItemProperty -Path $DefKey -ErrorAction SilentlyContinue
      if ($Props.DisableAntiSpyware -eq 1 -or $Props.DisableRealtimeMonitoring -eq 1) {
        $DefenderDisabled = $true
        $DefenderState = "ОТКЛЮЧЁН через политику реестра ($DefKey)"
      }
    }
  }
  if ($DefenderDisabled) {
    $VpnStealerFlags += "Windows Defender: $DefenderState"
  }

  # Подозрительные записи автозагрузки (Temp/AppData/vbs/hta/скрытый PS)
  $SuspiciousAutorun = @()
  foreach ($RunKey in @("HKCU:\Software\Microsoft\Windows\CurrentVersion\Run", "HKCU:\Software\Microsoft\Windows\CurrentVersion\RunOnce", "HKLM:\Software\Microsoft\Windows\CurrentVersion\Run")) {
    if (Test-Path $RunKey) {
      $RunObj = Get-ItemProperty -Path $RunKey -ErrorAction SilentlyContinue
      if ($RunObj) {
        $RunObj.PSObject.Properties | Where-Object { $_.Name -notmatch "^PS" } | ForEach-Object {
          $CmdVal = [string]$_.Value
          if ($CmdVal -match "(?i)(\\temp\\|\\appdata\\local\\temp|\\appdata\\roaming\\.*\.(vbs|hta|js|ps1)|mshta|wscript|cscript|-w(indowstyle)?\s+hidden|-enc(odedcommand)?\s+|loop-uh|censorliber)") {
            $SuspiciousAutorun += "$($_.Name) -> $CmdVal"
          }
        }
      }
    }
  }
  if ($SuspiciousAutorun.Count -gt 0) {
    $VpnStealerFlags += "Подозрительная автозагрузка ($($SuspiciousAutorun.Count) шт.)"
  }

  # 11. Нежелательные и подозрительные корневые сертификаты (MitM / НУЦ Минцифры / Zapret 2 GUI)
  $AuthRootThumbs = @{}
  Get-ChildItem -Path "Cert:\LocalMachine\AuthRoot" -ErrorAction SilentlyContinue | ForEach-Object {
    if ($_.Thumbprint) { $AuthRootThumbs[$_.Thumbprint] = $true }
  }
  $FlaggedCaRe = "(?i)zapret|censor|mitmproxy|fiddler|charles|burp|proxyman|clash|xray|v2ray|stealer|goodbyedpi|russian trusted (root|sub)|mincifry|mincomsvyaz|минкомсвязь|минцифр|нуц|roskazna|казначейство"
  $TrustedCaRe = "(?i)microsoft|digicert|globalsign|sectigo|comodo|verisign|entrust|baltimore|amazon|google|isrg|let's encrypt|godaddy|go daddy|thawte|symantec|geotrust|starfield|usertrust|addtrust|cybertrust|identrust|quovadis|actalis|buypass|ssl\.com|certainly|gts root|securetrust|certum|unizeto|trustwave|swisssign|d-trust|telesec|telekom|harica|affirmtrust|telia|oiste|wisekey|emsign|secom|netlock|twca|cfca|gdca|microsec|e-tugra|camerfirma|izenpe|aaa certificate|dst root|startcom|xramp|disig"
  $SuspiciousCerts = @()
  foreach ($StorePath in @("Cert:\LocalMachine\Root", "Cert:\CurrentUser\Root")) {
    Get-ChildItem -Path $StorePath -ErrorAction SilentlyContinue | Where-Object {
      $SubjIss = "$($_.Subject) $($_.Issuer)"
      $KeywordHit = ($SubjIss -match $FlaggedCaRe)
      $InWindowsAuthRoot = ($_.Thumbprint -and $AuthRootThumbs.ContainsKey($_.Thumbprint))
      $UserNonMs = ($StorePath -eq "Cert:\CurrentUser\Root" -and -not $InWindowsAuthRoot -and $SubjIss -notmatch $TrustedCaRe)
      $KeywordHit -or $UserNonMs
    } | ForEach-Object {
      $TagMincifry = if ("$($_.Subject) $($_.Issuer)" -match "(?i)russian trusted|mincifry|mincomsvyaz|минкомсвязь|минцифр|нуц|roskazna|казначейство") { " [Минцифры/НУЦ]" } else { "" }
      $SuspiciousCerts += "$($StorePath.Split('\')[1])$($TagMincifry): $($_.Subject)"
    }
  }
  $SuspiciousCerts = @($SuspiciousCerts | Select-Object -Unique)
  $CertText = if ($SuspiciousCerts.Count -gt 0) { ($SuspiciousCerts | Select-Object -First 3) -join "; " } else { "clean" }
  if ($SuspiciousCerts.Count -gt 0) {
    $VpnStealerFlags += "Нестандартный Root CA (риск перехвата HTTPS): $CertText"
  }

  # 12. Расширенный список локальных прокси-портов (21 порт)
  $TargetPorts = @(1080, 1081, 1082, 10800, 10808, 10809, 10810, 2080, 2081, 3128, 7890, 7891, 7897, 8080, 8118, 8888, 9050, 9051, 12334, 20808, 20809)
  $OpenPorts = @()
  Get-NetTCPConnection -State Listen -ErrorAction SilentlyContinue | Where-Object { $TargetPorts -contains $_.LocalPort } | ForEach-Object {
    $Proc = Get-Process -Id $_.OwningProcess -ErrorAction SilentlyContinue
    $OpenPorts += [ordered]@{
      port = $_.LocalPort
      bindAddress = $_.LocalAddress
      processName = if ($Proc) { $Proc.ProcessName } else { "PID:$($_.OwningProcess)" }
      authRequired = $false
    }
  }

  # 13. Античиты
  $AntiCheats = @()
  foreach ($AcName in @("Vanguard", "FACEIT", "EasyAntiCheat", "BattlEye")) {
    $Found = (Get-Service -Name "*$AcName*" -ErrorAction SilentlyContinue) -or (Get-Process -Name "*$AcName*" -ErrorAction SilentlyContinue)
    if ($Found) {
      $AntiCheats += [ordered]@{ name = $AcName; detected = $true }
    }
  }

  $BaselinePath = Join-Path $BackupDir "baseline.json"
  $Base = if (Test-Path $BaselinePath) { Get-Content $BaselinePath -Raw | ConvertFrom-Json } else { $null }

  $Diff = @()
  $Diff += [ordered]@{
    area = "hosts"; label = "Файл hosts"
    before = if ($Base) { "SHA:$($Base.hostsHash) ($($Base.hostsLines) стр.)" } else { "нет снимка" }
    after = if ($HostsHijack.Count -gt 0) { "SHA:$HostsHash ($HostsLines стр., ПОДМЕНА: $($HostsHijack.Count))" } else { "SHA:$HostsHash ($HostsLines стр.)" }
    status = if ($HostsHijack.Count -gt 0 -or $HostsLines -gt 12) { "conflict" } elseif ($Base -and $Base.hostsHash -ne $HostsHash) { "changed" } else { "ok" }
    culpritHint = if ($HostsHijack.Count -gt 0) { "В hosts подменены банки, Госуслуги, антивирусы или GitHub!" } elseif ($Base -and $Base.hostsHash -ne $HostsHash) { "Файл hosts изменён после снимка." } else { "Чисто." }
  }
  $Diff += [ordered]@{
    area = "proxy"; label = "Прокси WinINET"
    before = if ($Base) { "ProxyEnable=$($Base.proxyEnabled) $($Base.proxyServer)" } else { "ProxyEnable=0" }
    after = "ProxyEnable=$ProxyEnabled $ProxyServer".Trim()
    status = if ($ProxyEnabled -eq 1 -and $OpenPorts.Count -eq 0) { "conflict" } elseif ($ExternalProxyList | Where-Object { $_ -like "WinINET:*" }) { "conflict" } elseif ($ProxyEnabled -eq 1) { "changed" } else { "ok" }
    culpritHint = if ($ProxyEnabled -eq 1 -and $OpenPorts.Count -eq 0) { "Зомби-прокси: включён, но локальный порт не слушается." } else { "Выключен или клиент запущен." }
  }
  $Diff += [ordered]@{
    area = "proxy"; label = "PAC / AutoConfigURL"
    before = if ($Base -and $Base.autoConfigUrl) { $Base.autoConfigUrl } else { "none" }
    after = if ($AutoConfigUrl) { $AutoConfigUrl } else { "none" }
    status = if ($AutoConfigUrl) { "conflict" } else { "ok" }
    culpritHint = "Скрытый сценарий автонастройки прокси (часто остаётся после VPN/вирусов)."
  }
  $Diff += [ordered]@{
    area = "proxy"; label = "Прокси WinHTTP"
    before = "direct"
    after = $WinHttpValue
    status = if (-not $WinHttpDirect) { "changed" } else { "ok" }
    culpritHint = "Системный прокси служб Windows (сброс: netsh winhttp reset proxy)."
  }
  $Diff += [ordered]@{
    area = "proxy"; label = "Env-прокси (HTTP/HTTPS/ALL)"
    before = "none"
    after = $EnvProxyText
    status = if ($EnvProxies.Count -gt 0) { "changed" } else { "ok" }
    culpritHint = "Переменные окружения могут ломать терминал, git и загрузчики."
  }
  $Diff += [ordered]@{
    area = "dns"; label = "DNS-серверы (IPv4)"
    before = if ($Base) { $Base.dnsServers } else { "DHCP / auto" }
    after = $DnsServers
    status = if ($Base -and $Base.dnsServers -ne $DnsServers) { "changed" } else { "ok" }
    culpritHint = "Сравните DNS с настройками роутера."
  }
  $Diff += [ordered]@{
    area = "dns"; label = "NRPT-политики DNS"
    before = "none"
    after = $NrptText
    status = if ($NrptRules.Count -gt 0) { "conflict" } else { "ok" }
    culpritHint = "Остаточные NRPT-правила от VPN ломают резолв доменов."
  }
  $Diff += [ordered]@{
    area = "routes"; label = "Маршруты IPv4 (split/default)"
    before = "ok"
    after = $RouteText
    status = if ($SplitRoutes.Count -gt 0) { "changed" } else { "ok" }
    culpritHint = "Если VPN выключен, split-маршруты 0.0.0.0/1 и 128.0.0.0/1 — хвост туннеля."
  }
  $Diff += [ordered]@{
    area = "adapters"; label = "TUN/TAP/VPN-адаптеры"
    before = "none"
    after = $VpnAdapterText
    status = if ($VpnAdapters | Where-Object { $_.Status -eq "Up" }) { "changed" } else { "ok" }
    culpritHint = "Виртуальные адаптеры VPN/TUN (проверь, должны ли быть включены)."
  }
  $Diff += [ordered]@{
    area = "services"; label = "Службы перехвата / VPN"
    before = if ($Base) { $Base.winDivert } else { "none" }
    after = $WinDivertStatus
    status = if ($WinDivertRunning) { "changed" } else { "ok" }
    culpritHint = "Останавливай WinDivert перед Vanguard / FACEIT."
  }
  $Diff += [ordered]@{
    area = "certs"; label = "Корневые сертификаты (MitM)"
    before = "clean"
    after = $CertText
    status = if ($SuspiciousCerts.Count -gt 0) { "conflict" } else { "ok" }
    culpritHint = "Подозрительные Root CA могут расшифровывать HTTPS-трафик."
  }
  $Diff += [ordered]@{
    area = "security"; label = "Windows Defender"
    before = "ok"
    after = $DefenderState
    status = if ($DefenderDisabled) { "conflict" } else { "ok" }
    culpritHint = "Отключение Defender через реестр — главный признак фейка Zapret 2 GUI."
  }

  try {
    [System.Net.ServicePointManager]::SecurityProtocol = [System.Net.ServicePointManager]::SecurityProtocol -bor [System.Net.SecurityProtocolType]::Tls12
  } catch {}

  function Resolve-Ipv4Fast([string]$HostName, [int]$TimeoutMs = 2000) {
    try {
      $Ar = [System.Net.Dns]::BeginGetHostAddresses($HostName, $null, $null)
      if (-not $Ar.AsyncWaitHandle.WaitOne($TimeoutMs, $false)) { return @() }
      $Addrs = [System.Net.Dns]::EndGetHostAddresses($Ar)
      return @($Addrs | Where-Object { $_.AddressFamily -eq "InterNetwork" } | ForEach-Object { $_.IPAddressToString })
    } catch {
      return @()
    }
  }

  function Test-HostOk([string]$Url) {
    try {
      $Uri = [System.Uri]$Url
      $Ips = Resolve-Ipv4Fast $Uri.Host 2000
      if ($Ips.Count -eq 0) { return @{ ok = $false; ms = $null; code = $null } }
      $Sw = [System.Diagnostics.Stopwatch]::StartNew()
      $Req = [System.Net.HttpWebRequest]::Create($Url)
      $Req.Method = "HEAD"
      $Req.Timeout = 2500
      $Req.ReadWriteTimeout = 2500
      $Req.KeepAlive = $false
      $Req.AllowAutoRedirect = $true
      $Req.UserAgent = "zond/1.3"
      $Ar = $Req.BeginGetResponse($null, $null)
      if (-not $Ar.AsyncWaitHandle.WaitOne(2800, $false)) {
        try { $Req.Abort() } catch {}
        return @{ ok = $false; ms = $null; code = $null }
      }
      $Resp = $Req.EndGetResponse($Ar)
      $Sw.Stop()
      $Code = [int]$Resp.StatusCode
      $Resp.Close()
      return @{ ok = ($Code -lt 500); ms = [int]$Sw.ElapsedMilliseconds; code = $Code }
    } catch {
      $Code = $null
      try { if ($_.Exception.InnerException -and $_.Exception.InnerException.Response) { $Code = [int]$_.Exception.InnerException.Response.StatusCode } elseif ($_.Exception.Response) { $Code = [int]$_.Exception.Response.StatusCode } } catch {}
      if ($Code -and $Code -lt 500) {
        return @{ ok = $true; ms = $null; code = $Code }
      }
      return @{ ok = $false; ms = $null; code = $Code }
    }
  }

  function Test-TlsPort([string]$HostName, [int]$Port) {
    $Client = $null
    $Ssl = $null
    try {
      $Ips = Resolve-Ipv4Fast $HostName 2000
      if ($Ips.Count -eq 0) { return @{ ok = $false; ms = $null } }
      $TargetIp = [System.Net.IPAddress]::Parse($Ips[0])
      $Sw = [System.Diagnostics.Stopwatch]::StartNew()
      $Client = New-Object System.Net.Sockets.TcpClient
      $Ar = $Client.BeginConnect($TargetIp, $Port, $null, $null)
      if (-not $Ar.AsyncWaitHandle.WaitOne(2200, $false)) { return @{ ok = $false; ms = $null } }
      $Client.EndConnect($Ar)
      $Ssl = New-Object System.Net.Security.SslStream($Client.GetStream(), $false)
      $Ssl.ReadTimeout = 2500
      $Ssl.WriteTimeout = 2500
      $TlsAr = $Ssl.BeginAuthenticateAsClient($HostName, $null, $null)
      if (-not $TlsAr.AsyncWaitHandle.WaitOne(2500, $false)) {
        try { $Client.Close() } catch {}
        return @{ ok = $false; ms = $null }
      }
      $Ssl.EndAuthenticateAsClient($TlsAr)
      $Sw.Stop()
      return @{ ok = $true; ms = [int]$Sw.ElapsedMilliseconds }
    } catch {
      return @{ ok = $false; ms = $null }
    } finally {
      if ($Ssl) { try { $Ssl.Close() } catch {} }
      if ($Client) { try { $Client.Close() } catch {} }
    }
  }

  function Invoke-StunProbe([string]$HostName, [int]$Port) {
    $Ips = Resolve-Ipv4Fast $HostName 2000
    if ($Ips.Count -eq 0) { return @{ ok = $false; server = "$($HostName):$Port"; ms = $null; mappedIp = $null } }
    $Ep = New-Object System.Net.IPEndPoint([System.Net.IPAddress]::Parse($Ips[0]), $Port)
    for ($Attempt = 1; $Attempt -le 2; $Attempt++) {
      $UdpClient = $null
      try {
        $UdpClient = New-Object System.Net.Sockets.UdpClient
        $UdpClient.Client.SendTimeout = 1500
        $UdpClient.Client.ReceiveTimeout = 1800
        $StunReq = New-Object byte[] 20
        $StunReq[0] = 0x00; $StunReq[1] = 0x01
        $StunReq[4] = 0x21; $StunReq[5] = 0x12; $StunReq[6] = 0xA4; $StunReq[7] = 0x42
        [System.Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($StunReq, 8, 12)
        $Sw = [System.Diagnostics.Stopwatch]::StartNew()
        [void]$UdpClient.Send($StunReq, $StunReq.Length, $Ep)
        $RemoteEp = New-Object System.Net.IPEndPoint([System.Net.IPAddress]::Any, 0)
        $RespBytes = $UdpClient.Receive([ref]$RemoteEp)
        $Sw.Stop()
        if ($RespBytes.Length -ge 20 -and $RespBytes[0] -eq 0x01 -and $RespBytes[1] -eq 0x01) {
        $MappedIp = $null
        $Magic = @(0x21, 0x12, 0xA4, 0x42)
        $Idx = 20
        while ($Idx + 4 -le $RespBytes.Length) {
          $AType = ($RespBytes[$Idx] -shl 8) -bor $RespBytes[$Idx + 1]
          $ALen = ($RespBytes[$Idx + 2] -shl 8) -bor $RespBytes[$Idx + 3]
          if ($Idx + 4 + $ALen -gt $RespBytes.Length) { break }
          if ($AType -eq 0x0020 -and $ALen -ge 8 -and $RespBytes[$Idx + 5] -eq 0x01) {
            $Octs = for ($k = 0; $k -lt 4; $k++) { $RespBytes[$Idx + 8 + $k] -bxor $Magic[$k] }
            $MappedIp = ($Octs -join ".")
            break
          } elseif ($AType -eq 0x0001 -and $ALen -ge 8 -and $RespBytes[$Idx + 5] -eq 0x01 -and -not $MappedIp) {
            $MappedIp = "$($RespBytes[$Idx + 8]).$($RespBytes[$Idx + 9]).$($RespBytes[$Idx + 10]).$($RespBytes[$Idx + 11])"
          }
          $Idx += 4 + (($ALen + 3) -band -4)
        }
          return @{ ok = $true; server = "$($HostName):$Port"; ms = [int]$Sw.ElapsedMilliseconds; mappedIp = $MappedIp }
        }
      } catch {
      } finally {
        if ($UdpClient) { try { $UdpClient.Close() } catch {} }
      }
    }
    return @{ ok = $false; server = "$($HostName):$Port"; ms = $null; mappedIp = $null }
  }

  # Проверка DNS-ответов (подмена 127.0.0.1/0.0.0.0, Fake-IP и сверка UDP-53 против DoH)
  function Resolve-DohIpv4([string]$Domain) {
    foreach ($Prov in @(
      @{ Name = "cloudflare"; Url = "https://cloudflare-dns.com/dns-query?name=$Domain&type=A" },
      @{ Name = "google"; Url = "https://dns.google/resolve?name=$Domain&type=A" }
    )) {
      try {
        $ReqD = [System.Net.HttpWebRequest]::Create($Prov.Url)
        $ReqD.Timeout = 2500
        $ReqD.Headers.Add("Accept", "application/dns-json")
        $ReqD.UserAgent = "zond/1.3"
        $RespD = $ReqD.GetResponse()
        if ([int]$RespD.StatusCode -eq 200) {
          $SrD = New-Object System.IO.StreamReader($RespD.GetResponseStream())
          $BodyD = $SrD.ReadToEnd()
          $SrD.Close()
          $RespD.Close()
          $JsonD = $BodyD | ConvertFrom-Json
          $AnsIps = @()
          if ($JsonD -and $JsonD.Answer) {
            foreach ($An in $JsonD.Answer) {
              if ($An.type -eq 1 -and $An.data -match '^\d{1,3}(\.\d{1,3}){3}$') {
                $AnsIps += [string]$An.data
              }
            }
          }
          if ($AnsIps.Count -gt 0) {
            return @{ ok = $true; source = $Prov.Name; ips = @($AnsIps | Select-Object -Unique) }
          }
        } else {
          $RespD.Close()
        }
      } catch {}
    }
    return @{ ok = $false; source = ""; ips = @() }
  }

  $Step1 = Start-StepDots "[1/5] DNS и сверка с DoH"
  $DnsCheckLines = @()
  $DnsVsDoh = @()
  $DnsSinkhole = $false
  $DnsFakeIp = $false
  $DnsSpoofWarn = $false
  $DnsFailCount = 0
  $DnsCheckDomains = @("ya.ru", "discord.com", "github.com", "youtube.com")
  foreach ($Dom in $DnsCheckDomains) {
    $Ips = @(Resolve-Ipv4Fast $Dom 2000 | Select-Object -First 4)
    $DohRes = Resolve-DohIpv4 $Dom
    if ($Ips.Count -gt 0) {
      $IpShow = ($Ips | Select-Object -First 2) -join ", "
      $Tag = "ok"
      $CmpStatus = "ok"
      if ($Ips | Where-Object { $_ -eq "127.0.0.1" -or $_ -eq "0.0.0.0" }) {
        $Tag = "[!] ПОДМЕНА DNS (sinkhole)"
        $CmpStatus = "sinkhole"
        $DnsSinkhole = $true
      } elseif ($Ips | Where-Object { $_ -match "^(198\.18\.|172\.19\.0\.)" }) {
        $Tag = "Fake-IP (VPN/TUN)"
        $CmpStatus = "fake_ip"
        $DnsFakeIp = $true
      } elseif ($DohRes.ok) {
        $ExactMatch = $false
        $SubnetMatch = $false
        foreach ($Si in $Ips) {
          $Sp = ($Si -split "\.")[0..1] -join "."
          foreach ($Di in $DohRes.ips) {
            if ($Si -eq $Di) { $ExactMatch = $true }
            $Dp = ($Di -split "\.")[0..1] -join "."
            if ($Sp -eq $Dp) { $SubnetMatch = $true }
          }
        }
        if ($ExactMatch) {
          $Tag = "OK (совпадает с DoH)"
          $CmpStatus = "match"
        } elseif ($SubnetMatch) {
          $Tag = "OK (та же подсеть /16, DoH: $($DohRes.source))"
          $CmpStatus = "match_subnet"
        } else {
          $DohShow = ($DohRes.ips | Select-Object -First 2) -join ", "
          $Tag = "[~] РАСХОЖДЕНИЕ с DoH (система: $IpShow | DoH $($DohRes.source): $DohShow)"
          $CmpStatus = "mismatch"
          $DnsSpoofWarn = $true
        }
      } else {
        $Tag = "ok (DoH недоступен для сверки)"
        $CmpStatus = "doh_unavailable"
      }
      $DnsCheckLines += "  $Dom -> $IpShow ($Tag)"
      $DnsVsDoh += [ordered]@{
        domain = $Dom
        systemIps = $Ips
        dohIps = $DohRes.ips
        dohSource = $DohRes.source
        status = $CmpStatus
        note = $Tag
      }
    } else {
      $DnsFailCount++
      $DohNote = if ($DohRes.ok) { " (DoH $($DohRes.source): $(($DohRes.ips | Select-Object -First 2) -join ', '))" } else { "" }
      $DnsCheckLines += "  $Dom -> не резолвится (таймаут)$DohNote"
      $DnsVsDoh += [ordered]@{
        domain = $Dom
        systemIps = @()
        dohIps = $DohRes.ips
        dohSource = $DohRes.source
        status = if ($DohRes.ok) { "system_fail" } else { "fail" }
        note = "не резолвится$DohNote"
      }
    }
  }

  # Реальный DNS-резолвер (whoami.akamai.net возвращает IP рекурсивного DNS)
  $ResolverIp = $null
  $ResIps = @(Resolve-Ipv4Fast "whoami.akamai.net" 2000 | Select-Object -First 1)
  if ($ResIps.Count -gt 0) { $ResolverIp = $ResIps[0] }

  # DoH (Windows 11 + политики браузеров) и Smart Multi-Homed Name Resolution
  $DohText = "н/д"
  $BrowserDohList = @()
  $SmartMultiDisabled = $false
  try {
    $Doh = @(Get-DnsClientDohServerAddress -ErrorAction SilentlyContinue | Where-Object { $_.DohTemplate -and $_.AutoUpgrade })
    if ($Doh.Count -gt 0) { $DohText = "вкл ($($Doh.Count) серв.)" } else { $DohText = "выкл/авто" }
  } catch {}
  try {
    $Smr = Get-ItemProperty -Path "HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient" -ErrorAction SilentlyContinue
    if ($Smr -and $Smr.DisableSmartNameResolution -eq 1) { $SmartMultiDisabled = $true }
  } catch {}
  try {
    $PolMap = @(
      @{ Name = "Chrome"; Path = "HKLM:\SOFTWARE\Policies\Google\Chrome" },
      @{ Name = "Edge"; Path = "HKLM:\SOFTWARE\Policies\Microsoft\Edge" },
      @{ Name = "Brave"; Path = "HKLM:\SOFTWARE\Policies\BraveSoftware\Brave" }
    )
    foreach ($Pm in $PolMap) {
      $Pv = Get-ItemProperty -Path $Pm.Path -ErrorAction SilentlyContinue
      if ($Pv -and $Pv.DnsOverHttpsMode) { $BrowserDohList += "$($Pm.Name)=$($Pv.DnsOverHttpsMode)" }
    }
    $FfPol = Get-ItemProperty -Path "HKLM:\SOFTWARE\Policies\Mozilla\Firefox\DNSOverHTTPS" -ErrorAction SilentlyContinue
    if ($FfPol -and $null -ne $FfPol.Enabled) { $BrowserDohList += "Firefox=$(if ($FfPol.Enabled -eq 1) { 'on' } else { 'off' })" }
  } catch {}
  $BrowserDohText = if ($BrowserDohList.Count -gt 0) { $BrowserDohList -join ", " } else { "по умолчанию" }

  # IPv6 маршрут (утечка при активном VPN — игнорируем маршруты, идущие через TUN/TAP/WireGuard)
  $Ipv6Default = @(Get-NetRoute -AddressFamily IPv6 -DestinationPrefix "::/0" -ErrorAction SilentlyContinue | Where-Object {
    $_.NextHop -and $_.NextHop -ne "::" -and $_.InterfaceAlias -notmatch "(?i)(tun|tap|wg|wireguard|wintun|amnezia|tailscale|zerotier|sing|clash|mihomo|vpn|utun)"
  })
  $Ipv6Active = ($Ipv6Default.Count -gt 0)
  if ($DnsSinkhole) {
    Stop-StepDots $Step1 $false "подмена DNS" "Red"
  } elseif ($DnsFailCount -gt 0) {
    Stop-StepDots $Step1 $false "не ответил $DnsFailCount из $($DnsCheckDomains.Count) доменов" "Yellow"
  } elseif ($DnsSpoofWarn) {
    Stop-StepDots $Step1 $false "расхождение DNS с DoH" "Yellow"
  } else {
    Stop-StepDots $Step1 $true
  }

  $Step2 = Start-StepDots "[2/5] Доступность сервисов и Discord RTC"
  $Yandex = Test-HostOk "https://ya.ru"
  $Gosuslugi = Test-HostOk "https://www.gosuslugi.ru"
  $Steam = Test-HostOk "https://store.steampowered.com"
  $GitHub = Test-HostOk "https://github.com"
  $DiscordGw = Test-HostOk "https://discord.com/api/v10/gateway"
  $DiscordMedia = Test-TlsPort "latency.discord.media" 443
  $DiscordGwTls = Test-TlsPort "gateway.discord.gg" 443

  $Collateral = @(
    [ordered]@{ service = "Яндекс"; category = "gov"; directOk = $true; currentOk = $Yandex.ok; latencyMs = $Yandex.ms; note = if ($Yandex.ok) { "Базовый РФ-доступ OK" } else { "Нет ответа — проблема с сетью или DNS" } },
    [ordered]@{ service = "Госуслуги"; category = "gov"; directOk = $true; currentOk = $Gosuslugi.ok; latencyMs = $Gosuslugi.ms; note = if ($Gosuslugi.ok) { "Доступно напрямую" } else { "Не отвечает — проверьте hosts/прокси/NRPT" } },
    [ordered]@{ service = "Steam Store"; category = "gaming"; directOk = $true; currentOk = $Steam.ok; latencyMs = $Steam.ms; note = if ($Steam.ok) { "Доступно" } else { "Таймаут или сбой маршрута" } },
    [ordered]@{ service = "GitHub"; category = "media"; directOk = $true; currentOk = $GitHub.ok; latencyMs = $GitHub.ms; note = if ($GitHub.ok) { "Доступно" } else { "Таймаут или фильтрация" } },
    [ordered]@{ service = "Discord API"; category = "voice"; directOk = $true; currentOk = $DiscordGw.ok; latencyMs = $DiscordGw.ms; note = if ($DiscordGw.ok) { "Gateway HTTPS отвечает" } else { "Заблокирован или таймаут" } },
    [ordered]@{ service = "Discord Media"; category = "voice"; directOk = $true; currentOk = $DiscordMedia.ok; latencyMs = $DiscordMedia.ms; note = if ($DiscordMedia.ok) { "TLS 443 на latency.discord.media OK" } else { "Нет TLS до голосового края Discord" } }
  )
  $SvcFails = @($Collateral | Where-Object { -not $_.currentOk }).Count
  if (-not $DiscordGwTls.ok) { $SvcFails++ }
  if ($SvcFails -gt 0) {
    Stop-StepDots $Step2 $false "ошибок: $SvcFails" "Yellow"
  } else {
    Stop-StepDots $Step2 $true
  }

  $Step3 = Start-StepDots "[3/5] Поток 2 МБ (Cloudflare, лимит 6.5 сек)"
  $Stages = @()
  $TestUrl = "https://speed.cloudflare.com/__down?bytes=2097152"
  $Req = $null; $Res = $null; $Stream = $null
  try {
    $CfIps = Resolve-Ipv4Fast "speed.cloudflare.com" 2000
    if ($CfIps.Count -eq 0) { throw "DNS timeout" }
    $Req = [System.Net.HttpWebRequest]::Create($TestUrl)
    $Req.Timeout = 4000
    $Req.ReadWriteTimeout = 3000
    $Req.KeepAlive = $false
    $Req.UserAgent = "zond/1.3"
    $Sw = [System.Diagnostics.Stopwatch]::StartNew()
    $RespAr = $Req.BeginGetResponse($null, $null)
    if (-not $RespAr.AsyncWaitHandle.WaitOne(3500, $false)) {
      try { $Req.Abort() } catch {}
      throw "Response timeout"
    }
    $Res = $Req.EndGetResponse($RespAr)
    $Stream = $Res.GetResponseStream()
    $Buf = New-Object byte[] 16384
    $Total = 0
    $Mark16 = $null; $Mark64 = $null; $Mark2m = $null
    while ($Total -lt 2097152) {
      if ($Sw.ElapsedMilliseconds -gt 6500) { break }
      $ReadAr = $Stream.BeginRead($Buf, 0, $Buf.Length, $null, $null)
      if (-not $ReadAr.AsyncWaitHandle.WaitOne(2500, $false)) {
        try { $Req.Abort() } catch {}
        break
      }
      $Read = $Stream.EndRead($ReadAr)
      if ($Read -le 0) { break }
      $Total += $Read
      if (-not $Mark16 -and $Total -ge 16384) { $Mark16 = [int]$Sw.ElapsedMilliseconds }
      if (-not $Mark64 -and $Total -ge 65536) { $Mark64 = [int]$Sw.ElapsedMilliseconds }
    }
    if ($Total -ge 2097152) { $Mark2m = [int]$Sw.ElapsedMilliseconds }
    $Sw.Stop()
    $Stages += [ordered]@{ stage = "0_tcp"; label = "TCP + TLS"; bytesTarget = 1; bytesReceived = if ($Total -gt 0) { 1 } else { 0 }; latencyMs = $Mark16; status = if ($Total -gt 0) { "ok" } else { "timeout" }; note = "Рукопожатие" }
    $Stages += [ordered]@{ stage = "16kb"; label = "16 КБ"; bytesTarget = 16384; bytesReceived = [Math]::Min($Total, 16384); latencyMs = $Mark16; status = if ($Total -ge 16384) { "ok" } else { "stall" }; note = "Порог заморозки ТСПУ" }
    $Stages += [ordered]@{ stage = "64kb"; label = "64 КБ"; bytesTarget = 65536; bytesReceived = [Math]::Min($Total, 65536); latencyMs = $Mark64; status = if ($Total -ge 65536) { "ok" } else { "stall" }; note = "Устойчивость потока" }
    $Stages += [ordered]@{ stage = "2mb"; label = "2 МБ"; bytesTarget = 2097152; bytesReceived = $Total; latencyMs = $Mark2m; status = if ($Total -ge 2097152) { "ok" } else { "stall" }; note = "Полный отрезок" }
  } catch {
    $Stages += [ordered]@{ stage = "0_tcp"; label = "TCP + TLS"; bytesTarget = 1; bytesReceived = 0; latencyMs = $null; status = "timeout"; note = "Нет ответа / таймаут" }
    $Stages += [ordered]@{ stage = "16kb"; label = "16 КБ"; bytesTarget = 16384; bytesReceived = 0; latencyMs = $null; status = "stall"; note = "Обрыв до 16 КБ" }
  } finally {
    if ($Stream) { try { $Stream.Close() } catch {} }
    if ($Res) { try { $Res.Close() } catch {} }
    if ($Req) { try { $Req.Abort() } catch {} }
  }

  $Step3Ok = ($Stages.Count -gt 0 -and -not ($Stages | Where-Object { $_.status -ne "ok" }))
  if ($Step3Ok) {
    Stop-StepDots $Step3 $true
  } else {
    Stop-StepDots $Step3 $false "обрыв или таймаут" "Yellow"
  }

  # UDP STUN: сначала Яндекс (быстрый в РФ), а для честной сверки WebRTC/UDP с api.ipify.org — зарубежный Cloudflare (не путать со split-route RU!)
  $Step4 = Start-StepDots "[4/5] UDP STUN (Яндекс + Cloudflare)"
  $StunRes = Invoke-StunProbe "stun.rtc.yandex.net" 3478
  $StunCfRes = Invoke-StunProbe "stun.cloudflare.com" 3478
  $StunSource = "stun.rtc.yandex.net:3478"
  $StunMappedIp = $null
  $UdpStunOk = $false
  if ($StunRes.ok) {
    $UdpStunOk = $true
    $StunMappedIp = $StunRes.mappedIp
  }
  if ($StunCfRes.ok) {
    $UdpStunOk = $true
    if (-not $StunRes.ok) {
      $StunRes = $StunCfRes
      $StunSource = "stun.cloudflare.com:3478 (резерв; Яндекс не ответил)"
    }
  }
  if ($UdpStunOk) {
    Stop-StepDots $Step4 $true
  } else {
    Stop-StepDots $Step4 $false "нет ответа" "Yellow"
  }

  # Сверка внешнего HTTPS IP (api.ipify.org) и UDP STUN IP (предпочтительно зарубежный Cloudflare, чтобы split-route RU не давал ложную утечку)
  $Step5 = Start-StepDots "[5/5] Сверка внешнего IP (WebRTC/UDP)"
  $HttpsIp = $null
  try {
    $IpIps = Resolve-Ipv4Fast "api.ipify.org" 2000
    if ($IpIps.Count -gt 0) {
      $IpReq = [System.Net.HttpWebRequest]::Create("https://api.ipify.org")
      $IpReq.Timeout = 2500
      $IpReq.ReadWriteTimeout = 2500
      $IpReq.KeepAlive = $false
      $IpAr = $IpReq.BeginGetResponse($null, $null)
      if ($IpAr.AsyncWaitHandle.WaitOne(2600, $false)) {
        $IpRes = $IpReq.EndGetResponse($IpAr)
        $Sr = New-Object System.IO.StreamReader($IpRes.GetResponseStream())
        $IpTxt = $Sr.ReadToEnd().Trim()
        $Sr.Close(); $IpRes.Close()
        if ($IpTxt -match "^\d{1,3}(\.\d{1,3}){3}$") { $HttpsIp = $IpTxt }
      } else {
        try { $IpReq.Abort() } catch {}
      }
    }
  } catch {}
  $UdpLeak = $false
  $UdpLeakNote = "не удалось сравнить (нет ответа HTTPS IP или STUN)"
  if ($HttpsIp -and $StunCfRes.ok -and $StunCfRes.mappedIp) {
    if ($HttpsIp -ne $StunCfRes.mappedIp) {
      $UdpLeak = $true
      $UdpLeakNote = "УТЕЧКА UDP/WebRTC! HTTPS ($HttpsIp) и Cloudflare STUN ($($StunCfRes.mappedIp)) видят разные IP."
    } elseif ($StunMappedIp -and $StunMappedIp -ne $HttpsIp) {
      $UdpLeakNote = "OK (Cloudflare STUN и HTTPS через VPN: $HttpsIp; yandex.net идёт напрямую - split-route)"
    } else {
      $UdpLeakNote = "OK (HTTPS и UDP STUN выходят с одного IP)"
    }
  } elseif ($HttpsIp -and $StunMappedIp) {
    if ($HttpsIp -eq $StunMappedIp) {
      $UdpLeakNote = "OK (HTTPS и UDP STUN выходят с одного IP)"
    } else {
      $UdpLeakNote = "split-route: yandex.net идёт напрямую (Cloudflare STUN не ответил для сверки)"
    }
  }
  if ($UdpLeak) {
    Stop-StepDots $Step5 $false "утечка UDP/WebRTC" "Red"
  } elseif ($HttpsIp -and ($StunCfRes.ok -or $StunMappedIp)) {
    Stop-StepDots $Step5 $true
  } else {
    Stop-StepDots $Step5 $false "не удалось сравнить" "Yellow"
  }

  $UdpNote = if ($UdpStunOk) {
    "STUN-ответ получен по UDP ($StunSource, $($StunRes.ms) ms). WebRTC/UDP: $UdpLeakNote"
  } else {
    "Нет ответа по UDP от stun.rtc.yandex.net:3478 и stun.cloudflare.com:3478 (UDP может быть зарезан)."
  }

  # Discord RTC готовность (Gateway HTTPS + WS TLS 443 + Media TLS 443 + UDP STUN)
  $DiscordRtcOk = ($DiscordGw.ok -and $DiscordGwTls.ok -and $DiscordMedia.ok -and $UdpStunOk)
  $DiscordRtcSummary = "gateway=$($DiscordGw.ok), ws443=$($DiscordGwTls.ok), media443=$($DiscordMedia.ok), stun=$UdpStunOk"

  # Проверка QUIC (UDP 443) и DoH
  $QuicOk = $false
  $QuicMs = $null
  try {
    $QuicClient = New-Object System.Net.Sockets.UdpClient
    $QuicClient.Client.ReceiveTimeout = 2000
    $QuicClient.Connect("1.1.1.1", 443)
    $QuicPkt = New-Object byte[] 1200
    $QuicPkt[0] = 0xC0; $QuicPkt[1] = 0x00; $QuicPkt[2] = 0x00; $QuicPkt[3] = 0x00; $QuicPkt[4] = 0x01
    $QuicPkt[5] = 0x08
    $QuicRand = New-Object byte[] 8
    (New-Object System.Random).NextBytes($QuicRand)
    [Array]::Copy($QuicRand, 0, $QuicPkt, 6, 8)
    $SwQ = [System.Diagnostics.Stopwatch]::StartNew()
    [void]$QuicClient.Send($QuicPkt, $QuicPkt.Length)
    $RemQ = New-Object System.Net.IPEndPoint([System.Net.IPAddress]::Any, 0)
    $RespQ = $QuicClient.Receive([ref]$RemQ)
    $SwQ.Stop()
    if ($RespQ -and $RespQ.Length -gt 0) {
      $QuicOk = $true
      $QuicMs = [int]$SwQ.ElapsedMilliseconds
    }
    $QuicClient.Close()
  } catch {}

  $DohReachable = $false
  $DohEndpoint = ""
  foreach ($DohUrl in @("https://dns.google/resolve?name=ya.ru&type=A", "https://cloudflare-dns.com/dns-query?name=ya.ru&type=A")) {
    try {
      $ReqD = [System.Net.HttpWebRequest]::Create($DohUrl)
      $ReqD.Timeout = 2500
      $ReqD.Headers.Add("Accept", "application/dns-json")
      $ReqD.UserAgent = "zond/1.3"
      $RespD = $ReqD.GetResponse()
      if ([int]$RespD.StatusCode -eq 200) {
        $DohReachable = $true
        $DohEndpoint = ([Uri]$DohUrl).Host
        $RespD.Close()
        break
      }
      $RespD.Close()
    } catch {}
  }

  $Zombies = @()
  if ($ProxyEnabled -eq 1 -and $OpenPorts.Count -eq 0) { $Zombies += "Зомби-прокси WinINET ($ProxyServer)" }
  if ($AutoConfigUrl) { $Zombies += "Скрытый PAC / AutoConfigURL ($AutoConfigUrl)" }
  if (-not $WinHttpDirect) { $Zombies += "Системный прокси WinHTTP ($WinHttpValue)" }
  if ($EnvProxies.Count -gt 0) { $Zombies += "Env-прокси ($($EnvProxies.Count) шт.)" }
  if ($NrptRules.Count -gt 0) { $Zombies += "Остаточные NRPT-правила DNS ($($NrptRules.Count) шт.)" }
  if ($HostsHijack.Count -gt 0) { $Zombies += "Подмена критических доменов в hosts ($($HostsHijack.Count))" }
  if ($SuspiciousCerts.Count -gt 0) { $Zombies += "Подозрительный корневой сертификат (Root CA)" }
  if ($DefenderDisabled) { $Zombies += "Windows Defender отключён ($DefenderState)" }
  if ($ExternalProxyList.Count -gt 0) { $Zombies += "Внешний прокси/PAC ($($ExternalProxyList.Count) шт.)" }
  if ($SuspiciousAutorun.Count -gt 0) { $Zombies += "Подозрительная автозагрузка ($($SuspiciousAutorun.Count) шт.)" }
  if ($WinDivertRunning) { $Zombies += "Активная служба перехвата ($WinDivertStatus)" }

  $VpnDetected = $false
  if ($DnsServers -match "(^|[ ,])(172\.19\.0\.|198\.18\.|10\.254\.|100\.64\.)") { $VpnDetected = $true }
  if ($VpnProcs.Count -gt 0) { $VpnDetected = $true }
  if ($VpnAdapters | Where-Object { $_.Status -eq "Up" }) { $VpnDetected = $true }

  # Анализ утечки DNS мимо VPN (реальный резолвер whoami.akamai.net + Smart Multi-Homed)
  $LanDnsMatch = [regex]::Matches($DnsServers, "\b(192\.168\.\d+\.\d+|10\.\d+\.\d+\.\d+)\b")
  $LanDnsIps = @($LanDnsMatch | ForEach-Object { $_.Value } | Where-Object { $_ -notmatch "^10\.254\." } | Select-Object -Unique)
  $TunDnsPresent = ($DnsServers -match "(^|[ ,])(172\.19\.0\.|198\.18\.|10\.254\.|100\.64\.)")
  $DnsMultiHomeLeak = ($VpnDetected -and $TunDnsPresent -and $LanDnsIps.Count -gt 0 -and -not $SmartMultiDisabled)
  $ResolverNote = "не определился (нет ответа whoami.akamai.net)"
  $ResolverCol = "DarkGray"
  if ($ResolverIp) {
    $DnsProvider = $null
    if ($ResolverIp -match "^(1\.1\.1\.|1\.0\.0\.|104\.23\.|162\.158\.|162\.159\.|172\.6[4-9]\.|172\.7[01]\.)") { $DnsProvider = "Cloudflare DNS" }
    elseif ($ResolverIp -match "^(8\.8\.8\.|8\.8\.4\.|74\.125\.|142\.250\.|172\.217\.|172\.253\.|209\.85\.)") { $DnsProvider = "Google DNS" }
    elseif ($ResolverIp -match "^(9\.9\.9\.|149\.112\.112\.)") { $DnsProvider = "Quad9 DNS" }
    elseif ($ResolverIp -match "^(77\.88\.8\.|213\.180\.193\.|213\.180\.204\.)") { $DnsProvider = "Яндекс DNS" }
    elseif ($ResolverIp -match "^(208\.67\.220\.|208\.67\.222\.)") { $DnsProvider = "OpenDNS" }
    if ($VpnDetected -and $HttpsIp) {
      $ResPrefix = ($ResolverIp -split "\.")[0..2] -join "."
      $ExitPrefix = ($HttpsIp -split "\.")[0..2] -join "."
      if ($ResolverIp -eq $HttpsIp -or $ResPrefix -eq $ExitPrefix) {
        $ResolverNote = "$ResolverIp (совпадает с выходом VPN)"
        $ResolverCol = "Green"
      } elseif ($DnsProvider) {
        $ResolverNote = "$ResolverIp ($DnsProvider; выход VPN: $HttpsIp)"
        $ResolverCol = "Cyan"
      } else {
        $ResolverNote = "$ResolverIp (отличается от выхода VPN $HttpsIp - сверь провайдера DNS)"
        $ResolverCol = "Yellow"
      }
    } else {
      $ResolverNote = if ($DnsProvider) { "$ResolverIp ($DnsProvider)" } else { "$ResolverIp" }
      $ResolverCol = "Gray"
    }
  }

  # Реальное сравнение «до / после» со снимком baseline.json (пункт 2)
  $BaselineDiff = @()
  $BaselineSavedAt = if ($Base -and $Base.savedAt) { [string]$Base.savedAt } else { $null }
  if ($Base) {
    if ($Base.hostsHash -and $Base.hostsHash -ne $HostsHash) {
      $BaselineDiff += [ordered]@{ label = "Файл hosts"; before = "SHA:$($Base.hostsHash) ($($Base.hostsLines) стр.)"; after = "SHA:$HostsHash ($HostsLines стр.)"; status = if ($HostsHijack.Count -gt 0) { "conflict" } else { "changed" } }
    }
    $BaseProxy = ("ProxyEnable=$($Base.proxyEnabled) $($Base.proxyServer)").Trim()
    $CurProxy = ("ProxyEnable=$ProxyEnabled $ProxyServer").Trim()
    if ($BaseProxy -ne $CurProxy) {
      $BaselineDiff += [ordered]@{ label = "Прокси WinINET"; before = $BaseProxy; after = $CurProxy; status = if ($ProxyEnabled -eq 1 -and $OpenPorts.Count -eq 0) { "conflict" } else { "changed" } }
    }
    $BasePac = if ($Base.autoConfigUrl) { [string]$Base.autoConfigUrl } else { "none" }
    $CurPac = if ($AutoConfigUrl) { $AutoConfigUrl } else { "none" }
    if ($BasePac -ne $CurPac) {
      $BaselineDiff += [ordered]@{ label = "PAC / AutoConfigURL"; before = $BasePac; after = $CurPac; status = if ($CurPac -ne "none") { "conflict" } else { "changed" } }
    }
    if ($null -ne $Base.winHttp -and [string]$Base.winHttp -ne $WinHttpValue) {
      $BaselineDiff += [ordered]@{ label = "Прокси WinHTTP"; before = [string]$Base.winHttp; after = $WinHttpValue; status = "changed" }
    }
    if ($null -ne $Base.envProxy -and [string]$Base.envProxy -ne $EnvProxyText) {
      $BaselineDiff += [ordered]@{ label = "Env-прокси"; before = [string]$Base.envProxy; after = $EnvProxyText; status = "changed" }
    }
    if ($Base.dnsServers -and [string]$Base.dnsServers -ne $DnsServers) {
      $BaselineDiff += [ordered]@{ label = "DNS-серверы"; before = [string]$Base.dnsServers; after = $DnsServers; status = "changed" }
    }
    if ($null -ne $Base.nrptCount -and [int]$Base.nrptCount -ne $NrptRules.Count) {
      $BaselineDiff += [ordered]@{ label = "NRPT-политики"; before = "$($Base.nrptCount) шт."; after = "$($NrptRules.Count) шт."; status = if ($NrptRules.Count -gt [int]$Base.nrptCount) { "conflict" } else { "changed" } }
    }
    if ($null -ne $Base.winDivert -and [string]$Base.winDivert -ne $WinDivertStatus) {
      $BaselineDiff += [ordered]@{ label = "Службы / VPN"; before = [string]$Base.winDivert; after = $WinDivertStatus; status = "changed" }
    }
    $CurRoutesSum = if ($SplitRoutes.Count -gt 0) { "split ($($SplitRoutes.Count)), default=$($DefaultRoutes.Count)" } else { "default=$($DefaultRoutes.Count)" }
    if ($null -ne $Base.routes -and [string]$Base.routes -ne $CurRoutesSum) {
      $BaselineDiff += [ordered]@{ label = "Маршруты IPv4"; before = [string]$Base.routes; after = $CurRoutesSum; status = "changed" }
    }
    $CurAdaptersSum = if ($VpnAdapters.Count -gt 0) { (@($VpnAdapters | Where-Object { $_.Status -eq "Up" } | ForEach-Object { $_.Name }) -join ", ") } else { "none" }
    if (-not $CurAdaptersSum) { $CurAdaptersSum = "none" }
    if ($null -ne $Base.vpnAdapters -and [string]$Base.vpnAdapters -ne $CurAdaptersSum) {
      $BaselineDiff += [ordered]@{ label = "VPN/TUN-адаптеры"; before = [string]$Base.vpnAdapters; after = $CurAdaptersSum; status = "changed" }
    }
    if ($null -ne $Base.defenderState) {
      $CurDefShort = if ($DefenderDisabled) { "disabled" } else { "ok" }
      $BaseDefShort = if ([string]$Base.defenderState -like "disabled*") { "disabled" } else { "ok" }
      if ($BaseDefShort -ne $CurDefShort) {
        $BaselineDiff += [ordered]@{ label = "Windows Defender"; before = [string]$Base.defenderState; after = $DefenderState; status = if ($DefenderDisabled) { "conflict" } else { "changed" } }
      }
    }
    if ($null -ne $Base.rootCerts) {
      $BaseCertSet = @($Base.rootCerts | Where-Object { $_ })
      $CurCertSet = @($SuspiciousCerts | ForEach-Object { ($_ -replace "^[^:]+:\s*", "") } | Sort-Object -Unique)
      $AddedCerts = @($CurCertSet | Where-Object { $BaseCertSet -notcontains $_ })
      foreach ($Ac in $AddedCerts) {
        $BaselineDiff += [ordered]@{ label = "Новый Root CA"; before = "нет"; after = "+ $Ac"; status = "conflict" }
      }
    }
  }

  $LanPorts = @()
  foreach ($P in $OpenPorts) {
    if ($P.bindAddress -ne "127.0.0.1" -and $P.bindAddress -ne "::1") {
      $LanPorts += $P
    }
  }

  $StreamBroken = $false
  foreach ($S in $Stages) {
    if ($S.status -ne "ok") { $StreamBroken = $true }
  }
  $HasLocalBreak = ($HostsHijack.Count -gt 0) -or $DnsSinkhole -or $UdpLeak -or ($SuspiciousCerts.Count -gt 0) -or $DefenderDisabled -or ($ExternalProxyList.Count -gt 0) -or ($SuspiciousAutorun.Count -gt 0) -or ($AutoConfigUrl -ne "") -or ($NrptRules.Count -gt 0) -or ($ProxyEnabled -eq 1 -and $OpenPorts.Count -eq 0) -or ($LanPorts.Count -gt 0) -or ($VpnStealerFlags.Count -gt 0)
  $HasAcConflict = ($AntiCheats.Count -gt 0) -and $WinDivertRunning
  $Ipv6Leak = ($VpnDetected -and $Ipv6Active)

  Write-Host ""
  Write-Host "================ ИТОГ ================" -ForegroundColor White
  if ($HasLocalBreak) {
    Write-Host "Найдены реальные хвосты, утечка UDP/WebRTC или признаки подмены - проверь строки [!] ниже (откат: пункт 5)." -ForegroundColor Red
  } elseif ($StreamBroken) {
    Write-Host "Поток обрывается (см. таблицу ниже) - похоже на фильтрацию или сбой маршрута." -ForegroundColor Yellow
  } elseif ($VpnDetected) {
    Write-Host "Локальных поломок не найдено. Обнаружен активный VPN/TUN ($VpnProcNames) - для проверки провайдера выключи его." -ForegroundColor DarkYellow
  } else {
    Write-Host "Локальных поломок и зомби-хвостов не найдено, поток до 2 МБ прошёл." -ForegroundColor Green
  }

  $AmneziaSvc = Get-Service -Name "AmneziaWG*" -ErrorAction SilentlyContinue
  $AmneziaProc = @($VpnProcs | Where-Object { $_.ProcessName -match "(?i)^amnezia" })
  $AmneziaAdapter = @($VpnAdapters | Where-Object { $_.Status -eq "Up" -and $_.Name -match "(?i)amnezia" })
  $AmneziaRunning = ($AmneziaProc.Count -gt 0) -or (@($AmneziaSvc | Where-Object { $_.Status -eq "Running" }).Count -gt 0) -or ($AmneziaAdapter.Count -gt 0)
  $AmneziaInstalled = $AmneziaRunning -or ($null -ne $AmneziaSvc)
  $OtherVpnProcs = @($VpnProcs | Where-Object { $_.ProcessName -notmatch "(?i)^amnezia" } | Select-Object -ExpandProperty ProcessName -Unique)
  $OtherVpnAdapters = @($VpnAdapters | Where-Object { $_.Status -eq "Up" -and $_.Name -notmatch "(?i)amnezia" } | ForEach-Object { "$($_.Name) [Up]" })
  $OtherVpnOn = ($OtherVpnProcs.Count -gt 0) -or ($OtherVpnAdapters.Count -gt 0)

  $ProxySummaryParts = @()
  if ($ProxyEnabled -eq 1) { $ProxySummaryParts += "WinINET=$ProxyServer" }
  if ($AutoConfigUrl) { $ProxySummaryParts += "PAC=$AutoConfigUrl" }
  if (-not $WinHttpDirect) { $ProxySummaryParts += "WinHTTP=$WinHttpValue" }
  if ($EnvProxies.Count -gt 0) { $ProxySummaryParts += "Env=$EnvProxyText" }
  $ProxySummary = if ($ProxySummaryParts.Count -gt 0) { "ВКЛ (" + ($ProxySummaryParts -join "; ") + ")" } else { "выкл" }

  Write-Host ""
  Write-Host "[Что сейчас включено]" -ForegroundColor White
  Write-Host ("  {0,-14} {1}{2}" -f "DNS", "$DnsServers  (DoH: $DohText)", $(if ($NrptRules.Count -gt 0) { "  [!] + NRPT: $($NrptRules.Count)" } else { "" })) -ForegroundColor $(if ($NrptRules.Count -gt 0) { "Yellow" } else { "Cyan" })
  $AnyActive = $false
  if ($ProxySummaryParts.Count -gt 0) {
    $AnyActive = $true
    Write-Host ("  {0,-14} {1}" -f "Прокси", $ProxySummary) -ForegroundColor $(if ($ExternalProxyList.Count -gt 0) { "Red" } else { "Yellow" })
  }
  if ($ZapretOn) {
    $AnyActive = $true
    Write-Host ("  {0,-14} ВКЛ ({1})" -f "zapret", $WinDivertStatus) -ForegroundColor DarkYellow
  }
  if ($GoodbyeDpiOn) {
    $AnyActive = $true
    Write-Host ("  {0,-14} ВКЛ" -f "GoodbyeDPI") -ForegroundColor DarkYellow
  }
  if ($ByeDpiOn) {
    $AnyActive = $true
    Write-Host ("  {0,-14} ВКЛ (ciadpi)" -f "ByeDPI") -ForegroundColor DarkYellow
  }
  if ($AmneziaRunning) {
    $AnyActive = $true
    $AmzParts = @()
    if (@($AmneziaSvc | Where-Object { $_.Status -eq "Running" }).Count -gt 0) { $AmzParts += "служба" }
    if ($AmneziaProc.Count -gt 0) { $AmzParts += "$($AmneziaProc.Count) проц." }
    if ($AmneziaAdapter.Count -gt 0) { $AmzParts += ($AmneziaAdapter | ForEach-Object { "$($_.Name) [Up]" }) -join ", " }
    Write-Host ("  {0,-14} ВКЛ ({1})" -f "AmneziaWG", ($AmzParts -join ", ")) -ForegroundColor DarkYellow
  }
  if ($OtherVpnOn) {
    $AnyActive = $true
    $VpnParts = @()
    if ($OtherVpnProcs.Count -gt 0) { $VpnParts += ($OtherVpnProcs -join ", ") }
    if ($OtherVpnAdapters.Count -gt 0) { $VpnParts += ($OtherVpnAdapters -join ", ") }
    Write-Host ("  {0,-14} ВКЛ ({1}){2}" -f "VPN / TUN", ($VpnParts -join " / "), $(if ($Ipv6Leak) { "  [!] IPv6-маршрут" } else { "" })) -ForegroundColor $(if ($Ipv6Leak) { "Yellow" } else { "Cyan" })
  }
  if (-not $AnyActive) {
    Write-Host "  (прокси, обход и VPN выключены)" -ForegroundColor DarkGray
  }

  # Сводная таблица в 3 столбика: ВКЛ | ВЫКЛ | НЕТ
  $ColOn = @("DNS")
  $ColOff = @()
  $ColNone = @()
  if ($AmneziaRunning) { $ColOn += "AmneziaWG" } elseif ($AmneziaInstalled) { $ColOff += "AmneziaWG" } else { $ColNone += "AmneziaWG" }
  if ($OtherVpnOn) { $ColOn += "VPN / TUN" } else { $ColNone += "VPN / TUN" }
  if ($ZapretOn) { $ColOn += "zapret" } else { $ColNone += "zapret" }
  if ($GoodbyeDpiOn) { $ColOn += "GoodbyeDPI" } else { $ColNone += "GoodbyeDPI" }
  if ($ByeDpiOn) { $ColOn += "ByeDPI" } else { $ColNone += "ByeDPI" }
  if ($ProxyEnabled -eq 1) { $ColOn += "Прокси WinINET" } else { $ColOff += "Прокси WinINET" }
  if ($AutoConfigUrl) { $ColOn += "PAC / AutoConfig" } else { $ColOff += "PAC / AutoConfig" }
  if (-not $WinHttpDirect) { $ColOn += "WinHTTP прокси" } else { $ColOff += "WinHTTP прокси" }
  if ($EnvProxies.Count -gt 0) { $ColOn += "Env-прокси" } else { $ColOff += "Env-прокси" }
  if ($DohText -like "вкл*") { $ColOn += "DoH (ОС)" } else { $ColOff += "DoH (ОС)" }
  if (-not $DefenderDisabled) { $ColOn += "Windows Defender" } else { $ColOff += "Windows Defender" }
  if ($NrptRules.Count -gt 0) { $ColOn += "NRPT-правила" } else { $ColNone += "NRPT-правила" }
  if ($AntiCheats.Count -gt 0) { $ColOn += "Античиты" } else { $ColNone += "Античиты" }
  if ($SuspiciousCerts.Count -gt 0) { $ColOn += "Чужой Root CA" } else { $ColNone += "Чужой Root CA" }
  if ($LanPorts.Count -gt 0) { $ColOn += "LAN-порты" } else { $ColNone += "LAN-порты" }

  Write-Host ""
  Write-Host "[Статус компонентов]" -ForegroundColor White
  Write-Host ("  {0,-20} {1,-20} {2}" -f "ВКЛ", "ВЫКЛ", "НЕТ") -ForegroundColor DarkGray
  $MaxRows = [Math]::Max($ColOn.Count, [Math]::Max($ColOff.Count, $ColNone.Count))
  for ($ri = 0; $ri -lt $MaxRows; $ri++) {
    $c1 = if ($ri -lt $ColOn.Count) { $ColOn[$ri] } else { "" }
    $c2 = if ($ri -lt $ColOff.Count) { $ColOff[$ri] } else { "" }
    $c3 = if ($ri -lt $ColNone.Count) { $ColNone[$ri] } else { "" }
    Write-Host ("  {0,-20} {1,-20} {2}" -f $c1, $c2, $c3) -ForegroundColor Gray
  }

  Write-Host ""
  Write-Host "[Проверка активного VPN / сервера (стиллер / MitM)]" -ForegroundColor White
  if ($VpnProcAudit.Count -eq 0) {
    Write-Host "  Активных процессов VPN / прокси / обхода не найдено." -ForegroundColor Gray
  } else {
    # Дедупликация одинаковых бинарников (напр. 2 процесса amneziawg.exe)
    $DedupMap = [ordered]@{}
    foreach ($Va in $VpnProcAudit) {
      $Key = "$($Va.name)|$($Va.path)|$($Va.sha256Short)"
      if (-not $DedupMap.Contains($Key)) {
        $DedupMap[$Key] = @{
          name = $Va.name
          path = $Va.path
          sha256Short = $Va.sha256Short
          signature = $Va.signature
          suspiciousPath = $Va.suspiciousPath
          remoteEndpoints = @($Va.remoteEndpoints)
          count = 1
        }
      } else {
        $DedupMap[$Key].count++
        foreach ($ep in $Va.remoteEndpoints) {
          if ($DedupMap[$Key].remoteEndpoints -notcontains $ep) {
            $DedupMap[$Key].remoteEndpoints += $ep
          }
        }
      }
    }
    $SortedAudit = @($DedupMap.Values | Sort-Object @{ Expression = { if ($_.suspiciousPath) { 0 } elseif ($_.remoteEndpoints.Count -gt 0) { 1 } else { 2 } } }, @{ Expression = { $_.name } })
    foreach ($Va in $SortedAudit) {
      $SigCol = if ($Va.signature -eq "Valid") { "Green" } elseif ($Va.suspiciousPath -or $Va.signature -in @("HashMismatch", "UnknownError")) { "Red" } else { "Yellow" }
      $CntStr = if ($Va.count -gt 1) { " ($($Va.count) проц.)" } else { "" }
      $EpStr = if ($Va.remoteEndpoints.Count -gt 0) { "  -> " + ($Va.remoteEndpoints -join ", ") } else { "" }
      Write-Host ("  * {0,-12} [{1,-9}] SHA256:{2}{3}{4}" -f $Va.name, $Va.signature, $Va.sha256Short, $CntStr, $EpStr) -ForegroundColor $SigCol
      if ($Va.suspiciousPath -or $Va.remoteEndpoints.Count -gt 0) {
        Write-Host ("    {0}" -f $Va.path) -ForegroundColor $(if ($Va.suspiciousPath) { "Red" } else { "DarkGray" })
      }
    }
  }
  if ($VpnStealerFlags.Count -gt 0) {
    foreach ($Fl in $VpnStealerFlags) {
      Write-Host ("  [!] {0}" -f $Fl) -ForegroundColor Red
    }
  } else {
    Write-Host "  [ok] Локальных признаков стиллера/MitM не найдено." -ForegroundColor Green
  }
  if ($SuspiciousAutorun.Count -gt 0) {
    foreach ($Ar in ($SuspiciousAutorun | Select-Object -First 3)) {
      Write-Host ("      Автозагрузка: {0}" -f $Ar) -ForegroundColor DarkYellow
    }
  }
  Write-Host "  Примечание: по IP нельзя узнать, ведёт ли чужой VPS логи - сверь адреса со своим сервером." -ForegroundColor DarkGray

  Write-Host ""
  Write-Host "[Сеть и зомби-хвосты (12 проверок)]" -ForegroundColor White
  foreach ($D in $Diff) {
    $Tag = if ($D.status -eq "conflict") { "[!]" } elseif ($D.status -eq "changed") { "[~]" } else { "[=]" }
    $Col = if ($D.status -eq "conflict") { "Red" } elseif ($D.status -eq "changed") { "Yellow" } else { "Gray" }
    Write-Host ("  {0} {1,-31} {2}" -f $Tag, $D.label, $D.after) -ForegroundColor $Col
  }

  Write-Host ""
  if ($Base) {
    $SavedShort = try { ([DateTime]::Parse($BaselineSavedAt)).ToString("yyyy-MM-dd HH:mm") } catch { $BaselineSavedAt }
    Write-Host "[Сравнение со снимком ($SavedShort)]" -ForegroundColor White
    if ($BaselineDiff.Count -eq 0) {
      Write-Host "  [ok] Изменений с момента снимка не найдено." -ForegroundColor Green
    } else {
      foreach ($Bd in $BaselineDiff) {
        $BTag = if ($Bd.status -eq "conflict") { "[!]" } else { "[~]" }
        $BCol = if ($Bd.status -eq "conflict") { "Red" } else { "Yellow" }
        Write-Host ("  {0} {1,-22} {2} -> {3}" -f $BTag, $Bd.label, $Bd.before, $Bd.after) -ForegroundColor $BCol
      }
    }
  } else {
    Write-Host "[Сравнение со снимком]" -ForegroundColor White
    Write-Host "  Снимок не найден - запусти пункт 2 до правок, чтобы видеть «до / после»." -ForegroundColor DarkGray
  }

  Write-Host ""
  Write-Host "[Локальные прокси-порты (проверено $($TargetPorts.Count))]" -ForegroundColor White
  if ($OpenPorts.Count -eq 0) {
    Write-Host "  нет" -ForegroundColor Gray
  } else {
    foreach ($P in $OpenPorts) {
      $IsLocal = ($P.bindAddress -eq "127.0.0.1" -or $P.bindAddress -eq "::1")
      if ($IsLocal) {
        Write-Host ("  [ok] {0}:{1} ({2}) - только localhost" -f $P.bindAddress, $P.port, $P.processName) -ForegroundColor Gray
      } else {
        Write-Host ("  [!]  {0}:{1} ({2}) - ОТКРЫТ В СЕТЬ без авторизации" -f $P.bindAddress, $P.port, $P.processName) -ForegroundColor Red
      }
    }
  }

  Write-Host ""
  Write-Host "[Поток и UDP]" -ForegroundColor White
  foreach ($S in $Stages) {
    $Pct = if ($S.bytesTarget -gt 0) { [Math]::Min(100, [int][Math]::Round(($S.bytesReceived / $S.bytesTarget) * 100)) } else { 0 }
    $Ms = if ($null -ne $S.latencyMs) { "$($S.latencyMs) ms" } else { "-" }
    $Col = if ($S.status -eq "ok") { "Green" } else { "Red" }
    Write-Host ("  {0,-10} {1,-7} {2,3}%  {3,-8} {4}" -f $S.label, $S.status, $Pct, $Ms, $S.note) -ForegroundColor $Col
  }
  $StunLabel = if ($UdpStunOk) { "OK ($($StunRes.ms) ms)" } else { "НЕТ ОТВЕТА" }
  $StunCol = if ($UdpStunOk) { "Green" } else { "Yellow" }
  Write-Host "  UDP STUN:     $StunLabel  [$StunSource]" -ForegroundColor $StunCol
  Write-Host "  WebRTC/UDP:   $UdpLeakNote" -ForegroundColor $(if ($UdpLeak) { "Red" } elseif ($HttpsIp -and $StunMappedIp) { "Green" } else { "DarkGray" })
  $RtcLabel = if ($DiscordRtcOk) { "OK" } else { "ПРОБЛЕМА" }
  Write-Host "  Discord RTC:  $RtcLabel  ($DiscordRtcSummary)" -ForegroundColor $(if ($DiscordRtcOk) { "Green" } else { "Yellow" })
  $QuicLabel = if ($QuicOk) { "OK ($QuicMs ms)" } else { "НЕТ ОТВЕТА (UDP 443 может быть зарезан)" }
  Write-Host "  QUIC UDP 443: $QuicLabel" -ForegroundColor $(if ($QuicOk) { "Green" } else { "Yellow" })
  $DohReachLabel = if ($DohReachable) { "OK ($DohEndpoint)" } else { "НЕДОСТУПЕН (dns.google / cloudflare-dns.com)" }
  Write-Host "  DoH (HTTPS):  $DohReachLabel" -ForegroundColor $(if ($DohReachable) { "Green" } else { "Yellow" })
  Write-Host "  Удержание 3 мин: запустится следом в пункте 1 (или -Mode longstream)" -ForegroundColor DarkGray

  Write-Host ""
  Write-Host "[DNS и утечка мимо VPN]" -ForegroundColor White
  foreach ($Dl in $DnsCheckLines) {
    $DlCol = if ($Dl -match "ПОДМЕНА") { "Red" } elseif ($Dl -match "РАСХОЖДЕНИЕ") { "Yellow" } elseif ($Dl -match "Fake-IP") { "Cyan" } elseif ($Dl -match "совпадает|подсеть") { "Green" } else { "Gray" }
    Write-Host $Dl -ForegroundColor $DlCol
  }
  Write-Host ("  Резолвер (whoami):  {0}" -f $ResolverNote) -ForegroundColor $ResolverCol
  Write-Host ("  DoH (ОС / браузер): {0} / {1}" -f $DohText, $BrowserDohText) -ForegroundColor Gray
  if ($DnsMultiHomeLeak) {
    Write-Host ("  [!] Риск утечки DNS через Smart Multi-Homed: активен DNS роутера ({0}) рядом с VPN" -f ($LanDnsIps -join ", ")) -ForegroundColor Yellow
  } elseif ($VpnDetected -and $SmartMultiDisabled) {
    Write-Host "  [ok] Smart Multi-Homed Name Resolution отключён политикой (защита от утечки DNS)" -ForegroundColor Green
  }

  Write-Host ""
  Write-Host "[Сервисы и античиты]" -ForegroundColor White
  foreach ($C in $Collateral) {
    $Ms = if ($null -ne $C.latencyMs) { "$($C.latencyMs) ms" } else { "-" }
    $St = if ($C.currentOk) { "OK" } else { "НЕ ОТВЕЧАЕТ" }
    $Col = if ($C.currentOk) { "Green" } else { "Yellow" }
    Write-Host ("  {0,-14} {1,-11} {2}" -f $C.service, $St, $Ms) -ForegroundColor $Col
  }
  if ($AntiCheats.Count -gt 0) {
    $AcNames = ($AntiCheats | ForEach-Object { $_.name }) -join ", "
    $AcCol = if ($HasAcConflict) { "Red" } else { "Gray" }
    $AcNote = if ($HasAcConflict) { " (конфликт с активным WinDivert!)" } else { "" }
    Write-Host "  Античиты: $AcNames$AcNote" -ForegroundColor $AcCol
  }

  $Report = [ordered]@{
    schemaVersion = "1.2"
    platform = "windows"
    osVersion = [System.Environment]::OSVersion.VersionString
    createdAt = (Get-Date).ToString("o")
    diff = $Diff
    openPorts = $OpenPorts
    dnsLeak = ($DnsSinkhole -or $UdpLeak)
    ipv6Leak = $Ipv6Leak
    streamTest = [ordered]@{
      target = "cloudflare-2mb-stream"
      stages = $Stages
      tenMinuteDrop = $null
      udpStunOk = $UdpStunOk
      discordRtcOk = $DiscordRtcOk
      udpNote = $UdpNote
      stunServer = $StunSource
      udpLeak = $UdpLeak
      discordRtcSummary = $DiscordRtcSummary
      quicUdp443Ok = $QuicOk
      dohReachable = $DohReachable
    }
    collateral = $Collateral
    antiCheats = $AntiCheats
    zombieComponents = $Zombies
    activeSummary = [ordered]@{
      dns = $DnsServers
      proxyEnabled = ($ProxySummaryParts.Count -gt 0)
      proxySummary = $ProxySummary
      zapretOn = $ZapretOn
      goodbyeDpiOn = $GoodbyeDpiOn
      byeDpiOn = $ByeDpiOn
      vpnOn = $VpnDetected
      defenderState = $DefenderState
    }
    vpnServerAudit = [ordered]@{
      processes = $VpnProcAudit
      stealerFlags = $VpnStealerFlags
      suspiciousAutorun = $SuspiciousAutorun
      externalProxies = $ExternalProxyList
    }
    dnsResolver = [ordered]@{
      resolverIp = $ResolverIp
      httpsExitIp = $HttpsIp
      dohOs = $DohText
      dohBrowsers = $BrowserDohText
      smartMultiHomedLeakRisk = $DnsMultiHomeLeak
      note = $ResolverNote
    }
    dnsVsDoh = $DnsVsDoh
    baselineDiff = $BaselineDiff
  }

  $OutDir = Get-ZondOutputDir
  $OutFile = Join-Path $OutDir "zond-report.json"
  $ReportJson = $Report | ConvertTo-Json -Depth 6
  [System.IO.File]::WriteAllText($OutFile, $ReportJson, (New-Object System.Text.UTF8Encoding($false)))
  Write-Host ""
  Write-Host "[zond] Отчёт сохранён: $OutFile" -ForegroundColor Green
}

function Invoke-ZondScan([string]$PathToScan) {
  $Clean = $PathToScan.Trim().Trim('"').Trim("'")
  if (-not $Clean -or -not (Test-Path $Clean)) {
    Write-Host "[zond] Путь не найден: $Clean" -ForegroundColor Red
    return
  }

  $Patterns = @(
    @{ Name = "Установка Root CA (MitM / Минцифры)"; Regex = "certutil.*-addstore.*root|import-certificate.*\\root|x509store\s*\(\s*[\x22']root[\x22']|storename::root|russian trusted (root|sub)|mincifry|mincomsvyaz|минкомсвязь|минцифр"; Note = "Настоящему zapret не нужен корневой сертификат — сторонний Root CA (в т.ч. НУЦ Минцифры) позволяет перехватывать HTTPS." },
    @{ Name = "Токен/вебхук Discord"; Regex = "discord\\local storage\\leveldb|webhooks/[0-9]{10,}|discordapp\.com/api/webhooks|discord\.com/api/webhooks"; Note = "Так стиллеры вытаскивают токен или шлют данные в чужой Discord-канал." },
    @{ Name = "Пароли браузеров / Steam / кошельки"; Regex = "login data|web data|cookies\.sqlite|key4\.db|logins\.json|local state|tdata|ssfn|loginusers\.vdf|metamask|exodus|electrum|phantom|tonkeeper|wallet\.dat|cryptunprotectdata"; Note = "Обычному обходчику не нужны пароли браузера, Steam, Telegram tdata или кошельки." },
    @{ Name = "Скрытый или закодированный PowerShell"; Regex = "-enc(odedcommand)?\s+[a-z0-9+/=]{16,}|-w(indowstyle)?\s+hidden|frombase64string"; Note = "Используется, чтобы спрятать реальную команду от пользователя." },
    @{ Name = "Скачивание и запуск кода (LOLBin)"; Regex = "invoke-expression|iex\s*\(|(irm|invoke-restmethod|iwr|invoke-webrequest).*\|\s*(iex|invoke-expression)|downloadstring|downloadfile|start-bitstransfer|certutil.*-urlcache|bitsadmin.*/transfer|mshta.*https?:|regsvr32.*/i:https?:|rundll32.*(javascript:|https?:)|wmic\s+process\s+call\s+create"; Note = "Команда может подтянуть и сразу выполнить внешний вредоносный скрипт." },
    @{ Name = "Отключение Defender / UAC / фаервола"; Regex = "add-mppreference.*-exclusion|set-mppreference.*disable|disableantispyware|disablerealtimemonitoring|policies\\microsoft\\windows defender|enablesmartscreen|enablelua.*\b0\b|set-netfirewallprofile.*false|netsh\s+advfirewall.*off|sc\s+(stop|delete)\s+windefend"; Note = "Попытка выключить защиту Windows через PowerShell или реестр." },
    @{ Name = "Автозагрузка / планировщик"; Regex = "reg(\.exe)?\s+add.*\\currentversion\\run|\\currentversion\\run(once)?\b|schtasks.*\/create|register-scheduledtask|startup\\.*\.(vbs|bat|ps1|exe)"; Note = "Закрепление в системе. Для разового теста обходчика это лишнее." },
    @{ Name = "Временные хостинги / Discord CDN"; Regex = "cdn\.discordapp\.com/attachments|pastebin\.com/raw|catbox\.moe|gofile\.io|transfer\.sh|[a-z0-9-]+\.workers\.dev/"; Note = "Официальные релизы раздаются на GitHub Releases, а не по временным ссылкам." },
    @{ Name = "Отправка в Telegram-бот"; Regex = "api\.telegram\.org/bot[0-9]+:"; Note = "Через бот API часто отправляют украденные файлы." },
    @{ Name = "Известный фейк / C2 SalatStealer"; Regex = "loop-uh\.zapret|loop-uh/zapret|censorliber|flowseai/|boi-van/zapret|sa1atik\.cn|salator\.es|wruser\.org|websalat\.top|wrat\.in|cazar\.cc|javaupdate\.vbs"; Note = "Совпадает с именами поддельных форков или C2-инфраструктурой SalatStealer/WebRAT." },
    @{ Name = "Прокси открыт в сеть (0.0.0.0)"; Regex = "0\.0\.0\.0:(1080|10808|10809|2080|7890|7897|9050|12334)|(-i|--ip)\s+0\.0\.0\.0\b"; Note = "Порт доступен всем в локальной сети, а не только localhost." },
    @{ Name = "Запуск из %TEMP% / %APPDATA%"; Regex = "(%temp%|%appdata%|\`$env:temp|\`$env:appdata).*\.(exe|ps1|bat|vbs|hta|js|scr)"; Note = "Портативные сборки работают из своей папки, а не прячутся в Temp/AppData." },
    @{ Name = "Опасный вызов в Lua-стратегии (zapret2)"; Regex = "\b(os\.execute|io\.popen|package\.loadlib|ffi\.load|ffi\.C)\b"; Note = "Lua-стратегия для zapret2 пытается выполнить системную команду или загрузить нативную библиотеку." }
  )

  $TempZipDir = $null
  $ScanRoot = $Clean
  if (-not (Get-Item -LiteralPath $Clean).PSIsContainer -and $Clean -match "(?i)\.zip$") {
    try {
      Add-Type -AssemblyName System.IO.Compression.FileSystem
      $TempZipDir = Join-Path ([System.IO.Path]::GetTempPath()) ("zond_scan_" + [Guid]::NewGuid().ToString("N").Substring(0, 8))
      [System.IO.Directory]::CreateDirectory($TempZipDir) | Out-Null
      $Archive = [System.IO.Compression.ZipFile]::OpenRead($Clean)
      try {
        $EntryCount = 0
        $TotalExtractedBytes = [int64]0
        $MaxSingleBytes = [int64]67108864   # 64 MB per file
        $MaxTotalBytes  = [int64]268435456  # 256 MB total
        $FullTempRoot = [System.IO.Path]::GetFullPath($TempZipDir).TrimEnd('\', '/') + [System.IO.Path]::DirectorySeparatorChar
        foreach ($Entry in $Archive.Entries) {
          if ([string]::IsNullOrEmpty($Entry.Name)) { continue }
          $EntryCount++
          if ($EntryCount -gt 300) {
            Write-Host "[zond] В архиве больше 300 файлов — проверены первые 300." -ForegroundColor Yellow
            break
          }
          $DestPath = [System.IO.Path]::GetFullPath((Join-Path $TempZipDir $Entry.FullName))
          if (-not $DestPath.StartsWith($FullTempRoot, [System.StringComparison]::OrdinalIgnoreCase)) {
            Write-Host "  [!] Обнаружена попытка Zip-Slip в пути архива: $($Entry.FullName)" -ForegroundColor Red
            continue
          }
          if ($Entry.Length -gt $MaxSingleBytes -or ($TotalExtractedBytes + $Entry.Length) -gt $MaxTotalBytes) {
            Write-Host "  [!] Файл пропущен (защита от Zip-бомбы, лимит 64 МБ/файл, 256 МБ всего): $($Entry.FullName)" -ForegroundColor Red
            continue
          }
          $DestDir = [System.IO.Path]::GetDirectoryName($DestPath)
          if (-not (Test-Path -LiteralPath $DestDir)) { [System.IO.Directory]::CreateDirectory($DestDir) | Out-Null }
          $InStream = $Entry.Open()
          $OutStream = $null
          try {
            $OutStream = [System.IO.File]::Open($DestPath, [System.IO.FileMode]::Create, [System.IO.FileAccess]::Write)
            $Buf = New-Object byte[] 65536
            $Written = [int64]0
            while (($Read = $InStream.Read($Buf, 0, $Buf.Length)) -gt 0) {
              $Written += $Read
              if ($Written -gt $MaxSingleBytes -or ($TotalExtractedBytes + $Written) -gt $MaxTotalBytes) {
                throw "Zip-бомба: превышен лимит распакованного размера"
              }
              $OutStream.Write($Buf, 0, $Read)
            }
            $TotalExtractedBytes += $Written
          } finally {
            if ($OutStream) { $OutStream.Dispose() }
            if ($InStream) { $InStream.Dispose() }
          }
        }
      } finally {
        $Archive.Dispose()
      }
      $ScanRoot = $TempZipDir
      Write-Host "[zond] Архив безопасно распакован во временную папку для статической проверки (без запуска)." -ForegroundColor DarkYellow
    } catch {
      Write-Host "[zond] Не удалось распаковать .zip: $($_.Exception.Message)" -ForegroundColor Red
    }
  }

  try {
  $Files = if ((Get-Item -LiteralPath $ScanRoot).PSIsContainer) {
    Get-ChildItem -LiteralPath $ScanRoot -Recurse -File
  } else {
    @(Get-Item -LiteralPath $ScanRoot)
  }

  Write-Host ""
  $Hits = 0
  foreach ($File in $Files) {
    $Hash = (Get-FileHash -Algorithm SHA256 -LiteralPath $File.FullName).Hash
    $SigNote = ""
    if ($File.Extension -match "(?i)^\.(exe|dll|sys|msi)$") {
      $Sig = Get-AuthenticodeSignature -LiteralPath $File.FullName -ErrorAction SilentlyContinue
      if ($Sig) {
        $SigNote = "  [Подпись: $($Sig.Status)]"
      }
    }
    Write-Host "$($File.Name)  SHA256:$Hash$SigNote" -ForegroundColor DarkYellow
    if ($File.Extension -match "(?i)^\.(exe|dll|sys|msi)$" -and $SigNote -notmatch "Valid") {
      Write-Host "  VT: https://www.virustotal.com/gui/file/$($Hash.ToLower())" -ForegroundColor DarkGray
    }

    if ($File.Name -match "(?i)\.(pdf|txt|doc|docx|png|jpg|zip|rar)\.(exe|msi|scr|bat|cmd|ps1|vbs|hta|js|lnk|pif)$") {
      $Hits++
      Write-Host "  [!] Двойное расширение файла — маскировка под документ/архив!" -ForegroundColor Red
    } elseif ($File.Extension -match "(?i)^\.(hta|vbs|vbe|jse|wsf|lnk|pif|scr)$") {
      $Hits++
      Write-Host "  [!] Нетипичный для zapret формат ($($File.Extension)) — часто встречается в дропперах." -ForegroundColor Yellow
    }

    if ($File.Extension -match "(?i)^\.(bat|cmd|ps1|txt|lua|sh|conf|cfg|json|hta|vbs|vbe|js|jse|wsf|reg|ini|py)$" -and $File.Length -lt 1048576) {
      $Lines = @(Get-Content -LiteralPath $File.FullName -ErrorAction SilentlyContinue)
      for ($i = 0; $i -lt $Lines.Count; $i++) {
        foreach ($P in $Patterns) {
          if ($Lines[$i] -match $P.Regex) {
            $Hits++
            $Matched = $Matches[0]
            $Trimmed = $Lines[$i].Trim()
            $Preview = $Trimmed.Substring(0, [Math]::Min(120, $Trimmed.Length))
            Write-Host "  [!] Строка $($i + 1) — $($P.Name) (совпало: `"$Matched`")" -ForegroundColor Red
            Write-Host "      Код: $Preview" -ForegroundColor Gray
            Write-Host "      Что это: $($P.Note)" -ForegroundColor DarkGray
          }
        }
      }
    }
  }
  Write-Host ""
  if ($Hits -eq 0) {
    Write-Host "[zond] Совпадений по правилам не найдено ($($Files.Count) файл.)." -ForegroundColor Green
  } else {
    Write-Host "[zond] Найдено совпадений: $Hits. Скрипт ничего не запускает — просто подсвечивает строки для ручной проверки." -ForegroundColor Yellow
    Write-Host "  Если проверял сам zond-windows.ps1, совпадения внутри списка `$Patterns — это его же правила." -ForegroundColor DarkGray
  }
  } finally {
    if ($TempZipDir -and (Test-Path $TempZipDir)) {
      Remove-Item -Path $TempZipDir -Recurse -Force -ErrorAction SilentlyContinue
    }
  }
}

function Invoke-ZondLongStream([int]$DurationSec = 180) {
  if ($DurationSec -lt 30) { $DurationSec = 30 }
  Write-Host ""
  Write-Host "[zond] Тест долгого удержания TLS/HTTPS-соединения ($DurationSec сек)..." -ForegroundColor DarkYellow
  Write-Host "  Цель: github.com:443 (keep-alive + проверка каждые 20 сек на RST/таймаут)" -ForegroundColor Gray
  $SwTotal = [System.Diagnostics.Stopwatch]::StartNew()
  $Drops = 0
  $Checks = 0
  $Tcp = $null
  $Ssl = $null
  try {
    $Tcp = New-Object System.Net.Sockets.TcpClient
    $Tcp.ReceiveTimeout = 8000
    $Tcp.SendTimeout = 8000
    $Tcp.Connect("github.com", 443)
    $Ssl = New-Object System.Net.Security.SslStream($Tcp.GetStream(), $false)
    $Ssl.AuthenticateAsClient("github.com")
    $ReqBytes = [System.Text.Encoding]::ASCII.GetBytes("HEAD /robots.txt HTTP/1.1`r`nHost: github.com`r`nConnection: keep-alive`r`nUser-Agent: zond/1.3`r`n`r`n")
    $Buf = New-Object byte[] 4096

    while ($SwTotal.Elapsed.TotalSeconds -lt $DurationSec) {
      $Checks++
      try {
        $Ssl.Write($ReqBytes, 0, $ReqBytes.Length)
        $Ssl.Flush()
        $Read = $Ssl.Read($Buf, 0, $Buf.Length)
        if ($Read -le 0) {
          $Drops++
          Write-Host ("  [!] {0,4}s — сервер/сеть закрыла keep-alive соединение (EOF/RST)" -f [int]$SwTotal.Elapsed.TotalSeconds) -ForegroundColor Red
          break
        }
        $Elapsed = [int]$SwTotal.Elapsed.TotalSeconds
        Write-Host ("  [ok] {0,4}s / {1}s — соединение живо (ответ {2} Б)" -f $Elapsed, $DurationSec, $Read) -ForegroundColor Green
      } catch {
        $Drops++
        Write-Host ("  [!] {0,4}s — обрыв соединения: {1}" -f [int]$SwTotal.Elapsed.TotalSeconds, $_.Exception.Message) -ForegroundColor Red
        break
      }
      $Remain = $DurationSec - [int]$SwTotal.Elapsed.TotalSeconds
      if ($Remain -le 0) { break }
      Start-Sleep -Seconds ([Math]::Min(20, $Remain))
    }
  } catch {
    $Drops++
    Write-Host "  [!] Не удалось установить долгое TLS-соединение: $($_.Exception.Message)" -ForegroundColor Red
  } finally {
    if ($Ssl) { try { $Ssl.Dispose() } catch {} }
    if ($Tcp) { try { $Tcp.Close() } catch {} }
  }
  Write-Host ""
  if ($Drops -eq 0) {
    Write-Host "[zond] Итог: обрывов за $DurationSec сек не зафиксировано ($Checks проверок)." -ForegroundColor Green
  } else {
    Write-Host "[zond] Итог: зафиксирован обрыв/сброс соединения (проверок до сбоя: $Checks)." -ForegroundColor Yellow
  }
}

function Invoke-ZondRollback {
  Write-Host ""
  $ConfirmRb = Read-Host "Сбросить прокси/PAC, остановить winws/goodbyedpi/WinDivert, очистить DNS и восстановить hosts? (y/N)"
  if ($ConfirmRb -notmatch "^[yYдД]") {
    Write-Host "[zond] Откат отменён." -ForegroundColor Gray
    return
  }
  Write-Host "[zond] Сброс прокси WinINET и PAC (AutoConfigURL)..." -ForegroundColor Yellow
  Set-ItemProperty -Path $ProxyKey -Name ProxyEnable -Value 0 -ErrorAction SilentlyContinue
  Remove-ItemProperty -Path $ProxyKey -Name AutoConfigURL -ErrorAction SilentlyContinue
  Remove-ItemProperty -Path $ProxyKey -Name ProxyServer -ErrorAction SilentlyContinue

  Write-Host "[zond] Сброс прокси WinHTTP..." -ForegroundColor Yellow
  netsh winhttp reset proxy

  Write-Host "[zond] Остановка winws / goodbyedpi / ciadpi / WinDivert..." -ForegroundColor Yellow
  Get-Process winws,winws2,goodbyedpi,ciadpi -ErrorAction SilentlyContinue | Stop-Process -Force
  sc.exe stop WinDivert 2>$null
  sc.exe stop WinDivert14 2>$null
  sc.exe stop GoodbyeDPI 2>$null
  sc.exe stop zapret 2>$null

  Write-Host "[zond] Очистка кэша DNS..." -ForegroundColor Yellow
  ipconfig /flushdns

  $BackupHosts = Join-Path $BackupDir "hosts"
  if (Test-Path $BackupHosts) {
    Copy-Item $BackupHosts $HostsPath -Force
    Write-Host "[zond] Файл hosts восстановлен из снимка." -ForegroundColor Green
  } else {
    Write-Host "[zond] Снимка hosts нет — файл оставлен как есть." -ForegroundColor Gray
  }

  $NrptCheck = @(Get-DnsClientNrptPolicy -ErrorAction SilentlyContinue)
  if ($NrptCheck.Count -gt 0) {
    Write-Host "[zond] Внимание: остались NRPT-правила DNS ($($NrptCheck.Count) шт.). Если VPN уже удалён, проверь Get-DnsClientNrptPolicy." -ForegroundColor Yellow
  }
  Write-Host "[zond] Откат завершён." -ForegroundColor Green
}

function Invoke-ZondDeepScan {
  $OutDir = Get-ZondOutputDir
  $OutFile = Join-Path $OutDir "zond-deep-report.json"
  $IsAdmin = $false
  try {
    $Id = [Security.Principal.WindowsIdentity]::GetCurrent()
    $Principal = New-Object Security.Principal.WindowsPrincipal($Id)
    $IsAdmin = $Principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
  } catch {}

  Write-Host ""
  Write-Host "[zond] Глубокая проверка системы (только чтение, ничего не удаляется и не запускается)..." -ForegroundColor DarkYellow
  if (-not $IsAdmin) {
    Write-Host "  Совет: без прав администратора часть путей процессов, служб и задач Windows может быть скрыта." -ForegroundColor DarkYellow
  }

  $SuspProcs = @()
  $SuspProcMap = @{}
  $UnsignedUserProcs = @()
  $RemoteToolsFound = @()
  $ExternalConns = @()
  $ListenOpen = @()
  $PersistFlags = @()
  $HiddenFiles = @()
  $SecurityFlags = @()
  $AdsFindings = @()
  $SigCache = @{}

  function Get-SigStatusCached([string]$PathStr) {
    if (-not $PathStr) { return "NoPath" }
    if ($SigCache.ContainsKey($PathStr)) { return $SigCache[$PathStr] }
    $st = "Missing"
    if (Test-Path -LiteralPath $PathStr) {
      try {
        $sig = Get-AuthenticodeSignature -LiteralPath $PathStr -ErrorAction SilentlyContinue
        if ($sig) { $st = [string]$sig.Status } else { $st = "Unknown" }
      } catch { $st = "Unknown" }
    }
    $SigCache[$PathStr] = $st
    return $st
  }

  function Test-IsPublicIp([string]$Ip) {
    if (-not $Ip) { return $false }
    if ($Ip -in @("0.0.0.0", "::", "127.0.0.1", "::1", "*")) { return $false }
    if ($Ip -match "^(127\.|10\.|192\.168\.|169\.254\.|172\.(1[6-9]|2[0-9]|3[01])\.|fc|fd|fe80:)") { return $false }
    return $true
  }

  $SysRoot = ($env:SystemRoot).TrimEnd("\")
  $SysNames = @("svchost.exe","lsass.exe","csrss.exe","explorer.exe","services.exe","winlogon.exe","smss.exe","wininit.exe","taskhostw.exe","dllhost.exe","conhost.exe","spoolsv.exe")
  $RiskyDirRe = '(?i)\\(temp|tmp|users\\public|downloads|\$recycle\.bin|programdata)\\'
  $RoamingRe = "(?i)\\appdata\\(roaming|local\\programs)\\"
  $LolCmdRe = "(?i)(-enc(odedcommand)?\s+[a-z0-9+/=]{16,}|-w(indowstyle)?\s+hidden|frombase64string|invoke-expression|\biex\b|downloadstring|downloadfile|mshta(\.exe)?\s+https?:|rundll32(\.exe)?\s+(javascript:|https?:)|regsvr32(\.exe)?\s+[^\r\n]*/i:https?:|certutil(\.exe)?\s+[^\r\n]*-urlcache|bitsadmin(\.exe)?\s+[^\r\n]*/transfer|api\.telegram\.org/bot)"
  $RemoteToolRe = "(?i)^(anydesk|teamviewer|rustdesk|tv_w32|tv_x64|winvnc|uvnc|tightvnc|ammyy|aa_v3|supremo|aeroadmin|parsec|screenconnect|connectwise|dwagent|meshagent|radmin|rserver3|sshd|ngrok|chisel|frpc|cloudflared)$"
  $BadPorts = @(4444, 5555, 1337, 6666, 6667, 9001, 31337, 12345, 2222)

  # --- 1. Сбор сетевых подключений заранее, чтобы связать с PID ---
  $Deep1 = Start-StepDots "[1/6] Все процессы и подписи"
  $ProcMap = @{}
  $AllCimProcs = @()
  try { $AllCimProcs = @(Get-CimInstance Win32_Process -ErrorAction SilentlyContinue) } catch {}
  foreach ($Cp in $AllCimProcs) { $ProcMap[[int]$Cp.ProcessId] = $Cp }

  $EstByPid = @{}
  $TcpEst = @()
  $TcpListen = @()
  try { $TcpEst = @(Get-NetTCPConnection -State Established -ErrorAction SilentlyContinue) } catch {}
  try { $TcpListen = @(Get-NetTCPConnection -State Listen -ErrorAction SilentlyContinue) } catch {}
  foreach ($C in $TcpEst) {
    $rip = [string]$C.RemoteAddress
    if (-not (Test-IsPublicIp $rip)) { continue }
    $pidVal = [int]$C.OwningProcess
    $ep = "${rip}:$($C.RemotePort)"
    if (-not $EstByPid.ContainsKey($pidVal)) { $EstByPid[$pidVal] = @() }
    if ($EstByPid[$pidVal] -notcontains $ep) { $EstByPid[$pidVal] += $ep }
  }

  $SeenUnsigned = @{}
  foreach ($Cp in $AllCimProcs) {
    $pidVal = [int]$Cp.ProcessId
    if ($pidVal -le 4) { continue }
    $pname = [string]$Cp.Name
    $pbase = [System.IO.Path]::GetFileNameWithoutExtension($pname)
    $ppath = [string]$Cp.ExecutablePath
    $pcmd = [string]$Cp.CommandLine
    $eps = if ($EstByPid.ContainsKey($pidVal)) { @($EstByPid[$pidVal]) } else { @() }

    if ($pbase -match $RemoteToolRe) {
      $RemoteToolsFound += [ordered]@{ name = $pname; pid = $pidVal; path = $ppath; remoteEndpoints = @($eps | Select-Object -First 4) }
    }

    $reasons = @()
    $severity = "ok"

    # Маскировка под системный процесс вне Windows
    if ($ppath -and ($SysNames -contains $pname.ToLower()) -and ($ppath -notmatch ("(?i)^" + [Regex]::Escape($SysRoot) + "\\"))) {
      $reasons += "подмена системного имени вне Windows"
      $severity = "danger"
    }

    # Процесс есть, но файла на диске уже нет (удалён после запуска)
    if ($ppath -and -not (Test-Path -LiteralPath $ppath)) {
      $reasons += "файл удалён с диска"
      $severity = "danger"
    }

    # Запуск из рискованного каталога
    if ($ppath -and $ppath -match $RiskyDirRe) {
      $reasons += "запуск из Temp/Public/Downloads/ProgramData"
      if ($severity -ne "danger") { $severity = "warning" }
    }

    # Подозрительная командная строка (LOLBin / скрытый PowerShell / бот API)
    if ($pcmd -and $pcmd -match $LolCmdRe -and $pcmd -notmatch "(?i)zond-windows\.ps1") {
      $reasons += "подозрительная команда ($($Matches[0].Substring(0, [Math]::Min(32, $Matches[0].Length))))"
      $severity = "danger"
    }

    # Проверка подписи для нестандартных, сетевых и подозрительных процессов
    $inWinSys = ($ppath -and $ppath -match ("(?i)^" + [Regex]::Escape($SysRoot) + "\\(System32|SysWOW64|WinSxS|SystemApps)\\"))
    $sigStatus = "Skipped"
    if ($ppath -and ($reasons.Count -gt 0 -or $eps.Count -gt 0 -or (-not $inWinSys -and $ppath -match $RoamingRe))) {
      $sigStatus = Get-SigStatusCached $ppath
      if ($sigStatus -in @("HashMismatch", "UnknownError")) {
        $reasons += "битая подпись ($sigStatus)"
        $severity = "danger"
      }
    }

    if ($reasons.Count -gt 0) {
      $reasonsStr = ($reasons -join "; ")
      $sKey = "$($pname.ToLower())|$($ppath.ToLower())|$reasonsStr"
      $Existing = $SuspProcMap[$sKey]
      if ($null -eq $Existing) {
        $entry = [ordered]@{
          name = $pname
          pid = $pidVal
          pids = @($pidVal)
          count = 1
          severity = $severity
          signature = $sigStatus
          path = $ppath
          reasons = $reasonsStr
          remoteEndpoints = @($eps | Select-Object -First 6)
        }
        $SuspProcMap[$sKey] = $entry
        $SuspProcs += $entry
      } else {
        $Existing.count++
        $Existing.pids = @($Existing.pids) + $pidVal
        if ($severity -eq "danger") { $Existing.severity = "danger" }
        if ($eps.Count -gt 0) {
          $MergedEps = @($Existing.remoteEndpoints) + @($eps) | Select-Object -Unique | Select-Object -First 6
          $Existing.remoteEndpoints = @($MergedEps)
        }
      }
    } elseif ($ppath -and $sigStatus -eq "NotSigned" -and -not $inWinSys -and $ppath -notmatch "(?i)\\Program Files") {
      $uKey = "$pname|$ppath"
      if (-not $SeenUnsigned.ContainsKey($uKey)) {
        $SeenUnsigned[$uKey] = $true
        $UnsignedUserProcs += [ordered]@{
          name = $pname
          pid = $pidVal
          path = $ppath
          remoteEndpoints = @($eps | Select-Object -First 4)
        }
      }
    }
  }

  if ($SuspProcs.Count -eq 0) {
    Stop-StepDots $Deep1 $true
  } else {
    $HasDangerProc = @($SuspProcs | Where-Object { $_.severity -eq "danger" }).Count -gt 0
    Stop-StepDots $Deep1 $false ("подозрительных: $($SuspProcs.Count)") $(if ($HasDangerProc) { "Red" } else { "Yellow" })
  }

  # --- 2. Внешние подключения и открытые LISTEN-порты ---
  $Deep2 = Start-StepDots "[2/6] Внешние подключения и порты"
  foreach ($pidKey in $EstByPid.Keys) {
    $cp = $ProcMap[$pidKey]
    $pname = if ($cp) { [string]$cp.Name } else { "PID:$pidKey" }
    $ppath = if ($cp) { [string]$cp.ExecutablePath } else { "" }
    $eps = @($EstByPid[$pidKey])
    $bad = $false
    foreach ($ep in $eps) {
      if ($ep -match ":([0-9]+)$") {
        if ($BadPorts -contains [int]$Matches[1]) { $bad = $true }
      }
    }
    if ($ppath -and $ppath -match $RiskyDirRe) { $bad = $true }
    $ExternalConns += [ordered]@{
      name = $pname
      pid = $pidKey
      path = $ppath
      endpoints = @($eps | Select-Object -First 5)
      totalEndpoints = $eps.Count
      suspicious = $bad
    }
  }
  $ExternalConns = @($ExternalConns | Sort-Object @{ Expression = { if ($_.suspicious) { 0 } else { 1 } } }, @{ Expression = { -$_.totalEndpoints } }, @{ Expression = { $_.name } })

  $SeenListen = @{}
  foreach ($L in $TcpListen) {
    $la = [string]$L.LocalAddress
    if ($la -notin @("0.0.0.0", "::")) { continue }
    $lp = [int]$L.LocalPort
    $pidVal = [int]$L.OwningProcess
    $cp = $ProcMap[$pidVal]
    $pname = if ($cp) { [string]$cp.Name } else { "PID:$pidVal" }
    $lkey = "${lp}|$pname"
    if (-not $SeenListen.ContainsKey($lkey)) {
      $SeenListen[$lkey] = $true
      $ListenOpen += [ordered]@{ address = $la; port = $lp; process = $pname; pid = $pidVal }
    }
  }
  $ListenOpen = @($ListenOpen | Sort-Object port)
  $SuspConnCount = @($ExternalConns | Where-Object { $_.suspicious }).Count
  if ($SuspConnCount -gt 0) {
    Stop-StepDots $Deep2 $false ("подозрительных: $SuspConnCount") "Red"
  } elseif ($RemoteToolsFound.Count -gt 0) {
    Stop-StepDots $Deep2 $false ("удалённый доступ: $($RemoteToolsFound.Count)") "Yellow"
  } else {
    Stop-StepDots $Deep2 $true
  }

  # --- 3. Автозагрузка, задачи, службы, IFEO и WMI ---
  $Deep3 = Start-StepDots "[3/6] Автозагрузка, IFEO, задачи, службы и WMI"
  $RunKeys = @(
    "HKCU:\Software\Microsoft\Windows\CurrentVersion\Run",
    "HKCU:\Software\Microsoft\Windows\CurrentVersion\RunOnce",
    "HKLM:\Software\Microsoft\Windows\CurrentVersion\Run",
    "HKLM:\Software\Microsoft\Windows\CurrentVersion\RunOnce",
    "HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run"
  )
  foreach ($Rk in $RunKeys) {
    try {
      $Item = Get-ItemProperty -Path $Rk -ErrorAction SilentlyContinue
      if (-not $Item) { continue }
      foreach ($Prop in $Item.PSObject.Properties) {
        if ($Prop.Name -match "^PS") { continue }
        $Val = [string]$Prop.Value
        if ($Val -match $RiskyDirRe -or $Val -match $LolCmdRe -or $Val -match "(?i)\\appdata\\roaming\\.*\.(vbs|js|hta|bat|ps1|exe)") {
          $PersistFlags += [ordered]@{ kind = "Run"; name = $Prop.Name; detail = $Val; severity = if ($Val -match $LolCmdRe) { "danger" } else { "warning" } }
        }
      }
    } catch {}
  }

  # Проверка IFEO Debugger (часто блокирует Taskmgr/PowerShell/Regedit/Defender)
  $IfeoTargets = @("taskmgr.exe","regedit.exe","cmd.exe","powershell.exe","pwsh.exe","msconfig.exe","explorer.exe","MsMpEng.exe","procexp.exe","ProcessHacker.exe")
  foreach ($It in $IfeoTargets) {
    try {
      $Ik = "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\$It"
      $Dbg = (Get-ItemProperty -Path $Ik -Name Debugger -ErrorAction SilentlyContinue).Debugger
      if ($Dbg) {
        $PersistFlags += [ordered]@{ kind = "IFEO"; name = $It; detail = "Debugger=$Dbg"; severity = "danger" }
      }
    } catch {}
  }

  # Проверка Winlogon Shell / Userinit
  try {
    $Wl = Get-ItemProperty -Path "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon" -ErrorAction SilentlyContinue
    if ($Wl) {
      if ($Wl.Shell -and $Wl.Shell.Trim().ToLower() -ne "explorer.exe") {
        $PersistFlags += [ordered]@{ kind = "Winlogon"; name = "Shell"; detail = [string]$Wl.Shell; severity = "danger" }
      }
      if ($Wl.Userinit -and $Wl.Userinit -notmatch "(?i)userinit\.exe,?\s*$") {
        $PersistFlags += [ordered]@{ kind = "Winlogon"; name = "Userinit"; detail = [string]$Wl.Userinit; severity = "danger" }
      }
    }
  } catch {}

  # Папки Startup
  foreach ($Sdir in @((Join-Path $env:APPDATA "Microsoft\Windows\Start Menu\Programs\Startup"), (Join-Path $env:ProgramData "Microsoft\Windows\Start Menu\Programs\Startup"))) {
    if (Test-Path -LiteralPath $Sdir) {
      Get-ChildItem -LiteralPath $Sdir -Force -ErrorAction SilentlyContinue | Where-Object { -not $_.PSIsContainer -and $_.Name -ne "desktop.ini" } | ForEach-Object {
        $sev = if ($_.Extension -match "(?i)^\.(vbs|vbe|hta|js|jse|bat|cmd|ps1|scr)$") { "warning" } else { "info" }
        $PersistFlags += [ordered]@{ kind = "Startup"; name = $_.Name; detail = $_.FullName; severity = $sev }
      }
    }
  }

  # Планировщик задач (вне \Microsoft\)
  try {
    $Tasks = @(Get-ScheduledTask -ErrorAction SilentlyContinue | Where-Object { $_.TaskPath -notmatch "^\\Microsoft\\" -and $_.State -ne "Disabled" })
    foreach ($Tk in $Tasks) {
      $Acts = (@($Tk.Actions | ForEach-Object { "$($_.Execute) $($_.Arguments)".Trim() }) -join " | ")
      if ($Acts -match "(?i)(powershell|pwsh|wscript|cscript|mshta|rundll32|regsvr32|certutil|bitsadmin|\\temp\\|\\tmp\\|\\users\\public\\|\\programdata\\|\\downloads\\|\\appdata\\roaming\\)") {
        $sev = if ($Acts -match $LolCmdRe -or $Acts -match $RiskyDirRe) { "danger" } else { "warning" }
        $PersistFlags += [ordered]@{ kind = "Task"; name = "$($Tk.TaskPath)$($Tk.TaskName)"; detail = $Acts.Substring(0, [Math]::Min(180, $Acts.Length)); severity = $sev }
      }
    }
  } catch {}

  # Сторонние службы из рискованных путей (без встроенных служб Defender и драйвера NVIDIA)
  try {
    $Svcs = @(Get-CimInstance Win32_Service -ErrorAction SilentlyContinue | Where-Object {
      $pn = [string]$_.PathName
      if (-not $pn) { return $false }
      $exeOnly = if ($pn -match '^"([^"]+)"') { $Matches[1] } else { ($pn -split '\s+')[0] }
      if ($exeOnly -match '(?i)\\ProgramData\\Microsoft\\Windows Defender\\Platform\\') { return $false }
      if ($exeOnly -match '(?i)\\Windows\\System32\\DriverStore\\') { return $false }
      ($exeOnly -match $RiskyDirRe -or $pn -match $LolCmdRe)
    })
    foreach ($Sv in $Svcs) {
      $sev = if ($Sv.PathName -match $LolCmdRe) { "danger" } else { "warning" }
      $PersistFlags += [ordered]@{ kind = "Service"; name = "$($Sv.Name) [$($Sv.State)]"; detail = [string]$Sv.PathName; severity = $sev }
    }
  } catch {}

  # WMI Event Subscriptions (скрытое закрепление)
  try {
    $WmiCons = @(Get-CimInstance -Namespace root\subscription -ClassName CommandLineEventConsumer -ErrorAction SilentlyContinue)
    foreach ($Wc in $WmiCons) {
      $PersistFlags += [ordered]@{ kind = "WMI"; name = [string]$Wc.Name; detail = [string]$Wc.CommandLineTemplate; severity = "danger" }
    }
    $WmiAct = @(Get-CimInstance -Namespace root\subscription -ClassName ActiveScriptEventConsumer -ErrorAction SilentlyContinue)
    foreach ($Wa in $WmiAct) {
      $PersistFlags += [ordered]@{ kind = "WMI"; name = [string]$Wa.Name; detail = "ActiveScriptEventConsumer"; severity = "danger" }
    }
  } catch {}

  if ($PersistFlags.Count -eq 0) {
    Stop-StepDots $Deep3 $true
  } else {
    $HasDangerPers = @($PersistFlags | Where-Object { $_.severity -eq "danger" }).Count -gt 0
    Stop-StepDots $Deep3 $false ("найдено: $($PersistFlags.Count)") $(if ($HasDangerPers) { "Red" } else { "Yellow" })
  }

  # --- 4. Скрытые, свежие (14 дн.) файлы и ADS ---
  $Deep4 = Start-StepDots "[4/6] Скрытые и свежие файлы в зонах сброса"
  $Cutoff = (Get-Date).AddDays(-14)
  $ExecExtRe = "(?i)^\.(exe|dll|sys|scr|pif|vbs|vbe|hta|js|jse|wsf|bat|cmd|ps1)$"
  $DoubleExtRe = "(?i)\.(pdf|txt|doc|docx|png|jpg|jpeg|zip|rar|mp3|mp4)\.(exe|msi|scr|bat|cmd|ps1|vbs|hta|js|lnk|pif)$"
  $DropZones = @(
    @{ Path = $env:TEMP; Depth = 2; CheckFresh = $true },
    @{ Path = (Join-Path $env:PUBLIC ""); Depth = 2; CheckFresh = $true },
    @{ Path = (Join-Path $env:USERPROFILE "Downloads"); Depth = 2; CheckFresh = $true },
    @{ Path = (Join-Path $env:USERPROFILE "Desktop"); Depth = 1; CheckFresh = $true },
    @{ Path = $env:APPDATA; Depth = 2; CheckFresh = $false },
    @{ Path = $env:ProgramData; Depth = 2; CheckFresh = $false }
  )
  $SeenFiles = @{}
  foreach ($Dz in $DropZones) {
    if (-not $Dz.Path -or -not (Test-Path -LiteralPath $Dz.Path)) { continue }
    $Items = @(Get-ChildItem -LiteralPath $Dz.Path -Force -File -Recurse -Depth $Dz.Depth -ErrorAction SilentlyContinue | Select-Object -First 400)
    foreach ($F in $Items) {
      if ($SeenFiles.ContainsKey($F.FullName)) { continue }
      if ($F.Name -match "(?i)^zond-(windows|linux)\.(ps1|bat|sh)$") { continue }
      $isHidden = [bool]($F.Attributes -band [System.IO.FileAttributes]::Hidden) -or [bool]($F.Attributes -band [System.IO.FileAttributes]::System)
      $isExec = ($F.Extension -match $ExecExtRe)
      $isDouble = ($F.Name -match $DoubleExtRe)
      $isFresh = ($Dz.CheckFresh -and $F.LastWriteTime -ge $Cutoff)
      if ($isDouble -or ($isExec -and ($isHidden -or $isFresh))) {
        $SeenFiles[$F.FullName] = $true
        $tag = if ($isDouble) { "двойное расширение" } elseif ($isHidden) { "скрытый/системный" } else { "свежий (<=14 дн.)" }
        $HiddenFiles += [ordered]@{
          name = $F.Name
          path = $F.FullName
          reason = $tag
          modified = $F.LastWriteTime.ToString("yyyy-MM-dd HH:mm")
          sizeKB = [Math]::Round($F.Length / 1KB, 1)
          severity = if ($isDouble -or $isHidden) { "danger" } else { "warning" }
        }
      }
      # Быстрая проверка нестандартных ADS-потоков на верхнем уровне
      if ($Dz.CheckFresh -and $AdsFindings.Count -lt 15) {
        try {
          $Streams = @(Get-Item -LiteralPath $F.FullName -Stream * -ErrorAction SilentlyContinue | Where-Object { $_.Stream -notin @(':$DATA', "Zone.Identifier", "SmartScreen") })
          foreach ($St in $Streams) {
            $AdsFindings += "$($F.Name):$($St.Stream) ($($St.Length) байт)"
          }
        } catch {}
      }
    }
  }
  $HiddenFiles = @($HiddenFiles | Sort-Object @{ Expression = { if ($_.severity -eq "danger") { 0 } else { 1 } } }, @{ Expression = { $_.modified } } | Select-Object -First 40)
  if ($HiddenFiles.Count -eq 0 -and $AdsFindings.Count -eq 0) {
    Stop-StepDots $Deep4 $true
  } else {
    $HasDangerFile = (@($HiddenFiles | Where-Object { $_.severity -eq "danger" }).Count -gt 0)
    Stop-StepDots $Deep4 $false ("файлов: $($HiddenFiles.Count)") $(if ($HasDangerFile) { "Red" } else { "Yellow" })
  }

  # --- 5. Анти-анализ, исключения Defender, политики и hosts ---
  $Deep5 = Start-StepDots "[5/6] Защита, исключения Defender и анти-анализ"
  try {
    $DefPol = Get-ItemProperty -Path "HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender\Real-Time Protection" -ErrorAction SilentlyContinue
    $DefBase = Get-ItemProperty -Path "HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender" -ErrorAction SilentlyContinue
    if (($DefPol -and $DefPol.DisableRealtimeMonitoring -eq 1) -or ($DefBase -and $DefBase.DisableAntiSpyware -eq 1)) {
      $SecurityFlags += "Windows Defender отключён через политику реестра"
    }
  } catch {}
  try {
    $MpPref = Get-MpPreference -ErrorAction SilentlyContinue
    if ($MpPref) {
      if ($MpPref.ExclusionPath) {
        $ExPaths = @($MpPref.ExclusionPath | Where-Object { $_ })
        if ($ExPaths.Count -gt 0) { $SecurityFlags += "Исключения Defender (пути): " + (($ExPaths | Select-Object -First 5) -join ", ") }
      }
      if ($MpPref.ExclusionProcess) {
        $ExProcs = @($MpPref.ExclusionProcess | Where-Object { $_ })
        if ($ExProcs.Count -gt 0) {
          $ProcTag = if (($ExProcs -join " ") -match "(?i)(powershell|pwsh|cmd\.exe|wscript|cscript|mshta|rundll32|regsvr32|certutil|bitsadmin)") { " [ОПАСНО: LOLBin в исключениях!]" } else { "" }
          $SecurityFlags += "Исключения Defender (процессы)${ProcTag}: " + (($ExProcs | Select-Object -First 5) -join ", ")
        }
      }
      if ($MpPref.ExclusionExtension) {
        $ExExts = @($MpPref.ExclusionExtension | Where-Object { $_ })
        if ($ExExts.Count -gt 0) { $SecurityFlags += "Исключения Defender (расширения): " + (($ExExts | Select-Object -First 8) -join ", ") }
      }
    }
  } catch {}
  try {
    $SysPol = Get-ItemProperty -Path "HKCU:\Software\Microsoft\Windows\CurrentVersion\Policies\System" -ErrorAction SilentlyContinue
    if ($SysPol -and $SysPol.DisableTaskMgr -eq 1) { $SecurityFlags += "Диспетчер задач отключён политикой (DisableTaskMgr=1)" }
    if ($SysPol -and $SysPol.DisableRegistryTools -eq 1) { $SecurityFlags += "Редактор реестра отключён политикой (DisableRegistryTools=1)" }
    $CmdPol = Get-ItemProperty -Path "HKCU:\Software\Policies\Microsoft\Windows\System" -ErrorAction SilentlyContinue
    if ($CmdPol -and $CmdPol.DisableCMD -ge 1) { $SecurityFlags += "Командная строка ограничена политикой (DisableCMD)" }
  } catch {}
  if (Test-Path -LiteralPath $HostsPath) {
    $HijackLines = @(Get-Content -LiteralPath $HostsPath -ErrorAction SilentlyContinue | Where-Object { $_ -and -not $_.TrimStart().StartsWith("#") -and $_ -match "(?i)\b(kaspersky|drweb|eset|virustotal|malwarebytes|windowsupdate|defender|sberbank|tbank|gosuslugi|github\.com)\b" })
    if ($HijackLines.Count -gt 0) {
      $SecurityFlags += "Подмена защитных/ключевых доменов в hosts ($($HijackLines.Count) стр.)"
    }
  }
  $AuthRootTps = @{}
  try { Get-ChildItem "Cert:\LocalMachine\AuthRoot" -ErrorAction SilentlyContinue | ForEach-Object { $AuthRootTps[$_.Thumbprint] = $true } } catch {}
  $BadCaList = @()
  $CaFlagRe = "(?i)zapret|censor|mitmproxy|fiddler|charles|burp|proxyman|clash|xray|v2ray|stealer|goodbyedpi|russian trusted (root|sub)|mincifry|mincomsvyaz|минкомсвязь|минцифр|нуц|roskazna|казначейство"
  $DeepTrustedCaRe = "(?i)microsoft|digicert|globalsign|sectigo|comodo|verisign|entrust|baltimore|amazon|google|isrg|let's encrypt|godaddy|go daddy|thawte|symantec|geotrust|starfield|usertrust|addtrust|cybertrust|identrust|quovadis|actalis|buypass|ssl\.com|certainly|gts root|securetrust|certum|unizeto|trustwave|swisssign|d-trust|telesec|telekom|harica|affirmtrust|telia|oiste|wisekey|emsign|secom|netlock|twca|cfca|gdca|microsec|e-tugra|camerfirma|izenpe|aaa certificate|dst root|startcom|xramp|disig"
  foreach ($Sp in @("Cert:\LocalMachine\Root", "Cert:\CurrentUser\Root")) {
    try {
      Get-ChildItem $Sp -ErrorAction SilentlyContinue | ForEach-Object {
        $Si = "$($_.Subject) $($_.Issuer)"
        if ($Si -match $CaFlagRe -or ($Sp -eq "Cert:\CurrentUser\Root" -and -not $AuthRootTps.ContainsKey($_.Thumbprint) -and $Si -notmatch $DeepTrustedCaRe)) {
          $BadCaList += "$($_.Subject)"
        }
      }
    } catch {}
  }
  $BadCaList = @($BadCaList | Select-Object -Unique)
  if ($BadCaList.Count -gt 0) {
    $SecurityFlags += ("Нежелательные/сторонние Root CA ($($BadCaList.Count) шт.): " + (($BadCaList | Select-Object -First 3) -join "; "))
  }
  if ($SecurityFlags.Count -eq 0) {
    Stop-StepDots $Deep5 $true
  } else {
    Stop-StepDots $Deep5 $false ("проблем: $($SecurityFlags.Count)") "Red"
  }

  # --- 6. Аудит расширений браузеров (политики, сторонние, опасные права) ---
  $Deep6 = Start-StepDots "[6/6] Расширения браузеров (политики и права)"
  $ForcedExtPolicies = @()
  $ForcedExtIds = @{}
  $BrowserExts = @()
  $ExtScannedTotal = 0

  $ExtHighPerms = @("cookies", "proxy", "webRequest", "webRequestBlocking", "debugger", "nativeMessaging", "clipboardRead")
  $ExtWarnPerms = @("declarativeNetRequest", "management", "history", "tabs")
  $ExtBroadHostRe = '^(<all_urls>|\*://\*/\*|http://\*/\*|https://\*/\*|\*://\*\.\*.*)$'
  $StoreUrlRe = '(?i)(clients2\.google\.com/service/update2/crx|edge\.microsoft\.com/extensionwebstorebase|addons\.opera\.com|browser\.yandex)'

  function Resolve-ExtLocalizedName([string]$ExtDir, [string]$RawName) {
    if (-not $RawName) { return "" }
    if ($RawName -match '^__MSG_(.+)__$') {
      $MsgKey = $Matches[1]
      foreach ($Loc in @("ru", "en", "en_US", "en_GB")) {
        $LocFile = Join-Path $ExtDir "_locales\$Loc\messages.json"
        if (Test-Path -LiteralPath $LocFile) {
          try {
            $LocObj = Get-Content -LiteralPath $LocFile -Raw -Encoding UTF8 -ErrorAction Stop | ConvertFrom-Json
            foreach ($Prop in $LocObj.PSObject.Properties) {
              if ($Prop.Name -ieq $MsgKey -and $Prop.Value -and $Prop.Value.message) {
                return [string]$Prop.Value.message
              }
            }
          } catch {}
        }
      }
    }
    return $RawName
  }

  $ExtPolTargets = @(
    @{ Browser = "Chrome"; Path = "Google\Chrome" },
    @{ Browser = "Edge"; Path = "Microsoft\Edge" },
    @{ Browser = "Brave"; Path = "BraveSoftware\Brave" },
    @{ Browser = "Yandex"; Path = "Yandex\YandexBrowser" }
  )
  foreach ($Hive in @("HKLM:", "HKCU:")) {
    foreach ($Pt in $ExtPolTargets) {
      $ForcePath = "$Hive\SOFTWARE\Policies\$($Pt.Path)\ExtensionInstallForcelist"
      if (Test-Path -LiteralPath $ForcePath) {
        try {
          $FpItem = Get-ItemProperty -LiteralPath $ForcePath -ErrorAction SilentlyContinue
          if ($FpItem) {
            foreach ($Prop in $FpItem.PSObject.Properties) {
              if ($Prop.Name -match "^PS") { continue }
              $Val = [string]$Prop.Value
              if (-not $Val) { continue }
              $Eid = ($Val -split ";")[0].Trim()
              if ($Eid) { $ForcedExtIds[$Eid.ToLower()] = $true }
              $ForcedExtPolicies += [ordered]@{
                browser = $Pt.Browser
                hive = $Hive
                kind = "ExtensionInstallForcelist"
                key = $Prop.Name
                value = $Val
              }
            }
          }
        } catch {}
      }
      $SettingsPath = "$Hive\SOFTWARE\Policies\$($Pt.Path)"
      if (Test-Path -LiteralPath $SettingsPath) {
        try {
          $EsRaw = (Get-ItemProperty -LiteralPath $SettingsPath -Name "ExtensionSettings" -ErrorAction SilentlyContinue).ExtensionSettings
          if ($EsRaw -and ($EsRaw -match "(?i)force_installed")) {
            $ForcedExtPolicies += [ordered]@{
              browser = $Pt.Browser
              hive = $Hive
              kind = "ExtensionSettings"
              key = "ExtensionSettings"
              value = "содержит force_installed"
            }
            try {
              $EsObj = $EsRaw | ConvertFrom-Json
              foreach ($Prop in $EsObj.PSObject.Properties) {
                if ($Prop.Value -and $Prop.Value.installation_mode -eq "force_installed") {
                  $ForcedExtIds[$Prop.Name.ToLower()] = $true
                }
              }
            } catch {}
          }
        } catch {}
      }
    }
    $FfExtPolPath = "$Hive\SOFTWARE\Policies\Mozilla\Firefox\Extensions"
    if (Test-Path -LiteralPath $FfExtPolPath) {
      try {
        $FfPolObj = Get-ItemProperty -LiteralPath $FfExtPolPath -ErrorAction SilentlyContinue
        if ($FfPolObj) {
          foreach ($Prop in $FfPolObj.PSObject.Properties) {
            if ($Prop.Name -match "^PS") { continue }
            $ForcedExtPolicies += [ordered]@{
              browser = "Firefox"
              hive = $Hive
              kind = "Extensions"
              key = $Prop.Name
              value = ([string]$Prop.Value)
            }
          }
        }
      } catch {}
    }
  }

  $ChromiumRoots = @(
    @{ Browser = "Chrome"; Dir = Join-Path $env:LOCALAPPDATA "Google\Chrome\User Data" },
    @{ Browser = "Edge"; Dir = Join-Path $env:LOCALAPPDATA "Microsoft\Edge\User Data" },
    @{ Browser = "Brave"; Dir = Join-Path $env:LOCALAPPDATA "BraveSoftware\Brave-Browser\User Data" },
    @{ Browser = "Yandex"; Dir = Join-Path $env:LOCALAPPDATA "Yandex\YandexBrowser\User Data" }
  )
  foreach ($Cr in $ChromiumRoots) {
    if (-not $Cr.Dir -or -not (Test-Path -LiteralPath $Cr.Dir)) { continue }
    $Profiles = @(Get-ChildItem -LiteralPath $Cr.Dir -Directory -ErrorAction SilentlyContinue | Where-Object { $_.Name -eq "Default" -or $_.Name -match "^Profile \d+$" })
    foreach ($Prof in $Profiles) {
      $ExtRoot = Join-Path $Prof.FullName "Extensions"
      if (-not (Test-Path -LiteralPath $ExtRoot)) { continue }
      $ExtFolders = @(Get-ChildItem -LiteralPath $ExtRoot -Directory -ErrorAction SilentlyContinue)
      foreach ($Ef in $ExtFolders) {
        $VerDirs = @(Get-ChildItem -LiteralPath $Ef.FullName -Directory -ErrorAction SilentlyContinue | Sort-Object Name -Descending)
        if ($VerDirs.Count -eq 0) { continue }
        $Latest = $VerDirs[0]
        $MfPath = Join-Path $Latest.FullName "manifest.json"
        if (-not (Test-Path -LiteralPath $MfPath)) { continue }
        $ExtScannedTotal++
        try {
          $Mf = Get-Content -LiteralPath $MfPath -Raw -Encoding UTF8 -ErrorAction Stop | ConvertFrom-Json
          $ExtName = Resolve-ExtLocalizedName $Latest.FullName ([string]$Mf.name)
          if (-not $ExtName) { $ExtName = $Ef.Name }
          $UpdateUrl = [string]$Mf.update_url
          $IsNonStore = (-not $UpdateUrl -or $UpdateUrl -notmatch $StoreUrlRe)
          $IsForced = $ForcedExtIds.ContainsKey($Ef.Name.ToLower())

          $AllPerms = @()
          if ($Mf.permissions) { $AllPerms += @($Mf.permissions | Where-Object { $_ -is [string] }) }
          if ($Mf.optional_permissions) { $AllPerms += @($Mf.optional_permissions | Where-Object { $_ -is [string] }) }
          $AllHosts = @()
          if ($Mf.host_permissions) { $AllHosts += @($Mf.host_permissions | Where-Object { $_ -is [string] }) }
          $AllHosts += @($AllPerms | Where-Object { $_ -match $ExtBroadHostRe })
          $HasBroadHost = (@($AllHosts | Where-Object { $_ -match $ExtBroadHostRe }).Count -gt 0)
          $RiskyHighFound = @($AllPerms | Where-Object { $ExtHighPerms -contains $_ } | Select-Object -Unique)
          $RiskyWarnFound = @($AllPerms | Where-Object { $ExtWarnPerms -contains $_ } | Select-Object -Unique)
          $RiskyAll = @($RiskyHighFound + $RiskyWarnFound | Select-Object -Unique)

          $Reasons = @()
          $Sev = "ok"
          if ($IsForced) { $Reasons += "принудительная установка политикой"; $Sev = "danger" }
          if ($IsNonStore) {
            $Reasons += if (-not $UpdateUrl) { "без update_url (стороннее/unpacked)" } else { "не из официального магазина" }
            if ($RiskyHighFound.Count -gt 0) { $Sev = "danger" }
            elseif ($RiskyAll.Count -gt 0 -and $Sev -ne "danger") { $Sev = "warning" }
          }
          if (($RiskyHighFound -contains "debugger") -and $HasBroadHost) {
            $Reasons += "debugger + доступ ко всем сайтам"
            $Sev = "danger"
          } elseif ($RiskyHighFound.Count -gt 0 -and $HasBroadHost) {
            $Reasons += "опасные права + доступ ко всем сайтам"
            if ($Sev -eq "ok") { $Sev = "warning" }
          } elseif ($RiskyAll.Count -ge 3) {
            $Reasons += "много чувствительных прав ($($RiskyAll.Count))"
            if ($Sev -eq "ok") { $Sev = "warning" }
          }
          if ($Sev -ne "ok") {
            $BrowserExts += [ordered]@{
              browser = $Cr.Browser
              profile = $Prof.Name
              id = $Ef.Name
              name = $ExtName
              version = [string]$Mf.version
              nonStore = $IsNonStore
              forced = $IsForced
              broadHosts = $HasBroadHost
              riskyPerms = $RiskyAll
              reasons = ($Reasons -join "; ")
              severity = $Sev
            }
          }
        } catch {}
      }
    }
  }

  $FfProfilesRoot = Join-Path $env:APPDATA "Mozilla\Firefox\Profiles"
  if (Test-Path -LiteralPath $FfProfilesRoot) {
    $FfProfs = @(Get-ChildItem -LiteralPath $FfProfilesRoot -Directory -ErrorAction SilentlyContinue)
    foreach ($Fp in $FfProfs) {
      $EjPath = Join-Path $Fp.FullName "extensions.json"
      if (-not (Test-Path -LiteralPath $EjPath)) { continue }
      try {
        $Ej = Get-Content -LiteralPath $EjPath -Raw -Encoding UTF8 -ErrorAction Stop | ConvertFrom-Json
        if (-not $Ej -or -not $Ej.addons) { continue }
        foreach ($Ad in $Ej.addons) {
          $Loc = [string]$Ad.location
          if ($Loc -in @("app-builtin", "app-system-defaults", "app-system-addons")) { continue }
          if ($Ad.type -ne "extension") { continue }
          $ExtScannedTotal++
          $AdName = if ($Ad.defaultLocale -and $Ad.defaultLocale.name) { [string]$Ad.defaultLocale.name } else { [string]$Ad.id }
          $Signed = if ($null -ne $Ad.signedState) { [int]$Ad.signedState } else { -99 }
          $IsUnsigned = ($Signed -eq 0 -or $Signed -eq -1)
          $Perms = @()
          $Origins = @()
          if ($Ad.userPermissions) {
            if ($Ad.userPermissions.permissions) { $Perms = @($Ad.userPermissions.permissions) }
            if ($Ad.userPermissions.origins) { $Origins = @($Ad.userPermissions.origins) }
          }
          $HasBroadHost = (@($Origins | Where-Object { $_ -match $ExtBroadHostRe }).Count -gt 0)
          $RiskyHighFound = @($Perms | Where-Object { $ExtHighPerms -contains $_ } | Select-Object -Unique)
          $RiskyWarnFound = @($Perms | Where-Object { $ExtWarnPerms -contains $_ } | Select-Object -Unique)
          $RiskyAll = @($RiskyHighFound + $RiskyWarnFound | Select-Object -Unique)
          $Reasons = @()
          $Sev = "ok"
          if ($IsUnsigned) { $Reasons += "неподписанное/sideload"; $Sev = "danger" }
          if ($Loc -notin @("app-profile", "app-global")) { $Reasons += "нестандартный источник ($Loc)"; if ($Sev -eq "ok") { $Sev = "warning" } }
          if ($RiskyHighFound.Count -gt 0 -and $HasBroadHost) { $Reasons += "опасные права + доступ ко всем сайтам"; if ($Sev -eq "ok") { $Sev = "warning" } }
          if ($Sev -ne "ok") {
            $BrowserExts += [ordered]@{
              browser = "Firefox"
              profile = $Fp.Name
              id = [string]$Ad.id
              name = $AdName
              version = [string]$Ad.version
              nonStore = $IsUnsigned
              forced = $false
              broadHosts = $HasBroadHost
              riskyPerms = $RiskyAll
              reasons = ($Reasons -join "; ")
              severity = $Sev
            }
          }
        }
      } catch {}
    }
  }

  $BrowserExts = @($BrowserExts | Sort-Object @{ Expression = { if ($_.severity -eq "danger") { 0 } else { 1 } } }, @{ Expression = { $_.browser } }, @{ Expression = { $_.name } })
  if ($ForcedExtPolicies.Count -eq 0 -and $BrowserExts.Count -eq 0) {
    Stop-StepDots $Deep6 $true "проверено: $ExtScannedTotal"
  } else {
    $HasDangerExt = ($ForcedExtPolicies.Count -gt 0 -or @($BrowserExts | Where-Object { $_.severity -eq "danger" }).Count -gt 0)
    Stop-StepDots $Deep6 $false ("политик: $($ForcedExtPolicies.Count), флагов: $($BrowserExts.Count)") $(if ($HasDangerExt) { "Red" } else { "Yellow" })
  }

  # === ВЫВОД ===
  Write-Host ""
  Write-Host "================ ГЛУБОКАЯ ПРОВЕРКА СИСТЕМЫ ================" -ForegroundColor DarkYellow
  Write-Host "  Уровни: [!] критично   [~] предупреждение   [i] информация (не обязательно угроза)" -ForegroundColor DarkGray

  Write-Host ""
  Write-Host "[1. Подозрительные процессы ($($SuspProcs.Count))]" -ForegroundColor White
  if ($SuspProcs.Count -eq 0) {
    Write-Host "  [ok] Явно подозрительных процессов не найдено." -ForegroundColor Green
  } else {
    foreach ($P in ($SuspProcs | Sort-Object @{ Expression = { if ($_.severity -eq "danger") { 0 } else { 1 } } } | Select-Object -First 20)) {
      $Col = if ($P.severity -eq "danger") { "Red" } else { "Yellow" }
      $Tag = if ($P.severity -eq "danger") { "[!]" } else { "[~]" }
      $Ep = if ($P.remoteEndpoints.Count -gt 0) { " -> " + ($P.remoteEndpoints -join ", ") } else { "" }
      $Label = if ($P.count -gt 1) { "$($P.name) (x$($P.count))" } else { $P.name }
      $PidText = if ($P.count -gt 1) { "$($P.pid) (+$($P.count - 1))" } else { "$($P.pid)" }
      Write-Host ("  {0} {1,-22} PID:{2,-10} [{3}] {4}{5}" -f $Tag, $Label, $PidText, $P.signature, $P.reasons, $Ep) -ForegroundColor $Col
      if ($P.path) { Write-Host ("      {0}" -f $P.path) -ForegroundColor DarkGray }
      if ($P.signature -eq "HashMismatch") {
        Write-Host "      Пояснение: подпись файла не совпадает — часто бывает после патчеров (например, SpotX/Spicetify). Проверь путь и адреса." -ForegroundColor DarkGray
      }
    }
  }
  if ($UnsignedUserProcs.Count -gt 0) {
    Write-Host ("  Неподписанные из AppData (справочно: $($UnsignedUserProcs.Count) шт.):") -ForegroundColor DarkGray
    foreach ($Up in ($UnsignedUserProcs | Select-Object -First 8)) {
      $Ep = if ($Up.remoteEndpoints.Count -gt 0) { " -> " + ($Up.remoteEndpoints -join ", ") } else { "" }
      Write-Host ("    * {0,-18} {1}{2}" -f $Up.name, $Up.path, $Ep) -ForegroundColor DarkGray
    }
  }

  Write-Host ""
  Write-Host "[2. Внешние подключения (ESTABLISHED: $($ExternalConns.Count) проц.) и удалённый доступ]" -ForegroundColor White
  if ($RemoteToolsFound.Count -gt 0) {
    foreach ($Rt in $RemoteToolsFound) {
      $Ep = if ($Rt.remoteEndpoints.Count -gt 0) { " -> " + ($Rt.remoteEndpoints -join ", ") } else { "" }
      Write-Host ("  [!] Удалённый доступ/туннель: {0} (PID {1}){2}" -f $Rt.name, $Rt.pid, $Ep) -ForegroundColor Yellow
    }
    Write-Host "      Пояснение: если ставил эту программу сам (AnyDesk/RustDesk/ssh и т. п.) — это норма." -ForegroundColor DarkGray
  } else {
    Write-Host "  [ok] Активных программ удалённого доступа (AnyDesk/RustDesk/TeamViewer/VNC/ssh) не найдено." -ForegroundColor Green
  }
  foreach ($Ec in ($ExternalConns | Select-Object -First 15)) {
    $Col = if ($Ec.suspicious) { "Red" } else { "Gray" }
    $Tag = if ($Ec.suspicious) { "[!]" } else { " * " }
    $More = if ($Ec.totalEndpoints -gt 5) { " (+$($Ec.totalEndpoints - 5))" } else { "" }
    Write-Host ("  {0} {1,-20} -> {2}{3}" -f $Tag, $Ec.name, ($Ec.endpoints -join ", "), $More) -ForegroundColor $Col
  }
  if ($ListenOpen.Count -gt 0) {
    Write-Host "  Открытые в сеть LISTEN-порты (0.0.0.0 / ::):" -ForegroundColor Gray
    foreach ($Lo in ($ListenOpen | Select-Object -First 12)) {
      Write-Host ("    :{0,-6} {1,-20} ({2})" -f $Lo.port, $Lo.process, $Lo.address) -ForegroundColor DarkGray
    }
  }

  Write-Host ""
  Write-Host "[3. Автозагрузка, IFEO, задачи, службы и WMI ($($PersistFlags.Count))]" -ForegroundColor White
  if ($PersistFlags.Count -eq 0) {
    Write-Host "  [ok] Подозрительных точек закрепления не найдено." -ForegroundColor Green
  } else {
    foreach ($Pf in ($PersistFlags | Sort-Object @{ Expression = { if ($_.severity -eq "danger") { 0 } elseif ($_.severity -eq "warning") { 1 } else { 2 } } } | Select-Object -First 20)) {
      $Col = if ($Pf.severity -eq "danger") { "Red" } elseif ($Pf.severity -eq "warning") { "Yellow" } else { "Gray" }
      $Tag = if ($Pf.severity -eq "danger") { "[!]" } elseif ($Pf.severity -eq "warning") { "[~]" } else { "[i]" }
      Write-Host ("  {0} [{1,-8}] {2}" -f $Tag, $Pf.kind, $Pf.name) -ForegroundColor $Col
      Write-Host ("      {0}" -f $Pf.detail) -ForegroundColor DarkGray
    }
  }

  Write-Host ""
  Write-Host "[4. Скрытые и свежие файлы (<=14 дн.): $($HiddenFiles.Count)]" -ForegroundColor White
  if ($HiddenFiles.Count -eq 0) {
    Write-Host "  [ok] Подозрительных скрытых/свежих исполняемых файлов не найдено." -ForegroundColor Green
  } else {
    foreach ($Hf in ($HiddenFiles | Select-Object -First 18)) {
      $Col = if ($Hf.severity -eq "danger") { "Red" } else { "Yellow" }
      $Tag = if ($Hf.severity -eq "danger") { "[!]" } else { "[~]" }
      Write-Host ("  {0} {1,-28} {2} ({3}, {4} КБ)" -f $Tag, $Hf.name, $Hf.reason, $Hf.modified, $Hf.sizeKB) -ForegroundColor $Col
      Write-Host ("      {0}" -f $Hf.path) -ForegroundColor DarkGray
    }
    Write-Host "      Пояснение: свежий файл сам по себе не вредонос — проверь папку и источник скачивания." -ForegroundColor DarkGray
  }
  if ($AdsFindings.Count -gt 0) {
    Write-Host "  [!] Нестандартные потоки ADS: $($AdsFindings -join ', ')" -ForegroundColor Yellow
  }

  Write-Host ""
  Write-Host "[5. Защита и анти-анализ]" -ForegroundColor White
  if ($SecurityFlags.Count -eq 0) {
    Write-Host "  [ok] Политики защиты, hosts и Root CA без явных подмен." -ForegroundColor Green
  } else {
    foreach ($Sf in $SecurityFlags) {
      Write-Host ("  [!] {0}" -f $Sf) -ForegroundColor Red
    }
  }
  Write-Host "  Примечание: умный вредонос может прятаться по имени zond/powershell или на уровне ядра." -ForegroundColor DarkGray
  Write-Host "  Если подозреваешь скрытый руткит - прогони Defender Offline или загрузку с Live USB." -ForegroundColor DarkGray

  Write-Host ""
  Write-Host "[6. Расширения браузеров (проверено: $ExtScannedTotal, флагов: $($BrowserExts.Count), политик: $($ForcedExtPolicies.Count))]" -ForegroundColor White
  if ($ForcedExtPolicies.Count -gt 0) {
    foreach ($Fp in $ForcedExtPolicies) {
      Write-Host ("  [!] [Политика {0} {1}] {2} = {3}" -f $Fp.browser, $Fp.hive, $Fp.key, $Fp.value) -ForegroundColor Red
    }
  }
  if ($BrowserExts.Count -eq 0 -and $ForcedExtPolicies.Count -eq 0) {
    Write-Host "  [ok] Принудительных политик и подозрительных расширений не найдено." -ForegroundColor Green
  } else {
    foreach ($Be in ($BrowserExts | Select-Object -First 20)) {
      $Col = if ($Be.severity -eq "danger") { "Red" } else { "Yellow" }
      $Tag = if ($Be.severity -eq "danger") { "[!]" } else { "[~]" }
      $PermsStr = if ($Be.riskyPerms.Count -gt 0) { " | права: $($Be.riskyPerms -join ', ')" } else { "" }
      Write-Host ("  {0} [{1}/{2}] {3} ({4})" -f $Tag, $Be.browser, $Be.profile, $Be.name, $Be.version) -ForegroundColor $Col
      Write-Host ("      {0}{1}" -f $Be.reasons, $PermsStr) -ForegroundColor DarkGray
    }
    Write-Host "      Пояснение: VPN, блокировщикам рекламы и менеджерам паролей чувствительные права тоже бывают нужны." -ForegroundColor DarkGray
  }

  $DeepReport = [ordered]@{
    schemaVersion = "1.1"
    type = "deep-audit"
    platform = "windows"
    isAdmin = $IsAdmin
    createdAt = (Get-Date).ToString("o")
    suspiciousProcesses = $SuspProcs
    unsignedUserProcesses = $UnsignedUserProcs
    remoteAccessTools = $RemoteToolsFound
    externalConnections = $ExternalConns
    openListenPorts = $ListenOpen
    persistenceFindings = $PersistFlags
    hiddenOrFreshFiles = $HiddenFiles
    adsFindings = $AdsFindings
    securityFlags = $SecurityFlags
    forcedExtensionPolicies = $ForcedExtPolicies
    browserExtensions = $BrowserExts
    browserExtensionsScanned = $ExtScannedTotal
  }
  [System.IO.File]::WriteAllText($OutFile, ($DeepReport | ConvertTo-Json -Depth 6), (New-Object System.Text.UTF8Encoding($false)))
  Write-Host ""
  Write-Host "[zond] Отчёт глубокой проверки сохранён: $OutFile" -ForegroundColor Green

  # Анонимизированная Markdown-сводка для GitHub Issues / чатов
  $MdFile = Join-Path $OutDir "zond-summary.md"
  $MdLines = @(
    "# zond — сводка глубокой проверки (Windows)",
    "",
    "- Дата: $((Get-Date).ToString('yyyy-MM-dd HH:mm'))",
    "- Права администратора: $IsAdmin",
    "- Подозрительные процессы (группы): $($SuspProcs.Count)",
    "- Удалённый доступ: $($RemoteToolsFound.Count)",
    "- Автозагрузка / закрепление: $($PersistFlags.Count)",
    "- Скрытые и свежие файлы: $($HiddenFiles.Count)",
    "- Флаги защиты: $($SecurityFlags.Count)",
    "- Расширения браузеров: проверено $ExtScannedTotal, флагов $($BrowserExts.Count), принудительных политик $($ForcedExtPolicies.Count)",
    ""
  )
  if ($SuspProcs.Count -gt 0) {
    $MdLines += "## Процессы"
    foreach ($P in ($SuspProcs | Select-Object -First 10)) {
      $CntStr = if ($P.count -gt 1) { " (x$($P.count))" } else { "" }
      $MdLines += "- [$($P.severity)] ``$($P.name)$CntStr`` — $($P.reasons) (``$(Hide-ZondUserPath $P.path)``)"
    }
    $MdLines += ""
  }
  if ($SecurityFlags.Count -gt 0) {
    $MdLines += "## Защита"
    foreach ($Sf in $SecurityFlags) { $MdLines += "- [danger] $(Hide-ZondUserPath $Sf)" }
    $MdLines += ""
  }
  if ($ForcedExtPolicies.Count -gt 0 -or $BrowserExts.Count -gt 0) {
    $MdLines += "## Расширения браузеров"
    foreach ($Fp in $ForcedExtPolicies) { $MdLines += "- [danger] политика ``$($Fp.browser)`` ``$($Fp.key)``" }
    foreach ($Be in ($BrowserExts | Select-Object -First 10)) { $MdLines += "- [$($Be.severity)] ``$($Be.browser)`` $($Be.name) — $($Be.reasons)" }
    $MdLines += ""
  }
  [System.IO.File]::WriteAllText($MdFile, ($MdLines -join "`n") + "`n", (New-Object System.Text.UTF8Encoding($false)))
  Write-Host "[zond] Анонимизированная сводка для Issues: $MdFile" -ForegroundColor Green

  if (-not (Test-Path -LiteralPath (Join-Path $BackupDir "baseline.json"))) {
    Write-Host "[zond] Снимок сети ещё не создан — сохраняю автоматически..." -ForegroundColor DarkGray
    Invoke-ZondBaseline
  }
  Invoke-ZondLongStream 180
}

function Invoke-ZondFix {
  $IsAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
  Write-Host ""
  Write-Host "[zond] Поиск и исправление найденных проблем..." -ForegroundColor DarkYellow
  if (-not $IsAdmin) {
    Write-Host "  [!] Запущено без прав администратора: правки HKLM, Defender и служб потребуют запуска от имени администратора." -ForegroundColor Yellow
  }

  $FoundCount = 0
  $FixedCount = 0
  $RegBackupDir = Join-Path $BackupDir ("reg-" + (Get-Date -Format "yyyyMMdd-HHmmss"))
  $BackedUpKeys = @{}
  $script:HostsBackedUp = $false

  function Backup-RegKeyOnce([string]$PsPath, [string]$Tag) {
    $NativePath = $PsPath -replace '^HKLM:\\', 'HKLM\' -replace '^HKCU:\\', 'HKCU\'
    if ($BackedUpKeys.ContainsKey($NativePath)) { return }
    try {
      if (-not (Test-Path -LiteralPath $PsPath)) { return }
      if (-not (Test-Path -LiteralPath $RegBackupDir)) {
        New-Item -ItemType Directory -Path $RegBackupDir -Force | Out-Null
      }
      $SafeTag = ($Tag -replace '[^a-zA-Z0-9_-]', '_')
      $OutReg = Join-Path $RegBackupDir "$SafeTag.reg"
      reg export "$NativePath" "$OutReg" /y | Out-Null
      if (Test-Path -LiteralPath $OutReg) {
        $BackedUpKeys[$NativePath] = $true
        Write-Host "      [backup] Реестр сохранён: $OutReg" -ForegroundColor DarkGray
      }
    } catch {}
  }

  function Backup-HostsOnce([string]$PathToHosts) {
    if ($script:HostsBackedUp) { return }
    try {
      if (Test-Path -LiteralPath $PathToHosts) {
        if (-not (Test-Path -LiteralPath $BackupDir)) {
          New-Item -ItemType Directory -Path $BackupDir -Force | Out-Null
        }
        $OutH = Join-Path $BackupDir ("hosts-pre-fix-" + (Get-Date -Format "yyyyMMdd-HHmmss"))
        Copy-Item -LiteralPath $PathToHosts -Destination $OutH -Force
        $script:HostsBackedUp = $true
        Write-Host "      [backup] Копия hosts сохранена: $OutH" -ForegroundColor DarkGray
      }
    } catch {}
  }

  if ($IsAdmin) {
    $RpAns = Read-Host "  Создать точку восстановления Windows перед исправлениями? (y/N)"
    if ($RpAns -match "^[yYдД]") {
      try {
        Checkpoint-Computer -Description "zond pre-fix backup" -RestorePointType "MODIFY_SETTINGS" -ErrorAction Stop | Out-Null
        Write-Host "  [ok] Точка восстановления создана." -ForegroundColor Green
      } catch {
        Write-Host "  [!] Не удалось создать точку восстановления: $($_.Exception.Message)" -ForegroundColor Yellow
      }
    }
  }

  # 1. Политики отключения Windows Defender
  $DefBasePath = "HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender"
  $DefRtpPath = "HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender\Real-Time Protection"
  $DefBase = Get-ItemProperty -Path $DefBasePath -ErrorAction SilentlyContinue
  $DefPol = Get-ItemProperty -Path $DefRtpPath -ErrorAction SilentlyContinue
  if (($DefBase -and $DefBase.DisableAntiSpyware -eq 1) -or ($DefPol -and $DefPol.DisableRealtimeMonitoring -eq 1)) {
    $FoundCount++
    Write-Host ""
    Write-Host "  [1] Windows Defender отключён через политику реестра." -ForegroundColor Red
    $Ans = Read-Host "      Включить Defender обратно и удалить политики отключения? (y/N)"
    if ($Ans -match "^[yYдД]") {
      if (-not $IsAdmin) {
        Write-Host "      [!] Нужны права администратора." -ForegroundColor Yellow
      } else {
        try {
          Backup-RegKeyOnce $DefBasePath "defender-policy"
          Backup-RegKeyOnce $DefRtpPath "defender-rtp-policy"
          if ($DefBase -and $null -ne $DefBase.DisableAntiSpyware) { Remove-ItemProperty -Path $DefBasePath -Name "DisableAntiSpyware" -ErrorAction SilentlyContinue }
          foreach ($Prop in @("DisableRealtimeMonitoring", "DisableBehaviorMonitoring", "DisableOnAccessProtection", "DisableScanOnRealtimeEnable")) {
            if ($DefPol -and $null -ne $DefPol.$Prop) { Remove-ItemProperty -Path $DefRtpPath -Name $Prop -ErrorAction SilentlyContinue }
          }
          Set-MpPreference -DisableRealtimeMonitoring $false -ErrorAction SilentlyContinue
          Start-Service WinDefend -ErrorAction SilentlyContinue
          $FixedCount++
          Write-Host "      [ok] Политики отключения Defender удалены." -ForegroundColor Green
        } catch {
          Write-Host "      [!] Ошибка: $($_.Exception.Message)" -ForegroundColor Red
        }
      }
    }
  }

  # 2. Опасные исключения Windows Defender
  try {
    $MpPref = Get-MpPreference -ErrorAction SilentlyContinue
    if ($MpPref) {
      $ExProcs = @($MpPref.ExclusionProcess | Where-Object { $_ })
      $LolProcs = @($ExProcs | Where-Object { $_ -match "(?i)(powershell|pwsh|cmd\.exe|wscript|cscript|mshta|rundll32|regsvr32|certutil|bitsadmin)" })
      if ($LolProcs.Count -gt 0) {
        $FoundCount++
        Write-Host ""
        Write-Host ("  [2] Опасные системные процессы (LOLBins) в исключениях Defender: {0}" -f ($LolProcs -join ", ")) -ForegroundColor Red
        $Ans = Read-Host "      Удалить эти процессы из исключений Defender? (y/N)"
        if ($Ans -match "^[yYдД]") {
          if (-not $IsAdmin) {
            Write-Host "      [!] Нужны права администратора." -ForegroundColor Yellow
          } else {
            foreach ($P in $LolProcs) {
              Remove-MpPreference -ExclusionProcess $P -ErrorAction SilentlyContinue
            }
            $FixedCount++
            Write-Host "      [ok] Опасные процессы удалены из исключений Defender." -ForegroundColor Green
          }
        }
      }

      $ExPaths = @($MpPref.ExclusionPath | Where-Object { $_ })
      if ($ExPaths.Count -gt 0) {
        $FoundCount++
        Write-Host ""
        Write-Host ("  [3] Исключения Defender по путям ({0} шт.): {1}" -f $ExPaths.Count, ($ExPaths -join ", ")) -ForegroundColor Yellow
        $Ans = Read-Host "      Удалить все исключения Defender по путям? (y/N)"
        if ($Ans -match "^[yYдД]") {
          if (-not $IsAdmin) {
            Write-Host "      [!] Нужны права администратора." -ForegroundColor Yellow
          } else {
            foreach ($Ep in $ExPaths) {
              Remove-MpPreference -ExclusionPath $Ep -ErrorAction SilentlyContinue
            }
            $FixedCount++
            Write-Host "      [ok] Исключения по путям очищены." -ForegroundColor Green
          }
        }
      }
    }
  } catch {}

  # 3. Политики блокировки TaskMgr / Regedit / CMD
  $SysPolPath = "HKCU:\Software\Microsoft\Windows\CurrentVersion\Policies\System"
  $CmdPolPath = "HKCU:\Software\Policies\Microsoft\Windows\System"
  $SysPol = Get-ItemProperty -Path $SysPolPath -ErrorAction SilentlyContinue
  $CmdPol = Get-ItemProperty -Path $CmdPolPath -ErrorAction SilentlyContinue
  if (($SysPol -and ($SysPol.DisableTaskMgr -eq 1 -or $SysPol.DisableRegistryTools -eq 1)) -or ($CmdPol -and $CmdPol.DisableCMD -ge 1)) {
    $FoundCount++
    Write-Host ""
    Write-Host "  [4] Обнаружены политики блокировки Диспетчера задач / Regedit / CMD." -ForegroundColor Red
    $Ans = Read-Host "      Снять эти ограничения? (y/N)"
    if ($Ans -match "^[yYдД]") {
      Backup-RegKeyOnce $SysPolPath "system-policies"
      Backup-RegKeyOnce $CmdPolPath "cmd-policy"
      if ($SysPol -and $null -ne $SysPol.DisableTaskMgr) { Remove-ItemProperty -Path $SysPolPath -Name "DisableTaskMgr" -ErrorAction SilentlyContinue }
      if ($SysPol -and $null -ne $SysPol.DisableRegistryTools) { Remove-ItemProperty -Path $SysPolPath -Name "DisableRegistryTools" -ErrorAction SilentlyContinue }
      if ($CmdPol -and $null -ne $CmdPol.DisableCMD) { Remove-ItemProperty -Path $CmdPolPath -Name "DisableCMD" -ErrorAction SilentlyContinue }
      $FixedCount++
      Write-Host "      [ok] Ограничения сняты." -ForegroundColor Green
    }
  }

  # 4. Зомби-прокси WinINET / PAC / WinHTTP
  $InetKey = "HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings"
  $Inet = Get-ItemProperty -Path $InetKey -ErrorAction SilentlyContinue
  $HasProxy = ($Inet -and ($Inet.ProxyEnable -eq 1 -or -not [string]::IsNullOrWhiteSpace($Inet.AutoConfigURL)))
  $WinHttpOut = (netsh winhttp show proxy 2>$null) -join " "
  $HasWinHttp = ($WinHttpOut -and $WinHttpOut -notmatch "(?i)(direct access|прямой доступ)")
  if ($HasProxy -or $HasWinHttp) {
    $FoundCount++
    Write-Host ""
    Write-Host ("  [5] Активен системный прокси/PAC: WinINET(Enable={0}, Server={1}, PAC={2}), WinHTTP={3}" -f $Inet.ProxyEnable, $Inet.ProxyServer, $Inet.AutoConfigURL, $HasWinHttp) -ForegroundColor Yellow
    $Ans = Read-Host "      Сбросить системный прокси, PAC и WinHTTP? (y/N)"
    if ($Ans -match "^[yYдД]") {
      Backup-RegKeyOnce $InetKey "internet-settings"
      Set-ItemProperty -Path $InetKey -Name ProxyEnable -Value 0 -ErrorAction SilentlyContinue
      Remove-ItemProperty -Path $InetKey -Name ProxyServer -ErrorAction SilentlyContinue
      Remove-ItemProperty -Path $InetKey -Name AutoConfigURL -ErrorAction SilentlyContinue
      if ($IsAdmin -and $HasWinHttp) { netsh winhttp reset proxy | Out-Null }
      $FixedCount++
      Write-Host "      [ok] Прокси сброшен." -ForegroundColor Green
    }
  }

  # 5. Остаточные NRPT-правила DNS
  $Nrpt = @(Get-DnsClientNrptRule -ErrorAction SilentlyContinue)
  if ($Nrpt.Count -gt 0) {
    $FoundCount++
    Write-Host ""
    Write-Host "  [6] Найдены правила DNS NRPT ($($Nrpt.Count) шт.)." -ForegroundColor Yellow
    $Ans = Read-Host "      Удалить все правила NRPT? (y/N)"
    if ($Ans -match "^[yYдД]") {
      if (-not $IsAdmin) {
        Write-Host "      [!] Нужны права администратора." -ForegroundColor Yellow
      } else {
        $Nrpt | ForEach-Object { Remove-DnsClientNrptRule -Name $_.Name -Force -ErrorAction SilentlyContinue }
        $FixedCount++
        Write-Host "      [ok] Правила NRPT удалены." -ForegroundColor Green
      }
    }
  }

  # 6. Подмены защитных/ключевых доменов в hosts
  $HostsPath = "$env:SystemRoot\System32\drivers\etc\hosts"
  if (Test-Path -LiteralPath $HostsPath) {
    $AllHosts = @(Get-Content -LiteralPath $HostsPath -ErrorAction SilentlyContinue)
    $BadHosts = @($AllHosts | Where-Object { $_ -and -not $_.TrimStart().StartsWith("#") -and $_ -match "(?i)\b(kaspersky|drweb|eset|virustotal|malwarebytes|windowsupdate|defender|sberbank|tbank|gosuslugi|github\.com)\b" })
    if ($BadHosts.Count -gt 0) {
      $FoundCount++
      Write-Host ""
      Write-Host "  [7] В hosts найдена подмена защитных/ключевых доменов ($($BadHosts.Count) стр.):" -ForegroundColor Red
      foreach ($Bh in $BadHosts) { Write-Host "      $Bh" -ForegroundColor Gray }
      $Ans = Read-Host "      Удалить эти строки из hosts (остальное не трогать)? (y/N)"
      if ($Ans -match "^[yYдД]") {
        if (-not $IsAdmin) {
          Write-Host "      [!] Нужны права администратора." -ForegroundColor Yellow
        } else {
          Backup-HostsOnce $HostsPath
          $CleanHosts = @($AllHosts | Where-Object { $BadHosts -notcontains $_ })
          [System.IO.File]::WriteAllLines($HostsPath, $CleanHosts, (New-Object System.Text.UTF8Encoding($false)))
          ipconfig /flushdns | Out-Null
          $FixedCount++
          Write-Host "      [ok] Вредоносные строки из hosts удалены, кэш DNS очищен." -ForegroundColor Green
        }
      }
    }
  }

  # 7. Сторонние Root CA (не из AuthRoot — без обхода по имени в Subject)
  $AuthRootTps = @{}
  try { Get-ChildItem "Cert:\LocalMachine\AuthRoot" -ErrorAction SilentlyContinue | ForEach-Object { $AuthRootTps[$_.Thumbprint] = $true } } catch {}
  $SusCerts = @()
  foreach ($Store in @("Cert:\LocalMachine\Root", "Cert:\CurrentUser\Root")) {
    try {
      Get-ChildItem $Store -ErrorAction SilentlyContinue | ForEach-Object {
        $Subj = [string]$_.Subject
        $InAuthRoot = ($_.Thumbprint -and $AuthRootTps.ContainsKey($_.Thumbprint))
        $BadName = ($Subj -match "(?i)(zapret|censor|mitmproxy|fiddler|charles|burp|proxyman|clash|xray|v2ray|stealer|goodbyedpi|russian trusted (root|sub)|mincifry|mincomsvyaz|минкомсвязь|минцифр|нуц|roskazna|казначейство|adguard|kaspersky)")
        $NotInAuthRoot = ($AuthRootTps.Count -gt 0 -and -not $InAuthRoot -and $Store -eq "Cert:\CurrentUser\Root")
        if ($BadName -or $NotInAuthRoot) {
          $SusCerts += [pscustomobject]@{ Store = $Store; Subject = $Subj; Thumbprint = $_.Thumbprint; PsPath = $_.PSPath }
        }
      }
    } catch {}
  }
  if ($SusCerts.Count -gt 0) {
    $FoundCount++
    Write-Host ""
    Write-Host "  [8] Найдены сторонние корневые сертификаты (Root CA):" -ForegroundColor Yellow
    foreach ($Sc in $SusCerts) {
      Write-Host ("      [{0}] {1} ({2})" -f $Sc.Store, $Sc.Subject, $Sc.Thumbprint) -ForegroundColor Gray
    }
    $Ans = Read-Host "      Удалить эти сторонние Root CA? (y/N)"
    if ($Ans -match "^[yYдД]") {
      foreach ($Sc in $SusCerts) {
        if ($Sc.Store -like "*LocalMachine*" -and -not $IsAdmin) {
          Write-Host "      [!] Для удаления $($Sc.Thumbprint) из LocalMachine нужны права администратора." -ForegroundColor Yellow
        } else {
          Remove-Item -LiteralPath $Sc.PsPath -ErrorAction SilentlyContinue
          Write-Host "      [ok] Удалён сертификат $($Sc.Thumbprint)" -ForegroundColor Green
        }
      }
      $FixedCount++
    }
  }

  # 8. Службы WinDivert / zapret / GoodbyeDPI и кэш DNS
  $DpiSvcs = @(Get-Service -ErrorAction SilentlyContinue | Where-Object { $_.Name -match "(?i)(WinDivert|zapret|GoodbyeDPI)" -and $_.Status -eq "Running" })
  if ($DpiSvcs.Count -gt 0) {
    $FoundCount++
    Write-Host ""
    Write-Host ("  [9] Запущены службы перехвата пакетов: {0}" -f (($DpiSvcs | ForEach-Object { $_.Name }) -join ", ")) -ForegroundColor Yellow
    $Ans = Read-Host "      Остановить эти службы и очистить кэш DNS? (y/N)"
    if ($Ans -match "^[yYдД]") {
      if (-not $IsAdmin) {
        Write-Host "      [!] Нужны права администратора." -ForegroundColor Yellow
      } else {
        foreach ($S in $DpiSvcs) { Stop-Service -Name $S.Name -Force -ErrorAction SilentlyContinue }
        ipconfig /flushdns | Out-Null
        $FixedCount++
        Write-Host "      [ok] Службы остановлены, кэш DNS очищен." -ForegroundColor Green
      }
    }
  }

  # 9. Зависший ручной DNS (127.0.0.1 / Fake-IP) на активных адаптерах без VPN
  $StuckDnsAdapters = @(Get-DnsClientServerAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue | Where-Object { ($_.ServerAddresses -join ",") -match "^(127\.0\.0\.1|198\.18\.|172\.19\.0\.)" -and $_.InterfaceAlias -notmatch "(?i)(wintun|wireguard|amnezia|tun|tap|loopback)" })
  if ($StuckDnsAdapters.Count -gt 0) {
    $FoundCount++
    Write-Host ""
    Write-Host ("  [10] На обычных адаптерах прописан локальный DNS ({0}) — при выключенном VPN интернет может не работать." -f (($StuckDnsAdapters | ForEach-Object { "$($_.InterfaceAlias): $($_.ServerAddresses -join ',')" }) -join "; ")) -ForegroundColor Yellow
    $Ans = Read-Host "      Сбросить DNS этих адаптеров на автоматический (DHCP)? (y/N)"
    if ($Ans -match "^[yYдД]") {
      if (-not $IsAdmin) {
        Write-Host "      [!] Нужны права администратора." -ForegroundColor Yellow
      } else {
        foreach ($Ad in $StuckDnsAdapters) {
          Set-DnsClientServerAddress -InterfaceIndex $Ad.InterfaceIndex -ResetServerAddresses -ErrorAction SilentlyContinue
        }
        ipconfig /flushdns | Out-Null
        $FixedCount++
        Write-Host "      [ok] DNS сброшен на автоматический (DHCP)." -ForegroundColor Green
      }
    }
  }

  # 10. Откат hosts из снимка (если снимок есть) + полный сброс стека Winsock/IP при необходимости
  $BackupHosts = Join-Path (Join-Path $env:USERPROFILE ".zond\backup") "hosts"
  if (Test-Path -LiteralPath $BackupHosts) {
    $CurH = Get-FileHash -Algorithm SHA256 -LiteralPath $HostsPath -ErrorAction SilentlyContinue
    $BakH = Get-FileHash -Algorithm SHA256 -LiteralPath $BackupHosts -ErrorAction SilentlyContinue
    if ($CurH -and $BakH -and $CurH.Hash -ne $BakH.Hash) {
      $FoundCount++
      Write-Host ""
      Write-Host "  [11] Файл hosts отличается от сохранённого снимка." -ForegroundColor Yellow
      $Ans = Read-Host "      Восстановить hosts из снимка? (y/N)"
      if ($Ans -match "^[yYдД]") {
        if (-not $IsAdmin) {
          Write-Host "      [!] Нужны права администратора." -ForegroundColor Yellow
        } else {
          Copy-Item -LiteralPath $BackupHosts -Destination $HostsPath -Force
          ipconfig /flushdns | Out-Null
          $FixedCount++
          Write-Host "      [ok] hosts восстановлен из снимка." -ForegroundColor Green
        }
      }
    }
  }

  # 12. Принудительные политики расширений браузеров (ExtensionInstallForcelist)
  $FixForcedExts = @()
  foreach ($Hive in @("HKCU:", "HKLM:")) {
    foreach ($Vendor in @("Google\Chrome", "Microsoft\Edge", "BraveSoftware\Brave", "Yandex\YandexBrowser")) {
      $FKey = "$Hive\SOFTWARE\Policies\$Vendor\ExtensionInstallForcelist"
      if (Test-Path -LiteralPath $FKey) {
        $FItem = Get-ItemProperty -LiteralPath $FKey -ErrorAction SilentlyContinue
        if ($FItem) {
          foreach ($Prop in $FItem.PSObject.Properties) {
            if ($Prop.Name -match "^PS") { continue }
            $FixForcedExts += [pscustomobject]@{ Hive = $Hive; Path = $FKey; Name = $Prop.Name; Value = ([string]$Prop.Value) }
          }
        }
      }
    }
  }
  if ($FixForcedExts.Count -gt 0) {
    $FoundCount++
    Write-Host ""
    Write-Host "  [12] Найдены принудительно установленные расширения (ExtensionInstallForcelist):" -ForegroundColor Red
    foreach ($Fe in $FixForcedExts) {
      Write-Host ("      [{0}] {1}: {2} = {3}" -f $Fe.Hive, $Fe.Path, $Fe.Name, $Fe.Value) -ForegroundColor Gray
    }
    $Ans = Read-Host "      Удалить эти записи ExtensionInstallForcelist? (y/N)"
    if ($Ans -match "^[yYдД]") {
      $RemovedAny = $false
      foreach ($Fe in $FixForcedExts) {
        if ($Fe.Hive -eq "HKLM:" -and -not $IsAdmin) {
          Write-Host "      [!] Для удаления $($Fe.Path)\$($Fe.Name) нужны права администратора." -ForegroundColor Yellow
        } else {
          Backup-RegKeyOnce $Fe.Path ("ext-forcelist-" + $Fe.Hive.TrimEnd(':') + "-" + $Fe.Name)
          Remove-ItemProperty -LiteralPath $Fe.Path -Name $Fe.Name -ErrorAction SilentlyContinue
          Write-Host "      [ok] Удалено $($Fe.Path)\$($Fe.Name)" -ForegroundColor Green
          $RemovedAny = $true
        }
      }
      if ($RemovedAny) { $FixedCount++ }
    }
  }

  Write-Host ""
  if ($FoundCount -eq 0) {
    Write-Host "[zond] Критических проблем для автоисправления не найдено." -ForegroundColor Green
  } else {
    Write-Host "[zond] Найдено проблемных категорий: $FoundCount, исправлено: $FixedCount." -ForegroundColor DarkYellow
  }

  $ResetStack = Read-Host "Выполнить глубокий сброс сетевого стека (netsh winsock reset + int ip reset)? (y/N)"
  if ($ResetStack -match "^[yYдД]") {
    if (-not $IsAdmin) {
      Write-Host "[zond] Для сброса Winsock/IP нужны права администратора." -ForegroundColor Yellow
    } else {
      netsh winsock reset | Out-Null
      netsh int ip reset | Out-Null
      ipconfig /flushdns | Out-Null
      Write-Host "[zond] Winsock и IP-стек сброшены. Для завершения перезагрузи ПК." -ForegroundColor Green
    }
  }
}

function Invoke-ZondKernelCheck {
  $OutDir = Get-ZondOutputDir
  $OutFile = Join-Path $OutDir "zond-kernel-report.json"
  $MdFile = Join-Path $OutDir "zond-kernel-summary.md"
  $IsAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)

  Write-Host ""
  Write-Host "[zond] Проверка целостности ядра и драйверов (user mode, без своего драйвера)..." -ForegroundColor DarkYellow
  if (-not $IsAdmin) {
    Write-Host "  Совет: без прав администратора Secure Boot, bcdedit и часть драйверов могут быть недоступны." -ForegroundColor Yellow
  }

  $K1 = Start-StepDots "[1/5] Secure Boot, VBS / HVCI и Blocklist"
  $SecureBootState = "unknown"
  $SecureBootDetail = "н/д (нет прав или Legacy BIOS)"
  try {
    $Sb = Confirm-SecureBootUEFI -ErrorAction Stop
    if ($Sb) { $SecureBootState = "enabled"; $SecureBootDetail = "включён (UEFI)" }
    else { $SecureBootState = "disabled"; $SecureBootDetail = "выключен (UEFI)" }
  } catch {
    if ($_.Exception.Message -match "(?i)not supported|legacy|variable") {
      $SecureBootState = "unsupported"
      $SecureBootDetail = "не поддерживается / Legacy BIOS"
    }
  }

  $VbsStatus = "unknown"
  $HvciStatus = "unknown"
  $CgStatus = "unknown"
  try {
    $Dg = Get-CimInstance -Namespace "root\Microsoft\Windows\DeviceGuard" -ClassName Win32_DeviceGuard -ErrorAction Stop
    if ($Dg) {
      $VbsStatus = switch ([int]$Dg.VirtualizationBasedSecurityStatus) {
        0 { "disabled" }
        1 { "configured" }
        2 { "running" }
        default { "unknown" }
      }
      $RunSvcs = @($Dg.SecurityServicesRunning)
      $HvciStatus = if ($RunSvcs -contains 2) { "running" } else { "disabled" }
      $CgStatus = if ($RunSvcs -contains 1) { "running" } else { "disabled" }
    }
  } catch {}
  try {
    $HvciKey = Get-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Control\DeviceGuard\Scenarios\HypervisorEnforcedCodeIntegrity" -ErrorAction SilentlyContinue
    if ($HvciKey -and $null -ne $HvciKey.Enabled -and $HvciStatus -eq "unknown") {
      $HvciStatus = if ($HvciKey.Enabled -eq 1) { "enabled_reg" } else { "disabled" }
    }
  } catch {}

  $BlocklistState = "unknown"
  try {
    $CiCfg = Get-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Control\CI\Config" -ErrorAction SilentlyContinue
    if ($CiCfg -and $null -ne $CiCfg.VulnerableDriverBlocklistEnable) {
      $BlocklistState = if ($CiCfg.VulnerableDriverBlocklistEnable -eq 1) { "enabled" } else { "disabled" }
    }
  } catch {}

  $IntegrityFlags = @()
  if ($SecureBootState -eq "disabled") { $IntegrityFlags += [ordered]@{ area = "SecureBoot"; severity = "warning"; detail = "Secure Boot выключен в UEFI" } }
  if ($HvciStatus -eq "disabled") { $IntegrityFlags += [ordered]@{ area = "HVCI"; severity = "warning"; detail = "Изоляция ядра (Memory Integrity / HVCI) выключена" } }
  if ($BlocklistState -eq "disabled") { $IntegrityFlags += [ordered]@{ area = "DriverBlocklist"; severity = "warning"; detail = "Список блокировки уязвимых драйверов Microsoft выключен" } }
  Stop-StepDots $K1 ($IntegrityFlags.Count -eq 0) $(if ($IntegrityFlags.Count -gt 0) { "замечаний: $($IntegrityFlags.Count)" } else { "" }) "Yellow"

  $K2 = Start-StepDots "[2/5] Политики загрузки (bcdedit / Code Integrity)"
  $BootFlags = @()
  $TestSigning = $false
  $NoIntegrity = $false
  $KernelDebug = $false
  $BcdAvailable = $false
  try {
    $BcdOut = @(bcdedit /enum "{current}" 2>$null)
    if ($BcdOut.Count -gt 0) {
      $BcdAvailable = $true
      $BcdText = $BcdOut -join "`n"
      if ($BcdText -match "(?im)^testsigning\s+(yes|да)\b") {
        $TestSigning = $true
        $BootFlags += [ordered]@{ area = "bcdedit"; severity = "danger"; detail = "testsigning = Yes (разрешены тестовые/неподписанные драйверы)" }
      }
      if ($BcdText -match "(?im)^nointegritychecks\s+(yes|да)\b|DISABLE_INTEGRITY_CHECKS") {
        $NoIntegrity = $true
        $BootFlags += [ordered]@{ area = "bcdedit"; severity = "danger"; detail = "Проверка подписи драйверов отключена (nointegritychecks / DISABLE_INTEGRITY_CHECKS)" }
      }
      if ($BcdText -match "(?im)^debug\s+(yes|да)\b") {
        $KernelDebug = $true
        $BootFlags += [ordered]@{ area = "bcdedit"; severity = "warning"; detail = "Включена отладка ядра (debug = Yes)" }
      }
    }
  } catch {}
  Stop-StepDots $K2 ($BootFlags.Count -eq 0) $(if (-not $BcdAvailable) { "н/д" } elseif ($BootFlags.Count -gt 0) { "флагов: $($BootFlags.Count)" } else { "" }) $(if ($TestSigning -or $NoIntegrity) { "Red" } else { "Yellow" })

  $K3 = Start-StepDots "[3/5] Загруженные драйверы, подписи и BYOVD"
  $SysRoot = ($env:SystemRoot).TrimEnd("\")
  $DriverRiskyDirRe = '(?i)\\(temp|tmp|users\\public|downloads|\$recycle\.bin|appdata)\\'
  $ByovdHigh = @("capcom.sys", "iqvw64e.sys", "dbutil_2_3.sys", "dbutildrv2.sys", "dbk64.sys", "mhyprot2.sys", "mhyprot3.sys", "echodrv.sys", "truesight.sys", "gmer.sys", "zam64.sys", "zamguard64.sys")
  $ByovdWarn = @("gdrv.sys", "gdrv2.sys", "rtcore64.sys", "rtcore32.sys", "speedfan.sys", "winring0.sys", "winring0x64.sys", "ene.sys", "eneio64.sys", "atszio64.sys", "aswarpot.sys", "procexp152.sys", "kprocesshacker.sys", "bs_def64.sys", "asio64.sys", "msio64.sys")

  function Resolve-DriverPath([string]$RawPath) {
    if (-not $RawPath) { return "" }
    $P = [System.Environment]::ExpandEnvironmentVariables($RawPath.Trim().Trim('"'))
    if ($P -match '^\\\?\?\\(.+)$') { $P = $Matches[1] }
    if ($P -match '(?i)^\\SystemRoot\\(.+)$') { $P = "$SysRoot\$($Matches[1])" }
    elseif ($P -match '(?i)^system32\\(.+)$') { $P = "$SysRoot\System32\$($Matches[1])" }
    elseif ($P -match '(?i)^drivers\\(.+)$') { $P = "$SysRoot\System32\drivers\$($Matches[1])" }
    return $P
  }

  $RunningDrivers = @()
  $DriverFindings = @()
  $DriverSigCache = @{}
  try { $RunningDrivers = @(Get-CimInstance Win32_SystemDriver -ErrorAction SilentlyContinue | Where-Object { $_.State -eq "Running" }) } catch {}
  $ScmDriverNames = @()
  foreach ($D in $RunningDrivers) {
    $ScmDriverNames += ([string]$D.Name).ToLower()
    $DPath = Resolve-DriverPath ([string]$D.PathName)
    $DFile = if ($DPath) { [System.IO.Path]::GetFileName($DPath).ToLower() } else { ([string]$D.Name).ToLower() + ".sys" }
    $Reasons = @()
    $Sev = "ok"
    $SigStatus = "Skipped"
    $Publisher = ""

    if ($ByovdHigh -contains $DFile) {
      $Reasons += "известный уязвимый/эксплойт-драйвер (BYOVD)"
      $Sev = "danger"
    } elseif ($ByovdWarn -contains $DFile) {
      $Reasons += "драйвер из списка BYOVD (часто ставят утилиты для кулеров/RGB/мониторинга)"
      if ($Sev -eq "ok") { $Sev = "warning" }
    }

    if ($DPath -and -not (Test-Path -LiteralPath $DPath)) {
      $Reasons += "файл драйвера не найден на диске"
      if ($Sev -eq "ok") { $Sev = "warning" }
    } elseif ($DPath -and $DPath -match $DriverRiskyDirRe) {
      $Reasons += "загрузка драйвера из Temp/Downloads/Public/AppData"
      $Sev = "danger"
    }

    # Проверяем Authenticode-подпись у всех запущенных драйверов (в т.ч. внутри System32\drivers)
    if ($DPath -and (Test-Path -LiteralPath $DPath)) {
      if ($DriverSigCache.ContainsKey($DPath)) {
        $SigInfo = $DriverSigCache[$DPath]
      } else {
        $SigObj = $null
        try { $SigObj = Get-AuthenticodeSignature -LiteralPath $DPath -ErrorAction SilentlyContinue } catch {}
        $SigInfo = @{
          Status = if ($SigObj) { [string]$SigObj.Status } else { "Unknown" }
          Signer = if ($SigObj -and $SigObj.SignerCertificate) { [string]$SigObj.SignerCertificate.Subject } else { "" }
        }
        $DriverSigCache[$DPath] = $SigInfo
      }
      $SigStatus = $SigInfo.Status
      $Publisher = $SigInfo.Signer
      if ($SigStatus -in @("HashMismatch", "UnknownError")) {
        $Reasons += "битая подпись ($SigStatus)"
        $Sev = "danger"
      } elseif ($SigStatus -eq "NotSigned") {
        $Reasons += "неподписанный драйвер (NotSigned)"
        $Sev = "danger"
      }
    }

    if ($Sev -ne "ok") {
      $DriverFindings += [ordered]@{
        name = [string]$D.Name
        displayName = [string]$D.DisplayName
        file = $DFile
        path = $DPath
        signature = $SigStatus
        publisher = $Publisher
        severity = $Sev
        reasons = ($Reasons -join "; ")
      }
    }
  }
  $HasDangerDrv = (@($DriverFindings | Where-Object { $_.severity -eq "danger" }).Count -gt 0)
  Stop-StepDots $K3 ($DriverFindings.Count -eq 0) $(if ($DriverFindings.Count -gt 0) { "флагов: $($DriverFindings.Count)" } else { "проверено: $($RunningDrivers.Count)" }) $(if ($HasDangerDrv) { "Red" } else { "Yellow" })

  $K4 = Start-StepDots "[4/5] Кросс-проверка WMI / SCM / реестр / диск"
  $MismatchFindings = @()
  $RegistryDriverFlags = @()
  $RecentSysDrivers = @()
  $ScActive = @()
  try {
    $ScOut = @(sc.exe query type= driver state= active 2>$null)
    foreach ($Line in $ScOut) {
      if ($Line -match '^\s*SERVICE_NAME:\s*(\S+)') {
        $ScActive += $Matches[1].ToLower()
      }
    }
  } catch {}

  $RegDriverNames = @()
  try {
    $SvcKeys = Get-ChildItem -Path "HKLM:\SYSTEM\CurrentControlSet\Services" -ErrorAction SilentlyContinue
    foreach ($Sk in $SvcKeys) {
      try {
        $Props = Get-ItemProperty -LiteralPath $Sk.PSPath -ErrorAction SilentlyContinue
        if (-not $Props -or $null -eq $Props.Type) { continue }
        $T = [int]$Props.Type
        if ($T -notin @(1, 2, 8)) { continue }
        $NameLow = $Sk.PSChildName.ToLower()
        $RegDriverNames += $NameLow
        $RawImg = [string]$Props.ImagePath
        if ($RawImg) {
          $ResImg = Resolve-DriverPath $RawImg
          if ($ResImg -match $DriverRiskyDirRe) {
            $RegistryDriverFlags += [ordered]@{ name = $Sk.PSChildName; path = $ResImg; severity = "danger"; detail = "Драйвер в реестре указывает на Temp/Downloads/Public/AppData" }
          } elseif ($Props.Start -in @(0, 1, 2) -and $ResImg -notmatch '(?i)^\\Driver\\' -and -not (Test-Path -LiteralPath $ResImg)) {
            $RegistryDriverFlags += [ordered]@{ name = $Sk.PSChildName; path = $ResImg; severity = "info"; detail = "Автозагружаемый драйвер в реестре ссылается на отсутствующий файл (часто хвост после удаления ПО)" }
          }
        }
      } catch {}
    }
  } catch {}

  if ($ScActive.Count -gt 0 -and $ScmDriverNames.Count -gt 0) {
    $OnlySc = @($ScActive | Where-Object { $ScmDriverNames -notcontains $_ } | Select-Object -Unique)
    $OnlyWmi = @($ScmDriverNames | Where-Object { $ScActive -notcontains $_ } | Select-Object -Unique)
    foreach ($Name in ($OnlySc | Select-Object -First 10)) {
      $MismatchFindings += [ordered]@{ source = "SCM-only"; name = $Name; severity = "warning"; detail = "Есть в sc query, но отсутствует в WMI Win32_SystemDriver" }
    }
    foreach ($Name in ($OnlyWmi | Select-Object -First 10)) {
      $MismatchFindings += [ordered]@{ source = "WMI-only"; name = $Name; severity = "warning"; detail = "Есть в WMI Win32_SystemDriver, но отсутствует в sc query" }
    }
  }
  if ($RegDriverNames.Count -gt 0 -and $ScmDriverNames.Count -gt 0) {
    $ActiveAll = @($ScmDriverNames + $ScActive | Select-Object -Unique)
    $NoReg = @($ActiveAll | Where-Object { $RegDriverNames -notcontains $_ } | Select-Object -Unique)
    foreach ($Name in ($NoReg | Select-Object -First 10)) {
      $MismatchFindings += [ordered]@{ source = "No-Registry"; name = $Name; severity = "warning"; detail = "Активный драйвер отсутствует в HKLM\SYSTEM\CurrentControlSet\Services" }
    }
  }

  $DriversDir = Join-Path $SysRoot "System32\drivers"
  if (Test-Path -LiteralPath $DriversDir) {
    try {
      $Cutoff = (Get-Date).AddDays(-7)
      $RecentFiles = @(Get-ChildItem -LiteralPath $DriversDir -Filter "*.sys" -File -ErrorAction SilentlyContinue | Where-Object { $_.LastWriteTime -ge $Cutoff } | Sort-Object LastWriteTime -Descending | Select-Object -First 10)
      foreach ($Rf in $RecentFiles) {
        $RecentSysDrivers += [ordered]@{
          file = $Rf.Name
          modified = $Rf.LastWriteTime.ToString("yyyy-MM-dd HH:mm")
          size = $Rf.Length
        }
      }
    } catch {}
  }
  $RegDangerCount = @($RegistryDriverFlags | Where-Object { $_.severity -eq "danger" }).Count
  Stop-StepDots $K4 ($MismatchFindings.Count -eq 0 -and $RegDangerCount -eq 0) $(if ($MismatchFindings.Count -gt 0 -or $RegDangerCount -gt 0) { "расхождений: $($MismatchFindings.Count + $RegDangerCount)" } else { "" }) $(if ($RegDangerCount -gt 0) { "Red" } else { "Yellow" })

  $K5 = Start-StepDots "[5/5] Журнал Code Integrity (последние 7 дней)"
  $CiLogStatus = "ok"
  $CiLogFindings = @()
  try {
    $CiEvents = @(Get-WinEvent -FilterHashtable @{
      LogName = "Microsoft-Windows-CodeIntegrity/Operational"
      Id = 3001, 3002, 3004, 3033, 3034, 3077, 3091, 3092
      StartTime = (Get-Date).AddDays(-7)
    } -MaxEvents 40 -ErrorAction Stop)
    $SeenCi = @{}
    foreach ($Ev in $CiEvents) {
      $FirstLine = (([string]$Ev.Message) -split "`r?`n")[0].Trim()
      if (-not $FirstLine) { $FirstLine = "Event $($Ev.Id)" }
      $Key = "$($Ev.Id)|$FirstLine"
      if ($SeenCi.ContainsKey($Key)) { continue }
      $SeenCi[$Key] = $true
      $EvSev = if ($Ev.Id -in @(3004, 3033, 3034, 3077)) { "warning" } else { "info" }
      $CiLogFindings += [ordered]@{
        time = $Ev.TimeCreated.ToString("yyyy-MM-dd HH:mm")
        eventId = [int]$Ev.Id
        severity = $EvSev
        message = $FirstLine
      }
      if ($CiLogFindings.Count -ge 15) { break }
    }
  } catch {
    if ($_.Exception.Message -match "(?i)no events were found") {
      $CiLogStatus = "empty"
    } else {
      $CiLogStatus = "unavailable"
    }
  }
  $CiWarnCount = @($CiLogFindings | Where-Object { $_.severity -eq "warning" }).Count
  Stop-StepDots $K5 ($CiWarnCount -eq 0) $(if ($CiLogStatus -eq "unavailable") { "н/д" } elseif ($CiLogFindings.Count -gt 0) { "событий: $($CiLogFindings.Count)" } else { "" }) "Yellow"

  $AllHigh = ($TestSigning -or $NoIntegrity -or $HasDangerDrv -or $RegDangerCount -gt 0)
  $AllWarn = ($IntegrityFlags.Count -gt 0 -or $BootFlags.Count -gt 0 -or $DriverFindings.Count -gt 0 -or $MismatchFindings.Count -gt 0 -or $CiWarnCount -gt 0)
  $Overall = if ($AllHigh) { "Есть критичные находки" } elseif ($AllWarn) { "Есть предупреждения" } else { "Явных находок в user mode нет" }
  $OverallCol = if ($AllHigh) { "Red" } elseif ($AllWarn) { "Yellow" } else { "Green" }

  Write-Host ""
  Write-Host "================ ЦЕЛОСТНОСТЬ ЯДРА И ДРАЙВЕРЫ ================" -ForegroundColor DarkYellow
  Write-Host "  Уровни: [!] критично   [~] предупреждение   [i] информация (user mode)" -ForegroundColor DarkGray
  Write-Host ""
  Write-Host "[1. Состояние защиты ядра]" -ForegroundColor White
  Write-Host ("  Secure Boot:      {0} ({1})" -f $SecureBootState, $SecureBootDetail) -ForegroundColor $(if ($SecureBootState -eq "enabled") { "Green" } elseif ($SecureBootState -eq "disabled") { "Yellow" } else { "Gray" })
  Write-Host ("  VBS:              {0}" -f $VbsStatus) -ForegroundColor $(if ($VbsStatus -eq "running") { "Green" } else { "Gray" })
  Write-Host ("  HVCI (Memory):    {0}" -f $HvciStatus) -ForegroundColor $(if ($HvciStatus -eq "running") { "Green" } elseif ($HvciStatus -eq "disabled") { "Yellow" } else { "Gray" })
  Write-Host ("  Credential Guard: {0}" -f $CgStatus) -ForegroundColor Gray
  Write-Host ("  Driver Blocklist: {0}" -f $BlocklistState) -ForegroundColor $(if ($BlocklistState -eq "enabled") { "Green" } elseif ($BlocklistState -eq "disabled") { "Yellow" } else { "Gray" })

  Write-Host ""
  Write-Host "[2. Политики загрузки (bcdedit)]" -ForegroundColor White
  if (-not $BcdAvailable) {
    Write-Host "  [i] bcdedit недоступен (нужны права администратора)." -ForegroundColor DarkGray
  } elseif ($BootFlags.Count -eq 0) {
    Write-Host "  [ok] testsigning / nointegritychecks / debug выключены." -ForegroundColor Green
  } else {
    foreach ($Bf in $BootFlags) {
      Write-Host ("  [{0}] {1}" -f $(if ($Bf.severity -eq "danger") { "!" } else { "~" }), $Bf.detail) -ForegroundColor $(if ($Bf.severity -eq "danger") { "Red" } else { "Yellow" })
    }
  }

  Write-Host ""
  Write-Host "[3. Загруженные драйверы (активных: $($RunningDrivers.Count), флагов: $($DriverFindings.Count))]" -ForegroundColor White
  if ($DriverFindings.Count -eq 0) {
    Write-Host "  [ok] Подозрительных, неподписанных или известных BYOVD-драйверов не найдено." -ForegroundColor Green
  } else {
    foreach ($Df in ($DriverFindings | Sort-Object @{ Expression = { if ($_.severity -eq "danger") { 0 } else { 1 } } } | Select-Object -First 20)) {
      $Col = if ($Df.severity -eq "danger") { "Red" } else { "Yellow" }
      $Tag = if ($Df.severity -eq "danger") { "[!]" } else { "[~]" }
      Write-Host ("  {0} {1,-20} [{2}] {3}" -f $Tag, $Df.file, $Df.signature, $Df.reasons) -ForegroundColor $Col
      if ($Df.path) { Write-Host ("      {0}" -f $Df.path) -ForegroundColor DarkGray }
    }
    Write-Host "      Пояснение: драйверы WinRing0/RTCore/ENE/SpeedFan часто ставят обычные утилиты для кулеров и RGB." -ForegroundColor DarkGray
  }

  Write-Host ""
  Write-Host "[4. Кросс-проверка WMI / SCM / реестр / диск (расхождений: $($MismatchFindings.Count))]" -ForegroundColor White
  if ($MismatchFindings.Count -eq 0 -and $RegistryDriverFlags.Count -eq 0) {
    Write-Host "  [ok] Расхождений между WMI, sc query и реестром драйверов не найдено." -ForegroundColor Green
  } else {
    foreach ($Mf in $MismatchFindings) {
      Write-Host ("  [~] [{0}] {1} - {2}" -f $Mf.source, $Mf.name, $Mf.detail) -ForegroundColor Yellow
    }
    foreach ($Rf in ($RegistryDriverFlags | Select-Object -First 10)) {
      $RCol = if ($Rf.severity -eq "danger") { "Red" } else { "DarkGray" }
      $RTag = if ($Rf.severity -eq "danger") { "[!]" } else { "[i]" }
      Write-Host ("  {0} [реестр] {1} - {2}" -f $RTag, $Rf.name, $Rf.detail) -ForegroundColor $RCol
      if ($Rf.path) { Write-Host ("      {0}" -f $Rf.path) -ForegroundColor DarkGray }
    }
  }
  if ($RecentSysDrivers.Count -gt 0) {
    Write-Host ("  [i] Свежие файлы в System32\drivers (7 дней): {0}" -f (($RecentSysDrivers | ForEach-Object { "$($_.file) ($($_.modified))" } | Select-Object -First 5) -join ", ")) -ForegroundColor DarkGray
  }

  Write-Host ""
  Write-Host "[5. Журнал Code Integrity (7 дней, событий: $($CiLogFindings.Count))]" -ForegroundColor White
  if ($CiLogStatus -eq "unavailable") {
    Write-Host "  [i] Журнал CodeIntegrity/Operational недоступен (возможно, нужны права администратора)." -ForegroundColor DarkGray
  } elseif ($CiLogFindings.Count -eq 0) {
    Write-Host "  [ok] Событий блокировки или ошибок подписи драйверов за 7 дней нет." -ForegroundColor Green
  } else {
    foreach ($Ce in ($CiLogFindings | Select-Object -First 10)) {
      $CCol = if ($Ce.severity -eq "warning") { "Yellow" } else { "DarkGray" }
      $CTag = if ($Ce.severity -eq "warning") { "[~]" } else { "[i]" }
      Write-Host ("  {0} {1} [ID {2}] {3}" -f $CTag, $Ce.time, $Ce.eventId, $Ce.message) -ForegroundColor $CCol
    }
  }

  Write-Host ""
  Write-Host "  Итог: $Overall" -ForegroundColor $OverallCol
  Write-Host "  Важно: отсутствие находок в user mode НЕ доказывает отсутствие руткита уровня ядра." -ForegroundColor DarkGray

  $KernelReport = [ordered]@{
    schemaVersion = "1.1"
    type = "kernel-integrity"
    platform = "windows"
    isAdmin = $IsAdmin
    createdAt = (Get-Date).ToString("o")
    overall = $Overall
    secureBoot = $SecureBootState
    vbs = $VbsStatus
    hvci = $HvciStatus
    credentialGuard = $CgStatus
    vulnerableDriverBlocklist = $BlocklistState
    bootFlags = $BootFlags
    integrityFlags = $IntegrityFlags
    runningDriversCount = $RunningDrivers.Count
    driverFindings = $DriverFindings
    scmWmiMismatches = $MismatchFindings
    registryDriverFlags = $RegistryDriverFlags
    recentSysDrivers = $RecentSysDrivers
    codeIntegrityLogStatus = $CiLogStatus
    codeIntegrityEvents = $CiLogFindings
    disclaimer = "User-mode check cannot prove absence of a kernel rootkit."
  }
  [System.IO.File]::WriteAllText($OutFile, ($KernelReport | ConvertTo-Json -Depth 6), (New-Object System.Text.UTF8Encoding($false)))

  $KMd = @(
    "# zond — целостность ядра (Windows)",
    "",
    "- Дата: $((Get-Date).ToString('yyyy-MM-dd HH:mm'))",
    "- Итог: $Overall",
    "- Secure Boot: $SecureBootState",
    "- VBS / HVCI: $VbsStatus / $HvciStatus",
    "- Vulnerable Driver Blocklist: $BlocklistState",
    "- Активных драйверов: $($RunningDrivers.Count) (флагов: $($DriverFindings.Count))",
    "- Расхождений WMI/SCM/реестр: $($MismatchFindings.Count)",
    "- Событий Code Integrity (7 дней): $($CiLogFindings.Count) ($CiLogStatus)",
    ""
  )
  if ($BootFlags.Count -gt 0) {
    $KMd += "## Флаги загрузки"
    foreach ($Bf in $BootFlags) { $KMd += "- [$($Bf.severity)] $($Bf.detail)" }
    $KMd += ""
  }
  if ($DriverFindings.Count -gt 0) {
    $KMd += "## Драйверы с замечаниями"
    foreach ($Df in ($DriverFindings | Select-Object -First 15)) { $KMd += "- [$($Df.severity)] ``$($Df.file)`` [$($Df.signature)] — $(Hide-ZondUserPath $Df.reasons)" }
    $KMd += ""
  }
  if ($MismatchFindings.Count -gt 0) {
    $KMd += "## Расхождения WMI / SCM / реестр"
    foreach ($Mf in $MismatchFindings) { $KMd += "- [$($Mf.severity)] [$($Mf.source)] ``$($Mf.name)`` — $($Mf.detail)" }
    $KMd += ""
  }
  if ($CiLogFindings.Count -gt 0) {
    $KMd += "## События Code Integrity (7 дней)"
    foreach ($Ce in ($CiLogFindings | Select-Object -First 10)) { $KMd += "- [$($Ce.severity)] $($Ce.time) [ID $($Ce.eventId)] $(Hide-ZondUserPath $Ce.message)" }
    $KMd += ""
  }
  $KMd += "> Отсутствие находок в user mode не доказывает отсутствие руткита уровня ядра."
  [System.IO.File]::WriteAllText($MdFile, ($KMd -join "`n") + "`n", (New-Object System.Text.UTF8Encoding($false)))

  Write-Host ""
  Write-Host "[zond] Отчёт целостности ядра сохранён: $OutFile" -ForegroundColor Green
  Write-Host "[zond] Короткая сводка для Issues: $MdFile" -ForegroundColor Green
}

function Show-ZondPendingOfflineReport {
  $MarkerDir = Join-Path $env:USERPROFILE ".zond"
  $MarkerPath = Join-Path $MarkerDir "offline-scan-pending.json"
  if (-not (Test-Path -LiteralPath $MarkerPath)) { return }

  $StartedAt = (Get-Date).AddHours(-24)
  try {
    $Meta = Get-Content -LiteralPath $MarkerPath -Raw -Encoding UTF8 | ConvertFrom-Json
    if ($Meta -and $Meta.startedAt) {
      $StartedAt = [datetime]::Parse([string]$Meta.startedAt)
    }
  } catch {}

  # Remove RunOnce residue if still present
  try { Remove-ItemProperty -Path "HKCU:\Software\Microsoft\Windows\CurrentVersion\RunOnce" -Name "ZondOfflineReport" -ErrorAction SilentlyContinue } catch {}

  Write-Host ""
  Write-Host "================ ОТЧЁТ DEFENDER OFFLINE ================" -ForegroundColor DarkYellow
  Write-Host ("  Запуск сканирования: {0}" -f $StartedAt.ToString("yyyy-MM-dd HH:mm:ss")) -ForegroundColor Gray

  $Since = $StartedAt.AddMinutes(-2)
  $EventsOut = @()
  $DefStatus = "ok"
  try {
    $DefEvents = @(Get-WinEvent -FilterHashtable @{
      LogName = "Microsoft-Windows-Windows Defender/Operational"
      Id = 1000, 1001, 1002, 1005, 1006, 1007, 1008, 1009, 1010, 1011, 1116, 1117, 1118, 1119, 2030
      StartTime = $Since
    } -MaxEvents 60 -ErrorAction Stop | Sort-Object TimeCreated)
    foreach ($Ev in $DefEvents) {
      $Msg = (([string]$Ev.Message) -split "`r?`n")[0].Trim()
      if (-not $Msg) { $Msg = "Event $($Ev.Id)" }
      $Sev = if ($Ev.Id -in @(1006, 1008, 1010, 1116, 1118, 1119)) { "danger" }
             elseif ($Ev.Id -in @(1002, 1005, 1007, 1117)) { "warning" }
             else { "info" }
      $EventsOut += [ordered]@{
        time = $Ev.TimeCreated.ToString("yyyy-MM-dd HH:mm:ss")
        eventId = [int]$Ev.Id
        severity = $Sev
        message = $Msg
      }
    }
  } catch {
    if ($_.Exception.Message -match "(?i)no events were found") {
      $DefStatus = "empty"
    } else {
      $DefStatus = "unavailable"
    }
  }

  $ThreatsOut = @()
  try {
    $Dets = @(Get-MpThreatDetection -ErrorAction SilentlyContinue | Where-Object { $_.InitialDetectionTime -ge $Since })
    foreach ($Dt in $Dets) {
      $Res = if ($Dt.Resources) { ($Dt.Resources -join "; ") } else { "" }
      $ThreatsOut += [ordered]@{
        time = if ($Dt.InitialDetectionTime) { $Dt.InitialDetectionTime.ToString("yyyy-MM-dd HH:mm:ss") } else { "" }
        threatId = [string]$Dt.ThreatID
        actionSuccess = [bool]$Dt.ActionSuccess
        resources = $Res
      }
    }
  } catch {}

  $ScanCompleted = (@($EventsOut | Where-Object { $_.eventId -eq 1001 }).Count -gt 0)
  $ScanFailed = (@($EventsOut | Where-Object { $_.eventId -in @(1002, 1005) }).Count -gt 0)
  $ThreatEventCount = @($EventsOut | Where-Object { $_.eventId -in @(1006, 1116) }).Count

  if ($ThreatsOut.Count -gt 0 -or $ThreatEventCount -gt 0) {
    $SummaryLine = "Обнаружены угрозы ($($ThreatsOut.Count) записей в Defender, событий: $ThreatEventCount)"
    $SummaryCol = "Red"
  } elseif ($ScanCompleted) {
    $SummaryLine = "Сканирование завершено, угроз не обнаружено"
    $SummaryCol = "Green"
  } elseif ($ScanFailed) {
    $SummaryLine = "Сканирование было прервано или завершилось с ошибкой"
    $SummaryCol = "Yellow"
  } elseif ($DefStatus -eq "unavailable") {
    $SummaryLine = "Журнал Defender недоступен (возможно, нужны права администратора)"
    $SummaryCol = "Yellow"
  } else {
    $SummaryLine = "События завершения пока не появились в журнале Defender"
    $SummaryCol = "Gray"
  }
  Write-Host ("  Итог: {0}" -f $SummaryLine) -ForegroundColor $SummaryCol

  if ($ThreatsOut.Count -gt 0) {
    Write-Host ""
    Write-Host "[Найденные угрозы]" -ForegroundColor Red
    foreach ($Th in ($ThreatsOut | Select-Object -First 15)) {
      Write-Host ("  [!] {0}  ID={1}  обезврежено={2}" -f $Th.time, $Th.threatId, $Th.actionSuccess) -ForegroundColor Red
      if ($Th.resources) { Write-Host ("      {0}" -f $Th.resources) -ForegroundColor DarkGray }
    }
  }

  if ($EventsOut.Count -gt 0) {
    Write-Host ""
    Write-Host ("[События Windows Defender ({0})]" -f $EventsOut.Count) -ForegroundColor White
    foreach ($Ev in ($EventsOut | Select-Object -First 15)) {
      $Col = if ($Ev.severity -eq "danger") { "Red" } elseif ($Ev.severity -eq "warning") { "Yellow" } else { "DarkGray" }
      $Tag = if ($Ev.severity -eq "danger") { "[!]" } elseif ($Ev.severity -eq "warning") { "[~]" } else { "[i]" }
      Write-Host ("  {0} {1} [ID {2}] {3}" -f $Tag, $Ev.time, $Ev.eventId, $Ev.message) -ForegroundColor $Col
    }
  }

  $OutDir = Get-ZondOutputDir
  $OutFile = Join-Path $OutDir "zond-offline-defender-report.json"
  $MdFile = Join-Path $OutDir "zond-offline-defender-summary.md"
  $Report = [ordered]@{
    schemaVersion = "1.0"
    type = "defender-offline-report"
    startedAt = $StartedAt.ToString("o")
    reportedAt = (Get-Date).ToString("o")
    defenderLogStatus = $DefStatus
    scanCompleted = $ScanCompleted
    scanFailed = $ScanFailed
    summary = $SummaryLine
    threats = $ThreatsOut
    events = $EventsOut
  }
  [System.IO.File]::WriteAllText($OutFile, ($Report | ConvertTo-Json -Depth 6), (New-Object System.Text.UTF8Encoding($false)))

  $Md = @(
    "# zond — отчёт Microsoft Defender Offline",
    "",
    "- Запуск сканирования: $($StartedAt.ToString('yyyy-MM-dd HH:mm:ss'))",
    "- Итог: $SummaryLine",
    "- Угроз (Get-MpThreatDetection): $($ThreatsOut.Count)",
    "- Событий в журнале Defender: $($EventsOut.Count) ($DefStatus)",
    ""
  )
  if ($ThreatsOut.Count -gt 0) {
    $Md += "## Найденные угрозы"
    foreach ($Th in ($ThreatsOut | Select-Object -First 15)) {
      $Md += "- [!] $($Th.time) ID=$($Th.threatId) обезврежено=$($Th.actionSuccess) — $(Hide-ZondUserPath $Th.resources)"
    }
    $Md += ""
  }
  if ($EventsOut.Count -gt 0) {
    $Md += "## События Defender"
    foreach ($Ev in ($EventsOut | Select-Object -First 15)) {
      $Md += "- [$($Ev.severity)] $($Ev.time) [ID $($Ev.eventId)] $(Hide-ZondUserPath $Ev.message)"
    }
    $Md += ""
  }
  [System.IO.File]::WriteAllText($MdFile, ($Md -join "`n") + "`n", (New-Object System.Text.UTF8Encoding($false)))

  Write-Host ""
  Write-Host "[zond] Отчёт сохранён: $OutFile" -ForegroundColor Green
  Write-Host "[zond] Сводка для Issues: $MdFile" -ForegroundColor Green
  Write-Host "=========================================================" -ForegroundColor DarkYellow

  try { Remove-Item -LiteralPath $MarkerPath -Force -ErrorAction SilentlyContinue } catch {}
}

function Invoke-ZondOfflineScan {
  $IsAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
  if (-not $IsAdmin) {
    Write-Host "[zond] Для запуска Microsoft Defender Offline нужны права администратора." -ForegroundColor Red
    return
  }
  Write-Host ""
  Write-Host "[zond] Внимание: будет запущен Microsoft Defender Offline (Start-MpWDOScan)." -ForegroundColor Yellow
  Write-Host "  Компьютер немедленно перезагрузится и выполнит проверку диска до загрузки Windows и драйверов." -ForegroundColor Yellow
  Write-Host "  Сохрани все открытые файлы перед подтверждением." -ForegroundColor Yellow
  $Ans = Read-Host "Перезагрузить ПК и запустить офлайн-сканирование сейчас? (y/N)"
  if ($Ans.Trim() -notmatch "^[yYдД]$") {
    Write-Host "[zond] Отменено." -ForegroundColor Gray
    return
  }

  $AutoOpenAns = Read-Host "Открыть zond автоматически после перезагрузки, чтобы показать отчёт? (Y/n)"
  $AutoOpen = ($AutoOpenAns.Trim() -ne "n" -and $AutoOpenAns.Trim() -ne "N")

  $MarkerDir = Join-Path $env:USERPROFILE ".zond"
  $MarkerPath = Join-Path $MarkerDir "offline-scan-pending.json"
  $BatPath = Join-Path (Split-Path -Parent $PSCommandPath) "zond-windows.bat"
  if (-not (Test-Path -LiteralPath $MarkerDir)) {
    New-Item -ItemType Directory -Path $MarkerDir -Force | Out-Null
  }
  $MarkerObj = [ordered]@{
    startedAt = (Get-Date).ToString("o")
    scriptPath = $PSCommandPath
    batPath = if (Test-Path -LiteralPath $BatPath) { $BatPath } else { "" }
    autoOpen = $AutoOpen
  }
  [System.IO.File]::WriteAllText($MarkerPath, ($MarkerObj | ConvertTo-Json -Depth 3), (New-Object System.Text.UTF8Encoding($false)))

  if ($AutoOpen) {
    $PsExeRo = (Get-Process -Id $PID).Path
    if (-not $PsExeRo) { $PsExeRo = "powershell.exe" }
    $LaunchCmd = "`"$PsExeRo`" -NoProfile -ExecutionPolicy Bypass -File `"$PSCommandPath`""
    try {
      Set-ItemProperty -Path "HKCU:\Software\Microsoft\Windows\CurrentVersion\RunOnce" -Name "ZondOfflineReport" -Value $LaunchCmd -ErrorAction Stop
    } catch {
      Write-Host "[zond] Не удалось добавить автозапуск (RunOnce): отчёт всё равно покажется при ручном входе." -ForegroundColor DarkGray
    }
  }

  try {
    Start-MpWDOScan -ErrorAction Stop
  } catch {
    try { Remove-Item -LiteralPath $MarkerPath -Force -ErrorAction SilentlyContinue } catch {}
    try { Remove-ItemProperty -Path "HKCU:\Software\Microsoft\Windows\CurrentVersion\RunOnce" -Name "ZondOfflineReport" -ErrorAction SilentlyContinue } catch {}
    Write-Host "[zond] Не удалось запустить Defender Offline: $($_.Exception.Message)" -ForegroundColor Red
  }
}

function Test-ZondDeps {
  $Missing = @()
  $NeedPwsh = $false
  if ($PSVersionTable.PSVersion.Major -lt 5) {
    $Missing += "PowerShell 7"
    $NeedPwsh = $true
  }
  foreach ($Tool in @("netsh.exe", "sc.exe", "reg.exe", "bcdedit.exe")) {
    if (-not (Get-Command $Tool -ErrorAction SilentlyContinue)) {
      $Missing += $Tool
    }
  }
  try { Add-Type -AssemblyName System.IO.Compression.FileSystem -ErrorAction Stop } catch { $Missing += "System.IO.Compression.FileSystem" }
  if ($Missing.Count -eq 0) { return }

  $ListStr = $Missing -join ", "
  Write-Host ""
  Write-Host "[zond] Не найдены компоненты: $ListStr" -ForegroundColor Yellow
  if ($NeedPwsh -and (Get-Command winget -ErrorAction SilentlyContinue)) {
    $Ans = Read-Host "Установить недостающие компоненты ($ListStr)? (y/N)"
    if ($Ans.Trim() -match "^[yYдД]$") {
      & winget install --id Microsoft.PowerShell -e --accept-source-agreements --accept-package-agreements
    } else {
      Write-Host "[zond] Пропущено — часть проверок будет ограничена." -ForegroundColor DarkGray
    }
  } else {
    Write-Host "  Проверь системный PATH или целостность Windows (sfc /scannow), если отсутствуют встроенные утилиты." -ForegroundColor DarkGray
  }
}

switch ($Mode) {
  "baseline"     { Invoke-ZondBaseline; exit 0 }
  "probe"        { Invoke-ZondProbe; exit 0 }
  "full"         { Invoke-ZondProbe; Invoke-ZondDeepScan; exit 0 }
  "scan"         { Invoke-ZondScan $TargetPath; exit 0 }
  "rollback"     { Invoke-ZondRollback; exit 0 }
  "deep"         { Invoke-ZondDeepScan; exit 0 }
  "kernel"       { Invoke-ZondKernelCheck; exit 0 }
  "offline-scan" { Invoke-ZondOfflineScan; exit 0 }
  "longstream"   { Invoke-ZondLongStream $DurationSec; exit 0 }
  "fix"          { Invoke-ZondFix; exit 0 }
}

Test-ZondDeps

while ($true) {
  $MIsAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
  if (-not $MIsAdmin -and -not $script:ZondAdminPrompted) {
    $script:ZondAdminPrompted = $true
    try {
      Add-Type -AssemblyName System.Windows.Forms -ErrorAction Stop
      $DlgRes = [System.Windows.Forms.MessageBox]::Show(
        "Для правильной работы требуется открыть zond с правами администратора.`n`nПерезапустить от имени администратора сейчас?",
        "zond v1.3",
        [System.Windows.Forms.MessageBoxButtons]::YesNo,
        [System.Windows.Forms.MessageBoxIcon]::Warning
      )
      if ($DlgRes -eq [System.Windows.Forms.DialogResult]::Yes) {
        $PsExe = (Get-Process -Id $PID).Path
        if (-not $PsExe) { $PsExe = "powershell.exe" }
        $QuotedScript = '"' + $PSCommandPath + '"'
        Start-Process -FilePath $PsExe -ArgumentList @("-NoProfile", "-ExecutionPolicy", "Bypass", "-File", $QuotedScript) -Verb RunAs
        exit 99
      }
    } catch {}
  }
  Show-ZondPendingOfflineReport
  $MBase = if (Test-Path -LiteralPath (Join-Path $BackupDir "baseline.json")) { "есть" } else { "нет" }
  $MDef = "ON"
  try {
    $MpStat = Get-MpComputerStatus -ErrorAction Stop
    if ($null -ne $MpStat.RealTimeProtectionEnabled) {
      $MDef = if ($MpStat.RealTimeProtectionEnabled) { "ON" } else { "OFF" }
    }
  } catch {
    $MDefPol = Get-ItemProperty -Path "HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender\Real-Time Protection" -ErrorAction SilentlyContinue
    $MDefBase = Get-ItemProperty -Path "HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender" -ErrorAction SilentlyContinue
    $MDef = if (($MDefPol -and $MDefPol.DisableRealtimeMonitoring -eq 1) -or ($MDefBase -and $MDefBase.DisableAntiSpyware -eq 1)) { "OFF" } else { "ON" }
  }
  $MInet = Get-ItemProperty -Path "HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings" -ErrorAction SilentlyContinue
  $MProxy = if ($MInet -and ($MInet.ProxyEnable -eq 1 -or -not [string]::IsNullOrWhiteSpace($MInet.AutoConfigURL))) { "ON" } else { "OFF" }

  Write-Host ""
  Write-Host "============================================================" -ForegroundColor DarkYellow
  Write-Host "  zond v1.3" -ForegroundColor White
  Write-Host ("  Снимок: [{0}]   Defender: [{1}]   Прокси: [{2}]" -f $MBase, $MDef, $MProxy) -ForegroundColor Gray
  Write-Host "============================================================" -ForegroundColor DarkYellow
  Write-Host ""
  Write-Host ":: ДИАГНОСТИКА" -ForegroundColor DarkGray
  Write-Host "  [1] Полная проверка сети и системы    [+ 3 мин тест]" -ForegroundColor White
  Write-Host ("  [2] Сохранить снимок сети             [{0}]" -f $MBase) -ForegroundColor White
  Write-Host ""
  Write-Host ":: БЕЗОПАСНОСТЬ" -ForegroundColor DarkGray
  Write-Host "  [3] Проверить папку, файл или .zip" -ForegroundColor White
  Write-Host "  [4] Целостность ядра и драйверы" -ForegroundColor White
  Write-Host ""
  Write-Host ":: ВОССТАНОВЛЕНИЕ" -ForegroundColor DarkGray
  Write-Host "  [5] Исправить ошибки и откатить сеть" -ForegroundColor White
  Write-Host ""
  Write-Host ":: ОФЛАЙН" -ForegroundColor DarkGray
  Write-Host "  [6] Defender Offline-проверка         [перезагрузка]" -ForegroundColor Yellow
  Write-Host ""
  Write-Host "  [0] Выход" -ForegroundColor DarkGray
  Write-Host "------------------------------------------------------------" -ForegroundColor DarkYellow
  $Choice = Read-Host "Выбери действие [0-6]"

  switch ($Choice.Trim()) {
    "1" { Invoke-ZondProbe; Invoke-ZondDeepScan }
    "2" { Invoke-ZondBaseline }
    "3" {
      $PathInput = Read-Host "Перетащи папку, файл или .zip сюда и нажми Enter"
      Invoke-ZondScan $PathInput
    }
    "4" { Invoke-ZondKernelCheck }
    "5" { Invoke-ZondFix }
    "6" { Invoke-ZondOfflineScan }
    "0" { exit 0 }
    "q" { exit 0 }
    "Q" { exit 0 }
    default { Write-Host "Неверный выбор." -ForegroundColor Yellow }
  }
}
