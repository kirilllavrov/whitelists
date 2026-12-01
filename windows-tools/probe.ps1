#requires -Version 5.1
<#
Нативный Windows-оркестратор проверки доменов/IP через мобильного оператора.

Примеры (PowerShell 5.1: все параметры именованные):
  .\probe.ps1 -Command doctor
  .\probe.ps1 -Command check -DryRun
  .\probe.ps1 -Command check -Paths ..\src\domains
  .\probe.ps1 -Command check -InterfaceIndex 15 -Gateway 192.168.8.1 -SourceIP 192.168.8.100
  .\probe.ps1 -Command check -PinRoutes -Paths ..\src\domains

Использует probe.py из этой же папки и Parking-адрес интерфейса модема как
источник для всех сокетов. Docker, macvlan, WSL и Linux-VM не нужны.
#>
param(
    [Parameter(Position = -1)]
    [string]$Command = 'check',

    [Parameter(Position = -1, ValueFromRemainingArguments = $true)]
    [string[]]$Paths,

    [Parameter(Position = -1)]
    [string]$Python = 'python',
    [Parameter(Position = -1)]
    [int]$InterfaceIndex = 0,
    [Parameter(Position = -1)]
    [string]$InterfaceAlias = '',
    [Parameter(Position = -1)]
    [string]$Gateway = '',
    [Parameter(Position = -1)]
    [string]$SourceIP = '',

    [Parameter(Position = -1)]
    [ValidateSet('auto', 'domains', 'ips')]
    [string]$Kind = 'auto',
    [Parameter(Position = -1)]
    [string]$Sni = 'gosuslugi.ru',
    [Parameter(Position = -1)]
    [double]$Timeout = 8,
    [Parameter(Position = -1)]
    [double]$DnsTimeout = 3,
    [Parameter(Position = -1)]
    [int]$Jobs = 1,
    [Parameter(Position = -1)]
    [double]$Delay = 0.3,
    [Parameter(Position = -1)]
    [int]$MaxIps = 0,
    [Parameter(Position = -1)]
    [int]$MaxCidr = 1024,
    [Parameter(Position = -1)]
    [int]$Retries = 2,
    [Parameter(Position = -1)]
    [switch]$NoSecondPass,
    [Parameter(Position = -1)]
    [switch]$FirstIp,
    [Parameter(Position = -1)]
    [switch]$NoHttp80,
    [Parameter(Position = -1)]
    [string]$PortalHost = 'access.rt.ru',
    [Parameter(Position = -1)]
    [string]$Control = 'gosuslugi.ru',
    [Parameter(Position = -1)]
    [switch]$NoControl,

    [Parameter(Position = -1)]
    [string]$Out = '',
    [Parameter(Position = -1)]
    [string]$Outdir = '',
    [Parameter(Position = -1)]
    [string]$AllowOut = '',
    [Parameter(Position = -1)]
    [string]$DenyOut = '',
    [Parameter(Position = -1)]
    [string]$DomainsOut = '',
    [Parameter(Position = -1)]
    [string]$IpsOut = '',
    [Parameter(Position = -1)]
    [string]$Operator = '',

    [Parameter(Position = -1)]
    [switch]$DryRun,
    [Parameter(Position = -1)]
    [switch]$PinRoutes,
    [Parameter(Position = -1)]
    [switch]$AllowWireless
)

Set-StrictMode -Version 3.0
$ErrorActionPreference = 'Stop'

$PROBE_PY = Join-Path $PSScriptRoot 'probe.py'
$ROOT = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
$ALLOWED = @('allow', 'allow_tls', 'open_http')
$USB_RE = '(?i)USB\\|RNDIS|CDC|QMI|WWAN|HUAWEI|ANDROID|TEETHER|MTP|NCM|MDM|MODEM'
$script:AddedRoutes = New-Object 'System.Collections.Generic.List[string]'
$script:TempDir = ''

function Write-Info { param([string]$Message) [Console]::Error.WriteLine("== $Message") }
function Fail { param([string]$Message) throw $Message }

function Test-Admin {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object Security.Principal.WindowsPrincipal($identity)
    return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Test-TcpPort {
    param([string]$HostName, [int]$Port, [int]$Milliseconds = 700)
    $client = New-Object System.Net.Sockets.TcpClient
    try {
        $task = $client.ConnectAsync($HostName, $Port)
        if ($task.Wait($Milliseconds)) {
            $task.GetAwaiter().GetResult()
            return $true
        }
        return $false
    } catch {
        return $false
    } finally {
        $client.Dispose()
    }
}

function Get-Adapters {
    $result = @()
    foreach ($nic in (Get-CimInstance Win32_NetworkAdapter | Where-Object { $_.NetEnabled -and $_.InterfaceIndex -gt 0 })) {
        $na = Get-NetAdapter -InterfaceIndex $nic.InterfaceIndex -ErrorAction SilentlyContinue
        if ($null -eq $na) { continue }
        $result += [pscustomobject]@{
            Index        = $nic.InterfaceIndex
            Alias        = $na.Name
            Connection   = $nic.NetConnectionID
            PNP          = $nic.PNPDeviceID
            InterfaceType = $na.InterfaceType
            Status       = $na.Status
        }
    }
    return $result
}

function Resolve-Adapter {
    if ($InterfaceIndex -gt 0) {
        $na = Get-NetAdapter -InterfaceIndex $InterfaceIndex -ErrorAction SilentlyContinue
        if ($null -eq $na) { Fail "интерфейса с InterfaceIndex $InterfaceIndex нет" }
        $pnp = (Get-CimInstance Win32_NetworkAdapter -Filter "InterfaceIndex = $InterfaceIndex" -ErrorAction SilentlyContinue).PNPDeviceID
        return [pscustomobject]@{ Index = $InterfaceIndex; Alias = $na.Name; PNP = [string]$pnp; InterfaceType = $na.InterfaceType }
    }
    if ($InterfaceAlias -ne '') {
        $na = Get-NetAdapter -Name $InterfaceAlias -ErrorAction SilentlyContinue
        if ($null -eq $na) { Fail "интерфейса '$InterfaceAlias' нет" }
        $pnp = (Get-CimInstance Win32_NetworkAdapter -Filter "InterfaceIndex = $($na.ifIndex)" -ErrorAction SilentlyContinue).PNPDeviceID
        return [pscustomobject]@{ Index = $na.ifIndex; Alias = $na.Name; PNP = [string]$pnp; InterfaceType = $na.InterfaceType }
    }

    $adapters = @(Get-Adapters)
    $usb = @($adapters | Where-Object { $_.PNP -match $USB_RE -and $_.InterfaceType -ne 'Wireless' })
    if ($usb.Count -eq 0) {
        $plain = @($adapters | Where-Object { $_.InterfaceType -ne 'Wireless' -and $_.PNP -notmatch 'PCI\\' })
        if ($plain.Count -gt 0) { $usb = $plain }
    }
    if ($usb.Count -eq 0) {
        Fail "USB-модем не найден. Укажите -InterfaceIndex или -InterfaceAlias. Wi-Fi не подходит."
    }
    if ($usb.Count -gt 1) {
        Write-Info ("найдено несколько USB-интерфейсов: " + (($usb | ForEach-Object { "$($_.Index):$($_.Alias)" }) -join ', ') + " — беру первый")
    }
    $chosen = $usb[0]
    return [pscustomobject]@{ Index = $chosen.Index; Alias = $chosen.Alias; PNP = $chosen.PNP; InterfaceType = $chosen.InterfaceType }
}

function Get-IPv4Info {
    param([int]$Index)
    $addr = Get-NetIPAddress -InterfaceIndex $Index -AddressFamily IPv4 -ErrorAction SilentlyContinue |
        Where-Object { $_.IPAddress -notlike '169.254.*' } |
        Sort-Object PrefixOrigin | Select-Object -First 1
    if ($null -eq $addr) { Fail "у интерфейса $Index нет IPv4-адреса (не поднялся DHCP?)" }
    return $addr
}

function Get-SubnetBase {
    param([string]$IP, [int]$Prefix)
    $bytes = [Net.IPAddress]::Parse($IP).GetAddressBytes()
    if ($Prefix -le 0) { return '0.0.0.0' }
    for ($i = 0; $i -lt 4; $i++) {
        $bits = [Math]::Min(8, [Math]::Max(0, $Prefix - $i * 8))
        $mask = 0
        for ($b = 0; $b -lt $bits; $b++) { $mask = $mask -bor (1 -shl (7 - $b)) }
        $bytes[$i] = $bytes[$i] -band $mask
    }
    return ([Net.IPAddress]::new($bytes)).ToString()
}

function Resolve-Gateway {
    param([int]$Index, [string]$IP, [int]$Prefix)
    $gw = Get-NetRoute -DestinationPrefix '0.0.0.0/0' -InterfaceIndex $Index -ErrorAction SilentlyContinue |
        Where-Object { $_.NextHop -notin @('0.0.0.0', '::') } |
        Sort-Object RouteMetric | Select-Object -First 1 -ExpandProperty NextHop
    if ($gw) { return [string]$gw }

    $base = Get-SubnetBase -IP $IP -Prefix $Prefix
    $stem = $base.Substring(0, $base.LastIndexOf('.'))
    foreach ($last in @(1, 129, 254)) {
        $candidate = "$stem.$last"
        if (Test-TcpPort -HostName $candidate -Port 80 -Milliseconds 700) { return $candidate }
    }
    Fail "шлюз интерфейса $Index не найден. Укажите -Gateway явно."
}

function New-TempFolder {
    $path = Join-Path $env:TEMP ("whitelist-probe-win-" + [guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Path $path -Force | Out-Null
    $script:TempDir = $path
    return $path
}

function Remove-TempFolder {
    if ($script:TempDir -and (Test-Path $script:TempDir)) {
        Remove-Item -Path $script:TempDir -Recurse -Force -ErrorAction SilentlyContinue
    }
    $script:TempDir = ''
}

function Add-PinnedRoutes {
    param([int]$Index, [string]$Gateway, [string]$TargetsFile, [string[]]$ExtraNames = @())
    if (-not (Test-Admin)) { Fail "-PinRoutes требует права администратора" }
    $ips = New-Object 'System.Collections.Generic.HashSet[string]'([StringComparer]::Ordinal)
    # ExtraNames — контрольный домен: без маршрута он не откроется, если модем
    # убран из маршрутов хоста (net-guard fix).
    foreach ($name in @($ExtraNames | Where-Object { $_ })) {
        try {
            $answers = Resolve-DnsName -Name $name -Type A -Server $Gateway -ErrorAction SilentlyContinue
            foreach ($a in @($answers)) {
                if ($a.Type -eq 'A' -and $a.IPAddress) { [void]$ips.Add([string]$a.IPAddress) }
            }
        } catch { }
    }
    foreach ($line in [IO.File]::ReadAllLines($TargetsFile, [Text.Encoding]::UTF8)) {
        $parts = $line -split "`t"
        if ($parts.Count -lt 3) { continue }
        $kind = $parts[1]
        $name = $parts[2]
        if ($kind -eq 'ip') { [void]$ips.Add($name); continue }
        try {
            $answers = Resolve-DnsName -Name $name -Type A -Server $Gateway -ErrorAction SilentlyContinue
            foreach ($a in @($answers)) {
                if ($a.Type -eq 'A' -and $a.IPAddress) { [void]$ips.Add([string]$a.IPAddress) }
            }
        } catch { }
    }
    Write-Info "добавляю $($ips.Count) host-маршрутов через $Gateway (временно)"
    foreach ($ip in $ips) {
        $prefix = "$ip/32"
        try {
            New-NetRoute -DestinationPrefix $prefix -InterfaceIndex $Index -NextHop $Gateway `
                -RouteMetric 1 -PolicyStore ActiveStore -ErrorAction Stop | Out-Null
            $script:AddedRoutes.Add($prefix)
        } catch { }
    }
}

function Remove-PinnedRoutes {
    if ($script:AddedRoutes.Count -eq 0) { return }
    foreach ($prefix in $script:AddedRoutes) {
        Remove-NetRoute -DestinationPrefix $prefix -PolicyStore ActiveStore `
            -Confirm:$false -ErrorAction SilentlyContinue | Out-Null
    }
    Write-Info "удалены временные маршруты: $($script:AddedRoutes.Count)"
    $script:AddedRoutes.Clear()
}

function Write-Utf8Lines {
    param([string]$Path, [string[]]$Lines)
    $parent = Split-Path $Path -Parent
    if ($parent -and -not (Test-Path $parent)) { New-Item -ItemType Directory -Path $parent -Force | Out-Null }
    $utf8 = New-Object System.Text.UTF8Encoding($false)
    [IO.File]::WriteAllText($Path, (($Lines -join "`n") + "`n"), $utf8)
}

function Build-Input {
    param([string]$Path, [string[]]$Inputs)
    $Inputs = @($Inputs | Where-Object { $_ -and $_.Trim() -ne '' })
    $utf8 = New-Object System.Text.UTF8Encoding($false)
    $writer = New-Object IO.StreamWriter($Path, $false, $utf8)
    try {
        foreach ($item in $Inputs) {
            if ($item -eq '-') {
                $text = [Console]::In.ReadToEnd()
                foreach ($line in ($text -split "`r?`n")) {
                    $writer.WriteLine($line)
                }
                continue
            }
            if (Test-Path -LiteralPath $item -PathType Container) {
                $files = @(Get-ChildItem -LiteralPath $item -File -Recurse |
                    Where-Object { ($_.Attributes -band [IO.FileAttributes]::Hidden) -eq 0 } |
                    Sort-Object FullName)
                Write-Info "каталог $item`: файлов $($files.Count)"
                foreach ($file in $files) {
                    $source = ($file.Name -replace "[\t\r\n]", ' ')
                    foreach ($line in [IO.File]::ReadAllLines($file.FullName, $utf8)) {
                        $writer.WriteLine("$source`t$line")
                    }
                }
            } elseif (Test-Path -LiteralPath $item -PathType Leaf) {
                $source = ((Split-Path $item -Leaf) -replace "[\t\r\n]", ' ')
                foreach ($line in [IO.File]::ReadAllLines((Resolve-Path -LiteralPath $item).Path, $utf8)) {
                    $writer.WriteLine("$source`t$line")
                }
            } else {
                Fail "не найдено: $item"
            }
            $writer.WriteLine('')
        }
    } finally {
        $writer.Dispose()
    }
}

function Get-Rows {
    param([string]$Path)
    $lines = [IO.File]::ReadAllLines($Path, [Text.Encoding]::UTF8)
    $rows = @()
    if ($lines.Count -le 1) { return $rows }
    $header = $lines[0] -split "`t"
    $idxInput = [Array]::IndexOf($header, 'input')
    $idxKind = [Array]::IndexOf($header, 'kind')
    $idxStatus = [Array]::IndexOf($header, 'status')
    $idxChecked = [Array]::IndexOf($header, 'checked_ip')
    $idxAllowed = [Array]::IndexOf($header, 'allowed_ips')
    if ($idxInput -lt 0) { $idxInput = 0 }
    if ($idxKind -lt 0) { $idxKind = 1 }
    if ($idxStatus -lt 0) { $idxStatus = 2 }
    if ($idxChecked -lt 0) { $idxChecked = 3 }
    foreach ($line in $lines[1..($lines.Count - 1)]) {
        if (-not $line) { continue }
        $f = $line -split "`t"
        if ($f.Count -le $idxStatus) { continue }
        $allowedRaw = ''
        if ($idxAllowed -ge 0 -and $f.Count -gt $idxAllowed) { $allowedRaw = $f[$idxAllowed] }
        $rows += [pscustomobject]@{
            Input   = $f[$idxInput]
            Kind    = $f[$idxKind]
            Status  = $f[$idxStatus]
            Checked = $f[$idxChecked]
            Allowed = $allowedRaw
        }
    }
    return $rows
}

function Invoke-Doctor {
    Write-Info "проверка окружения"
    try {
        $version = & $Python --version 2>&1
        Write-Output "python:      $version"
    } catch { Write-Output "python:      нет ($Python)" }
    $oldEap = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    $hasCurl = & $Python -c "import curl_cffi; print(curl_cffi.__version__)" 2>&1
    $curlExit = $LASTEXITCODE
    $ErrorActionPreference = $oldEap
    if ($curlExit -eq 0) { Write-Output "curl_cffi:   $hasCurl (отпечаток Chrome доступен)" }
    else { Write-Output "curl_cffi:   нет — TLS пойдёт через стандартный ssl (риск ложных blocked_timeout)" }

    $ad = Resolve-Adapter
    $addr = Get-IPv4Info -Index $ad.Index
    Write-Output "интерфейс:   $($ad.Alias) (Index $($ad.Index))"
    Write-Output "адрес:       $($addr.IPAddress)/$($addr.PrefixLength)"
    $gw = if ($Gateway) { $Gateway } else { Resolve-Gateway -Index $ad.Index -IP $addr.IPAddress -Prefix $addr.PrefixLength }
    Write-Output "шлюз:        $gw"
    $alive = Test-TcpPort -HostName $gw -Port 80 -Milliseconds 1200
    Write-Output "шлюз :80     $(if ($alive) { 'отвечает' } else { 'не отвечает (ICMP/TCP:80)' })"

    if ($NoControl) {
        Write-Output "контроль:    отключён (-NoControl)"
    } else {
        $oldEap = $ErrorActionPreference
        $ErrorActionPreference = 'Continue'
        $ctlOut = @(& $Python $PROBE_PY --control-only --control $Control --resolver $gw `
            --interface-ip $addr.IPAddress --timeout "$Timeout" `
            --dns-timeout "$DnsTimeout" 2>&1 | ForEach-Object { "$_" })
        $ctlExit = $LASTEXITCODE
        $ErrorActionPreference = $oldEap
        if ($ctlExit -eq 0) {
            Write-Output "контроль:    $Control открывается через интерфейс (хорошо)"
        } elseif ($ctlExit -eq 3) {
            Write-Output "контроль:    $Control НЕ открывается через интерфейс — прогон дал бы ложные blocked_*"
            $ctlOut | Where-Object { $_ -match '^ошибка:' } | ForEach-Object { Write-Output "             $_" }
        } else {
            Write-Output "контроль:    не проверен (probe.py, код $ctlExit)"
        }
    }

    $routes = @(Get-NetRoute -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue |
        Where-Object {
            $_.NextHop -notin @('0.0.0.0', '::') -and
            (Get-NetAdapter -InterfaceIndex $_.InterfaceIndex -ErrorAction SilentlyContinue).Status -eq 'Up'
        })
    $ranked = @($routes | ForEach-Object {
        $iface = Get-NetIPInterface -InterfaceIndex $_.InterfaceIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue
        [pscustomobject]@{
            Index  = $_.InterfaceIndex
            Metric = [int]$_.RouteMetric + [int]$iface.InterfaceMetric
        }
    } | Sort-Object Metric)
    if ($ranked.Count -gt 0 -and $ranked[0].Index -eq $ad.Index) {
        Write-Output "трафик хоста: идёт через модем (метрика $($ranked[0].Metric)) — запустите .\net-guard.ps1 fix"
    } else {
        $via = if ($ranked.Count -gt 0) { "через интерфейс $($ranked[0].Index), метрика $($ranked[0].Metric)" } else { 'нет маршрута по умолчанию' }
        Write-Output "трафик хоста: не идёт через модем ($via; хорошо)"
    }
}

function Invoke-Check {
    if (-not (Test-Path $PROBE_PY)) { Fail "не найден $PROBE_PY" }
    if ($Jobs -gt 1) { Write-Info "jobs>1 может давать ложные блокировки, надёжнее 1" }

    $inputs = @()
    if ($Paths) { $inputs = @($Paths) }
    if ($inputs.Count -eq 0) {
        $default = Join-Path $ROOT 'src\domains'
        if (-not (Test-Path $default)) { $default = Join-Path $PSScriptRoot 'domains' }
        $inputs = @($default)
        Write-Info "вход по умолчанию: $default"
    }

    $tmp = New-TempFolder
    $inputFile = Join-Path $tmp 'input.txt'
    $resultFile = Join-Path $tmp 'result.tsv'
    Build-Input -Path $inputFile -Inputs $inputs
    if (-not (Test-Path $inputFile) -or ((Get-Item $inputFile).Length -eq 0)) { Fail 'входные данные пусты' }

    $explicitOut = [bool]($Out -or $AllowOut -or $DenyOut -or $DomainsOut -or $IpsOut)
    $runDir = ''
    $rc = 0
    try {
        if ($DryRun -or $Command -eq 'dry-run') {
            $argsDry = @($PROBE_PY, '--input', $inputFile, '--kind', $Kind,
                '--max-cidr', "$MaxCidr", '--dry-run', '--out', $resultFile)
            & $Python @argsDry
            $rc = $LASTEXITCODE
            if ($rc -ne 0) { Fail "не удалось разобрать входные данные (код $rc)" }
            if ($Out -and $Out -ne '-') {
                $parent = Split-Path $Out -Parent
                if ($parent -and -not (Test-Path $parent)) { New-Item -ItemType Directory -Path $parent -Force | Out-Null }
                Copy-Item $resultFile $Out -Force
                Write-Info "результат: $Out"
            } else {
                Get-Content $resultFile
            }
            return 0
        }

        $ad = Resolve-Adapter
        $addr = Get-IPv4Info -Index $ad.Index
        if ($ad.InterfaceType -eq 'Wireless' -and -not $AllowWireless) {
            Fail "$($ad.Alias) — Wi-Fi. Для проверки через Wi-Fi задайте -AllowWireless и укажите интерфейс через -InterfaceIndex/-InterfaceAlias"
        }
        if (-not $Gateway) { $Gateway = Resolve-Gateway -Index $ad.Index -IP $addr.IPAddress -Prefix $addr.PrefixLength }
        if (-not $SourceIP) { $SourceIP = $addr.IPAddress }
        Write-Info "интерфейс: $($ad.Alias) (Index $($ad.Index)), шлюз $Gateway, источник $SourceIP"

        $controlName = if ($NoControl) { '' } else { $Control }
        if ($PinRoutes) {
            Add-PinnedRoutes -Index $ad.Index -Gateway $Gateway -TargetsFile $inputFile -ExtraNames @($controlName)
        }

        $pyArgs = @(
            $PROBE_PY, '--input', $inputFile, '--kind', $Kind,
            '--resolver', $Gateway, '--interface-ip', $SourceIP,
            '--sni', $Sni, '--timeout', "$Timeout", '--dns-timeout', "$DnsTimeout",
            '--jobs', "$Jobs", '--delay', "$Delay", '--max-ips', "$MaxIps",
            '--max-cidr', "$MaxCidr", '--retries', "$Retries",
            '--portal-host', $PortalHost, '--out', $resultFile
        )
        if ($NoSecondPass) { $pyArgs += '--no-second-pass' }
        if ($FirstIp) { $pyArgs += '--first-ip' }
        if ($NoHttp80) { $pyArgs += '--no-http80' }
        # Пустую строку PowerShell 5.1 нативной программе не передаёт —
        # поэтому отключение отдельным флагом, а не --control ''.
        if ($controlName) { $pyArgs += @('--control', $controlName) } else { $pyArgs += '--no-control' }

        $oldEap = $ErrorActionPreference
        $ErrorActionPreference = 'Continue'
        & $Python @pyArgs
        $rc = $LASTEXITCODE
        $ErrorActionPreference = $oldEap

        if ($rc -eq 3) {
            Fail "прогон не запускался: контрольный домен $controlName не открылся через $($ad.Alias). Другой домен: -Control NAME, без проверки: -NoControl"
        }

        if (-not (Test-Path $resultFile)) { Fail "результат не создан (код $rc)" }
        $rows = @(Get-Rows $resultFile)

        if ($Out -eq '-') {
            Get-Content $resultFile
        } elseif ($Out -ne '') {
            $parent = Split-Path $Out -Parent
            if ($parent -and -not (Test-Path $parent)) { New-Item -ItemType Directory -Path $parent -Force | Out-Null }
            Copy-Item $resultFile $Out -Force
            Write-Info "результат: $Out"
        }

        if (-not $explicitOut) {
            if (-not $Outdir) {
                $Outdir = if (Test-Path (Join-Path $ROOT 'checks')) { Join-Path $ROOT 'checks' } else { Join-Path (Get-Location) 'checks' }
            }
            $opSlug = $Operator
            if (-not $opSlug) { $opSlug = [string]$env:WLP_OPERATOR }
            if (-not $opSlug) { $opSlug = 'unknown' }
            $stamp = Get-Date -Format 'yyyy-MM-dd_HHmmss'
            $runDir = Join-Path $Outdir "${stamp}_$opSlug"
            $n = 2
            while (Test-Path $runDir) { $runDir = Join-Path $Outdir "${stamp}_${opSlug}-$n"; $n++ }
            New-Item -ItemType Directory -Path $runDir -Force | Out-Null
            Copy-Item $resultFile (Join-Path $runDir 'result.tsv') -Force
            $AllowOut = Join-Path $runDir 'allow-domains.txt'
            $IpsOut = Join-Path $runDir 'allow-ips.txt'
            Write-Info "результаты: $runDir"
        }

        $allowedRows = @($rows | Where-Object { $ALLOWED -contains $_.Status })
        $domains = @($allowedRows | Where-Object { $_.Kind -eq 'domain' } | ForEach-Object { $_.Input })
        $ips = @()
        foreach ($row in $allowedRows) {
            foreach ($ip in ($row.Allowed -split '\s+')) { if ($ip) { $ips += $ip } }
        }
        $ips = @($ips | Sort-Object -Unique)

        if ($AllowOut) { Write-Utf8Lines $AllowOut $domains; Write-Info "разрешено: $AllowOut ($($domains.Count))" }
        if ($DenyOut) {
            $denied = @($rows | Where-Object { $ALLOWED -notcontains $_.Status } | ForEach-Object { $_.Input })
            Write-Utf8Lines $DenyOut $denied
            Write-Info "заблокировано: $DenyOut ($($denied.Count))"
        }
        if ($DomainsOut) { Write-Utf8Lines $DomainsOut $domains; Write-Info "домены: $DomainsOut ($($domains.Count))" }
        if ($IpsOut) { Write-Utf8Lines $IpsOut $ips; Write-Info "IP: $IpsOut ($($ips.Count))" }

        if ($rc -eq 130 -and $runDir) {
            Write-Utf8Lines (Join-Path $runDir 'partial.txt') @(
                'проверка прервана (Ctrl+C)',
                "проверено целей: $($rows.Count)",
                'результат частичный: не все цели проверялись',
                'whitelist-merge пропускает такие прогоны'
            )
            Write-Info "прогон неполный: сохранено $($rows.Count) целей"
        }
        if ($rc -eq 130) { exit 130 }
    } finally {
        Remove-PinnedRoutes
        Remove-TempFolder
    }
}

try {
    # Все позиционные аргументы PowerShell собирает в $Paths. Первый из них
    # может быть командой (check/doctor/dry-run) — вытаскиваем её оттуда.
    $remaining = @($Paths | Where-Object { $_ -and $_.Trim() -ne '' })
    if ($remaining.Count -gt 0 -and $remaining[0] -in @('check', 'doctor', 'dry-run')) {
        $Command = $remaining[0]
        $remaining = @($remaining | Select-Object -Skip 1)
    }
    if ($Command -notin @('check', 'doctor', 'dry-run')) { $Command = 'check' }
    $Paths = $remaining
    switch ($Command) {
        'doctor' { Invoke-Doctor }
        default { Invoke-Check }
    }
} catch {
    [Console]::Error.WriteLine("ошибка: $($_.Exception.Message)")
    if ($script:AddedRoutes.Count -gt 0) { Remove-PinnedRoutes }
    if ($script:TempDir) { Remove-TempFolder }
    exit 1
}
