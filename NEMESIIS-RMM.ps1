<#
  NemesIIS (CVE-2026-142748) check - RMM edition v2
  - Runs locally (as SYSTEM via RMM), no parameters.
  - Details to stdout; final result written in YELLOW, as text.
  - Checks: .NET patch state, IIS/ASP.NET exposure, IIS log exploit patterns,
    and post-exploitation indicator files (Huntress).

  Results (exit code kept for RMM filtering):
    0 = NOT AFFECTED / PROBABLY NOT AFFECTED - VERIFY
    1 = AFFECTED (IIS + ASP.NET present and .NET unpatched or reboot pending)
    2 = NOT EXPOSED VIA IIS - BUT .NET UNPATCHED
    3 = UNKNOWN (OS / .NET combination not in the KB table)
    4 = POSSIBLE COMPROMISE: suspicious IIS log lines / indicator files found (overrides 0-3)

  Sources:
    KB / fixed builds : https://www.aikido.dev/blog/nemesiis
                        https://www.tenable.com/blog/cve-2026-142748-nemesiis-faq-remote-code-execution-in-microsoft-iis-asp-net-framework
    IIS log patterns  : https://unit42.paloaltonetworks.com/nemesiis-cve-2026-142748/
    Indicator files   : https://www.huntress.com/blog/nemesiis-exploitation-iis-aspnet
    Verify KBs at MSRC: https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-142748
#>

# ===== Settings =====
$ScanIisLogs     = $true          # $false = skip IIS log scan (faster)
$LogDays         = 7              # days of IIS logs to scan
$MaxLogLines     = 5              # max suspicious log lines printed
$ScanIndicators  = $true          # $false = skip indicator file scan
$IndicatorSince  = '2026-12-08'   # files created/changed on or after this date (Microsoft fix + disclosure date)

$main = {
    param($ScanIisLogs, $LogDays, $MaxLogLines, $ScanIndicators, $IndicatorSince)
    $ErrorActionPreference = 'SilentlyContinue'

    function New-Fix([string]$Component, [string]$KB, [string]$FixedBuild) {
        [pscustomobject]@{ Component = $Component; KB = $KB; FixedBuild = $FixedBuild }
    }

    # ---------- OS ----------
    $os    = Get-CimInstance Win32_OperatingSystem
    $build = [int]$os.BuildNumber
    $ubr   = (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion').UBR

    # ---------- .NET Framework ----------
    $release = (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\NET Framework Setup\NDP\v4\Full').Release
    $net4 = 'not installed'
    if     ($release -ge 533320) { $net4 = '4.8.1' }
    elseif ($release -ge 528040) { $net4 = '4.8' }
    elseif ($release -ge 461808) { $net4 = '4.7.2' }
    elseif ($release -ge 461308) { $net4 = '4.7.1' }
    elseif ($release -ge 460798) { $net4 = '4.7' }
    elseif ($release -ge 394802) { $net4 = '4.6.2' }
    elseif ($release)            { $net4 = 'older than 4.6.2' }
    $has35 = ((Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\NET Framework Setup\NDP\v3.5').Install -eq 1)

    # ---------- IIS / ASP.NET ----------
    $iisInstalled = [bool](Get-Service -Name W3SVC)
    $aspNet45 = $false; $aspNet35 = $false
    if (Get-Command Get-WindowsFeature) {
        $aspNet45 = [bool](Get-WindowsFeature -Name Web-Asp-Net45).Installed
        $aspNet35 = [bool](Get-WindowsFeature -Name Web-Asp-Net).Installed
    } else {
        $aspNet45 = ((Get-WindowsOptionalFeature -Online -FeatureName IIS-ASPNET45).State -eq 'Enabled')
        $aspNet35 = ((Get-WindowsOptionalFeature -Online -FeatureName IIS-ASPNET).State -eq 'Enabled')
    }
    $iisExpress = (Test-Path "$env:ProgramFiles\IIS Express\iisexpress.exe") -or
                  (Test-Path "${env:ProgramFiles(x86)}\IIS Express\iisexpress.exe")

    # ---------- Required fixes (Dec 8 2026) ----------
    $fixes = @()
    $is481 = ($net4 -eq '4.8.1'); $is48 = ($net4 -eq '4.8')
    $is462to472 = ($net4 -in @('4.6.2','4.7','4.7.1','4.7.2'))
    switch ($build) {
        14393 { # Server 2016 / Win10 1607
            if ($is48)       { $fixes += New-Fix '.NET 4.8'   'KB5137295' '4.8.4813.0' }
            if ($is462to472) { $fixes += New-Fix ".NET $net4" 'KB5134786' '4.7.4152.0' }
            if ($has35)      { $fixes += New-Fix '.NET 3.5'   'KB5134786' '2.0.50727.8990' }
        }
        17763 { # Server 2019 / Win10 1809
            $kb = $null
            if ($is48)                 { $kb = 'KB5137289'; $fixes += New-Fix '.NET 4.8'   $kb '4.8.4813.0' }
            elseif ($net4 -eq '4.7.2') { $kb = 'KB5137290'; $fixes += New-Fix '.NET 4.7.2' $kb '4.7.4152.0' }
            if ($has35 -and $kb)       { $fixes += New-Fix '.NET 3.5' $kb '2.0.50727.9077' }
        }
        20348 { # Server 2022
            $kb = $null
            if ($is481)    { $kb = 'KB5137284'; $fixes += New-Fix '.NET 4.8.1' $kb '4.8.9366.0' }
            elseif ($is48) { $kb = 'KB5137287'; $fixes += New-Fix '.NET 4.8'   $kb '4.8.4813.0' }
            if ($has35 -and $kb) { $fixes += New-Fix '.NET 3.5' $kb '2.0.50727.9192' }
        }
        { $_ -in 19044, 19045 } { # Win10 21H2 / 22H2
            $kb = $null
            if ($is481)    { $kb = 'KB5137285'; $fixes += New-Fix '.NET 4.8.1' $kb '4.8.9366.0' }
            elseif ($is48) { $kb = 'KB5137288'; $fixes += New-Fix '.NET 4.8'   $kb '4.8.4813.0' }
            if ($has35 -and $kb) { $fixes += New-Fix '.NET 3.5' $kb '2.0.50727.9192' }
        }
        22631 { # Win11 23H2
            if ($is481) { $fixes += New-Fix '.NET 4.8.1' 'KB5137286' '4.8.9366.0' }
            if ($has35) { $fixes += New-Fix '.NET 3.5'   'KB5137286' '2.0.50727.9192' }
        }
        { $_ -in 26100, 26200 } { # Server 2025 / Win11 24H2 / 25H2
            if ($is481) { $fixes += New-Fix '.NET 4.8.1' 'KB5137282' '4.8.9366.0' }
            if ($has35) { $fixes += New-Fix '.NET 3.5'   'KB5137282' '2.0.50727.9192' }
        }
    }

    # ---------- Installed KBs ----------
    $qfe = @((Get-CimInstance Win32_QuickFixEngineering).HotFixID)
    $cbs = @(Get-ChildItem 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\Packages' -Name)
    function Test-KB([string]$KB) { ($qfe -contains $KB) -or [bool]($cbs | Where-Object { $_ -match $KB } | Select-Object -First 1) }

    # ---------- System.Web.dll versions (indicative) ----------
    function Get-FileBuild([string[]]$Paths) {
        foreach ($p in $Paths) {
            if (Test-Path $p) {
                $v = (Get-Item $p).VersionInfo
                return [version]("{0}.{1}.{2}.{3}" -f $v.FileMajorPart, $v.FileMinorPart, $v.FileBuildPart, $v.FilePrivatePart)
            }
        }
        return $null
    }
    $web4 = Get-FileBuild @("$env:WINDIR\Microsoft.NET\Framework64\v4.0.30319\System.Web.dll", "$env:WINDIR\Microsoft.NET\Framework\v4.0.30319\System.Web.dll")
    $web2 = Get-FileBuild @("$env:WINDIR\Microsoft.NET\Framework64\v2.0.50727\System.Web.dll", "$env:WINDIR\Microsoft.NET\Framework\v2.0.50727\System.Web.dll")

    $fixResults = foreach ($f in $fixes) {
        $fileVer = if ($f.Component -eq '.NET 3.5') { $web2 } else { $web4 }
        [pscustomobject]@{
            Component      = $f.Component
            KB             = $f.KB
            KBInstalled    = (Test-KB $f.KB)
            FixedBuild     = $f.FixedBuild
            SystemWebDll   = "$fileVer"
            FileMeetsFixed = [bool]($fileVer -and $fileVer -ge [version]$f.FixedBuild)
        }
    }

    # ---------- Pending reboot ----------
    $rebootPending = (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending') -or
                     (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired')

    # ---------- .NET patch state ----------
    if (-not $fixes) {
        $patchState = 'UNKNOWN'; $patchText = "OS build $build / .NET $net4 not in KB mapping - check MSRC"
    } elseif (@($fixResults | Where-Object { -not $_.KBInstalled }).Count -eq 0) {
        if ($rebootPending) { $patchState = 'UNPATCHED'; $patchText = 'KB installed but restart pending' }
        else                { $patchState = 'PATCHED';   $patchText = 'required KB(s) installed' }
    } elseif (@($fixResults | Where-Object { -not $_.FileMeetsFixed }).Count -eq 0) {
        $patchState = 'LIKELY PATCHED'; $patchText = 'KB not found but System.Web.dll >= fixed build (superseded update?)'
    } else {
        $patchState = 'UNPATCHED'; $patchText = 'required .NET Framework update missing'
    }

    # ---------- Result (patch / exposure) ----------
    $exposed = $iisInstalled -and ($aspNet45 -or $aspNet35)
    if ($exposed) {
        switch ($patchState) {
            'UNPATCHED'      { $code = 1; $result = 'AFFECTED (IIS + ASP.NET present and .NET unpatched or reboot pending)' }
            'PATCHED'        { $code = 0; $result = 'NOT AFFECTED' }
            'LIKELY PATCHED' { $code = 0; $result = 'PROBABLY NOT AFFECTED - VERIFY' }
            default          { $code = 3; $result = 'UNKNOWN (OS / .NET combination not in the KB table)' }
        }
        $reason = "IIS + ASP.NET present; $patchText"
    } else {
        $why = if (-not $iisInstalled) { 'IIS (W3SVC) not installed' } else { 'IIS present but ASP.NET feature not installed' }
        if ($iisExpress) { $why += '; IIS Express found - check if it hosts ASP.NET apps' }
        switch ($patchState) {
            'UNPATCHED'      { $code = 2; $result = 'NOT EXPOSED VIA IIS - BUT .NET UNPATCHED' }
            'PATCHED'        { $code = 0; $result = 'NOT AFFECTED' }
            'LIKELY PATCHED' { $code = 0; $result = 'PROBABLY NOT AFFECTED - VERIFY' }
            default          { $code = 3; $result = 'UNKNOWN (OS / .NET combination not in the KB table)' }
        }
        $reason = "$why; $patchText"
    }
    $patchResult = $result

    # ---------- IIS log scan (Unit 42 patterns) ----------
    $logHits = @(); $logText = 'not scanned'
    if ($ScanIisLogs -and $iisInstalled) {
        $dirs = @("$env:SystemDrive\inetpub\logs\LogFiles")
        if (Import-Module WebAdministration -PassThru) {
            $dirs += Get-Website | ForEach-Object { [Environment]::ExpandEnvironmentVariables($_.logFile.directory) }
        }
        $since = (Get-Date).AddDays(-$LogDays)
        $files = $dirs | Select-Object -Unique | Where-Object { Test-Path $_ } |
                 ForEach-Object { Get-ChildItem $_ -Recurse -Filter *.log } |
                 Where-Object { $_.LastWriteTime -ge $since }
        # cookieless tokens /(X(...))/, multi-dot /.../ segments, WinSxS targeting, /:",1) (Huntress)
        $logHits = @($files | Select-String -Pattern '\(X\(|/\.{3,}/|winsxs|/:",1\)')
        $logText = "$($logHits.Count) suspicious line(s) in last $LogDays day(s)"
    } elseif (-not $iisInstalled) { $logText = 'n/a (no IIS)' }

    # ---------- Indicator file scan (Huntress) ----------
    # STRONG = names Huntress tied to NemesIIS post-exploitation -> raises POSSIBLE COMPROMISE
    # REVIEW = can be legitimate (scripts, deployments, ASP.NET compilation) -> listed only
    $strongFiles = @(); $reviewFiles = @(); $indText = 'not scanned'
    if ($ScanIndicators) {
        $since2 = [datetime]$IndicatorSince
        $tempDir = "$env:WINDIR\Temp"
        $aspTemp = @("$env:WINDIR\Microsoft.NET\Framework64\v4.0.30319\Temporary ASP.NET Files",
                     "$env:WINDIR\Microsoft.NET\Framework\v4.0.30319\Temporary ASP.NET Files")
        $webRoot = "$env:SystemDrive\inetpub\wwwroot"
        $isNew = { -not $_.PSIsContainer -and ($_.CreationTime -ge $since2 -or $_.LastWriteTime -ge $since2) }

        $tempFiles = @(Get-ChildItem $tempDir -Recurse -Force | Where-Object $isNew)
        $strongFiles += $tempFiles | Where-Object { $_.Name -match '^o_.{6}\.txt$|^gp\.exe$|^svchost\.exe$|^nm-helper\.exe$|^install\.ps1$' }
        $reviewFiles += $tempFiles | Where-Object { $_.Name -match '^KB\d+\.tmp$|\.bat$' }
        # Huntress gives no path for nm-helper.exe; check common drop locations (not a full-drive scan)
        $strongFiles += Get-ChildItem "$env:ProgramData", "$env:SystemDrive\Users\Public" -Filter 'nm-helper.exe' -Recurse -Force | Where-Object $isNew
        $reviewFiles += Get-ChildItem $aspTemp -Recurse -Force -Filter *.vb | Where-Object $isNew
        $reviewFiles += Get-ChildItem $webRoot -Recurse -Force -Filter *.aspx | Where-Object $isNew

        $strongFiles = @($strongFiles | Sort-Object FullName -Unique)
        $reviewFiles = @($reviewFiles | Sort-Object FullName -Unique)
        $indText = "$($strongFiles.Count) strong indicator file(s), $($reviewFiles.Count) file(s) to review (since $IndicatorSince)"
    }

    # ---------- Compromise override ----------
    $compromise = @()
    if ($logHits.Count -gt 0)     { $compromise += 'suspicious IIS log lines found' }
    if ($strongFiles.Count -gt 0) { $compromise += 'indicator files found' }
    if ($compromise) {
        $code = 4
        $result = "POSSIBLE COMPROMISE: $($compromise -join ' + ') | Patch status: $patchResult"
    }

    # ---------- Output ----------
    Write-Output "Computer      : $env:COMPUTERNAME"
    Write-Output "Reason        : $reason"
    Write-Output "OS            : $($os.Caption) (build $build.$ubr)"
    Write-Output ".NET 4.x      : $net4 (Release $release) | .NET 3.5 installed: $has35"
    Write-Output "IIS           : $iisInstalled | ASP.NET 4.x: $aspNet45 | ASP.NET 3.5: $aspNet35 | IIS Express: $iisExpress"
    Write-Output "Reboot pending: $rebootPending"
    foreach ($r in $fixResults) {
        Write-Output ("Fix           : {0} {1} installed={2} | System.Web.dll={3} fixed={4}" -f $r.Component, $r.KB, $r.KBInstalled, $r.SystemWebDll, $r.FixedBuild)
    }
    Write-Output "IIS logs      : $logText"
    $logHits | Select-Object -First $MaxLogLines | ForEach-Object {
        $line = $_.Line; if ($line.Length -gt 300) { $line = $line.Substring(0,300) + '...' }
        Write-Output ("  {0}:{1} {2}" -f $_.Filename, $_.LineNumber, $line)
    }
    Write-Output "Indicators    : $indText"
    foreach ($f in $strongFiles) { Write-Output ("  STRONG : {0} (created {1}, modified {2}, {3} bytes)" -f $f.FullName, $f.CreationTime, $f.LastWriteTime, $f.Length) }
    foreach ($f in $reviewFiles) { Write-Output ("  REVIEW : {0} (created {1}, modified {2}, {3} bytes)" -f $f.FullName, $f.CreationTime, $f.LastWriteTime, $f.Length) }
    Write-Output ''
    Write-Host "RESULT: $result" -ForegroundColor Yellow
    $script:ExitCode = $code
}

$args5 = @($ScanIisLogs, $LogDays, $MaxLogLines, $ScanIndicators, $IndicatorSince)

# ===== Ensure 64-bit PowerShell (RMM agents sometimes launch 32-bit) =====
if ([Environment]::Is64BitOperatingSystem -and -not [Environment]::Is64BitProcess) {
    $tmp = Join-Path $env:TEMP ("NemesIIS_{0}.ps1" -f [guid]::NewGuid())
    $wrapper = "`$script:ExitCode = 3`r`n`$main = {$($main.ToString())}`r`n" +
               "& `$main `$$ScanIisLogs $LogDays $MaxLogLines `$$ScanIndicators '$IndicatorSince'`r`n" +
               "exit `$script:ExitCode"
    Set-Content -Path $tmp -Value $wrapper -Encoding UTF8
    & "$env:WINDIR\sysnative\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -NonInteractive -ExecutionPolicy Bypass -File $tmp
    $code = $LASTEXITCODE
    Remove-Item $tmp -Force -ErrorAction SilentlyContinue
    exit $code
}

$script:ExitCode = 3
& $main @args5
exit $script:ExitCode
