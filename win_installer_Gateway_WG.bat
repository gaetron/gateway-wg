@echo off
title GATEWAY//WG - installazione
set "GW_SELF=%~f0"

net session >nul 2>&1
if errorlevel 1 goto elevate

powershell -NoProfile -ExecutionPolicy Bypass -Command "$t=[IO.File]::ReadAllText($env:GW_SELF); Invoke-Expression $t.Substring($t.LastIndexOf('#PS_START'))"
if errorlevel 1 goto failed

echo.
echo Premi un tasto per chiudere. L'installer si cancellera' da solo.
pause >nul
(goto) 2>nul & del /f /q "%~f0"

:elevate
powershell -NoProfile -Command "Start-Process -FilePath $env:GW_SELF -Verb RunAs"
if errorlevel 1 goto noadmin
exit /b

:noadmin
echo Servono i permessi di amministratore.
pause
exit /b 1

:failed
echo.
echo Installazione NON riuscita. L'installer resta qui, puoi riprovare.
pause
exit /b 1

#PS_START
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
[Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12

$RepoZip    = 'https://github.com/gaetron/gateway-wg/archive/refs/heads/main.zip'
$MinPython  = [version]'3.8'
$NewPython  = '3.13.17'
$InstallDir = Join-Path $env:ProgramFiles 'Gateway WG'

# Cerca un Python installato per tutti gli utenti, abbastanza nuovo e con tkinter
function Find-Python {
    $found = @()
    foreach ($root in 'HKLM:\SOFTWARE\Python\PythonCore', 'HKLM:\SOFTWARE\WOW6432Node\Python\PythonCore') {
        if (-not (Test-Path $root)) { continue }
        foreach ($key in Get-ChildItem $root) {
            if ($key.PSChildName -notmatch '^(\d+\.\d+)(-32|-arm64)?$') { continue }
            $ver = [version]$Matches[1]
            if ($ver -lt $MinPython) { continue }
            $ip = Get-ItemProperty (Join-Path $key.PSPath 'InstallPath') -ErrorAction SilentlyContinue
            if (-not $ip) { continue }
            $dir = $ip.'(default)'
            if (-not $dir) { continue }
            $exe  = Join-Path $dir 'python.exe'
            $exew = Join-Path $dir 'pythonw.exe'
            if (-not ((Test-Path $exe) -and (Test-Path $exew))) { continue }
            $ok = $false
            try {
                $p = Start-Process $exe -ArgumentList '-c "import tkinter"' -Wait -PassThru -WindowStyle Hidden
                $ok = ($p.ExitCode -eq 0)
            } catch {}
            if ($ok) { $found += [pscustomobject]@{ Version = $ver; Pythonw = $exew } }
        }
    }
    $found | Sort-Object Version -Descending | Select-Object -First 1
}

$tmp = Join-Path $env:TEMP ('gatewaywg_' + [guid]::NewGuid().ToString('N'))
try {
    New-Item -ItemType Directory -Path $tmp | Out-Null

    Write-Host '[1/4] Controllo Python...'
    $py = Find-Python
    if (-not $py) {
        $arch = 'amd64'
        if ($env:PROCESSOR_ARCHITECTURE -eq 'ARM64') { $arch = 'arm64' }
        if (-not [Environment]::Is64BitOperatingSystem) { throw 'Serve Windows a 64 bit.' }
        $url = "https://www.python.org/ftp/python/$NewPython/python-$NewPython-$arch.exe"
        $setup = Join-Path $tmp 'python-setup.exe'
        Write-Host "      Scarico Python $NewPython..."
        Invoke-WebRequest -Uri $url -OutFile $setup -UseBasicParsing
        $sig = Get-AuthenticodeSignature $setup
        if ($sig.Status -ne 'Valid' -or $sig.SignerCertificate.Subject -notmatch 'Python Software Foundation') {
            throw 'Firma digitale di Python non valida.'
        }
        Write-Host '      Installo Python (qualche minuto)...'
        $p = Start-Process $setup -ArgumentList '/quiet InstallAllUsers=1 PrependPath=1 Include_tcltk=1 Include_launcher=1' -Wait -PassThru
        if ($p.ExitCode -ne 0 -and $p.ExitCode -ne 3010) { throw "Installazione di Python fallita (codice $($p.ExitCode))." }
        $py = Find-Python
        if (-not $py) { throw 'Python con tkinter non trovato dopo l''installazione.' }
    }
    Write-Host "      OK: Python $($py.Version)"

    Write-Host '[2/4] Scarico il programma da GitHub...'
    $zip = Join-Path $tmp 'repo.zip'
    Invoke-WebRequest -Uri $RepoZip -OutFile $zip -UseBasicParsing
    Expand-Archive -Path $zip -DestinationPath (Join-Path $tmp 'repo')
    $src = (Get-ChildItem (Join-Path $tmp 'repo') -Directory | Select-Object -First 1).FullName
    foreach ($f in 'gateway_wg.pyw', 'gateway_wg.ico') {
        if (-not (Test-Path (Join-Path $src $f))) { throw "Nella repo manca $f." }
    }
    New-Item -ItemType Directory -Path $InstallDir -Force | Out-Null
    Copy-Item -Path (Join-Path $src '*') -Destination $InstallDir -Recurse -Force
    Write-Host "      OK: $InstallDir"

    Write-Host '[3/4] Controllo WireGuard...'
    $wg = Join-Path $env:ProgramFiles 'WireGuard\wireguard.exe'
    if (-not (Test-Path $wg)) {
        if (Get-Command winget -ErrorAction SilentlyContinue) {
            winget install -e --id WireGuard.WireGuard --silent --accept-package-agreements --accept-source-agreements
        }
    }
    if (Test-Path $wg) { Write-Host '      OK' }
    else { Write-Warning 'WireGuard non installato: scaricalo da https://www.wireguard.com/install/' }

    Write-Host '[4/4] Creo il collegamento sul desktop...'
    $desktop = [Environment]::GetFolderPath('CommonDesktopDirectory')
    $lnk = (New-Object -ComObject WScript.Shell).CreateShortcut((Join-Path $desktop 'Gateway WG.lnk'))
    $lnk.TargetPath       = $py.Pythonw
    $lnk.Arguments        = '"' + (Join-Path $InstallDir 'gateway_wg.pyw') + '"'
    $lnk.WorkingDirectory = $InstallDir
    $lnk.IconLocation     = (Join-Path $InstallDir 'gateway_wg.ico') + ',0'
    $lnk.Description      = 'GATEWAY//WG'
    $lnk.Save()

    Write-Host ''
    Write-Host 'Installazione completata.' -ForegroundColor Green
}
catch {
    Write-Host ''
    Write-Host ('ERRORE: ' + $_.Exception.Message) -ForegroundColor Red
    exit 1
}
finally {
    Remove-Item $tmp -Recurse -Force -ErrorAction SilentlyContinue
}
exit 0
