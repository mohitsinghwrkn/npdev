# Run as Administrator on student lab PCs
$ErrorActionPreference = "Stop"

$InstallDir = "C:\Program Files\HoWR"
$StateDir   = "C:\ProgramData\HoWR"
$ServiceName = "HoWRWatchdog"

New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null
New-Item -ItemType Directory -Force -Path $StateDir   | Out-Null

# Stop existing service if updating
if (Get-Service -Name $ServiceName -ErrorAction SilentlyContinue) {
    Stop-Service -Name $ServiceName -Force -ErrorAction SilentlyContinue
    sc.exe delete $ServiceName | Out-Null
    Start-Sleep -Seconds 1
}

Copy-Item ".\target\release\howr_cli.exe"  "$InstallDir\howr_cli.exe"  -Force
Copy-Item ".\target\release\howr_wdog.exe" "$InstallDir\howr_wdog.exe" -Force

# Register 24/7 SYSTEM Watchdog Service with automatic restart on failure
sc.exe create $ServiceName binPath= "`"$InstallDir\howr_wdog.exe`"" start= auto DisplayName= "HoWR Lab Watchdog" | Out-Null
sc.exe description $ServiceName "Maintains the HoWR student lab lock screen and recovers crashed sessions." | Out-Null
sc.exe failure $ServiceName reset= 60 actions= restart/1000/restart/1000/restart/1000 | Out-Null

Start-Service -Name $ServiceName
Write-Host "HoWR Client + 24/7 Watchdog installed and started successfully!" -ForegroundColor Green