# Run as Administrator to cleanly stop and remove HoWR Kiosk
$ServiceName = "HoWRWatchdog"

if (Get-Service -Name $ServiceName -ErrorAction SilentlyContinue) {
    Stop-Service -Name $ServiceName -Force -ErrorAction SilentlyContinue
    sc.exe delete $ServiceName | Out-Null
}

Stop-Process -Name "howr_cli" -Force -ErrorAction SilentlyContinue
Write-Host "HoWR Watchdog stopped and removed." -ForegroundColor Yellow