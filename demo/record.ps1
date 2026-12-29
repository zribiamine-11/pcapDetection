# Record the IDS/IPS demo video (Windows).
#   powershell -ExecutionPolicy Bypass -File demo\record.ps1            # full recording
#   powershell -ExecutionPolicy Bypass -File demo\record.ps1 -LayoutOnly # just place the windows
# Layout: dashboard (left), IPS page (top right), demo console with Kali's output (bottom right).
# ffmpeg records the screen while demo\run_demo.py plays the scenes, and stops after the last one.
param(
    [string]$Out = "demo\demo_raw.mp4",
    [string]$Ffmpeg = "D:\tools\ffmpeg\bin\ffmpeg.exe",
    [string]$Url = "http://192.168.138.20:8000",
    [switch]$LayoutOnly
)
$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
Set-Location $root
$edge = "${env:ProgramFiles(x86)}\Microsoft\Edge\Application\msedge.exe"

Add-Type @"
using System; using System.Runtime.InteropServices;
public class Win {
  [DllImport("user32.dll")] public static extern bool SetProcessDPIAware();
  [DllImport("user32.dll")] public static extern bool MoveWindow(IntPtr h, int x, int y, int w, int ht, bool r);
  [DllImport("user32.dll")] public static extern bool SetForegroundWindow(IntPtr h);
}
"@
[Win]::SetProcessDPIAware() | Out-Null          # work in physical pixels, like the recording
Add-Type -AssemblyName System.Windows.Forms
$area = [System.Windows.Forms.Screen]::PrimaryScreen.WorkingArea
$W = $area.Width; $H = $area.Height
$leftW = [int]($W * 0.64); $rightW = $W - $leftW; $topH = [int]($H * 0.42)

function Wait-Window($p) {
    for ($i = 0; $i -lt 60 -and $p.MainWindowHandle -eq 0; $i++) { Start-Sleep -Milliseconds 250; $p.Refresh() }
    if ($p.MainWindowHandle -eq 0) { throw "window of $($p.ProcessName) not found" }
}

function Open-App($name, $path, $zoom) {
    $dir = Join-Path $env:TEMP "idps-demo-$name"
    $p = Start-Process $edge -PassThru -ArgumentList "--user-data-dir=$dir", "--no-first-run",
        "--no-default-browser-check", "--disable-features=Translate,msEdgeTranslate", "--lang=en-US",
        "--force-device-scale-factor=$zoom", "--app=$Url$path"
    Wait-Window $p
    return $p
}

$dash = Open-App "dash" "/" 0.9
$ips = Open-App "ips" "/ips" 0.7
$demoArgs = if ($LayoutOnly) { "--start-delay 600" } else { "--start-delay 8 --hold 6" }
$py = Join-Path $root ".venv\Scripts\python.exe"
Start-Process conhost.exe -ArgumentList "cmd /c title Kali - attaques && chcp 65001 >nul && set PYTHONIOENCODING=utf-8 && `"$py`" demo\run_demo.py $demoArgs" | Out-Null
$console = $null                                 # conhost's window belongs to another process: find it by title
for ($i = 0; $i -lt 60 -and -not $console; $i++) {
    Start-Sleep -Milliseconds 250
    $console = Get-Process | Where-Object { $_.MainWindowTitle -like '*Kali - attaques*' } | Select-Object -First 1
}
if (-not $console) { throw "demo console window not found" }
Start-Sleep 3
[Win]::MoveWindow($dash.MainWindowHandle, 0, 0, $leftW, $H, $true) | Out-Null
[Win]::MoveWindow($ips.MainWindowHandle, $leftW, 0, $rightW, $topH, $true) | Out-Null
[Win]::MoveWindow($console.MainWindowHandle, $leftW, $topH, $rightW, $H - $topH, $true) | Out-Null
foreach ($p in $dash, $ips, $console) { [Win]::SetForegroundWindow($p.MainWindowHandle) | Out-Null; Start-Sleep -Milliseconds 300 }
"layout ready on ${W}x${H}: dashboard ${leftW}px wide, IPS + console ${rightW}px wide"
if ($LayoutOnly) { return }

# record until the demo console closes, then stop ffmpeg cleanly ('q')
$psi = New-Object System.Diagnostics.ProcessStartInfo $Ffmpeg
$psi.Arguments = "-hide_banner -loglevel error -y -f gdigrab -draw_mouse 0 -framerate 20 -i desktop -c:v libx264 -preset veryfast -crf 23 -pix_fmt yuv420p `"$Out`""
$psi.UseShellExecute = $false; $psi.RedirectStandardInput = $true; $psi.CreateNoWindow = $true
$rec = [System.Diagnostics.Process]::Start($psi)
"recording -> $Out"
$console.WaitForExit()
Start-Sleep 2
$rec.StandardInput.Write("q"); $rec.WaitForExit(20000) | Out-Null
foreach ($p in $dash, $ips) { if (-not $p.HasExited) { $p.CloseMainWindow() | Out-Null } }
"recording stopped"
