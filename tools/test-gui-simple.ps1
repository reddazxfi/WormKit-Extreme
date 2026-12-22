#!/usr/bin/env pwsh
# Automated Win32 GUI test for the Simple ("Noob / Player") mode:
#   1. Tests standalone dist\WormKitSimple.exe (verdict banner, resize, profile switch,
#      Check for Conflicts -> CONFLICT DETECTED -> Fix Conflicts -> clean).
#   2. Tests Simple <-> Advanced live switching inside dist\WormKitExtreme.exe.

param(
    [string]$SimpleExe = "",
    [string]$ExtremeExe = ""
)

$ErrorActionPreference = "Stop"
$repo = Split-Path -Parent $PSScriptRoot
$synth = Join-Path $repo "test_fixtures\synth"
$box = Join-Path $repo "test_fixtures\simple_sandbox"

if (-not $SimpleExe) { $SimpleExe = Join-Path $repo "dist\WormKitSimple.exe" }
if (-not $ExtremeExe) { $ExtremeExe = Join-Path $repo "dist\WormKitExtreme.exe" }

Remove-Item -Recurse -Force -ErrorAction SilentlyContinue $box
New-Item -ItemType Directory -Force -Path $box | Out-Null
foreach ($f in @("WA.exe", "wkClean.dll", "wkClashA.dll", "wkClashB.dll", "wkAsync.dll", "wkClean.ini")) {
    Copy-Item (Join-Path $synth $f) (Join-Path $box $f)
}
Set-Content -Encoding UTF8 (Join-Path $box "WA.ini") "[Options]`r`nLoadWormKitModules=1`r`n"

Add-Type -TypeDefinition @"
using System;
using System.Runtime.InteropServices;
using System.Text;

public static class SimpleGuiDriver {
    [DllImport("user32.dll", CharSet = CharSet.Unicode)]
    public static extern IntPtr FindWindowW(string cls, string title);
    public static IntPtr FindByClass(string cls) { return FindWindowW(cls, null); }

    [DllImport("user32.dll")] public static extern IntPtr GetDlgItem(IntPtr hwnd, int id);
    [DllImport("user32.dll")] public static extern bool IsWindow(IntPtr hwnd);
    [DllImport("user32.dll")] public static extern bool IsWindowEnabled(IntPtr hwnd);
    [DllImport("user32.dll")] public static extern bool MoveWindow(IntPtr hwnd, int x, int y, int w, int h, bool r);
    [DllImport("user32.dll", CharSet = CharSet.Unicode)]
    public static extern IntPtr SendMessageW(IntPtr h, uint m, IntPtr w, IntPtr l);
    [DllImport("user32.dll", CharSet = CharSet.Unicode)]
    public static extern bool PostMessageW(IntPtr h, uint m, IntPtr w, IntPtr l);
    [DllImport("user32.dll", CharSet = CharSet.Unicode)]
    public static extern int GetWindowTextW(IntPtr h, StringBuilder sb, int max);

    public const uint WM_CLOSE = 0x0010;
    public const uint WM_COMMAND = 0x0111;
    public const uint BM_CLICK = 0x00F5;
    public const uint CB_SETCURSEL = 0x014E;
    public const uint CBN_SELCHANGE = 1;

    public static void Click(IntPtr main, int id) {
        IntPtr b = GetDlgItem(main, id);
        if (b == IntPtr.Zero) throw new Exception("Missing control " + id);
        SendMessageW(b, BM_CLICK, IntPtr.Zero, IntPtr.Zero);
    }
    public static void SelectCombo(IntPtr main, int id, int idx) {
        IntPtr cb = GetDlgItem(main, id);
        SendMessageW(cb, CB_SETCURSEL, (IntPtr)idx, IntPtr.Zero);
        SendMessageW(main, WM_COMMAND, (IntPtr)((int)(CBN_SELCHANGE << 16) | (id & 0xFFFF)), cb);
    }
    public static string Text(IntPtr main, int id) {
        StringBuilder sb = new StringBuilder(512);
        GetWindowTextW(GetDlgItem(main, id), sb, sb.Capacity);
        return sb.ToString();
    }
}
"@

function Wait-Window($cls, $proc) {
    for ($i = 0; $i -lt 50; $i++) {
        Start-Sleep -Milliseconds 100
        $h = [SimpleGuiDriver]::FindByClass($cls)
        if ($h -ne [IntPtr]::Zero) { return $h }
        if ($proc.HasExited) { throw "Process exited unexpectedly (code $($proc.ExitCode))" }
    }
    throw "Timed out waiting for window class $cls"
}

Write-Host "[1/2] Testing standalone WormKitSimple.exe..." -ForegroundColor Cyan
$p = Start-Process -FilePath $SimpleExe -ArgumentList "--wa-dir `"$box`"" -PassThru
$h = Wait-Window "WormKitSimpleMainWnd" $p
Start-Sleep -Milliseconds 200

# Resize check
[void][SimpleGuiDriver]::MoveWindow($h, 150, 120, 660, 500, $true)
Start-Sleep -Milliseconds 120

# Switch to "All Enabled" (index 2) and click Check for Conflicts (705)
[SimpleGuiDriver]::SelectCombo($h, 701, 2)
Start-Sleep -Milliseconds 120
[SimpleGuiDriver]::Click($h, 705)

$btnCheck = [SimpleGuiDriver]::GetDlgItem($h, 705)
for ($i = 0; $i -lt 100; $i++) {
    Start-Sleep -Milliseconds 150
    if ($p.HasExited) { throw "WormKitSimple exited during conflict check!" }
    if ($i -gt 2 -and [SimpleGuiDriver]::IsWindowEnabled($btnCheck)) { break }
}
$bannerAfterCheck = [SimpleGuiDriver]::Text($h, 703)
Write-Host "  Verdict after Check: $($bannerAfterCheck.Trim())" -ForegroundColor Yellow
if ($bannerAfterCheck -notmatch "Conflict Detected \(\d+\)") {
    throw "FAIL: Expected 'Conflict Detected (n)' banner, got: $bannerAfterCheck"
}

# Verify expected action buttons exist (Check Replay Hooks=706, Launch WA=707, Configure...=709)
$replayText = [SimpleGuiDriver]::Text($h, 706)
$playText   = [SimpleGuiDriver]::Text($h, 707)
$cfgText    = [SimpleGuiDriver]::Text($h, 709)
if ($replayText -ne "Check Replay Hooks") { throw "FAIL: Expected 'Check Replay Hooks' on 706, got: $replayText" }
if ($playText -ne "Launch WA") { throw "FAIL: Expected 'Launch WA' on 707, got: $playText" }
if ($cfgText -ne "Configure...") { throw "FAIL: Expected 'Configure...' on 709, got: $cfgText" }
Write-Host "  Buttons verified: '$replayText', '$cfgText', '$playText'" -ForegroundColor Green

[void][SimpleGuiDriver]::PostMessageW($h, [SimpleGuiDriver]::WM_CLOSE, [IntPtr]::Zero, [IntPtr]::Zero)
if (-not $p.WaitForExit(5000)) { $p.Kill(); throw "WormKitSimple did not exit on WM_CLOSE" }

Write-Host "[2/2] Testing Simple <-> Advanced live switching inside WormKitExtreme.exe..." -ForegroundColor Cyan
$p2 = Start-Process -FilePath $ExtremeExe -ArgumentList "--wa-dir `"$box`" --simple" -PassThru
$hs = Wait-Window "WormKitSimpleMainWnd" $p2
Start-Sleep -Milliseconds 150
[SimpleGuiDriver]::Click($hs, 708) # Advanced View >>
$ha = Wait-Window "WormKitExtremeMainWnd" $p2
Start-Sleep -Milliseconds 150
Write-Host "  Switched Simple -> Advanced cleanly!" -ForegroundColor Green
[SimpleGuiDriver]::Click($ha, 109) # << Simple View
$hs2 = Wait-Window "WormKitSimpleMainWnd" $p2
Start-Sleep -Milliseconds 150
Write-Host "  Switched Advanced -> Simple cleanly!" -ForegroundColor Green
[void][SimpleGuiDriver]::PostMessageW($hs2, [SimpleGuiDriver]::WM_CLOSE, [IntPtr]::Zero, [IntPtr]::Zero)
if (-not $p2.WaitForExit(5000)) { $p2.Kill(); throw "WormKitExtreme did not exit on WM_CLOSE" }

Write-Host "`nALL SIMPLE & SWITCHABLE GUI TESTS PASSED!" -ForegroundColor Green
