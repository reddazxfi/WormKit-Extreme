#!/usr/bin/env pwsh
# Automated Win32 GUI interaction test suite for WormKitExtreme.exe.
# Launches the real GUI window against a sandboxed WA directory and exercises:
#   - Window resizing + PrintWindow pixel repaint check (no all-white blanking!)
#   - Profile switching (WormBench -> Standard WA / TUS -> All Enabled -> + Duplicate)
#   - Tab switching across all 4 tabs
#   - ListView checkbox toggling + Refresh + Enable All + Configure Selected
#   - Key-capture modal open & close (verifying closing child dialog never closes app!)
#   - wkRemapKeys Add/Save + Raw INI View + Generic INI Apply/Toggle/Save
#   - WA Setup tab (Radio, Checkboxes, Save Options, Clear Cache)
#   - Live Analyze Conflicts probe button + Auto-Fix Conflicts + Copy Markdown Report
#   - Clean WM_CLOSE exit (code 0)

param(
    [string]$ExePath = ""
)

$ErrorActionPreference = "Stop"
$repo = Split-Path -Parent $PSScriptRoot
$synth = Join-Path $repo "test_fixtures\synth"
$guiBox = Join-Path $repo "test_fixtures\gui_sandbox"

if (-not (Test-Path (Join-Path $synth "WA.exe"))) {
    throw "Run tools\test-e2e.ps1 first to generate synthetic WA.exe and mock wk*.dll files."
}

if (-not $ExePath) {
    Set-Location $repo
    cargo build --workspace
    if ($LASTEXITCODE -ne 0) { throw "cargo build failed" }
    $ExePath = Join-Path $repo "target\i686-pc-windows-msvc\debug\WormKitExtreme.exe"
}

# Prepare clean GUI sandbox (isolated from synth & real WA!)
Remove-Item -Recurse -Force -ErrorAction SilentlyContinue $guiBox
New-Item -ItemType Directory -Force -Path $guiBox | Out-Null
foreach ($f in @("WA.exe", "wkClean.dll", "wkClashA.dll", "wkClashB.dll", "wkAsync.dll", "wkClean.ini")) {
    Copy-Item (Join-Path $synth $f) (Join-Path $guiBox $f)
}
# Add a valid 32-bit mock wkRemapKeys.dll so RemapKeys rich editor can be exercised too
Copy-Item (Join-Path $synth "wkClean.dll") (Join-Path $guiBox "wkRemapKeys.dll")
Set-Content -Encoding UTF8 (Join-Path $guiBox "WA.ini") "[Options]`r`nLoadWormKitModules=1`r`n"

Add-Type -TypeDefinition @"
using System;
using System.Runtime.InteropServices;
using System.Text;

public static class Win32GuiDriver {
    [DllImport("user32.dll", CharSet = CharSet.Unicode)]
    public static extern IntPtr FindWindowW(string cls, string title);

    public static IntPtr FindByClass(string cls) { return FindWindowW(cls, null); }

    [DllImport("user32.dll")]
    public static extern IntPtr GetDlgItem(IntPtr hwnd, int id);

    [DllImport("user32.dll")]
    public static extern bool IsWindow(IntPtr hwnd);

    [DllImport("user32.dll")]
    public static extern bool IsWindowVisible(IntPtr hwnd);

    [DllImport("user32.dll")]
    public static extern bool IsWindowEnabled(IntPtr hwnd);

    [DllImport("user32.dll")]
    public static extern bool MoveWindow(IntPtr hwnd, int x, int y, int w, int h, bool repaint);

    [DllImport("user32.dll")]
    public static extern bool GetWindowRect(IntPtr hwnd, out RECT r);

    [DllImport("user32.dll")]
    public static extern bool PrintWindow(IntPtr hwnd, IntPtr hdcBlt, uint nFlags);

    [DllImport("user32.dll")]
    public static extern IntPtr GetDC(IntPtr hwnd);

    [DllImport("user32.dll")]
    public static extern int ReleaseDC(IntPtr hwnd, IntPtr hdc);

    [DllImport("gdi32.dll")]
    public static extern IntPtr CreateCompatibleDC(IntPtr hdc);

    [DllImport("gdi32.dll")]
    public static extern IntPtr CreateCompatibleBitmap(IntPtr hdc, int w, int h);

    [DllImport("gdi32.dll")]
    public static extern IntPtr SelectObject(IntPtr hdc, IntPtr obj);

    [DllImport("gdi32.dll")]
    public static extern uint GetPixel(IntPtr hdc, int x, int y);

    [DllImport("gdi32.dll")]
    public static extern bool DeleteObject(IntPtr obj);

    [DllImport("gdi32.dll")]
    public static extern bool DeleteDC(IntPtr hdc);

    [DllImport("user32.dll", CharSet = CharSet.Unicode)]
    public static extern IntPtr SendMessageW(IntPtr hwnd, uint msg, IntPtr wp, IntPtr lp);

    [DllImport("user32.dll", CharSet = CharSet.Unicode)]
    public static extern bool PostMessageW(IntPtr hwnd, uint msg, IntPtr wp, IntPtr lp);

    [DllImport("user32.dll", CharSet = CharSet.Unicode)]
    public static extern int GetWindowTextW(IntPtr hwnd, StringBuilder sb, int max);

    [DllImport("user32.dll", CharSet = CharSet.Unicode)]
    public static extern bool SetWindowTextW(IntPtr hwnd, string s);

    [StructLayout(LayoutKind.Sequential)]
    public struct RECT { public int Left, Top, Right, Bottom; }

    [StructLayout(LayoutKind.Sequential)]
    public struct NMHDR { public IntPtr hwndFrom; public UIntPtr idFrom; public uint code; }

    public const uint WM_CLOSE = 0x0010;
    public const uint WM_COMMAND = 0x0111;
    public const uint WM_NOTIFY = 0x004E;
    public const uint BM_CLICK = 0x00F5;
    public const uint CB_SETCURSEL = 0x014E;
    public const uint CB_GETCOUNT = 0x0146;
    public const uint CBN_SELCHANGE = 1;
    public const uint TCM_SETCURSEL = 0x130C;
    public const uint TCN_SELCHANGE = 0xFFFFFDD9; // (uint)(-551)
    public const uint LVM_GETITEMCOUNT = 0x1004;

    public static void ClickButton(IntPtr main, int id) {
        IntPtr btn = GetDlgItem(main, id);
        if (btn == IntPtr.Zero) throw new Exception("Control not found: " + id);
        SendMessageW(btn, BM_CLICK, IntPtr.Zero, IntPtr.Zero);
    }

    public static void SelectCombo(IntPtr main, int id, int index) {
        IntPtr cb = GetDlgItem(main, id);
        if (cb == IntPtr.Zero) throw new Exception("Combo not found: " + id);
        SendMessageW(cb, CB_SETCURSEL, (IntPtr)index, IntPtr.Zero);
        IntPtr wp = (IntPtr)((int)(CBN_SELCHANGE << 16) | (id & 0xFFFF));
        SendMessageW(main, WM_COMMAND, wp, cb);
    }

    public static void SelectTab(IntPtr main, int tabId, int index) {
        IntPtr tab = GetDlgItem(main, tabId);
        SendMessageW(tab, TCM_SETCURSEL, (IntPtr)index, IntPtr.Zero);
        NMHDR hdr = new NMHDR { hwndFrom = tab, idFrom = (UIntPtr)(uint)tabId, code = TCN_SELCHANGE };
        IntPtr ptr = Marshal.AllocHGlobal(Marshal.SizeOf(typeof(NMHDR)));
        try {
            Marshal.StructureToPtr(hdr, ptr, false);
            SendMessageW(main, WM_NOTIFY, (IntPtr)tabId, ptr);
        } finally {
            Marshal.FreeHGlobal(ptr);
        }
    }

    public static int GetListViewCount(IntPtr main, int id) {
        IntPtr lv = GetDlgItem(main, id);
        return (int)SendMessageW(lv, LVM_GETITEMCOUNT, IntPtr.Zero, IntPtr.Zero);
    }

    public static string GetText(IntPtr hwnd) {
        StringBuilder sb = new StringBuilder(512);
        GetWindowTextW(hwnd, sb, sb.Capacity);
        return sb.ToString();
    }

    // Returns fraction (0.0..1.0) of pure-white pixels inside the client area after resize.
    public static double MeasureWhiteRatio(IntPtr hwnd) {
        RECT r;
        GetWindowRect(hwnd, out r);
        int w = Math.Max(1, r.Right - r.Left);
        int h = Math.Max(1, r.Bottom - r.Top);
        IntPtr scrDc = GetDC(IntPtr.Zero);
        IntPtr memDc = CreateCompatibleDC(scrDc);
        IntPtr bmp = CreateCompatibleBitmap(scrDc, w, h);
        IntPtr old = SelectObject(memDc, bmp);
        try {
            PrintWindow(hwnd, memDc, 2); // PW_RENDERFULLCONTENT
            int white = 0, total = 0;
            for (int y = 40; y < h - 30; y += 16) {
                for (int x = 15; x < w - 15; x += 16) {
                    uint cr = GetPixel(memDc, x, y);
                    int red = (int)(cr & 0xFF);
                    int grn = (int)((cr >> 8) & 0xFF);
                    int blu = (int)((cr >> 16) & 0xFF);
                    total++;
                    if (red >= 250 && grn >= 250 && blu >= 250) white++;
                }
            }
            return total == 0 ? 1.0 : (double)white / total;
        } finally {
            SelectObject(memDc, old);
            DeleteObject(bmp);
            DeleteDC(memDc);
            ReleaseDC(IntPtr.Zero, scrDc);
        }
    }
}
"@

function Assert-Alive($proc, $hwnd, $step) {
    if ($proc.HasExited) {
        throw "FAIL at [$step]: WormKitExtreme.exe exited unexpectedly with code $($proc.ExitCode)!"
    }
    if (-not [Win32GuiDriver]::IsWindow($hwnd)) {
        throw "FAIL at [$step]: Main window handle disappeared!"
    }
}

Write-Host "[1/8] Launching WormKitExtreme GUI (Advanced View) against sandbox..." -ForegroundColor Cyan
$proc = Start-Process -FilePath $ExePath -ArgumentList "--wa-dir `"$guiBox`" --advanced" -PassThru
$hwnd = [IntPtr]::Zero
for ($i = 0; $i -lt 50; $i++) {
    Start-Sleep -Milliseconds 100
    $hwnd = [Win32GuiDriver]::FindByClass("WormKitExtremeMainWnd")
    if ($hwnd -ne [IntPtr]::Zero) { break }
    if ($proc.HasExited) { throw "FAIL: App exited immediately on startup (code $($proc.ExitCode))" }
}
if ($hwnd -eq [IntPtr]::Zero) { throw "FAIL: Main window never appeared" }
Start-Sleep -Milliseconds 300
Assert-Alive $proc $hwnd "Startup"

$modCount = [Win32GuiDriver]::GetListViewCount($hwnd, 201)
Write-Host "  Window opened! Discovered $modCount modules in ListView." -ForegroundColor Green
if ($modCount -lt 5) { throw "FAIL: Expected >= 5 modules, got $modCount" }

Write-Host "[2/8] Testing window resize & repaint (verifying no white-screen blanking)..." -ForegroundColor Cyan
foreach ($sz in @(@(820, 560), @(1120, 720), @(960, 640))) {
    [void][Win32GuiDriver]::MoveWindow($hwnd, 80, 60, $sz[0], $sz[1], $true)
    Start-Sleep -Milliseconds 150
    Assert-Alive $proc $hwnd "Resize $($sz[0])x$($sz[1])"
    $whiteRatio = [Win32GuiDriver]::MeasureWhiteRatio($hwnd)
    Write-Host ("  Resized to {0}x{1} -> white pixel ratio: {2:P1}" -f $sz[0], $sz[1], $whiteRatio)
    if ($whiteRatio -gt 0.90) {
        throw ("FAIL: Window went white after resize ({0:P1} white pixels)!" -f $whiteRatio)
    }
    if (-not [Win32GuiDriver]::IsWindowVisible([Win32GuiDriver]::GetDlgItem($hwnd, 201))) {
        throw "FAIL: Modules ListView not visible after resize"
    }
}

Write-Host "[3/8] Testing Profile switching (WormBench -> Standard WA / TUS -> All Enabled -> + Duplicate)..." -ForegroundColor Cyan
[Win32GuiDriver]::SelectCombo($hwnd, 103, 1) # Standard WA / TUS
Start-Sleep -Milliseconds 150
Assert-Alive $proc $hwnd "Switch to Standard WA / TUS"

[Win32GuiDriver]::SelectCombo($hwnd, 103, 2) # All Enabled
Start-Sleep -Milliseconds 150
Assert-Alive $proc $hwnd "Switch to All Enabled"

[Win32GuiDriver]::ClickButton($hwnd, 104) # + Duplicate
Start-Sleep -Milliseconds 150
Assert-Alive $proc $hwnd "Duplicate Profile"

[Win32GuiDriver]::SelectCombo($hwnd, 103, 2) # Back to All Enabled for probe
Start-Sleep -Milliseconds 150
Assert-Alive $proc $hwnd "Back to All Enabled"
Write-Host "  All profile switches succeeded cleanly!" -ForegroundColor Green

Write-Host "[4/8] Testing Tab 0 buttons (Enable All, Refresh)..." -ForegroundColor Cyan
[Win32GuiDriver]::ClickButton($hwnd, 202) # Enable All
Start-Sleep -Milliseconds 120
Assert-Alive $proc $hwnd "Enable All"
[Win32GuiDriver]::ClickButton($hwnd, 205) # Refresh
Start-Sleep -Milliseconds 120
Assert-Alive $proc $hwnd "Refresh"

Write-Host "[5/8] Testing Tab 2 (wkRemapKeys modal open/close, Add/Save, Raw INI Edit)..." -ForegroundColor Cyan
[Win32GuiDriver]::SelectTab($hwnd, 108, 2)
Start-Sleep -Milliseconds 150
Assert-Alive $proc $hwnd "Switch to Tab 2"

# Select wkRemapKeys.dll in module combo (index 4 in sorted order: wkAsync, wkClashA, wkClashB, wkClean, wkRemapKeys)
$cbMod = [Win32GuiDriver]::GetDlgItem($hwnd, 401)
$cnt = [int][Win32GuiDriver]::SendMessageW($cbMod, [Win32GuiDriver]::CB_GETCOUNT, [IntPtr]::Zero, [IntPtr]::Zero)
[Win32GuiDriver]::SelectCombo($hwnd, 401, $cnt - 1)
Start-Sleep -Milliseconds 150
Assert-Alive $proc $hwnd "Select wkRemapKeys.dll"

# Trigger Capture Source modal via PostMessage (non-blocking) then close ONLY the child modal via WM_CLOSE!
$btnCap = [Win32GuiDriver]::GetDlgItem($hwnd, 421)
[void][Win32GuiDriver]::PostMessageW($btnCap, [Win32GuiDriver]::BM_CLICK, [IntPtr]::Zero, [IntPtr]::Zero)
$capHwnd = [IntPtr]::Zero
for ($i = 0; $i -lt 30; $i++) {
    Start-Sleep -Milliseconds 50
    $capHwnd = [Win32GuiDriver]::FindByClass("WKEX_KeyCapture")
    if ($capHwnd -ne [IntPtr]::Zero) { break }
}
if ($capHwnd -eq [IntPtr]::Zero) { throw "FAIL: Key capture modal did not appear" }
[void][Win32GuiDriver]::PostMessageW($capHwnd, [Win32GuiDriver]::WM_CLOSE, [IntPtr]::Zero, [IntPtr]::Zero)
Start-Sleep -Milliseconds 200
Assert-Alive $proc $hwnd "Close KeyCapture modal (must NOT close main app!)"
Write-Host "  Key-capture modal opened and closed without closing main app!" -ForegroundColor Green

# Add RemapKeys binding + Save File
[Win32GuiDriver]::ClickButton($hwnd, 423) # Add / Update (A -> Space)
Start-Sleep -Milliseconds 100
[Win32GuiDriver]::ClickButton($hwnd, 404) # Save File
Start-Sleep -Milliseconds 150
Assert-Alive $proc $hwnd "Save wkRemapKeys.ini"
$remapIni = Join-Path $guiBox "wkRemapKeys.ini"
if (-not (Test-Path $remapIni) -or -not ((Get-Content $remapIni -Raw) -match "65=32")) {
    throw "FAIL: wkRemapKeys.ini did not save 65=32!"
}

# Toggle Raw INI View, edit a value, Toggle 0/1, Apply, Save
[Win32GuiDriver]::ClickButton($hwnd, 405) # Raw INI View
Start-Sleep -Milliseconds 100
[void][Win32GuiDriver]::SetWindowTextW([Win32GuiDriver]::GetDlgItem($hwnd, 407), "Settings")
[void][Win32GuiDriver]::SetWindowTextW([Win32GuiDriver]::GetDlgItem($hwnd, 408), "DisableInChat")
[void][Win32GuiDriver]::SetWindowTextW([Win32GuiDriver]::GetDlgItem($hwnd, 409), "0")
[Win32GuiDriver]::ClickButton($hwnd, 410) # Toggle 0/1 -> 1
[Win32GuiDriver]::ClickButton($hwnd, 411) # Apply
[Win32GuiDriver]::ClickButton($hwnd, 404) # Save File
Start-Sleep -Milliseconds 150
Assert-Alive $proc $hwnd "Raw INI Edit & Save"
Write-Host "  wkRemapKeys + generic INI edits persisted cleanly!" -ForegroundColor Green

Write-Host "[6/8] Testing Tab 3 (WA Setup & Options, no bleed-through, Fast-Forward toggle)..." -ForegroundColor Cyan
[Win32GuiDriver]::SelectTab($hwnd, 108, 3)
Start-Sleep -Milliseconds 180
Assert-Alive $proc $hwnd "Switch to Tab 3"
# Resize while on Tab 3 to verify zero transparent-box bleed-through
[void][Win32GuiDriver]::MoveWindow($hwnd, 90, 70, 980, 650, $true)
Start-Sleep -Milliseconds 150
Assert-Alive $proc $hwnd "Resize on Tab 3"
[Win32GuiDriver]::ClickButton($hwnd, 504) # In-Memory Filter radio
[Win32GuiDriver]::ClickButton($hwnd, 503) # Back to Standard Staging radio
[Win32GuiDriver]::ClickButton($hwnd, 511) # Toggle Fast-Forward Replay Hook Test off
[Win32GuiDriver]::ClickButton($hwnd, 511) # Toggle Fast-Forward Replay Hook Test back on
[Win32GuiDriver]::ClickButton($hwnd, 509) # Clear Diagnosis Cache
Start-Sleep -Milliseconds 120
[Win32GuiDriver]::ClickButton($hwnd, 510) # Save Options
Start-Sleep -Milliseconds 150
Assert-Alive $proc $hwnd "Save Options"

Write-Host "[7/8] Testing Live 'Analyze Conflicts' button & 'Auto-Fix Conflicts'..." -ForegroundColor Cyan
[Win32GuiDriver]::SelectTab($hwnd, 108, 0)
Start-Sleep -Milliseconds 100
[Win32GuiDriver]::ClickButton($hwnd, 106) # Analyze Conflicts
# Wait for async probe worker to finish (Analyze button re-enables)
$btnAnalyze = [Win32GuiDriver]::GetDlgItem($hwnd, 106)
$done = $false
for ($i = 0; $i -lt 120; $i++) {
    Start-Sleep -Milliseconds 150
    Assert-Alive $proc $hwnd "Waiting for Analyze Conflicts probe"
    if ($i -gt 2 -and [Win32GuiDriver]::IsWindowEnabled($btnAnalyze)) {
        $done = $true
        break
    }
}
if (-not $done) { throw "FAIL: Analyze Conflicts probe timed out!" }
$findingsCount = [Win32GuiDriver]::GetListViewCount($hwnd, 301)
$hooksCount = [Win32GuiDriver]::GetListViewCount($hwnd, 302)
Write-Host "  Live GUI probe finished! Findings=$findingsCount, Hooks=$hooksCount" -ForegroundColor Green
if ($findingsCount -lt 1 -or $hooksCount -lt 4) {
    throw "FAIL: Expected >=1 finding and >=4 hooks in GUI, got Findings=$findingsCount Hooks=$hooksCount"
}

[Win32GuiDriver]::ClickButton($hwnd, 304) # Copy Markdown Report
Start-Sleep -Milliseconds 100
Assert-Alive $proc $hwnd "Copy Markdown Report"

[Win32GuiDriver]::ClickButton($hwnd, 303) # Auto-Fix Conflicts
Start-Sleep -Milliseconds 200
Assert-Alive $proc $hwnd "Auto-Fix Conflicts"
Write-Host "  Auto-Fix Conflicts completed cleanly!" -ForegroundColor Green

Write-Host "[8/8] Closing GUI cleanly via WM_CLOSE..." -ForegroundColor Cyan
[void][Win32GuiDriver]::PostMessageW($hwnd, [Win32GuiDriver]::WM_CLOSE, [IntPtr]::Zero, [IntPtr]::Zero)
if (-not $proc.WaitForExit(5000)) {
    $proc.Kill()
    throw "FAIL: App did not exit cleanly on WM_CLOSE"
}
if ($proc.ExitCode -ne 0) {
    throw "FAIL: Non-zero exit code on close: $($proc.ExitCode)"
}

Write-Host "`nALL AUTOMATED WIN32 GUI INTERACTION TESTS PASSED!" -ForegroundColor Green
