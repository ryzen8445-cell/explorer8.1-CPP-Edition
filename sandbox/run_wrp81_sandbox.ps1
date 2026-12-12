#requires -Version 5.1
[CmdletBinding()]
param(
    # Payload directory (explorer.exe, wrp81.dll, settingsyncpolicy.dll, wrp81.log).
    # Defaults to .\payload if this script sits beside one, otherwise to this script's folder.
    [string]$TestDir,
    # Directory for sandbox_summary.txt, wrp81.log copy, desktop_capture.bmp and dumps.
    [string]$OutDir,
    # Where -GenerateWsb writes the .wsb file.
    [string]$WsbPath,
    # Optional read-only taskprobe_script folder to map to C:\wrp81_taskprobe.
    [string]$TaskProbeDir,
    # Host-side mode: write a .wsb whose host folders are absolute paths resolved from
    # this script's own directory, then exit. Relative .wsb paths are not supported by
    # Windows Sandbox, so the file must be generated where the bundle actually lives.
    [switch]$GenerateWsb,
    # With -GenerateWsb: start the generated .wsb immediately.
    [switch]$Launch,
    # Print resolved paths and exit without creating or writing anything.
    [switch]$ShowPaths
)

$ErrorActionPreference = 'Continue'

# Nothing below depends on the author's profile or a fixed drive. In-guest this
# resolves to C:\wrp81_test because that is where the script is mapped.
$scriptRoot = if ($PSScriptRoot) {
    $PSScriptRoot
} elseif ($PSCommandPath) {
    Split-Path -Parent $PSCommandPath
} else {
    (Get-Location).Path
}

if (-not $TestDir) {
    $payloadCandidate = Join-Path $scriptRoot 'payload'
    if (Test-Path -LiteralPath (Join-Path $payloadCandidate 'explorer.exe')) {
        $TestDir = $payloadCandidate
    } else {
        $TestDir = $scriptRoot
    }
}
if (-not $OutDir)  { $OutDir  = Join-Path $scriptRoot 'out' }
if (-not $WsbPath) { $WsbPath = Join-Path $scriptRoot 'wrp81_sandbox.generated.wsb' }

$TestDir = [System.IO.Path]::GetFullPath($TestDir)
$OutDir  = [System.IO.Path]::GetFullPath($OutDir)
$WsbPath = [System.IO.Path]::GetFullPath($WsbPath)

if ($ShowPaths) {
    Write-Output ('SCRIPT_ROOT=' + $scriptRoot)
    Write-Output ('TEST_DIR=' + $TestDir)
    Write-Output ('OUT_DIR=' + $OutDir)
    Write-Output ('WSB_PATH=' + $WsbPath)
    Write-Output ('GENERATE_WSB=' + [int]$GenerateWsb.IsPresent)
    exit 0
}

function ConvertTo-WsbXmlText([string]$Value) {
    return $Value.Replace('&', '&amp;').Replace('<', '&lt;').Replace('>', '&gt;').Replace('"', '&quot;')
}

if ($GenerateWsb) {
    $exePath = Join-Path $TestDir 'explorer.exe'
    if (-not (Test-Path -LiteralPath $TestDir)) {
        Write-Output ('MISSING_PATH=' + $TestDir)
        exit 3
    }
    if (-not (Test-Path -LiteralPath $exePath)) {
        Write-Output ('MISSING_EXE=' + $exePath)
        exit 4
    }
    if (-not (Test-Path -LiteralPath $OutDir)) {
        New-Item -ItemType Directory -Path $OutDir -Force | Out-Null
    }

    $mapped = New-Object System.Collections.Generic.List[string]
    $mapped.Add(@"
    <MappedFolder>
      <HostFolder>$(ConvertTo-WsbXmlText $TestDir)</HostFolder>
      <SandboxFolder>C:\wrp81_test</SandboxFolder>
      <ReadOnly>false</ReadOnly>
    </MappedFolder>
    <MappedFolder>
      <HostFolder>$(ConvertTo-WsbXmlText $OutDir)</HostFolder>
      <SandboxFolder>C:\wrp81_out</SandboxFolder>
      <ReadOnly>false</ReadOnly>
    </MappedFolder>
"@)
    if ($TaskProbeDir) {
        $TaskProbeDir = [System.IO.Path]::GetFullPath($TaskProbeDir)
        if (-not (Test-Path -LiteralPath $TaskProbeDir)) {
            Write-Output ('MISSING_TASKPROBE=' + $TaskProbeDir)
            exit 5
        }
        $mapped.Add(@"
    <MappedFolder>
      <HostFolder>$(ConvertTo-WsbXmlText $TaskProbeDir)</HostFolder>
      <SandboxFolder>C:\wrp81_taskprobe</SandboxFolder>
      <ReadOnly>true</ReadOnly>
    </MappedFolder>
"@)
    }

    $wsb = @"
<Configuration>
  <MappedFolders>
$($mapped -join "`r`n")
  </MappedFolders>
  <LogonCommand>
    <Command>powershell.exe -NoProfile -ExecutionPolicy Bypass -File C:\wrp81_test\run_wrp81_sandbox.ps1 -TestDir C:\wrp81_test -OutDir C:\wrp81_out</Command>
  </LogonCommand>
</Configuration>
"@

    [System.IO.File]::WriteAllText($WsbPath, $wsb, (New-Object System.Text.UTF8Encoding($false)))
    Write-Output ('WSB_WRITTEN=' + $WsbPath)
    Write-Output ('WSB_PAYLOAD=' + $TestDir)
    Write-Output ('WSB_OUTPUT=' + $OutDir)
    Write-Output ('WSB_TASKPROBE=' + $(if ($TaskProbeDir) { $TaskProbeDir } else { '(not mapped)' }))
    if ($Launch) {
        Start-Process -FilePath $WsbPath
        Write-Output 'WSB_LAUNCHED=1'
    } else {
        Write-Output 'NEXT: double-click the .wsb, or re-run with -GenerateWsb -Launch'
    }
    exit 0
}

if (-not (Test-Path -LiteralPath $OutDir)) {
    New-Item -ItemType Directory -Path $OutDir -Force -ErrorAction SilentlyContinue | Out-Null
}
if (-not (Test-Path -LiteralPath $OutDir)) {
    Write-Output ('MISSING_OUTDIR=' + $OutDir)
    Write-Output 'RUN_ABORTED=1'
    exit 3
}

$exe     = Join-Path $TestDir 'explorer.exe'
$log     = Join-Path $TestDir 'wrp81.log'
$summary = Join-Path $OutDir 'sandbox_summary.txt'
$capture = Join-Path $OutDir 'desktop_capture.bmp'

function Write-Line([string]$Text) {
    Add-Content -LiteralPath $summary -Value $Text -Encoding UTF8
    Write-Output $Text
}

Set-Content -LiteralPath $summary -Encoding UTF8 -Value @(
    'WRP81_SANDBOX_RUN_BEGIN',
    ('RUN_AT=' + (Get-Date).ToString('o')),
    ('USER=' + $env:USERNAME),
    ('COMPUTER=' + $env:COMPUTERNAME),
    ('OS_BUILD=' + [Environment]::OSVersion.Version.ToString()),
    ('OS_DISPLAY=' + ((Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' -ErrorAction SilentlyContinue).DisplayVersion)),
    ('OS_CURRENTBUILD=' + ((Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' -ErrorAction SilentlyContinue).CurrentBuild)),
    ('TEST_DIR=' + $TestDir),
    ('OUT_DIR=' + $OutDir),
    ('SCRIPT_ROOT=' + $scriptRoot)
)

if ($env:USERNAME -ne 'WDAGUtilityAccount') {
    Write-Line 'GUARD_FAIL_NOT_SANDBOX=1'
    Write-Line 'RUN_ABORTED=1'
    exit 2
}

if (-not (Test-Path -LiteralPath $TestDir)) {
    Write-Line ('MISSING_PATH=' + $TestDir)
    Write-Line 'RUN_ABORTED=1'
    exit 3
}
if (-not (Test-Path -LiteralPath $exe)) {
    Write-Line 'MISSING_EXE=1'
    Write-Line 'RUN_ABORTED=1'
    exit 4
}

$before = @(Get-Process -Name explorer -ErrorAction SilentlyContinue | ForEach-Object { $_.Id })
Write-Line ('SANDBOX_EXPLORER_BEFORE=' + ($before -join ','))

# --- Step A/B: read-only stock-shell baseline, taken while the stock shell is
# --- still alive and before the payload replaces it.
# Read-only: FindWindowW/FindWindowExW, GetWindowLongPtrW(GWL_STYLE),
# SendMessageTimeoutW(LVM_GETITEMCOUNT/LVM_GETITEMTEXTW/LVM_GETITEMRECT,
# SMTO_ABORTIFHUNG|SMTO_BLOCK, 100 ms), registry reads and directory listing.
# Item text/rect pointers must live in the list view's own process, so those two
# reads use VirtualAllocEx/WriteProcessMemory/ReadProcessMemory on a scratch
# buffer only. No window, style, item or registry state is ever written.
Add-Type -TypeDefinition @'
using System;
using System.Text;
using System.Collections.Generic;
using System.Runtime.InteropServices;

public static class Wrp81DeskProbe
{
    [DllImport("user32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern IntPtr FindWindowW(string cls, string win);

    [DllImport("user32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern IntPtr FindWindowExW(IntPtr parent, IntPtr after, string cls, string win);

    [DllImport("user32.dll", CharSet = CharSet.Unicode)]
    private static extern int GetClassName(IntPtr h, StringBuilder sb, int max);

    [DllImport("user32.dll", CharSet = CharSet.Unicode)]
    private static extern int GetWindowText(IntPtr h, StringBuilder sb, int max);

    [DllImport("user32.dll")]
    private static extern bool IsWindowVisible(IntPtr h);

    [DllImport("user32.dll")]
    private static extern uint GetWindowThreadProcessId(IntPtr h, out uint pid);

    [DllImport("user32.dll", EntryPoint = "GetWindowLongPtrW")]
    private static extern IntPtr GetWindowLongPtrW(IntPtr h, int idx);

    [DllImport("user32.dll", SetLastError = true)]
    private static extern IntPtr SendMessageTimeoutW(IntPtr h, uint msg, IntPtr wp, IntPtr lp,
        uint flags, uint timeout, out IntPtr result);

    [DllImport("kernel32.dll")]
    private static extern void SetLastError(uint code);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr OpenProcess(uint access, bool inherit, uint pid);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool CloseHandle(IntPtr h);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr VirtualAllocEx(IntPtr proc, IntPtr addr, UIntPtr size, uint type, uint prot);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool VirtualFreeEx(IntPtr proc, IntPtr addr, UIntPtr size, uint type);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool WriteProcessMemory(IntPtr proc, IntPtr addr, byte[] buf, UIntPtr size, out UIntPtr written);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool ReadProcessMemory(IntPtr proc, IntPtr addr, byte[] buf, UIntPtr size, out UIntPtr read);

    [StructLayout(LayoutKind.Sequential)]
    private struct LVITEMW
    {
        public uint mask;
        public int iItem;
        public int iSubItem;
        public uint state;
        public uint stateMask;
        public IntPtr pszText;
        public int cchTextMax;
        public int iImage;
        public IntPtr lParam;
        public int iIndent;
        public int iGroupId;
        public uint cColumns;
        public UIntPtr puColumns;
        public IntPtr piColFmt;
        public int iGroup;
    }

    private const uint LVM_GETITEMCOUNT = 0x1004;
    private const uint LVM_GETITEMRECT  = 0x100E;
    private const uint LVM_GETITEMTEXTW = 0x1073;
    private const uint HDM_GETITEMCOUNT = 0x1200;
    private const uint SMTO_BLOCK       = 0x0001;
    private const uint SMTO_ABORTIFHUNG = 0x0002;
    private const uint SMTO_FLAGS       = SMTO_BLOCK | SMTO_ABORTIFHUNG;
    private const uint LVIF_TEXT        = 0x0001;
    private const uint PROCESS_VM_ACCESS = 0x0008 | 0x0010 | 0x0020 | 0x0400;
    private const uint MEM_COMMIT       = 0x1000;
    private const uint MEM_RELEASE      = 0x8000;
    private const uint PAGE_READWRITE   = 0x04;

    private static string Cls(IntPtr h)
    {
        if (h == IntPtr.Zero) { return "none"; }
        StringBuilder sb = new StringBuilder(128);
        GetClassName(h, sb, sb.Capacity);
        return sb.ToString();
    }

    private static string Txt(IntPtr h)
    {
        if (h == IntPtr.Zero) { return "none"; }
        StringBuilder sb = new StringBuilder(256);
        GetWindowText(h, sb, sb.Capacity);
        string s = sb.ToString();
        if (s.Length == 0) { return "<empty>"; }
        return s.Replace(" ", "_");
    }

    private static string Hx(IntPtr h)
    {
        if (h == IntPtr.Zero) { return "0x0"; }
        return String.Format("0x{0:X}", h.ToInt64());
    }

    private static uint PidOf(IntPtr h)
    {
        if (h == IntPtr.Zero) { return 0; }
        uint pid;
        GetWindowThreadProcessId(h, out pid);
        return pid;
    }

    private static int VisOf(IntPtr h)
    {
        if (h == IntPtr.Zero) { return 0; }
        return IsWindowVisible(h) ? 1 : 0;
    }

    private static IntPtr FindDefView(out string host)
    {
        host = "none";
        IntPtr progman = FindWindowW("Progman", null);
        if (progman != IntPtr.Zero)
        {
            IntPtr d = FindWindowExW(progman, IntPtr.Zero, "SHELLDLL_DefView", null);
            if (d != IntPtr.Zero) { host = "progman"; return d; }
        }
        IntPtr w = IntPtr.Zero;
        while ((w = FindWindowExW(IntPtr.Zero, w, "WorkerW", null)) != IntPtr.Zero)
        {
            IntPtr d = FindWindowExW(w, IntPtr.Zero, "SHELLDLL_DefView", null);
            if (d != IntPtr.Zero) { host = "workerw"; return d; }
        }
        return IntPtr.Zero;
    }

    public static bool DesktopReady()
    {
        string host;
        IntPtr d = FindDefView(out host);
        if (d == IntPtr.Zero) { return false; }
        return FindWindowExW(d, IntPtr.Zero, "SysListView32", null) != IntPtr.Zero;
    }

    private static string ReadItemText(IntPtr lv, uint pid, int index, out string err)
    {
        err = "";
        IntPtr proc = OpenProcess(PROCESS_VM_ACCESS, false, pid);
        if (proc == IntPtr.Zero) { err = "OpenProcess:" + Marshal.GetLastWin32Error(); return null; }
        IntPtr itemMem = IntPtr.Zero;
        IntPtr textMem = IntPtr.Zero;
        try
        {
            itemMem = VirtualAllocEx(proc, IntPtr.Zero, new UIntPtr(0x100), MEM_COMMIT, PAGE_READWRITE);
            textMem = VirtualAllocEx(proc, IntPtr.Zero, new UIntPtr(0x400), MEM_COMMIT, PAGE_READWRITE);
            if (itemMem == IntPtr.Zero || textMem == IntPtr.Zero)
            {
                err = "VirtualAllocEx:" + Marshal.GetLastWin32Error();
                return null;
            }

            LVITEMW it = new LVITEMW();
            it.mask = LVIF_TEXT;
            it.iItem = index;
            it.iSubItem = 0;
            it.pszText = textMem;
            it.cchTextMax = 260;

            int size = Marshal.SizeOf(typeof(LVITEMW));
            byte[] buf = new byte[size];
            IntPtr local = Marshal.AllocHGlobal(size);
            try
            {
                Marshal.StructureToPtr(it, local, false);
                Marshal.Copy(local, buf, 0, size);
            }
            finally
            {
                Marshal.FreeHGlobal(local);
            }

            UIntPtr written;
            if (!WriteProcessMemory(proc, itemMem, buf, new UIntPtr((uint)size), out written))
            {
                err = "WriteProcessMemory:" + Marshal.GetLastWin32Error();
                return null;
            }

            SetLastError(0);
            IntPtr res;
            IntPtr ok = SendMessageTimeoutW(lv, LVM_GETITEMTEXTW, new IntPtr(index), itemMem, SMTO_FLAGS, 100, out res);
            if (ok == IntPtr.Zero)
            {
                err = "SendMessageTimeout:" + Marshal.GetLastWin32Error();
                return null;
            }

            byte[] text = new byte[520];
            UIntPtr read;
            if (!ReadProcessMemory(proc, textMem, text, new UIntPtr((uint)text.Length), out read))
            {
                err = "ReadProcessMemory:" + Marshal.GetLastWin32Error();
                return null;
            }

            string s = Encoding.Unicode.GetString(text);
            int z = s.IndexOf('\0');
            if (z >= 0) { s = s.Substring(0, z); }
            if (s.Length == 0) { s = "<empty>"; }
            return s.Replace("\r", " ").Replace("\n", " ");
        }
        finally
        {
            if (textMem != IntPtr.Zero) { VirtualFreeEx(proc, textMem, UIntPtr.Zero, MEM_RELEASE); }
            if (itemMem != IntPtr.Zero) { VirtualFreeEx(proc, itemMem, UIntPtr.Zero, MEM_RELEASE); }
            CloseHandle(proc);
        }
    }

    private static string ReadItemRect(IntPtr lv, uint pid, int index, out string err)
    {
        err = "";
        IntPtr proc = OpenProcess(PROCESS_VM_ACCESS, false, pid);
        if (proc == IntPtr.Zero) { err = "OpenProcess:" + Marshal.GetLastWin32Error(); return null; }
        IntPtr mem = IntPtr.Zero;
        try
        {
            mem = VirtualAllocEx(proc, IntPtr.Zero, new UIntPtr(0x40), MEM_COMMIT, PAGE_READWRITE);
            if (mem == IntPtr.Zero) { err = "VirtualAllocEx:" + Marshal.GetLastWin32Error(); return null; }

            byte[] zeros = new byte[16];
            UIntPtr written;
            if (!WriteProcessMemory(proc, mem, zeros, new UIntPtr((uint)zeros.Length), out written))
            {
                err = "WriteProcessMemory:" + Marshal.GetLastWin32Error();
                return null;
            }

            SetLastError(0);
            IntPtr res;
            IntPtr ok = SendMessageTimeoutW(lv, LVM_GETITEMRECT, new IntPtr(index), mem, SMTO_FLAGS, 100, out res);
            if (ok == IntPtr.Zero)
            {
                err = "SendMessageTimeout:" + Marshal.GetLastWin32Error();
                return null;
            }

            byte[] raw = new byte[16];
            UIntPtr read;
            if (!ReadProcessMemory(proc, mem, raw, new UIntPtr((uint)raw.Length), out read))
            {
                err = "ReadProcessMemory:" + Marshal.GetLastWin32Error();
                return null;
            }

            return String.Format("({0},{1})-({2},{3})",
                BitConverter.ToInt32(raw, 0), BitConverter.ToInt32(raw, 4),
                BitConverter.ToInt32(raw, 8), BitConverter.ToInt32(raw, 12));
        }
        finally
        {
            if (mem != IntPtr.Zero) { VirtualFreeEx(proc, mem, UIntPtr.Zero, MEM_RELEASE); }
            CloseHandle(proc);
        }
    }

    public static string[] DescribeDesktop(string tag)
    {
        List<string> lines = new List<string>();
        string host;
        IntPtr progman = FindWindowW("Progman", null);
        IntPtr defview = FindDefView(out host);
        IntPtr lv = IntPtr.Zero;
        if (defview != IntPtr.Zero)
        {
            lv = FindWindowExW(defview, IntPtr.Zero, "SysListView32", null);
        }

        lines.Add(String.Format(
            "tag={0} progman={1} progman_pid={2} progman_visible={3} defview={4} defview_host={5} defview_pid={6} defview_visible={7} listview={8} listview_pid={9} listview_visible={10}",
            tag, Hx(progman), PidOf(progman), VisOf(progman), Hx(defview), host,
            PidOf(defview), VisOf(defview), Hx(lv), PidOf(lv), VisOf(lv)));

        if (lv == IntPtr.Zero)
        {
            lines.Add(String.Format("tag={0} present=0 style=none items=n/a", tag));
            return lines.ToArray();
        }

        long style = GetWindowLongPtrW(lv, -16).ToInt64();
        string viewType = "ICON";
        long tv = style & 0x3L;
        if (tv == 0x1L) { viewType = "REPORT"; }
        else if (tv == 0x2L) { viewType = "SMALLICON"; }
        else if (tv == 0x3L) { viewType = "LIST"; }

        lines.Add(String.Format(
            "tag={0} present=1 hwnd={1} class={2} title={3} style=0x{4:X8} ws_visible={5} view_type={6} lvs_ownerdata_0x1000={7} lvs_nocolhdr_0x4000={8} lvs_singlesel_0x4={9} lvs_autoarrange_0x100={10} lvs_alignleft_0x800={11} lvs_nosortheader_0x8000={12}",
            tag, Hx(lv), Cls(lv), Txt(lv), style, (style & 0x10000000L) != 0 ? 1 : 0, viewType,
            (style & 0x1000L) != 0 ? 1 : 0, (style & 0x4000L) != 0 ? 1 : 0,
            (style & 0x4L) != 0 ? 1 : 0, (style & 0x100L) != 0 ? 1 : 0,
            (style & 0x800L) != 0 ? 1 : 0, (style & 0x8000L) != 0 ? 1 : 0));

        uint pid = PidOf(lv);
        SetLastError(0);
        IntPtr res;
        IntPtr sendOk = SendMessageTimeoutW(lv, LVM_GETITEMCOUNT, IntPtr.Zero, IntPtr.Zero, SMTO_FLAGS, 100, out res);
        int count = (int)res.ToInt64();
        int err = Marshal.GetLastWin32Error();
        lines.Add(String.Format("tag={0} itemcount_ok={1} items={2} win32err={3}",
            tag, sendOk == IntPtr.Zero ? 0 : 1, count, err));

        if (sendOk != IntPtr.Zero && count > 0)
        {
            string terr;
            string text = ReadItemText(lv, pid, 0, out terr);
            if (text == null)
            {
                lines.Add(String.Format("tag={0} item0_text=unavailable item0_err={1}", tag, terr));
            }
            else
            {
                lines.Add(String.Format("tag={0} item0_text_ok=1 item0_text={1}", tag, text));
            }
        }
        else
        {
            IntPtr header = FindWindowExW(lv, IntPtr.Zero, "SysHeader32", null);
            long hcount = -1;
            if (header != IntPtr.Zero)
            {
                SetLastError(0);
                IntPtr hres;
                SendMessageTimeoutW(header, HDM_GETITEMCOUNT, IntPtr.Zero, IntPtr.Zero, SMTO_FLAGS, 100, out hres);
                hcount = hres.ToInt64();
            }
            string rerr;
            string rect = ReadItemRect(lv, pid, 0, out rerr);
            lines.Add(String.Format(
                "tag={0} empty_view=1 header={1} header_items={2} itemrect={3} itemrect_err={4}",
                tag, Hx(header), hcount, rect == null ? "unavailable" : rect,
                rerr.Length == 0 ? "none" : rerr));
        }

        return lines.ToArray();
    }
}
'@

function Write-DesktopSnapshot([string]$Tag) {
    try {
        foreach ($line in [Wrp81DeskProbe]::DescribeDesktop($Tag)) {
            Write-Line ('DESKTOP ' + $line)
        }
    } catch {
        Write-Line ('DESKTOP_ERROR tag=' + $Tag + ' ' + $_.Exception.Message)
    }
}

$readyMs = -1
for ($i = 0; $i -lt 60; $i++) {
    try {
        if ([Wrp81DeskProbe]::DesktopReady()) { $readyMs = $i * 250; break }
    } catch {
        Write-Line ('STOCK_READY_ERROR=' + $_.Exception.Message)
        break
    }
    Start-Sleep -Milliseconds 250
}
Write-Line ('STOCK_DESKTOP_READY_MS=' + $readyMs)
Write-DesktopSnapshot 'stock'

foreach ($dir in @((Join-Path $env:USERPROFILE 'Desktop'), 'C:\Users\Public\Desktop', 'C:\Users\Default\Desktop')) {
    $exists = Test-Path -LiteralPath $dir
    $files = @()
    $folders = @()
    if ($exists) {
        $files = @(Get-ChildItem -LiteralPath $dir -File -Force -ErrorAction SilentlyContinue)
        $folders = @(Get-ChildItem -LiteralPath $dir -Directory -Force -ErrorAction SilentlyContinue)
    }
    Write-Line ('DESKTOPDIR path=' + $dir + ' exists=' + [int]$exists + ' files=' + $files.Count + ' dirs=' + $folders.Count)
    $entries = @(@($files) + @($folders) | Select-Object -First 12)
    foreach ($en in $entries) {
        $kind = 'file'
        $size = $en.Length
        if ($en.PSIsContainer) { $kind = 'dir'; $size = 0 }
        Write-Line ('DESKTOPENTRY dir=' + $dir + ' name=' + $en.Name + ' kind=' + $kind + ' bytes=' + $size)
    }
}

$advPath = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced'
foreach ($name in @('HideIcons', 'HideFileExt', 'ShowSuperHidden', 'ShowSyncProviderNotifications', 'HideDesktopIcons', 'ClassicShell')) {
    $v = (Get-ItemProperty -LiteralPath $advPath -Name $name -ErrorAction SilentlyContinue).$name
    if ($null -eq $v) { $v = '<absent>' }
    Write-Line ('REG ' + $advPath + '\' + $name + '=' + $v)
}
foreach ($polKey in @(
        'HKCU:\Software\Microsoft\Windows\CurrentVersion\Policies\Explorer',
        'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer',
        'HKCU:\Software\Microsoft\Windows\CurrentVersion\Policies\ActiveDesktop',
        'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\ActiveDesktop')) {
    $v = (Get-ItemProperty -LiteralPath $polKey -Name 'NoDesktop' -ErrorAction SilentlyContinue).NoDesktop
    if ($null -eq $v) { $v = '<absent>' }
    Write-Line ('POLICY ' + $polKey + '\NoDesktop=' + $v)
}
foreach ($usf in @(
        'HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders',
        'HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\Shell Folders')) {
    $v = (Get-ItemProperty -LiteralPath $usf -Name 'Desktop' -ErrorAction SilentlyContinue).Desktop
    if ($null -eq $v) { $v = '<absent>' }
    Write-Line ('RESOLVED ' + $usf + '\Desktop=' + $v)
    if ($v -is [string] -and $v -ne '<absent>') {
        Write-Line ('RESOLVED ' + $usf + '\Desktop_expanded=' + [Environment]::ExpandEnvironmentVariables($v))
    }
}
$common = (Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders' -Name 'Common Desktop' -ErrorAction SilentlyContinue).'Common Desktop'
if ($null -eq $common) { $common = '<absent>' }
Write-Line ('RESOLVED HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders\Common Desktop=' + $common)

for ($i = 0; $i -lt 5; $i++) {
    Stop-Process -Name explorer -Force -ErrorAction SilentlyContinue
    Start-Sleep -Milliseconds 100
}
$after = @(Get-Process -Name explorer -ErrorAction SilentlyContinue | ForEach-Object { $_.Id })
Write-Line ('SANDBOX_EXPLORER_AFTER=' + ($after -join ','))

# --- Crash/hang dump machinery (zero external deps, guest-only) --------------
# 1) WER LocalDumps: once the payload dies with an unhandled 0xC0000005 the
#    process is already gone, so a live MiniDumpWriteDump is impossible; WER
#    writes the full dump for us. Guest HKLM only - never the host registry.
try {
    $werKey = 'HKLM:\SOFTWARE\Microsoft\Windows\Windows Error Reporting\LocalDumps\explorer.exe'
    New-Item -Path $werKey -Force | Out-Null
    Set-ItemProperty -LiteralPath $werKey -Name 'DumpFolder' -Value $OutDir -Type ExpandString
    Set-ItemProperty -LiteralPath $werKey -Name 'DumpType' -Value 2 -Type DWord
    Set-ItemProperty -LiteralPath $werKey -Name 'DumpCount' -Value 20 -Type DWord
    Write-Line ('WER_LOCALDUMPS=enabled type=full(2) folder=' + $OutDir + ' count=20')
} catch {
    Write-Line ('WER_LOCALDUMPS_ERROR=' + $_.Exception.Message)
}

# 2) MiniDumpWriteDump via System32\dbghelp.dll for the *live* hang case, plus
#    IsHungAppWindow on Shell_TrayWnd as a second hang detector.
try {
    Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
public static class Wrp81MiniDump {
    [DllImport("kernel32.dll", SetLastError = true)]
    public static extern IntPtr OpenProcess(uint dwDesiredAccess, bool bInheritHandle, int dwProcessId);
    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static extern bool CloseHandle(IntPtr hObject);
    [DllImport("dbghelp.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static extern bool MiniDumpWriteDump(IntPtr hProcess, int ProcessId, IntPtr hFile,
        int DumpType, IntPtr ExceptionParam, IntPtr UserStreamParam, IntPtr CallbackParam);
    [DllImport("user32.dll", CharSet = CharSet.Unicode)]
    public static extern IntPtr FindWindowW(string lpClassName, string lpWindowName);
    [DllImport("user32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static extern bool IsHungAppWindow(IntPtr hWnd);
    public static bool WriteFull(int pid, string path, int dumpType) {
        // PROCESS_QUERY_INFORMATION | PROCESS_VM_READ | PROCESS_DUP_HANDLE |
        // PROCESS_SUSPEND_RESUME | PROCESS_QUERY_LIMITED_INFORMATION
        IntPtr hp = OpenProcess(0x0400 | 0x0010 | 0x0040 | 0x0800 | 0x1000, false, pid);
        if (hp == IntPtr.Zero) return false;
        bool ok;
        using (var fs = new System.IO.FileStream(path, System.IO.FileMode.Create,
            System.IO.FileAccess.ReadWrite)) {
            ok = MiniDumpWriteDump(hp, pid, fs.SafeFileHandle.DangerousGetHandle(),
                dumpType, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero);
        }
        CloseHandle(hp);
        return ok;
    }
}
'@
    Write-Line 'MINIDUMP_PINVOKED=ok class=Wrp81MiniDump'
} catch {
    Write-Line ('MINIDUMP_PINVOKE_ERROR=' + $_.Exception.Message)
}

try {
    $proc = Start-Process -FilePath $exe -WorkingDirectory $testDir -PassThru -ErrorAction Stop
} catch {
    Write-Line ('LAUNCH_ERROR=' + $_.Exception.Message)
    Write-Line 'RUN_ABORTED=1'
    exit 5
}
Write-Line ('LAUNCH_PID=' + $proc.Id)
try {
    $targetProcess = Get-CimInstance -ClassName Win32_Process -Filter ("ProcessId = " + $proc.Id) -ErrorAction Stop
    Write-Line ('TARGET_COMMANDLINE=' + $targetProcess.CommandLine)
    Write-Line ('TARGET_PARENT_PID=' + $targetProcess.ParentProcessId)
} catch {
    Write-Line ('TARGET_PROCESS_QUERY_ERROR=' + $_.Exception.Message)
}
for ($i = 0; $i -lt 10; $i++) {
    $others = @(Get-Process -Name explorer -ErrorAction SilentlyContinue | Where-Object { $_.Id -ne $proc.Id })
    foreach ($o in $others) {
        Stop-Process -Id $o.Id -Force -ErrorAction SilentlyContinue
    }
    if ($others.Count -eq 0) { break }
    Start-Sleep -Milliseconds 100
}
$othersAfter = @(Get-Process -Name explorer -ErrorAction SilentlyContinue | Where-Object { $_.Id -ne $proc.Id })
Write-Line ('OTHER_EXPLORER_PIDS=' + ($othersAfter -join ','))
try {
    $np = Start-Process -FilePath "$env:WINDIR\System32\notepad.exe" -PassThru -ErrorAction Stop
    Write-Line ('NOTEPAD_PID=' + $np.Id)
} catch {
    Write-Line ('NOTEPAD_LAUNCH_ERROR=' + $_.Exception.Message)
}
# --- Delayed hang/crash monitor --------------------------------------------
# The payload has been observed to freeze the UI and then die later with a
# 0xC0000005. Watch both: Responding/IsHungAppWindow => full MiniDumpWriteDump
# while the process is still alive; process exit => record the exit code (WER
# LocalDumps, enabled above, writes the crash dump). wrp81.log tails are copied
# at the hang moment and at monitor end so we see what happened just before.
function Copy-Wrp81LogTail([string]$destName, [int]$lines = 500) {
    try {
        if (Test-Path -LiteralPath $log) {
            $tail = @(Get-Content -LiteralPath $log -Tail $lines)
            $dest = Join-Path $outDir $destName
            Set-Content -LiteralPath $dest -Value $tail -Encoding UTF8
            Write-Line ('LOG_TAIL file=' + $destName + ' lines=' + $tail.Count + ' bytes=' + (Get-Item -LiteralPath $dest).Length)
        } else {
            Write-Line ('LOG_TAIL_MISSING=' + $destName)
        }
    } catch {
        Write-Line ('LOG_TAIL_ERROR=' + $destName + ' ' + $_.Exception.Message)
    }
}

# MiniDumpWithFullMemory | HandleData | ModuleHeaders | ProcessThreadData |
# ThreadInfo | FullMemoryInfo
$dumpTypeFull = 0x2 -bor 0x4 -bor 0x8 -bor 0x100 -bor 0x800 -bor 0x1000
$hangDumped = $false
$hangCount = 0
$monitorSeconds = 180
$monitorDeadline = (Get-Date).AddSeconds($monitorSeconds)
Write-Line ('MONITOR_BEGIN seconds=' + $monitorSeconds)
while ((Get-Date) -lt $monitorDeadline) {
    Start-Sleep -Seconds 2
    if ($proc.HasExited) {
        Write-Line ('TARGET_EXITED=1 EXIT_CODE=0x{0:X8}' -f ($proc.ExitCode -band 0xFFFFFFFF))
        break
    }
    $hung = $false
    $why = ''
    try { if (-not $proc.Responding) { $hung = $true; $why = 'Responding' } } catch { }
    if (-not $hung) {
        try {
            $tray = [Wrp81MiniDump]::FindWindowW('Shell_TrayWnd', $null)
            if ($tray -ne [IntPtr]::Zero -and [Wrp81MiniDump]::IsHungAppWindow($tray)) {
                $hung = $true
                $why = 'IsHungAppWindow(Shell_TrayWnd)'
            }
        } catch { }
    }
    if ($hung) {
        $hangCount++
        Write-Line ('TARGET_HUNG check=' + $hangCount + ' detector=' + $why + ' at=' + (Get-Date).ToString('o'))
        if ($hangCount -ge 2 -and -not $hangDumped) {
            Copy-Wrp81LogTail 'wrp81_tail_at_hang.txt' 500
            $dumpPath = Join-Path $outDir ('hang_' + (Get-Date).ToString('yyyyMMdd_HHmmss') + '.dmp')
            $ok = $false
            $err = ''
            try { $ok = [Wrp81MiniDump]::WriteFull($proc.Id, $dumpPath, $dumpTypeFull) } catch { $err = $_.Exception.Message }
            if ($ok) {
                Write-Line ('HANG_DUMP bytes=' + (Get-Item -LiteralPath $dumpPath).Length + ' path=' + $dumpPath)
            } else {
                Write-Line ('HANG_DUMP_FAILED err=' + $err + ' win32=' + [Runtime.InteropServices.Marshal]::GetLastWin32Error())
            }
            $hangDumped = $true
        }
    } else {
        if ($hangCount -gt 0) { Write-Line ('TARGET_RESPONDING_RECOVERED prev_checks=' + $hangCount) }
        $hangCount = 0
    }
}
if (-not $proc.HasExited) { Write-Line 'TARGET_EXITED=0' }
Copy-Wrp81LogTail 'wrp81_tail_at_monitor_end.txt' 500

# Give WER LocalDumps time to land the crash dump after an unhandled exception.
$werDeadline = (Get-Date).AddSeconds(30)
$dumps = @()
while ((Get-Date) -lt $werDeadline) {
    $dumps = @(Get-ChildItem -LiteralPath $outDir -File -ErrorAction SilentlyContinue |
        Where-Object { $_.Extension -eq '.dmp' -or $_.Extension -eq '.hdmp' })
    if ($dumps.Count -gt 0) { break }
    Start-Sleep -Seconds 2
}
if ($dumps.Count -gt 0) {
    foreach ($d in $dumps) { Write-Line ('DUMP_PRESENT name=' + $d.Name + ' bytes=' + $d.Length) }
} else {
    Write-Line 'DUMP_PRESENT=0'
}

try {
    $explorers = @(Get-CimInstance -ClassName Win32_Process -Filter "Name = 'explorer.exe'" -ErrorAction Stop)
    foreach ($ep in $explorers) {
        Write-Line ('EXPLORER_PROCESS pid=' + $ep.ProcessId + ' parent=' + $ep.ParentProcessId + ' cmd=' + $ep.CommandLine)
    }
} catch {
    Write-Line ('EXPLORER_PROCESS_QUERY_ERROR=' + $_.Exception.Message)
}

try {
    $events = @(Get-WinEvent -FilterHashtable @{ LogName = 'Application'; StartTime = (Get-Date).AddMinutes(-5) } -ErrorAction Stop |
        Where-Object { $_.Message -match 'explorer' -or $_.ProviderName -match 'Application Error|Windows Error Reporting|Application Hang' } |
        Select-Object -First 20)
    foreach ($ev in $events) {
        $msg = ($ev.Message -replace '\s+', ' ')
        if ($msg.Length -gt 700) { $msg = $msg.Substring(0, 700) }
        Write-Line ('EVENTLOG time=' + $ev.TimeCreated.ToString('o') + ' provider=' + $ev.ProviderName + ' id=' + $ev.Id + ' level=' + $ev.LevelDisplayName + ' msg=' + $msg)
        try {
            $xml = ($ev.ToXml() -replace '\s+', ' ')
            if ($xml.Length -gt 4000) { $xml = $xml.Substring(0, 4000) }
            Write-Line ('EVENTLOG_XML time=' + $ev.TimeCreated.ToString('o') + ' provider=' + $ev.ProviderName + ' id=' + $ev.Id + ' xml=' + $xml)
        } catch {
            Write-Line ('EVENTLOG_XML_ERROR id=' + $ev.Id + ' ' + $_.Exception.Message)
        }
    }
    Write-Line ('EVENTLOG_COUNT=' + $events.Count)
} catch {
    Write-Line ('EVENTLOG_ERROR=' + $_.Exception.Message)
}

try {
    $werRoots = @(
        (Join-Path $env:LOCALAPPDATA 'Microsoft\Windows\WER\ReportQueue'),
        (Join-Path $env:LOCALAPPDATA 'Microsoft\Windows\WER\ReportArchive'),
        'C:\ProgramData\Microsoft\Windows\WER\ReportQueue',
        'C:\ProgramData\Microsoft\Windows\WER\ReportArchive',
        'C:\ProgramData\Microsoft\Windows\WER\Temp'
    )
    $werCount = 0
    foreach ($werRoot in $werRoots) {
        if (-not (Test-Path -LiteralPath $werRoot)) { continue }
        $werFiles = @(Get-ChildItem -LiteralPath $werRoot -Recurse -File -ErrorAction SilentlyContinue)
        foreach ($wf in $werFiles) {
            $werText = Get-Content -LiteralPath $wf.FullName -Raw -ErrorAction SilentlyContinue
            if ($werText -notmatch 'explorer|twinui|80270233') { continue }
            $flat = ($werText -replace '\s+', ' ')
            if ($flat.Length -gt 4000) { $flat = $flat.Substring(0, 4000) }
            Write-Line ('WER_FILE path=' + $wf.FullName + ' bytes=' + $wf.Length + ' content=' + $flat)
            $infoLines = @($werText -split "`r?`n" | Where-Object { $_ -match 'ExceptionInformation|Exception Code|Exception Offset' })
            foreach ($infoLine in $infoLines) {
                $one = ($infoLine -replace '\s+', ' ')
                if ($one.Length -gt 1200) { $one = $one.Substring(0, 1200) }
                Write-Line ('WER_FILE_LINE path=' + $wf.FullName + ' line=' + $one)
            }
            $werCount++
        }
    }
    Write-Line ('WER_FILE_COUNT=' + $werCount)
} catch {
    Write-Line ('WER_FILE_ERROR=' + $_.Exception.Message)
}

Add-Type -TypeDefinition @"
using System;
using System.Text;
using System.Collections.Generic;
using System.Runtime.InteropServices;

public static class Wrp81WinEnum
{
    private delegate bool EnumProc(IntPtr hWnd, IntPtr lParam);

    [DllImport("user32.dll", CharSet = CharSet.Unicode)]
    private static extern bool EnumWindows(EnumProc cb, IntPtr lParam);

    [DllImport("user32.dll", CharSet = CharSet.Unicode)]
    private static extern bool EnumChildWindows(IntPtr parent, EnumProc cb, IntPtr lParam);

    [DllImport("user32.dll", CharSet = CharSet.Unicode)]
    private static extern int GetClassName(IntPtr hWnd, StringBuilder text, int maxCount);

    [DllImport("user32.dll", CharSet = CharSet.Unicode)]
    private static extern int GetWindowText(IntPtr hWnd, StringBuilder text, int maxCount);

    [DllImport("user32.dll")]
    private static extern bool IsWindowVisible(IntPtr hWnd);

    [DllImport("user32.dll")]
    private static extern bool GetWindowRect(IntPtr hWnd, out RECT rect);

    [DllImport("user32.dll")]
    private static extern uint GetWindowThreadProcessId(IntPtr hWnd, out uint processId);

    [DllImport("user32.dll")]
    public static extern int GetSystemMetrics(int index);

    [StructLayout(LayoutKind.Sequential)]
    private struct RECT { public int L; public int T; public int R; public int B; }

    private static string ClassOf(IntPtr h)
    {
        var sb = new StringBuilder(256);
        GetClassName(h, sb, sb.Capacity);
        return sb.ToString();
    }

    private static string TextOf(IntPtr h)
    {
        var sb = new StringBuilder(512);
        GetWindowText(h, sb, sb.Capacity);
        return sb.ToString();
    }

    public static string[] Capture(uint targetPid)
    {
        var lines = new List<string>();
        var tops = new List<IntPtr>();
        EnumWindows((h, l) => { tops.Add(h); return true; }, IntPtr.Zero);

        int top = 0, child = 0, visibleTop = 0, visibleChild = 0, targetWindows = 0;
        bool tray = false, trayTarget = false, progman = false, worker = false;

        foreach (var h in tops)
        {
            string cls = ClassOf(h);
            string title = TextOf(h);
            bool vis = IsWindowVisible(h);
            RECT r;
            bool ok = GetWindowRect(h, out r);
            uint pid;
            GetWindowThreadProcessId(h, out pid);
            top++;
            if (vis) visibleTop++;
            if (pid == targetPid) targetWindows++;
            if (cls == "Shell_TrayWnd") { tray = true; if (pid == targetPid) trayTarget = true; }
            if (cls == "Progman") progman = true;
            if (cls == "WorkerW") worker = true;
            lines.Add(String.Format(
                "WINDOW level=0 parent=0x0 hwnd=0x{0:X} pid={1} class={2} title={3} visible={4} rect=({5},{6})-({7},{8}) rect_ok={9}",
                h.ToInt64(), pid, cls, title, vis ? 1 : 0, r.L, r.T, r.R, r.B, ok ? 1 : 0));
        }

        foreach (var h in tops)
        {
            var kids = new List<IntPtr>();
            EnumChildWindows(h, (c, l) => { kids.Add(c); return true; }, IntPtr.Zero);
            foreach (var c in kids)
            {
                string cls = ClassOf(c);
                string title = TextOf(c);
                bool vis = IsWindowVisible(c);
                RECT r;
                bool ok = GetWindowRect(c, out r);
                uint pid;
                GetWindowThreadProcessId(c, out pid);
                child++;
                if (vis) visibleChild++;
                if (pid == targetPid) targetWindows++;
                if (cls == "Shell_TrayWnd") { tray = true; if (pid == targetPid) trayTarget = true; }
                lines.Add(String.Format(
                    "WINDOW level=1 parent=0x{0:X} hwnd=0x{1:X} pid={2} class={3} title={4} visible={5} rect=({6},{7})-({8},{9}) rect_ok={10}",
                    h.ToInt64(), c.ToInt64(), pid, cls, title, vis ? 1 : 0, r.L, r.T, r.R, r.B, ok ? 1 : 0));
            }
        }

        lines.Add(String.Format("ENUM_COUNTS top={0} child={1} visible_top={2} visible_child={3} target_windows={4}", top, child, visibleTop, visibleChild, targetWindows));
        lines.Add("CLASS Progman=" + (progman ? "FOUND" : "ABSENT"));
        lines.Add("CLASS Shell_TrayWnd=" + (tray ? "FOUND" : "ABSENT"));
        lines.Add("TRAY_OWNED_BY_TARGET=" + (trayTarget ? "1" : "0"));
        lines.Add("CLASS WorkerW=" + (worker ? "FOUND" : "ABSENT"));
        return lines.ToArray();
    }
}
"@

try {
    foreach ($line in [Wrp81WinEnum]::Capture([uint32]$proc.Id)) {
        Write-Line ('WIN_ENUM ' + $line)
    }
} catch {
    Write-Line ('WIN_ENUM_ERROR=' + $_.Exception.Message)
}

# Step B on the payload desktop: same read-only view, repeated so a late
# population would still be observed.
for ($s = 1; $s -le 5; $s++) {
    Write-DesktopSnapshot ('payload#' + $s)
    if ($s -lt 5) { Start-Sleep -Milliseconds 500 }
}

$probeExe = 'C:\wrp81_taskprobe\probe_taskband.exe'
if (Test-Path -LiteralPath $probeExe) {
    Write-Line 'TASKPROBE_BEGIN=1'
    try {
        & $probeExe 2>&1 | ForEach-Object { Write-Line ('TASKPROBE ' + $_) }
        Write-Line ('TASKPROBE_EXIT=' + $LASTEXITCODE)
    } catch {
        Write-Line ('TASKPROBE_ERROR=' + $_.Exception.Message)
    }
} else {
    Write-Line 'TASKPROBE_MISSING=1'
}

try {
    Add-Type -AssemblyName System.Drawing
    $w = [Wrp81WinEnum]::GetSystemMetrics(0)
    $h = [Wrp81WinEnum]::GetSystemMetrics(1)
    $bmp = New-Object System.Drawing.Bitmap($w, $h)
    $gfx = [System.Drawing.Graphics]::FromImage($bmp)
    $gfx.CopyFromScreen(0, 0, 0, 0, $bmp.Size)
    $bmp.Save($capture, [System.Drawing.Imaging.ImageFormat]::Bmp)
    $gfx.Dispose()
    $bmp.Dispose()
    Write-Line ('CAPTURE_RESOLUTION=' + $w + 'x' + $h)
    Write-Line ('CAPTURE_FILE=' + $capture)
    Write-Line ('CAPTURE_BYTES=' + (Get-Item -LiteralPath $capture).Length)
    Write-Line 'CAPTURE_ERROR=0'
} catch {
    Write-Line ('CAPTURE_ERROR=1 ' + $_.Exception.Message)
}

$copiedLog = Join-Path $outDir 'wrp81.log'
try {
    if (Test-Path -LiteralPath $log) {
        Copy-Item -LiteralPath $log -Destination $copiedLog -Force
        Write-Line ('LOG_COPY_BYTES=' + (Get-Item -LiteralPath $copiedLog).Length)
    } else {
        Write-Line 'LOG_COPY_MISSING=1'
    }
} catch {
    Write-Line ('LOG_COPY_ERROR=' + $_.Exception.Message)
}

if (-not $proc.HasExited) {
    Stop-Process -Id $proc.Id -Force -ErrorAction SilentlyContinue
    Start-Sleep -Milliseconds 300
    Write-Line 'TARGET_STOPPED=1'
} else {
    Write-Line 'TARGET_STOPPED=0_ALREADY_EXITED'
}

Write-Line 'RUN_COMPLETE=1'
Start-Sleep -Seconds 2
try {
    & "$env:WINDIR\System32\shutdown.exe" /s /t 5 /c "wrp81 sandbox capture complete" | Out-Null
    Write-Line ('SHUTDOWN_EXIT=' + $LASTEXITCODE)
    Write-Line 'SHUTDOWN_REQUESTED=1'
} catch {
    Write-Line ('SHUTDOWN_ERROR=' + $_.Exception.Message)
}
