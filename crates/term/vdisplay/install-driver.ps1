<#
Installs the virtual display driver on this PC. Run as administrator (the installer does, through one UAC prompt).

  1. Trusts the driver's signing certificate (Sumunjang's own, public part only) for drivers and code signing.
  2. Adds the driver package to the driver store.
  3. Creates the root-enumerated device the driver attaches to, unless it already exists.

Safe to run again: an upgrade replaces the driver package and keeps the device.
#>
param([string]$Dir = $PSScriptRoot, [string]$Result = '')
# The installer is a 32-bit program, so the PowerShell it starts is the 32-bit one, which cannot see pnputil or create a
# device on a 64-bit Windows. Run again in the 64-bit host.
if (-not [Environment]::Is64BitProcess -and [Environment]::Is64BitOperatingSystem) {
    & "$env:windir\sysnative\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -ExecutionPolicy Bypass -File $PSCommandPath -Dir $Dir -Result $Result
    exit $LASTEXITCODE
}
$ErrorActionPreference = 'Stop'
$log = Join-Path $env:TEMP 'sumunjang-vdisplay-install.log'
Start-Transcript $log -Force | Out-Null
try {
    $cer = Join-Path $Dir 'SumunjangRemoteDriver.cer'
    $inf = Join-Path $Dir 'RustDeskIddDriver.inf'
    foreach ($f in $cer, $inf) { if (-not (Test-Path $f)) { throw "Missing $f" } }

    foreach ($store in 'Root', 'TrustedPublisher') {
        Import-Certificate -FilePath $cer -CertStoreLocation "Cert:\LocalMachine\$store" | Out-Null
    }

    pnputil /add-driver $inf /install | Out-Host
    if ($LASTEXITCODE -ne 0 -and $LASTEXITCODE -ne 259) { throw "pnputil failed with $LASTEXITCODE" }

    $hwid = 'Root\RustDeskIddDriver'
    $exists = Get-PnpDevice -PresentOnly:$false -ErrorAction SilentlyContinue | Where-Object { $_.HardwareID -contains $hwid }
    if (-not $exists) {
        Add-Type -TypeDefinition @'
using System; using System.Runtime.InteropServices;
public static class SumunjangDevice {
  [StructLayout(LayoutKind.Sequential)] public struct SP_DEVINFO_DATA { public int cbSize; public Guid ClassGuid; public int DevInst; public IntPtr Reserved; }
  [DllImport("setupapi.dll", SetLastError=true, CharSet=CharSet.Unicode)] static extern IntPtr SetupDiCreateDeviceInfoList(ref Guid g, IntPtr h);
  [DllImport("setupapi.dll", SetLastError=true, CharSet=CharSet.Unicode)] static extern bool SetupDiCreateDeviceInfoW(IntPtr s, string name, ref Guid g, string desc, IntPtr h, int flags, ref SP_DEVINFO_DATA d);
  [DllImport("setupapi.dll", SetLastError=true, CharSet=CharSet.Unicode)] static extern bool SetupDiSetDeviceRegistryPropertyW(IntPtr s, ref SP_DEVINFO_DATA d, int prop, byte[] buf, int len);
  [DllImport("setupapi.dll", SetLastError=true)] static extern bool SetupDiCallClassInstaller(int fn, IntPtr s, ref SP_DEVINFO_DATA d);
  [DllImport("setupapi.dll")] static extern bool SetupDiDestroyDeviceInfoList(IntPtr s);
  [DllImport("newdev.dll", SetLastError=true, CharSet=CharSet.Unicode)] static extern bool UpdateDriverForPlugAndPlayDevicesW(IntPtr h, string hwid, string inf, int flags, out bool reboot);
  public static void Create(string inf, string hwid) {
    Guid cls = new Guid("4D36E968-E325-11CE-BFC1-08002BE10318");
    IntPtr set = SetupDiCreateDeviceInfoList(ref cls, IntPtr.Zero);
    try {
      var d = new SP_DEVINFO_DATA(); d.cbSize = Marshal.SizeOf(d);
      if (!SetupDiCreateDeviceInfoW(set, "Display", ref cls, null, IntPtr.Zero, 1, ref d)) throw new System.ComponentModel.Win32Exception(Marshal.GetLastWin32Error(), "create device");
      byte[] id = System.Text.Encoding.Unicode.GetBytes(hwid + "\0\0");
      if (!SetupDiSetDeviceRegistryPropertyW(set, ref d, 1, id, id.Length)) throw new System.ComponentModel.Win32Exception(Marshal.GetLastWin32Error(), "set hardware id");
      if (!SetupDiCallClassInstaller(0x19, set, ref d)) throw new System.ComponentModel.Win32Exception(Marshal.GetLastWin32Error(), "register device");
      bool reboot;
      if (!UpdateDriverForPlugAndPlayDevicesW(IntPtr.Zero, hwid, inf, 1, out reboot)) throw new System.ComponentModel.Win32Exception(Marshal.GetLastWin32Error(), "bind driver");
    } finally { SetupDiDestroyDeviceInfoList(set); }
  }
}
'@
        [SumunjangDevice]::Create($inf, $hwid)
    }
    'installed'
    if ($Result) { Set-Content $Result 'ok' }
}
catch {
    $_ | Out-String | Write-Host
    if ($Result) { Set-Content $Result 'fail' }
    Stop-Transcript | Out-Null
    exit 1
}
Stop-Transcript | Out-Null
exit 0
