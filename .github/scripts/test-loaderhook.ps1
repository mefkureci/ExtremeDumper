# Starts .NET Framework programs with LoaderHook and checks which assemblies it saved.
param([Parameter(Mandatory)][string]$DllPath)
$ErrorActionPreference = 'Stop'

$script:failed = 0
function Check([string]$Name, [scriptblock]$Test) {
  try {
    $detail = & $Test
    Write-Host "OK   $Name $detail"
  }
  catch {
    $script:failed++
    Write-Host "FAIL $Name : $($_.Exception.GetBaseException().Message)"
  }
}

$bits = if ([IntPtr]::Size -eq 8) { 'Framework64' } else { 'Framework' }
$platform = if ([IntPtr]::Size -eq 8) { 'x64' } else { 'x86' }
$csc = "$env:windir\Microsoft.NET\$bits\v4.0.30319\csc.exe"
# A short directory, the tests control the path length themselves
$work = "C:\lh-$([Guid]::NewGuid().ToString('N').Substring(0, 8))"
New-Item -ItemType Directory $work | Out-Null
Copy-Item $DllPath "$work\LoaderHook.dll"
Write-Host "clr.dll: $((Get-Item "$env:windir\Microsoft.NET\$bits\v4.0.30319\clr.dll").VersionInfo.FileVersion) $platform"

'public class HookedType { public static int Value() { return 5; } }' | Set-Content "$work\hooked.cs"
& $csc /nologo /target:library /out:"$work\Hooked.dll" "$work\hooked.cs"
@'
using System;
using System.IO;
using System.Reflection;
using System.Threading;
public static class Program {
  // arguments: threads, loads per thread, name of the file that tells the test we are done
  static void Main(string[] args) {
    int threads = int.Parse(args[0]), loads = int.Parse(args[1]);
    string dir = AppDomain.CurrentDomain.BaseDirectory;
    Thread.Sleep(1500); // LoaderHook installs the hook in the background
    byte[] original = File.ReadAllBytes(Path.Combine(dir, "Hooked.dll"));
    using (ManualResetEvent start = new ManualResetEvent(false)) {
      Thread[] workers = new Thread[threads];
      for (int t = 0; t < threads; t++) {
        int id = t;
        workers[t] = new Thread(delegate() {
          byte[][] images = new byte[loads][];
          for (int i = 0; i < loads; i++) {
            // Bytes after the image make every one different
            images[i] = new byte[original.Length + 4];
            original.CopyTo(images[i], 0);
            BitConverter.GetBytes(id * 1000 + i).CopyTo(images[i], original.Length);
          }
          start.WaitOne();
          foreach (byte[] image in images) Assembly.Load(image);
        });
        workers[t].Start();
      }
      start.Set();
      foreach (Thread worker in workers) worker.Join();
    }
    File.WriteAllText(Path.Combine(dir, args[2]), "done");
    if (args.Length > 3) Thread.Sleep(int.Parse(args[3]));
  }
}
'@ | Set-Content "$work\program.cs"
& $csc /nologo /platform:$platform /out:"$work\Hook.exe" "$work\program.cs"

Add-Type -Namespace EdTest -Name Native -MemberDefinition @"
[DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)] public static extern IntPtr LoadLibrary(string path);
[DllImport("kernel32.dll")] public static extern bool GetProcessHandleCount(IntPtr process, out uint count);
[DllImport("kernel32.dll")] public static extern IntPtr GetCurrentProcess();
[DllImport(@"$work\LoaderHook.dll", CharSet = CharSet.Unicode)] public static extern int LoaderHookCreateProcess(string application, System.Text.StringBuilder commandLine);
"@
$env:EXTREMEDUMPER_MAGIC = 'C41F3A60' # LoaderHook must not hook this process
if ([EdTest.Native]::LoadLibrary("$work\LoaderHook.dll") -eq [IntPtr]::Zero) { throw 'LoaderHook.dll was not loaded' }
Remove-Item Env:EXTREMEDUMPER_MAGIC
$originalTemp = $env:TEMP, $env:TMP

function Start-Hooked([string]$Exe, [string]$Temp, [string]$Arguments) {
  New-Item -ItemType Directory $Temp -Force | Out-Null
  $env:TEMP = $env:TMP = $Temp
  try {
    $command = New-Object Text.StringBuilder "`"$work\$Exe`" $Arguments", 1024
    $hr = [EdTest.Native]::LoaderHookCreateProcess("$work\$Exe", $command)
    if ($hr -ne 0) { throw "LoaderHookCreateProcess returned $hr" }
  }
  finally { $env:TEMP, $env:TMP = $originalTemp }
}
# Returns the saved files after the program is done, tells when the program died instead
function Get-Saved([string]$Exe, [string]$Temp, [string]$Done) {
  for ($i = 0; $i -lt 60 -and -not (Test-Path "$work\$Done"); $i++) {
    if ($i -gt 8 -and -not (Get-Process ([IO.Path]::GetFileNameWithoutExtension($Exe)) -ErrorAction SilentlyContinue) -and -not (Test-Path "$work\$Done")) { throw 'the program crashed' }
    Start-Sleep -Milliseconds 500
  }
  if (-not (Test-Path "$work\$Done")) { throw 'the program did not finish' }
  Start-Sleep -Milliseconds 500
  Get-ChildItem $Temp -Recurse -File
}
function Get-Expected([int]$Threads, [int]$Loads) {
  $original = [IO.File]::ReadAllBytes("$work\Hooked.dll")
  $sha = [Security.Cryptography.SHA256]::Create()
  for ($t = 0; $t -lt $Threads; $t++) { for ($i = 0; $i -lt $Loads; $i++) {
    [BitConverter]::ToString($sha.ComputeHash([byte[]]($original + [BitConverter]::GetBytes($t * 1000 + $i)))).Replace('-', '')
  } }
}
function Assert-Saved($Files, [int]$Threads, [int]$Loads) {
  $expected = @(Get-Expected $Threads $Loads | Sort-Object)
  $actual = @($Files | ForEach-Object { (Get-FileHash $_.FullName).Hash } | Sort-Object)
  $missing = @($expected | Where-Object { $actual -notcontains $_ }).Count
  if ($missing -or $actual.Count -ne $expected.Count) { throw "$($actual.Count) files, $missing of $($expected.Count) assemblies are missing" }
}

try {
  Check 'loader hook: saves an assembly loaded from memory' {
    Start-Hooked 'Hook.exe' "$work\t1" '1 1 done1.txt'
    $files = @(Get-Saved 'Hook.exe' "$work\t1" 'done1.txt')
    Assert-Saved $files 1 1
    $files[0].FullName
  }

  Check 'loader hook: path of more than 130 characters' {
    $temp = "$work\t2\".PadRight(150, 'p')
    Start-Hooked 'Hook.exe' $temp '1 2 done2.txt'
    $files = @(Get-Saved 'Hook.exe' $temp 'done2.txt')
    Assert-Saved $files 1 2
    "$($files[0].FullName.Length) characters"
  }

  Check 'loader hook: program name that does not fit into the path' {
    $exe = ('a' * 64) + '.exe' # samples are often named after their SHA-256
    Copy-Item "$work\Hook.exe" "$work\$exe"
    $temp = "$work\t3\".PadRight(180, 'p')
    Start-Hooked $exe $temp '1 2 done3.txt'
    $files = @(Get-Saved $exe $temp 'done3.txt')
    Assert-Saved $files 1 2
    "$($files[0].FullName.Length) characters"
  }

  Check 'loader hook: parallel loads' {
    Start-Hooked 'Hook.exe' "$work\t4" '8 25 done4.txt'
    Assert-Saved @(Get-Saved 'Hook.exe' "$work\t4" 'done4.txt') 8 25
    '200 assemblies'
  }

  Check 'loader hook: existing dumps are kept' {
    New-Item -ItemType Directory "$work\t5\Hook.exe_Dumps" | Out-Null
    'old' | Set-Content "$work\t5\Hook.exe_Dumps\0.dll"
    Start-Hooked 'Hook.exe' "$work\t5" '1 1 done5.txt'
    $files = @(Get-Saved 'Hook.exe' "$work\t5" 'done5.txt')
    if ((Get-Content "$work\t5\Hook.exe_Dumps\0.dll") -ne 'old') { throw 'the old file was overwritten' }
    Assert-Saved @($files | Where-Object { $_.Name -ne '0.dll' }) 1 1
  }

  Check 'isolation: the program does not inherit handles' {
    $path = "$work\secret.txt"
    $share = [IO.FileShare]::Inheritable
    $file = New-Object IO.FileStream $path, ([IO.FileMode]::Create), ([IO.FileAccess]::ReadWrite), $share
    try { Start-Hooked 'Hook.exe' "$work\t6" '1 1 done6.txt 8000' } finally { $file.Dispose() }
    [void]@(Get-Saved 'Hook.exe' "$work\t6" 'done6.txt')
    if (-not (Get-Process Hook -ErrorAction SilentlyContinue)) { throw 'the program is not running any more' }
    # Still locked if the program has a copy of the handle
    try { [IO.File]::Open($path, 'Open', 'ReadWrite', 'None').Dispose() } catch { throw 'the program inherited a file handle' }
  }

  Check 'isolation: process handles are closed' {
    $before = [uint32]0; $after = [uint32]0
    Start-Hooked 'Hook.exe' "$work\t7" '1 1 done7.txt'
    [void][EdTest.Native]::GetProcessHandleCount([EdTest.Native]::GetCurrentProcess(), [ref]$before)
    1..10 | ForEach-Object { Start-Hooked 'Hook.exe' "$work\t7" '1 1 done7.txt' }
    [void][EdTest.Native]::GetProcessHandleCount([EdTest.Native]::GetCurrentProcess(), [ref]$after)
    if ([int]$after - [int]$before -ge 10) { throw "10 programs left $([int]$after - [int]$before) handles" }
    "$([int]$after - [int]$before) handles left"
  }
}
finally {
  Get-Process Hook, ('a' * 64) -ErrorAction SilentlyContinue | Where-Object { $_.Path -like "$work\*" } | Stop-Process -Force -ErrorAction SilentlyContinue
}
if ($script:failed) { throw "$script:failed checks failed" }
