# Dumps a small .NET Framework program with every dumper and checks the results.
param([Parameter(Mandatory)][string]$AssemblyPath)
$ErrorActionPreference = 'Stop'

$flags = [Reflection.BindingFlags]'Static, Instance, Public, NonPublic'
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

# Build the target with the same bitness as this process
$bits = if ([IntPtr]::Size -eq 8) { 'Framework64' } else { 'Framework' }
$platform = if ([IntPtr]::Size -eq 8) { 'x64' } else { 'x86' }
$csc = "$env:windir\Microsoft.NET\$bits\v4.0.30319\csc.exe"
$work = Join-Path ([IO.Path]::GetTempPath()) "ed-test-$([Guid]::NewGuid().ToString('N'))"
New-Item -ItemType Directory $work | Out-Null
$goName = "ed-go-$([Guid]::NewGuid().ToString('N'))"
# TestSmall must stay under 4 KB: its file size is then smaller than the first memory page, which used to break DumpProcess
'public class SmallType { public static int Value() { return 1; } }' | Set-Content "$work\small.cs"
'public class MemoryType { public static int Value() { return 2; } }' | Set-Content "$work\memory.cs"
@'
using System;
using System.IO;
using System.Reflection;
using System.Runtime.CompilerServices;
using System.Threading;
public static class Target {
  static void Main(string[] args) {
    Assembly small = Assembly.LoadFrom(args[1]);
    small.GetType("SmallType").GetMethod("Value").Invoke(null, null);
    Assembly memory = Assembly.Load(File.ReadAllBytes(args[2]));
    memory.GetType("MemoryType").GetMethod("Value").Invoke(null, null);
    using (var go = new EventWaitHandle(false, EventResetMode.ManualReset, args[0])) {
      go.WaitOne();
      Thread.Sleep(3000);
      Late();
      Thread.Sleep(120000);
    }
  }
  [MethodImpl(MethodImplOptions.NoInlining)]
  static void Late() { Console.WriteLine("late"); }
}
'@ | Set-Content "$work\target.cs"
& $csc /nologo /target:library /out:"$work\TestSmall.dll" "$work\small.cs"
& $csc /nologo /target:library /out:"$work\TestMemory.dll" "$work\memory.cs"
& $csc /nologo /platform:$platform /out:"$work\TestTarget.exe" "$work\target.cs"
Write-Host "Host runtime: $([Environment]::Version) $platform, TestSmall.dll: $((Get-Item "$work\TestSmall.dll").Length) bytes"

$env:EXTREMEDUMPER_MAGIC = 'C41F3A60' # LoaderHook must not hook this process
Add-Type -AssemblyName System.Windows.Forms
$assembly = [Reflection.Assembly]::LoadFrom((Resolve-Path $AssemblyPath).Path)
$assembly.GetType('Costura.AssemblyLoader', $true).GetMethod('Attach', $flags).Invoke($null, @($true)) | Out-Null
function Get-DumperType([string]$Name) { $assembly.GetType("ExtremeDumper.$Name", $true) }

$target = Start-Process "$work\TestTarget.exe" -ArgumentList $goName, "`"$work\TestSmall.dll`"", "`"$work\TestMemory.dll`"" -PassThru
try {
  Start-Sleep 4
  $id = [uint32]$target.Id
  $address = (Get-Process -Id $target.Id).MainModule.BaseAddress.ToInt64()
  $base = [UIntPtr][uint64]$address
  $create = (Get-DumperType 'Dumping.DumperFactory').GetMethod('Create', $flags)
  $dumperType = Get-DumperType 'Dumping.DumperType'
  $batch = Get-DumperType 'Dumping.BatchDumper'
  $dumpModules = $batch.GetMethod('DumpModulesAsync', $flags)
  $tupleType = $dumpModules.GetParameters()[1].ParameterType.GetGenericArguments()[0]
  $memoryLayout = [Enum]::Parse($tupleType.GetGenericArguments()[1], 'Memory')

  $dnlib = $tupleType.GetGenericArguments()[1].Assembly
  $optionsType = $dnlib.GetType('dnlib.DotNet.ModuleCreationOptions', $true)
  $dnlibLoad = $dnlib.GetType('dnlib.DotNet.ModuleDefMD', $true).GetMethod('Load', [Type[]]@([byte[]], $optionsType))

  function Assert-Dump([string]$Path, [string]$Name) {
    if (-not (Test-Path $Path)) { throw "$Path was not written" }
    $r = $batch.GetMethod('ValidateDumpFile', $flags).Invoke($null, @($Path))
    if (-not $r.Item1) { throw "$Path is invalid: $($r.Item2)" }
    $module = $dnlibLoad.Invoke($null, @([IO.File]::ReadAllBytes($Path), $null))
    $actual = "$($module.Assembly.Name)"
    $module.Dispose()
    if ($actual -ne $Name) { throw "$Path contains '$actual'" }
  }

  foreach ($kind in 'Normal', 'AntiAntiDump') {
    Check "$kind dumper, single module" {
      $path = "$work\$kind.exe"
      $dumper = $create.Invoke($null, @($id, [Enum]::Parse($dumperType, $kind)))
      try { if (-not $dumper.DumpModule($base, $memoryLayout, $path)) { throw 'DumpModule returned false' } }
      finally { $dumper.Dispose() }
      Assert-Dump $path 'TestTarget'
    }
  }

  $all = "$work\all"
  New-Item -ItemType Directory $all | Out-Null
  Check 'dump process' {
    $dumper = $create.Invoke($null, @($id, [Enum]::Parse($dumperType, 'Normal')))
    try { "$($dumper.DumpProcess($all)) files" } finally { $dumper.Dispose() }
  }
  Check 'dump process: main module' { Assert-Dump "$all\TestTarget.exe" 'TestTarget' }
  Check 'dump process: in-memory assembly' { Assert-Dump "$all\TestMemory.dll" 'TestMemory' }
  Check 'dump process: assembly smaller than a page' { Assert-Dump "$all\TestSmall.dll" 'TestSmall' }

  Check 'batch dumper' {
    $out = "$work\batch"
    $list = [Activator]::CreateInstance([Collections.Generic.List`1].MakeGenericType($tupleType))
    1..4 | ForEach-Object { $list.Add([Activator]::CreateInstance($tupleType, @($base, $memoryLayout, 'same.exe'))) }
    $dumper = $create.Invoke($null, @($id, [Enum]::Parse($dumperType, 'Normal')))
    try { $results = $dumpModules.Invoke($null, @($dumper, $list, $out, $null)).GetAwaiter().GetResult() }
    finally { $dumper.Dispose() }
    foreach ($r in $results) { if (-not $r.Success) { throw $r.Error } }
    $files = @(Get-ChildItem $out)
    if ($files.Count -ne 4) { throw "$($files.Count) of 4 files are in the output directory" }
    foreach ($f in $files) { Assert-Dump $f.FullName 'TestTarget' }
  }

  Check 'hit-trigger' {
    $methods = @((Get-DumperType 'Diagnostics.JitAnalyzer').GetMethod('EnumerateMethods', $flags).Invoke($null, @($id, $base)))
    $late = $methods | Where-Object { $_.Name -eq 'Late' }
    if (-not $late) { throw 'Late was not listed' }
    if ($late.IsJitted) { throw 'Late is already compiled' }
    $go = [Threading.EventWaitHandle]::OpenExisting($goName)
    $client = @((Get-DumperType 'AntiAntiDump.AADExtensions').GetMethod('EnumerateAADClients', $flags).Invoke($null, @($id)))[0]
    $modules = $null; [void]$client.GetModules([ref]$modules)
    $aad = $client.GetType().Assembly
    $p = [Activator]::CreateInstance($aad.GetType('ExtremeDumper.AntiAntiDump.Handlers.WaitForJitHitParameters'))
    $p.Module = @($modules | Where-Object { $_.AssemblyName -eq 'TestTarget' })[0]
    $p.MethodToken = $late.MetadataToken
    $p.TimeoutMs = 12000
    [void]$go.Set()
    $r = $null
    if (-not $client.WaitForJitHit($p, [ref]$r)) { throw 'WaitForJitHit failed' }
    if ($r.Outcome -ne 0) { throw "outcome $($r.Outcome) after $($r.ElapsedMilliseconds) ms (0 = hit, 1 = timeout)" }
    "after $($r.ElapsedMilliseconds) ms"
  }

  Check 'modules view: native modules with AntiAntiDump' {
    $info = (Get-DumperType 'Diagnostics.DefaultProcessesProvider').GetMethod('GetProcessInfo', $flags).Invoke($null, @($id))
    $box = [Activator]::CreateInstance([Runtime.CompilerServices.StrongBox`1].MakeGenericType($dumperType))
    $formType = Get-DumperType 'Forms.ModulesForm'
    Write-Host '     creating the form'
    $form = $formType.GetConstructors($flags)[0].Invoke(@($info, $box))
    Write-Host '     listing the modules'
    $shown = @($formType.GetMethod('GetModulesAAD', $flags).Invoke($form, $null)).Count
    Write-Host '     checking the list'
    $known = @($formType.GetField('modules', $flags).GetValue($form))
    $native = @($known | Where-Object { $_.Name -eq 'kernel32.dll' }).Count
    Write-Host "     shown: $shown, selectable: $($known.Count), kernel32.dll: $native"
    if ($known.Count -ne $shown -or $native -ne 1) { throw "shown: $shown, selectable: $($known.Count), kernel32.dll: $native" }
    "$shown modules"
  }

  Check 'modules view: opens and closes' {
    $info = (Get-DumperType 'Diagnostics.DefaultProcessesProvider').GetMethod('GetProcessInfo', $flags).Invoke($null, @($id))
    $box = [Activator]::CreateInstance([Runtime.CompilerServices.StrongBox`1].MakeGenericType($dumperType))
    $script:form = (Get-DumperType 'Forms.ModulesForm').GetConstructors($flags)[0].Invoke(@($info, $box))
    $timer = New-Object Windows.Forms.Timer
    $timer.Interval = 1000
    $timer.add_Tick({ $this.Stop(); $script:form.Close() })
    $timer.Start()
    Write-Host '     running the form'
    [Windows.Forms.Application]::Run($script:form)
  }
}
finally {
  Stop-Process -Id $target.Id -Force -ErrorAction SilentlyContinue
}
if ($script:failed) { throw "$script:failed checks failed" }
