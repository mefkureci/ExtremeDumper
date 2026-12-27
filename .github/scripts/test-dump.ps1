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

  # IL code, RVAs, entry point, flags and resources
  function Get-ModuleText([string]$Path) {
    $module = $dnlibLoad.Invoke($null, @([IO.File]::ReadAllBytes($Path), $null))
    "entry point: $($module.EntryPoint), flags: $($module.Cor20HeaderFlags)"
    foreach ($type in $module.GetTypes()) {
      foreach ($method in $type.Methods) {
        "$($method.FullName) $($method.RVA): $(@($method.Body.Instructions | ForEach-Object { "$_" }) -join '; ')"
      }
    }
    foreach ($resource in $module.Resources) { "$($resource.Name): $($resource.CreateReader().Length) bytes" }
    $module.Dispose()
  }
  function Assert-SameModule([string]$Path, [string]$Original) {
    $a = @(Get-ModuleText $Path); $b = @(Get-ModuleText $Original)
    for ($i = 0; $i -lt [Math]::Max($a.Count, $b.Count); $i++) {
      if ($a[$i] -ne $b[$i]) { throw "dump: '$($a[$i])', original: '$($b[$i])'" }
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
# Hostile images: every module below is broken on purpose, the way a protected or malicious program could do it.
# They are read from disk straight into VirtualAlloc memory, so no intact copy exists in the managed heap.
@'
using System;
using System.IO;
using System.Runtime.InteropServices;
using System.Threading;
public static class Broken {
  [DllImport("kernel32.dll")] static extern IntPtr VirtualAlloc(IntPtr address, IntPtr size, uint type, uint protect);
  [DllImport("kernel32.dll")] static extern bool VirtualProtect(IntPtr address, IntPtr size, uint protect, out uint old);
  [DllImport("kernel32.dll")] static extern bool ReadFile(IntPtr file, IntPtr buffer, int size, out int read, IntPtr overlapped);

  static int Main(string[] args) {
    string dir = args[1];
    if (args[0] == "build") {
      Build(dir);
      return 0;
    }
    using (StreamWriter list = new StreamWriter(Path.Combine(dir, args[2] + ".tmp"))) {
      foreach (string line in File.ReadAllLines(Path.Combine(dir, args[2] + ".txt"))) {
        string[] p = line.Split('|');
        list.WriteLine(p[0] + "|" + Load(Path.Combine(dir, p[0] + ".bin"), int.Parse(p[1])).ToInt64());
      }
    }
    File.Move(Path.Combine(dir, args[2] + ".tmp"), Path.Combine(dir, args[2] + "-addresses.txt"));
    Thread.Sleep(120000);
    return 0;
  }

  static IntPtr Load(string path, int guard) {
    using (FileStream file = new FileStream(path, FileMode.Open, FileAccess.Read)) {
      int size = (int)file.Length, read;
      uint old;
      IntPtr memory = VirtualAlloc(IntPtr.Zero, (IntPtr)size, 0x3000, 4);
      if (memory == IntPtr.Zero || !ReadFile(file.SafeFileHandle.DangerousGetHandle(), memory, size, out read, IntPtr.Zero) || read != size)
        throw new IOException(path);
      if (guard != 0 && !VirtualProtect((IntPtr)(memory.ToInt64() + guard), (IntPtr)0x1000, 0x104, out old))
        throw new IOException("VirtualProtect");
      return memory;
    }
  }

  static void Build(string dir) {
    File.Copy(Path.Combine(dir, "TestLong.dll"), Path.Combine(dir, "TestLong.bin"));
    File.WriteAllText(Path.Combine(dir, "long.txt"), "TestLong|0");
    using (StreamWriter list = new StreamWriter(Path.Combine(dir, "images.txt"))) {
      // One page in the middle can't be read. It only holds resource data, so the metadata stays intact.
      byte[] pe = Map(File.ReadAllBytes(Path.Combine(dir, "TestGuard.dll")), 0);
      int guard = 0x1000;
      while (!IsFilled(pe, guard)) guard += 0x1000;
      File.WriteAllBytes(Path.Combine(dir, "TestGuard.bin"), pe);
      list.WriteLine("TestGuard|" + guard);

      // The memory region is bigger than the image
      File.WriteAllBytes(Path.Combine(dir, "TestExtra.bin"), Map(File.ReadAllBytes(Path.Combine(dir, "TestExtra.dll")), 0x10000));
      list.WriteLine("TestExtra|0");

      // FileAlignment is 0
      pe = File.ReadAllBytes(Path.Combine(dir, "TestAlign.dll"));
      Set(pe, BitConverter.ToInt32(pe, 0x3C) + 0x18 + 0x24, 0);
      File.WriteAllBytes(Path.Combine(dir, "TestAlign.bin"), pe);
      list.WriteLine("TestAlign|0");

      // SizeOfRawData of the last section is about 2 GB
      pe = Map(File.ReadAllBytes(Path.Combine(dir, "TestRaw.dll")), 0);
      int nt = BitConverter.ToInt32(pe, 0x3C);
      int last = nt + 0x18 + BitConverter.ToUInt16(pe, nt + 0x14) + 40 * (BitConverter.ToUInt16(pe, nt + 6) - 1);
      Set(pe, last + 0x10, 0x7FFFFE00);
      File.WriteAllBytes(Path.Combine(dir, "TestRaw.bin"), pe);
      list.WriteLine("TestRaw|0");

      // Only the MZ and PE signatures are erased
      pe = Map(File.ReadAllBytes(Path.Combine(dir, "TestSig.dll")), 0);
      nt = BitConverter.ToInt32(pe, 0x3C);
      pe[0] = pe[1] = 0;
      Set(pe, nt, 0);
      File.WriteAllBytes(Path.Combine(dir, "TestSig.bin"), pe);
      list.WriteLine("TestSig|0");

      // All headers are erased, memory layout
      pe = Map(File.ReadAllBytes(Path.Combine(dir, "TestHdr.dll")), 0);
      Array.Clear(pe, 0, 0x1000);
      File.WriteAllBytes(Path.Combine(dir, "TestHdr.bin"), pe);
      list.WriteLine("TestHdr|0");

      // All headers are erased, file layout
      pe = File.ReadAllBytes(Path.Combine(dir, "TestFlat.dll"));
      Array.Clear(pe, 0, 0x200);
      File.WriteAllBytes(Path.Combine(dir, "TestFlat.bin"), pe);
      list.WriteLine("TestFlat|0");
    }
  }

  static void Set(byte[] data, int offset, int value) {
    BitConverter.GetBytes(value).CopyTo(data, offset);
  }

  static bool IsFilled(byte[] data, int offset) {
    for (int i = 0; i < 0x1000; i++)
      if (data[offset + i] != 0xA5) return false;
    return true;
  }

  // File layout -> memory layout
  static byte[] Map(byte[] pe, int extra) {
    int nt = BitConverter.ToInt32(pe, 0x3C);
    byte[] image = new byte[BitConverter.ToInt32(pe, nt + 0x18 + 0x38) + extra];
    Buffer.BlockCopy(pe, 0, image, 0, BitConverter.ToInt32(pe, nt + 0x18 + 0x3C));
    int section = nt + 0x18 + BitConverter.ToUInt16(pe, nt + 0x14);
    for (int i = 0; i < BitConverter.ToUInt16(pe, nt + 6); i++, section += 40)
      Buffer.BlockCopy(pe, BitConverter.ToInt32(pe, section + 20), image, BitConverter.ToInt32(pe, section + 12), BitConverter.ToInt32(pe, section + 16));
    return image;
  }
}
'@ | Set-Content "$work\broken.cs"
& $csc /nologo /platform:$platform /out:"$work\Broken.exe" "$work\broken.cs"
$resource = New-Object byte[] 0x10000
for ($i = 0; $i -lt $resource.Length; $i++) { $resource[$i] = 0xA5 }
[IO.File]::WriteAllBytes("$work\fill.res", $resource)
foreach ($name in 'TestLong', 'TestGuard', 'TestExtra', 'TestAlign', 'TestRaw', 'TestSig', 'TestHdr', 'TestFlat', 'TestErasedLib') {
  "public class $name { public static int Value() { return 3; } }" | Set-Content "$work\$name.cs"
  $options = @('/nologo', '/target:library', "/out:$work\$name.dll", "$work\$name.cs")
  if ($name -in 'TestGuard', 'TestSig', 'TestHdr', 'TestFlat', 'TestErasedLib') { $options += "/resource:$work\fill.res,fill" }
  & $csc $options
}
# Windows does not accept file names longer than 255 characters, an assembly name can be longer
$longName = 'L' * 300
$module = $dnlibLoad.Invoke($null, @([IO.File]::ReadAllBytes("$work\TestLong.dll"), $null))
$module.Assembly.Name = [Activator]::CreateInstance($dnlib.GetType('dnlib.DotNet.UTF8String', $true), @([string]$longName))
$module.Write("$work\TestLong.dll")
$module.Dispose()
& "$work\Broken.exe" build $work
if ($LASTEXITCODE) { throw 'The broken images could not be built' }

function Start-Broken([string]$List) {
  $process = Start-Process "$work\Broken.exe" -ArgumentList 'run', "`"$work`"", $List -PassThru
  for ($i = 0; $i -lt 40 -and -not (Test-Path "$work\$List-addresses.txt"); $i++) { Start-Sleep -Milliseconds 500 }
  $process
}

# In its own process: this one used to stop the dump of everything else
$target = Start-Broken 'long'
try {
  $id = [uint32]$target.Id
  $all = "$work\long"
  New-Item -ItemType Directory $all | Out-Null
  Check 'long name: dump process completes' {
    $dumper = $create.Invoke($null, @($id, [Enum]::Parse($dumperType, 'Normal')))
    try { "$($dumper.DumpProcess($all)) files" } finally { $dumper.Dispose() }
  }
  Check 'long name: 300 character assembly name' {
    $files = @(Get-ChildItem $all -Filter 'LLLL*')
    if ($files.Count -ne 1) { throw "$($files.Count) files" }
    Assert-Dump $files[0].FullName $longName
  }
  Check 'long name: the other assemblies are saved' { Assert-Dump "$all\Broken.exe" 'Broken' }
}
finally {
  Stop-Process -Id $target.Id -Force -ErrorAction SilentlyContinue
}

$target = Start-Broken 'images'
try {
  $addresses = @{}
  foreach ($line in Get-Content "$work\images-addresses.txt") { $p = $line.Split('|'); $addresses[$p[0]] = [UIntPtr][uint64]$p[1] }
  $id = [uint32]$target.Id
  $all = "$work\broken"
  New-Item -ItemType Directory $all | Out-Null

  Check 'broken images: dump process completes' {
    $dumper = $create.Invoke($null, @($id, [Enum]::Parse($dumperType, 'Normal')))
    try { "$($dumper.DumpProcess($all)) files" } finally { $dumper.Dispose() }
  }
  Check 'broken images: guard page is reported as .partial' {
    Assert-Dump "$all\TestGuard.partial.dll" 'TestGuard'
    if (Test-Path "$all\TestGuard.dll") { throw 'The incomplete dump looks complete' }
  }
  Check 'broken images: region bigger than the image' { Assert-Dump "$all\TestExtra.dll" 'TestExtra' }
  Check 'broken images: FileAlignment 0' { Assert-Dump "$all\TestAlign.dll" 'TestAlign' }
  Check 'broken images: huge SizeOfRawData' {
    Assert-Dump "$all\TestRaw.dll" 'TestRaw'
    $size = (Get-Item "$all\TestRaw.dll").Length
    if ($size -gt 1MB) { throw "$size bytes" }
  }
  foreach ($broken in 'TestSig', 'TestHdr', 'TestFlat') {
    Check "erased headers: $broken" {
      Assert-Dump "$all\$broken.dll" $broken
      Assert-SameModule "$all\$broken.dll" "$work\$broken.dll"
      $entry = @((Get-Content "$all\dump.json" -Raw | ConvertFrom-Json).files | Where-Object { $_.name -eq "$broken.dll" })
      $expected = if ($broken -eq 'TestSig') { 'signatures' } else { 'header' }
      if ($entry.Count -ne 1 -or $entry[0].repaired -ne $expected) { throw "dump.json: '$($entry[0].repaired)' instead of '$expected'" }
    }
  }
  Check 'erased headers: intact images are not marked as repaired' {
    $marked = @((Get-Content "$all\dump.json" -Raw | ConvertFrom-Json).files | Where-Object { $_.repaired } | ForEach-Object { $_.name } | Sort-Object)
    if ("$marked" -ne 'TestFlat.dll TestHdr.dll TestSig.dll') { throw "$marked" }
  }
  # Not $name: Check has a parameter with that name
  foreach ($broken in 'TestGuard', 'TestExtra', 'TestRaw') {
    Check "broken images: single module $broken" {
      $path = "$work\single-$broken.dll"
      $dumper = $create.Invoke($null, @($id, [Enum]::Parse($dumperType, 'Normal')))
      try { if (-not $dumper.DumpModule($addresses[$broken], $memoryLayout, $path)) { throw 'DumpModule returned false' } }
      finally { $dumper.Dispose() }
      Assert-Dump $path $broken
    }
  }
}
finally {
  Stop-Process -Id $target.Id -Force -ErrorAction SilentlyContinue
}
# AntiAntiDump: one process, several requests at the same time
@'
using System;
using System.IO;
using System.Reflection;
using System.Runtime.CompilerServices;
using System.Threading;
public static class Channel {
  static void Main(string[] args) {
    Assembly.LoadFrom(Path.Combine(args[0], "TestNoUs.dll")).GetType("NoUsType").GetMethod("Value").Invoke(null, null);
    File.WriteAllText(Path.Combine(args[0], "channel-ready.txt"), "ready");
    Thread.Sleep(120000);
    Never();
  }
  [MethodImpl(MethodImplOptions.NoInlining)]
  static void Never() { Console.WriteLine("never"); }
}
'@ | Set-Content "$work\channel.cs"
& $csc /nologo /platform:$platform /out:"$work\TestChannel.exe" "$work\channel.cs"
'public class NoUsType { public static int Value() { return 4; } }' | Set-Content "$work\nous.cs"
& $csc /nologo /target:library /out:"$work\nous-tmp.dll" "$work\nous.cs"
# dnlib leaves the #US stream out when there are no string literals
$module = $dnlibLoad.Invoke($null, @([IO.File]::ReadAllBytes("$work\nous-tmp.dll"), $null))
$module.Assembly.Name = [Activator]::CreateInstance($dnlib.GetType('dnlib.DotNet.UTF8String', $true), @([string]'TestNoUs'))
$module.Write("$work\TestNoUs.dll")
$module.Dispose()

function Start-Background([scriptblock]$Script, [object[]]$Arguments) {
  $ps = [PowerShell]::Create()
  [void]$ps.AddScript($Script.ToString())
  foreach ($a in $Arguments) { [void]$ps.AddArgument($a) }
  @{ PowerShell = $ps; Result = $ps.BeginInvoke() }
}
function Wait-Background($Task, [int]$Milliseconds) {
  if (-not $Task.Result.AsyncWaitHandle.WaitOne($Milliseconds)) { throw "no answer in $Milliseconds ms" }
  $Task.PowerShell.EndInvoke($Task.Result)
}
function Get-Streams([string]$Path) {
  $module = $dnlibLoad.Invoke($null, @([IO.File]::ReadAllBytes($Path), $null))
  $names = @($module.Metadata.MetadataHeader.StreamHeaders | ForEach-Object { $_.Name })
  $module.Dispose()
  $names -join ' '
}
# Closes the first dialog of this process and tells what was captured before it was closed
$closeDialog = {
  param($id, $folder)
  $type = Add-Type -PassThru -Name "Dialog$PID" -Namespace EdTest -MemberDefinition @"
[System.Runtime.InteropServices.DllImport("user32.dll", CharSet = System.Runtime.InteropServices.CharSet.Unicode)] public static extern System.IntPtr FindWindowEx(System.IntPtr parent, System.IntPtr after, string cls, string title);
[System.Runtime.InteropServices.DllImport("user32.dll")] public static extern uint GetWindowThreadProcessId(System.IntPtr window, out uint id);
[System.Runtime.InteropServices.DllImport("user32.dll")] public static extern bool PostMessage(System.IntPtr window, uint message, System.IntPtr w, System.IntPtr l);
"@
  for ($i = 0; $i -lt 100; $i++) {
    $window = [IntPtr]::Zero
    while (($window = $type::FindWindowEx([IntPtr]::Zero, $window, '#32770', [NullString]::Value)) -ne [IntPtr]::Zero) {
      $owner = [uint32]0
      [void]$type::GetWindowThreadProcessId($window, [ref]$owner)
      if ($owner -ne $id) { continue }
      Start-Sleep 1
      $files = @(Get-ChildItem $folder -File -Recurse -ErrorAction SilentlyContinue)
      [void]$type::PostMessage($window, 0x111, [IntPtr]2, [IntPtr]::Zero)
      return "dialog, $($files.Count) files"
    }
    Start-Sleep -Milliseconds 200
  }
  'no dialog'
}

$target = Start-Process "$work\TestChannel.exe" -ArgumentList "`"$work`"" -PassThru
try {
  for ($i = 0; $i -lt 40 -and -not (Test-Path "$work\channel-ready.txt"); $i++) { Start-Sleep -Milliseconds 500 }
  $id = [uint32]$target.Id
  $enumerateClients = (Get-DumperType 'AntiAntiDump.AADExtensions').GetMethod('EnumerateAADClients', $flags)
  $client = @($enumerateClients.Invoke($null, @($id)))[0]
  $modules = $null
  [void]$client.GetModules([ref]$modules)
  $count = @($modules).Count

  Check 'missing #US stream: dump has only existing streams' {
    $original = Get-Streams "$work\TestNoUs.dll"
    if ($original -match '#US') { throw "The test file has a #US stream: $original" }
    $info = @($modules | Where-Object { $_.AssemblyName -eq 'TestNoUs' })[0]
    $pe = $null
    if (-not $client.GetPEInfo($info, [ref]$pe)) { throw 'GetPEInfo failed' }
    $path = "$work\nous-dump.dll"
    $dumper = $create.Invoke($null, @($id, [Enum]::Parse($dumperType, 'AntiAntiDump')))
    try { if (-not $dumper.DumpModule([UIntPtr]$pe.LoadedLayout.ImageBase, $memoryLayout, $path)) { throw 'DumpModule returned false' } }
    finally { $dumper.Dispose() }
    $dumped = Get-Streams $path
    if ($dumped -ne $original) { throw "original: $original, dump: $dumped" }
    Assert-Dump $path 'TestNoUs'
    $dumped
  }

  $formType = Get-DumperType 'Forms.ModulesForm'
  Check 'hit dump: captured before the save dialog' {
    $folder = Join-Path ([IO.Path]::GetTempPath()) 'ExtremeDumper'
    Remove-Item $folder -Recurse -Force -ErrorAction SilentlyContinue
    $info = (Get-DumperType 'Diagnostics.DefaultProcessesProvider').GetMethod('GetProcessInfo', $flags).Invoke($null, @($id))
    $box = [Activator]::CreateInstance([Runtime.CompilerServices.StrongBox`1].MakeGenericType($dumperType))
    $script:form = $formType.GetConstructors($flags)[0].Invoke(@($info, $box))
    $script:hitBase = [UIntPtr][uint64](Get-Process -Id $target.Id).MainModule.BaseAddress.ToInt64()
    $script:hitDump = $formType.GetMethod('DumpAfterHit', $flags)
    $closer = Start-Background $closeDialog @([uint32]$PID, $folder)
    $script:closerResult = $closer.Result
    $script:hitStarted = $false
    $timer = New-Object Windows.Forms.Timer
    $timer.Interval = 500
    $timer.add_Tick({
      if (-not $script:hitStarted) {
        $script:hitStarted = $true
        [void]$script:hitDump.Invoke($script:form, @($script:hitBase))
      }
      elseif ($script:closerResult.IsCompleted) { $this.Stop(); $script:form.Close() }
    })
    $timer.Start()
    [Windows.Forms.Application]::Run($script:form)
    $seen = "$(Wait-Background $closer 5000)"
    if ($seen -ne 'dialog, 1 files') { throw $seen }
    $files = @(Get-ChildItem $folder -File -Recurse)
    if ($files.Count -ne 1) { throw "cancelling the dialog left $($files.Count) files" }
    $copy = "$work\captured.exe"
    Copy-Item $files[0].FullName $copy
    Assert-Dump $copy 'TestChannel'
    "$seen, kept after cancel: $($files[0].Name)"
  }

  Check 'module list while a hit-trigger is waiting' {
    $base = [UIntPtr][uint64](Get-Process -Id $target.Id).MainModule.BaseAddress.ToInt64()
    $never = @((Get-DumperType 'Diagnostics.JitAnalyzer').GetMethod('EnumerateMethods', $flags).Invoke($null, @($id, $base))) | Where-Object { $_.Name -eq 'Never' }
    $p = [Activator]::CreateInstance($client.GetType().Assembly.GetType('ExtremeDumper.AntiAntiDump.Handlers.WaitForJitHitParameters'))
    $p.Module = @($modules | Where-Object { $_.AssemblyName -eq 'TestChannel' })[0]
    $p.MethodToken = $never.MetadataToken
    $p.TimeoutMs = 8000
    # Same connection as JitMethodsForm
    $getWaitClients = (Get-DumperType 'AntiAntiDump.SharedAADClientManager').GetMethod('GetWaitClients', $flags)
    $waitClient = if ($getWaitClients) { @($getWaitClients.Invoke($null, @($id)))[0] | Select-Object -First 1 } else { $client }
    $wait = Start-Background { param($client, $p) $r = $null; if ($client.WaitForJitHit($p, [ref]$r)) { "outcome $($r.Outcome)" } else { 'failed' } } @($waitClient, $p)
    Start-Sleep 1
    $watch = [Diagnostics.Stopwatch]::StartNew()
    $list = Start-Background { param($client) $m = $null; if ($client.GetModules([ref]$m)) { @($m).Count } else { 'failed' } } @($client)
    $r = "$(Wait-Background $list 20000)"
    $elapsed = $watch.ElapsedMilliseconds
    $outcome = "$(Wait-Background $wait 20000)"
    if ($elapsed -gt 4000 -or [int]$r -lt $count -or $outcome -ne 'outcome 1') { throw "list: $r of $count after $elapsed ms, wait: $outcome (1 = timeout, expected)" }
    "list after $elapsed ms, wait: $outcome"
  }

  Check 'fast dump: own folder with a hash list' {
    $root = Join-Path ([Environment]::GetFolderPath('MyDocuments')) 'ExtremeDumper'
    Remove-Item $root -Recurse -Force -ErrorAction SilentlyContinue
    $type = Get-DumperType 'Forms.ProcessesForm'
    $script:form = $type.GetConstructors($flags)[0].Invoke(@())
    $script:listView = $type.GetField('lvwProcesses', $flags).GetValue($script:form)
    $script:dumpItem = $type.GetField('mnuDumpProcess', $flags).GetValue($script:form)
    $type.GetField('mnuFastDump', $flags).GetValue($script:form).Checked = $true
    $script:click = $type.GetMethod('mnuDumpProcess_Click', $flags)
    $script:state = 'start'
    $script:ticks = 0
    $timer = New-Object Windows.Forms.Timer
    $timer.Interval = 500
    $timer.add_Tick({
      $script:ticks++
      if ($script:state -eq 'start') {
        $script:state = 'not listed'
        foreach ($item in $script:listView.Items) {
          if ($item.SubItems[1].Text -eq "$($target.Id)") {
            $item.Selected = $true
            $script:state = 'dumping'
            [void]$script:click.Invoke($script:form, @($null, [EventArgs]::Empty))
            break
          }
        }
      }
      elseif ($script:dumpItem.Enabled -or $script:ticks -gt 60) { $this.Stop(); $script:form.Close() }
    })
    $timer.Start()
    [Windows.Forms.Application]::Run($script:form)
    if ($script:state -ne 'dumping') { throw $script:state }
    if (Test-Path "$work\Dumps") { throw 'the dump was saved next to the program' }
    $folders = @(Get-ChildItem $root)
    if ($folders.Count -ne 1 -or $folders[0].Name -notlike 'TestChannel*') { throw "folders: $folders" }
    Assert-Dump "$($folders[0].FullName)\TestChannel.exe" 'TestChannel'
    $json = Get-Content "$($folders[0].FullName)\dump.json" -Raw | ConvertFrom-Json
    $files = @(Get-ChildItem $folders[0].FullName | Where-Object { $_.Name -ne 'dump.json' })
    if (@($json.files).Count -ne $files.Count) { throw "$(@($json.files).Count) entries for $($files.Count) files" }
    foreach ($f in $files) {
      $entry = @($json.files | Where-Object { $_.name -eq $f.Name })
      if ($entry.Count -ne 1 -or $entry[0].sha256 -ne (Get-FileHash $f.FullName).Hash) { throw "$($f.Name): wrong entry" }
    }
    "$($folders[0].Name), $($files.Count) files"
  }

  # Last, because it left the shared connection unusable before requests were locked
  Check 'shared channel: parallel requests' {
    $worker = {
      param($client, $expected)
      for ($i = 0; $i -lt 150; $i++) {
        $modules = $null
        if (-not $client.GetModules([ref]$modules)) { return "request $i failed" }
        $names = @($modules | ForEach-Object { $_.AssemblyName }) -join ','
        if ($names -ne $expected) { return "request $i returned '$names' instead of '$expected'" }
      }
      'ok'
    }
    # Listed again: AntiAntiDump loads 20 helper assemblies into the target when it reads PE info for the first time
    $now = $null
    if (-not $client.GetModules([ref]$now)) { throw 'GetModules failed' }
    $helpers = @($now | Where-Object { $_.AssemblyName -match '^00000[0-3]0[0-4]$' }).Count
    if (@($now).Count - $helpers -ne $count) { throw "$(@($now).Count) modules, $helpers helpers, $count expected" }
    $expected = @($now | ForEach-Object { $_.AssemblyName }) -join ','
    $tasks = @(1..4 | ForEach-Object { Start-Background $worker @($client, $expected) })
    foreach ($task in $tasks) { $r = "$(Wait-Background $task 20000)"; if ($r -ne 'ok') { throw $r } }
    "4 x 150 requests, $(@($now).Count) modules, $helpers of them helpers"
  }
}
finally {
  Stop-Process -Id $target.Id -Force -ErrorAction SilentlyContinue
}
# Programs that erase the headers of their own modules after they were loaded
@'
using System;
using System.IO;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Threading;
public static class Erased {
  [DllImport("kernel32.dll")] static extern bool VirtualProtect(IntPtr address, IntPtr size, uint protect, out uint old);
  static void Main(string[] args) {
    Assembly lib = Assembly.LoadFrom(Path.Combine(args[0], "TestErasedLib.dll"));
    lib.GetType("TestErasedLib").GetMethod("Value").Invoke(null, null);
    long main = Erase(typeof(Erased).Module, false), other = Erase(lib.ManifestModule, true);
    File.WriteAllText(Path.Combine(args[0], "erased.tmp"), main + "|" + other);
    File.Move(Path.Combine(args[0], "erased.tmp"), Path.Combine(args[0], "erased.txt"));
    Thread.Sleep(120000);
  }
  static long Erase(Module module, bool headers) {
    IntPtr image = Marshal.GetHINSTANCE(module);
    int optional = Marshal.ReadInt32(image, 0x3C) + 0x18;
    int cor = Marshal.ReadInt32(image, optional + (Marshal.ReadInt16(image, optional) == 0x10B ? 0xD0 : 0xE0));
    Clear((IntPtr)(image.ToInt64() + cor), 0x48);
    if (headers) Clear(image, 0x1000);
    return image.ToInt64();
  }
  static void Clear(IntPtr address, int size) {
    uint old;
    if (!VirtualProtect(address, (IntPtr)size, 0x40, out old)) throw new Exception("VirtualProtect");
    Marshal.Copy(new byte[size], 0, address, size);
    VirtualProtect(address, (IntPtr)size, old, out old);
  }
}
'@ | Set-Content "$work\erased.cs"
& $csc /nologo /platform:$platform "/resource:$work\fill.res,fill" /out:"$work\TestErased.exe" "$work\erased.cs"
$target = Start-Process "$work\TestErased.exe" -ArgumentList "`"$work`"" -PassThru
try {
  for ($i = 0; $i -lt 40 -and -not (Test-Path "$work\erased.txt"); $i++) { Start-Sleep -Milliseconds 500 }
  $script:erasedBase = (Get-Content "$work\erased.txt").Split('|')
  function Test-Erased([int]$Index, [string]$File) {
    $path = "$work\dump-$File"
    $dumper = $create.Invoke($null, @([uint32]$target.Id, [Enum]::Parse($dumperType, 'AntiAntiDump')))
    try { if (-not $dumper.DumpModule([UIntPtr][uint64]$script:erasedBase[$Index], $memoryLayout, $path)) { throw 'DumpModule returned false' } }
    finally { $dumper.Dispose() }
    Assert-Dump $path ([IO.Path]::GetFileNameWithoutExtension($File))
    Assert-SameModule $path "$work\$File"
  }
  Check 'AntiAntiDump: COR20 header erased' { Test-Erased 0 'TestErased.exe' }
  Check 'AntiAntiDump: PE and COR20 headers erased' { Test-Erased 1 'TestErasedLib.dll' }
}
finally {
  Stop-Process -Id $target.Id -Force -ErrorAction SilentlyContinue
}
# A long-lived CoreCLR (.NET 8) process: AntiAntiDump doesn't support it yet and must say so clearly, twice
# Only on x64: a 32-bit ExtremeDumper can't inspect a 64-bit process, and the x86 .NET runtime may be absent on the runner
if ($platform -eq 'x64') {
$coreOk = $true
$coreProj = "$work\core"
New-Item -ItemType Directory $coreProj -Force | Out-Null
Set-Content "$coreProj\core.csproj" '<Project Sdk="Microsoft.NET.Sdk"><PropertyGroup><OutputType>Exe</OutputType><TargetFramework>net8.0</TargetFramework><AssemblyName>CoreTarget</AssemblyName><Nullable>disable</Nullable><ImplicitUsings>disable</ImplicitUsings></PropertyGroup></Project>'
Set-Content "$coreProj\Program.cs" 'class P { static void Main(string[] a) { System.IO.File.WriteAllText(a[0], "ready"); System.Threading.Thread.Sleep(120000); } }'
$buildLog = & dotnet build "$coreProj\core.csproj" -c Release -o "$coreProj\out" 2>&1
if ($LASTEXITCODE -ne 0) {
  $coreOk = $false
  $script:failed++
  Write-Host "FAIL CoreCLR target build : $($buildLog | Select-Object -Last 1)"
}
if ($coreOk) {
  $coreTarget = Start-Process "$coreProj\out\CoreTarget.exe" -ArgumentList "$coreProj\core-ready.txt" -PassThru
  try {
    for ($i = 0; $i -lt 40 -and -not (Test-Path "$coreProj\core-ready.txt"); $i++) { Start-Sleep -Milliseconds 500 }
    if (-not (Test-Path "$coreProj\core-ready.txt")) { throw 'the CoreCLR target did not start' }
    $coreId = [uint32]$coreTarget.Id
    $mgr = Get-DumperType 'AntiAntiDump.SharedAADClientManager'
    $getClients = $mgr.GetMethod('GetAADClients', $flags, $null, [Type[]]@([uint32]), $null)
    function Invoke-GetClients([uint32]$id) {
      try { return @{ ok = $true; count = @($getClients.Invoke($null, @($id))).Count } }
      catch { return @{ ok = $false; message = $_.Exception.GetBaseException().Message } }
    }
    $processInfo = (Get-DumperType 'Diagnostics.DefaultProcessesProvider').GetMethod('GetProcessInfo', $flags).Invoke($null, @($coreId))
    Check 'CoreCLR target: detected as CoreCLR' {
      $isCore = $processInfo.GetType().GetProperty('HasCoreCLR').GetValue($processInfo)
      if (-not $isCore) { throw 'HasCoreCLR is false, the target is not a CoreCLR process' }
    }
    Check 'CoreCLR AntiAntiDump: first attempt fails with a clear message' {
      $r = Invoke-GetClients $coreId
      if ($r.ok) { throw "returned $($r.count) clients instead of failing" }
      if ($r.message -notmatch 'CoreCLR|Core|not support') { throw "unclear message: $($r.message)" }
      $r.message
    }
    Check 'CoreCLR AntiAntiDump: second attempt fails the same way' {
      $r = Invoke-GetClients $coreId
      if ($r.ok) { throw "returned $($r.count) clients instead of failing" }
      if ($r.message -match 'Sequence contains no elements') { throw 'cached an empty client list and crashed on First()' }
      if ($r.message -notmatch 'CoreCLR|Core|not support') { throw "unclear message: $($r.message)" }
      $r.message
    }
  }
  finally {
    Stop-Process -Id $coreTarget.Id -Force -ErrorAction SilentlyContinue
  }
}
}

$utils = Get-DumperType 'Forms.Utils'
$canReveal = $utils.GetMethod('CanRevealInExplorer', $flags)
Check 'goto location: empty, InMemory and missing paths are not opened' {
  if ($null -eq $canReveal) { throw 'Utils.CanRevealInExplorer does not exist' }
  if ($canReveal.Invoke($null, @([object]''))) { throw 'empty path accepted' }
  if ($canReveal.Invoke($null, @([object]'InMemory'))) { throw 'InMemory accepted' }
  if ($canReveal.Invoke($null, @([object]"$work\does-not-exist.dll"))) { throw 'missing file accepted' }
}
Check 'goto location: an existing file is opened' {
  if ($null -eq $canReveal) { throw 'Utils.CanRevealInExplorer does not exist' }
  if (-not $canReveal.Invoke($null, @([object]"$work\TestSmall.dll"))) { throw 'existing file rejected' }
}

if ($script:failed) { throw "$script:failed checks failed" }
