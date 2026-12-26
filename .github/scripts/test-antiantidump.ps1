# Injects AntiAntiDump into a real .NET Framework process and reads its module list back.
param([Parameter(Mandatory)][string]$AssemblyPath)
$ErrorActionPreference = 'Stop'

$flags = [Reflection.BindingFlags]'Static, Public, NonPublic'
Write-Host "Host runtime: $([Environment]::Version), assembly: $AssemblyPath"
$env:EXTREMEDUMPER_MAGIC = 'C41F3A60' # LoaderHook must not hook this process
$assembly = [Reflection.Assembly]::LoadFrom((Resolve-Path $AssemblyPath).Path)
$assembly.GetType('Costura.AssemblyLoader', $true).GetMethod('Attach', $flags).Invoke($null, @($true)) | Out-Null

$hook = (Get-Process -Id $PID).Modules | Where-Object { $_.ModuleName -like '*LoaderHook*' }
if (-not $hook) { throw 'The embedded LoaderHook was not loaded.' }
Write-Host "LoaderHook loaded: $($hook.FileName)"

$target = Start-Process powershell.exe -ArgumentList '-NoProfile', '-Command', 'Start-Sleep 120' -PassThru
try {
  Start-Sleep 5
  $enumerate = $assembly.GetType('ExtremeDumper.AntiAntiDump.AADExtensions', $true).GetMethod('EnumerateAADClients', $flags)
  $clients = @($enumerate.Invoke($null, @([uint32]$target.Id)))
  if ($clients.Count -eq 0) { throw 'No AntiAntiDump client.' }
  $total = 0
  foreach ($client in $clients) {
    $modules = $null
    if (-not $client.GetModules([ref]$modules)) { throw 'GetModules failed.' }
    $total += @($modules).Count
    Write-Host "Domain '$($client.Domain.Name)', runtime $($client.Runtime.FileName) $($client.Runtime.FileVersion), modules: $(@($modules).Count)"
  }
  if ($total -eq 0) { throw 'The module list is empty.' }
  Write-Host "OK   AntiAntiDump: $total modules"
}
catch {
  Write-Host $_.Exception.GetBaseException().ToString()
  throw
}
finally {
  Stop-Process -Id $target.Id -Force -ErrorAction SilentlyContinue
}
