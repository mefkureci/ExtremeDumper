# net472 / net8 / net10 geçişi ve kütüphane güncellemesi

## Sonuç

`ExtremeDumper` ve `ExtremeDumper-x86` artık `net472`, `net8.0-windows` ve `net10.0-windows` için derlenir.
Her push'ta GitHub Actions üç hedefi derler, programları açar ve AntiAntiDump'ı gerçek bir
.NET Framework sürecine enjekte ederek dener.

## Kütüphaneler

| Paket | Eski | Yeni |
|---|---|---|
| dnlib | 4.3.0 | 5.0.0 |
| AsmResolver.PE / DotNet | 5.5.1 | 6.1.0 |
| Iced | 1.21.0 | 1.22.0 |
| Costura.Fody / Fody | 5.7.0 / 6.8.2 | 6.2.0 / 6.9.3 |
| System.Text.Json (yalnızca net472) | 8.0.5 | 10.0.16 |
| System.Resources.Extensions (yalnızca net472) | - | 10.0.16 |
| EasyHook | 2.7.7097 | kaldırıldı, kodda kullanılmıyordu |

ClrMD (`Microsoft.Diagnostics.Runtime`) 3.1.512801'de bırakıldı: 4.x, Azure.Identity'yi de getiriyor.

## Ne değişti, neden

1. **Enjekte edilen DLL her zaman net35.** Önceden programın kendi yüklediği kopya gönderiliyordu. net8
   sürümünde bu bir .NET 8 DLL'iydi ve hedefteki CLR v2/v4 onu yükleyemezdi. `EmbedAntiAntiDumpPayload`
   hedefi net35 derlemesini kaynak olarak gömer, `AADCoreInjector` onu okur.
2. **LoaderHook her hedefe gömülüyor.** Costura 6 eski `costura32` / `costura64` klasörlerini reddeder,
   yeni adlar `costura_win_x86` / `costura_win_x64`.
3. **net8/net10'da `deps.json` üretilmiyor.** Bağımlılıklar exe'nin içinde. Dosya onları ayrı DLL olarak
   listelerse program açılmayabilir.
4. **`Logger` net8/net10'da ilk log satırında çöküyordu.** Yalnızca .NET Framework'te bulunan gizli
   `InternalGetCurrentMethod` metodunu arıyordu. Metot yoksa artık `StackFrame` kullanılıyor.
5. **Derleme hataları.** `File.WriteAllTextAsync` ve `IsExternalInit` .NET Framework'te yok,
   `WaitHandle.Dispose` net35'te herkese açık değil, `JitMethodsForm` hiçbir hedefte derlenmiyordu.

## Yerelde derleme

.NET 10 SDK ve Visual Studio 2022'nin C++ araçları (v143) gerekir. LoaderHook önce derlenmelidir,
çünkü DLL'leri programa gömülür. "Developer PowerShell for VS 2022" içinde:

```powershell
git submodule update --init --recursive
msbuild ExtremeDumper.LoaderHook\ExtremeDumper.LoaderHook.vcxproj /p:Configuration=Release /p:Platform=Win32 "/p:SolutionDir=$PWD\"
msbuild ExtremeDumper.LoaderHook\ExtremeDumper.LoaderHook.vcxproj /p:Configuration=Release /p:Platform=x64 "/p:SolutionDir=$PWD\"
dotnet build ExtremeDumper-x86\ExtremeDumper-x86.csproj -c Release
powershell -File .github\scripts\test-antiantidump.ps1 bin\Release\net472\ExtremeDumper.exe
```

## Test edilmeyenler

- CLR v2 hedefleri
- net8 / net10 x86 programının açılması
- JIT ısıtma
- net8 sürümünün enjeksiyonu .NET 8 yerine .NET 10 üzerinde denendi

Döküm ve hit-trigger için: [dokum-hatalari.md](dokum-hatalari.md)
