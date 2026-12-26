# Döküm hataları ve otomatik döküm testi

`.github/scripts/test-dump.ps1` küçük bir .NET Framework programı derler, çalıştırır ve bütün döküm
yollarını onun üzerinde dener. Test düzeltmelerden önce çalıştırıldı ve aşağıdaki hataları gösterdi.

| Belirti | Neden | Çözüm |
|---|---|---|
| Süreç dökümü 4 KB'tan küçük assembly'leri atlıyor | Yerleşim yanlış tahmin edilince ikinci deneme yine `ImageLayout.File` ile yapılıyordu | Hesaplanan yerleşim kullanılıyor (`NormalDumper.cs`) |
| Süreç dökümü "dosya başka bir işlem tarafından kullanılıyor" diye yarıda kesiliyor | Aynı adlı assembly'ler farklı iş parçacıklarında (thread) aynı dosyaya yazılıyordu | Ad seçimi ve yazma kilit altında (`NormalDumper.cs`) |
| Toplu döküm dosyayı seçilen klasöre yazmıyor | `EnsureNoRepeatFileName` tam yol değil, yalnızca dosya adı döndürür | Klasörle birleştiriliyor, ad önceden ayrılıyor (`BatchDumper.cs`) |
| AntiAntiDump açıkken native modül seçilemiyor | `modules.AddRange(modules)` listeyi kendisine ekliyordu | `umModules` ekleniyor (`ModulesForm.cs`) |
| Hit-trigger her metot için "zaten derlenmiş" diyor | CLR, derlenmemiş metodun adresini 0 değil -1 verir | `JitAnalyzer.IsNativeCode` ikisini de tanır |

## Yanlış çıkan tahmin

Hit-trigger'ın bekleme yönteminin de (`GetFunctionPointer` değişimini izlemek) bozuk olduğu düşünülmüştü.
Test, metodu çalıştığı anda yakaladığını gösterdi; bu yüzden o kod değiştirilmedi.

## Çalıştırma

```powershell
powershell -File .github\scripts\test-dump.ps1 bin\Release\net472\ExtremeDumper.exe
```

32 bit için aynı komut `C:\Windows\SysWOW64\WindowsPowerShell\v1.0\powershell.exe` ile çalıştırılır.
