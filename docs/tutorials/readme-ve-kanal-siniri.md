# README düzeltmesi, ölü paketler ve kanal uzunluk sınırı

## 29 — README gerçeğe çekildi

Eski README kodda olmayan özellikler ve kütüphaneler sayıyordu (Mono.Cecil, SecureMemory, EasyHook, .NET Core
enjeksiyonu, "Full .NET 8 support"), yanlış hedefler (net462/net8) veriyordu ve indirme bağlantısı upstream
(wwh1004) deposuna gidiyordu. README fork'un gerçek durumuyla yeniden yazıldı: hedefler net472/net8/net10, gerçek
özellikler, bilinen sınırlar (AntiAntiDump ve LoaderHook yalnızca .NET Framework; enjeksiyon yalnızca CLR 2/4;
BatchDumper/ObfuscationAnalyzer/RuntimeAnalyzer arayüze bağlı değil). `EXTREMEDUMPER_FEATURES.md` başına bir durum
notu eklendi. İndirme GitHub Actions artefaktına yönlendirildi.

## 30a — Kullanılmayan paketler kaldırıldı

`AsmResolver.PE`, `AsmResolver.DotNet` ve `Iced` hiçbir `.cs` dosyasında kullanılmıyordu (ne arayüze bağlı
sınıflarda ne başka yerde). Paket referansları kaldırıldı; derlemenin yeşil kalması kullanılmadıklarını doğrular.
`BatchDumper`, `ObfuscationAnalyzer`, `RuntimeAnalyzer` sınıflarının silinmesi veya arayüze bağlanması (30/17/20)
ayrı bir karar olarak bekliyor.

## 13 — Kanaldan gelen uzunluklara üst sınır

AntiAntiDump sunucusu, incelenen (muhtemelen zararlı) sürecin içinde çalışır; borudan gönderdiği uzunluk değerleri
güvenilmez. `Serializer`, bir uzunluk okuyup hemen o boyutta dizi ayırıyordu; bozuk veya kötü niyetli bir uzunluk
(negatif ya da devasa) belleği tüketebilir ya da çökertebilirdi. Artık `ReadBytes` 256 MB, dizi okuyucuları
0x4000000 eleman ile sınırlı; sınırın dışındaki uzunluk okumayı başarısız kılar. (`Serialization.cs`)

Not: `Serializer` Costura ile exe'ye gömülü olduğundan izole bir CI birim testi orantısız maliyetli; değişiklik
derleme ve muhakemeyle doğrulandı, mevcut AntiAntiDump testleri (paralel istek, metadata akışları) yeşil kalarak
bir gerilemenin olmadığını gösteriyor.
