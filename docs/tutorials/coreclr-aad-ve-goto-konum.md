# CoreCLR'de AntiAntiDump ve "Goto Location" düzeltmeleri

## 19 — CoreCLR sürecinde AntiAntiDump ikinci denemede çöküyordu

`SharedAADClientManager`, hedef süreçte CLR 2.x veya 4.x yoksa (yalnızca CoreCLR / .NET 5+) boş bir istemci
listesi üretip bunu önbelleğe alıyordu. İlk çağrı sessizce boş liste döndürüyor, ikinci çağrı önbellekteki boş
listede `First()` çağırıp `Sequence contains no elements` ile çöküyordu.

Düzeltme: istemci listesi boşsa önbelleğe hiç eklenmez ve anlaşılır bir hata atılır — CoreCLR için
`NotSupportedException`, hiç uyumlu CLR yoksa `InvalidOperationException`. Böylece her iki deneme de aynı net
mesajı verir. (`SharedAADClientManager.cs`)

Test (yalnızca x64 bacağında; 32-bit ExtremeDumper 64-bit süreci inceleyemez ve runner'da x86 .NET runtime
olmayabilir): bir net8 konsol süreci başlatılır, `GetAADClients` iki kez çağrılır, ikisinin de CoreCLR mesajıyla
başarısız olması ve `Sequence contains no elements` çıkmaması beklenir.

## 22 — Küçük hatalar

- **"Goto Location" boş/var olmayan yolla Explorer açıyordu.** `ModulesForm` yalnızca `"InMemory"` metnini eliyor,
  boş yolu elemiyordu; `ProcessesForm`'da hiç kontrol yoktu ve yol tırnaksızdı (boşluklu yollar bozuluyordu).
  Ortak `Utils.CanRevealInExplorer` eklendi: boş, `"InMemory"` ve diskte olmayan yollar açılmaz; yol tırnak içine
  alınır. (`Utils.cs`, `ModulesForm.cs`, `ProcessesForm.cs`)
- **Enjeksiyon penceresinde "Wait" takılı kalıyordu.** Başlığa `"Waiting..."` (10 karakter) ekleniyor ama 6 karakter
  siliniyordu. Artık eklenen metnin tam uzunluğu silinir. (`InjectingForm.cs`) — arayüz dizgesi, CI testi yok.
