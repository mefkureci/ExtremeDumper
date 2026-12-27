# AntiAntiDump kanalı ve hit-trigger dökümü

Hit-trigger, seçilen metot ilk kez derlendiğinde (JIT) döküm alır. `.github/scripts/test-dump.ps1` aşağıdaki
durumları gerçek bir .NET Framework sürecinde kurar; testler düzeltmeden önce kırmızıydı.

| Belirti | Neden | Çözüm |
|---|---|---|
| Aynı anda iki istek gelince AntiAntiDump kilitleniyor | İstek ve cevaplar aynı kanalda karışıyordu | Her istemcide istek-cevap çifti kilit altında (`AADClient.cs`) |
| Hit beklenirken modül listesi gelmiyor | Bekleme, ortak kanalı süre bitene kadar tutuyordu | Bekleme ayrı bağlantı kullanıyor (`SharedAADClientManager.GetWaitClients`) |
| Hit sonrası döküm, kayıt penceresi kapanınca alınıyor | Önce yol soruluyor, sonra döküm alınıyordu | Önce `%TEMP%\ExtremeDumper` içine döküm, sonra yol sorulur (`ModulesForm.cs`) |
| `#US` akışı olmayan modülün dökümünde bozuk akış var | Metadata başlığına her zaman 5 akış yazılıyordu | Yalnızca var olan akışlar sayılır (`AntiAntiDumper.cs`) |

## Kararlar

- **Yalnızca kilit yetmezdi:** Kilit karışmayı önler ama liste ve döküm bekleme bitene kadar dururdu.
- **Ayrı bağlantı süreç başına bir kez açılır** ve sonraki beklemelerde yeniden kullanılır. Bedeli, hedefte
  ikinci bir sunucu iş parçacığıdır.
- **Pencere iptal edilirse yakalanan dosya silinmez.** Aynı an tekrar yakalanamayabilir; dosyanın yolu loga yazılır.
- **Yakalanan dosyanın uzantısı `.bin`:** Çift tıklamayla yanlışlıkla çalıştırılmaz.
