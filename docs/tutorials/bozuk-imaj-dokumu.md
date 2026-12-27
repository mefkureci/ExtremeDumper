# Bozuk imajlardan döküm alma

Korumalı veya zararlı programlar, döküm araçlarını durdurmak için bellekteki modülün başlığını ya da sayfa
izinlerini bozabilir. `.github/scripts/test-dump.ps1` bu durumları kurar; testler düzeltmeden önce kırmızıydı.

| Belirti | Neden | Çözüm |
|---|---|---|
| Uzun assembly adı süreç dökümünü yarıda kesiyor | Yazma hatası yakalanmıyordu, `Parallel.ForEach` bütün taramayı bırakıyordu | Ad 100 karaktere kısaltılır, yazma hatası loglanıp sonraki modüle geçilir (`DumperBase.cs`, `NormalDumper.cs`) |
| Tek okunamayan sayfa yüzünden modül hiç kaydedilmiyor | Tek okuma hatasında `null` dönüyordu; `PAGE_GUARD` (erişince hata veren sayfa) elenmiyordu | Okunabilen her sayfa alınır, eksikler sıfırla dolar (`PEImageDumper.cs`) |
| İmajdan büyük bellek bölgesindeki modül kaydedilmiyor | Bölgenin tamamı küçük tampona okunmaya çalışılıyordu | Okuma imaj sonunda kesilir |
| `FileAlignment` 0 ise modül atlanıyor | Sıfıra bölme | 0 ise yuvarlama yapılmaz |
| Aşırı büyük `SizeOfRawData` modülü kaybettiriyor | Kopyalama okunan verinin dışına taşıyordu | Boyut okunan veriyle sınırlanır, yeni dosyanın bölüm başlığı da düzeltilir |

## Kararlar

- **`.partial` adı:** Süreç dökümünde eksik sayfası olan dosya `Ad.partial.dll` olarak kaydedilir, adresler loga
  yazılır. Tek modül dökümünde dosya adını kullanıcı seçtiği için ad değişmez, yalnızca log uyarısı verilir.
- **Bölümler arası boşluk eksik sayılmaz:** Yalnızca başlık veya bölüm içeriği okunamadıysa dosya eksiktir.
- **512 MB sınırı:** Boyut hedef sürecin başlığından gelir. Sınır, sahte bir değerin analiz makinesinin belleğini
  tüketmesini önler (`MaxImageSize`).
- **Boyut en uzak bölümden hesaplanır:** Bölümler sıralı olmak zorunda değildir.
