# Silinmiş PE ve COR20 başlıklarını onarma

Korumalı programlar yüklendikten sonra kendi başlıklarını silebilir. CLR başlığı yüklerken okuduğu için program
çalışmaya devam eder, ama döküm aracı modülü tanıyamaz. `.github/scripts/test-dump.ps1` bu durumları kurar;
onarılan dökümün IL kodu, adresleri, giriş noktası, bayrakları ve kaynak boyutları orijinalle karşılaştırılır.

| Durum | Nasıl bulunur | Ne yapılır |
|---|---|---|
| `MZ` / `PE` imzası silinmiş | `BSJB` (metadata imzası) hiçbir bulunan modülün içinde değil | Kalan başlık COR20 adresiyle tutarlıysa imzalar geri yazılır |
| Başlığın tamamı silinmiş | Aynı | Tek bölümlü yeni başlık kurulur (`PEHeaderRebuilder.cs`) |
| COR20 alanları silinmiş | AntiAntiDump adresi CLR'den bilir | Giriş noktası ve bayraklar CLR'den, kalanlar diskteki dosyadan alınır (`AntiAntiDumper.cs`) |

## İmaj başlangıcı nasıl hesaplanır

COR20 başlığı metadata'nın RVA'sını (imaj başına göre adresini) tutar. Bellek yerleşiminde:

    imaj başlangıcı = metadata adresi - metadata RVA

Dosya yerleşiminde bu fark bilinmez. Bu yüzden yalnızca bellek bölgesinin başındaki imaj kabul edilir ve ilk
bölümün 0x200'de başladığı varsayılır.

## Kararlar

- **Değer tahmin edilmez:** Diskteki dosya yalnızca MVID'si (modülün benzersiz kimliği) aynıysa kullanılır. Kaynak
  adresi bulunamazsa loga uyarı yazılır.
- **Sağlam başlığa dokunulmaz:** `GetHeader`, imzalar yerindeyse en fazla .NET dizin girdisini düzeltir.
- **Onarım işaretlenir:** Süreç dökümünde `dump.json` içindeki `repaired` alanı `signatures`, `directory` veya
  `header` olur. Tek modül dökümünde loga uyarı yazılır.

## Sınırlar

- Yeni başlıkta işlemci türü bilinmez, `I386` yazılır.
- `BSJB` imzası veya COR20 başlığı da silinmişse normal süreç dökümü modülü bulamaz; AntiAntiDump gerekir.
- COR20 başlığı ile metadata aynı bellek bölgesinde değilse (sayfa izinleri farklıysa) modül bulunmaz.
