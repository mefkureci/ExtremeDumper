# LoaderHook hataları ve döküm izolasyonu

LoaderHook bir programı başlatır ve `Assembly.Load(byte[])` ile bellekten yüklenen assembly'leri diske yazar.
`.github/scripts/test-loaderhook.ps1` bunu x64 ve x86 programlarla dener; testler düzeltmeden önce kırmızıydı.

| Belirti | Neden | Çözüm |
|---|---|---|
| Uzun yolda incelenen program çöküyor | `wcscat_s`'e tamponun toplam boyutu yerine kalan boyutu veriliyordu, C kitaplığı programı kapatıyordu | Yol tek `swprintf_s` ile kurulur, sığmayan program adı kısaltılır (`loaderhook.c`) |
| Paralel yüklemede assembly'ler kayboluyor | İki iş parçacığı aynı dosya adını seçip birbirinin üzerine yazıyordu | Atomik sayaç ve `CREATE_NEW` (dosya varsa açmaz) |
| Program, ExtremeDumper'ın açık dosyalarına erişebiliyor | Program handle mirasıyla başlatılıyordu | Miras kapatıldı |
| Her başlatmada iki handle açık kalıyor | Süreç ve iş parçacığı handle'ları kapatılmıyordu | Başlatmadan sonra kapatılır |
| Fast dump, dosyaları örneğin yanına yazıyor | Hedef klasör programın klasörüydü | `Belgeler\ExtremeDumper\<süreç>-<tarih>` (`ProcessesForm.cs`) |

## Kararlar

- **Uzantılar korunur:** Süreç dökümündeki `.dll` ve `.exe` dosyaları dnSpy ve de4dot ile doğrudan açılsın diye
  adları değişmez. `.exe` dosyaları hâlâ çalıştırılabilir; yalnızca izole makinede tutun.
- **`dump.json`:** Süreç dökümünde her dosyanın SHA-256 özeti, boyutu, adresi ve eksiksiz olup olmadığı yazılır.
- **Kanca arka planda kurulur:** Program açılır açılmaz yüklenen assembly'ler kaçabilir. Test bu yüzden yüklemeden
  önce 1,5 saniye bekler; bu sınır çözülmüş değildir.
