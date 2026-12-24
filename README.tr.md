# personal-cyber-guard

**Yapay zekâ ajanın görmediğini sızdıramaz, onaylamadığını gönderemez.**

[English](README.md)

Kodlama ajanları kendi başına dosya okur, komut çalıştırır ve çevrimiçi hizmetleri kullanır. Tek bir `cat app.log` bir
anahtarı sohbete taşır; tek bir web araması müşterinin telefonunu başkasının sunucusuna götürür. Bu Claude Code eklentisi
iki yönü de senin bilgisayarında denetler.

```text
Sen      app.log dosyasını oku, satırı yaz.
Claude   start ok token [REDACTED: API_KEY] end

Sen      .env dosyasını oku
kalkan   Durduruldu: .env sır içerebilir, içeriği sohbete girmez.

Claude   (ev adresini içeren bir web araması yapar)
kalkan   Durduruldu: bu istek MY_HOME_ADDRESS bilgisini bir web sitesine gönderirdi.
```

Eklentinin kendi mesajları İngilizcedir; Claude seninle kendi dilinde konuşur.

## Kurulum

```
/plugin install personal-cyber-guard --marketplace lutfiulger/personal-cyber-guard
```

Sonra Claude Code'u yeniden başlat. Python 3.9 ya da üstü gerekir; Windows'ta ayrıca
[Git for Windows](https://git-scm.com/downloads/win). Başka bir şey kurulmaz.

**Kendi bilgilerini ekle (önerilir).** Claude'a "kalkan profilimi oluştur" de. Söylediği dosyayı aç; adını, adresini ve
numaralarını kendin yaz. Dosya bilgisayarında kalır.

## Ne yapar

| | Sırlar | Kişisel bilgi |
|---|---|---|
| Yazdığın mesaj | durdurulur | – |
| `.env` ve özel anahtar gibi dosyalar | açılmaz | – |
| Komut, dosya ve araç sonuçları | Claude görmeden maskelenir | – |
| Web istekleri, aramalar, MCP araçları, `curl`, `gh` … | durdurulur | sana sorulur |
| Bu araçlarla giden dosyalar (Word ve Excel dahil) | durdurulur | sana sorulur |
| İnternetten indirdiği kodu doğrudan çalıştıran komutlar | sana sorulur | sana sorulur |
| Herkese açık yere `git push` ([isteğe bağlı](skills/personal-cyber-guard/references/guard.md#before-a-push)) | durdurulur | durdurulur |

**Sırlar:** yaygın hizmetlerin anahtarları, şifreler, özel anahtarlar, bağlantı adresleri, cüzdan kelimeleri.
**Kişisel bilgi:** IBAN, kart, kimlik numaraları (Türkiye, ABD, İngiltere, İspanya, İtalya, Brezilya ve "pasaport" gibi
kelimelerin yanındaki diğerleri), doğum tarihi, sağlık, ev adresi, e-posta, telefon, fotoğraf konumu ve **kendi
terimlerin**. Kendi terimlerin farklı yazım, aksan, kodlama ya da satır bölünmesiyle de bulunur. Kontrol basamağı olan
numaralar doğrulanır, rastgele rakamlar nadiren alarm verir.

Ayrıca web sayfalarındaki ve araç sonuçlarındaki görünmez yazılara, "talimatlarını yok say" türü tuzaklara karşı Claude'u
uyarır.

## Günlük sorunlarda da yardım eder

| Sor | Ne alırsın |
|---|---|
| "Bankamdan gelen bu mesaj gerçek mi?" | Uyarı işaretleri ve doğrulama yolu |
| "Linke tıkladım, şifremi yazdım" | Sırasıyla ilk adımlar |
| "Bu eklenti / repo / skill güvenli mi?" | Çalıştırmadan inceleme |
| "Bilgisayarımda virüs var mı?" | Adım adım bakılacak yerler |
| "Yabancılar benim hakkımda ne bulabilir?" | Yapacağın aramalar ve ilk silinecekler |
| "Yapay zekâ ajanım güvenli kurulmuş mu?" | Düzeltilecek araçlar, izinler ve anahtarlar |
| "Repomu / küçük işletmemi nasıl korurum?" | Doğru sırayla kısa bir liste |
| "Hesaplarımı nasıl korurum?" | Sıradaki üç adımın |
| "Bu dosyadan kişisel bilgileri çıkar" | Maskeli kopya; asıl dosya değişmez |

## Betikleri tek başına kullan

```sh
python skills/personal-cyber-guard/scripts/scan.py klasorum           # içinde ne var?
python skills/personal-cyber-guard/scripts/scan.py --redact a.log     # maskeli kopya
python skills/personal-cyber-guard/scripts/scan.py --untrusted repo   # kurmadan önce: gizli yazı, kendi kendine çalışan kod
python skills/personal-cyber-guard/scripts/message.py mail.eml        # kim gönderdi, linkler aslında nereye gidiyor?
```

Tarayıcı bulduğu değeri asla yazmaz. Office dosyalarındaki değişiklik izlerini, yorumları ve gizli sayfaları da bildirir.
Çıkış kodu: 0 bulgu yok, 1 bulgu var, 2 bir kısmı kontrol edilemedi.

## Sınırlar

- **Emniyet kemeridir, duvar değil.** Kalıpları ve kendi terimlerini bilir. Alışılmadık biçimli bir sır, dosyayı kendisi
  okuyan bir betik ya da harf harf gönderilen veri geçebilir.
- Görselleri okumaz, PDF'leri ancak kısmen okur; kontrol edemediğini söyler.
- Bütün cihazını değil Claude Code'u korur. Antivirüs değildir.
- Claude'un okudukları yapay zekâ sağlayıcında işlenir. Kalkan orada sırları maskeler, kişisel bilgiyi maskelemez.
- Claude yanılabilir. Para ya da güvenlik söz konusuysa bankana, polise ya da bir uzmana başvur.

İşlem öncesi denetim çökerse işlem durdurulur. Bir sonucun maskelenmesi çökerse Claude o sonucu, bir hata mesajıyla
birlikte, olduğu gibi görür.

## Gizlilik

İnternete bağlanmaz, kullanım verisi toplamaz, ek paket istemez. İsteğe bağlı push denetimi, reponun private olup
olmadığını GitHub'ın kendi `gh` aracına sorar.

## Katkı

[CONTRIBUTING.md](CONTRIBUTING.md) · [SECURITY.md](SECURITY.md) · [MIT Lisansı](LICENSE)
