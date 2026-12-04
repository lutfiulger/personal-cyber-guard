# personal-cyber-guard

[English](README.md)

Siber saldırılardan korunmak ve kişisel bilgilerini sızdırmamak isteyen herkes için açık kaynaklı bir Claude skill'i.
Güvenlik bilgisi gerekmez.

| Sor | Ne yapar |
|---|---|
| "Bankadan gelen bu mesaj gerçek mi?" | Dolandırıcılık işaretlerine bakar, nasıl doğrulayacağını söyler |
| "Linke tıkladım, şifremi yazdım" | İlk yapman gerekenleri sırasıyla verir |
| "Bu eklentiyi / repoyu / skill'i kurmak güvenli mi?" | Çalıştırmadan okur, öneri verir |
| "Hesaplarımı nasıl korurum?" | Sıradaki üç adımını seçer |
| "Paylaşmadan önce şunu kontrol et" | Şifre, anahtar ve kişisel verileri bulur |

## Kurulum

Claude Code'da tüm projelerin için:

```sh
git clone https://github.com/lutfiulger/personal-cyber-guard
mkdir -p ~/.claude/skills
cp -r personal-cyber-guard/skills/personal-cyber-guard ~/.claude/skills/
```

## Tarayıcı

Tek başına da çalışır. Python 3.9 veya üstü yeterlidir. İnternete bağlanmaz ve bulduğu değerleri ekrana yazmaz.

```sh
python skills/personal-cyber-guard/scripts/scan.py klasorum
```

Kendi adını, adresini veya telefonunu aratmak için bunları bir JSON dosyasına yaz ve `--profile terimlerim.json` ekle.
Biçimi `--help` çıktısında. Bu dosyayı hiçbir repoya koyma.

## Sınırları

- Antivirüs değildir, cihazını izlemez.
- Tarayıcı bilinen kalıpları bulur. Gözden kaçırabilir veya yanlış alarm verebilir. Görselleri, PDF'leri, ofis dosyalarını
  ve git geçmişini okumaz.
- Claude yanılabilir. Para veya güvenlik söz konusuysa bankana, polise ya da bir uzmana başvur.
- Claude'a gösterdiklerin yapay zekâ sağlayıcın tarafından işlenir. Şifre ve kod yapıştırma.

## Katkı

Hata bildirimi ve pull request'ler açık, özellikle yeni dolandırıcılık yöntemleri ve tarayıcı düzeltmeleri için. Yalnızca
uydurma veri kullan. Testler: `python -m unittest discover tests`.

[MIT Lisansı](LICENSE)
