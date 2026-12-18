# sir-tara

Push etmeden önce bir klasörde **sızmış sır** (API anahtarı, token, özel anahtar, parola) arayan küçük tarayıcı. Yalnızca Python standart kütüphanesi.

En önemli özelliği: bulduğu sırrın **değerini asla açık yazdırmaz**; yalnızca ilk 2 karakteri ve uzunluğu görünür. Böylece rapor, log ya da ekran görüntüsü bile ikinci bir sızıntıya dönüşmez.

## Kullanım

```
python sirtara.py .                  # geçerli klasör
python sirtara.py ../proje/config.py # tek dosya
```

Çıkış kodu: `0` temiz, `1` bulgu var (push etme!), `2` yol yok. Bir CI adımı ya da `pre-push` kancası olarak kullanılabilir.

Bilinçli bir satırı atlamak için satıra `sirtara:ignore` yazın.

## Neye bakar?

| Seviye | Bulgu |
|---|---|
| YÜKSEK | Özel anahtar bloğu; AWS anahtarı; GitHub/Slack token; Stripe canlı anahtar; Google API anahtarı; `sk-` biçimli API anahtarı; URL içinde parola (`://kullanici:parola@`) |
| ORTA | JWT; `password`, `secret`, `token`, `api_key` gibi adlara tırnaklı değer atanması |

Yanlış alarm azaltma: `changeme`, `<YOUR_KEY>`, `${VAR}`, `os.environ[...]`, `xxxx`, `password` gibi yer tutucular ve düşük entropili (rastgele olmayan) değerler sayılmaz.

## Güvenlik notları

- Salt okunur; dosyalar yalnızca okunur, hiçbir yere gönderilmez (ağ kodu yok).
- `.git`, `node_modules`, `.venv`, ikili ve büyük (>2 MB) dosyalar ile sembolik bağlantılar atlanır; en fazla 20 bin dosya taranır.
- Testlerdeki sahte sırlar çalışma anında parçalardan kurulur; depoda gerçek görünümlü sır bulunmaz.

## Sınırlar

Desen tabanlıdır: bilinmeyen biçimdeki bir sırrı kaçırabilir, nadiren yanlış alarm verebilir. **Git geçmişini** taramaz; bir sır daha önce commit edildiyse silmek yetmez, sırrı iptal edip yenisini üretin. Resmi araçlar (gitleaks, trufflehog) daha kapsamlıdır; bu araç hızlı bir ilk kontrol içindir.

## Test

```
python -m unittest discover -s tests
```
