# Passenger v1.7

[![CI](https://github.com/KadirKayacan/Passenger/actions/workflows/ci.yml/badge.svg)](https://github.com/KadirKayacan/Passenger/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

**Passenger**, bir e-posta adresinin hangi sitelerde hesabı olduğunu tespit etmek ve bulunan hesaplardan kimlik bilgileri toplamak için tasarlanmış, doğruluk-öncelikli (precision-first) bir OSINT aracıdır. **2.500'den fazla platform** taranabilir:

- **E-posta tabanlı 437 modül** — alias birleştirme sonrası **435 tekil platform** (yetişkin siteler dahil; yetişkin hariç varsayılan **421 modül / 419 platform**). Aynı platformu tarayan farklı paketler artık **yedekleme zinciri (fallback)** olarak birlikte çalışır:
  - **40 yüksek güvenilirlikli yerel (native) modül** — her biri canlı test edilmiş, kendi doğrulama mantığımızla (Flickr parola-sıfırlama modülü `--include-intrusive` arkasında).
  - **196 MailAccess birincil modülü** (MIT; 230 deklaratif spesifikasyon: 137 yeni platform + 59 eski `holehe` platformu için güncel karşılık + 34 native/user-scanner yedeği). 131 XenForo forumu + Steam, edX, Evernote, RocketReach, Femometer, My Period Tracker ve daha fazlası.
  - **184 `user-scanner` topluluk modülü** (MIT lisanslı, aktif bakımlı paket; 16'sı yetişkin).
  - **18 `holehe` birincil legacy modülü** (diğer 59'u MailAccess birincil + holehe yedeği olarak korunur; düşük güven etiketli).
- **Kullanıcı adı tabanlı 3.588 ek platform** (`--usernames` veya `passenger username`) — e-posta yerel kısmından ve bulunan kullanıcı adlarından türetilen handle'larla dolaylı tarama. `user-scanner` (2.274) + MailAccess doğrulanmış username kataloğu (1.314 yeni) birlikte kullanılır. Toplam desteklenen platform: **4.000+** (yetişkin dahil 4.050 modül).
- **Bulgu zenginleştirme:** kayıtlı hesaplardan kullanıcı adı, görünen ad, telefon ipucu, e-posta, profil linki, avatar, biyografi, konum, hesap tarihi, bağlı hesaplar ve diğer hesap detayları çıkarılır; konsol, JSON, CSV, Markdown ve HTML raporlarında ayrı bölümde sunulur.
- **Alan adı istihbaratı:** RDAP ile kayıt tarihi/yenilenme/registrar/DNSSEC, DNS ile SPF, DMARC politikası ve nameserver kayıtları; genç alan adı, DMARC eksikliği gibi uyarılar.
- **Değerlendirme (Assessment):** platformlar arası korelasyonlar (aynı kullanıcı adı/isim/telefon/avatar kaç sitede?), açıklanabilir 0–100 maruziyet skoru, güven düzeyi ve somut öneriler.
- Sınırsız **deklaratif JSON** ve **Python eklentisi** desteği.

> ⚠️ **Yalnızca yetkili kullanım:** Passenger yalnızca sahibi olduğunuz veya açıkça izin aldığınız adreslerde kullanılmak üzere tasarlanmıştır. Kimlik bilgisi kullanmaz, hesaba giriş yapmaz; yalnızca sitelerin herkese açık "bu e-posta kayıtlı mı / müsait mi" uç noktalarını nazikçe sorgular. Sorumluluk kullanıcıya aittir.

---

## Neden Passenger?

Piyasadaki klasik araçlar her başarısız isteği "kayıtlı değil" gibi gösterebilir; bot duvarı, captcha, rate limit veya değişmiş HTML yüzünden **yanlış negatif** üretir. Passenger bunu çok katmanlı bir doğruluk modeliyle çözer:

| Özellik | Ne yapar? |
|---|---|
| **Dört durumlu sonuç** | `registered`, `not_registered`, `unknown`, `error`. Şüpheli her şey `unknown` olur; asla negatife dönüştürülmez. |
| **Güven skoru** | Her sonuç 0–1 arası güven ve `high / medium / low` etiketi taşır; kanıt (evidence) alanı hangi sinyalin kullanıldığını gösterir. |
| **Bağımsız doğrulama (`--verify`)** | Pozitif her bulgu ikinci kez sorgulanır (modüle özel doğrulayıcı varsa onunla, yoksa tekrar ile). Çelişki varsa sonuç `unknown / verification_conflict` olur. |
| **Kontrol probu (varsayılan: pozitiflerde açık)** | Her pozitif bulgu için aynı siteye rastgele, kayıtsız olması kesin bir kontrol adresi gönderilir. Site kontrol adresini de "kayıtlı" derse uç nokta wildcard'dır ve sonuç `unknown / control_failed` olur. `--control` bunu negatiflere de uygular; `--no-control-positives` kapatır. |
| **Bulgu zenginleştirme** | Onaylı hesapların modül çıktılarındaki tüm metadata ayrıştırılır: kullanıcı adları, isimler, telefon/e-posta ipuçları, profil linkleri, avatarlar, biyografiler, konumlar, tarihler, bağlı hesaplar ve hesap detayları (üyelik durumu, takipçi sayısı, dil/hesap türü…). |
| **Alan adı istihbaratı** | RDAP kaydı (registrar, kayıt/yenilenme tarihi, alan adı yaşı, DNSSEC) + DNS (SPF, DMARC politikası, NS kayıtları) ön kontrol paneline ve raporlara eklenir. |
| **Korelasyon ve değerlendirme** | Aynı kullanıcı adı/isim/telefon/avatar'ın kaç platformda tekrarlandığı hesaplanır; her puanın gerekçesiyle açıklanan 0–100 maruziyet skoru, kimlik bağlantı gücü ve öneriler üretilir. |
| **Kullanıcı adı pivotu** | E-posta yerel kısmı, kanonik alias'ı ve keşfedilen kullanıcı adları 3.588 sitelik username kataloğuna (`user-scanner` + MailAccess) karşı taranır (dolaylı sinyal, ayrı bölümde). |
| **Eksiksiz standart çıktı** | Standart tarama kayıtlı, bilinmeyen (sebep + detay) ve kayıtlı olmayan tüm sonuçları varsayılan olarak gösterir; `--only-used`, `--no-show-unknown`, `--no-all` ile kısaltılabilir. |
| **Platform alias birleştirme** | Aynı platformu iki farklı modül adıyla tarayan sonuçlar (`chess`/`chess_com`, `twitter`/`x`) tek sonuçta birleştirilir; hiçbir platform iki kez raporlanmaz. |
| **Negatif doğrulama** | `--verify-negatives` negatifleri de yeniden dener. `--paranoid` = doğrulama + negatif doğrulama + kontrol + 2 tekrar. |
| **Zengin ön kontrol** | MX/DNS doğrulaması, sağlayıcı tespiti (Google Workspace, Microsoft 365, Proton…), 11.700+ geçici (disposable) alan adı, rol hesabı tespiti, yazım hatası önerisi, Gmail/plus alias farkındalığı. |
| **Tarayıcı parmak izi taklidi** | Opsiyonel `curl_cffi` ile DataDome/Cloudflare TLS kontrollerini aşan oturumlar (CodePen, GitHub gibi sitelerde). |
| **Opsiyonel sızıntı kontrolü** | `--breaches` ile Have I Been Pwned API'si (anahtar varsa) ihlal raporu. |
| **Nazik HTTP motoru** | Host başına eşzamanlılık + minimum gecikme + jitter, global eşzamanlılık, HTTP/2, retry, zaman aşımı, proxy, özel UA. |
| **Zengin çıktı** | Renkli terminal raporu, JSON, CSV, Markdown ve aranabilir/filtrelenebilir tek dosya HTML raporu. |
| **Önbellek** | SQLite önbelleği (e-postalar hash'lenerek saklanır); geçici hata/engel sonuçları önbelleğe yazılmaz. |
| **Genişletilebilirlik** | Kod yazmadan JSON ile site tanımı (`sites.d/*.json`), Python eklentileri (`@site`) ve iki topluluk köprüsü. |

---

## Kurulum

Depo: `~/Passenger` — sanal ortam tüm paketlerle hazır kuruludur:

```bash
cd ~/Passenger
passenger version          # PATH'e symlink kurulu: ~/.local/bin/passenger
```

Sıfırdan kurulum:

```bash
cd ~/Passenger
python3 -m venv .venv
.venv/bin/pip install -e ".[all,dev]"       # native + user-scanner + holehe + curl_cffi + test
# Sadece native isterseniz:
.venv/bin/pip install -e .                  # 39 native modül, ek paket gerekmez
ln -sf ~/Passenger/.venv/bin/passenger ~/.local/bin/passenger
```

Opsiyonel paketler:

| Extra | İçerik |
|---|---|
| `pip install -e ".[userscanner]"` | `user-scanner` + `curl_cffi` (184 ek platform + tarayıcı taklidi) |
| `pip install -e ".[holehe]"` | `holehe` (77 legacy modül: 18 birincil + 59 yedek) |
| `pip install -e ".[all]"` | Hepsi (437 modül; MailAccess specs yerleşik olarak gelir) |

---

## Hızlı kullanım

```bash
# Tam tarama (native + user-scanner + holehe)
passenger scan kullanici@example.com

# Sadece kayıtlı olunan siteleri göster
passenger kullanici@example.com --only-used

# Belirsiz/engellenen probları da listele
passenger kullanici@example.com --only-used --show-unknown

# Maksimum doğruluk: pozitif + negatif doğrulama + wildcard kontrol probu
passenger kullanici@example.com --paranoid --only-used

# Raporlar (format uzantıdan otomatik seçilir)
passenger kullanici@example.com -o rapor.html
passenger kullanici@example.com -o rapor.json --html rapor.html --csv rapor.csv --md rapor.md

# Sadece yerel (en yüksek güven) modüller; en hızlı ve en kesin sonuç
passenger kullanici@example.com --source native --paranoid --only-used

# Belirli topluluk paketi
passenger kullanici@example.com --source userscanner --only-used
passenger kullanici@example.com --source native,userscanner --only-used

# HIBP ihlal kontrolü
HIBP_API_KEY=xxx passenger kullanici@example.com --breaches --only-used

# Gmail alias'larını da tara (nokta ve +etiket varyantları)
passenger "ad.soyad+alisveris@gmail.com" --aliases --only-used

# Belirli siteler / kategoriler
passenger kullanici@example.com --sites instagram,pinterest,github,envato,codecademy --show-unknown
passenger kullanici@example.com --categories social,development,identity,creator
passenger kullanici@example.com --include-adult          # varsayılan olarak yetişkin siteler hariç

# Kullanıcı adı pivotu (3.588 ek platform; dolaylı sinyal, ayrı bölümde raporlanır)
passenger scan kullanici@example.com --usernames --only-used
passenger scan kullanici@example.com --usernames --username-categories development,social

# Sadece kullanıcı adı taraması (e-posta olmadan)
passenger username kullaniciadi --categories development,social
passenger modules --kind username      # 3.588 username platformunu listele
passenger username kullaniciadi --sites github,instagram,reddit,steam \
  -o kullanici.html --json > kullanici.json

# Daha hızlı tarama: pozitif kontrol probunu kapat
passenger scan kullanici@example.com --no-control-positives --only-used

# Modül ve ön kontrol
passenger modules
passenger modules --category social --json
passenger intel kullanici@example.com --breaches
passenger cache path
passenger cache clear
```

> `passenger kullanici@example.com` yazımı `passenger scan kullanici@example.com` ile eşdeğerdir.

### Örnek çıktı

```text
Passenger v1.7.0  ·  e-mail account footprint scanner

ornek@example.com
canonical alias: ornek@example.com · 419 sites checked in 31.7s
╭────────────────────────── Preflight intel ──────────────────────────╮
│ mail routing: Google Workspace (gmail-smtp-in.l.google.com, …)      │
╰─────────────────────────────────────────────────────────────────────╯

Registered (29)
  Site         Cat            Conf  Verified  Source        Details
  instagram    social          99%       ✔     native        e-mail already attached to an Instagram account
  pinterest    social          97%       ✔     native        e-mail already registered with Pinterest
  github       development     96%       ✔     native        e-mail is published on GitHub profile @…
  envato       shopping        97%       ✔     native        e-mail already in use on Envato
  canva        creator         83%       ✔     userscanner   community module canva reports the account exists
  quora        community       85%       ✔     userscanner   email_confirmed: True
  …

╭──────────────────────── Discovered details ─────────────────────────╮
│ Usernames: jdoe (github, duolingo) · johndoe (gravatar)             │
│ Display names: John Doe (gravatar, duolingo)                        │
│ Phone hints: +90***123 (userscanner site) · Links: 7 profile URLs   │
│ Account details: entity_type: teacher · account_status: active …    │
╰─────────────────────────────────────────────────────────────────────╯

╭───────────────────────────── Assessment ────────────────────────────╮
│ Exposure heuristic: ELEVATED (48/100) · 23 confirmed account(s) ·   │
│ identity link: partial · confidence: high                           │
│ Correlations: username jdoe on 4 sites (github, duolingo, …)        │
│ Score factors: Account spread +25 · Sensitive categories +25 ·      │
│ Recovery / linked identifiers +8 · Domain hygiene +1                │
│ Recommendations: 1) Change passwords for breached services …       │
╰─────────────────────────────────────────────────────────────────────╯

Unknown / not verifiable (114) — codepen, replit, chess, protonmail, spotify, notion, amazon, …
  (blocked, rate limited, ambiguous or failed probes; use --show-unknown for details)

Not registered (166) — use --all to list them

╭────────────────────────────── Summary ──────────────────────────────╮
│ registered 29 · not registered 166 · unknown 114 · verification on  │
╰─────────────────────────────────────────────────────────────────────╯
```

---

## Standart tarama çıktısı artık eksiksiz

Standart `passenger scan` çalıştırması tüm sonuç kümelerini görünür biçimde sunar:

- **Registered:** onaylı hesaplar (site, kategori, güven, doğrulama, kaynak, detay),
- **Discovered details:** tüm bulgular (kısaltma yok),
- **Username-derived profiles:** varsa kullanıcı adı pivot sonuçları,
- **Assessment:** korelasyonlar, skor faktörleri ve öneriler,
- **Unknown / not verifiable:** sebep dağılımı + tüm bilinmeyen/hatalı probların detay tablosu,
- **Not registered:** tüm negatif sitelerin detay tablosu.

Kısa özet için `--only-used`; bölüm gizlemek için `--no-show-unknown` / `--no-all` kullanın. JSON, CSV, Markdown ve HTML raporları her durumda tüm sonuçları içerir.

---

## Doğruluk modeli ve hata kontrolleri

1. **Yetkili sinyal yoksa negatif yok.** Modüller yalnızca kesin "alınmış" / "müsait" yanıtı gördüğünde karar verir. 429, bot duvarı, captcha, beklenmeyen HTML/JSON, akış değişikliği → `unknown` (sebep kodu ile: `rate_limited`, `blocked`, `ambiguous`, `unsupported`, `timeout`, `network_error`, `module_error`…).
2. **Pozitiflerin bağımsız doğrulaması.** `--verify` (varsayılan açık) her `registered` sonucunu ikinci kez sorgular. Gravatar'da MD5 birincil, SHA-256 + farklı host ikincil doğrulayıcıdır. İkinci prob farklı karar verirse sonuç `unknown / verification_conflict` olur.
3. **Wildcard kontrol probu (varsayılan açık).** Her **pozitif** bulgu için aynı siteye `psgrctl<rastgele>@<aynı-domain>` adresi gönderilir. Uç nokta buna da "kayıtlı" derse sonuç `unknown / control_failed` olur. Kontrol probu geçerse güven +0.02 artar. `--control` bu probu negatiflere de uygular; `--no-control-positives` pozitif kontrolünü kapatır (daha hızlı).
4. **Legacy/topluluk modülleri düşük güvenlidir.**
   - `userscanner` pozitifleri 0.80, negatifleri 0.66 taban güvenle işaretlenir (`source: userscanner`).
   - `holehe` pozitifleri 0.78, negatifleri 0.64 taban güvenle işaretlenir (`source: holehe`).
   - Doğrulanamayan/bilinen güvenilmez modüller kara listededir: `office365` (wildcard Autodiscover yanıtı yanlış pozitif üretiyordu) her iki köprüde; `flickr` (uç nokta kapandı), `samsung`, `evernote`, `rocketreach` (bozuk/ölü uç noktalar) `holehe` köprüsünde.
   - Native ile aynı ada sahip topluluk modülleri otomatik atlanır; native her zaman önceliklidir.
5. **Yanlış pozitif üretmeyen özel modüller.**
   - **GitHub:** arama API'si bulanık eşleşme yapabildiği için her aday profil yeniden çekilir ve yalnızca **birebir e-posta eşleşmesi** pozitif sayılır. Ardından güncel `/email_validity_checks` akışı denenir.
   - **Discord / DevRant:** hesap oluşturmayı imkânsız kılmak için bilerek geçersiz kullanıcı adı/şifre veya boş alanlar gönderilir.
   - **Amazon / Notion / Snapchat:** engellenen veya değişen akışlar negatif değil `unknown` kabul eder.
   - **Envato:** Imperva WAF HTTP/2'yi 403 ile engellediği için modül ayrı bir HTTP/1.1 istemcisi kullanır (proxy/TLS ayarları korunur).
   - **Instagram / Pinterest / CodePen / GitHub:** 2026 itibarıyla güncel uç noktalar kullanılır; CodePen Cloudflare TLS kontrolünü `curl_cffi` ile aşar (yoksa zarifçe `unknown`).
   - **SoundCloud:** `client_id` sayfadan çıkarılır; DataDome captcha'sı `unknown / blocked` olur.
6. **Hata sınıflandırması.** Ağ hatası, zaman aşımı, 429, WAF/Cloudflare, beklenmeyen yanıt ayrı ayrı raporlanır; hiçbiri yanlışlıkla "kayıtlı değil" sayılmaz. Geçici sonuçlar önbelleğe yazılmaz.
7. **MX ön kontrolü.** Alan adının MX/A kaydı yoksa tarama `--force` olmadan durdurulur.
8. **Platform alias birleştirme.** Aynı platformu tarayan farklı isimli modüller (`chess`/`chess_com`, `twitter`/`x`) tek sonuçta birleştirilir; çelişen sonuçlar `extra.merged_from` altında şeffaf biçimde saklanır.
9. **Paketler arası yedekleme zinciri.** Aynı isimli modüller (`native → user-scanner → MailAccess → holehe`) tek bir bileşik kontrole dönüştürülür. Birincil modül `unknown`/hata verirse sıradaki paket denenir; sonuç `source` alanında gerçekte yanıt veren paketi, `extra.fallback` ise birincil modülün neden başarısız olduğunu gösterir. Pozitifler her zaman kabul edilir; ancak `holehe` gibi düşük güvenli bir yedeğin negatifi, birincil modül engellenmişken onun yerine yazılmaz (yanlış negatifi önlemek için).
10. **Canlı doğrulama testi.** Var olmayan bir test adresiyle 419 platformluk tam taramada **0 yanlış pozitif** alınmıştır; gerçek bir test adresinde (`test@gmail.com`) 100+ kayıt doğrulandı; MailAccess forum paketinde de test adresinde 17 kayıt doğrulanırken var olmayan adreste 0 kayıt bulundu. Kullanıcı adı kataloğunda var olmayan rastgele bir handle ile tarama yapılarak yanlış eşleşme olmadığı doğrulandı. **74 otomatik test** ağa çıkmadan motoru, köprüleri, ayrıştırıcıları, değerlendirmeyi ve çıktıyı doğrular.

### Güven etiketleri

| Güven | Aralık | Anlam |
|---|---|---|
| `high` | ≥ 0.80 | Güçlü, genellikle JSON tabanlı kesin sinyal |
| `medium` | 0.55–0.79 | Doğrulanamayan pozitif veya topluluk modülü sonucu |
| `low` | < 0.55 | Zayıf/çelişkili sinyal |

---

## Yerel (native) modüller — 40 adet

Her biri canlı test edilmiş uç noktalar ve kesin ayrıştırma ile:

| Kategori | Siteler |
|---|---|
| Kimlik / e-posta | `gravatar`, `microsoft`, `firefox` (Mozilla Hesabı, HTTP/2), `protonmail`, `adobe`, `behance` (Adobe ID) |
| Sosyal | `twitter` (X), `instagram`, `discord`, `pinterest`, `snapchat`, `plurk` |
| Geliştirici | `github`, `replit`, `codepen`, `codecademy`, `hackerrank`, `huggingface`, `devrant` |
| İş / CRM / serbest çalışma | `atlassian`, `hubspot`, `insightly`, `freelancer`, `coursera`, `anydo` |
| Eğlence / medya / içerik üretici | `disney`, `stremio`, `spotify`, `soundcloud`, `flickr` (kapılı) |
| Oyun / fitness / topluluk | `chess`, `myfitnesspal`, `nextdoor` |
| Alışveriş / etkinlik / hosting | `envato`, `amazon`, `eventbrite`, `neocities` |
| CMS / üretkenlik / öğrenme | `wordpress`, `notion`, `duolingo` |

**Not:** Bazı siteler veri merkezi IP'lerine bot duvarı gösterir (ör. GitHub, Replit, Amazon, Notion, Snapchat bu ortamda engelli; Chess/Instagram zaman zaman 429 döndü). Passenger bunları yanlışlıkla "kayıtlı değil" saymaz; `unknown / blocked` veya `unknown / rate_limited` olarak raporlar. Ev/ofis ağınızda ilgili modüller çalışabilir. Engellenen siteler için `--source userscanner` bazı durumlarda daha iyi sonuç verir (ör. Instagram, Pinterest, CodePen, Envato native olarak da çalışır).

---

## Opsiyonel topluluk paketleri

### `user-scanner` köprüsü (184 aktif modül, MIT)

`user-scanner` kuruluysa 213 aktif e-posta modülü taranır; native ile çakışanlar ve kara listedeki `office365` çıkarıldıktan sonra **184 platform** eklenir: `canva`, `figma`, `quora`, `stackoverflow`, `dropbox`, `facebook`, `medium`, `tumblr`, `deezer`, `quizlet`, `netflix` (hata verirse unknown), `gumroad`, `kick`, `vimeo`, `hackerone`, `hackthebox`, `rubygems`, `xda`, `etsy`, `flipkart`, `walmart`, `naturabuy`, `vivino`, `komoot`, `skyscanner`, `emirates`, `bbc`, `cnn`, `nytimes`, onlarca dil öğrenme uygulaması ve daha fazlası. Yetişkin kategorisi (`--include-adult`) 16 modül içerir.

- Kaynak etiketi: `source: userscanner`, yöntem: `community`.
- Ek alanlar (telefon, kullanıcı adı, doğrulama durumu, URL, medya) `extra` alanında raporlanır; detay sütununda özetlenir.
- Modül hatası/rate limit/WAF yanıtları `unknown`'a çevrilir, asla negatif sayılmaz.
- `--proxy` ayarı hem `curl_cffi` hem de modüllerin kendi `httpx` istemcilerine aktarılır.
- İstemezseniz `--no-userscanner` veya `--source native` kullanın.

### `holehe` köprüsü (77 modül: 18 birincil + 59 yedek)

`holehe` kuruluysa eski topluluk modülleri yüklenir; native ve `user-scanner` ile çakışanlar ile kara listedeki bozuk modüller çıkarılır. Sonuçlar `source: holehe` etiketiyle ve daha düşük güvenle gelir. `--no-holehe` ile kapatılabilir.

### `MailAccess` deklaratif spesifikasyonları (230 kontrol, MIT)

[MailAccess](https://github.com/KatrielMoses/MailAccess) (MIT) projesinin e-posta varlık kontrol spesifikasyonları gömülü olarak gelir (`passenger/data/mailaccess_email_specs.json`): **230 etkin, intrusive olmayan kontrol** (131 XenForo forumu, Steam, edX, Evernote, RocketReach, Femometer, My Period Tracker ve diğerleri). Bunların 137'si yeni platform, 93'ü diğer paketlerde zaten bulunan isimler için güncel/alternatif kontroldür.

Spesifikasyon motoru:
- Prefetch + token çıkarma (regex, before/after, cookie; boş `_xfToken` kabul edilir), form/json/raw gövde, `exists` / `absent` / `rate_limited` / `inconclusive` verdict eşlemesi.
- **Çok dilli XenForo login oracle'ı:** JSON içine gömülü HTML (`html.content`, `templateHtml`, `errors`) çözülür; İngilizce, Rusça, Ukraynaca, Fince, Vietnamca, İspanyolca, Fransızca, İtalyanca, Portekizce, Lehçe, Hollandaca, Çekçe/Slovakça, Almanca, Arapça, Türkçe, Endonezce, Çince ve Japonca "kullanıcı bulunamadı" / "şifre yanlış" mesajları ayrıştırılır.
- **Yönlendirme koruması:** 301/302/307/308 yanıtlarında POST gövdesi korunarak hedef URL'ye aynı metotla tekrar gidilir.
- **Sertleştirme:** HTTP 200 dönen bot/captcha sayfaları da challenge sayılır; yalnızca HTTP durum koduna dayanan kurallar boş veya JSON olmayan gövdede uygulanmaz (yanlış pozitif/negatif önleme).
- Standart istek 403/challenge'a takılırsa `curl_cffi` tarayıcı taklidiyle yeniden denenir.
- Kaynak etiketi `source: mailaccess`; `--no-mailaccess` veya `--source native` ile kapatılabilir.

---

## Alan adı istihbaratı (RDAP + DNS)

Her taramada MX kayıtlarının yanı sıra alan adının kamuya açık kayıt bilgileri toplanır (`--no-mx-check` bu adımı da atlar):

- **RDAP:** kayıt tarihi, yaş (gün/yıl), son değişiklik, bitiş tarihi, registrar, alan adı durumları, nameserver'lar, DNSSEC imzası. `rdap.org` üzerinden TLD'nin RDAP servisine sorgu atılır; servis yoksa zarifçe boş kalır.
- **DNS:** SPF kaydı (`v=spf1`), DMARC kaydı ve politikası (`p=none/quarantine/reject`), NS kayıtları.
- Bu veriler ön kontrol panelinde, JSON `intel.dns` / `intel.rdap` alanlarında, HTML ve Markdown raporlarında gösterilir; assessment hesaplamasında (genç alan adı, DMARC eksikliği/`p=none`) kullanılır.

Örnek:

```text
domain: registered 1995-08-13 (31.3y ago) · registrar MarkMonitor Inc. · expires 2027-08-12
DNS: SPF ✓ · DMARC ✓ none · DNSSEC ✗ · NS ns1.google.com (+3)
```

---

## Değerlendirme (Assessment) — korelasyon, skor ve öneriler

`analysis.py` kayıtlı hesaplardan açıklanabilir bir değerlendirme üretir; JSON'da `assessment`, terminal/HTML/Markdown'da **Assessment** bölümü olarak yer alır:

- **Korelasyonlar:** Bulgu gruplarında (kullanıcı adı, görünen ad, telefon, avatar, bağlı hesap) 2+ platformda tekrarlanan değerler; kaç sitede geçtiği ve hangi siteler olduğuyla listelenir. `identity_link` (`strong` / `partial` / `weak` / `none`) bu örtüşmeye göre hesaplanır.
- **Maruziyet skoru (0–100):** Tamamen şeffaf bir sezgisel puanlamadır; her puan `factors` listesinde gerekçesiyle görünür:
  - *Account spread* (0–25): onaylı hesap sayısı,
  - *Sensitive categories* (0–25): finans, kimlik, iş, sosyal, alışveriş, yetişkin, geliştirme… ağırlıkları,
  - *Recovery / linked identifiers* (0–16): telefon ipucu, alternatif e-posta, bağlı hesap,
  - *Breach exposure (HIBP)* (0–20): `--breaches` ile sorgulandıysa ihlal sayısı,
  - *Domain hygiene* (0–15): disposable/rol hesabı, 1 yaşından genç alan adı, SPF/DMARC eksikliği.
  - Seviyeler: `low` (<15), `moderate` (<35), `elevated` (<60), `high` (≥60). Doğrulanmamış pozitif oranı %20'yi geçerse assessment güveni `medium` olur.
- **Zaman çizelgesi:** Bulunan hesap oluşturulma tarihleri kronolojik listelenir.
- **Öneriler:** İhlal varsa şifre/MFA, doğrulanmamış pozitiflerin elle incelenmesi, kurtarma bilgilerinin sıkılaştırılması, genç alan adı/DMARC uyarıları, yüksek hesap yayılımında alias kullanımı gibi somut adımlar.

Bu skor bir gerçeklik hükmü değil, yalnızca listelenen faktörlere dayanan bir önceliklendirme aracıdır.

---

## Bulgu zenginleştirme — “Discovered details”

Kayıtlı hesaplardan elde edilen tüm metadata `findings` başlığı altında toplanır. Değerler büyük/küçük harf duyarsız tekilleştirilir ve hangi sitelerden geldiği kaydedilir:

| Grup | Kaynak örnekleri |
|---|---|
| `usernames` | Gravatar `preferredUsername`, GitHub `login`, Duolingo `username`, username paketi handle'ları |
| `display_names` | Gravatar `formatted`, Pinterest/TikTok/YouTube isimleri, holehe `FullName` |
| `emails` | holehe `emailrecovery`, modül `other_emails` / `recovery_email` |
| `phones` | holehe `phoneNumber`, Allen/Vedantu telefon ipuçları, kullanıcı adı profillerindeki telefonlar |
| `profile_urls` | GitHub, Duolingo, TikTok, Steam, Pinterest profilleri, Gravatar `urls` |
| `avatars` | Gravatar, GitHub, Steam, TikTok, Pinterest, YouTube avatarları |
| `locations`, `bios` | Gravatar `currentLocation`/`aboutMe`, GitHub `bio`/`location`, TikTok bio |
| `created_dates` | GitHub `created_at`, Proton PGP anahtar tarihi, holehe oluşturulma tarihi |
| `linked_accounts` | Gravatar'a bağlı doğrulanmış hesaplar (domain + kullanıcı adı + URL) |
| `details` | `entity_type: teacher`, `account_status: locked`, `followers: 111900`, `login_method: password`, `subscription_status: unsubscribed`… |

Bu bilgiler:
- terminalde `Discovered details` panelinde (grup başına ilk 6 değer + kaynak),
- JSON raporunda `findings` nesnesi olarak (tam liste, kaynaklar dahil),
- HTML raporda tıklanabilir/aranabilir rozetler halinde,
- Markdown raporunda `## Discovered details` bölümünde,
- CSV'de her satırın `extra_json` alanında
yer alır. Gravatar bulunduğunda profil JSON'undaki bağlı hesaplar, telefonlar, bağlantılar ve fotoğraflar da çekilir.

---

## Kullanıcı adı pivotu — 3.588 ek platform

E-posta adresinin yerel kısmı (`ad.soyad+etiket@…` → `ad.soyad`, `adsoyad`), kanonik hali ve **e-posta taramasında keşfedilen kullanıcı adları** (ör. Gravatar/Duolingo/GitHub kullanıcı adları), `user-scanner` (2.274) ve MailAccess doğrulanmış username kataloğu (1.314 yeni platform) birleşiminden oluşan **3.588 platformluk** kataloğa karşı taranır. MailAccess girdileri domain bazında `user-scanner` ile çakışmayacak şekilde tekilleştirilir; `status_code`, `message`, `json` ve `response_url` algılama tipleri, WAF/challenge guard'ı ve genel sayfa (non-discriminating URL) reddi uygulanır. Bu, **dolaylı** bir sinyaldir: bir handle başkasına ait olabilir; bu yüzden:

- e-posta sonuçlarından ayrı bölümde gösterilir (`Username-derived profiles`),
- güven katsayısı 0.68'dir (`source: username`),
- `--verify` / kontrol probu e-posta sonuçlarına uygulanır, username hit'leri doğrudan "kayıtlı e-posta" sayılmaz,
- hit'lerden profil URL'si, görünen ad, avatar, bio, takipçi sayısı, hesap tarihi gibi bilgiler `findings` paneline eklenir.

Kullanım:

```bash
# E-posta taramasından sonra otomatik pivot (yerel kısım + keşfedilen handle'lar, en fazla 3)
passenger scan kullanici@example.com --usernames --only-used

# Kategoriyle sınırlayarak hızlı pivot
passenger scan kullanici@example.com --usernames --username-categories development,social

# Doğrudan kullanıcı adı taraması (3.588 site, ~2-3 dk, eşzamanlılık 40)
passenger username kullaniciadi
passenger username kullaniciadi --sites github,instagram,reddit,steam,telegram
passenger username kullaniciadi --include-adult --categories social,community
```

Yetişkin kategorisi (25 modül) varsayılan olarak hariçtir. Tam username taraması 3.588 siteyi kapsar ve ağ hızına göre 2–3 dakika sürebilir; `--sites`, `--skip` ve `--categories` ile süre kısaltılabilir. `passenger modules --kind username` tüm username platformlarını listeler.

---

## Yeni site ekleme

### 1) Kod yazmadan — deklaratif JSON

`./sites.d/`, `~/.config/passenger/sites.d/` veya `--sites-dir DIR` altındaki `*.json` dosyaları otomatik yüklenir. Örnek (`examples/chess_declarative.json`):

```json
{
  "name": "chess_example",
  "domain": "chess.com",
  "category": "gaming",
  "method": "availability_api",
  "description": "Chess.com e-posta müsaitlik uç noktası",
  "base_confidence": 0.95,
  "request": {
    "method": "GET",
    "url": "https://www.chess.com/callback/email/available",
    "params": {"email": "{email}"},
    "headers": {"Accept": "application/json"}
  },
  "rules": {
    "registered":     [{"status": [200, 226], "json_path": "isEmailAvailable", "equals": false}],
    "not_registered": [{"status": 200,      "json_path": "isEmailAvailable", "equals": true}]
  }
}
```

- Şablon değişkenleri: `{email}`, `{email_lower}`, `{email_url}`, `{local}`, `{domain}`, `{md5}`, `{sha256}` (URL, params, headers, json ve data içinde çalışır).
- Koşul anahtarları: `status`, `json_path` + (`equals`, `not_equals`, `in`, `contains`, `regex`, `exists`, `truthy`), `body_contains`, `body_not_contains`, `body_regex`.
- Bir kural seti, koşul sözlüklerinden oluşan bir liste (hepsi AND) veya liste listesi (herhangi biri OR) olabilir.
- Eşleşmeyen yanıtlar otomatik olarak `unknown` döner; 429 / bot duvarı / 5xx yanıtları motor tarafından `unknown` yapılır.

Deneyin:

```bash
passenger scan test@gmail.com --sites-dir examples --sites chess_example --only-used
```

### 2) Python eklentisi

`--plugins PATH` ile bir dosya veya klasör yükleyin (`examples/plugin_example.py`):

```python
from passenger.registry import site

@site("site_adi", "site.com", "social", "availability_api", "Açıklama", base_confidence=0.92)
async def site_adi(ctx):
    r = await ctx.client.get("https://site.com/api/email-available", params={"email": ctx.email})
    if (blocked := ctx.guard(r, what="Site")):
        return blocked
    data = ctx.json(r) or {}
    if data.get("taken") is True:
        return ctx.registered("hesap var", confidence=0.92, evidence="site:taken=true")
    if data.get("taken") is False:
        return ctx.not_registered("hesap yok", confidence=0.9, evidence="site:taken=false")
    return ctx.unknown("beklenmeyen yanıt", reason="ambiguous")
```

---

## CLI referansı (özet)

| Seçenek | Açıklama |
|---|---|
| `--only-used` | Yalnızca kayıtlı sonuçları göster |
| `--show-unknown` | Engellenen/belirsiz probları sebep ve detaylarıyla listele |
| `--all` | Negatifleri de listele |
| `--min-confidence N` | Bu güvenin altındaki pozitifleri gizle |
| `--verify / --no-verify` | Pozitif doğrulama (varsayılan açık) |
| `--verify-negatives` | Negatifleri de doğrula |
| `--control` | Wildcard kontrol probunu negatiflere de uygula |
| `--control-positives / --no-control-positives` | Pozitiflerde otomatik wildcard kontrolü (varsayılan açık) |
| `--paranoid`, `--deep` | Doğrulama + negatif doğrulama + tüm kontrol probları + 2 tekrar |
| `--usernames` | E-posta taramasından sonra kullanıcı adı pivotu çalıştır |
| `--username-categories`, `--username-concurrency` | Pivot kategorileri / iş parçacığı sayısı (varsayılan 40) |
| `passenger username HANDLE ...` | 3.588 sitelik username taraması (`--sites`, `--skip`, `--categories`, `--include-adult`, `-o`, `--json`) |
| `passenger modules --kind email\|username\|all` | E-posta veya username platform kataloğunu listele |
| `--only-used` | Yalnızca kayıtlı sonuçları göster (standart çıktı tüm sonuçları gösterir) |
| `--no-show-unknown`, `--no-all` | Standart çıktıda bilinmeyen / negatif bölümlerini gizle |
| `--include-intrusive` | Kapılı intrusive kontrolleri aç (ör. Flickr parola sıfırlama) |
| `--aliases` | Gmail nokta/+etiket ve plus-alias kanonik varyantlarını da tara |
| `--source all\|native\|declarative\|mailaccess\|plugin\|userscanner\|holehe` | Modül kaynakları |
| `--no-mailaccess`, `--no-userscanner`, `--no-holehe` | İlgili paketi yükleme |
| `--sites`, `--skip`, `--categories`, `--exclude-categories` | Site/kategori filtreleri |
| `--include-adult` | Yetişkin siteleri dahil et (varsayılan hariç) |
| `--sites-dir DIR`, `--plugins PATH` | Deklaratif/eklenti dizinleri (tekrarlanabilir) |
| `--concurrency`, `--per-host`, `--host-delay`, `--timeout`, `--retries` | Ağ politikası |
| `--proxy`, `--user-agent`, `--no-http2`, `--insecure` | Ağ/proxy ayarları |
| `--cache / --no-cache`, `--cache-ttl`, `--refresh`, `--clear-cache` | Önbellek |
| `--no-mx-check`, `--force` | MX ön kontrolünü atla / uyarıya rağmen devam et |
| `--breaches`, `--hibp-key` | HIBP ihlal sorgusu (`HIBP_API_KEY` ortam değişkeni) |
| `-o FILE`, `--format json\|csv\|md\|html`, `--json`, `--html FILE`, `--csv FILE`, `--md FILE` | Rapor çıktıları |
| `--fail-on-registered` | Kayıtlı hesap bulunursa çıkış kodu 2 |
| `--no-color`, `--quiet`, `--no-progress` | Görünüm |

**Çıkış kodları:** `0` başarılı · `1` hata/geçersiz hedef · `2` `--fail-on-registered` eşleşti · `130` kesinti.
**Çoklu e-posta:** `passenger scan a@x.com b@y.com -o rapor.json` → `rapor_a.json`, `rapor_b.json`. `--json` ile birden fazla rapor JSON dizisi olarak basılır.

---

## Mimari

```text
passenger/
├── cli.py                 # argparse tabanlı komut satırı, ilerleme çubuğu, filtreler
├── engine.py              # asyncio tarama motoru: semaphore, retry, doğrulama, kontrol probu
├── http.py                # nazik transport: host başına semaphore + gecikme/jitter, HTTP/2, proxy
├── impersonate.py         # opsiyonel curl_cffi tarayıcı taklidi (oturum + proxy)
├── registry.py            # @site / @verifier kaydı, modül keşfi, fallback zinciri (compose_fallback_entry)
├── context.py             # CheckContext: registered/not_registered/unknown, guard(), json()
├── models.py              # Status, Outcome, SiteSpec, CheckResult, ScanReport
├── preflight.py           # e-posta doğrulama, MX, sağlayıcı, disposable, rol, alias
├── intel.py               # Gravatar profili + HIBP ihlal sorgusu
├── cache.py               # SQLite önbelleği (hash'lenmiş anahtarlar; geçici sonuçlar yazılmaz)
├── declarative.py         # JSON site tanımları ve kural motoru
├── bridge_userscanner.py  # user-scanner e-posta köprüsü + kara liste
├── bridge_mailaccess.py   # MailAccess deklaratif e-posta spesifikasyon motoru (230 kontrol, çok dilli login oracle)
├── bridge_usernames.py    # username kataloğu (user-scanner + MailAccess) + pivot motoru
├── bridge_mailaccess_usernames.py  # MailAccess doğrulanmış username kullanıcı adı probları
├── bridge_holehe.py       # holehe legacy köprüsü + kara liste
├── findings.py            # kayıtlı hesaplardan yapılandırılmış kimlik bilgisi çıkarımı
├── analysis.py            # korelasyon, açıklanabilir maruziyet skoru, öneriler
├── output.py              # Rich terminal çıktısı, JSON/CSV/MD/HTML dışa aktarma
├── modules/               # 39 native site modülü (15 kategori dosyasında)
└── data/                  # disposable alan adları + MailAccess e-posta & username spesifikasyonları
```

### Testler

```bash
cd ~/Passenger
.venv/bin/python -m pytest -q     # 74 test
```

Testler ağa çıkmaz; `httpx.MockTransport` ve sahte modüllerle doğruluk mantığını, doğrulama/kontrol problarını, köprüleri, ayrıştırıcıları ve çıktıyı doğrular.

---

## Sık “eksik” görünen platformlar ve durumları

Bir e-posta taramasında bazı büyük platformların görünmemesi veya `unknown` dönmesi, modülün hiç olmamasından değil çoğunlukla platformun kendi korumasından kaynaklanır:

| Platform | Durum | Açıklama |
|---|---|---|
| **GitHub** | Modül var (`native`) | Public profil e-postası birebir eşleşirse kayıt döner. E-posta gizliyse `/signup` e-posta doğrulama uç noktası gerekir; bu uç nokta veri merkezi IP'lerine DataDome 403 gösterir. Ev ağı/proxy ile çalışır; bu ortamda `unknown / blocked` doğru sonuçtur. |
| **Flickr** | Modül var (`native`, kapılı) | Eski `user-scanner` Flickr modülü Cognito SignUp yanıtına bakıyordu ve artık **her adrese “müsait”** diyordu (yanlış negatif). Kaldırıldı. Yerine Cognito `ForgotPassword` tabanlı gerçek oracle eklendi: varsa hesap kodu gönderir, yoksa `UserNotFoundException` döner. E-posta gönderdiği için `--include-intrusive` arkasında kapılıdır (`passenger scan ADRES --sites flickr --include-intrusive`). |
| **LinkedIn** | Desteklenmiyor | Otomatik password-reset istekleri 999 anti-bot sayfası döndürüyor; ayrıca güncel reset akışı hesap varlığını her durumda aynı mesajla gizleyebiliyor. Güvenilir, non-intrusive bir e-posta varlık API'si yok; yanlış sonuç üretmemek için eklenmedi. |
| **TryHackMe** | Desteklenmiyor | Kayıt uç noktası (`/api/v2/auth/signup`) reCAPTCHA zorunlu kılıyor; e-posta varlığını sorgulayan ayrı bir public API yok. Kullanıcı adı biliniyorsa `passenger username <handle>` ile profil taranabilir. |
| **Amazon / Notion / Snapchat** | Modül var | Veri merkezi IP'sinde bot duvarı/akış değişikliği nedeniyle `unknown` döner. Fallback zinciri artık `holehe` gibi düşük güvenli bir yedeğin negatifini birincil `blocked` sonucunun üzerine yazmaz; bu yüzden Amazon bu ortamda dürüstçe `unknown` kalır. |
| **Reddit, Twitch, TikTok, Apple, PayPal** | Desteklenmiyor | Bu platformların herkese açık, captcha'sız ve yan etkisiz bir e-posta varlık sorgusu yok; güvenilir olmayan uç noktalar eklenmedi. |

`--include-intrusive` yalnızca açıkça parola sıfırlama e-postası gönderebilecek kontrolleri etkinleştirir (şu an Flickr). Varsayılan taramada bu tür modüller devre dışıdır ve sonuç `unknown` olarak gerekçesiyle görünür.

---

## Neden “unknown” sonuçlar var?

Passenger doğruluk-öncelikli çalışır: bir site **kesin** "kayıtlı" veya "kayıtlı değil" sinyali vermiyorsa sonuç `unknown` olur; asla tahminle negatife çevrilmez. Var olmayan bir test adresiyle 419 platformluk güncel taramanın dağılımı:

| Durum | Önce (v1.4) | Son tam tarama (v1.5+) |
|---|---:|---:|
| `not_registered` | 206 | **256** |
| `unknown` | 208 | **161** |
| `error` | 5 | **2** |
| Yanlış pozitif (test adresinde) | 0 | **0** |

`unknown` nedenlerinin dağılımı (`--show-unknown`, Markdown ve JSON `unknown_reasons` alanında görünür):

- **`blocked` (55):** Cloudflare/DataDome/Imperva WAF'ları veri merkezi IP'sini 403 ile engelliyor.
- **`rate_limited` (29):** Site veya modül 429/rate-limit döndürüyor (ör. Pinterest, Chess, HubSpot, bazı forumlar).
- **`ambiguous` (27):** Site yanıt verdi ama hiçbir kesin işarete uymuyor (yeni captcha türü, farklı HTML, boş gövde).
- **`module_error` (25):** Topluluk modülünün beklediği alan/CSRF bulunamadı (Turnstile, GraphQL hatası, değişmiş HTML).
- **`unsupported` (15):** Prefetch token'ı çıkarılamadı veya akış tamamen değişmiş (ölü vBulletin forumları, Snapchat).
- **`network_error` (11):** Bu ağda DNS hatası, SSL sertifika müdahalesi veya zaman aşımı.

**v1.5'te unknown'u azaltmak için yapılanlar:** XenForo'nun JSON sarmalı hata mesajlarını çözme + 18 dilde login oracle'ı, boş `_xfToken` desteği, POST koruyan redirect takibi, HTTP 200 challenge tespiti, yalnızca durum koduna dayanan kuralların JSON gövde şartına bağlanması ve paketler arası fallback zinciri (test adresinde 14 sonuç, probe'da da 14 sonuç birincil modül yerine yedekten çözüldü). MailAccess paketinde unknown 94 → ~82-90 aralığına, not_registered 43 → ~98'e yükseldi; test adresinde MailAccess kayıtları 17 → 45'e çıktı (tamamı doğrulama/kontrol probundan geçti).

**Kalan unknown'lar neden düşmüyor?** Çünkü (1) tarama veri merkezi IP'sinden yapılıyor; birçok site bu IP'leri bot olarak engelliyor, (2) bazı eski topluluk modülleri/forumlar ölü veya bot korumalı, (3) site gerçekten belirsiz/boş yanıt veriyor. Ev ağı/residential proxy (`--proxy`), yerel SSL müdahalesi için `--insecure` ve düşük `--concurrency` ile `blocked`/`network_error` oranı ciddi biçimde düşer.

---

## Sınırlamalar ve şeffaflık---

## Sınırlamalar ve şeffaflık

- **Bot duvarları ve rate limitler:** Bazı siteler veri merkezi IP'lerini engeller. Sonuç `unknown` olur; bu bir hata değil, doğruluk korumasıdır. Ev ağı, daha düşük `--concurrency` veya `--proxy` başarıyı artırabilir.
- **Uç nokta değişiklikleri:** Siteler akışlarını değiştirebilir. Passenger tanımadığı yanıtı negatif saymaz; `unsupported`/`ambiguous`/`module_error` döner. Modüller güncel tutulmalıdır.
- **Topluluk paketleri:** `user-scanner`, `holehe` ve MailAccess spesifikasyonları kendi lisanslarına tabidir; Passenger bunları düşük güven etiketiyle ve doğrulama/kontrol problarıyla sunar. En yüksek güven için `--source native --paranoid` kullanın.
- **Assessment skoru:** Sezgisel ve açıklanabilir bir önceliklendirme puanıdır; hukuki/güvenlik açısından kesin bir risk hükmü değildir. Faktörler ve puanları raporda açıkça listelenir.
- **RDAP/DNS:** Bazı TLD'lerde RDAP servisi bulunmayabilir veya DNS kayıtları eksik olabilir; bu durumda ilgili alanlar boş kalır ve skor etkilenmez.
- **Username pivotları:** Kullanıcı adı eşleşmeleri e-posta kaydını kanıtlamaz; ayrı ve düşük güvenli bölümde raporlanır. Tam username taraması 3.588 siteyi kapsadığı için 2–3 dakika sürebilir; kategori/site filtreleriyle hızlandırılabilir.
- **Hesap oluşturma yasağı:** Modüller asla gerçek hesap oluşturmayı hedeflemez; kayıt uç noktası kullanan modüller bilerek geçersiz/boş kimlik bilgileri gönderir.
- **Önbellek davranışı:** Rate limit, bot duvarı, zaman aşımı, ağ hatası ve kontrol probu gibi geçici sonuçlar önbelleğe yazılmaz; sonraki taramada yeniden denenir. Kesin sonuçlar (`registered` / `not_registered` / doğrulanmış `unknown`) TTL boyunca önbellekten gelir.
- **Hukuki/etik kullanım:** Yalnızca yetkili olduğunuz adresleri tarayın. Bu araç bir kişiyi hedef almadan, hesap güvenliği/OSINT araştırması ve kendi dijital ayak izinizi denetlemek için geliştirilmiştir.

## Teşekkür

- [user-scanner](https://github.com/kaifcodec/user-scanner) — MIT lisanslı, 210+ aktif e-posta modülü ve tarayıcı taklidi yaklaşımı.
- [holehe](https://github.com/megadose/holehe) — opsiyonel legacy modül paketi.
- [MailAccess](https://github.com/KatrielMoses/MailAccess) (MIT) — 230 deklaratif e-posta varlık kontrolü (forumlar, Steam, edX, Femometer, My Period Tracker vb.) ve çok dilli login-oracle yaklaşımı.
- [curl_cffi](https://github.com/lexiforest/curl_cffi) — tarayıcı TLS parmak izi taklidi.
- [disposable-email-domains](https://github.com/disposable-email-domains/disposable-email-domains) — geçici alan adı listesi.
- Açık kaynak OSINT topluluğu (blackbird, OSINTsweep ve diğerleri) — bazı genel uç nokta teknikleri için ilham; Passenger kodu ve doğruluk motoru bu projeye aittir.
