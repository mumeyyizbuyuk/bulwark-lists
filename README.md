# bulwark-lists

[Bulwark](https://github.com/mumeyyizbuyuk/bulwark) Android güvenlik uygulamasının
firewall'u için her gün derlenen alan adı engelleme listeleri.

Güncel durum: [STATUS.md](STATUS.md). Dosyalar `lists` sürümündedir.

| Dosya | İçerik |
|---|---|
| `threat.bwl` | Zararlı yazılım, oltalama, dolandırıcılık ve casus yazılım sunucuları |
| `trackers.bwl` | İzleyici ve reklam sunucuları (uygulamada isteğe bağlı) |
| `manifest.json` | Dosyaların SHA-256 özetleri, kayıt sayıları, kaynak durumu |
| `manifest.sig` | `manifest.json` için ECDSA P-256 / SHA-256 imzası (`signing-pub.pem` ile doğrulanır) |

## Kaynaklar ve lisanslar

| Kaynak | Liste | Lisans |
|---|---|---|
| [HaGeZi Threat Intelligence Feeds (medium)](https://github.com/hagezi/dns-blocklists) | threat | GPL-3.0 |
| [USOM zararlı bağlantılar](https://www.usom.gov.tr/adres) (erişilemezse [açık ayna](https://github.com/elliotwutingfeng/USOM-Blocklists), BSD-3) | threat | Kamuya açık liste |
| [AssoEchap stalkerware-indicators](https://github.com/AssoEchap/stalkerware-indicators) | threat | CC-BY 4.0 |
| [HaGeZi Light](https://github.com/hagezi/dns-blocklists) | trackers | GPL-3.0 |

Derlenen listeler kaynaklarının lisanslarına tabidir; bu depodaki derleme betiği ve
derlenmiş listeler GPL-3.0 ile dağıtılır. Bu proje anılan kaynakların hiçbiriyle
bağlantılı değildir.

## Nasıl derlenir

`build.py` kaynakları indirir, alan adlarını ayıklar ve şu kuralları uygular:

- Belirli bir sayfayı gösteren kayıtlar (ör. `site.com/odeme/giris`) atlanır; yalnızca
  alan adının tamamı zararlı olarak bildirilmişse engellenir.
- IP adresleri atlanır (DNS tabanlı firewall IP engelleyemez).
- `safe-tree.txt` içindeki alan adları ve alt alan adları asla engellenmez.
- `safe-exact.txt` içindeki paylaşımlı barındırma alan adlarının kendisi engellenmez,
  alt alan adları engellenebilir.
- Bir kaynak indirilemezse son başarılı kopyası kullanılır.
- Zararlı listesi 50.000 kayıttan küçük çıkarsa hiçbir şey yayınlanmaz.

Biçim (`.bwl`): `BWL1` + kayıt sayısı (uint32, büyük uçlu) + kayıt başına 8 bayt. Her
kayıt, küçük harfli alan adının SHA-256 özetinin ilk 8 baytıdır; kayıtlar işaretsiz
sıralıdır.

Yanlış engellenen bir alan adı için `safe-tree.txt` ya da `safe-exact.txt` dosyasına
ekleme yapılır.

## İmza

İmza anahtarı ilk derlemede GitHub Actions içinde üretilir. Özel anahtar
(`signing-key.enc.pem`) AES-256 ile şifreli olarak bu depoda durur; parolası yalnızca
`LISTS_KEY_PASS` adlı Actions secret'ındadır. Uygulama `signing-pub.pem` içindeki açık
anahtarı kendi içinde taşır ve imzası doğrulanmayan listeyi kullanmaz.
