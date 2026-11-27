# Güvenlik Politikası

Proomops Agent, kullanıcı sunucularında komut çalıştırabilen bir yazılımdır. Güvenlik açıklarını ciddiye alıyoruz ve sorumlu bildirimi teşekkürle karşılıyoruz.

## Açığı nasıl bildiririm?

**Lütfen güvenlik açıklarını herkese açık issue, tartışma veya pull request olarak paylaşmayın.**

Bildirimleri GitHub'ın özel güvenlik bildirimi özelliğiyle yapın:

1. Bu deponun **Security** sekmesine gidin.
2. **Report a vulnerability** düğmesiyle özel bir bildirim açın.

Bildirimde mümkünse şunlar bulunsun:

- Etkilenen sürüm veya commit
- Açığın türü ve olası etkisi (ör. imza doğrulamasının atlanması, izin listesi dışı komut çalıştırma, yetki yükseltme)
- Yeniden üretme adımları veya kavram kanıtı
- Biliniyorsa önerilen düzeltme

Bildirimler Türkçe veya İngilizce yapılabilir.

## Süreç

| Adım | Hedef süre |
|---|---|
| Bildirimin alındığının onayı | 3 iş günü |
| İlk değerlendirme ve önem derecesi | 10 iş günü |
| Düzeltme ve koordineli açıklama | Önem derecesine göre; bildirenle birlikte belirlenir |

Düzeltme yayımlandıktan sonra, isterseniz sürüm notlarında adınızla teşekkür ederiz.

## Kapsam

Kapsamda:

- Bu depodaki kod: ajan ikili dosyası ve `protocol` paketi
- Komut zarfı doğrulaması (imza, yetkili cihaz listesi, süre, nonce, izin listesi, parametre kuralları, köken)
- Ajanın Cloud ile iletişimi (mTLS, WebSocket)
- Kurulum betiği ve paketlerin imza doğrulaması

Kapsam dışında:

- Proomops Cloud servisi ve Proomops uygulamaları (bu depoda değildir; bu tür bulguları da aynı kanaldan bildirebilirsiniz, ilgili ekibe iletilir)
- Kullanıcının kendi `actions.yaml` dosyasında tanımladığı komutların kendisinden doğan riskler
- Hizmet engelleme amaçlı yük testleri ve sosyal mühendislik

## Desteklenen sürümler

Ajan henüz yayımlanmadı (M4 geliştirmesi sürüyor). İlk sürümden sonra yalnızca en güncel küçük sürüm güvenlik düzeltmesi alır.
