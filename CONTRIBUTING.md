# Katkı Rehberi

Proomops Agent'a katkı vermek istediğiniz için teşekkürler. Bu belge, katkıların nasıl hazırlanacağını ve hangi kurallara uyulacağını anlatır.

## Başlamadan önce

- **Güvenlik açıklarını** issue olarak açmayın; [SECURITY.md](SECURITY.md) içindeki özel bildirim yolunu kullanın.
- Büyük değişikliklerden (yeni aksiyon türü, protokol değişikliği, yeni bağımlılık) önce bir issue açıp yaklaşımı tartışın.
- Issue ve pull request'ler Türkçe veya İngilizce yazılabilir. Belgeler ve kod yorumları Türkçe, kod tanımlayıcıları İngilizcedir.

## Geliştirme ortamı

Gereksinimler: Go 1.27 ve golangci-lint v2.

Bir pull request açmadan önce şu komutların hepsi temiz geçmelidir (CI aynılarını çalıştırır):

```sh
go build ./...
go vet ./...
go test -race ./...
golangci-lint run
govulncheck ./...
```

## Kod kuralları

- `gofmt` / `goimports` biçimlendirmesi zorunludur.
- Yalnızca standart kütüphane tercih edilir. Yeni bir dış bağımlılık, güvenlik ve bakım gerekçesiyle birlikte önerilmelidir; ajan kullanıcı sunucusunda ayrıcalıklı işlere aracılık ettiği için bağımlılık yüzeyi küçük tutulur.
- Her davranış değişikliği birim testiyle gelir. Güvenlikle ilgili kodda (zarf doğrulama, izin listesi, parametre kuralları) olumsuz durum testleri de beklenir: sahte imza, tekrar saldırısı, süresi dolmuş zarf, izin listesi dışı aksiyon.
- Gizli değerler (kurulum token'ı, özel anahtarlar, komut çıktısı) asla günlüğe yazılmaz.
- Ajan hiçbir zaman dinleyen port açmaz ve Cloud'dan gelen bir isteğe dayanarak yetkili cihaz listesini veya yerel izin listesini değiştirmez.

## Protokol değişiklikleri

`protocol` paketi Proomops Cloud tarafından da kullanılır. Bu paketteki değişiklikler için:

- Aynı `protocol.Version` içinde yalnızca isteğe bağlı (`omitempty`) yeni alan eklenebilir.
- Alan silmek, yeniden adlandırmak veya anlamını değiştirmek `protocol.Version` artışı gerektirir ve pull request açıklamasında geçiş planı bulunmalıdır.
- İmzalanan baytlar (komut zarfı, sonuç) aktarım sırasında yeniden kodlanmaz; bu özelliği koruyan testler silinmez.

## Commit ve pull request

- Commit mesajı kısa bir özet satırıyla başlar; ilgiliyse görev numarası öne yazılır (ör. `M4-AJN-09: Zarf doğrulama sırası`).
- Her pull request tek bir konuya odaklanır ve CI'dan geçmiş olmalıdır.
- En az bir bakımcı onayı olmadan birleştirme yapılmaz.

## Lisans

Bu depoya gönderdiğiniz katkılar, Apache License 2.0'ın 5. maddesi uyarınca projenin lisansıyla ([LICENSE](LICENSE)) lisanslanmış sayılır.
