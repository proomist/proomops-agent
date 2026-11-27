# proomops-agent

Proomops için kullanıcının sunucusunda çalışan, **isteğe bağlı** ve açık kaynak (Apache-2.0) ajan.

Ajan, Proomops Cloud'a yalnızca dışa doğru (mTLS + WebSocket) bağlanır; sunucuda dinleyen port açmaz. Yalnızca kullanıcının cihazında imzalanmış ve sunucudaki yerel izin listesinde (`/etc/proomops-agent/actions.yaml`) bulunan aksiyonları çalıştırır. Cloud ajana cihaz ekleyemez, komut üretemez ve komutu değiştiremez.

> **Durum (27 Kasım 2026):** M4 geliştirmesi sürüyor. Kayıt, Cloud bağlantısı, metrik toplama, imzalı komut doğrulama ve çalıştırma, HPKE çıktı şifreleme ve sudoers üretimi kodda var; Cloud ajan geçidi (M4-GW) henüz olmadığı için uçtan uca denenmedi. systemd birimi, kurulum betiği ve paketler yok. Bilinen güvenlik açıkları kapanmadan ajan üretimde kullanılamaz; ayrıntı `proomops-apple/docs/09` (M4-AJN).

## Depo yapısı

| Yol | İçerik |
|---|---|
| `cmd/proomops-agent` | Giriş noktası: `run`, `enroll`, `devices authorize/list/revoke`, `sudoers`, `uninstall`, `version`, `help` |
| `protocol` | Ajan–Cloud protokolünün sürümlü mesaj tipleri. Proomops Cloud bu paketi içe aktarır. |
| `internal/config` | Ajan yapılandırması (ortam değişkenleri) ve yerel izin listesi `actions.yaml` ayrıştırıcısı |
| `internal/crypto` | Ajan imza anahtarı, P-256 x963 dönüşümleri, HPKE çıktı şifreleme |
| `internal/enroll` | Tek kullanımlık token ile kayıt ve istemci sertifikası |
| `internal/transport` | Cloud'a dışa doğru mTLS WebSocket bağlantısı, kalp atışı ve metrik gönderimi |
| `internal/executor` | İmzalı komut zarfı doğrulama ve kabuksuz çalıştırma |
| `internal/metrics` | `/proc`, `df`, `systemctl`, `docker` çıktılarından metrik toplama |
| `internal/store` | Yetkili cihaz listesi ve nonce deposu |
| `internal/sudoers` | İzinli aksiyonlar için sudoers kuralı üretimi |

## Geliştirme

Gereksinimler: Go 1.27, [golangci-lint](https://golangci-lint.run) v2.

```sh
go build ./...
go vet ./...
go test -race ./...
golangci-lint run
govulncheck ./...      # go install golang.org/x/vuln/cmd/govulncheck@latest
go run ./cmd/proomops-agent version
```

Desteklenen hedefler (planlanan): Ubuntu 22.04/24.04, Debian 12/13, RHEL uyumlu 9/10; amd64 ve arm64; `systemd` zorunlu.

## Protokol sürümü

`protocol.Version` her çerçevede ve komut zarfında `v` alanıyla taşınır. Aynı sürüm içinde yalnızca isteğe bağlı yeni alan eklenebilir; alan silmek veya anlamını değiştirmek sürüm artışı gerektirir. Ayrıntı: `protocol/protocol.go`.

## Güvenlik ve katkı

- Güvenlik açığı bildirimi: [SECURITY.md](SECURITY.md)
- Katkı kuralları: [CONTRIBUTING.md](CONTRIBUTING.md)

## Lisans

[Apache License 2.0](LICENSE)
