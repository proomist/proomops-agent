// Package crypto, Proomops Agent için ECDSA P-256 anahtar yönetimi,
// imza doğrulama/oluşturma, CSR üretimi ve HPKE çıktı şifrelemesini sağlar.
package crypto

import (
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/proomist/proomops-agent/protocol"
)

var (
	ErrInvalidPublicKey = errors.New("crypto: geçersiz P-256 açık anahtar")
	ErrInvalidSignature = errors.New("crypto: geçersiz imza")
)

// GenerateP256, yeni bir ECDSA P-256 özel anahtarı üretir.
func GenerateP256() (*ecdsa.PrivateKey, error) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("crypto: P-256 anahtarı üretilemedi: %w", err)
	}
	return priv, nil
}

// LoadOrCreateSigningKey, verilen yoldaki PKCS#8 PEM anahtarını yükler;
// dosya yoksa yeni bir P-256 anahtarı üretip 0600 izinle yazar.
func LoadOrCreateSigningKey(path string) (*ecdsa.PrivateKey, error) {
	// #nosec G304 -- yol yalnızca yapılandırmadaki StateDir altından gelir
	data, err := os.ReadFile(filepath.Clean(path))
	if err == nil {
		block, _ := pem.Decode(data)
		if block == nil {
			return nil, fmt.Errorf("crypto: geçersiz PEM dosyası: %s", path)
		}
		key, err := x509.ParsePKCS8PrivateKey(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("crypto: PKCS#8 anahtar çözülemedi: %w", err)
		}
		ecKey, ok := key.(*ecdsa.PrivateKey)
		if !ok || ecKey.Curve != elliptic.P256() {
			return nil, errors.New("crypto: anahtar P-256 ECDSA değil")
		}
		return ecKey, nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("crypto: anahtar okunamadı: %w", err)
	}

	priv, err := GenerateP256()
	if err != nil {
		return nil, err
	}
	if err := SavePrivateKeyPEM(path, priv); err != nil {
		return nil, err
	}
	return priv, nil
}

// SavePrivateKeyPEM, ECDSA özel anahtarını PKCS#8 PEM olarak 0600 izinle kaydeder.
func SavePrivateKeyPEM(path string, priv *ecdsa.PrivateKey) error {
	der, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return fmt.Errorf("crypto: PKCS#8 kodlanamadı: %w", err)
	}
	block := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return fmt.Errorf("crypto: anahtar dizini oluşturulamadı: %w", err)
	}
	if err := os.WriteFile(path, block, 0o600); err != nil {
		return fmt.Errorf("crypto: anahtar yazılamadı: %w", err)
	}
	return nil
}

// PublicKeyX963, P-256 açık anahtarını 65 baytlık sıkıştırılmamış x963
// (0x04 || X || Y) biçiminde döner.
func PublicKeyX963(pub *ecdsa.PublicKey) ([]byte, error) {
	if pub == nil || pub.Curve != elliptic.P256() {
		return nil, ErrInvalidPublicKey
	}
	ecdhPub, err := pub.ECDH()
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidPublicKey, err)
	}
	raw := ecdhPub.Bytes()
	if len(raw) != protocol.HPKEPublicKeySize {
		return nil, ErrInvalidPublicKey
	}
	return raw, nil
}

// ParseP256X963, 65 baytlık sıkıştırılmamış x963 açık anahtarını çözer.
func ParseP256X963(x963 []byte) (*ecdsa.PublicKey, error) {
	if len(x963) != protocol.HPKEPublicKeySize || x963[0] != 0x04 {
		return nil, ErrInvalidPublicKey
	}
	ecdhPub, err := ecdh.P256().NewPublicKey(x963)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidPublicKey, err)
	}
	// ecdh.P256().NewPublicKey noktayı eğri üzerinde doğrular.
	_ = ecdhPub
	x := new(ecdsa.PublicKey)
	x.Curve = elliptic.P256()
	// x509.ParseUncompressedPoint deprecated değilse veya big.Int ile:
	// crypto/ecdh doğrulamasından geçtiği için 1..33 ve 33..65 koordinatları geçerlidir.
	return ecdsaFromX963(x963)
}

// DeviceKeyID, K-YETKİ / KW-YETKİ x963 açık anahtarının 64 karakterlik
// küçük harf SHA-256 hex parmak izini hesaplar (M4-AJN-09).
func DeviceKeyID(x963 []byte) string {
	sum := sha256.Sum256(x963)
	return hex.EncodeToString(sum[:])
}

// SignASN1, verinin SHA-256 özetini alıp ASN.1 DER biçiminde ECDSA P-256 imzası üretir.
func SignASN1(priv *ecdsa.PrivateKey, data []byte) ([]byte, error) {
	if priv == nil {
		return nil, errors.New("crypto: özel anahtar boş")
	}
	digest := sha256.Sum256(data)
	sig, err := ecdsa.SignASN1(rand.Reader, priv, digest[:])
	if err != nil {
		return nil, fmt.Errorf("crypto: imzalama başarısız: %w", err)
	}
	return sig, nil
}

// VerifyASN1, ham baytların SHA-256 özeti üzerinde ASN.1 DER imzasını doğrular.
func VerifyASN1(pub *ecdsa.PublicKey, data, sig []byte) bool {
	if pub == nil || len(sig) == 0 {
		return false
	}
	digest := sha256.Sum256(data)
	return ecdsa.VerifyASN1(pub, digest[:], sig)
}

// GenerateCSR, mTLS istemci sertifikası için PEM kodlu CSR üretir.
func GenerateCSR(priv *ecdsa.PrivateKey, commonName string) (string, error) {
	if priv == nil {
		return "", errors.New("crypto: özel anahtar boş")
	}
	tmpl := x509.CertificateRequest{
		Subject: pkix.Name{CommonName: commonName},
	}
	der, err := x509.CreateCertificateRequest(rand.Reader, &tmpl, priv)
	if err != nil {
		return "", fmt.Errorf("crypto: CSR üretilemedi: %w", err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der})), nil
}
