package crypto

import (
	"crypto/ecdh"
	"crypto/hpke"
	"errors"
	"fmt"

	"github.com/proomist/proomops-agent/protocol"
)

// ErrInvalidSealedOutput, HPKE şifreli çıktı verisinin geçersiz olduğunu belirtir.
var ErrInvalidSealedOutput = errors.New("crypto: geçersiz HPKE şifreli çıktı")

// SealOutput, plaintext verisini P-256 / HKDF-SHA256 / AES-256-GCM (base mode)
// kullanarak replyKeyX963 anahtarına şifreler.
//
// Çıktı dizilimi: enc (65 bayt) || ciphertext || tag (16 bayt).
func SealOutput(replyKeyX963 []byte, commandID, agentID string, plaintext []byte) ([]byte, error) {
	ecdhPub, err := ParseECDHPublicKeyX963(replyKeyX963)
	if err != nil {
		return nil, fmt.Errorf("crypto: reply_key geçersiz: %w", err)
	}
	hpkePub, err := hpke.NewDHKEMPublicKey(ecdhPub)
	if err != nil {
		return nil, fmt.Errorf("crypto: HPKE açık anahtarı oluşturulamadı: %w", err)
	}

	enc, sender, err := hpke.NewSender(
		hpkePub,
		hpke.HKDFSHA256(),
		hpke.AES256GCM(),
		[]byte(protocol.HPKEOutputInfo),
	)
	if err != nil {
		return nil, fmt.Errorf("crypto: HPKE gönderici başlatılamadı: %w", err)
	}

	ct, err := sender.Seal(protocol.HPKEOutputAAD(commandID, agentID), plaintext)
	if err != nil {
		return nil, fmt.Errorf("crypto: HPKE şifreleme başarısız: %w", err)
	}

	out := make([]byte, len(enc)+len(ct))
	copy(out, enc)
	copy(out[len(enc):], ct)
	return out, nil
}

// OpenOutput, SealOutput ile üretilmiş şifreli çıktıyı çözer (test ve P-23 vektör doğrulaması için).
func OpenOutput(priv *ecdh.PrivateKey, commandID, agentID string, sealed []byte) ([]byte, error) {
	if priv == nil || len(sealed) <= protocol.HPKEPublicKeySize {
		return nil, ErrInvalidSealedOutput
	}
	hpkePriv, err := hpke.NewDHKEMPrivateKey(priv)
	if err != nil {
		return nil, fmt.Errorf("crypto: HPKE özel anahtarı oluşturulamadı: %w", err)
	}

	enc := sealed[:protocol.HPKEPublicKeySize]
	ct := sealed[protocol.HPKEPublicKeySize:]

	recip, err := hpke.NewRecipient(
		enc,
		hpkePriv,
		hpke.HKDFSHA256(),
		hpke.AES256GCM(),
		[]byte(protocol.HPKEOutputInfo),
	)
	if err != nil {
		return nil, fmt.Errorf("crypto: HPKE alıcı başlatılamadı: %w", err)
	}

	pt, err := recip.Open(protocol.HPKEOutputAAD(commandID, agentID), ct)
	if err != nil {
		return nil, fmt.Errorf("crypto: HPKE çözme başarısız: %w", err)
	}
	return pt, nil
}
