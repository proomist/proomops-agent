package crypto

import (
	"bytes"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/json"
	"flag"
	"os"
	"path/filepath"
	"testing"

	"github.com/proomist/proomops-agent/protocol"
)

// P-23 çapraz platform vektörü: Go'da SealOutput ile şifrelenen çıktı, Swift
// tarafında (ProomopsCloudClientTests) aynı dosyadan CryptoKit ile çözülür.
// Dosya değişirse proomops-apple'daki kopyası da güncellenmelidir.
//
// Yeniden üretmek için: go test ./internal/crypto -run TestP23HPKEVector -update-p23
var updateP23 = flag.Bool("update-p23", false, "P-23 HPKE test vektörünü yeniden üret")

const p23VectorPath = "testdata/p23_hpke_output_vector.json"

// p23Vector, iki tarafın paylaştığı vektör dosyasının biçimidir. Bayt alanları
// JSON'da standart base64'tür.
type p23Vector struct {
	Comment            string `json:"comment"`
	Ciphersuite        string `json:"ciphersuite"`
	Info               string `json:"info"`
	CommandID          string `json:"command_id"`
	AgentID            string `json:"agent_id"`
	RecipientPrivate   []byte `json:"recipient_private_key"`     // 32 bayt ham skaler; yalnızca test için
	RecipientPublicKey []byte `json:"recipient_public_key_x963"` // 65 bayt; komut zarfındaki reply_key
	Plaintext          []byte `json:"plaintext"`                 // DecryptedOutput JSON baytları
	EncryptedOutput    []byte `json:"encrypted_output"`          // enc(65B) || ciphertext || tag(16B)
}

func p23Plaintext(t *testing.T) []byte {
	t.Helper()
	out := protocol.DecryptedOutput{
		V:               protocol.Version,
		Stdout:          "● nginx.service - A high performance web server\n   Active: active (running)\n",
		Stderr:          "uyarı: örnek stderr satırı\n",
		StdoutTruncated: false,
		StderrTruncated: true,
		DurationMS:      42,
	}
	raw, err := json.Marshal(out)
	if err != nil {
		t.Fatalf("plaintext kodlanamadı: %v", err)
	}
	return raw
}

func TestP23HPKEVector(t *testing.T) {
	if *updateP23 {
		writeP23Vector(t)
	}

	raw, err := os.ReadFile(p23VectorPath)
	if err != nil {
		t.Fatalf("vektör okunamadı (üretmek için -update-p23): %v", err)
	}
	var v p23Vector
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatalf("vektör çözülemedi: %v", err)
	}
	if v.Info != protocol.HPKEOutputInfo {
		t.Fatalf("info uyuşmuyor: %q", v.Info)
	}

	priv, err := ecdh.P256().NewPrivateKey(v.RecipientPrivate)
	if err != nil {
		t.Fatalf("alıcı özel anahtarı geçersiz: %v", err)
	}
	if !bytes.Equal(priv.PublicKey().Bytes(), v.RecipientPublicKey) {
		t.Fatal("alıcı açık anahtarı özel anahtarla uyuşmuyor")
	}
	if len(v.EncryptedOutput) != protocol.HPKEPublicKeySize+len(v.Plaintext)+16 {
		t.Fatalf("şifreli çıktı uzunluğu beklenmedik: %d", len(v.EncryptedOutput))
	}

	got, err := OpenOutput(priv, v.CommandID, v.AgentID, v.EncryptedOutput)
	if err != nil {
		t.Fatalf("vektör çözülemedi: %v", err)
	}
	if !bytes.Equal(got, v.Plaintext) {
		t.Fatal("çözülen çıktı plaintext ile uyuşmuyor")
	}

	var decoded protocol.DecryptedOutput
	if err := json.Unmarshal(got, &decoded); err != nil {
		t.Fatalf("DecryptedOutput çözülemedi: %v", err)
	}
	if decoded.V != protocol.Version {
		t.Fatalf("DecryptedOutput sürümü beklenmedik: %d", decoded.V)
	}
}

func writeP23Vector(t *testing.T) {
	t.Helper()
	priv, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("anahtar üretilemedi: %v", err)
	}
	v := p23Vector{
		Comment:            "P-23 HPKE çıktı vektörü; proomops-agent internal/crypto TestP23HPKEVector ile üretildi. Özel anahtar yalnızca test içindir.",
		Ciphersuite:        "DHKEM(P-256, HKDF-SHA256), HKDF-SHA256, AES-256-GCM, base mode",
		Info:               protocol.HPKEOutputInfo,
		CommandID:          "3f2a7c1e-8b4d-4e9a-9c61-2d5f0b7e8a13",
		AgentID:            "b6d0e4a2-1c3f-4a5b-8e7d-9f0a1b2c3d4e",
		RecipientPrivate:   priv.Bytes(),
		RecipientPublicKey: priv.PublicKey().Bytes(),
		Plaintext:          p23Plaintext(t),
	}
	v.EncryptedOutput, err = SealOutput(v.RecipientPublicKey, v.CommandID, v.AgentID, v.Plaintext)
	if err != nil {
		t.Fatalf("vektör şifrelenemedi: %v", err)
	}
	raw, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		t.Fatalf("vektör kodlanamadı: %v", err)
	}
	if err := os.MkdirAll(filepath.Dir(p23VectorPath), 0o750); err != nil {
		t.Fatalf("testdata oluşturulamadı: %v", err)
	}
	if err := os.WriteFile(p23VectorPath, append(raw, '\n'), 0o600); err != nil {
		t.Fatalf("vektör yazılamadı: %v", err)
	}
}
