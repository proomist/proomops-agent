package crypto

import (
	"bytes"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/hex"
	"path/filepath"
	"testing"

	"github.com/proomist/proomops-agent/protocol"
)

func TestSigningKeyLoadOrCreateAndSignVerify(t *testing.T) {
	dir := t.TempDir()
	keyPath := filepath.Join(dir, "agent_sign.pem")

	k1, err := LoadOrCreateSigningKey(keyPath)
	if err != nil {
		t.Fatal(err)
	}
	k2, err := LoadOrCreateSigningKey(keyPath)
	if err != nil {
		t.Fatal(err)
	}

	x1, err := PublicKeyX963(&k1.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	x2, err := PublicKeyX963(&k2.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(x1, x2) {
		t.Fatal("diskten yüklenen anahtar farklı")
	}
	if len(x1) != protocol.HPKEPublicKeySize || x1[0] != 0x04 {
		t.Fatalf("x963 uzunluk/başlık hatalı: len=%d", len(x1))
	}

	keyID := DeviceKeyID(x1)
	if len(keyID) != 64 {
		t.Fatalf("device_key_id uzunluğu %d, beklenen 64", len(keyID))
	}
	if _, err := hex.DecodeString(keyID); err != nil {
		t.Fatalf("device_key_id hex değil: %v", err)
	}

	payload := []byte(`{"v":1,"action_id":"nginx.reload"}`)
	sig, err := SignASN1(k1, payload)
	if err != nil {
		t.Fatal(err)
	}
	pub, err := ParseP256X963(x1)
	if err != nil {
		t.Fatal(err)
	}
	if !VerifyASN1(pub, payload, sig) {
		t.Fatal("geçerli imza doğrulanamadı")
	}
	if VerifyASN1(pub, append(payload, 'x'), sig) {
		t.Fatal("bozulmuş veri için imza doğrulandı")
	}
}

func TestHPKESealAndOpenOutput(t *testing.T) {
	recipPriv, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	replyKey := recipPriv.PublicKey().Bytes()

	cmdID := "6f1c2a1e-0000-4000-8000-000000000001"
	agentID := "6f1c2a1e-0000-4000-8000-000000000002"
	plaintext := []byte(`{"v":1,"stdout":"ok\n","stderr":"","stdout_truncated":false,"stderr_truncated":false,"duration_ms":12}`)

	sealed, err := SealOutput(replyKey, cmdID, agentID, plaintext)
	if err != nil {
		t.Fatal(err)
	}
	// enc (65) + plaintext + AES-GCM tag (16)
	expectedLen := protocol.HPKEPublicKeySize + len(plaintext) + 16
	if len(sealed) != expectedLen {
		t.Fatalf("şifreli çıktı uzunluğu %d, beklenen %d", len(sealed), expectedLen)
	}

	got, err := OpenOutput(recipPriv, cmdID, agentID, sealed)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, plaintext) {
		t.Fatalf("çözülen çıktı uyuşmadı: %q", got)
	}

	// Yanlış AAD (farklı command_id veya agent_id) reddedilmeli.
	if _, err := OpenOutput(recipPriv, "other-cmd", agentID, sealed); err == nil {
		t.Fatal("farklı command_id ile şifre çözüldü")
	}
	if _, err := OpenOutput(recipPriv, cmdID, "other-agent", sealed); err == nil {
		t.Fatal("farklı agent_id ile şifre çözüldü")
	}

	// Başka bir alıcı anahtarı çözememeli.
	otherPriv, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := OpenOutput(otherPriv, cmdID, agentID, sealed); err == nil {
		t.Fatal("yanlış özel anahtarla şifre çözüldü")
	}
}

func TestGenerateCSR(t *testing.T) {
	priv, err := GenerateP256()
	if err != nil {
		t.Fatal(err)
	}
	csr, err := GenerateCSR(priv, "agent-test")
	if err != nil {
		t.Fatal(err)
	}
	if len(csr) == 0 {
		t.Fatal("boş CSR")
	}
}
