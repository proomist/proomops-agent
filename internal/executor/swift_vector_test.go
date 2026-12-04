package executor

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/proomist/proomops-agent/internal/crypto"
	"github.com/proomist/proomops-agent/protocol"
)

// swiftEnvelopeVector, proomops-apple'daki EnvelopeVectorEmitter testinin ürettiği vektördür:
// Swift PreparedAgentCommand + yazılım K-YETKİ imzası (M4-APP-05).
type swiftEnvelopeVector struct {
	AuthorityKeyX963   string `json:"authority_key_x963"`
	CommandID          string `json:"command_id"`
	ReplyPrivateKeyRaw string `json:"reply_private_key_raw"`
	SignedCommand      string `json:"signed_command"`
}

// Swift uygulamasının ürettiği zarf ajanın tam doğrulama sırasından geçip çalışmalı.
// PROOMOPS_EMIT_RESULT_VECTOR verilirse imzalı sonuç Swift testleri için yazılır.
func TestSwiftEnvelopeVectorExecutes(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("testdata", "swift_envelope_vector.json"))
	if err != nil {
		t.Fatal(err)
	}
	var v swiftEnvelopeVector
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	authority, err := base64.StdEncoding.DecodeString(v.AuthorityKeyX963)
	if err != nil {
		t.Fatal(err)
	}
	var sc protocol.SignedCommand
	if err := json.Unmarshal([]byte(v.SignedCommand), &sc); err != nil {
		t.Fatal(err)
	}

	h := newTestHarness(t)
	keyID, err := h.devices.AddKey(authority, "Swift vektörü")
	if err != nil {
		t.Fatal(err)
	}
	env, err := sc.DecodeEnvelope()
	if err != nil {
		t.Fatalf("katı zarf çözümü: %v", err)
	}
	if env.DeviceKeyID != keyID || env.DeviceKeyID != crypto.DeviceKeyID(authority) {
		t.Fatalf("device_key_id uyuşmuyor: zarf %q, ajan %q", env.DeviceKeyID, keyID)
	}

	signed, res, err := h.exec.Execute(context.Background(), sc)
	if err != nil {
		t.Fatal(err)
	}
	if res.Status != protocol.StatusSucceeded {
		t.Fatalf("Swift zarfı reddedildi: %+v", res)
	}
	if res.CommandID != v.CommandID || len(res.EncryptedOutput) == 0 {
		t.Fatalf("beklenmedik sonuç: %+v", res)
	}

	if out := os.Getenv("PROOMOPS_EMIT_RESULT_VECTOR"); out != "" {
		agentKey, err := crypto.PublicKeyX963(&h.agentSign.PublicKey)
		if err != nil {
			t.Fatal(err)
		}
		data, err := json.MarshalIndent(map[string]any{
			"agent_id":            h.agentID,
			"agent_sign_key_x963": agentKey,
			"command_id":          v.CommandID,
			"reply_private_key":   v.ReplyPrivateKeyRaw,
			"result_json":         signed.Result,
			"result_signature":    signed.Signature,
		}, "", "  ")
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(out, data, 0o600); err != nil { //nolint:gosec // G703: yalnızca geliştiricinin verdiği test çıktı yolu
			t.Fatal(err)
		}
	}
}
