package protocol

import (
	"bytes"
	"encoding/json"
	"errors"
	"log/slog"
	"strings"
	"testing"
)

func TestCheckVersion(t *testing.T) {
	if err := CheckVersion(Version); err != nil {
		t.Fatalf("geçerli sürüm reddedildi: %v", err)
	}
	for _, v := range []int{0, Version + 1, -1} {
		if err := CheckVersion(v); !errors.Is(err, ErrUnsupportedVersion) {
			t.Errorf("v=%d: ErrUnsupportedVersion bekleniyordu, alınan %v", v, err)
		}
	}
}

func TestFrameRoundTrip(t *testing.T) {
	in := Heartbeat{SentAt: 1794100000}
	f, err := NewFrame(TypeHeartbeat, "abc", in)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(f)
	if err != nil {
		t.Fatal(err)
	}
	var got Frame
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatal(err)
	}
	var out Heartbeat
	if err := got.Decode(&out); err != nil {
		t.Fatal(err)
	}
	if out != in || got.ID != "abc" || got.V != Version {
		t.Fatalf("gidiş-dönüş uyuşmadı: %+v %+v", got, out)
	}
}

func TestFrameValidate(t *testing.T) {
	if _, err := NewFrame("nope", "", struct{}{}); !errors.Is(err, ErrUnknownType) {
		t.Errorf("NewFrame bilinmeyen tür: %v", err)
	}
	f := Frame{V: Version + 1, Type: TypeHello, Payload: json.RawMessage(`{}`)}
	if err := f.Decode(&Hello{}); !errors.Is(err, ErrUnsupportedVersion) {
		t.Errorf("yanlış sürüm kabul edildi: %v", err)
	}
	f = Frame{V: Version, Type: "nope", Payload: json.RawMessage(`{}`)}
	if err := f.Validate(); !errors.Is(err, ErrUnknownType) {
		t.Errorf("bilinmeyen tür kabul edildi: %v", err)
	}
}

// 08 §7.3'teki örnek zarf (base64 alanlar geçerli değerlerle).
const docEnvelope = `{
  "v": 1,
  "command_id": "6f1c2a1e-0000-4000-8000-000000000001",
  "agent_id": "6f1c2a1e-0000-4000-8000-000000000002",
  "action_id": "nginx.reload",
  "params": { "service": "nginx" },
  "risk": "R2",
  "issued_at": 1794100000,
  "expires_at": 1794100060,
  "nonce": "AAECAwQFBgcICQoLDA0ODw==",
  "device_key_id": "sha256-parmak-izi",
  "origin": "watchos",
  "reply_key": "cmVwbHkta2V5"
}`

func TestSignedCommandPreservesEnvelopeBytes(t *testing.T) {
	sc := SignedCommand{Envelope: []byte(docEnvelope), Signature: []byte{1, 2, 3}}
	f, err := NewFrame(TypeCommand, "", sc)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(f)
	if err != nil {
		t.Fatal(err)
	}

	var got Frame
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatal(err)
	}
	var out SignedCommand
	if err := got.Decode(&out); err != nil {
		t.Fatal(err)
	}
	// İmza, imzalanan baytlar üzerinde doğrulanacağı için boşluklar dahil
	// birebir korunmalı.
	if !bytes.Equal(out.Envelope, []byte(docEnvelope)) {
		t.Fatal("zarf baytları aktarımda değişti")
	}

	env, err := out.DecodeEnvelope()
	if err != nil {
		t.Fatal(err)
	}
	if env.ActionID != "nginx.reload" || env.Params["service"] != "nginx" ||
		env.Risk != RiskR2 || env.Origin != OriginWatchOS || len(env.Nonce) != 16 ||
		env.ExpiresAt-env.IssuedAt != 60 {
		t.Fatalf("zarf alanları beklenmedik: %+v", env)
	}
}

func TestDecodeEnvelopeRejectsVersion(t *testing.T) {
	sc := SignedCommand{Envelope: []byte(`{"v":2,"action_id":"x"}`)}
	if _, err := sc.DecodeEnvelope(); !errors.Is(err, ErrUnsupportedVersion) {
		t.Fatalf("v=2 zarf kabul edildi: %v", err)
	}
}

func TestDecodeEnvelopeStrictness(t *testing.T) {
	// Bilinmeyen alan reddi
	sc := SignedCommand{Envelope: []byte(`{"v":1,"extra":"nope"}`)}
	if _, err := sc.DecodeEnvelope(); err == nil {
		t.Fatal("bilinmeyen alan kabul edildi")
	}

	// Yinelenen anahtar reddi (üst düzey ve iç içe params)
	sc = SignedCommand{Envelope: []byte(`{"v":1,"action_id":"a","action_id":"b"}`)}
	if _, err := sc.DecodeEnvelope(); !errors.Is(err, ErrDuplicateJSONKey) {
		t.Fatalf("yinelenen üst anahtar kabul edildi: %v", err)
	}

	sc = SignedCommand{Envelope: []byte(`{"v":1,"params":{"service":"a","service":"b"}}`)}
	if _, err := sc.DecodeEnvelope(); !errors.Is(err, ErrDuplicateJSONKey) {
		t.Fatalf("yinelenen params anahtarı kabul edildi: %v", err)
	}

	// Fazladan trailing veri reddi
	sc = SignedCommand{Envelope: []byte(`{"v":1}{"v":1}`)}
	if _, err := sc.DecodeEnvelope(); err == nil {
		t.Fatal("fazladan trailing veri kabul edildi")
	}
}

func TestEnrollRequestLogValueHidesToken(t *testing.T) {
	var buf bytes.Buffer
	log := slog.New(slog.NewJSONHandler(&buf, nil))
	log.Info("kayıt", "req", EnrollRequest{V: Version, Token: "cok-gizli-token", AgentVersion: "1.0.0"})
	if strings.Contains(buf.String(), "cok-gizli-token") {
		t.Fatalf("token günlüğe yazıldı: %s", buf.String())
	}
}
