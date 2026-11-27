package transport

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"log/slog"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"
	"time"

	"github.com/coder/websocket"

	"github.com/proomist/proomops-agent/internal/config"
	"github.com/proomist/proomops-agent/internal/crypto"
	"github.com/proomist/proomops-agent/internal/executor"
	"github.com/proomist/proomops-agent/internal/metrics"
	"github.com/proomist/proomops-agent/internal/store"
	"github.com/proomist/proomops-agent/protocol"
)

func TestTransportStreamHelloActionsAndRevoke(t *testing.T) {
	cfg := config.DefaultAgentConfig()
	cfg.StateDir = t.TempDir()
	cfg.HeartbeatInterval = 50 * time.Millisecond
	cfg.MetricsInterval = 50 * time.Millisecond

	signKey, err := crypto.LoadOrCreateSigningKey(cfg.SigningKeyPath())
	if err != nil {
		t.Fatal(err)
	}
	writeTestMTLS(t, cfg)

	devices, err := store.OpenDeviceStore(cfg.DevicesPath())
	if err != nil {
		t.Fatal(err)
	}
	adminPriv, _ := crypto.GenerateP256()
	adminX963, _ := crypto.PublicKeyX963(&adminPriv.PublicKey)
	adminID, _ := devices.AddKey(adminX963, "Admin")

	targetPriv, _ := crypto.GenerateP256()
	targetX963, _ := crypto.PublicKeyX963(&targetPriv.PublicKey)
	targetID, _ := devices.AddKey(targetX963, "Target")

	actions, err := config.ParseActionsYAML([]byte("version: 1\nactions: []\n"))
	if err != nil {
		t.Fatal(err)
	}
	nonces := store.NewNonceStore(100)
	exec := executor.New("agent-1", signKey, devices, nonces, actions, 4096)

	gotHello := make(chan protocol.Hello, 1)
	gotActions := make(chan protocol.SignedActions, 1)

	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, err := websocket.Accept(w, r, nil)
		if err != nil {
			return
		}
		defer func() { _ = conn.CloseNow() }()

		// 1. Hello ve Actions oku
		for i := 0; i < 2; i++ {
			_, data, err := conn.Read(r.Context())
			if err != nil {
				return
			}
			var f protocol.Frame
			if err := json.Unmarshal(data, &f); err != nil {
				return
			}
			switch f.Type {
			case protocol.TypeHello:
				var h protocol.Hello
				if f.Decode(&h) == nil {
					gotHello <- h
				}
			case protocol.TypeActions:
				var sa protocol.SignedActions
				if f.Decode(&sa) == nil {
					gotActions <- sa
				}
			}
		}

		// 2. Uzaktan cihaz iptali gönder
		rev := protocol.DeviceRevocation{
			V:           protocol.Version,
			AgentID:     "agent-1",
			TargetKeyID: targetID,
			IssuerKeyID: adminID,
			IssuedAt:    time.Now().Unix(),
			Nonce:       []byte("abcdef0123456789"),
		}
		revBytes, _ := json.Marshal(rev)
		revSig, _ := crypto.SignASN1(adminPriv, revBytes)
		f, _ := protocol.NewFrame(protocol.TypeDeviceRevoke, "rev-1", protocol.SignedDeviceRevocation{
			Revocation: revBytes,
			Signature:  revSig,
		})
		raw, _ := json.Marshal(f)
		_ = conn.Write(r.Context(), websocket.MessageText, raw)
		<-r.Context().Done()
	}))
	defer srv.Close()

	cfg.CloudBaseURL = srv.URL
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})
	if err := os.WriteFile(cfg.CACertPath(), caPEM, 0o600); err != nil {
		t.Fatal(err)
	}

	log := slog.New(slog.DiscardHandler)
	client, err := NewClient(cfg, "agent-1", "1.0.0", signKey, actions, exec, metrics.NewCollector(), log)
	if err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	go func() { _ = client.Run(ctx) }()

	select {
	case h := <-gotHello:
		if h.AgentID != "agent-1" {
			t.Fatalf("beklenmedik hello: %+v", h)
		}
	case <-ctx.Done():
		t.Fatal("hello alınamadı")
	}

	select {
	case sa := <-gotActions:
		if !crypto.VerifyASN1(&signKey.PublicKey, sa.Actions, sa.Signature) {
			t.Fatal("SignedActions imzası doğrulanamadı")
		}
	case <-ctx.Done():
		t.Fatal("actions alınamadı")
	}

	// İptalin kısa sürede uygulanmasını bekle
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if _, err := devices.Lookup(targetID); errors.Is(err, store.ErrDeviceRevoked) {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatal("uzaktan cihaz iptali çalışan ajana yansımadı")
}

func writeTestMTLS(t *testing.T, cfg config.AgentConfig) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if err := crypto.SavePrivateKeyPEM(cfg.MTLSKeyPath(), priv); err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "agent-test"},
		NotBefore:    time.Now().Add(-time.Minute),
		NotAfter:     time.Now().Add(time.Hour),
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	if err := os.WriteFile(cfg.MTLSCertPath(), certPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	_ = tls.VersionTLS12
}
