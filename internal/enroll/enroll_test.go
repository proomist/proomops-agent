package enroll

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"
	"time"

	"github.com/proomist/proomops-agent/internal/config"
	"github.com/proomist/proomops-agent/protocol"
)

func TestEnrollSuccessAndFilesWritten(t *testing.T) {
	stateDir := t.TempDir()
	cfg := config.DefaultAgentConfig()
	cfg.StateDir = stateDir

	// Test sunucusu için kendini imzalamış CA/TLS sunucusu
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != protocol.EnrollPath || r.Method != http.MethodPost {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		var req protocol.EnrollRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		if req.Token != "sekret-token" || len(req.AgentSignKey) != protocol.HPKEPublicKeySize || req.CSRPEM == "" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		certPEM := generateSelfSignedCertPEM(t)
		_ = json.NewEncoder(w).Encode(protocol.EnrollResponse{
			V:             protocol.Version,
			AgentID:       "agent-123",
			ClientCertPEM: certPEM,
		})
	}))
	defer srv.Close()

	cfg.CloudBaseURL = srv.URL
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})
	if err := os.WriteFile(cfg.CACertPath(), caPEM, 0o600); err != nil {
		t.Fatal(err)
	}

	res, err := Run(context.Background(), cfg, "sekret-token", "1.0.0", "linux", "amd64")
	if err != nil {
		t.Fatal(err)
	}
	if res.AgentID != "agent-123" || len(res.CertFingerprint) != 64 {
		t.Fatalf("beklenmedik enroll sonucu: %+v", res)
	}

	gotID, err := os.ReadFile(cfg.AgentIDPath())
	if err != nil || string(gotID) != "agent-123" {
		t.Fatalf("agent_id dosyası hatalı: %q %v", gotID, err)
	}
}

func generateSelfSignedCertPEM(t *testing.T) string {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "proomops-agent-test"},
		NotBefore:    time.Now().Add(-time.Minute),
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}
