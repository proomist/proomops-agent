// Package enroll, tek kullanımlık kurulum token'ı ile Proomops Cloud'a
// ajan kaydını (/agent/v1/enroll) gerçekleştirir ve mTLS istemci sertifikasını alır.
package enroll

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/proomist/proomops-agent/internal/config"
	"github.com/proomist/proomops-agent/internal/crypto"
	"github.com/proomist/proomops-agent/protocol"
)

const maxEnrollResponseBytes = 1 << 20 // 1 MiB

// Result, başarılı kayıt sonrasında günlüğe yazılabilir güvenli özettir (11 §6: token içermez).
type Result struct {
	AgentID         string
	CertFingerprint string
}

// Run, tek kullanımlık token ile kayıt isteğini gönderir, mTLS sertifikasını ve
// agent_id bilgisini 0600 izinle StateDir altına kaydeder.
func Run(
	ctx context.Context,
	cfg config.AgentConfig,
	token string,
	agentVersion, runtimeOS, runtimeArch string,
) (Result, error) {
	token = strings.TrimSpace(token)
	if token == "" {
		return Result{}, errors.New("enroll: kurulum token'ı boş olamaz")
	}
	if err := cfg.Validate(); err != nil {
		return Result{}, err
	}

	signKey, err := crypto.LoadOrCreateSigningKey(cfg.SigningKeyPath())
	if err != nil {
		return Result{}, err
	}
	signPubX963, err := crypto.PublicKeyX963(&signKey.PublicKey)
	if err != nil {
		return Result{}, err
	}

	mtlsKey, err := crypto.LoadOrCreateSigningKey(cfg.MTLSKeyPath())
	if err != nil {
		return Result{}, err
	}
	csrPEM, err := crypto.GenerateCSR(mtlsKey, "proomops-agent")
	if err != nil {
		return Result{}, err
	}

	reqBody := protocol.EnrollRequest{
		V:            protocol.Version,
		Token:        token,
		CSRPEM:       csrPEM,
		AgentSignKey: signPubX963,
		AgentVersion: agentVersion,
		OS:           runtimeOS,
		Arch:         runtimeArch,
	}
	rawReq, err := json.Marshal(reqBody)
	if err != nil {
		return Result{}, fmt.Errorf("enroll: istek kodlanamadı: %w", err)
	}

	url := strings.TrimRight(cfg.CloudBaseURL, "/") + protocol.EnrollPath
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(rawReq))
	if err != nil {
		return Result{}, fmt.Errorf("enroll: istek oluşturulamadı: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")

	tlsCfg := &tls.Config{MinVersion: tls.VersionTLS12}
	if caPEM, err := os.ReadFile(cfg.CACertPath()); err == nil {
		pool := x509.NewCertPool()
		if pool.AppendCertsFromPEM(caPEM) {
			tlsCfg.RootCAs = pool
		}
	}
	httpClient := &http.Client{
		Timeout:   30 * time.Second,
		Transport: &http.Transport{TLSClientConfig: tlsCfg},
	}

	resp, err := httpClient.Do(req)
	if err != nil {
		return Result{}, fmt.Errorf("enroll: Cloud bağlantısı başarısız: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()

	rawResp, err := io.ReadAll(io.LimitReader(resp.Body, maxEnrollResponseBytes))
	if err != nil {
		return Result{}, fmt.Errorf("enroll: yanıt okunamadı: %w", err)
	}
	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusCreated {
		return Result{}, fmt.Errorf("enroll: Cloud HTTP %d döndü", resp.StatusCode)
	}

	var er protocol.EnrollResponse
	if err := json.Unmarshal(rawResp, &er); err != nil {
		return Result{}, fmt.Errorf("enroll: yanıt çözülemedi: %w", err)
	}
	if err := protocol.CheckVersion(er.V); err != nil {
		return Result{}, err
	}
	if er.AgentID == "" || er.ClientCertPEM == "" {
		return Result{}, errors.New("enroll: eksik agent_id veya istemci sertifikası")
	}

	fp, err := certFingerprintSHA256(er.ClientCertPEM)
	if err != nil {
		return Result{}, err
	}

	if err := os.MkdirAll(cfg.StateDir, 0o700); err != nil {
		return Result{}, fmt.Errorf("enroll: durum dizini oluşturulamadı: %w", err)
	}
	if err := os.WriteFile(cfg.MTLSCertPath(), []byte(er.ClientCertPEM), 0o600); err != nil {
		return Result{}, fmt.Errorf("enroll: sertifika yazılamadı: %w", err)
	}
	if err := os.WriteFile(filepath.Clean(cfg.AgentIDPath()), []byte(er.AgentID), 0o600); err != nil {
		return Result{}, fmt.Errorf("enroll: agent_id yazılamadı: %w", err)
	}

	return Result{AgentID: er.AgentID, CertFingerprint: fp}, nil
}

func certFingerprintSHA256(certPEM string) (string, error) {
	block, _ := pem.Decode([]byte(certPEM))
	if block == nil {
		return "", errors.New("enroll: geçersiz sertifika PEM biçimi")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return "", fmt.Errorf("enroll: sertifika çözülemedi: %w", err)
	}
	sum := sha256.Sum256(cert.Raw)
	return hex.EncodeToString(sum[:]), nil
}
