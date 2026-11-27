// Package config, Proomops Agent yapılandırmasını ve /etc/proomops-agent/actions.yaml
// yerel izin listesini yükler ve doğrular.
package config

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"
)

const (
	DefaultCloudBaseURL     = "https://api.proomops.com"
	DefaultStateDir         = "/var/lib/proomops-agent"
	DefaultConfigDir        = "/etc/proomops-agent"
	DefaultActionsFile      = "/etc/proomops-agent/actions.yaml"
	DefaultMetricsInterval  = 30 * time.Second
	DefaultHeartbeatPeriod  = 20 * time.Second
	DefaultMaxOutputBytes   = 1 << 20 // 1 MiB
	DefaultMaxClockSkewSecs = 30
)

// AgentConfig, ajanın çalışma zamanı yapılandırmasıdır.
type AgentConfig struct {
	CloudBaseURL      string
	StateDir          string
	ActionsFile       string
	MetricsInterval   time.Duration
	HeartbeatInterval time.Duration
	MaxOutputBytes    int
	AllowAutoUpdate   bool
	AllowedWritePaths []string // M6 root dosya yazma izinli yolları
}

// DefaultAgentConfig, varsayılan üretim ayarlarını döner.
func DefaultAgentConfig() AgentConfig {
	return AgentConfig{
		CloudBaseURL:      DefaultCloudBaseURL,
		StateDir:          DefaultStateDir,
		ActionsFile:       DefaultActionsFile,
		MetricsInterval:   DefaultMetricsInterval,
		HeartbeatInterval: DefaultHeartbeatPeriod,
		MaxOutputBytes:    DefaultMaxOutputBytes,
		AllowAutoUpdate:   false,
	}
}

// FromEnv, ortam değişkenlerinden yapılandırmayı okur.
func FromEnv() AgentConfig {
	cfg := DefaultAgentConfig()
	if v := os.Getenv("PROOMOPS_CLOUD_URL"); v != "" {
		cfg.CloudBaseURL = v
	}
	if v := os.Getenv("PROOMOPS_STATE_DIR"); v != "" {
		cfg.StateDir = v
	}
	if v := os.Getenv("PROOMOPS_ACTIONS_FILE"); v != "" {
		cfg.ActionsFile = v
	}
	if os.Getenv("PROOMOPS_AUTO_UPDATE") == "true" {
		cfg.AllowAutoUpdate = true
	}
	return cfg
}

// Validate, yapılandırma alanlarını denetler.
func (c AgentConfig) Validate() error {
	if c.CloudBaseURL == "" {
		return errors.New("config: CloudBaseURL boş olamaz")
	}
	if c.StateDir == "" {
		return errors.New("config: StateDir boş olamaz")
	}
	if c.MaxOutputBytes <= 0 {
		return errors.New("config: MaxOutputBytes pozitif olmalı")
	}
	return nil
}

// SigningKeyPath, ajanın kalıcı sonuç imza özel anahtarı yoludur.
func (c AgentConfig) SigningKeyPath() string {
	return filepath.Join(c.StateDir, "agent_sign.pem")
}

// MTLSKeyPath, mTLS istemci özel anahtarı yoludur.
func (c AgentConfig) MTLSKeyPath() string {
	return filepath.Join(c.StateDir, "mtls_key.pem")
}

// MTLSCertPath, mTLS istemci sertifikası yoludur.
func (c AgentConfig) MTLSCertPath() string {
	return filepath.Join(c.StateDir, "mtls_cert.pem")
}

// AgentIDPath, kayıtlı agent_id dosyasının yoludur.
func (c AgentConfig) AgentIDPath() string {
	return filepath.Join(c.StateDir, "agent_id")
}

// DevicesPath, yetkili K-YETKİ cihaz listesinin yoludur.
func (c AgentConfig) DevicesPath() string {
	return filepath.Join(c.StateDir, "authorized_devices.json")
}

// NoncesPath, yeniden başlatma sonrası replay koruması için kalıcı nonce dosyasıdır.
func (c AgentConfig) NoncesPath() string {
	return filepath.Join(c.StateDir, "nonces.json")
}

// CACertPath, isteğe bağlı özel Cloud CA sertifikası yoludur.
func (c AgentConfig) CACertPath() string {
	return filepath.Join(c.StateDir, "cloud_ca.pem")
}

func fmtErr(msg string, err error) error {
	return fmt.Errorf("config: %s: %w", msg, err)
}
