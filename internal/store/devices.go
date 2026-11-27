// Package store, ajanın yetkili cihaz listesini ve tekrar saldırısı (replay)
// koruması için nonce deposunu yönetir.
package store

import (
	"crypto/ecdsa"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/proomist/proomops-agent/internal/crypto"
)

var (
	ErrDeviceNotFound = errors.New("store: yetkili cihaz bulunamadı")
	ErrDeviceRevoked  = errors.New("store: cihaz iptal edilmiş")
)

// AuthorizedDevice, ajanda kayıtlı tek bir yetkili cihaz kaydıdır.
type AuthorizedDevice struct {
	KeyID     string `json:"key_id"`     // hex(sha256(PublicKey))
	PublicKey []byte `json:"public_key"` // 65 bayt x963
	Label     string `json:"label,omitempty"`
	AddedAt   int64  `json:"added_at"`
	RevokedAt int64  `json:"revoked_at,omitempty"`
}

// DeviceStore, yetkili K-YETKİ / KW-YETKİ anahtarlarını yerel dosyada saklar.
// Cloud bu listeye doğrudan yazamaz (08 §7.2).
type DeviceStore struct {
	mu      sync.RWMutex
	path    string
	devices map[string]AuthorizedDevice
}

// OpenDeviceStore, verilen JSON dosyasından yetkili cihaz deposunu yükler.
func OpenDeviceStore(path string) (*DeviceStore, error) {
	s := &DeviceStore{
		path:    path,
		devices: make(map[string]AuthorizedDevice),
	}
	if path == "" {
		return s, nil
	}
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return s, nil
	}
	if err != nil {
		return nil, fmt.Errorf("store: cihaz dosyası okunamadı: %w", err)
	}
	var list []AuthorizedDevice
	if err := json.Unmarshal(data, &list); err != nil {
		return nil, fmt.Errorf("store: cihaz dosyası çözülemedi: %w", err)
	}
	for _, d := range list {
		s.devices[strings.ToLower(d.KeyID)] = d
	}
	return s, nil
}

// AddKey, x963 açık anahtarını doğrular, parmak izini hesaplar ve yetkili listeye ekler.
func (s *DeviceStore) AddKey(x963 []byte, label string) (string, error) {
	if _, err := crypto.ParseP256X963(x963); err != nil {
		return "", err
	}
	keyID := crypto.DeviceKeyID(x963)

	s.mu.Lock()
	defer s.mu.Unlock()

	if existing, ok := s.devices[keyID]; ok && existing.RevokedAt != 0 {
		return "", ErrDeviceRevoked
	}
	cp := make([]byte, len(x963))
	copy(cp, x963)
	s.devices[keyID] = AuthorizedDevice{
		KeyID:     keyID,
		PublicKey: cp,
		Label:     label,
		AddedAt:   time.Now().Unix(),
	}
	if err := s.saveLocked(); err != nil {
		return "", err
	}
	return keyID, nil
}

// Lookup, keyID için etkin (iptal edilmemiş) açık anahtarı döner.
func (s *DeviceStore) Lookup(keyID string) (*ecdsa.PublicKey, error) {
	id := strings.ToLower(keyID)
	s.mu.RLock()
	d, ok := s.devices[id]
	s.mu.RUnlock()
	if !ok {
		return nil, ErrDeviceNotFound
	}
	if d.RevokedAt != 0 {
		return nil, ErrDeviceRevoked
	}
	return crypto.ParseP256X963(d.PublicKey)
}

// Revoke, cihazı iptal edilmiş olarak işaretler; iptal geri alınamaz.
func (s *DeviceStore) Revoke(keyID string) error {
	id := strings.ToLower(keyID)
	s.mu.Lock()
	defer s.mu.Unlock()

	d, ok := s.devices[id]
	if !ok {
		return ErrDeviceNotFound
	}
	if d.RevokedAt == 0 {
		d.RevokedAt = time.Now().Unix()
		s.devices[id] = d
		return s.saveLocked()
	}
	return nil
}

// List, kayıtlı cihazların bir kopyasını döner.
func (s *DeviceStore) List() []AuthorizedDevice {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]AuthorizedDevice, 0, len(s.devices))
	for _, d := range s.devices {
		out = append(out, d)
	}
	return out
}

func (s *DeviceStore) saveLocked() error {
	if s.path == "" {
		return nil
	}
	list := make([]AuthorizedDevice, 0, len(s.devices))
	for _, d := range s.devices {
		list = append(list, d)
	}
	data, err := json.MarshalIndent(list, "", "  ")
	if err != nil {
		return fmt.Errorf("store: cihaz listesi kodlanamadı: %w", err)
	}
	if err := os.MkdirAll(filepath.Dir(s.path), 0o700); err != nil {
		return fmt.Errorf("store: dizin oluşturulamadı: %w", err)
	}
	tmp := s.path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return fmt.Errorf("store: geçici dosya yazılamadı: %w", err)
	}
	if err := os.Rename(tmp, s.path); err != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("store: cihaz dosyası güncellenemedi: %w", err)
	}
	return nil
}
