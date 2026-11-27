package store

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"
)

const (
	// NonceSize, zorunlu nonce bayt uzunluğudur (128 bit).
	NonceSize = 16
	// DefaultMaxNonces, bellek ve disk taşmasını önleyen üst kapasite sınırıdır.
	DefaultMaxNonces = 10_000
)

var (
	ErrInvalidNonce   = errors.New("store: geçersiz nonce uzunluğu")
	ErrNonceReplayed  = errors.New("store: nonce daha önce kullanılmış")
	ErrNonceStoreFull = errors.New("store: nonce deposu dolu")
)

// NonceStore, süresi dolmamış komut nonce'larını sınırlı kapasiteyle ve
// isteğe bağlı disk kalıcılığıyla saklar (yeniden başlatmada replay koruması).
type NonceStore struct {
	mu      sync.Mutex
	path    string
	maxSize int
	seen    map[string]int64 // hex(nonce) -> expires_at (unix saniye)
}

// NewNonceStore, yalnızca bellek içi (testler için) yeni bir nonce deposu oluşturur.
func NewNonceStore(maxSize int) *NonceStore {
	if maxSize <= 0 {
		maxSize = DefaultMaxNonces
	}
	return &NonceStore{
		maxSize: maxSize,
		seen:    make(map[string]int64),
	}
}

// OpenNonceStore, diskte kalıcı olan bir nonce deposu açar ve süresi dolmamış
// kayıtları yükler.
func OpenNonceStore(path string, maxSize int) (*NonceStore, error) {
	if maxSize <= 0 {
		maxSize = DefaultMaxNonces
	}
	ns := &NonceStore{
		path:    filepath.Clean(path),
		maxSize: maxSize,
		seen:    make(map[string]int64),
	}
	if path == "" {
		ns.path = ""
		return ns, nil
	}
	// #nosec G304 -- yol yapılandırmadaki StateDir altından gelir
	data, err := os.ReadFile(ns.path)
	if errors.Is(err, os.ErrNotExist) {
		return ns, nil
	}
	if err != nil {
		return nil, fmt.Errorf("store: nonce dosyası okunamadı: %w", err)
	}
	var persisted map[string]int64
	if err := json.Unmarshal(data, &persisted); err != nil {
		return nil, fmt.Errorf("store: nonce dosyası çözülemedi: %w", err)
	}
	now := time.Now().Unix()
	for k, exp := range persisted {
		if exp >= now && len(ns.seen) < ns.maxSize {
			ns.seen[k] = exp
		}
	}
	return ns, nil
}

// CheckAndRecord, nonce'un boyutunu denetler, daha önce görülmediyse kaydeder
// ve disk kalıcılığı etkinse atomik olarak yazar.
func (n *NonceStore) CheckAndRecord(nonce []byte, expiresAt, now int64) error {
	if len(nonce) != NonceSize {
		return ErrInvalidNonce
	}
	key := hex.EncodeToString(nonce)

	n.mu.Lock()
	defer n.mu.Unlock()

	for k, exp := range n.seen {
		if exp < now {
			delete(n.seen, k)
		}
	}

	if _, exists := n.seen[key]; exists {
		return ErrNonceReplayed
	}
	if len(n.seen) >= n.maxSize {
		return ErrNonceStoreFull
	}
	n.seen[key] = expiresAt
	return n.saveLocked()
}

func (n *NonceStore) saveLocked() error {
	if n.path == "" {
		return nil
	}
	data, err := json.Marshal(n.seen)
	if err != nil {
		return fmt.Errorf("store: nonce listesi kodlanamadı: %w", err)
	}
	if err := os.MkdirAll(filepath.Dir(n.path), 0o700); err != nil {
		return fmt.Errorf("store: nonce dizini oluşturulamadı: %w", err)
	}
	tmp := n.path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return fmt.Errorf("store: geçici nonce dosyası yazılamadı: %w", err)
	}
	if err := os.Rename(tmp, n.path); err != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("store: nonce dosyası güncellenemedi: %w", err)
	}
	return nil
}
