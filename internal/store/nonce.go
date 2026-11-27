package store

import (
	"encoding/hex"
	"errors"
	"sync"
)

const (
	// NonceSize, zorunlu nonce bayt uzunluğudur (128 bit).
	NonceSize = 16
	// DefaultMaxNonces, bellek taşmasını önleyen üst kapasite sınırıdır.
	DefaultMaxNonces = 10_000
)

var (
	ErrInvalidNonce   = errors.New("store: geçersiz nonce uzunluğu")
	ErrNonceReplayed  = errors.New("store: nonce daha önce kullanılmış")
	ErrNonceStoreFull = errors.New("store: nonce deposu dolu")
)

// NonceStore, süresi dolmamış komut nonce'larını sınırlı kapasiteyle saklar.
type NonceStore struct {
	mu      sync.Mutex
	maxSize int
	seen    map[string]int64 // hex(nonce) -> expires_at (unix saniye)
}

// NewNonceStore, belirtilen üst kapasiteyle yeni bir nonce deposu oluşturur.
func NewNonceStore(maxSize int) *NonceStore {
	if maxSize <= 0 {
		maxSize = DefaultMaxNonces
	}
	return &NonceStore{
		maxSize: maxSize,
		seen:    make(map[string]int64),
	}
}

// CheckAndRecord, nonce'un boyutunu denetler, daha önce görülmediyse kaydeder.
// Tekrar gönderimde ErrNonceReplayed döner.
func (n *NonceStore) CheckAndRecord(nonce []byte, expiresAt, now int64) error {
	if len(nonce) != NonceSize {
		return ErrInvalidNonce
	}
	key := hex.EncodeToString(nonce)

	n.mu.Lock()
	defer n.mu.Unlock()

	// Süresi dolmuş kayıtları temizle.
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
	return nil
}
