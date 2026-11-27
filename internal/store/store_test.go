package store

import (
	"errors"
	"path/filepath"
	"testing"

	"github.com/proomist/proomops-agent/internal/crypto"
)

func TestDeviceStoreLifecycle(t *testing.T) {
	path := filepath.Join(t.TempDir(), "devices.json")
	ds, err := OpenDeviceStore(path)
	if err != nil {
		t.Fatal(err)
	}

	priv, err := crypto.GenerateP256()
	if err != nil {
		t.Fatal(err)
	}
	x963, err := crypto.PublicKeyX963(&priv.PublicKey)
	if err != nil {
		t.Fatal(err)
	}

	keyID, err := ds.AddKey(x963, "iPhone 17 Pro")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ds.Lookup(keyID); err != nil {
		t.Fatalf("kayıtlı cihaz bulunamadı: %v", err)
	}

	// Diskten yeniden yükleme kontrolü
	ds2, err := OpenDeviceStore(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ds2.Lookup(keyID); err != nil {
		t.Fatalf("yeniden yüklenen cihaz bulunamadı: %v", err)
	}

	// İptal geri alınamaz olmalı ve açık diğer örnek (ds) yeniden başlatılmadan görmeli
	if err := ds2.Revoke(keyID); err != nil {
		t.Fatal(err)
	}
	if _, err := ds.Lookup(keyID); !errors.Is(err, ErrDeviceRevoked) {
		t.Fatalf("çalışan süreç diskteki iptali hemen görmedi: %v", err)
	}
	if _, err := ds2.Lookup(keyID); !errors.Is(err, ErrDeviceRevoked) {
		t.Fatalf("iptal edilen cihaz kabul edildi: %v", err)
	}
	if _, err := ds2.AddKey(x963, "Tekrar"); !errors.Is(err, ErrDeviceRevoked) {
		t.Fatalf("iptal edilen cihaz yeniden eklendi: %v", err)
	}
}

func TestNonceStoreDiskPersistenceAcrossRestart(t *testing.T) {
	path := filepath.Join(t.TempDir(), "nonces.json")
	ns1, err := OpenNonceStore(path, 100)
	if err != nil {
		t.Fatal(err)
	}
	n1 := []byte("0123456789abcdef")
	// Gelecekte sona erecek gerçek zamanlı expiresAt kullan
	futureExp := int64(4102444800) // 2100-01-01
	if err := ns1.CheckAndRecord(n1, futureExp, 1000); err != nil {
		t.Fatal(err)
	}

	// Yeniden başlatma simülasyonu: diskten yeni NonceStore aç
	ns2, err := OpenNonceStore(path, 100)
	if err != nil {
		t.Fatal(err)
	}
	if err := ns2.CheckAndRecord(n1, futureExp, 1005); !errors.Is(err, ErrNonceReplayed) {
		t.Fatalf("yeniden başlatma sonrası tekrarlanan nonce kabul edildi: %v", err)
	}
}

func TestNonceStoreReplayExpiryAndBound(t *testing.T) {
	ns := NewNonceStore(2)
	n1 := []byte("0123456789abcdef")
	n2 := []byte("fedcba9876543210")
	n3 := []byte("aaaaaaaaaaaaaaaa")

	if err := ns.CheckAndRecord(n1, 1100, 1000); err != nil {
		t.Fatal(err)
	}
	if err := ns.CheckAndRecord(n1, 1100, 1005); !errors.Is(err, ErrNonceReplayed) {
		t.Fatalf("tekrarlanan nonce kabul edildi: %v", err)
	}
	if err := ns.CheckAndRecord(n2, 1200, 1005); err != nil {
		t.Fatal(err)
	}
	// Kapasite dolu (2/2), süresi dolmamış
	if err := ns.CheckAndRecord(n3, 1200, 1005); !errors.Is(err, ErrNonceStoreFull) {
		t.Fatalf("dolu depoya yazıldı: %v", err)
	}
	// n1 süresi dolunca (now=1101) yer açılmalı
	if err := ns.CheckAndRecord(n3, 1200, 1101); err != nil {
		t.Fatalf("süresi dolan temizlenmedi: %v", err)
	}
	// Kısa nonce reddi
	if err := ns.CheckAndRecord([]byte("short"), 1200, 1101); !errors.Is(err, ErrInvalidNonce) {
		t.Fatalf("kısa nonce kabul edildi: %v", err)
	}
}
