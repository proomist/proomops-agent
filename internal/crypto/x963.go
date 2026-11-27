package crypto

import (
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"fmt"
)

func ecdsaFromX963(x963 []byte) (*ecdsa.PublicKey, error) {
	if len(x963) != 65 || x963[0] != 0x04 {
		return nil, ErrInvalidPublicKey
	}
	pub, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), x963)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidPublicKey, err)
	}
	return pub, nil
}

// ParseECDHPublicKeyX963, 65 baytlık x963 anahtarını crypto/ecdh açık anahtarına çevirir.
func ParseECDHPublicKeyX963(x963 []byte) (*ecdh.PublicKey, error) {
	if len(x963) != 65 || x963[0] != 0x04 {
		return nil, ErrInvalidPublicKey
	}
	pub, err := ecdh.P256().NewPublicKey(x963)
	if err != nil {
		return nil, ErrInvalidPublicKey
	}
	return pub, nil
}
