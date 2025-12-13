package impl

import (
	"crypto/hmac"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"fmt"
	"hash"

	"github.com/sagerenn/goipsec/pkg/crypto"
)

// HMAC implements Integrifier using HMAC.
type HMAC struct {
	key        []byte
	hashFunc   func() hash.Hash
	outputSize int // Truncated output size
	fullSize   int // Full hash output size
}

// NewHMACSHA1_96 creates HMAC-SHA1 truncated to 96 bits.
func NewHMACSHA1_96(key []byte) (crypto.Integrifier, error) {
	if len(key) != 20 {
		return nil, fmt.Errorf("hmac-sha1-96: invalid key size %d, want 20", len(key))
	}
	return &HMAC{
		key:        key,
		hashFunc:   sha1.New,
		outputSize: 12,
		fullSize:   sha1.Size,
	}, nil
}

// NewHMACSHA256_128 creates HMAC-SHA256 truncated to 128 bits.
func NewHMACSHA256_128(key []byte) (crypto.Integrifier, error) {
	if len(key) != 32 {
		return nil, fmt.Errorf("hmac-sha256-128: invalid key size %d, want 32", len(key))
	}
	return &HMAC{
		key:        key,
		hashFunc:   sha256.New,
		outputSize: 16,
		fullSize:   sha256.Size,
	}, nil
}

// NewHMACSHA384_192 creates HMAC-SHA384 truncated to 192 bits.
func NewHMACSHA384_192(key []byte) (crypto.Integrifier, error) {
	if len(key) != 48 {
		return nil, fmt.Errorf("hmac-sha384-192: invalid key size %d, want 48", len(key))
	}
	return &HMAC{
		key:        key,
		hashFunc:   sha512.New384,
		outputSize: 24,
		fullSize:   sha512.Size384,
	}, nil
}

// NewHMACSHA512_256 creates HMAC-SHA512 truncated to 256 bits.
func NewHMACSHA512_256(key []byte) (crypto.Integrifier, error) {
	if len(key) != 64 {
		return nil, fmt.Errorf("hmac-sha512-256: invalid key size %d, want 64", len(key))
	}
	return &HMAC{
		key:        key,
		hashFunc:   sha512.New,
		outputSize: 32,
		fullSize:   sha512.Size,
	}, nil
}

// Sign computes the HMAC and returns the truncated output.
func (h *HMAC) Sign(data []byte) []byte {
	mac := hmac.New(h.hashFunc, h.key)
	mac.Write(data)
	sum := mac.Sum(nil)
	return sum[:h.outputSize]
}

// Verify checks if the MAC is valid.
func (h *HMAC) Verify(data, mac []byte) bool {
	expected := h.Sign(data)
	return hmac.Equal(expected, mac)
}

// Size returns the truncated MAC size.
func (h *HMAC) Size() int {
	return h.outputSize
}

// KeySize returns the key size.
func (h *HMAC) KeySize() int {
	return len(h.key)
}

func init() {
	crypto.DefaultRegistry.RegisterIntegrifier(crypto.IntegrityHMAC_SHA1_96, NewHMACSHA1_96)
	crypto.DefaultRegistry.RegisterIntegrifier(crypto.IntegrityHMAC_SHA2_256_128, NewHMACSHA256_128)
	crypto.DefaultRegistry.RegisterIntegrifier(crypto.IntegrityHMAC_SHA2_384_192, NewHMACSHA384_192)
	crypto.DefaultRegistry.RegisterIntegrifier(crypto.IntegrityHMAC_SHA2_512_256, NewHMACSHA512_256)
}
