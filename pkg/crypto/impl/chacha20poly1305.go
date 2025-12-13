package impl

import (
	"crypto/cipher"
	"fmt"

	"golang.org/x/crypto/chacha20poly1305"

	"github.com/sagerenn/goipsec/pkg/crypto"
)

// ChaCha20Poly1305 implements AEAD using ChaCha20-Poly1305.
type ChaCha20Poly1305 struct {
	aead cipher.AEAD
}

// NewChaCha20Poly1305 creates a new ChaCha20-Poly1305 AEAD.
func NewChaCha20Poly1305(key []byte) (crypto.AEAD, error) {
	if len(key) != chacha20poly1305.KeySize {
		return nil, fmt.Errorf("chacha20poly1305: invalid key size %d, want %d",
			len(key), chacha20poly1305.KeySize)
	}

	aead, err := chacha20poly1305.New(key)
	if err != nil {
		return nil, fmt.Errorf("create chacha20poly1305: %w", err)
	}

	return &ChaCha20Poly1305{aead: aead}, nil
}

// Seal encrypts and authenticates plaintext.
func (c *ChaCha20Poly1305) Seal(dst, nonce, plaintext, additionalData []byte) []byte {
	return c.aead.Seal(dst, nonce, plaintext, additionalData)
}

// Open decrypts and verifies ciphertext.
func (c *ChaCha20Poly1305) Open(dst, nonce, ciphertext, additionalData []byte) ([]byte, error) {
	return c.aead.Open(dst, nonce, ciphertext, additionalData)
}

// NonceSize returns the nonce size (12 bytes).
func (c *ChaCha20Poly1305) NonceSize() int {
	return chacha20poly1305.NonceSize
}

// Overhead returns the tag size (16 bytes).
func (c *ChaCha20Poly1305) Overhead() int {
	return chacha20poly1305.Overhead
}

// KeySize returns the key size (32 bytes).
func (c *ChaCha20Poly1305) KeySize() int {
	return chacha20poly1305.KeySize
}

func init() {
	crypto.DefaultRegistry.RegisterAEAD(crypto.EncryptionCHACHA20_POLY1305, NewChaCha20Poly1305)
}
