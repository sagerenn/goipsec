// Package impl provides cryptographic implementations.
package impl

import (
	"crypto/aes"
	"crypto/cipher"
	"fmt"

	"github.com/sagerenn/goipsec/pkg/crypto"
)

// AESGCM implements AEAD using AES-GCM.
type AESGCM struct {
	aead    cipher.AEAD
	keySize int
	tagSize int // 8, 12, or 16 bytes
}

// NewAESGCM creates a new AES-GCM AEAD.
// tagSize should be 8, 12, or 16 (default 16).
func NewAESGCM(key []byte, tagSize int) (*AESGCM, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("create AES cipher: %w", err)
	}

	if tagSize == 0 {
		tagSize = 16
	}

	aead, err := cipher.NewGCMWithTagSize(block, tagSize)
	if err != nil {
		return nil, fmt.Errorf("create GCM: %w", err)
	}

	return &AESGCM{
		aead:    aead,
		keySize: len(key),
		tagSize: tagSize,
	}, nil
}

// Seal encrypts and authenticates plaintext.
func (g *AESGCM) Seal(dst, nonce, plaintext, additionalData []byte) []byte {
	return g.aead.Seal(dst, nonce, plaintext, additionalData)
}

// Open decrypts and verifies ciphertext.
func (g *AESGCM) Open(dst, nonce, ciphertext, additionalData []byte) ([]byte, error) {
	return g.aead.Open(dst, nonce, ciphertext, additionalData)
}

// NonceSize returns the nonce size (12 bytes for GCM).
func (g *AESGCM) NonceSize() int {
	return g.aead.NonceSize()
}

// Overhead returns the tag size.
func (g *AESGCM) Overhead() int {
	return g.tagSize
}

// KeySize returns the key size.
func (g *AESGCM) KeySize() int {
	return g.keySize
}

// NewAESGCM8 creates AES-GCM with 8-byte tag.
func NewAESGCM8(key []byte) (crypto.AEAD, error) {
	return NewAESGCM(key, 8)
}

// NewAESGCM12 creates AES-GCM with 12-byte tag.
func NewAESGCM12(key []byte) (crypto.AEAD, error) {
	return NewAESGCM(key, 12)
}

// NewAESGCM16 creates AES-GCM with 16-byte tag.
func NewAESGCM16(key []byte) (crypto.AEAD, error) {
	return NewAESGCM(key, 16)
}

func init() {
	// Register AES-GCM variants
	crypto.DefaultRegistry.RegisterAEAD(crypto.EncryptionAES_GCM_8, NewAESGCM8)
	crypto.DefaultRegistry.RegisterAEAD(crypto.EncryptionAES_GCM_12, NewAESGCM12)
	crypto.DefaultRegistry.RegisterAEAD(crypto.EncryptionAES_GCM_16, NewAESGCM16)
}
