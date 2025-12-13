// Package impl provides cryptographic implementations.
package impl

import (
	"crypto/aes"
	"crypto/cipher"
	"fmt"

	"github.com/sagerenn/goipsec/pkg/crypto"
)

// AESGCMESP implements AEAD for AES-GCM in ESP mode per RFC 4106.
// The key material includes a 4-byte salt that is prepended to the 8-byte IV
// to form the 12-byte nonce used by AES-GCM.
type AESGCMESP struct {
	aead    cipher.AEAD
	salt    [4]byte // 4-byte salt from key material
	keySize int
	tagSize int // 8, 12, or 16 bytes
}

// NewAESGCMESP creates a new AES-GCM AEAD for ESP.
// keyMaterial must be key (16/24/32 bytes) + salt (4 bytes).
// tagSize should be 8, 12, or 16 (default 16).
func NewAESGCMESP(keyMaterial []byte, tagSize int) (*AESGCMESP, error) {
	if len(keyMaterial) < 5 {
		return nil, fmt.Errorf("key material too short: %d bytes (need at least 5)", len(keyMaterial))
	}

	// Extract key and salt (salt is last 4 bytes)
	keyLen := len(keyMaterial) - 4
	key := keyMaterial[:keyLen]
	salt := keyMaterial[keyLen:]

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

	g := &AESGCMESP{
		aead:    aead,
		keySize: len(keyMaterial),
		tagSize: tagSize,
	}
	copy(g.salt[:], salt)

	return g, nil
}

// Seal encrypts and authenticates plaintext.
// iv must be 8 bytes (the IV that appears in the ESP packet).
// The actual GCM nonce is constructed as salt (4 bytes) || iv (8 bytes).
func (g *AESGCMESP) Seal(dst, iv, plaintext, additionalData []byte) []byte {
	// Construct 12-byte nonce: salt || iv
	nonce := make([]byte, 12)
	copy(nonce[:4], g.salt[:])
	copy(nonce[4:], iv)

	return g.aead.Seal(dst, nonce, plaintext, additionalData)
}

// Open decrypts and verifies ciphertext.
// iv must be 8 bytes (the IV from the ESP packet).
// The actual GCM nonce is constructed as salt (4 bytes) || iv (8 bytes).
func (g *AESGCMESP) Open(dst, iv, ciphertext, additionalData []byte) ([]byte, error) {
	// Construct 12-byte nonce: salt || iv
	nonce := make([]byte, 12)
	copy(nonce[:4], g.salt[:])
	copy(nonce[4:], iv)

	return g.aead.Open(dst, nonce, ciphertext, additionalData)
}

// NonceSize returns the IV size for ESP packets (8 bytes).
// Note: This is the size of the IV that goes in the ESP packet,
// not the full GCM nonce size (which is 12 bytes = 4-byte salt + 8-byte IV).
func (g *AESGCMESP) NonceSize() int {
	return 8 // IV size in ESP packet
}

// Overhead returns the tag size.
func (g *AESGCMESP) Overhead() int {
	return g.tagSize
}

// KeySize returns the full key material size (key + salt).
func (g *AESGCMESP) KeySize() int {
	return g.keySize
}

// NewAESGCMESP8 creates AES-GCM-ESP with 8-byte tag.
func NewAESGCMESP8(keyMaterial []byte) (crypto.AEAD, error) {
	return NewAESGCMESP(keyMaterial, 8)
}

// NewAESGCMESP12 creates AES-GCM-ESP with 12-byte tag.
func NewAESGCMESP12(keyMaterial []byte) (crypto.AEAD, error) {
	return NewAESGCMESP(keyMaterial, 12)
}

// NewAESGCMESP16 creates AES-GCM-ESP with 16-byte tag.
func NewAESGCMESP16(keyMaterial []byte) (crypto.AEAD, error) {
	return NewAESGCMESP(keyMaterial, 16)
}

func init() {
	// Register AES-GCM-ESP variants for ESP encryption
	// These use salt-based nonce construction per RFC 4106
	crypto.DefaultRegistry.RegisterESPAEAD(crypto.EncryptionAES_GCM_8, NewAESGCMESP8)
	crypto.DefaultRegistry.RegisterESPAEAD(crypto.EncryptionAES_GCM_12, NewAESGCMESP12)
	crypto.DefaultRegistry.RegisterESPAEAD(crypto.EncryptionAES_GCM_16, NewAESGCMESP16)
}
