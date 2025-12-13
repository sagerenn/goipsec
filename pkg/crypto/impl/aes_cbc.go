package impl

import (
	"crypto/aes"
	"crypto/cipher"
	"fmt"

	"github.com/sagerenn/goipsec/pkg/crypto"
)

// AESCBC implements Encrypter using AES-CBC.
type AESCBC struct {
	key []byte
}

// NewAESCBC creates a new AES-CBC encrypter.
func NewAESCBC(key []byte) (crypto.Encrypter, error) {
	keyLen := len(key)
	if keyLen != 16 && keyLen != 24 && keyLen != 32 {
		return nil, fmt.Errorf("aes-cbc: invalid key size %d, want 16, 24, or 32", keyLen)
	}
	return &AESCBC{key: key}, nil
}

// Encrypt encrypts plaintext using AES-CBC.
func (a *AESCBC) Encrypt(iv, plaintext []byte) []byte {
	block, _ := aes.NewCipher(a.key)
	ciphertext := make([]byte, len(plaintext))
	mode := cipher.NewCBCEncrypter(block, iv)
	mode.CryptBlocks(ciphertext, plaintext)
	return ciphertext
}

// Decrypt decrypts ciphertext using AES-CBC.
func (a *AESCBC) Decrypt(iv, ciphertext []byte) []byte {
	block, _ := aes.NewCipher(a.key)
	plaintext := make([]byte, len(ciphertext))
	mode := cipher.NewCBCDecrypter(block, iv)
	mode.CryptBlocks(plaintext, ciphertext)
	return plaintext
}

// BlockSize returns 16 (AES block size).
func (a *AESCBC) BlockSize() int {
	return aes.BlockSize
}

// IVSize returns 16 (same as block size for CBC).
func (a *AESCBC) IVSize() int {
	return aes.BlockSize
}

// KeySize returns the key size.
func (a *AESCBC) KeySize() int {
	return len(a.key)
}

func init() {
	crypto.DefaultRegistry.RegisterEncrypter(crypto.EncryptionAES_CBC, NewAESCBC)
}
