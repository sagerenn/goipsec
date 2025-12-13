package impl

import (
	"crypto/cipher"
	"crypto/des"
	"fmt"

	"github.com/sagerenn/goipsec/pkg/crypto"
)

// TripleDESCBC implements Encrypter using 3DES-CBC.
type TripleDESCBC struct {
	key []byte
}

// NewTripleDESCBC creates a new 3DES-CBC encrypter.
func NewTripleDESCBC(key []byte) (crypto.Encrypter, error) {
	if len(key) != 24 {
		return nil, fmt.Errorf("3des-cbc: invalid key size %d, want 24", len(key))
	}
	return &TripleDESCBC{key: key}, nil
}

// Encrypt encrypts plaintext using 3DES-CBC.
func (t *TripleDESCBC) Encrypt(iv, plaintext []byte) []byte {
	block, _ := des.NewTripleDESCipher(t.key)
	ciphertext := make([]byte, len(plaintext))
	mode := cipher.NewCBCEncrypter(block, iv)
	mode.CryptBlocks(ciphertext, plaintext)
	return ciphertext
}

// Decrypt decrypts ciphertext using 3DES-CBC.
func (t *TripleDESCBC) Decrypt(iv, ciphertext []byte) []byte {
	block, _ := des.NewTripleDESCipher(t.key)
	plaintext := make([]byte, len(ciphertext))
	mode := cipher.NewCBCDecrypter(block, iv)
	mode.CryptBlocks(plaintext, ciphertext)
	return plaintext
}

// BlockSize returns 8 (DES block size).
func (t *TripleDESCBC) BlockSize() int {
	return des.BlockSize
}

// IVSize returns 8 (same as block size for CBC).
func (t *TripleDESCBC) IVSize() int {
	return des.BlockSize
}

// KeySize returns 24 (3DES key size).
func (t *TripleDESCBC) KeySize() int {
	return 24
}

func init() {
	crypto.DefaultRegistry.RegisterEncrypter(crypto.Encryption3DES, NewTripleDESCBC)
}
