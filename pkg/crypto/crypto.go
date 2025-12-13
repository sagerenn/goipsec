// Package crypto provides cryptographic interfaces and factories for IPsec.
package crypto

import (
	"crypto/rand"
	"fmt"
	"io"
)

// TransformType represents the type of cryptographic transform.
type TransformType uint8

const (
	TransformTypeEncryption TransformType = 1
	TransformTypePRF        TransformType = 2
	TransformTypeIntegrity  TransformType = 3
	TransformTypeDH         TransformType = 4
	TransformTypeESN        TransformType = 5
)

// Encrypter provides symmetric encryption/decryption for non-AEAD ciphers.
type Encrypter interface {
	// Encrypt encrypts plaintext using the given IV.
	// The plaintext must be padded to the block size.
	Encrypt(iv, plaintext []byte) []byte

	// Decrypt decrypts ciphertext using the given IV.
	// Returns plaintext (still padded).
	Decrypt(iv, ciphertext []byte) []byte

	// BlockSize returns the cipher block size in bytes.
	BlockSize() int

	// IVSize returns the required IV size in bytes.
	IVSize() int

	// KeySize returns the key size in bytes.
	KeySize() int
}

// AEAD provides authenticated encryption with associated data.
type AEAD interface {
	// Seal encrypts and authenticates plaintext with additional data.
	// dst can be nil or a slice to append to.
	Seal(dst, nonce, plaintext, additionalData []byte) []byte

	// Open decrypts and verifies ciphertext with additional data.
	// Returns plaintext or error if authentication fails.
	Open(dst, nonce, ciphertext, additionalData []byte) ([]byte, error)

	// NonceSize returns the required nonce size in bytes.
	NonceSize() int

	// Overhead returns the authentication tag size in bytes.
	Overhead() int

	// KeySize returns the key size in bytes.
	KeySize() int
}

// Integrifier provides message authentication (HMAC).
type Integrifier interface {
	// Sign computes the MAC for the given data.
	Sign(data []byte) []byte

	// Verify checks if the MAC is valid for the given data.
	Verify(data, mac []byte) bool

	// Size returns the MAC size in bytes.
	Size() int

	// KeySize returns the key size in bytes.
	KeySize() int
}

// PRF provides pseudo-random function for key derivation.
type PRF interface {
	// PRF computes PRF(key, data).
	PRF(key, data []byte) []byte

	// PRFPlus generates arbitrary length output using PRF+.
	// seed is the initial data, length is desired output bytes.
	PRFPlus(key, seed []byte, length int) []byte

	// KeySize returns the preferred key size in bytes.
	KeySize() int

	// OutputSize returns the PRF output size in bytes.
	OutputSize() int
}

// DHGroup provides Diffie-Hellman key exchange.
type DHGroup interface {
	// GenerateKeypair generates a new DH keypair.
	// Returns (privateKey, publicKey, error).
	GenerateKeypair() (private, public []byte, err error)

	// ComputeShared computes the shared secret from private key and peer's public key.
	ComputeShared(private, peerPublic []byte) ([]byte, error)

	// Group returns the IANA DH group number.
	Group() uint16

	// PublicKeySize returns the public key size in bytes.
	PublicKeySize() int

	// SharedSecretSize returns the shared secret size in bytes.
	SharedSecretSize() int
}

// Transform IDs for encryption (RFC 7296)
const (
	EncryptionDES_IV64    uint16 = 1
	EncryptionDES         uint16 = 2
	Encryption3DES        uint16 = 3
	EncryptionRC5         uint16 = 4
	EncryptionIDEA        uint16 = 5
	EncryptionCAST        uint16 = 6
	EncryptionBlowfish    uint16 = 7
	Encryption3IDEA       uint16 = 8
	EncryptionDES_IV32    uint16 = 9
	EncryptionNULL        uint16 = 11
	EncryptionAES_CBC     uint16 = 12
	EncryptionAES_CTR     uint16 = 13
	EncryptionAES_CCM_8   uint16 = 14
	EncryptionAES_CCM_12  uint16 = 15
	EncryptionAES_CCM_16  uint16 = 16
	EncryptionAES_GCM_8   uint16 = 18
	EncryptionAES_GCM_12  uint16 = 19
	EncryptionAES_GCM_16  uint16 = 20
	EncryptionNULL_AUTH   uint16 = 21
	EncryptionCAMELLIA_CBC uint16 = 23
	EncryptionCAMELLIA_CTR uint16 = 24
	EncryptionCAMELLIA_CCM_8  uint16 = 25
	EncryptionCAMELLIA_CCM_12 uint16 = 26
	EncryptionCAMELLIA_CCM_16 uint16 = 27
	EncryptionCHACHA20_POLY1305 uint16 = 28
)

// Transform IDs for PRF (RFC 7296)
const (
	PRF_HMAC_MD5      uint16 = 1
	PRF_HMAC_SHA1     uint16 = 2
	PRF_HMAC_TIGER    uint16 = 3
	PRF_AES128_XCBC   uint16 = 4
	PRF_HMAC_SHA2_256 uint16 = 5
	PRF_HMAC_SHA2_384 uint16 = 6
	PRF_HMAC_SHA2_512 uint16 = 7
	PRF_AES128_CMAC   uint16 = 8
)

// Transform IDs for Integrity (RFC 7296)
const (
	IntegrityNONE            uint16 = 0
	IntegrityHMAC_MD5_96     uint16 = 1
	IntegrityHMAC_SHA1_96    uint16 = 2
	IntegrityDES_MAC         uint16 = 3
	IntegrityKPDK_MD5        uint16 = 4
	IntegrityAES_XCBC_96     uint16 = 5
	IntegrityHMAC_MD5_128    uint16 = 6
	IntegrityHMAC_SHA1_160   uint16 = 7
	IntegrityAES_CMAC_96     uint16 = 8
	IntegrityAES_128_GMAC    uint16 = 9
	IntegrityAES_192_GMAC    uint16 = 10
	IntegrityAES_256_GMAC    uint16 = 11
	IntegrityHMAC_SHA2_256_128 uint16 = 12
	IntegrityHMAC_SHA2_384_192 uint16 = 13
	IntegrityHMAC_SHA2_512_256 uint16 = 14
)

// Transform IDs for DH Groups (RFC 7296)
const (
	DHGroupNONE     uint16 = 0
	DHGroupMODP768  uint16 = 1
	DHGroupMODP1024 uint16 = 2
	DHGroupMODP1536 uint16 = 5
	DHGroupMODP2048 uint16 = 14
	DHGroupMODP3072 uint16 = 15
	DHGroupMODP4096 uint16 = 16
	DHGroupMODP6144 uint16 = 17
	DHGroupMODP8192 uint16 = 18
	DHGroupECP256   uint16 = 19
	DHGroupECP384   uint16 = 20
	DHGroupECP521   uint16 = 21
	DHGroupCURVE25519 uint16 = 31
)

// Registry holds registered crypto implementations.
type Registry struct {
	encrypters   map[uint16]func(key []byte) (Encrypter, error)
	aeads        map[uint16]func(key []byte) (AEAD, error)
	espAeads     map[uint16]func(key []byte) (AEAD, error) // ESP-specific AEADs with salt
	integrifiers map[uint16]func(key []byte) (Integrifier, error)
	prfs         map[uint16]func() PRF
	dhGroups     map[uint16]func() (DHGroup, error)
}

// NewRegistry creates a new crypto registry.
func NewRegistry() *Registry {
	return &Registry{
		encrypters:   make(map[uint16]func(key []byte) (Encrypter, error)),
		aeads:        make(map[uint16]func(key []byte) (AEAD, error)),
		espAeads:     make(map[uint16]func(key []byte) (AEAD, error)),
		integrifiers: make(map[uint16]func(key []byte) (Integrifier, error)),
		prfs:         make(map[uint16]func() PRF),
		dhGroups:     make(map[uint16]func() (DHGroup, error)),
	}
}

// RegisterEncrypter registers an Encrypter factory.
func (r *Registry) RegisterEncrypter(id uint16, factory func(key []byte) (Encrypter, error)) {
	r.encrypters[id] = factory
}

// RegisterAEAD registers an AEAD factory.
func (r *Registry) RegisterAEAD(id uint16, factory func(key []byte) (AEAD, error)) {
	r.aeads[id] = factory
}

// RegisterESPAEAD registers an ESP-specific AEAD factory.
// ESP AEADs use salt-based nonce construction per RFC 4106/4309.
func (r *Registry) RegisterESPAEAD(id uint16, factory func(key []byte) (AEAD, error)) {
	r.espAeads[id] = factory
}

// RegisterIntegrifier registers an Integrifier factory.
func (r *Registry) RegisterIntegrifier(id uint16, factory func(key []byte) (Integrifier, error)) {
	r.integrifiers[id] = factory
}

// RegisterPRF registers a PRF factory.
func (r *Registry) RegisterPRF(id uint16, factory func() PRF) {
	r.prfs[id] = factory
}

// RegisterDHGroup registers a DHGroup factory.
func (r *Registry) RegisterDHGroup(id uint16, factory func() (DHGroup, error)) {
	r.dhGroups[id] = factory
}

// NewEncrypter creates an Encrypter by transform ID.
func (r *Registry) NewEncrypter(id uint16, key []byte) (Encrypter, error) {
	factory, ok := r.encrypters[id]
	if !ok {
		return nil, fmt.Errorf("unsupported encryption transform: %d", id)
	}
	return factory(key)
}

// NewAEAD creates an AEAD by transform ID.
func (r *Registry) NewAEAD(id uint16, key []byte) (AEAD, error) {
	factory, ok := r.aeads[id]
	if !ok {
		return nil, fmt.Errorf("unsupported AEAD transform: %d", id)
	}
	return factory(key)
}

// NewESPAEAD creates an ESP-specific AEAD by transform ID.
// The key parameter must include the salt (key + salt).
// Returns an AEAD with NonceSize() = 8 (the IV size in ESP packet).
func (r *Registry) NewESPAEAD(id uint16, key []byte) (AEAD, error) {
	factory, ok := r.espAeads[id]
	if !ok {
		return nil, fmt.Errorf("unsupported ESP AEAD transform: %d", id)
	}
	return factory(key)
}

// NewIntegrifier creates an Integrifier by transform ID.
func (r *Registry) NewIntegrifier(id uint16, key []byte) (Integrifier, error) {
	factory, ok := r.integrifiers[id]
	if !ok {
		return nil, fmt.Errorf("unsupported integrity transform: %d", id)
	}
	return factory(key)
}

// NewPRF creates a PRF by transform ID.
func (r *Registry) NewPRF(id uint16) (PRF, error) {
	factory, ok := r.prfs[id]
	if !ok {
		return nil, fmt.Errorf("unsupported PRF transform: %d", id)
	}
	return factory(), nil
}

// NewDHGroup creates a DHGroup by group ID.
func (r *Registry) NewDHGroup(id uint16) (DHGroup, error) {
	factory, ok := r.dhGroups[id]
	if !ok {
		return nil, fmt.Errorf("unsupported DH group: %d", id)
	}
	return factory()
}

// IsAEAD returns true if the encryption transform ID is an AEAD cipher.
func IsAEAD(id uint16) bool {
	switch id {
	case EncryptionAES_CCM_8, EncryptionAES_CCM_12, EncryptionAES_CCM_16,
		EncryptionAES_GCM_8, EncryptionAES_GCM_12, EncryptionAES_GCM_16,
		EncryptionCAMELLIA_CCM_8, EncryptionCAMELLIA_CCM_12, EncryptionCAMELLIA_CCM_16,
		EncryptionCHACHA20_POLY1305:
		return true
	}
	return false
}

// EncryptionKeySize returns the key size for an encryption transform.
// For AEAD ciphers used in ESP (AES-GCM, AES-CCM), this includes the salt.
func EncryptionKeySize(id uint16, keyLen int) int {
	// keyLen is in bits from the attribute
	baseKeySize := 0
	if keyLen > 0 {
		baseKeySize = keyLen / 8
	} else {
		// Default sizes
		switch id {
		case EncryptionDES, EncryptionDES_IV64, EncryptionDES_IV32:
			baseKeySize = 8
		case Encryption3DES:
			baseKeySize = 24
		case EncryptionAES_CBC, EncryptionAES_CTR,
			EncryptionAES_GCM_8, EncryptionAES_GCM_12, EncryptionAES_GCM_16,
			EncryptionAES_CCM_8, EncryptionAES_CCM_12, EncryptionAES_CCM_16:
			baseKeySize = 16 // 128-bit default
		case EncryptionCHACHA20_POLY1305:
			baseKeySize = 32
		default:
			baseKeySize = 16
		}
	}

	// For AEAD ciphers in ESP, add salt size per RFC 4106 (AES-GCM) / RFC 4309 (AES-CCM)
	// Salt is 4 bytes for AES-GCM, 3 bytes for AES-CCM
	switch id {
	case EncryptionAES_GCM_8, EncryptionAES_GCM_12, EncryptionAES_GCM_16:
		return baseKeySize + 4 // 4-byte salt for AES-GCM (RFC 4106)
	case EncryptionAES_CCM_8, EncryptionAES_CCM_12, EncryptionAES_CCM_16:
		return baseKeySize + 3 // 3-byte salt for AES-CCM (RFC 4309)
	}
	return baseKeySize
}

// IntegrityKeySize returns the key size for an integrity transform.
func IntegrityKeySize(id uint16) int {
	switch id {
	case IntegrityHMAC_MD5_96, IntegrityHMAC_MD5_128:
		return 16
	case IntegrityHMAC_SHA1_96, IntegrityHMAC_SHA1_160:
		return 20
	case IntegrityHMAC_SHA2_256_128:
		return 32
	case IntegrityHMAC_SHA2_384_192:
		return 48
	case IntegrityHMAC_SHA2_512_256:
		return 64
	case IntegrityAES_XCBC_96, IntegrityAES_CMAC_96:
		return 16
	default:
		return 0
	}
}

// IntegrityOutputSize returns the MAC output size for an integrity transform.
func IntegrityOutputSize(id uint16) int {
	switch id {
	case IntegrityHMAC_MD5_96, IntegrityHMAC_SHA1_96, IntegrityAES_XCBC_96, IntegrityAES_CMAC_96:
		return 12
	case IntegrityHMAC_MD5_128:
		return 16
	case IntegrityHMAC_SHA1_160:
		return 20
	case IntegrityHMAC_SHA2_256_128:
		return 16
	case IntegrityHMAC_SHA2_384_192:
		return 24
	case IntegrityHMAC_SHA2_512_256:
		return 32
	default:
		return 0
	}
}

// PRFKeySize returns the key size for a PRF transform.
func PRFKeySize(id uint16) int {
	switch id {
	case PRF_HMAC_MD5:
		return 16
	case PRF_HMAC_SHA1:
		return 20
	case PRF_HMAC_SHA2_256:
		return 32
	case PRF_HMAC_SHA2_384:
		return 48
	case PRF_HMAC_SHA2_512:
		return 64
	case PRF_AES128_XCBC, PRF_AES128_CMAC:
		return 16
	default:
		return 32
	}
}

// PRFOutputSize returns the output size for a PRF transform.
func PRFOutputSize(id uint16) int {
	switch id {
	case PRF_HMAC_MD5:
		return 16
	case PRF_HMAC_SHA1:
		return 20
	case PRF_HMAC_SHA2_256:
		return 32
	case PRF_HMAC_SHA2_384:
		return 48
	case PRF_HMAC_SHA2_512:
		return 64
	case PRF_AES128_XCBC, PRF_AES128_CMAC:
		return 16
	default:
		return 32
	}
}

// RandomBytes generates cryptographically secure random bytes.
func RandomBytes(n int) ([]byte, error) {
	b := make([]byte, n)
	if _, err := io.ReadFull(rand.Reader, b); err != nil {
		return nil, fmt.Errorf("random bytes: %w", err)
	}
	return b, nil
}

// RandomNonce generates a random nonce of the given size.
func RandomNonce(size int) ([]byte, error) {
	return RandomBytes(size)
}

// DefaultRegistry is the global crypto registry with all implementations.
var DefaultRegistry = NewRegistry()
