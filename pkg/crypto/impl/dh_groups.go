package impl

import (
	"crypto/elliptic"
	"crypto/rand"
	"fmt"
	"math/big"

	"golang.org/x/crypto/curve25519"

	"github.com/sagerenn/goipsec/pkg/crypto"
)

// MODP groups (RFC 3526 and RFC 2409)
var (
	// MODP1024 parameters (RFC 2409 Second Oakley Group)
	modp1024P, _ = new(big.Int).SetString("FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74020BBEA63B139B22514A08798E3404DDEF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7EDEE386BFB5A899FA5AE9F24117C4B1FE649286651ECE65381FFFFFFFFFFFFFFFF", 16)
	modp1024G    = big.NewInt(2)

	// MODP2048 parameters
	modp2048P, _ = new(big.Int).SetString("FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74020BBEA63B139B22514A08798E3404DDEF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7EDEE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3DC2007CB8A163BF0598DA48361C55D39A69163FA8FD24CF5F83655D23DCA3AD961C62F356208552BB9ED529077096966D670C354E4ABC9804F1746C08CA18217C32905E462E36CE3BE39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9DE2BCBF6955817183995497CEA956AE515D2261898FA051015728E5A8AACAA68FFFFFFFFFFFFFFFF", 16)
	modp2048G    = big.NewInt(2)
)

// MODP1024 implements DHGroup for 1024-bit MODP group.
type MODP1024 struct{}

// NewMODP1024 creates a new 1024-bit MODP DH group.
func NewMODP1024() (crypto.DHGroup, error) {
	return &MODP1024{}, nil
}

// GenerateKeypair generates a MODP1024 keypair.
func (m *MODP1024) GenerateKeypair() (private, public []byte, err error) {
	// Generate random private key (128 bytes = 1024 bits)
	priv := make([]byte, 128)
	if _, err := rand.Read(priv); err != nil {
		return nil, nil, fmt.Errorf("generate private key: %w", err)
	}

	// Ensure private key is valid (1 < priv < p-1)
	privInt := new(big.Int).SetBytes(priv)
	pMinus1 := new(big.Int).Sub(modp1024P, big.NewInt(1))
	privInt.Mod(privInt, pMinus1)
	if privInt.Sign() == 0 {
		privInt.SetInt64(1)
	}

	// Compute public key: g^priv mod p
	pubInt := new(big.Int).Exp(modp1024G, privInt, modp1024P)

	// Pad to 128 bytes
	private = padBigInt(privInt, 128)
	public = padBigInt(pubInt, 128)

	return private, public, nil
}

// ComputeShared computes the shared secret.
func (m *MODP1024) ComputeShared(private, peerPublic []byte) ([]byte, error) {
	privInt := new(big.Int).SetBytes(private)
	pubInt := new(big.Int).SetBytes(peerPublic)

	// Validate peer public key (1 < pub < p-1)
	if pubInt.Cmp(big.NewInt(1)) <= 0 || pubInt.Cmp(modp1024P) >= 0 {
		return nil, fmt.Errorf("invalid peer public key")
	}

	// Compute shared secret: pub^priv mod p
	shared := new(big.Int).Exp(pubInt, privInt, modp1024P)

	return padBigInt(shared, 128), nil
}

// Group returns the group ID.
func (m *MODP1024) Group() uint16 {
	return crypto.DHGroupMODP1024
}

// PublicKeySize returns 128 bytes.
func (m *MODP1024) PublicKeySize() int {
	return 128
}

// SharedSecretSize returns 128 bytes.
func (m *MODP1024) SharedSecretSize() int {
	return 128
}

// MODP2048 implements DHGroup for 2048-bit MODP group.
type MODP2048 struct{}

// NewMODP2048 creates a new 2048-bit MODP DH group.
func NewMODP2048() (crypto.DHGroup, error) {
	return &MODP2048{}, nil
}

// GenerateKeypair generates a MODP2048 keypair.
func (m *MODP2048) GenerateKeypair() (private, public []byte, err error) {
	// Generate random private key (256 bytes = 2048 bits)
	priv := make([]byte, 256)
	if _, err := rand.Read(priv); err != nil {
		return nil, nil, fmt.Errorf("generate private key: %w", err)
	}

	// Ensure private key is valid (1 < priv < p-1)
	privInt := new(big.Int).SetBytes(priv)
	pMinus1 := new(big.Int).Sub(modp2048P, big.NewInt(1))
	privInt.Mod(privInt, pMinus1)
	if privInt.Sign() == 0 {
		privInt.SetInt64(1)
	}

	// Compute public key: g^priv mod p
	pubInt := new(big.Int).Exp(modp2048G, privInt, modp2048P)

	// Pad to 256 bytes
	private = padBigInt(privInt, 256)
	public = padBigInt(pubInt, 256)

	return private, public, nil
}

// ComputeShared computes the shared secret.
func (m *MODP2048) ComputeShared(private, peerPublic []byte) ([]byte, error) {
	privInt := new(big.Int).SetBytes(private)
	peerPubInt := new(big.Int).SetBytes(peerPublic)

	// Validate peer's public key
	if peerPubInt.Cmp(big.NewInt(1)) <= 0 || peerPubInt.Cmp(modp2048P) >= 0 {
		return nil, fmt.Errorf("invalid peer public key")
	}

	// Compute shared secret: peerPub^priv mod p
	shared := new(big.Int).Exp(peerPubInt, privInt, modp2048P)

	return padBigInt(shared, 256), nil
}

// Group returns the IANA group number (14).
func (m *MODP2048) Group() uint16 {
	return crypto.DHGroupMODP2048
}

// PublicKeySize returns 256 bytes.
func (m *MODP2048) PublicKeySize() int {
	return 256
}

// SharedSecretSize returns 256 bytes.
func (m *MODP2048) SharedSecretSize() int {
	return 256
}

// ECP256 implements DHGroup for NIST P-256 elliptic curve.
type ECP256 struct{}

// NewECP256 creates a new P-256 ECDH group.
func NewECP256() (crypto.DHGroup, error) {
	return &ECP256{}, nil
}

// GenerateKeypair generates an ECP256 keypair.
func (e *ECP256) GenerateKeypair() (private, public []byte, err error) {
	curve := elliptic.P256()
	priv, x, y, err := elliptic.GenerateKey(curve, rand.Reader)
	if err != nil {
		return nil, nil, fmt.Errorf("generate key: %w", err)
	}

	// Public key is uncompressed: 0x04 || x || y
	pub := elliptic.Marshal(curve, x, y)

	return priv, pub, nil
}

// ComputeShared computes the shared secret using ECDH.
func (e *ECP256) ComputeShared(private, peerPublic []byte) ([]byte, error) {
	curve := elliptic.P256()

	// Unmarshal peer's public key
	x, y := elliptic.Unmarshal(curve, peerPublic)
	if x == nil {
		return nil, fmt.Errorf("invalid peer public key")
	}

	// Compute shared point
	sx, _ := curve.ScalarMult(x, y, private)
	if sx == nil {
		return nil, fmt.Errorf("ECDH computation failed")
	}

	// Return x-coordinate as shared secret (padded to 32 bytes)
	return padBigInt(sx, 32), nil
}

// Group returns the IANA group number (19).
func (e *ECP256) Group() uint16 {
	return crypto.DHGroupECP256
}

// PublicKeySize returns 65 bytes (uncompressed point).
func (e *ECP256) PublicKeySize() int {
	return 65
}

// SharedSecretSize returns 32 bytes.
func (e *ECP256) SharedSecretSize() int {
	return 32
}

// ECP384 implements DHGroup for NIST P-384 elliptic curve.
type ECP384 struct{}

// NewECP384 creates a new P-384 ECDH group.
func NewECP384() (crypto.DHGroup, error) {
	return &ECP384{}, nil
}

// GenerateKeypair generates an ECP384 keypair.
func (e *ECP384) GenerateKeypair() (private, public []byte, err error) {
	curve := elliptic.P384()
	priv, x, y, err := elliptic.GenerateKey(curve, rand.Reader)
	if err != nil {
		return nil, nil, fmt.Errorf("generate key: %w", err)
	}

	pub := elliptic.Marshal(curve, x, y)
	return priv, pub, nil
}

// ComputeShared computes the shared secret using ECDH.
func (e *ECP384) ComputeShared(private, peerPublic []byte) ([]byte, error) {
	curve := elliptic.P384()

	x, y := elliptic.Unmarshal(curve, peerPublic)
	if x == nil {
		return nil, fmt.Errorf("invalid peer public key")
	}

	sx, _ := curve.ScalarMult(x, y, private)
	if sx == nil {
		return nil, fmt.Errorf("ECDH computation failed")
	}

	return padBigInt(sx, 48), nil
}

// Group returns the IANA group number (20).
func (e *ECP384) Group() uint16 {
	return crypto.DHGroupECP384
}

// PublicKeySize returns 97 bytes (uncompressed point).
func (e *ECP384) PublicKeySize() int {
	return 97
}

// SharedSecretSize returns 48 bytes.
func (e *ECP384) SharedSecretSize() int {
	return 48
}

// Curve25519 implements DHGroup for Curve25519.
type Curve25519 struct{}

// NewCurve25519 creates a new Curve25519 DH group.
func NewCurve25519() (crypto.DHGroup, error) {
	return &Curve25519{}, nil
}

// GenerateKeypair generates a Curve25519 keypair.
func (c *Curve25519) GenerateKeypair() (private, public []byte, err error) {
	var priv, pub [32]byte

	if _, err := rand.Read(priv[:]); err != nil {
		return nil, nil, fmt.Errorf("generate private key: %w", err)
	}

	// Clamp private key per RFC 7748
	priv[0] &= 248
	priv[31] &= 127
	priv[31] |= 64

	curve25519.ScalarBaseMult(&pub, &priv)

	return priv[:], pub[:], nil
}

// ComputeShared computes the shared secret.
func (c *Curve25519) ComputeShared(private, peerPublic []byte) ([]byte, error) {
	if len(private) != 32 || len(peerPublic) != 32 {
		return nil, fmt.Errorf("invalid key size")
	}

	var priv, peerPub, shared [32]byte
	copy(priv[:], private)
	copy(peerPub[:], peerPublic)

	curve25519.ScalarMult(&shared, &priv, &peerPub)

	// Check for low-order points
	var zero [32]byte
	if shared == zero {
		return nil, fmt.Errorf("invalid shared secret (low-order point)")
	}

	return shared[:], nil
}

// Group returns the IANA group number (31).
func (c *Curve25519) Group() uint16 {
	return crypto.DHGroupCURVE25519
}

// PublicKeySize returns 32 bytes.
func (c *Curve25519) PublicKeySize() int {
	return 32
}

// SharedSecretSize returns 32 bytes.
func (c *Curve25519) SharedSecretSize() int {
	return 32
}

// padBigInt pads a big.Int to the specified size.
func padBigInt(n *big.Int, size int) []byte {
	b := n.Bytes()
	if len(b) >= size {
		return b[:size]
	}
	padded := make([]byte, size)
	copy(padded[size-len(b):], b)
	return padded
}

func init() {
	crypto.DefaultRegistry.RegisterDHGroup(crypto.DHGroupMODP1024, NewMODP1024)
	crypto.DefaultRegistry.RegisterDHGroup(crypto.DHGroupMODP2048, NewMODP2048)
	crypto.DefaultRegistry.RegisterDHGroup(crypto.DHGroupECP256, NewECP256)
	crypto.DefaultRegistry.RegisterDHGroup(crypto.DHGroupECP384, NewECP384)
	crypto.DefaultRegistry.RegisterDHGroup(crypto.DHGroupCURVE25519, NewCurve25519)
}
