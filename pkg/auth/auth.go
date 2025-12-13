// Package auth provides authentication methods for IKE.
package auth

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"os"

	icrypto "github.com/sagerenn/goipsec/pkg/crypto"
)

// Method represents an authentication method.
type Method interface {
	// Type returns the IKE authentication method type.
	Type() uint8

	// GenerateAuth generates the AUTH payload data.
	GenerateAuth(ctx *Context) ([]byte, error)

	// VerifyAuth verifies the received AUTH payload.
	VerifyAuth(ctx *Context, authData []byte) error
}

// Context provides data needed for authentication.
type Context struct {
	// PRF for key derivation
	PRF icrypto.PRF

	// Signed octets (message to sign)
	InitiatorSignedOctets []byte
	ResponderSignedOctets []byte

	// Keys
	SK_pi []byte // Initiator PRF key
	SK_pr []byte // Responder PRF key

	// Identity data
	LocalIDData  []byte
	RemoteIDData []byte

	// Role
	IsInitiator bool

	// For PSK
	SharedSecret []byte

	// For Certificate
	LocalCert    *x509.Certificate
	LocalKey     crypto.PrivateKey
	RemoteCert   *x509.Certificate
	CertPool     *x509.CertPool
}

// Auth method types (RFC 7296)
const (
	AuthMethodRSASig      uint8 = 1  // RSA Digital Signature
	AuthMethodSharedKey   uint8 = 2  // Shared Key Message Integrity Code
	AuthMethodDSSSig      uint8 = 3  // DSS Digital Signature
	AuthMethodECDSASHA256 uint8 = 9  // ECDSA with SHA-256
	AuthMethodECDSASHA384 uint8 = 10 // ECDSA with SHA-384
	AuthMethodECDSASHA512 uint8 = 11 // ECDSA with SHA-512
	AuthMethodGenericPSK  uint8 = 13 // Generic Secure Password Auth
	AuthMethodDigitalSig  uint8 = 14 // Digital Signature (RFC 7427)
)

// PSK implements pre-shared key authentication.
type PSK struct {
	Secret []byte
}

// NewPSK creates a new PSK authenticator.
func NewPSK(secret []byte) *PSK {
	return &PSK{Secret: secret}
}

// NewPSKFromString creates a PSK authenticator from a string.
func NewPSKFromString(secret string) *PSK {
	return &PSK{Secret: []byte(secret)}
}

// Type returns AuthMethodSharedKey.
func (p *PSK) Type() uint8 {
	return AuthMethodSharedKey
}

// GenerateAuth generates PSK authentication data.
// AUTH = prf(prf(Shared Secret, "Key Pad for IKEv2"), <SignedOctets>)
func (p *PSK) GenerateAuth(ctx *Context) ([]byte, error) {
	if ctx.PRF == nil {
		return nil, fmt.Errorf("PRF not set")
	}

	// Compute prf(Shared Secret, "Key Pad for IKEv2")
	keyPad := []byte("Key Pad for IKEv2")
	authKey := ctx.PRF.PRF(p.Secret, keyPad)

	// Get SK_p and signed octets based on role
	var skP []byte
	var signedOctets []byte

	if ctx.IsInitiator {
		skP = ctx.SK_pi
		signedOctets = ctx.InitiatorSignedOctets
	} else {
		skP = ctx.SK_pr
		signedOctets = ctx.ResponderSignedOctets
	}

	// Compute prf(SK_p, ID)
	idHash := ctx.PRF.PRF(skP, ctx.LocalIDData)

	// Build complete signed octets: InitMsg | Nonce | prf(SK_p, ID)
	fullSignedOctets := make([]byte, len(signedOctets)+len(idHash))
	copy(fullSignedOctets, signedOctets)
	copy(fullSignedOctets[len(signedOctets):], idHash)

	// AUTH = prf(authKey, fullSignedOctets)
	return ctx.PRF.PRF(authKey, fullSignedOctets), nil
}

// VerifyAuth verifies PSK authentication data.
func (p *PSK) VerifyAuth(ctx *Context, authData []byte) error {
	if ctx.PRF == nil {
		return fmt.Errorf("PRF not set")
	}

	// Compute expected AUTH
	keyPad := []byte("Key Pad for IKEv2")
	authKey := ctx.PRF.PRF(p.Secret, keyPad)

	// Get SK_p and signed octets for peer (opposite of our role)
	var skP []byte
	var signedOctets []byte

	if ctx.IsInitiator {
		// We're initiator, verify responder's auth
		skP = ctx.SK_pr
		signedOctets = ctx.ResponderSignedOctets
	} else {
		// We're responder, verify initiator's auth
		skP = ctx.SK_pi
		signedOctets = ctx.InitiatorSignedOctets
	}

	// Compute prf(SK_p, ID)
	idHash := ctx.PRF.PRF(skP, ctx.RemoteIDData)

	// Build complete signed octets
	fullSignedOctets := make([]byte, len(signedOctets)+len(idHash))
	copy(fullSignedOctets, signedOctets)
	copy(fullSignedOctets[len(signedOctets):], idHash)

	// Compute expected AUTH
	expectedAuth := ctx.PRF.PRF(authKey, fullSignedOctets)

	// Compare
	if !constantTimeEqual(authData, expectedAuth) {
		return fmt.Errorf("PSK authentication failed")
	}

	return nil
}

// Certificate implements X.509 certificate authentication.
type Certificate struct {
	Cert     *x509.Certificate
	Key      crypto.PrivateKey
	CACerts  []*x509.Certificate
	CertPool *x509.CertPool
}

// CertificateConfig holds certificate configuration.
type CertificateConfig struct {
	CertFile   string
	KeyFile    string
	CAFile     string
	VerifyPeer bool
}

// NewCertificate creates a certificate authenticator from files.
func NewCertificate(cfg CertificateConfig) (*Certificate, error) {
	c := &Certificate{
		CertPool: x509.NewCertPool(),
	}

	// Load certificate
	certPEM, err := os.ReadFile(cfg.CertFile)
	if err != nil {
		return nil, fmt.Errorf("read cert file: %w", err)
	}

	block, _ := pem.Decode(certPEM)
	if block == nil {
		return nil, fmt.Errorf("failed to decode cert PEM")
	}

	c.Cert, err = x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("parse cert: %w", err)
	}

	// Load private key
	keyPEM, err := os.ReadFile(cfg.KeyFile)
	if err != nil {
		return nil, fmt.Errorf("read key file: %w", err)
	}

	block, _ = pem.Decode(keyPEM)
	if block == nil {
		return nil, fmt.Errorf("failed to decode key PEM")
	}

	// Try different key formats
	if key, err := x509.ParsePKCS8PrivateKey(block.Bytes); err == nil {
		c.Key = key.(crypto.PrivateKey)
	} else if key, err := x509.ParsePKCS1PrivateKey(block.Bytes); err == nil {
		c.Key = key
	} else if key, err := x509.ParseECPrivateKey(block.Bytes); err == nil {
		c.Key = key
	} else {
		return nil, fmt.Errorf("unsupported key format")
	}

	// Load CA certificates
	if cfg.CAFile != "" {
		caPEM, err := os.ReadFile(cfg.CAFile)
		if err != nil {
			return nil, fmt.Errorf("read CA file: %w", err)
		}

		for len(caPEM) > 0 {
			var block *pem.Block
			block, caPEM = pem.Decode(caPEM)
			if block == nil {
				break
			}

			caCert, err := x509.ParseCertificate(block.Bytes)
			if err != nil {
				continue
			}

			c.CACerts = append(c.CACerts, caCert)
			c.CertPool.AddCert(caCert)
		}
	}

	return c, nil
}

// Type returns the authentication type based on key type.
func (c *Certificate) Type() uint8 {
	switch c.Key.(type) {
	case *rsa.PrivateKey:
		return AuthMethodRSASig
	case *ecdsa.PrivateKey:
		return AuthMethodECDSASHA256
	default:
		return AuthMethodDigitalSig
	}
}

// GenerateAuth generates certificate-based authentication.
func (c *Certificate) GenerateAuth(ctx *Context) ([]byte, error) {
	// Get SK_p and signed octets based on role
	var skP []byte
	var signedOctets []byte

	if ctx.IsInitiator {
		skP = ctx.SK_pi
		signedOctets = ctx.InitiatorSignedOctets
	} else {
		skP = ctx.SK_pr
		signedOctets = ctx.ResponderSignedOctets
	}

	// Compute prf(SK_p, ID)
	idHash := ctx.PRF.PRF(skP, ctx.LocalIDData)

	// Build complete signed octets
	fullSignedOctets := make([]byte, len(signedOctets)+len(idHash))
	copy(fullSignedOctets, signedOctets)
	copy(fullSignedOctets[len(signedOctets):], idHash)

	// Hash the signed octets
	hash := sha256.Sum256(fullSignedOctets)

	// Sign based on key type
	switch key := c.Key.(type) {
	case *rsa.PrivateKey:
		signature, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, hash[:])
		if err != nil {
			return nil, fmt.Errorf("RSA sign: %w", err)
		}
		return signature, nil

	case *ecdsa.PrivateKey:
		signature, err := ecdsa.SignASN1(rand.Reader, key, hash[:])
		if err != nil {
			return nil, fmt.Errorf("ECDSA sign: %w", err)
		}
		return signature, nil

	default:
		return nil, fmt.Errorf("unsupported key type: %T", c.Key)
	}
}

// VerifyAuth verifies certificate-based authentication.
func (c *Certificate) VerifyAuth(ctx *Context, authData []byte) error {
	if ctx.RemoteCert == nil {
		return fmt.Errorf("no remote certificate")
	}

	// Verify certificate chain
	opts := x509.VerifyOptions{
		Roots: c.CertPool,
	}

	if _, err := ctx.RemoteCert.Verify(opts); err != nil {
		return fmt.Errorf("certificate verification failed: %w", err)
	}

	// Get SK_p and signed octets for peer
	var skP []byte
	var signedOctets []byte

	if ctx.IsInitiator {
		skP = ctx.SK_pr
		signedOctets = ctx.ResponderSignedOctets
	} else {
		skP = ctx.SK_pi
		signedOctets = ctx.InitiatorSignedOctets
	}

	// Compute prf(SK_p, ID)
	idHash := ctx.PRF.PRF(skP, ctx.RemoteIDData)

	// Build complete signed octets
	fullSignedOctets := make([]byte, len(signedOctets)+len(idHash))
	copy(fullSignedOctets, signedOctets)
	copy(fullSignedOctets[len(signedOctets):], idHash)

	// Hash the signed octets
	hash := sha256.Sum256(fullSignedOctets)

	// Verify signature based on key type
	switch pubKey := ctx.RemoteCert.PublicKey.(type) {
	case *rsa.PublicKey:
		err := rsa.VerifyPKCS1v15(pubKey, crypto.SHA256, hash[:], authData)
		if err != nil {
			return fmt.Errorf("RSA signature verification failed: %w", err)
		}

	case *ecdsa.PublicKey:
		if !ecdsa.VerifyASN1(pubKey, hash[:], authData) {
			return fmt.Errorf("ECDSA signature verification failed")
		}

	default:
		return fmt.Errorf("unsupported public key type: %T", pubKey)
	}

	return nil
}

// GetCertificateData returns the DER-encoded certificate.
func (c *Certificate) GetCertificateData() []byte {
	if c.Cert == nil {
		return nil
	}
	return c.Cert.Raw
}

// GetCertRequestData returns SHA-1 hashes of CA public keys for CERTREQ.
func (c *Certificate) GetCertRequestData() []byte {
	var data []byte
	for _, ca := range c.CACerts {
		hash := sha256.Sum256(ca.RawSubjectPublicKeyInfo)
		data = append(data, hash[:20]...) // SHA-1 is 20 bytes
	}
	return data
}

// constantTimeEqual compares two byte slices in constant time.
func constantTimeEqual(a, b []byte) bool {
	if len(a) != len(b) {
		return false
	}
	var result byte
	for i := range a {
		result |= a[i] ^ b[i]
	}
	return result == 0
}
