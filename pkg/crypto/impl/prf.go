package impl

import (
	"crypto/hmac"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"hash"

	"github.com/sagerenn/goipsec/pkg/crypto"
)

// PRFHMAC implements PRF using HMAC.
type PRFHMAC struct {
	hashFunc   func() hash.Hash
	keySize    int
	outputSize int
}

// NewPRFHMACSHA1 creates PRF using HMAC-SHA1.
func NewPRFHMACSHA1() crypto.PRF {
	return &PRFHMAC{
		hashFunc:   sha1.New,
		keySize:    20,
		outputSize: sha1.Size,
	}
}

// NewPRFHMACSHA256 creates PRF using HMAC-SHA256.
func NewPRFHMACSHA256() crypto.PRF {
	return &PRFHMAC{
		hashFunc:   sha256.New,
		keySize:    32,
		outputSize: sha256.Size,
	}
}

// NewPRFHMACSHA384 creates PRF using HMAC-SHA384.
func NewPRFHMACSHA384() crypto.PRF {
	return &PRFHMAC{
		hashFunc:   sha512.New384,
		keySize:    48,
		outputSize: sha512.Size384,
	}
}

// NewPRFHMACSHA512 creates PRF using HMAC-SHA512.
func NewPRFHMACSHA512() crypto.PRF {
	return &PRFHMAC{
		hashFunc:   sha512.New,
		keySize:    64,
		outputSize: sha512.Size,
	}
}

// PRF computes prf(key, data).
func (p *PRFHMAC) PRF(key, data []byte) []byte {
	mac := hmac.New(p.hashFunc, key)
	mac.Write(data)
	return mac.Sum(nil)
}

// PRFPlus generates arbitrary length output using prf+ (RFC 7296 Section 2.13).
// prf+(K, S) = T1 | T2 | T3 | ...
// where:
// T1 = prf(K, S | 0x01)
// T2 = prf(K, T1 | S | 0x02)
// T3 = prf(K, T2 | S | 0x03)
// ...
func (p *PRFHMAC) PRFPlus(key, seed []byte, length int) []byte {
	result := make([]byte, 0, length)
	var prev []byte
	counter := byte(1)

	for len(result) < length {
		mac := hmac.New(p.hashFunc, key)
		if prev != nil {
			mac.Write(prev)
		}
		mac.Write(seed)
		mac.Write([]byte{counter})
		prev = mac.Sum(nil)
		result = append(result, prev...)
		counter++
	}

	return result[:length]
}

// KeySize returns the preferred key size.
func (p *PRFHMAC) KeySize() int {
	return p.keySize
}

// OutputSize returns the PRF output size.
func (p *PRFHMAC) OutputSize() int {
	return p.outputSize
}

func init() {
	crypto.DefaultRegistry.RegisterPRF(crypto.PRF_HMAC_SHA1, func() crypto.PRF { return NewPRFHMACSHA1() })
	crypto.DefaultRegistry.RegisterPRF(crypto.PRF_HMAC_SHA2_256, func() crypto.PRF { return NewPRFHMACSHA256() })
	crypto.DefaultRegistry.RegisterPRF(crypto.PRF_HMAC_SHA2_384, func() crypto.PRF { return NewPRFHMACSHA384() })
	crypto.DefaultRegistry.RegisterPRF(crypto.PRF_HMAC_SHA2_512, func() crypto.PRF { return NewPRFHMACSHA512() })
}
