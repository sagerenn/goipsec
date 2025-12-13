// Package v1 provides IKEv1 state machine implementation with XAUTH support.
package v1

import (
	"crypto/hmac"
	"crypto/md5"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/binary"
	"fmt"
	"hash"
	"net"
	"time"

	"github.com/sagerenn/goipsec/internal/encoding"
	"github.com/sagerenn/goipsec/pkg/crypto"
	"github.com/sagerenn/goipsec/pkg/ike"
	"github.com/sagerenn/goipsec/pkg/ike/message"
)

// IKEv1 Exchange Types
const (
	ExchangeNone            uint8 = 0
	ExchangeBase            uint8 = 1
	ExchangeIdentity        uint8 = 2  // Main Mode
	ExchangeAuthentication  uint8 = 3  // Authentication Only
	ExchangeAggressive      uint8 = 4  // Aggressive Mode
	ExchangeInformational   uint8 = 5
	ExchangeTransaction     uint8 = 6  // Mode Config / XAUTH
	ExchangeQuickMode       uint8 = 32 // Quick Mode (Phase 2)
	ExchangeNewGroup        uint8 = 33
)

// ISAKMP Attribute Types for IKEv1
const (
	AttrEncryption     uint16 = 1
	AttrHash           uint16 = 2
	AttrAuthentication uint16 = 3
	AttrGroupDesc      uint16 = 4
	AttrGroupType      uint16 = 5
	AttrLifeType       uint16 = 11
	AttrLifeDuration   uint16 = 12
	AttrKeyLength      uint16 = 14
)

// ISAKMP Encryption Algorithm Values
const (
	EncryptDES     uint16 = 1
	Encrypt3DES    uint16 = 5
	EncryptAESCBC  uint16 = 7
)

// ISAKMP Hash Algorithm Values
const (
	HashMD5    uint16 = 1
	HashSHA1   uint16 = 2
	HashSHA256 uint16 = 4
	HashSHA384 uint16 = 5
	HashSHA512 uint16 = 6
)

// ISAKMP Authentication Method Values
const (
	AuthPreSharedKey   uint16 = 1
	AuthDSSSignature   uint16 = 2
	AuthRSASignature   uint16 = 3
	AuthRSAEncryption  uint16 = 4
	AuthXAUTHPSK       uint16 = 65001 // XAUTH with PSK
	AuthXAUTHRSA       uint16 = 65005 // XAUTH with RSA
	AuthHybridRSA      uint16 = 64221 // Hybrid RSA
)

// ISAKMP DH Group Values
const (
	DHGroupMODP768   uint16 = 1
	DHGroupMODP1024  uint16 = 2
	DHGroupMODP1536  uint16 = 5
	DHGroupMODP2048  uint16 = 14
	DHGroupMODP3072  uint16 = 15
	DHGroupMODP4096  uint16 = 16
	DHGroupMODP6144  uint16 = 17
	DHGroupMODP8192  uint16 = 18
	DHGroupECP256    uint16 = 19
	DHGroupECP384    uint16 = 20
	DHGroupECP521    uint16 = 21
)

// XAUTH Attribute Types (draft-ietf-ipsec-isakmp-xauth-06)
const (
	XAUTHType         uint16 = 16520
	XAUTHUserName     uint16 = 16521
	XAUTHUserPassword uint16 = 16522
	XAUTHPasscode     uint16 = 16523
	XAUTHMessage      uint16 = 16524
	XAUTHChallenge    uint16 = 16525
	XAUTHDomain       uint16 = 16526
	XAUTHStatus       uint16 = 16527
	XAUTHNextPin      uint16 = 16528
	XAUTHAnswer       uint16 = 16529
)

// XAUTH Type Values
const (
	XAUTHTypeGeneric uint16 = 0
	XAUTHTypeRADIUS  uint16 = 1
	XAUTHTypeOTP     uint16 = 2
	XAUTHTypeSKey    uint16 = 3
)

// Mode Config Attribute Types
const (
	ModeCfgInternalIP4     uint16 = 1
	ModeCfgInternalIP4Mask uint16 = 2
	ModeCfgInternalIP4DNS  uint16 = 3
	ModeCfgInternalIP4NBNS uint16 = 4
	ModeCfgInternalIP6     uint16 = 8
	ModeCfgInternalIP6DNS  uint16 = 10
	ModeCfgBanner          uint16 = 28672
	ModeCfgSavePwd         uint16 = 28673
	ModeCfgDefDomain       uint16 = 28674
	ModeCfgSplitDNS        uint16 = 28675
	ModeCfgSplitInc        uint16 = 28676
	ModeCfgPFS             uint16 = 28679
)

// Mode Config Message Types
const (
	ISAKMPCfgRequest uint8 = 1
	ISAKMPCfgReply   uint8 = 2
	ISAKMPCfgSet     uint8 = 3
	ISAKMPCfgAck     uint8 = 4
)

// State names
const (
	StateIdle          = "IDLE"
	StateMainMode1     = "MAIN_MODE_1"
	StateMainMode3     = "MAIN_MODE_3"
	StateMainMode5     = "MAIN_MODE_5"
	StateXAUTH         = "XAUTH"
	StateModeCfg       = "MODE_CFG"
	StateQuickMode     = "QUICK_MODE"
	StateEstablished   = "ESTABLISHED"
)

// XAUTHConfig holds XAUTH credentials.
type XAUTHConfig struct {
	Username string
	Password string
	Domain   string
}

// IKEv1Session extends the base session with IKEv1-specific fields.
type IKEv1Session struct {
	*ike.Session

	// IKEv1 specific
	InitiatorCookie [8]byte
	ResponderCookie [8]byte
	ExchangeType    uint8
	MessageID       uint32

	// Phase 1 keys
	SKEYID   []byte
	SKEYID_d []byte
	SKEYID_a []byte
	SKEYID_e []byte

	// Crypto
	HashFunc    func() hash.Hash
	EncryptFunc func(key []byte) (crypto.Encrypter, error)
	EncKeyLen   int
	HashID      uint16
	EncryptID   uint16
	AuthMethod  uint16
	DHGroup     uint16

	// IV chaining
	Phase1IV    []byte // Initial IV: hash(g^xi | g^xr)[:8]
	LastCBCBlock []byte // Last cipher block from previous encrypted message

	// XAUTH
	XAUTHConfig *XAUTHConfig

	// Mode Config results
	InternalIP   net.IP
	InternalMask net.IPMask
	InternalDNS  []net.IP

	// Messages for hash computation
	SAiBody   []byte // Initiator SA payload body
	IDii      []byte // Initiator ID payload
	IDir      []byte // Responder ID payload
}

// Attribute represents an ISAKMP attribute (TV or TLV format).
type Attribute struct {
	Type  uint16
	Value []byte
	IsTV  bool // True for Type-Value (2+2 bytes), false for TLV
}

// EncodeAttributes encodes a slice of attributes.
func EncodeAttributes(attrs []Attribute) []byte {
	w := encoding.NewWriter(256)
	for _, attr := range attrs {
		if attr.IsTV && len(attr.Value) <= 2 {
			// Type-Value format: AF bit set, 2-byte value
			w.WriteUint16(attr.Type | 0x8000)
			if len(attr.Value) == 2 {
				w.WriteBytes(attr.Value)
			} else if len(attr.Value) == 1 {
				w.WriteUint8(0)
				w.WriteUint8(attr.Value[0])
			} else {
				w.WriteUint16(0)
			}
		} else {
			// TLV format
			w.WriteUint16(attr.Type & 0x7FFF)
			w.WriteUint16(uint16(len(attr.Value)))
			w.WriteBytes(attr.Value)
		}
	}
	return w.Bytes()
}

// DecodeAttributes decodes ISAKMP attributes.
func DecodeAttributes(data []byte) ([]Attribute, error) {
	var attrs []Attribute
	r := encoding.NewReader(data)

	for r.Remaining() >= 4 {
		typeVal, _ := r.ReadUint16()
		isTV := (typeVal & 0x8000) != 0
		attrType := typeVal & 0x7FFF

		var value []byte
		if isTV {
			// Type-Value: value is 2 bytes
			val, _ := r.ReadUint16()
			value = []byte{byte(val >> 8), byte(val)}
		} else {
			// TLV: length followed by value
			length, _ := r.ReadUint16()
			if length > 0 {
				value, _ = r.ReadBytes(int(length))
			}
		}

		attrs = append(attrs, Attribute{
			Type:  attrType,
			Value: value,
			IsTV:  isTV,
		})
	}

	return attrs, nil
}

// ModeCfgPayload represents an ISAKMP Mode Config payload.
type ModeCfgPayload struct {
	message.BasePayload
	Type       uint8
	Identifier uint16
	Attributes []Attribute
}

func (p *ModeCfgPayload) PayloadType() message.PayloadType {
	return message.PayloadType(14) // ISAKMP_PAYLOAD_ATTR
}

func (p *ModeCfgPayload) Encode() ([]byte, error) {
	w := encoding.NewWriter(256)
	w.WriteUint8(p.Type)
	w.WriteUint8(0) // Reserved
	w.WriteUint16(p.Identifier)
	w.WriteBytes(EncodeAttributes(p.Attributes))
	return w.Bytes(), nil
}

func (p *ModeCfgPayload) Decode(data []byte) error {
	if len(data) < 4 {
		return fmt.Errorf("ModeCfg payload too short")
	}
	r := encoding.NewReader(data)
	p.Type, _ = r.ReadUint8()
	r.Skip(1) // Reserved
	p.Identifier, _ = r.ReadUint16()

	if r.Remaining() > 0 {
		attrData, _ := r.ReadBytes(r.Remaining())
		attrs, err := DecodeAttributes(attrData)
		if err != nil {
			return err
		}
		p.Attributes = attrs
	}
	return nil
}

// BuildXAUTHResponse builds an XAUTH response with username/password.
func BuildXAUTHResponse(identifier uint16, username, password string) *ModeCfgPayload {
	attrs := []Attribute{
		{Type: XAUTHUserName, Value: []byte(username), IsTV: false},
		{Type: XAUTHUserPassword, Value: []byte(password), IsTV: false},
	}

	return &ModeCfgPayload{
		Type:       ISAKMPCfgReply,
		Identifier: identifier,
		Attributes: attrs,
	}
}

// BuildXAUTHAck builds an XAUTH acknowledgment.
func BuildXAUTHAck(identifier uint16) *ModeCfgPayload {
	return &ModeCfgPayload{
		Type:       ISAKMPCfgAck,
		Identifier: identifier,
		Attributes: []Attribute{
			{Type: XAUTHStatus, Value: []byte{0, 1}, IsTV: true},
		},
	}
}

// BuildModeCfgRequest builds a Mode Config request for IP configuration.
func BuildModeCfgRequest(identifier uint16) *ModeCfgPayload {
	attrs := []Attribute{
		{Type: ModeCfgInternalIP4, Value: nil, IsTV: false},
		{Type: ModeCfgInternalIP4Mask, Value: nil, IsTV: false},
		{Type: ModeCfgInternalIP4DNS, Value: nil, IsTV: false},
	}

	return &ModeCfgPayload{
		Type:       ISAKMPCfgRequest,
		Identifier: identifier,
		Attributes: attrs,
	}
}

// ParseXAUTHRequest parses an XAUTH request and returns requested attributes.
type XAUTHRequest struct {
	Identifier    uint16
	Type          uint16
	RequestUser   bool
	RequestPass   bool
	Challenge     []byte
	Message       string
	Domain        string
}

func ParseXAUTHRequest(payload *ModeCfgPayload) *XAUTHRequest {
	req := &XAUTHRequest{
		Identifier: payload.Identifier,
	}

	for _, attr := range payload.Attributes {
		switch attr.Type {
		case XAUTHType:
			if len(attr.Value) >= 2 {
				req.Type = binary.BigEndian.Uint16(attr.Value)
			}
		case XAUTHUserName:
			req.RequestUser = true
		case XAUTHUserPassword:
			req.RequestPass = true
		case XAUTHChallenge:
			req.Challenge = attr.Value
		case XAUTHMessage:
			req.Message = string(attr.Value)
		case XAUTHDomain:
			req.Domain = string(attr.Value)
		}
	}

	return req
}

// ParseXAUTHStatus parses XAUTH status response.
func ParseXAUTHStatus(payload *ModeCfgPayload) (bool, string) {
	for _, attr := range payload.Attributes {
		switch attr.Type {
		case XAUTHStatus:
			if len(attr.Value) >= 2 {
				status := binary.BigEndian.Uint16(attr.Value)
				return status == 1, ""
			}
		case XAUTHMessage:
			return false, string(attr.Value)
		}
	}
	return false, "unknown status"
}

// ParseModeCfgReply parses a Mode Config reply.
func ParseModeCfgReply(payload *ModeCfgPayload) (ip net.IP, mask net.IPMask, dns []net.IP) {
	for _, attr := range payload.Attributes {
		switch attr.Type {
		case ModeCfgInternalIP4:
			if len(attr.Value) >= 4 {
				ip = net.IP(attr.Value[:4])
			}
		case ModeCfgInternalIP4Mask:
			if len(attr.Value) >= 4 {
				mask = net.IPMask(attr.Value[:4])
			}
		case ModeCfgInternalIP4DNS:
			if len(attr.Value) >= 4 {
				dns = append(dns, net.IP(attr.Value[:4]))
			}
		}
	}
	return
}

// ComputeSKEYID computes IKEv1 SKEYID for PSK authentication.
func ComputeSKEYID(hashFunc func() hash.Hash, psk, ni, nr []byte) []byte {
	h := hmac.New(hashFunc, psk)
	h.Write(ni)
	h.Write(nr)
	return h.Sum(nil)
}

// ComputeSKEYID_d computes SKEYID_d for key derivation.
func ComputeSKEYID_d(hashFunc func() hash.Hash, skeyid, dhShared []byte, cookies []byte) []byte {
	h := hmac.New(hashFunc, skeyid)
	h.Write(dhShared)
	h.Write(cookies)
	h.Write([]byte{0})
	return h.Sum(nil)
}

// ComputeSKEYID_a computes SKEYID_a for authentication.
func ComputeSKEYID_a(hashFunc func() hash.Hash, skeyid, skeyid_d, dhShared []byte, cookies []byte) []byte {
	h := hmac.New(hashFunc, skeyid)
	h.Write(skeyid_d)
	h.Write(dhShared)
	h.Write(cookies)
	h.Write([]byte{1})
	return h.Sum(nil)
}

// ComputeSKEYID_e computes SKEYID_e for encryption.
func ComputeSKEYID_e(hashFunc func() hash.Hash, skeyid, skeyid_a, dhShared []byte, cookies []byte) []byte {
	h := hmac.New(hashFunc, skeyid)
	h.Write(skeyid_a)
	h.Write(dhShared)
	h.Write(cookies)
	h.Write([]byte{2})
	return h.Sum(nil)
}

// ComputeHASH_I computes HASH_I for initiator authentication.
func ComputeHASH_I(hashFunc func() hash.Hash, skeyid []byte, gxi, gxr, ci, cr []byte, saiBody, idi []byte) []byte {
	h := hmac.New(hashFunc, skeyid)
	h.Write(gxi)
	h.Write(gxr)
	h.Write(ci)
	h.Write(cr)
	h.Write(saiBody)
	h.Write(idi)
	return h.Sum(nil)
}

// ComputeHASH_R computes HASH_R for responder authentication.
func ComputeHASH_R(hashFunc func() hash.Hash, skeyid []byte, gxr, gxi, cr, ci []byte, saiBody, idr []byte) []byte {
	h := hmac.New(hashFunc, skeyid)
	h.Write(gxr)
	h.Write(gxi)
	h.Write(cr)
	h.Write(ci)
	h.Write(saiBody)
	h.Write(idr)
	return h.Sum(nil)
}

// GetHashFunc returns the hash function for the given hash ID.
func GetHashFunc(hashID uint16) func() hash.Hash {
	switch hashID {
	case HashMD5:
		return md5.New
	case HashSHA1:
		return sha1.New
	case HashSHA256:
		return sha256.New
	case HashSHA384:
		return sha512.New384
	case HashSHA512:
		return sha512.New
	default:
		return sha1.New
	}
}

// DeriveIV derives the IV for IKEv1 encryption.
// According to RFC 2409, Section 5.5:
// IV = hash(g^xi | g^xr) for the first message
func DeriveIV(hashFunc func() hash.Hash, gxi, gxr []byte) []byte {
	h := hashFunc()
	h.Write(gxi) // Initiator's public value
	h.Write(gxr) // Responder's public value
	return h.Sum(nil)
}

// ExpandKey expands a key to the required length using HMAC.
func ExpandKey(hashFunc func() hash.Hash, skeyid_e []byte, keyLen int) []byte {
	if len(skeyid_e) >= keyLen {
		return skeyid_e[:keyLen]
	}

	// Expand: K1 = prf(SKEYID_e, 0), K2 = prf(SKEYID_e, K1), ...
	var key []byte
	prev := []byte{0}
	for len(key) < keyLen {
		h := hmac.New(hashFunc, skeyid_e)
		h.Write(prev)
		prev = h.Sum(nil)
		key = append(key, prev...)
	}
	return key[:keyLen]
}

// NewIKEv1Session creates a new IKEv1 session.
func NewIKEv1Session(baseSession *ike.Session, xauthConfig *XAUTHConfig) *IKEv1Session {
	return &IKEv1Session{
		Session:     baseSession,
		XAUTHConfig: xauthConfig,
	}
}

// IdleState is the initial IKEv1 state.
type IdleState struct{}

func (s *IdleState) Name() string { return StateIdle }

func (s *IdleState) Enter(sess *ike.Session) error {
	return nil
}

func (s *IdleState) ProcessMessage(sess *ike.Session, msg *message.Message) (ike.State, error) {
	return s, nil
}

func (s *IdleState) Timeout() time.Duration {
	return 30 * time.Second
}

// GetInitialState returns the initial IKEv1 state.
func GetInitialState() ike.State {
	return &IdleState{}
}
