package message

import (
	"fmt"

	"github.com/sagerenn/goipsec/internal/encoding"
)

// PayloadType represents an IKE payload type.
type PayloadType uint8

// Payload types (RFC 7296)
const (
	PayloadTypeNone             PayloadType = 0
	PayloadTypeSA               PayloadType = 33 // Security Association
	PayloadTypeKE               PayloadType = 34 // Key Exchange
	PayloadTypeIDi              PayloadType = 35 // Identification - Initiator
	PayloadTypeIDr              PayloadType = 36 // Identification - Responder
	PayloadTypeCERT             PayloadType = 37 // Certificate
	PayloadTypeCERTREQ          PayloadType = 38 // Certificate Request
	PayloadTypeAUTH             PayloadType = 39 // Authentication
	PayloadTypeNonce            PayloadType = 40 // Nonce
	PayloadTypeNotify           PayloadType = 41 // Notify
	PayloadTypeDelete           PayloadType = 42 // Delete
	PayloadTypeVendorID         PayloadType = 43 // Vendor ID
	PayloadTypeTSi              PayloadType = 44 // Traffic Selector - Initiator
	PayloadTypeTSr              PayloadType = 45 // Traffic Selector - Responder
	PayloadTypeSK               PayloadType = 46 // Encrypted and Authenticated
	PayloadTypeCP               PayloadType = 47 // Configuration
	PayloadTypeEAP              PayloadType = 48 // Extensible Authentication
	PayloadTypeSKF              PayloadType = 53 // Encrypted and Authenticated Fragment
)

// Payload types (IKEv1)
const (
	PayloadTypeSAv1       PayloadType = 1  // Security Association
	PayloadTypeProposal   PayloadType = 2  // Proposal
	PayloadTypeTransform  PayloadType = 3  // Transform
	PayloadTypeKEv1       PayloadType = 4  // Key Exchange
	PayloadTypeIDv1       PayloadType = 5  // Identification
	PayloadTypeCERTv1     PayloadType = 6  // Certificate
	PayloadTypeCERTREQv1  PayloadType = 7  // Certificate Request
	PayloadTypeHash       PayloadType = 8  // Hash
	PayloadTypeSignature  PayloadType = 9  // Signature
	PayloadTypeNoncev1    PayloadType = 10 // Nonce
	PayloadTypeNotifyv1   PayloadType = 11 // Notification
	PayloadTypeDeletev1   PayloadType = 12 // Delete
	PayloadTypeVendorIDv1 PayloadType = 13 // Vendor ID
)

func (t PayloadType) String() string {
	switch t {
	case PayloadTypeNone:
		return "NONE"
	case PayloadTypeSA:
		return "SA"
	case PayloadTypeKE:
		return "KE"
	case PayloadTypeIDi:
		return "IDi"
	case PayloadTypeIDr:
		return "IDr"
	case PayloadTypeCERT:
		return "CERT"
	case PayloadTypeCERTREQ:
		return "CERTREQ"
	case PayloadTypeAUTH:
		return "AUTH"
	case PayloadTypeNonce:
		return "NONCE"
	case PayloadTypeNotify:
		return "NOTIFY"
	case PayloadTypeDelete:
		return "DELETE"
	case PayloadTypeVendorID:
		return "VENDOR_ID"
	case PayloadTypeTSi:
		return "TSi"
	case PayloadTypeTSr:
		return "TSr"
	case PayloadTypeSK:
		return "SK"
	case PayloadTypeSKF:
		return "SKF"
	case PayloadTypeCP:
		return "CP"
	case PayloadTypeEAP:
		return "EAP"
	default:
		return fmt.Sprintf("PAYLOAD_%d", t)
	}
}

// Payload is the interface for all IKE payloads.
type Payload interface {
	// Type returns the payload type.
	Type() PayloadType

	// Encode encodes the payload data (without header).
	Encode() ([]byte, error)

	// Decode decodes the payload data (without header).
	Decode(data []byte) error

	// Critical returns true if this is a critical payload.
	Critical() bool
}

// payloadRegistry maps payload types to factory functions.
var payloadRegistry = make(map[PayloadType]func() Payload)

// RegisterPayload registers a payload factory.
func RegisterPayload(t PayloadType, factory func() Payload) {
	payloadRegistry[t] = factory
}

// NewPayload creates a new payload of the given type.
func NewPayload(t PayloadType) (Payload, error) {
	factory, ok := payloadRegistry[t]
	if !ok {
		return nil, fmt.Errorf("unknown payload type: %d", t)
	}
	return factory(), nil
}

// BasePayload provides common payload functionality.
type BasePayload struct {
	critical bool
}

// SetCritical sets the critical flag.
func (b *BasePayload) SetCritical(critical bool) {
	b.critical = critical
}

// Critical returns the critical flag.
func (b *BasePayload) Critical() bool {
	return b.critical
}

// SAPayload represents a Security Association payload (IKEv2).
type SAPayload struct {
	BasePayload
	Proposals []*Proposal
}

// Proposal represents a cryptographic proposal.
type Proposal struct {
	Number          uint8
	ProtocolID      uint8  // 1=IKE, 2=AH, 3=ESP
	SPI             []byte
	Transforms      []*Transform
}

// Transform represents a cryptographic transform.
type Transform struct {
	Type       uint8  // 1=ENCR, 2=PRF, 3=INTEG, 4=DH, 5=ESN
	ID         uint16
	Attributes []*Attribute
}

// Attribute represents a transform attribute.
type Attribute struct {
	Type  uint16
	Value []byte
}

// Protocol IDs
const (
	ProtocolIKE uint8 = 1
	ProtocolAH  uint8 = 2
	ProtocolESP uint8 = 3
)

// Transform types
const (
	TransformTypeENCR  uint8 = 1
	TransformTypePRF   uint8 = 2
	TransformTypeINTEG uint8 = 3
	TransformTypeDH    uint8 = 4
	TransformTypeESN   uint8 = 5
)

func (*SAPayload) Type() PayloadType { return PayloadTypeSA }

func (p *SAPayload) Encode() ([]byte, error) {
	w := encoding.NewWriter(256)

	for i, prop := range p.Proposals {
		propStart := w.Len()

		// Last proposal marker
		var lastProposal uint8 = 2 // More proposals
		if i == len(p.Proposals)-1 {
			lastProposal = 0 // Last proposal
		}
		w.WriteUint8(lastProposal)
		w.WriteUint8(0) // Reserved
		w.WriteUint16(0) // Length placeholder

		w.WriteUint8(prop.Number)
		w.WriteUint8(prop.ProtocolID)
		w.WriteUint8(uint8(len(prop.SPI)))
		w.WriteUint8(uint8(len(prop.Transforms)))

		if len(prop.SPI) > 0 {
			w.WriteBytes(prop.SPI)
		}

		// Encode transforms
		for j, tr := range prop.Transforms {
			trStart := w.Len()

			var lastTransform uint8 = 3 // More transforms
			if j == len(prop.Transforms)-1 {
				lastTransform = 0 // Last transform
			}
			w.WriteUint8(lastTransform)
			w.WriteUint8(0) // Reserved
			w.WriteUint16(0) // Length placeholder

			w.WriteUint8(tr.Type)
			w.WriteUint8(0) // Reserved
			w.WriteUint16(tr.ID)

			// Encode attributes
			for _, attr := range tr.Attributes {
				if len(attr.Value) <= 2 {
					// TV format (Type-Value, fixed 2 bytes)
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
					w.WriteUint16(attr.Type)
					w.WriteUint16(uint16(len(attr.Value)))
					w.WriteBytes(attr.Value)
				}
			}

			// Update transform length
			trLen := w.Len() - trStart
			w.WriteUint16At(trStart+2, uint16(trLen))
		}

		// Update proposal length
		propLen := w.Len() - propStart
		w.WriteUint16At(propStart+2, uint16(propLen))
	}

	return w.Bytes(), nil
}

func (p *SAPayload) Decode(data []byte) error {
	r := encoding.NewReader(data)
	p.Proposals = make([]*Proposal, 0)

	for r.Remaining() > 0 {
		// Parse proposal header
		lastProposal, _ := r.ReadUint8()
		r.Skip(1) // Reserved
		propLen, _ := r.ReadUint16()

		if int(propLen) > r.Remaining()+4 {
			return fmt.Errorf("invalid proposal length")
		}

		prop := &Proposal{}
		prop.Number, _ = r.ReadUint8()
		prop.ProtocolID, _ = r.ReadUint8()
		spiSize, _ := r.ReadUint8()
		numTransforms, _ := r.ReadUint8()

		if spiSize > 0 {
			prop.SPI, _ = r.ReadBytes(int(spiSize))
		}

		// Parse transforms
		prop.Transforms = make([]*Transform, 0, numTransforms)
		for j := 0; j < int(numTransforms); j++ {
			lastTransform, _ := r.ReadUint8()
			r.Skip(1) // Reserved
			trLen, _ := r.ReadUint16()

			tr := &Transform{}
			tr.Type, _ = r.ReadUint8()
			r.Skip(1) // Reserved
			tr.ID, _ = r.ReadUint16()

			// Parse attributes (trLen - 8 bytes for transform header)
			attrLen := int(trLen) - 8
			attrData, _ := r.ReadBytes(attrLen)
			tr.Attributes = parseAttributes(attrData)

			prop.Transforms = append(prop.Transforms, tr)

			if lastTransform == 0 {
				break
			}
		}

		p.Proposals = append(p.Proposals, prop)

		if lastProposal == 0 {
			break
		}
	}

	return nil
}

func parseAttributes(data []byte) []*Attribute {
	attrs := make([]*Attribute, 0)
	r := encoding.NewReader(data)

	for r.Remaining() >= 4 {
		attrType, _ := r.ReadUint16()

		attr := &Attribute{}
		if attrType&0x8000 != 0 {
			// TV format
			attr.Type = attrType & 0x7FFF
			v, _ := r.ReadBytes(2)
			attr.Value = v
		} else {
			// TLV format
			attr.Type = attrType
			length, _ := r.ReadUint16()
			attr.Value, _ = r.ReadBytes(int(length))
		}
		attrs = append(attrs, attr)
	}

	return attrs
}

// KEPayload represents a Key Exchange payload.
type KEPayload struct {
	BasePayload
	DHGroup   uint16
	PublicKey []byte
}

func (*KEPayload) Type() PayloadType { return PayloadTypeKE }

func (p *KEPayload) Encode() ([]byte, error) {
	w := encoding.NewWriter(len(p.PublicKey) + 4)
	w.WriteUint16(p.DHGroup)
	w.WriteUint16(0) // Reserved
	w.WriteBytes(p.PublicKey)
	return w.Bytes(), nil
}

func (p *KEPayload) Decode(data []byte) error {
	if len(data) < 4 {
		return fmt.Errorf("KE payload too short")
	}
	r := encoding.NewReader(data)
	p.DHGroup, _ = r.ReadUint16()
	r.Skip(2) // Reserved
	p.PublicKey, _ = r.ReadBytes(r.Remaining())
	return nil
}

// NoncePayload represents a Nonce payload.
type NoncePayload struct {
	BasePayload
	Nonce []byte
}

func (*NoncePayload) Type() PayloadType { return PayloadTypeNonce }

func (p *NoncePayload) Encode() ([]byte, error) {
	return p.Nonce, nil
}

func (p *NoncePayload) Decode(data []byte) error {
	p.Nonce = make([]byte, len(data))
	copy(p.Nonce, data)
	return nil
}

// IDPayload represents an Identification payload.
type IDPayload struct {
	BasePayload
	IsInitiator bool
	IDType      uint8
	Data        []byte
}

// ID types
const (
	IDTypeIPv4Addr    uint8 = 1
	IDTypeFQDN        uint8 = 2
	IDTypeRFC822Addr  uint8 = 3
	IDTypeIPv6Addr    uint8 = 5
	IDTypeDERASN1DN   uint8 = 9
	IDTypeDERASN1GN   uint8 = 10
	IDTypeKeyID       uint8 = 11
)

func (p *IDPayload) Type() PayloadType {
	if p.IsInitiator {
		return PayloadTypeIDi
	}
	return PayloadTypeIDr
}

func (p *IDPayload) Encode() ([]byte, error) {
	w := encoding.NewWriter(len(p.Data) + 4)
	w.WriteUint8(p.IDType)
	w.WriteZeros(3) // Reserved
	w.WriteBytes(p.Data)
	return w.Bytes(), nil
}

func (p *IDPayload) Decode(data []byte) error {
	if len(data) < 4 {
		return fmt.Errorf("ID payload too short")
	}
	r := encoding.NewReader(data)
	p.IDType, _ = r.ReadUint8()
	r.Skip(3) // Reserved
	p.Data, _ = r.ReadBytes(r.Remaining())
	return nil
}

// AuthPayload represents an Authentication payload.
type AuthPayload struct {
	BasePayload
	Method uint8
	Data   []byte
}

// Auth methods
const (
	AuthMethodRSASig        uint8 = 1
	AuthMethodSharedKey     uint8 = 2
	AuthMethodDSSSig        uint8 = 3
	AuthMethodECDSASHA256   uint8 = 9
	AuthMethodECDSASHA384   uint8 = 10
	AuthMethodECDSASHA512   uint8 = 11
	AuthMethodDigitalSig    uint8 = 14
)

func (*AuthPayload) Type() PayloadType { return PayloadTypeAUTH }

func (p *AuthPayload) Encode() ([]byte, error) {
	w := encoding.NewWriter(len(p.Data) + 4)
	w.WriteUint8(p.Method)
	w.WriteZeros(3) // Reserved
	w.WriteBytes(p.Data)
	return w.Bytes(), nil
}

func (p *AuthPayload) Decode(data []byte) error {
	if len(data) < 4 {
		return fmt.Errorf("AUTH payload too short")
	}
	r := encoding.NewReader(data)
	p.Method, _ = r.ReadUint8()
	r.Skip(3) // Reserved
	p.Data, _ = r.ReadBytes(r.Remaining())
	return nil
}

// NotifyPayload represents a Notify payload.
type NotifyPayload struct {
	BasePayload
	ProtocolID    uint8
	NotifyType    uint16
	SPI           []byte
	NotifyData    []byte
}

func (*NotifyPayload) Type() PayloadType { return PayloadTypeNotify }

func (p *NotifyPayload) Encode() ([]byte, error) {
	w := encoding.NewWriter(len(p.SPI) + len(p.NotifyData) + 4)
	w.WriteUint8(p.ProtocolID)
	w.WriteUint8(uint8(len(p.SPI)))
	w.WriteUint16(p.NotifyType)
	if len(p.SPI) > 0 {
		w.WriteBytes(p.SPI)
	}
	if len(p.NotifyData) > 0 {
		w.WriteBytes(p.NotifyData)
	}
	return w.Bytes(), nil
}

func (p *NotifyPayload) Decode(data []byte) error {
	if len(data) < 4 {
		return fmt.Errorf("NOTIFY payload too short")
	}
	r := encoding.NewReader(data)
	p.ProtocolID, _ = r.ReadUint8()
	spiSize, _ := r.ReadUint8()
	p.NotifyType, _ = r.ReadUint16()
	if spiSize > 0 {
		p.SPI, _ = r.ReadBytes(int(spiSize))
	}
	if r.Remaining() > 0 {
		p.NotifyData, _ = r.ReadBytes(r.Remaining())
	}
	return nil
}

// IsError returns true if this is an error notification.
func (p *NotifyPayload) IsError() bool {
	return p.NotifyType < 16384
}

// TSPayload represents a Traffic Selector payload.
type TSPayload struct {
	BasePayload
	IsInitiator       bool
	TrafficSelectors  []*TrafficSelector
}

// TrafficSelector represents a single traffic selector.
type TrafficSelector struct {
	TSType        uint8
	IPProtocolID  uint8
	StartPort     uint16
	EndPort       uint16
	StartAddress  []byte
	EndAddress    []byte
}

// TS types
const (
	TSTypeIPv4AddrRange uint8 = 7
	TSTypeIPv6AddrRange uint8 = 8
)

func (p *TSPayload) Type() PayloadType {
	if p.IsInitiator {
		return PayloadTypeTSi
	}
	return PayloadTypeTSr
}

func (p *TSPayload) Encode() ([]byte, error) {
	w := encoding.NewWriter(256)
	w.WriteUint8(uint8(len(p.TrafficSelectors)))
	w.WriteZeros(3) // Reserved

	for _, ts := range p.TrafficSelectors {
		tsStart := w.Len()
		w.WriteUint8(ts.TSType)
		w.WriteUint8(ts.IPProtocolID)
		w.WriteUint16(0) // Length placeholder
		w.WriteUint16(ts.StartPort)
		w.WriteUint16(ts.EndPort)
		w.WriteBytes(ts.StartAddress)
		w.WriteBytes(ts.EndAddress)

		// Update TS length
		tsLen := w.Len() - tsStart
		w.WriteUint16At(tsStart+2, uint16(tsLen))
	}

	return w.Bytes(), nil
}

func (p *TSPayload) Decode(data []byte) error {
	if len(data) < 4 {
		return fmt.Errorf("TS payload too short")
	}
	r := encoding.NewReader(data)
	numTS, _ := r.ReadUint8()
	r.Skip(3) // Reserved

	p.TrafficSelectors = make([]*TrafficSelector, 0, numTS)
	for i := 0; i < int(numTS); i++ {
		ts := &TrafficSelector{}
		ts.TSType, _ = r.ReadUint8()
		ts.IPProtocolID, _ = r.ReadUint8()
		tsLen, _ := r.ReadUint16()
		ts.StartPort, _ = r.ReadUint16()
		ts.EndPort, _ = r.ReadUint16()

		addrLen := (int(tsLen) - 8) / 2
		ts.StartAddress, _ = r.ReadBytes(addrLen)
		ts.EndAddress, _ = r.ReadBytes(addrLen)

		p.TrafficSelectors = append(p.TrafficSelectors, ts)
	}

	return nil
}

// DeletePayload represents a Delete payload.
type DeletePayload struct {
	BasePayload
	ProtocolID uint8
	SPIs       [][]byte
}

func (*DeletePayload) Type() PayloadType { return PayloadTypeDelete }

func (p *DeletePayload) Encode() ([]byte, error) {
	spiSize := 0
	if len(p.SPIs) > 0 {
		spiSize = len(p.SPIs[0])
	}

	w := encoding.NewWriter(4 + len(p.SPIs)*spiSize)
	w.WriteUint8(p.ProtocolID)
	w.WriteUint8(uint8(spiSize))
	w.WriteUint16(uint16(len(p.SPIs)))

	for _, spi := range p.SPIs {
		w.WriteBytes(spi)
	}

	return w.Bytes(), nil
}

func (p *DeletePayload) Decode(data []byte) error {
	if len(data) < 4 {
		return fmt.Errorf("DELETE payload too short")
	}
	r := encoding.NewReader(data)
	p.ProtocolID, _ = r.ReadUint8()
	spiSize, _ := r.ReadUint8()
	numSPIs, _ := r.ReadUint16()

	p.SPIs = make([][]byte, numSPIs)
	for i := uint16(0); i < numSPIs; i++ {
		p.SPIs[i], _ = r.ReadBytes(int(spiSize))
	}

	return nil
}

// VendorIDPayload represents a Vendor ID payload.
type VendorIDPayload struct {
	BasePayload
	VendorID []byte
}

func (*VendorIDPayload) Type() PayloadType { return PayloadTypeVendorID }

func (p *VendorIDPayload) Encode() ([]byte, error) {
	return p.VendorID, nil
}

func (p *VendorIDPayload) Decode(data []byte) error {
	p.VendorID = make([]byte, len(data))
	copy(p.VendorID, data)
	return nil
}

// CertPayload represents a Certificate payload.
type CertPayload struct {
	BasePayload
	Encoding uint8
	Data     []byte
}

// Certificate encoding types
const (
	CertEncodingX509Sig     uint8 = 4
	CertEncodingX509KE      uint8 = 13
	CertEncodingHashAndURL  uint8 = 12
)

func (*CertPayload) Type() PayloadType { return PayloadTypeCERT }

func (p *CertPayload) Encode() ([]byte, error) {
	w := encoding.NewWriter(len(p.Data) + 1)
	w.WriteUint8(p.Encoding)
	w.WriteBytes(p.Data)
	return w.Bytes(), nil
}

func (p *CertPayload) Decode(data []byte) error {
	if len(data) < 1 {
		return fmt.Errorf("CERT payload too short")
	}
	r := encoding.NewReader(data)
	p.Encoding, _ = r.ReadUint8()
	p.Data, _ = r.ReadBytes(r.Remaining())
	return nil
}

// CertReqPayload represents a Certificate Request payload.
type CertReqPayload struct {
	BasePayload
	Encoding       uint8
	CertAuthorities [][]byte // List of CA DNs or key hashes
}

func (*CertReqPayload) Type() PayloadType { return PayloadTypeCERTREQ }

func (p *CertReqPayload) Encode() ([]byte, error) {
	totalLen := 1
	for _, ca := range p.CertAuthorities {
		totalLen += len(ca)
	}

	w := encoding.NewWriter(totalLen)
	w.WriteUint8(p.Encoding)
	for _, ca := range p.CertAuthorities {
		w.WriteBytes(ca)
	}
	return w.Bytes(), nil
}

func (p *CertReqPayload) Decode(data []byte) error {
	if len(data) < 1 {
		return fmt.Errorf("CERTREQ payload too short")
	}
	r := encoding.NewReader(data)
	p.Encoding, _ = r.ReadUint8()

	// For X.509, the data is SHA-1 hashes of CA public keys (20 bytes each)
	if p.Encoding == CertEncodingX509Sig {
		remaining := r.Remaining()
		p.CertAuthorities = make([][]byte, 0, remaining/20)
		for r.Remaining() >= 20 {
			hash, _ := r.ReadBytes(20)
			p.CertAuthorities = append(p.CertAuthorities, hash)
		}
	} else {
		// Other encodings - just store raw data
		data, _ := r.ReadBytes(r.Remaining())
		p.CertAuthorities = [][]byte{data}
	}

	return nil
}

// EAPPayload represents an EAP payload.
type EAPPayload struct {
	BasePayload
	Code       uint8
	Identifier uint8
	Data       []byte
}

// EAP codes
const (
	EAPCodeRequest  uint8 = 1
	EAPCodeResponse uint8 = 2
	EAPCodeSuccess  uint8 = 3
	EAPCodeFailure  uint8 = 4
)

func (*EAPPayload) Type() PayloadType { return PayloadTypeEAP }

func (p *EAPPayload) Encode() ([]byte, error) {
	w := encoding.NewWriter(len(p.Data) + 4)
	w.WriteUint8(p.Code)
	w.WriteUint8(p.Identifier)
	w.WriteUint16(uint16(4 + len(p.Data))) // Length
	w.WriteBytes(p.Data)
	return w.Bytes(), nil
}

func (p *EAPPayload) Decode(data []byte) error {
	if len(data) < 4 {
		return fmt.Errorf("EAP payload too short")
	}
	r := encoding.NewReader(data)
	p.Code, _ = r.ReadUint8()
	p.Identifier, _ = r.ReadUint8()
	length, _ := r.ReadUint16()

	if int(length) > len(data) {
		return fmt.Errorf("invalid EAP length")
	}

	p.Data, _ = r.ReadBytes(int(length) - 4)
	return nil
}

// SKPayload represents an Encrypted and Authenticated payload.
type SKPayload struct {
	BasePayload
	IV              []byte
	Encrypted       []byte      // Encrypted payloads
	ICV             []byte      // Integrity Check Value
	InnerNextPayload PayloadType // Type of first inner payload (for parsing after decryption)
}

func (*SKPayload) Type() PayloadType { return PayloadTypeSK }

func (p *SKPayload) Encode() ([]byte, error) {
	w := encoding.NewWriter(len(p.IV) + len(p.Encrypted) + len(p.ICV))
	w.WriteBytes(p.IV)
	w.WriteBytes(p.Encrypted)
	w.WriteBytes(p.ICV)
	return w.Bytes(), nil
}

func (p *SKPayload) Decode(data []byte) error {
	// Note: The caller must set IV, Encrypted, and ICV sizes
	// based on negotiated algorithms before calling this
	p.IV = nil
	p.Encrypted = data
	p.ICV = nil
	return nil
}

// CPPayload represents a Configuration payload.
type CPPayload struct {
	BasePayload
	ConfigType  uint8
	Attributes  []*CPAttribute
}

// CP types
const (
	CPTypeRequest uint8 = 1
	CPTypeReply   uint8 = 2
	CPTypeSet     uint8 = 3
	CPTypeAck     uint8 = 4
)

// CP attribute types
const (
	CPAttrInternalIP4Address  uint16 = 1
	CPAttrInternalIP4Netmask  uint16 = 2
	CPAttrInternalIP4DNS      uint16 = 3
	CPAttrInternalIP4NBNS     uint16 = 4
	CPAttrInternalIP4DHCP     uint16 = 6
	CPAttrApplicationVersion  uint16 = 7
	CPAttrInternalIP6Address  uint16 = 8
	CPAttrInternalIP6DNS      uint16 = 10
	CPAttrInternalIP6DHCP     uint16 = 12
	CPAttrInternalIP4Subnet   uint16 = 13
	CPAttrSupportedAttributes uint16 = 14
	CPAttrInternalIP6Subnet   uint16 = 15
)

// CPAttribute represents a configuration attribute.
type CPAttribute struct {
	Type  uint16
	Value []byte
}

func (*CPPayload) Type() PayloadType { return PayloadTypeCP }

func (p *CPPayload) Encode() ([]byte, error) {
	w := encoding.NewWriter(256)
	w.WriteUint8(p.ConfigType)
	w.WriteZeros(3) // Reserved

	for _, attr := range p.Attributes {
		w.WriteUint16(attr.Type)
		w.WriteUint16(uint16(len(attr.Value)))
		if len(attr.Value) > 0 {
			w.WriteBytes(attr.Value)
		}
	}

	return w.Bytes(), nil
}

func (p *CPPayload) Decode(data []byte) error {
	if len(data) < 4 {
		return fmt.Errorf("CP payload too short")
	}
	r := encoding.NewReader(data)
	p.ConfigType, _ = r.ReadUint8()
	r.Skip(3) // Reserved

	p.Attributes = make([]*CPAttribute, 0)
	for r.Remaining() >= 4 {
		attr := &CPAttribute{}
		attr.Type, _ = r.ReadUint16()
		length, _ := r.ReadUint16()
		if length > 0 {
			attr.Value, _ = r.ReadBytes(int(length))
		}
		p.Attributes = append(p.Attributes, attr)
	}

	return nil
}

func init() {
	// Register IKEv2 payloads
	RegisterPayload(PayloadTypeSA, func() Payload { return &SAPayload{} })
	RegisterPayload(PayloadTypeKE, func() Payload { return &KEPayload{} })
	RegisterPayload(PayloadTypeIDi, func() Payload { return &IDPayload{IsInitiator: true} })
	RegisterPayload(PayloadTypeIDr, func() Payload { return &IDPayload{IsInitiator: false} })
	RegisterPayload(PayloadTypeCERT, func() Payload { return &CertPayload{} })
	RegisterPayload(PayloadTypeCERTREQ, func() Payload { return &CertReqPayload{} })
	RegisterPayload(PayloadTypeAUTH, func() Payload { return &AuthPayload{} })
	RegisterPayload(PayloadTypeNonce, func() Payload { return &NoncePayload{} })
	RegisterPayload(PayloadTypeNotify, func() Payload { return &NotifyPayload{} })
	RegisterPayload(PayloadTypeDelete, func() Payload { return &DeletePayload{} })
	RegisterPayload(PayloadTypeVendorID, func() Payload { return &VendorIDPayload{} })
	RegisterPayload(PayloadTypeTSi, func() Payload { return &TSPayload{IsInitiator: true} })
	RegisterPayload(PayloadTypeTSr, func() Payload { return &TSPayload{IsInitiator: false} })
	RegisterPayload(PayloadTypeSK, func() Payload { return &SKPayload{} })
	RegisterPayload(PayloadTypeCP, func() Payload { return &CPPayload{} })
	RegisterPayload(PayloadTypeEAP, func() Payload { return &EAPPayload{} })
	RegisterPayload(PayloadTypeSKF, func() Payload { return &SKFPayload{} })
}

// SKFPayload represents an Encrypted Fragment payload (RFC 7383).
type SKFPayload struct {
	BasePayload
	FragmentNumber uint16
	TotalFragments uint16
	EncryptedData  []byte
}

func (*SKFPayload) Type() PayloadType { return PayloadTypeSKF }

func (p *SKFPayload) Encode() ([]byte, error) {
	w := encoding.NewWriter(4 + len(p.EncryptedData))
	w.WriteUint16(p.FragmentNumber)
	w.WriteUint16(p.TotalFragments)
	w.WriteBytes(p.EncryptedData)
	return w.Bytes(), nil
}

func (p *SKFPayload) Decode(data []byte) error {
	if len(data) < 4 {
		return fmt.Errorf("SKF payload too short")
	}
	r := encoding.NewReader(data)
	p.FragmentNumber, _ = r.ReadUint16()
	p.TotalFragments, _ = r.ReadUint16()
	p.EncryptedData, _ = r.ReadBytes(r.Remaining())
	return nil
}
