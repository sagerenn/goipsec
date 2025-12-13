// Package message provides IKE message encoding/decoding.
package message

import (
	"fmt"

	"github.com/sagerenn/goipsec/internal/encoding"
	"github.com/sagerenn/goipsec/internal/errors"
)

// Version constants
const (
	IKEv1MajorVersion = 1
	IKEv2MajorVersion = 2
	IKEv2MinorVersion = 0
)

// Exchange types (IKEv2 - RFC 7296)
const (
	ExchangeIKESAInit     ExchangeType = 34
	ExchangeIKEAuth       ExchangeType = 35
	ExchangeCreateChildSA ExchangeType = 36
	ExchangeInformational ExchangeType = 37
)

// Exchange types (IKEv1 - RFC 2408)
const (
	ExchangeBase              ExchangeType = 1
	ExchangeIdentityProtection ExchangeType = 2 // Main Mode
	ExchangeAuthOnly          ExchangeType = 3
	ExchangeAggressive        ExchangeType = 4
	ExchangeInformationalV1   ExchangeType = 5
	ExchangeQuickMode         ExchangeType = 32
	ExchangeNewGroupMode      ExchangeType = 33
)

// ExchangeType represents an IKE exchange type.
type ExchangeType = errors.ExchangeType

// Flags for IKE header
const (
	FlagInitiator = 1 << 3 // I flag - initiator
	FlagVersion   = 1 << 4 // V flag - higher version supported
	FlagResponse  = 1 << 5 // R flag - response message
)

// Message represents an IKE message.
type Message struct {
	// Header fields
	InitiatorSPI [8]byte
	ResponderSPI [8]byte
	MajorVersion uint8
	MinorVersion uint8
	ExchangeType ExchangeType
	Flags        uint8
	MessageID    uint32

	// Payloads
	Payloads []Payload

	// Raw data for integrity verification
	RawData []byte
}

// New creates a new IKEv2 message.
func New(exchangeType ExchangeType, isInitiator bool, messageID uint32) *Message {
	flags := uint8(0)
	if isInitiator {
		flags |= FlagInitiator
	}

	return &Message{
		MajorVersion: IKEv2MajorVersion,
		MinorVersion: IKEv2MinorVersion,
		ExchangeType: exchangeType,
		Flags:        flags,
		MessageID:    messageID,
		Payloads:     make([]Payload, 0),
	}
}

// NewResponse creates a response message based on a request.
func NewResponse(request *Message) *Message {
	return &Message{
		InitiatorSPI: request.InitiatorSPI,
		ResponderSPI: request.ResponderSPI,
		MajorVersion: request.MajorVersion,
		MinorVersion: request.MinorVersion,
		ExchangeType: request.ExchangeType,
		Flags:        request.Flags | FlagResponse,
		MessageID:    request.MessageID,
		Payloads:     make([]Payload, 0),
	}
}

// IsInitiator returns true if this is from the initiator.
func (m *Message) IsInitiator() bool {
	return m.Flags&FlagInitiator != 0
}

// IsResponse returns true if this is a response message.
func (m *Message) IsResponse() bool {
	return m.Flags&FlagResponse != 0
}

// SetInitiator sets the initiator flag.
func (m *Message) SetInitiator(isInitiator bool) {
	if isInitiator {
		m.Flags |= FlagInitiator
	} else {
		m.Flags &^= FlagInitiator
	}
}

// SetResponse sets the response flag.
func (m *Message) SetResponse(isResponse bool) {
	if isResponse {
		m.Flags |= FlagResponse
	} else {
		m.Flags &^= FlagResponse
	}
}

// AddPayload adds a payload to the message.
func (m *Message) AddPayload(p Payload) {
	m.Payloads = append(m.Payloads, p)
}

// GetPayload returns the first payload of the given type.
func (m *Message) GetPayload(t PayloadType) Payload {
	for _, p := range m.Payloads {
		if p.Type() == t {
			return p
		}
	}
	return nil
}

// GetPayloads returns all payloads of the given type.
func (m *Message) GetPayloads(t PayloadType) []Payload {
	var result []Payload
	for _, p := range m.Payloads {
		if p.Type() == t {
			result = append(result, p)
		}
	}
	return result
}

// Encode encodes the message to bytes.
func (m *Message) Encode() ([]byte, error) {
	w := encoding.NewWriter(1024)

	// Encode header (28 bytes for IKEv2)
	w.WriteSPI(m.InitiatorSPI)
	w.WriteSPI(m.ResponderSPI)

	// First payload type (or 0 if no payloads)
	nextPayload := PayloadTypeNone
	if len(m.Payloads) > 0 {
		nextPayload = m.Payloads[0].Type()
	}
	w.WriteUint8(uint8(nextPayload))

	// Version: major << 4 | minor
	w.WriteUint8(m.MajorVersion<<4 | m.MinorVersion)

	// Exchange type
	w.WriteUint8(uint8(m.ExchangeType))

	// Flags
	w.WriteUint8(m.Flags)

	// Message ID
	w.WriteUint32(m.MessageID)

	// Length placeholder (will be updated)
	lengthOffset := w.Len()
	w.WriteUint32(0)

	// Encode payloads
	for i, p := range m.Payloads {
		// Determine next payload type
		var next PayloadType
		if i+1 < len(m.Payloads) {
			next = m.Payloads[i+1].Type()
		} else {
			next = PayloadTypeNone
		}

		// Encode payload with header
		payloadData, err := p.Encode()
		if err != nil {
			return nil, fmt.Errorf("encode payload %d: %w", i, err)
		}

		// Write payload header
		w.WriteUint8(uint8(next))           // Next payload
		critical := uint8(0)
		if p.Critical() {
			critical = 0x80
		}
		w.WriteUint8(critical)              // Critical flag
		w.WriteUint16(uint16(4 + len(payloadData))) // Length (header + data)
		w.WriteBytes(payloadData)
	}

	// Update length
	data := w.Bytes()
	encoding.PutUint32(data, lengthOffset, uint32(len(data)))

	return data, nil
}

// Decode decodes a message from bytes.
func Decode(data []byte) (*Message, error) {
	if len(data) < 28 {
		return nil, fmt.Errorf("message too short: %d bytes", len(data))
	}

	r := encoding.NewReader(data)
	m := &Message{RawData: data}

	// Read header
	var err error
	m.InitiatorSPI, err = r.ReadSPI()
	if err != nil {
		return nil, fmt.Errorf("read initiator SPI: %w", err)
	}

	m.ResponderSPI, err = r.ReadSPI()
	if err != nil {
		return nil, fmt.Errorf("read responder SPI: %w", err)
	}

	nextPayload, err := r.ReadUint8()
	if err != nil {
		return nil, fmt.Errorf("read next payload: %w", err)
	}

	version, err := r.ReadUint8()
	if err != nil {
		return nil, fmt.Errorf("read version: %w", err)
	}
	m.MajorVersion = version >> 4
	m.MinorVersion = version & 0x0F

	exchType, err := r.ReadUint8()
	if err != nil {
		return nil, fmt.Errorf("read exchange type: %w", err)
	}
	m.ExchangeType = ExchangeType(exchType)

	m.Flags, err = r.ReadUint8()
	if err != nil {
		return nil, fmt.Errorf("read flags: %w", err)
	}

	m.MessageID, err = r.ReadUint32()
	if err != nil {
		return nil, fmt.Errorf("read message ID: %w", err)
	}

	length, err := r.ReadUint32()
	if err != nil {
		return nil, fmt.Errorf("read length: %w", err)
	}

	if int(length) > len(data) {
		return nil, fmt.Errorf("invalid length: %d > %d", length, len(data))
	}

	// Parse payloads
	m.Payloads = make([]Payload, 0)
	for nextPayload != uint8(PayloadTypeNone) {
		if r.Remaining() < 4 {
			return nil, fmt.Errorf("truncated payload header")
		}

		// Read payload header
		next, _ := r.ReadUint8()
		critical, _ := r.ReadUint8()
		payloadLen, _ := r.ReadUint16()

		if payloadLen < 4 {
			return nil, fmt.Errorf("invalid payload length: %d", payloadLen)
		}

		dataLen := int(payloadLen) - 4
		if r.Remaining() < dataLen {
			return nil, fmt.Errorf("truncated payload data")
		}

		payloadData, _ := r.ReadBytesRef(dataLen)

		// Create and decode payload
		p, err := NewPayload(PayloadType(nextPayload))
		if err != nil {
			// Unknown payload
			if critical&0x80 != 0 {
				return nil, fmt.Errorf("unsupported critical payload: %d", nextPayload)
			}
			// Skip unknown non-critical payload
			nextPayload = next
			continue
		}

		if err := p.Decode(payloadData); err != nil {
			return nil, fmt.Errorf("decode payload %d: %w", nextPayload, err)
		}

		m.Payloads = append(m.Payloads, p)

		// For SK (Encrypted) payload, the "next" field indicates the first
		// inner encrypted payload type, not an outer payload after SK.
		// Stop parsing outer payloads here; inner payloads will be parsed
		// after decryption.
		if PayloadType(nextPayload) == PayloadTypeSK {
			// Store the inner next payload type for later use after decryption
			if sk, ok := p.(*SKPayload); ok {
				sk.InnerNextPayload = PayloadType(next)
			}
			break
		}

		nextPayload = next
	}

	return m, nil
}

// DecodeEncrypted decodes encrypted payloads using the provided cipher.
func (m *Message) DecodeEncrypted(key, iv []byte) error {
	// This would be called after initial decode to decrypt SK payload
	// Implementation depends on crypto package integration
	return nil
}

// EncodeWithSKNextPayload encodes the message with SK payload, setting the correct next payload type.
func (m *Message) EncodeWithSKNextPayload(innerNextPayload PayloadType) ([]byte, error) {
	w := encoding.NewWriter(256)

	// IKE header
	w.WriteSPI(m.InitiatorSPI)
	w.WriteSPI(m.ResponderSPI)

	// Next payload = SK (46)
	w.WriteUint8(uint8(PayloadTypeSK))

	// Version: major << 4 | minor
	w.WriteUint8(m.MajorVersion<<4 | m.MinorVersion)

	// Exchange type
	w.WriteUint8(uint8(m.ExchangeType))

	// Flags
	w.WriteUint8(m.Flags)

	// Message ID
	w.WriteUint32(m.MessageID)

	// Length placeholder (will be updated)
	lengthOffset := w.Len()
	w.WriteUint32(0)

	// Encode SK payload
	if len(m.Payloads) > 0 && m.Payloads[0].Type() == PayloadTypeSK {
		sk := m.Payloads[0].(*SKPayload)

		// SK payload header
		w.WriteUint8(uint8(innerNextPayload)) // Next payload (first inner payload type)
		w.WriteUint8(0)                        // Not critical

		// SK payload length (header + IV + encrypted data)
		skLen := 4 + len(sk.Encrypted)
		w.WriteUint16(uint16(skLen))

		// SK payload data (IV + encrypted)
		w.WriteBytes(sk.Encrypted)
	}

	// Update length
	data := w.Bytes()
	encoding.PutUint32(data, lengthOffset, uint32(len(data)))

	return data, nil
}

// DecodePayloads decodes a series of payloads from raw bytes.
// firstPayloadType is the type of the first payload in the chain.
func DecodePayloads(data []byte, firstPayloadType PayloadType) ([]Payload, error) {
	r := encoding.NewReader(data)
	payloads := make([]Payload, 0)
	nextPayload := uint8(firstPayloadType)

	for nextPayload != uint8(PayloadTypeNone) && r.Remaining() > 0 {
		if r.Remaining() < 4 {
			return nil, fmt.Errorf("truncated inner payload header")
		}

		// Read payload header
		next, _ := r.ReadUint8()
		_, _ = r.ReadUint8() // critical
		payloadLen, _ := r.ReadUint16()

		if payloadLen < 4 {
			return nil, fmt.Errorf("invalid inner payload length: %d", payloadLen)
		}

		dataLen := int(payloadLen) - 4
		if r.Remaining() < dataLen {
			return nil, fmt.Errorf("truncated inner payload data")
		}

		payloadData, _ := r.ReadBytesRef(dataLen)

		// Create and decode payload
		p, err := NewPayload(PayloadType(nextPayload))
		if err != nil {
			// Skip unknown payload
			nextPayload = next
			continue
		}

		if err := p.Decode(payloadData); err != nil {
			return nil, fmt.Errorf("decode inner payload %d: %w", nextPayload, err)
		}

		payloads = append(payloads, p)
		nextPayload = next
	}

	return payloads, nil
}
