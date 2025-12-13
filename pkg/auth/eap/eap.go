// Package eap implements the Extensible Authentication Protocol framework.
package eap

import (
	"encoding/binary"
	"fmt"
)

// EAP Code values (RFC 3748)
const (
	CodeRequest  uint8 = 1
	CodeResponse uint8 = 2
	CodeSuccess  uint8 = 3
	CodeFailure  uint8 = 4
)

// EAP Type values
const (
	TypeIdentity     uint8 = 1
	TypeNotification uint8 = 2
	TypeNak          uint8 = 3
	TypeMD5Challenge uint8 = 4
	TypeMSCHAPv2     uint8 = 26
	TypeExpanded     uint8 = 254
)

// MSCHAPv2 OpCodes
const (
	MSCHAPv2OpChallenge uint8 = 1
	MSCHAPv2OpResponse  uint8 = 2
	MSCHAPv2OpSuccess   uint8 = 3
	MSCHAPv2OpFailure   uint8 = 4
)

// Packet represents an EAP packet.
type Packet struct {
	Code       uint8
	Identifier uint8
	Length     uint16
	Type       uint8 // Only for Request/Response
	Data       []byte
}

// Encode encodes an EAP packet to bytes.
func (p *Packet) Encode() []byte {
	var data []byte

	if p.Code == CodeRequest || p.Code == CodeResponse {
		// Request/Response have Type field
		p.Length = uint16(5 + len(p.Data))
		data = make([]byte, p.Length)
		data[0] = p.Code
		data[1] = p.Identifier
		binary.BigEndian.PutUint16(data[2:4], p.Length)
		data[4] = p.Type
		copy(data[5:], p.Data)
	} else {
		// Success/Failure have no Type or Data
		p.Length = 4
		data = make([]byte, 4)
		data[0] = p.Code
		data[1] = p.Identifier
		binary.BigEndian.PutUint16(data[2:4], p.Length)
	}

	return data
}

// Decode decodes an EAP packet from bytes.
func Decode(data []byte) (*Packet, error) {
	if len(data) < 4 {
		return nil, fmt.Errorf("EAP packet too short: %d bytes", len(data))
	}

	p := &Packet{
		Code:       data[0],
		Identifier: data[1],
		Length:     binary.BigEndian.Uint16(data[2:4]),
	}

	if int(p.Length) > len(data) {
		return nil, fmt.Errorf("EAP length mismatch: got %d, header says %d", len(data), p.Length)
	}

	if p.Code == CodeRequest || p.Code == CodeResponse {
		if p.Length < 5 {
			return nil, fmt.Errorf("EAP Request/Response too short")
		}
		p.Type = data[4]
		if p.Length > 5 {
			p.Data = make([]byte, p.Length-5)
			copy(p.Data, data[5:p.Length])
		}
	}

	return p, nil
}

// State represents EAP authentication state.
type State int

const (
	StateInit State = iota
	StateIdentity
	StateChallenge
	StateResponse
	StateSuccess
	StateFailure
)

// Method defines an EAP authentication method.
type Method interface {
	// Type returns the EAP type number.
	Type() uint8

	// ProcessRequest processes an EAP request and generates a response.
	ProcessRequest(identifier uint8, data []byte) (*Packet, error)

	// IsComplete returns true if authentication is complete.
	IsComplete() bool

	// IsSuccess returns true if authentication succeeded.
	IsSuccess() bool

	// GetMSK returns the Master Session Key if available.
	GetMSK() []byte
}

// Session manages EAP authentication state.
type Session struct {
	State    State
	Method   Method
	Identity string
}

// NewSession creates a new EAP session.
func NewSession(identity string, method Method) *Session {
	return &Session{
		State:    StateInit,
		Method:   method,
		Identity: identity,
	}
}

// ProcessPacket processes an incoming EAP packet.
func (s *Session) ProcessPacket(data []byte) (*Packet, error) {
	pkt, err := Decode(data)
	if err != nil {
		return nil, fmt.Errorf("decode EAP: %w", err)
	}

	switch pkt.Code {
	case CodeRequest:
		return s.handleRequest(pkt)
	case CodeSuccess:
		s.State = StateSuccess
		return nil, nil
	case CodeFailure:
		s.State = StateFailure
		return nil, fmt.Errorf("EAP authentication failed")
	default:
		return nil, fmt.Errorf("unexpected EAP code: %d", pkt.Code)
	}
}

func (s *Session) handleRequest(req *Packet) (*Packet, error) {
	switch req.Type {
	case TypeIdentity:
		// Respond with identity
		s.State = StateIdentity
		return &Packet{
			Code:       CodeResponse,
			Identifier: req.Identifier,
			Type:       TypeIdentity,
			Data:       []byte(s.Identity),
		}, nil

	case TypeNotification:
		// Acknowledge notification
		return &Packet{
			Code:       CodeResponse,
			Identifier: req.Identifier,
			Type:       TypeNotification,
			Data:       nil,
		}, nil

	default:
		// Delegate to the method
		if s.Method == nil {
			return nil, fmt.Errorf("no EAP method configured for type %d", req.Type)
		}

		if req.Type != s.Method.Type() {
			// NAK with preferred type
			return &Packet{
				Code:       CodeResponse,
				Identifier: req.Identifier,
				Type:       TypeNak,
				Data:       []byte{s.Method.Type()},
			}, nil
		}

		s.State = StateChallenge
		return s.Method.ProcessRequest(req.Identifier, req.Data)
	}
}

// IsComplete returns true if EAP is complete.
func (s *Session) IsComplete() bool {
	return s.State == StateSuccess || s.State == StateFailure
}

// IsSuccess returns true if EAP succeeded.
func (s *Session) IsSuccess() bool {
	return s.State == StateSuccess
}

// GetMSK returns the Master Session Key.
func (s *Session) GetMSK() []byte {
	if s.Method != nil {
		return s.Method.GetMSK()
	}
	return nil
}
