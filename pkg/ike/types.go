package ike

import (
	"github.com/sagerenn/goipsec/pkg/ike/message"
)

// Re-export message types for convenience
type Message = message.Message
type IDPayload = message.IDPayload
type Payload = message.Payload
type PayloadType = message.PayloadType
type ExchangeType = message.ExchangeType

// DecodeMessage decodes an IKE message from bytes.
func DecodeMessage(data []byte) (*Message, error) {
	return message.Decode(data)
}

// DecodePayloads decodes payload chain from bytes.
func DecodePayloads(data []byte, firstPayloadType PayloadType) ([]Payload, error) {
	return message.DecodePayloads(data, firstPayloadType)
}
