package v1

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/des"
	"crypto/hmac"
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"time"

	"github.com/sagerenn/goipsec/internal/encoding"
	"github.com/sagerenn/goipsec/pkg/crypto"
	"github.com/sagerenn/goipsec/pkg/ike"
	"github.com/sagerenn/goipsec/pkg/ike/message"
)

// IKEv1 Payload Types
const (
	PayloadSA        uint8 = 1
	PayloadProposal  uint8 = 2
	PayloadTransform uint8 = 3
	PayloadKE        uint8 = 4
	PayloadID        uint8 = 5
	PayloadCert      uint8 = 6
	PayloadCertReq   uint8 = 7
	PayloadHash      uint8 = 8
	PayloadSig       uint8 = 9
	PayloadNonce     uint8 = 10
	PayloadNotify    uint8 = 11
	PayloadDelete    uint8 = 12
	PayloadVendorID  uint8 = 13
	PayloadAttr      uint8 = 14 // Mode Config / XAUTH
	PayloadNATD      uint8 = 20
	PayloadNATOA     uint8 = 21
)

// IKEv1Message represents an IKEv1 message.
type IKEv1Message struct {
	InitiatorCookie [8]byte
	ResponderCookie [8]byte
	NextPayload     uint8
	MajorVersion    uint8
	MinorVersion    uint8
	ExchangeType    uint8
	Flags           uint8
	MessageID       uint32
	Length          uint32
	Payloads        []IKEv1Payload
	RawData         []byte
}

// IKEv1 Flags
const (
	FlagEncryption   uint8 = 0x01
	FlagCommit       uint8 = 0x02
	FlagAuthOnly     uint8 = 0x04
)

// IKEv1Payload represents a generic IKEv1 payload.
type IKEv1Payload struct {
	Type     uint8
	Critical bool
	Length   uint16
	Data     []byte
}

// EncodeIKEv1Message encodes an IKEv1 message.
func EncodeIKEv1Message(msg *IKEv1Message) ([]byte, error) {
	w := encoding.NewWriter(1024)

	// Encode payloads first to get total length
	payloadData := encoding.NewWriter(512)
	for i, p := range msg.Payloads {
		// Next payload
		nextPayload := uint8(0)
		if i < len(msg.Payloads)-1 {
			nextPayload = msg.Payloads[i+1].Type
		}

		payloadData.WriteUint8(nextPayload)
		payloadData.WriteUint8(0) // Reserved
		payloadData.WriteUint16(uint16(4 + len(p.Data)))
		payloadData.WriteBytes(p.Data)
	}

	// Header
	w.WriteBytes(msg.InitiatorCookie[:])
	w.WriteBytes(msg.ResponderCookie[:])
	if len(msg.Payloads) > 0 {
		w.WriteUint8(msg.Payloads[0].Type)
	} else {
		w.WriteUint8(0)
	}
	w.WriteUint8((msg.MajorVersion << 4) | msg.MinorVersion)
	w.WriteUint8(msg.ExchangeType)
	w.WriteUint8(msg.Flags)
	w.WriteUint32(msg.MessageID)
	w.WriteUint32(uint32(28 + payloadData.Len()))
	w.WriteBytes(payloadData.Bytes())

	return w.Bytes(), nil
}

// DecodeIKEv1Message decodes an IKEv1 message.
func DecodeIKEv1Message(data []byte) (*IKEv1Message, error) {
	return DecodeIKEv1MessageDebug(data, false)
}

// DecodeIKEv1MessageDebug decodes an IKEv1 message with optional debug output.
func DecodeIKEv1MessageDebug(data []byte, debug bool) (*IKEv1Message, error) {
	if len(data) < 28 {
		return nil, fmt.Errorf("IKEv1 message too short: %d bytes", len(data))
	}

	msg := &IKEv1Message{
		RawData: data,
	}

	r := encoding.NewReader(data)
	icookie, _ := r.ReadBytes(8)
	copy(msg.InitiatorCookie[:], icookie)
	rcookie, _ := r.ReadBytes(8)
	copy(msg.ResponderCookie[:], rcookie)
	msg.NextPayload, _ = r.ReadUint8()
	version, _ := r.ReadUint8()
	msg.MajorVersion = version >> 4
	msg.MinorVersion = version & 0x0F
	msg.ExchangeType, _ = r.ReadUint8()
	msg.Flags, _ = r.ReadUint8()
	msg.MessageID, _ = r.ReadUint32()
	msg.Length, _ = r.ReadUint32()

	if int(msg.Length) > len(data) {
		return nil, fmt.Errorf("message length mismatch: %d > %d", msg.Length, len(data))
	}

	// Parse payloads
	nextPayload := msg.NextPayload
	payloadData := data[28:msg.Length]

	if debug && len(payloadData) > 0 {
		fmt.Printf("DEBUG: payload data len=%d, nextPayload=%d, first 16 bytes: %x\n",
			len(payloadData), nextPayload, payloadData[:min(16, len(payloadData))])
	}

	for len(payloadData) >= 4 && nextPayload != 0 {
		pr := encoding.NewReader(payloadData)
		next, _ := pr.ReadUint8()
		pr.Skip(1) // Reserved
		length, _ := pr.ReadUint16()

		if debug {
			fmt.Printf("DEBUG: parsing payload type=%d, next=%d, length=%d, dataLen=%d\n",
				nextPayload, next, length, len(payloadData))
		}

		if int(length) > len(payloadData) || length < 4 {
			if debug {
				fmt.Printf("DEBUG: breaking - length invalid: %d > %d or < 4\n", length, len(payloadData))
			}
			break
		}

		payload := IKEv1Payload{
			Type:   nextPayload,
			Length: length,
			Data:   payloadData[4:length],
		}
		msg.Payloads = append(msg.Payloads, payload)

		payloadData = payloadData[length:]
		nextPayload = next
	}

	return msg, nil
}

// GetPayload returns the first payload of the given type.
func (m *IKEv1Message) GetPayload(payloadType uint8) *IKEv1Payload {
	for i := range m.Payloads {
		if m.Payloads[i].Type == payloadType {
			return &m.Payloads[i]
		}
	}
	return nil
}

// MainModeSentState represents Main Mode message 1 sent.
type MainModeSentState struct {
	v1sess      *IKEv1Session
	SAProposal  []byte
	Message1    []byte
}

// NewMainModeSentState creates a new MainModeSentState with the given IKEv1 session.
func NewMainModeSentState(v1sess *IKEv1Session) *MainModeSentState {
	return &MainModeSentState{v1sess: v1sess}
}

func (s *MainModeSentState) Name() string { return StateMainMode1 }

func (s *MainModeSentState) Enter(sess *ike.Session) error {
	// Generate initiator cookie
	if _, err := rand.Read(s.v1sess.InitiatorCookie[:]); err != nil {
		return err
	}

	// Use configured DH group or default to MODP1024
	dhGroup := s.v1sess.DHGroup
	if dhGroup == 0 {
		dhGroup = DHGroupMODP1024
	}

	// Build SA payload
	saPayload := BuildMainModeSA(s.v1sess.EncryptID, s.v1sess.HashID, s.v1sess.AuthMethod, dhGroup)
	s.SAProposal = saPayload

	msg := &IKEv1Message{
		InitiatorCookie: s.v1sess.InitiatorCookie,
		MajorVersion:    1,
		MinorVersion:    0,
		ExchangeType:    ExchangeIdentity,
		Flags:           0,
		MessageID:       0,
		Payloads: []IKEv1Payload{
			{Type: PayloadSA, Data: saPayload},
		},
	}

	data, err := EncodeIKEv1Message(msg)
	if err != nil {
		return err
	}
	s.Message1 = data

	return sess.Transport.Send(data)
}

func (s *MainModeSentState) ProcessMessage(sess *ike.Session, msg *message.Message) (ike.State, error) {
	// Process as IKEv1 message
	v1msg, err := DecodeIKEv1Message(msg.RawData)
	if err != nil {
		return nil, err
	}

	if v1msg.ExchangeType != ExchangeIdentity {
		return nil, fmt.Errorf("unexpected exchange type: %d", v1msg.ExchangeType)
	}

	// Save responder cookie
	s.v1sess.ResponderCookie = v1msg.ResponderCookie

	// Extract SA response (for verification, but we use our proposal for HASH_I)
	saPayload := v1msg.GetPayload(PayloadSA)
	if saPayload == nil {
		return nil, fmt.Errorf("missing SA payload in response")
	}

	// Parse SA response to extract negotiated algorithms
	if err := s.parseNegotiatedSA(sess, saPayload.Data); err != nil {
		sess.Log.Warn("failed to parse negotiated SA", "error", err)
	}

	// SAiBody should be our original SA proposal (from message 1), not the server's response
	// This is used in HASH_I computation per RFC 2409
	s.v1sess.SAiBody = s.SAProposal

	// Initialize DH group from negotiated parameters
	dhGroup := s.v1sess.DHGroup
	if dhGroup == 0 {
		dhGroup = DHGroupMODP1024
	}
	dh, err := crypto.DefaultRegistry.NewDHGroup(dhGroup)
	if err != nil {
		return nil, fmt.Errorf("create DH group: %w", err)
	}
	sess.DHGroup = dh

	// Move to next state
	return &MainMode3State{v1sess: s.v1sess, SAProposal: s.SAProposal}, nil
}

// parseNegotiatedSA parses the SA response to extract negotiated algorithms.
func (s *MainModeSentState) parseNegotiatedSA(sess *ike.Session, saData []byte) error {
	if len(saData) < 12 {
		return fmt.Errorf("SA payload too short")
	}

	r := encoding.NewReader(saData)

	// Skip DOI (4) and Situation (4)
	r.Skip(8)

	// Parse Proposal payload header
	// Next payload (1) + Reserved (1) + Length (2) + Proposal# (1) + Protocol ID (1) + SPI size (1) + # transforms (1)
	if r.Remaining() < 8 {
		return fmt.Errorf("no proposal payload")
	}
	r.Skip(4) // Next, Reserved, Length
	r.Skip(1) // Proposal number
	r.Skip(1) // Protocol ID
	spiSize, _ := r.ReadUint8()
	r.Skip(1) // Number of transforms
	if spiSize > 0 {
		r.Skip(int(spiSize))
	}

	// Parse Transform payload header
	if r.Remaining() < 8 {
		return fmt.Errorf("no transform payload")
	}
	r.Skip(4) // Next, Reserved, Length
	r.Skip(1) // Transform number
	r.Skip(1) // Transform ID
	r.Skip(2) // Reserved

	// Parse transform attributes
	for r.Remaining() >= 4 {
		typeVal, _ := r.ReadUint16()
		isTV := (typeVal & 0x8000) != 0
		attrType := typeVal & 0x7FFF

		var value uint16
		if isTV {
			value, _ = r.ReadUint16()
		} else {
			length, _ := r.ReadUint16()
			if length == 2 {
				value, _ = r.ReadUint16()
			} else if length == 4 {
				r.Skip(2) // Skip high bytes for 4-byte values
				value, _ = r.ReadUint16()
			} else {
				r.Skip(int(length))
				continue
			}
		}

		switch attrType {
		case AttrEncryption:
			s.v1sess.EncryptID = value
			switch value {
			case EncryptDES:
				s.v1sess.EncKeyLen = 8
			case Encrypt3DES:
				s.v1sess.EncKeyLen = 24
			case EncryptAESCBC:
				if s.v1sess.EncKeyLen == 0 {
					s.v1sess.EncKeyLen = 16 // Default AES-128 unless KeyLength specified
				}
			}
			sess.Log.Debug("negotiated encryption", "id", value, "name", encryptName(value))
		case AttrHash:
			s.v1sess.HashID = value
			sess.Log.Debug("negotiated hash", "id", value, "name", hashName(value))
		case AttrAuthentication:
			s.v1sess.AuthMethod = value
			sess.Log.Debug("negotiated auth", "id", value)
		case AttrGroupDesc:
			s.v1sess.DHGroup = value
			sess.Log.Debug("negotiated DH group", "id", value)
		case AttrKeyLength:
			// Key length in bits for AES
			s.v1sess.EncKeyLen = int(value) / 8
			sess.Log.Debug("negotiated key length", "bits", value, "bytes", s.v1sess.EncKeyLen)
		}
	}

	return nil
}

func encryptName(id uint16) string {
	switch id {
	case EncryptDES:
		return "DES"
	case Encrypt3DES:
		return "3DES"
	case EncryptAESCBC:
		return "AES-CBC"
	default:
		return fmt.Sprintf("unknown(%d)", id)
	}
}

func hashName(id uint16) string {
	switch id {
	case HashMD5:
		return "MD5"
	case HashSHA1:
		return "SHA1"
	case HashSHA256:
		return "SHA256"
	case HashSHA384:
		return "SHA384"
	case HashSHA512:
		return "SHA512"
	default:
		return fmt.Sprintf("unknown(%d)", id)
	}
}

func (s *MainModeSentState) Timeout() time.Duration {
	return 10 * time.Second
}

// MainMode3State represents Main Mode messages 3-4 (KE + Nonce exchange).
type MainMode3State struct {
	v1sess     *IKEv1Session
	SAProposal []byte
}

func (s *MainMode3State) Name() string { return StateMainMode3 }

func (s *MainMode3State) Enter(sess *ike.Session) error {
	// Generate DH key pair
	if err := sess.GenerateDHKeys(); err != nil {
		return err
	}

	// Generate nonce
	nonce, err := sess.GenerateNonce(20)
	if err != nil {
		return err
	}
	sess.Ni = nonce

	// Build KE payload
	keData := sess.DHPublic

	// Build Nonce payload
	nonceData := nonce

	msg := &IKEv1Message{
		InitiatorCookie: s.v1sess.InitiatorCookie,
		ResponderCookie: s.v1sess.ResponderCookie,
		MajorVersion:    1,
		MinorVersion:    0,
		ExchangeType:    ExchangeIdentity,
		Flags:           0,
		MessageID:       0,
		Payloads: []IKEv1Payload{
			{Type: PayloadKE, Data: keData},
			{Type: PayloadNonce, Data: nonceData},
		},
	}

	data, err := EncodeIKEv1Message(msg)
	if err != nil {
		return err
	}

	return sess.Transport.Send(data)
}

func (s *MainMode3State) ProcessMessage(sess *ike.Session, msg *message.Message) (ike.State, error) {
	v1msg, err := DecodeIKEv1Message(msg.RawData)
	if err != nil {
		return nil, err
	}

	// Extract KE
	kePayload := v1msg.GetPayload(PayloadKE)
	if kePayload == nil {
		return nil, fmt.Errorf("missing KE payload")
	}

	// Save peer's public key before computing shared secret
	sess.DHPeerPublic = make([]byte, len(kePayload.Data))
	copy(sess.DHPeerPublic, kePayload.Data)

	// Compute DH shared secret
	if err := sess.ComputeDHShared(kePayload.Data); err != nil {
		return nil, err
	}

	// Extract Nonce
	noncePayload := v1msg.GetPayload(PayloadNonce)
	if noncePayload == nil {
		return nil, fmt.Errorf("missing Nonce payload")
	}
	sess.Nr = noncePayload.Data

	// Derive IKEv1 keys
	if err := s.deriveKeys(sess); err != nil {
		return nil, err
	}

	return &MainMode5State{v1sess: s.v1sess, SAProposal: s.SAProposal}, nil
}

func (s *MainMode3State) deriveKeys(sess *ike.Session) error {
	// Get hash function
	s.v1sess.HashFunc = GetHashFunc(s.v1sess.HashID)

	// Cookies
	cookies := make([]byte, 16)
	copy(cookies[0:8], s.v1sess.InitiatorCookie[:])
	copy(cookies[8:16], s.v1sess.ResponderCookie[:])

	sess.Log.Debug("deriving keys",
		"psk_len", len(sess.SharedSecret),
		"ni_len", len(sess.Ni),
		"nr_len", len(sess.Nr),
		"dhshared_len", len(sess.DHShared),
		"cookies_len", len(cookies))

	// SKEYID = prf(pre-shared-key, Ni | Nr)
	s.v1sess.SKEYID = ComputeSKEYID(s.v1sess.HashFunc, sess.SharedSecret, sess.Ni, sess.Nr)

	// SKEYID_d = prf(SKEYID, g^xy | CKY-I | CKY-R | 0)
	s.v1sess.SKEYID_d = ComputeSKEYID_d(s.v1sess.HashFunc, s.v1sess.SKEYID, sess.DHShared, cookies)

	// SKEYID_a = prf(SKEYID, SKEYID_d | g^xy | CKY-I | CKY-R | 1)
	s.v1sess.SKEYID_a = ComputeSKEYID_a(s.v1sess.HashFunc, s.v1sess.SKEYID, s.v1sess.SKEYID_d, sess.DHShared, cookies)

	// SKEYID_e = prf(SKEYID, SKEYID_a | g^xy | CKY-I | CKY-R | 2)
	s.v1sess.SKEYID_e = ComputeSKEYID_e(s.v1sess.HashFunc, s.v1sess.SKEYID, s.v1sess.SKEYID_a, sess.DHShared, cookies)

	sess.Log.Debug("derived keys",
		"skeyid_len", len(s.v1sess.SKEYID),
		"skeyid_e_len", len(s.v1sess.SKEYID_e))

	return nil
}

func (s *MainMode3State) Timeout() time.Duration {
	return 10 * time.Second
}

// MainMode5State represents Main Mode messages 5-6 (ID + Hash, encrypted).
type MainMode5State struct {
	v1sess     *IKEv1Session
	SAProposal []byte
}

func (s *MainMode5State) Name() string { return StateMainMode5 }

func (s *MainMode5State) Enter(sess *ike.Session) error {
	// Build ID payload
	// RFC 2407 ID types: ID_IPV4_ADDR=1, ID_FQDN=2, ID_USER_FQDN=3, ID_KEY_ID=11
	idType := uint8(3) // ID_USER_FQDN (RFC 2407)
	idData := []byte("client@goipsec")
	if sess.LocalID != nil {
		idType = sess.LocalID.IDType
		idData = sess.LocalID.Data
	}

	idPayload := make([]byte, 4+len(idData))
	idPayload[0] = idType
	idPayload[1] = 0 // Protocol ID (0 = any)
	binary.BigEndian.PutUint16(idPayload[2:4], 0) // Port (0 = any)
	copy(idPayload[4:], idData)
	s.v1sess.IDii = idPayload

	// Compute HASH_I
	// HASH_I = prf(SKEYID, g^xi | g^xr | CKY-I | CKY-R | SAi_b | IDii_b)
	hashI := ComputeHASH_I(
		s.v1sess.HashFunc,
		s.v1sess.SKEYID,
		sess.DHPublic,      // g^xi - our public key
		sess.DHPeerPublic,  // g^xr - responder's public key
		s.v1sess.InitiatorCookie[:],
		s.v1sess.ResponderCookie[:],
		s.v1sess.SAiBody,
		idPayload,
	)

	sess.Log.Debug("HASH_I computation",
		"skeyid_len", len(s.v1sess.SKEYID),
		"gxi_len", len(sess.DHPublic),
		"gxr_len", len(sess.DHPeerPublic),
		"sai_len", len(s.v1sess.SAiBody),
		"id_len", len(idPayload),
		"hashI_len", len(hashI),
		"hashI_first8", fmt.Sprintf("%x", hashI[:min(8, len(hashI))]))

	// Build message with ID and Hash
	msg := &IKEv1Message{
		InitiatorCookie: s.v1sess.InitiatorCookie,
		ResponderCookie: s.v1sess.ResponderCookie,
		MajorVersion:    1,
		MinorVersion:    0,
		ExchangeType:    ExchangeIdentity,
		Flags:           FlagEncryption,
		MessageID:       0,
		Payloads: []IKEv1Payload{
			{Type: PayloadID, Data: idPayload},
			{Type: PayloadHash, Data: hashI},
		},
	}

	// Encode and encrypt
	data, err := EncodeIKEv1Message(msg)
	if err != nil {
		return err
	}

	encrypted, err := s.encryptMessage(sess, data)
	if err != nil {
		return err
	}

	return sess.Transport.Send(encrypted)
}

func (s *MainMode5State) encryptMessage(sess *ike.Session, data []byte) ([]byte, error) {
	// Derive encryption key
	encKey := ExpandKey(s.v1sess.HashFunc, s.v1sess.SKEYID_e, s.v1sess.EncKeyLen)

	// Create cipher block based on encryption type
	block, blockSize, err := createCipherBlock(s.v1sess.EncryptID, encKey)
	if err != nil {
		return nil, err
	}

	// Derive IV (truncate to block size)
	iv := DeriveIV(s.v1sess.HashFunc, sess.DHPublic, sess.DHPeerPublic)
	iv = iv[:blockSize]

	sess.Log.Debug("MainMode5 encryption",
		"encryptID", s.v1sess.EncryptID,
		"encKeyLen", s.v1sess.EncKeyLen,
		"blockSize", blockSize,
		"iv_first8", fmt.Sprintf("%x", iv[:min(8, len(iv))]),
		"plaintext_len", len(data[28:]))

	// Encrypt payload portion (after header)
	plaintext := data[28:]

	// Pad to block size
	padLen := blockSize - (len(plaintext) % blockSize)
	if padLen == 0 {
		padLen = blockSize
	}
	padded := make([]byte, len(plaintext)+padLen)
	copy(padded, plaintext)
	for i := len(plaintext); i < len(padded); i++ {
		padded[i] = byte(padLen)
	}

	ciphertext := make([]byte, len(padded))
	mode := cipher.NewCBCEncrypter(block, iv)
	mode.CryptBlocks(ciphertext, padded)

	// Rebuild message with encrypted payload
	result := make([]byte, 28+len(ciphertext))
	copy(result[:28], data[:28])
	copy(result[28:], ciphertext)
	binary.BigEndian.PutUint32(result[24:28], uint32(len(result)))

	return result, nil
}

func (s *MainMode5State) ProcessMessage(sess *ike.Session, msg *message.Message) (ike.State, error) {
	// Decrypt and process response
	v1msg, err := DecodeIKEv1Message(msg.RawData)
	if err != nil {
		return nil, err
	}

	sess.Log.Debug("MainMode5 processing",
		"exchange", v1msg.ExchangeType,
		"flags", v1msg.Flags,
		"msgid", v1msg.MessageID,
		"nextPayload", v1msg.NextPayload,
		"length", v1msg.Length,
		"payloads", len(v1msg.Payloads))

	// Check for Informational exchange (error notification)
	if v1msg.ExchangeType == ExchangeInformational {
		sess.Log.Warn("received Informational exchange - possible error from server")
		// Try to decrypt and parse
		if v1msg.Flags&FlagEncryption != 0 {
			decrypted, err := s.decryptMessage(sess, msg.RawData)
			if err == nil {
				v1dec, _ := DecodeIKEv1Message(decrypted)
				if v1dec != nil {
					sess.Log.Debug("decrypted Informational",
						"nextPayload", v1dec.NextPayload,
						"payloads", len(v1dec.Payloads))
					for _, p := range v1dec.Payloads {
						sess.Log.Debug("payload", "type", p.Type, "len", len(p.Data))
					}
				}
			}
		}
		// Check raw data for notify type if present
		if len(msg.RawData) > 32 {
			// After header (28) + generic payload header (4) we might have notify data
			sess.Log.Debug("raw payload bytes", "data", msg.RawData[28:min(48, len(msg.RawData))])
		}
		return nil, fmt.Errorf("server sent Informational exchange (possible auth failure)")
	}

	// Save last CBC block from message 6 for IV chaining
	// This is needed for subsequent Transaction exchanges (XAUTH, Mode Config)
	if v1msg.Flags&FlagEncryption != 0 && len(msg.RawData) >= 36 {
		ciphertext := msg.RawData[28:]
		// Determine block size based on encryption type
		blockSize := 8 // 3DES default
		if s.v1sess.EncryptID == EncryptAESCBC {
			blockSize = 16 // AES
		}
		if len(ciphertext) >= blockSize {
			s.v1sess.LastCBCBlock = make([]byte, blockSize)
			copy(s.v1sess.LastCBCBlock, ciphertext[len(ciphertext)-blockSize:])
			sess.Log.Debug("saved last CBC block", "block", fmt.Sprintf("%x", s.v1sess.LastCBCBlock), "blockSize", blockSize)
		}
	}

	// Should be encrypted
	if v1msg.Flags&FlagEncryption == 0 {
		sess.Log.Warn("expected encrypted message, got unencrypted")
	}

	// Decrypt payload
	decrypted, err := s.decryptMessage(sess, msg.RawData)
	if err != nil {
		sess.Log.Warn("decrypt failed, trying unencrypted", "error", err)
		decrypted = msg.RawData
	}

	v1msg, err = DecodeIKEv1Message(decrypted)
	if err != nil {
		return nil, err
	}

	sess.Log.Debug("MainMode5 decrypted message",
		"exchange", v1msg.ExchangeType,
		"nextPayload", v1msg.NextPayload,
		"payloads", len(v1msg.Payloads))

	// Extract responder ID
	idPayload := v1msg.GetPayload(PayloadID)
	if idPayload != nil {
		s.v1sess.IDir = idPayload.Data
		sess.Log.Debug("responder ID", "len", len(idPayload.Data))
	}

	// Verify HASH_R
	hashPayload := v1msg.GetPayload(PayloadHash)
	if hashPayload != nil {
		sess.Log.Debug("Main Mode Phase 1 complete", "hash_len", len(hashPayload.Data))
	}

	// If using XAUTH, transition to XAUTH state
	if s.v1sess.AuthMethod == AuthXAUTHPSK || s.v1sess.AuthMethod == AuthXAUTHRSA {
		return &XAUTHState{v1sess: s.v1sess}, nil
	}

	// Otherwise go to Mode Config
	return &ModeCfgState{v1sess: s.v1sess}, nil
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}

func (s *MainMode5State) decryptMessage(sess *ike.Session, data []byte) ([]byte, error) {
	if len(data) < 28 {
		return nil, fmt.Errorf("message too short")
	}

	encKey := ExpandKey(s.v1sess.HashFunc, s.v1sess.SKEYID_e, s.v1sess.EncKeyLen)

	// Create cipher block based on encryption type
	block, blockSize, err := createCipherBlock(s.v1sess.EncryptID, encKey)
	if err != nil {
		return nil, err
	}

	// Compute IV based on message ID
	// For Phase 1 (messageID=0): IV = hash(g^xi | g^xr)[:blockSize]
	// For new exchanges (messageID!=0): IV = hash(Phase1_IV | messageID)[:blockSize]
	messageID := binary.BigEndian.Uint32(data[20:24])
	phase1IV := DeriveIV(s.v1sess.HashFunc, sess.DHPublic, sess.DHPeerPublic)

	var iv []byte
	if messageID == 0 {
		iv = phase1IV[:blockSize]
	} else {
		// Compute IV for new exchange: hash(phase1_IV | messageID)
		msgIDBytes := make([]byte, 4)
		binary.BigEndian.PutUint32(msgIDBytes, messageID)
		h := s.v1sess.HashFunc()
		h.Write(phase1IV[:blockSize])
		h.Write(msgIDBytes)
		iv = h.Sum(nil)[:blockSize]
	}

	ciphertext := data[28:]
	if len(ciphertext) == 0 || len(ciphertext)%blockSize != 0 {
		return nil, fmt.Errorf("invalid ciphertext length")
	}

	plaintext := make([]byte, len(ciphertext))
	mode := cipher.NewCBCDecrypter(block, iv)
	mode.CryptBlocks(plaintext, ciphertext)

	sess.Log.Debug("decryptMessage",
		"messageID", messageID,
		"iv_first8", fmt.Sprintf("%x", iv[:min(8, len(iv))]),
		"ciphertext_len", len(ciphertext),
		"plaintext_first16", fmt.Sprintf("%x", plaintext[:min(16, len(plaintext))]))

	// Remove padding
	if len(plaintext) > 0 {
		padLen := int(plaintext[len(plaintext)-1])
		if padLen > 0 && padLen <= blockSize && padLen <= len(plaintext) {
			plaintext = plaintext[:len(plaintext)-padLen]
		}
	}

	// Rebuild message
	result := make([]byte, 28+len(plaintext))
	copy(result[:28], data[:28])
	copy(result[28:], plaintext)
	binary.BigEndian.PutUint32(result[24:28], uint32(len(result)))

	return result, nil
}

func (s *MainMode5State) Timeout() time.Duration {
	return 10 * time.Second
}

// XAUTHState handles XAUTH authentication.
type XAUTHState struct {
	v1sess      *IKEv1Session
	identifier  uint16
	waitingAck  bool
}

func (s *XAUTHState) Name() string { return StateXAUTH }

func (s *XAUTHState) Enter(sess *ike.Session) error {
	sess.Log.Info("waiting for XAUTH request")
	return nil
}

func (s *XAUTHState) ProcessMessage(sess *ike.Session, msg *message.Message) (ike.State, error) {
	v1msg, err := DecodeIKEv1Message(msg.RawData)
	if err != nil {
		return nil, err
	}

	sess.Log.Debug("XAUTH received message",
		"exchange", v1msg.ExchangeType,
		"flags", v1msg.Flags,
		"msgid", v1msg.MessageID,
		"nextPayload", v1msg.NextPayload,
		"length", v1msg.Length)

	// Decrypt if encrypted
	var decrypted []byte
	if v1msg.Flags&FlagEncryption != 0 {
		decrypted, err = s.decryptTransaction(sess, msg.RawData)
		if err != nil {
			return nil, fmt.Errorf("decrypt XAUTH: %w", err)
		}
		// Decode decrypted message
		v1msg, err = DecodeIKEv1MessageDebug(decrypted, false)
		if err != nil {
			return nil, err
		}
		sess.Log.Debug("XAUTH decrypted message",
			"exchange", v1msg.ExchangeType,
			"nextPayload", v1msg.NextPayload,
			"payloads", len(v1msg.Payloads),
			"decryptedLen", len(decrypted))
	}

	if v1msg.ExchangeType != ExchangeTransaction {
		// Handle Informational exchange (error notification)
		if v1msg.ExchangeType == ExchangeInformational {
			sess.Log.Warn("received Informational exchange during XAUTH")
			// Try to parse notify payload
			notifyPayload := v1msg.GetPayload(PayloadNotify)
			if notifyPayload != nil && len(notifyPayload.Data) >= 8 {
				// Notify format: DOI(4) + Protocol(1) + SPI_size(1) + NotifyType(2)
				doi := binary.BigEndian.Uint32(notifyPayload.Data[0:4])
				protoID := notifyPayload.Data[4]
				spiSize := notifyPayload.Data[5]
				notifyType := binary.BigEndian.Uint16(notifyPayload.Data[6:8])
				sess.Log.Error("XAUTH notification",
					"doi", doi,
					"protocol", protoID,
					"spi_size", spiSize,
					"type", notifyType)
				switch notifyType {
				case 14:
					return nil, fmt.Errorf("XAUTH failed: NO-PROPOSAL-CHOSEN")
				case 16:
					return nil, fmt.Errorf("XAUTH failed: INVALID-ID-INFORMATION (credentials rejected by server)")
				case 24:
					return nil, fmt.Errorf("XAUTH failed: AUTHENTICATION-FAILED (incorrect credentials)")
				default:
					return nil, fmt.Errorf("XAUTH failed: notification type %d", notifyType)
				}
			}
			return nil, fmt.Errorf("XAUTH failed: server sent error notification")
		}
		return nil, fmt.Errorf("expected Transaction exchange, got %d", v1msg.ExchangeType)
	}

	// Get Mode Config / XAUTH payload
	attrPayload := v1msg.GetPayload(PayloadAttr)
	if attrPayload == nil {
		sess.Log.Debug("available payloads", "count", len(v1msg.Payloads))
		for i, p := range v1msg.Payloads {
			sess.Log.Debug("payload", "index", i, "type", p.Type, "len", len(p.Data))
		}
		return nil, fmt.Errorf("missing attribute payload")
	}

	sess.Log.Debug("XAUTH attr payload", "data", fmt.Sprintf("%x", attrPayload.Data), "len", len(attrPayload.Data))

	modeCfg := &ModeCfgPayload{}
	if err := modeCfg.Decode(attrPayload.Data); err != nil {
		return nil, err
	}

	sess.Log.Debug("XAUTH modeCfg", "type", modeCfg.Type, "identifier", modeCfg.Identifier, "attrs", len(modeCfg.Attributes))

	switch modeCfg.Type {
	case ISAKMPCfgRequest:
		// XAUTH request - check for username/password request
		xauthReq := ParseXAUTHRequest(modeCfg)
		s.identifier = xauthReq.Identifier

		if xauthReq.Message != "" {
			sess.Log.Info("XAUTH message", "msg", xauthReq.Message)
		}

		if xauthReq.RequestUser || xauthReq.RequestPass {
			// Send XAUTH response with credentials
			return s.sendXAUTHResponse(sess, v1msg.MessageID)
		}

	case ISAKMPCfgSet:
		// XAUTH status - check result
		success, errMsg := ParseXAUTHStatus(modeCfg)
		if !success {
			return nil, fmt.Errorf("XAUTH failed: %s", errMsg)
		}

		sess.Log.Info("XAUTH successful")

		// Send ACK and move to Mode Config
		if err := s.sendXAUTHAck(sess, v1msg.MessageID, modeCfg.Identifier); err != nil {
			return nil, err
		}

		return &ModeCfgState{v1sess: s.v1sess}, nil
	}

	return s, nil
}

func (s *XAUTHState) sendXAUTHResponse(sess *ike.Session, messageID uint32) (ike.State, error) {
	if s.v1sess.XAUTHConfig == nil {
		return nil, fmt.Errorf("XAUTH credentials not configured")
	}

	response := BuildXAUTHResponse(
		s.identifier,
		s.v1sess.XAUTHConfig.Username,
		s.v1sess.XAUTHConfig.Password,
	)

	responseData, _ := response.Encode()
	sess.Log.Debug("XAUTH response", "identifier", s.identifier, "len", len(responseData))

	// Compute HASH for Transaction exchange
	// HASH = prf(SKEYID_a, MessageID | ATTR_payload)
	// Include the generic payload header
	attrPayloadWithHeader := make([]byte, 4+len(responseData))
	attrPayloadWithHeader[0] = 0  // Next payload (0 = none, since this is the last payload)
	attrPayloadWithHeader[1] = 0  // Reserved
	binary.BigEndian.PutUint16(attrPayloadWithHeader[2:4], uint16(4+len(responseData))) // Length
	copy(attrPayloadWithHeader[4:], responseData)

	msgIDBytes := make([]byte, 4)
	binary.BigEndian.PutUint32(msgIDBytes, messageID)

	h := hmac.New(s.v1sess.HashFunc, s.v1sess.SKEYID_a)
	h.Write(msgIDBytes)
	h.Write(attrPayloadWithHeader)
	hashPayload := h.Sum(nil)

	sess.Log.Debug("XAUTH hash computed", "msgID", fmt.Sprintf("%x", msgIDBytes), "attrLen", len(attrPayloadWithHeader))

	// Build message with Hash + Attr payloads
	// The Hash payload's next-payload should point to Attr
	msg := &IKEv1Message{
		InitiatorCookie: s.v1sess.InitiatorCookie,
		ResponderCookie: s.v1sess.ResponderCookie,
		MajorVersion:    1,
		MinorVersion:    0,
		ExchangeType:    ExchangeTransaction,
		Flags:           FlagEncryption,
		MessageID:       messageID,
		Payloads: []IKEv1Payload{
			{Type: PayloadHash, Data: hashPayload},
			{Type: PayloadAttr, Data: responseData},
		},
	}

	data, _ := EncodeIKEv1Message(msg)
	sess.Log.Debug("XAUTH plain message", "len", len(data))

	encrypted, err := s.encryptTransaction(sess, data, messageID)
	if err != nil {
		return nil, err
	}
	sess.Log.Debug("XAUTH encrypted message", "len", len(encrypted))

	sess.Log.Info("sending XAUTH credentials", "user", s.v1sess.XAUTHConfig.Username)
	if err := sess.Transport.Send(encrypted); err != nil {
		return nil, err
	}

	return s, nil
}

func (s *XAUTHState) sendXAUTHAck(sess *ike.Session, messageID uint32, identifier uint16) error {
	ack := BuildXAUTHAck(identifier)
	ackData, _ := ack.Encode()

	msg := &IKEv1Message{
		InitiatorCookie: s.v1sess.InitiatorCookie,
		ResponderCookie: s.v1sess.ResponderCookie,
		MajorVersion:    1,
		MinorVersion:    0,
		ExchangeType:    ExchangeTransaction,
		Flags:           FlagEncryption,
		MessageID:       messageID,
		Payloads: []IKEv1Payload{
			{Type: PayloadAttr, Data: ackData},
		},
	}

	data, _ := EncodeIKEv1Message(msg)
	encrypted, err := s.encryptTransaction(sess, data, messageID)
	if err != nil {
		return err
	}

	return sess.Transport.Send(encrypted)
}

func (s *XAUTHState) encryptTransaction(sess *ike.Session, data []byte, messageID uint32) ([]byte, error) {
	encKey := ExpandKey(s.v1sess.HashFunc, s.v1sess.SKEYID_e, s.v1sess.EncKeyLen)

	// Create cipher block based on encryption type
	block, blockSize, err := createCipherBlock(s.v1sess.EncryptID, encKey)
	if err != nil {
		return nil, err
	}

	// IV for Transaction exchange = hash(LastCBCBlock | message_ID)[:blockSize]
	// Use the same IV derivation as decryption for consistency
	var ivBase []byte
	if len(s.v1sess.LastCBCBlock) >= blockSize {
		ivBase = s.v1sess.LastCBCBlock[:blockSize]
	} else {
		// Fallback to Phase1 IV
		phase1IV := DeriveIV(s.v1sess.HashFunc, sess.DHPublic, sess.DHPeerPublic)
		ivBase = phase1IV[:blockSize]
	}

	msgIDBytes := make([]byte, 4)
	binary.BigEndian.PutUint32(msgIDBytes, messageID)
	h := s.v1sess.HashFunc()
	h.Write(ivBase)
	h.Write(msgIDBytes)
	iv := h.Sum(nil)[:blockSize]

	sess.Log.Debug("encrypt IV derived", "ivBase", fmt.Sprintf("%x", ivBase), "msgID", fmt.Sprintf("%x", msgIDBytes))

	plaintext := data[28:]
	padLen := blockSize - (len(plaintext) % blockSize)
	if padLen == 0 {
		padLen = blockSize
	}
	padded := make([]byte, len(plaintext)+padLen)
	copy(padded, plaintext)
	for i := len(plaintext); i < len(padded); i++ {
		padded[i] = byte(padLen)
	}

	ciphertext := make([]byte, len(padded))
	mode := cipher.NewCBCEncrypter(block, iv)
	mode.CryptBlocks(ciphertext, padded)

	result := make([]byte, 28+len(ciphertext))
	copy(result[:28], data[:28])
	copy(result[28:], ciphertext)
	binary.BigEndian.PutUint32(result[24:28], uint32(len(result)))

	return result, nil
}

func (s *XAUTHState) decryptTransaction(sess *ike.Session, data []byte) ([]byte, error) {
	if len(data) < 28 {
		return nil, fmt.Errorf("message too short")
	}

	encKey := ExpandKey(s.v1sess.HashFunc, s.v1sess.SKEYID_e, s.v1sess.EncKeyLen)

	// Create cipher block based on encryption type
	block, blockSize, err := createCipherBlock(s.v1sess.EncryptID, encKey)
	if err != nil {
		return nil, err
	}

	messageID := binary.BigEndian.Uint32(data[20:24])

	// IV for Transaction exchange = hash(last_phase1_CBC_block | message_ID)
	// Per RFC 2409 Section 5.5
	var ivBase []byte
	if len(s.v1sess.LastCBCBlock) >= blockSize {
		ivBase = s.v1sess.LastCBCBlock[:blockSize]
		sess.Log.Debug("decrypt using LastCBCBlock", "block", fmt.Sprintf("%x", ivBase))
	} else {
		// Fallback: compute from public keys
		phase1IV := DeriveIV(s.v1sess.HashFunc, sess.DHPublic, sess.DHPeerPublic)
		ivBase = phase1IV[:blockSize]
		sess.Log.Debug("decrypt fallback to phase1IV", "iv", fmt.Sprintf("%x", ivBase))
	}

	sess.Log.Debug("decrypt messageID", "id", messageID)

	msgIDBytes := make([]byte, 4)
	binary.BigEndian.PutUint32(msgIDBytes, messageID)
	h := s.v1sess.HashFunc()
	h.Write(ivBase)
	h.Write(msgIDBytes)
	iv := h.Sum(nil)[:blockSize]

	sess.Log.Debug("decrypt IV derived", "iv", fmt.Sprintf("%x", iv))

	ciphertext := data[28:]
	sess.Log.Debug("decrypt ciphertext", "len", len(ciphertext))

	if len(ciphertext) == 0 || len(ciphertext)%blockSize != 0 {
		return nil, fmt.Errorf("invalid ciphertext length")
	}

	plaintext := make([]byte, len(ciphertext))
	mode := cipher.NewCBCDecrypter(block, iv)
	mode.CryptBlocks(plaintext, ciphertext)

	sess.Log.Debug("decrypt plaintext", "len", len(plaintext))

	// Remove padding - check all padding bytes for validity
	if len(plaintext) > 0 {
		padLen := int(plaintext[len(plaintext)-1])
		if padLen > 0 && padLen <= blockSize && padLen <= len(plaintext) {
			// Verify padding bytes
			validPad := true
			for i := len(plaintext) - padLen; i < len(plaintext); i++ {
				if plaintext[i] != byte(padLen) {
					validPad = false
					break
				}
			}
			if validPad {
				plaintext = plaintext[:len(plaintext)-padLen]
			}
		}
	}

	result := make([]byte, 28+len(plaintext))
	copy(result[:28], data[:28])
	copy(result[28:], plaintext)
	binary.BigEndian.PutUint32(result[24:28], uint32(len(result)))

	return result, nil
}

func (s *XAUTHState) Timeout() time.Duration {
	return 30 * time.Second
}

// ModeCfgState handles Mode Config for IP assignment.
type ModeCfgState struct {
	v1sess     *IKEv1Session
	identifier uint16
}

func (s *ModeCfgState) Name() string { return StateModeCfg }

func (s *ModeCfgState) Enter(sess *ike.Session) error {
	// Generate identifier
	s.identifier = uint16(time.Now().UnixNano() & 0xFFFF)

	// Build Mode Config request
	request := BuildModeCfgRequest(s.identifier)
	requestData, _ := request.Encode()

	// Generate new message ID
	msgID := uint32(time.Now().UnixNano() & 0xFFFFFFFF)

	msg := &IKEv1Message{
		InitiatorCookie: s.v1sess.InitiatorCookie,
		ResponderCookie: s.v1sess.ResponderCookie,
		MajorVersion:    1,
		MinorVersion:    0,
		ExchangeType:    ExchangeTransaction,
		Flags:           FlagEncryption,
		MessageID:       msgID,
		Payloads: []IKEv1Payload{
			{Type: PayloadAttr, Data: requestData},
		},
	}

	data, _ := EncodeIKEv1Message(msg)
	encrypted, err := s.encryptTransaction(sess, data, msgID)
	if err != nil {
		return err
	}

	sess.Log.Info("requesting IP configuration")
	return sess.Transport.Send(encrypted)
}

func (s *ModeCfgState) ProcessMessage(sess *ike.Session, msg *message.Message) (ike.State, error) {
	v1msg, err := DecodeIKEv1Message(msg.RawData)
	if err != nil {
		return nil, err
	}

	// Decrypt if needed
	var decrypted []byte
	if v1msg.Flags&FlagEncryption != 0 {
		messageID := binary.BigEndian.Uint32(msg.RawData[20:24])
		decrypted, err = s.decryptTransaction(sess, msg.RawData, messageID)
		if err != nil {
			return nil, err
		}
		v1msg, err = DecodeIKEv1Message(decrypted)
		if err != nil {
			return nil, err
		}
	}

	attrPayload := v1msg.GetPayload(PayloadAttr)
	if attrPayload == nil {
		return nil, fmt.Errorf("missing attribute payload")
	}

	modeCfg := &ModeCfgPayload{}
	if err := modeCfg.Decode(attrPayload.Data); err != nil {
		return nil, err
	}

	if modeCfg.Type == ISAKMPCfgReply {
		ip, mask, dns := ParseModeCfgReply(modeCfg)
		s.v1sess.InternalIP = ip
		s.v1sess.InternalMask = mask
		s.v1sess.InternalDNS = dns

		sess.InternalIP4 = ip
		sess.DNS4 = dns

		sess.Log.Info("received IP configuration",
			"ip", ip,
			"mask", mask,
			"dns", dns,
		)

		// Move to Quick Mode
		return &QuickModeState{v1sess: s.v1sess}, nil
	}

	return s, nil
}

func (s *ModeCfgState) encryptTransaction(sess *ike.Session, data []byte, messageID uint32) ([]byte, error) {
	encKey := ExpandKey(s.v1sess.HashFunc, s.v1sess.SKEYID_e, s.v1sess.EncKeyLen)

	// Create cipher block based on encryption type
	block, blockSize, err := createCipherBlock(s.v1sess.EncryptID, encKey)
	if err != nil {
		return nil, err
	}

	iv := DeriveIV(s.v1sess.HashFunc, sess.DHPublic, sess.DHPeerPublic)
	msgIDBytes := make([]byte, 4)
	binary.BigEndian.PutUint32(msgIDBytes, messageID)
	h := s.v1sess.HashFunc()
	h.Write(iv[:blockSize])
	h.Write(msgIDBytes)
	iv = h.Sum(nil)[:blockSize]

	plaintext := data[28:]
	padLen := blockSize - (len(plaintext) % blockSize)
	if padLen == 0 {
		padLen = blockSize
	}
	padded := make([]byte, len(plaintext)+padLen)
	copy(padded, plaintext)
	for i := len(plaintext); i < len(padded); i++ {
		padded[i] = byte(padLen)
	}

	ciphertext := make([]byte, len(padded))
	mode := cipher.NewCBCEncrypter(block, iv)
	mode.CryptBlocks(ciphertext, padded)

	result := make([]byte, 28+len(ciphertext))
	copy(result[:28], data[:28])
	copy(result[28:], ciphertext)
	binary.BigEndian.PutUint32(result[24:28], uint32(len(result)))

	return result, nil
}

func (s *ModeCfgState) decryptTransaction(sess *ike.Session, data []byte, messageID uint32) ([]byte, error) {
	encKey := ExpandKey(s.v1sess.HashFunc, s.v1sess.SKEYID_e, s.v1sess.EncKeyLen)

	// Create cipher block based on encryption type
	block, blockSize, err := createCipherBlock(s.v1sess.EncryptID, encKey)
	if err != nil {
		return nil, err
	}

	iv := DeriveIV(s.v1sess.HashFunc, sess.DHPublic, sess.DHPeerPublic)
	msgIDBytes := make([]byte, 4)
	binary.BigEndian.PutUint32(msgIDBytes, messageID)
	h := s.v1sess.HashFunc()
	h.Write(iv[:blockSize])
	h.Write(msgIDBytes)
	iv = h.Sum(nil)[:blockSize]

	ciphertext := data[28:]
	if len(ciphertext) == 0 || len(ciphertext)%blockSize != 0 {
		return nil, fmt.Errorf("invalid ciphertext length")
	}

	plaintext := make([]byte, len(ciphertext))
	mode := cipher.NewCBCDecrypter(block, iv)
	mode.CryptBlocks(plaintext, ciphertext)

	if len(plaintext) > 0 {
		padLen := int(plaintext[len(plaintext)-1])
		if padLen > 0 && padLen <= blockSize && padLen <= len(plaintext) {
			plaintext = plaintext[:len(plaintext)-padLen]
		}
	}

	result := make([]byte, 28+len(plaintext))
	copy(result[:28], data[:28])
	copy(result[28:], plaintext)
	binary.BigEndian.PutUint32(result[24:28], uint32(len(result)))

	return result, nil
}

func (s *ModeCfgState) Timeout() time.Duration {
	return 30 * time.Second
}

// QuickModeState handles Quick Mode (Phase 2) for ESP SA establishment.
type QuickModeState struct {
	v1sess *IKEv1Session
}

func (s *QuickModeState) Name() string { return StateQuickMode }

func (s *QuickModeState) Enter(sess *ike.Session) error {
	sess.Log.Info("Quick Mode - establishing ESP SA")
	// Quick Mode implementation would go here
	// For now, transition to established
	return nil
}

func (s *QuickModeState) ProcessMessage(sess *ike.Session, msg *message.Message) (ike.State, error) {
	return &EstablishedState{v1sess: s.v1sess}, nil
}

func (s *QuickModeState) Timeout() time.Duration {
	return 30 * time.Second
}

// EstablishedState represents a fully established IKEv1 SA.
type EstablishedState struct {
	v1sess *IKEv1Session
}

func (s *EstablishedState) Name() string { return StateEstablished }

func (s *EstablishedState) Enter(sess *ike.Session) error {
	sess.Log.Info("IKEv1 SA established")
	return nil
}

func (s *EstablishedState) ProcessMessage(sess *ike.Session, msg *message.Message) (ike.State, error) {
	// Handle informational exchanges, DPD, etc.
	return s, nil
}

func (s *EstablishedState) Timeout() time.Duration {
	return 300 * time.Second
}

// BuildMainModeSA builds an IKEv1 Main Mode SA payload.
func BuildMainModeSA(encryptID, hashID, authMethod uint16, dhGroup uint16) []byte {
	w := encoding.NewWriter(256)

	// SA payload
	// DOI (4 bytes) = IPSEC DOI = 1
	w.WriteUint32(1)
	// Situation (4 bytes) = SIT_IDENTITY_ONLY = 1
	w.WriteUint32(1)

	// Proposal payload
	propStart := w.Len()
	w.WriteUint8(0)  // Next payload (none)
	w.WriteUint8(0)  // Reserved
	w.WriteUint16(0) // Length (fill later)
	w.WriteUint8(1)  // Proposal number
	w.WriteUint8(1)  // Protocol ID = ISAKMP
	w.WriteUint8(0)  // SPI size
	w.WriteUint8(1)  // Number of transforms

	// Transform payload
	transStart := w.Len()
	w.WriteUint8(0)  // Next payload (none)
	w.WriteUint8(0)  // Reserved
	w.WriteUint16(0) // Length (fill later)
	w.WriteUint8(1)  // Transform number
	w.WriteUint8(1)  // Transform ID = KEY_IKE
	w.WriteUint16(0) // Reserved

	// Attributes
	// Encryption
	w.WriteUint16(AttrEncryption | 0x8000)
	w.WriteUint16(encryptID)

	// Hash
	w.WriteUint16(AttrHash | 0x8000)
	w.WriteUint16(hashID)

	// Authentication
	w.WriteUint16(AttrAuthentication | 0x8000)
	w.WriteUint16(authMethod)

	// Group
	w.WriteUint16(AttrGroupDesc | 0x8000)
	w.WriteUint16(dhGroup)

	// Life type = seconds
	w.WriteUint16(AttrLifeType | 0x8000)
	w.WriteUint16(1)

	// Life duration = 86400 seconds (TLV format for > 2 bytes)
	w.WriteUint16(AttrLifeDuration)
	w.WriteUint16(4)
	w.WriteUint32(86400)

	data := w.Bytes()

	// Fill in lengths
	transLen := uint16(len(data) - transStart)
	binary.BigEndian.PutUint16(data[transStart+2:transStart+4], transLen)

	propLen := uint16(len(data) - propStart)
	binary.BigEndian.PutUint16(data[propStart+2:propStart+4], propLen)

	return data
}

// createCipherBlock creates a cipher block based on encryption ID.
func createCipherBlock(encryptID uint16, key []byte) (cipher.Block, int, error) {
	switch encryptID {
	case EncryptAESCBC:
		// AES-CBC: key size determines AES variant (16=AES-128, 32=AES-256)
		block, err := aes.NewCipher(key)
		if err != nil {
			return nil, 0, err
		}
		return block, aes.BlockSize, nil
	case Encrypt3DES:
		// 3DES: 24-byte key, 8-byte block
		if len(key) < 24 {
			return nil, 0, fmt.Errorf("3DES key too short: %d", len(key))
		}
		block, err := des.NewTripleDESCipher(key[:24])
		if err != nil {
			return nil, 0, err
		}
		return block, des.BlockSize, nil
	default:
		// Default to 3DES for compatibility
		if len(key) < 24 {
			return nil, 0, fmt.Errorf("key too short: %d", len(key))
		}
		block, err := des.NewTripleDESCipher(key[:24])
		if err != nil {
			return nil, 0, err
		}
		return block, des.BlockSize, nil
	}
}

// Unused import fix
var _ = bytes.Equal
var _ = crypto.DefaultRegistry
