package eap

import (
	"bytes"
	"crypto/des"
	"crypto/rand"
	"crypto/sha1"
	"encoding/binary"
	"fmt"

	"golang.org/x/crypto/md4"
)

// MSCHAPv2 implements EAP-MSCHAPv2 authentication.
type MSCHAPv2 struct {
	Username string
	Password string

	// State
	authChallenge   []byte
	peerChallenge   []byte
	ntResponse      []byte
	authenticator   []byte
	state           mschapv2State
	msk             []byte
	serverChallenge []byte
}

type mschapv2State int

const (
	mschapv2StateInit mschapv2State = iota
	mschapv2StateChallenge
	mschapv2StateResponse
	mschapv2StateSuccess
	mschapv2StateFailure
)

// NewMSCHAPv2 creates a new MSCHAPv2 authenticator.
func NewMSCHAPv2(username, password string) *MSCHAPv2 {
	return &MSCHAPv2{
		Username: username,
		Password: password,
		state:    mschapv2StateInit,
	}
}

// Type returns the EAP type (26 for MSCHAPv2).
func (m *MSCHAPv2) Type() uint8 {
	return TypeMSCHAPv2
}

// ProcessRequest processes an MSCHAPv2 request.
func (m *MSCHAPv2) ProcessRequest(identifier uint8, data []byte) (*Packet, error) {
	if len(data) < 1 {
		return nil, fmt.Errorf("MSCHAPv2 data too short")
	}

	opCode := data[0]

	switch opCode {
	case MSCHAPv2OpChallenge:
		return m.handleChallenge(identifier, data)
	case MSCHAPv2OpSuccess:
		return m.handleSuccess(identifier, data)
	case MSCHAPv2OpFailure:
		return m.handleFailure(identifier, data)
	default:
		return nil, fmt.Errorf("unknown MSCHAPv2 opcode: %d", opCode)
	}
}

func (m *MSCHAPv2) handleChallenge(identifier uint8, data []byte) (*Packet, error) {
	// MSCHAPv2 Challenge format:
	// OpCode(1) + MSCHAPv2-ID(1) + MS-Length(2) + ValueSize(1) + Challenge(16) + Name(variable)
	if len(data) < 21 {
		return nil, fmt.Errorf("MSCHAPv2 challenge too short: %d", len(data))
	}

	mschapID := data[1]
	valueSize := data[4]

	if valueSize != 16 {
		return nil, fmt.Errorf("unexpected challenge size: %d", valueSize)
	}

	m.authChallenge = make([]byte, 16)
	copy(m.authChallenge, data[5:21])

	// Generate peer challenge (16 random bytes)
	m.peerChallenge = generateRandomBytes(16)

	// Calculate NT Response
	m.ntResponse = m.generateNTResponse()

	// Build response
	// Format: OpCode(1) + MSCHAPv2-ID(1) + MS-Length(2) + ValueSize(1) + Response(49) + Name
	usernameBytes := []byte(m.Username)
	responseLen := 5 + 49 + len(usernameBytes)

	responseData := make([]byte, responseLen)
	responseData[0] = MSCHAPv2OpResponse
	responseData[1] = mschapID
	binary.BigEndian.PutUint16(responseData[2:4], uint16(responseLen))
	responseData[4] = 49 // Value size

	// Response value (49 bytes):
	// PeerChallenge(16) + Reserved(8) + NTResponse(24) + Flags(1)
	copy(responseData[5:21], m.peerChallenge)
	// Reserved 8 bytes are zeros
	copy(responseData[29:53], m.ntResponse)
	// Flags byte is zero

	// Append username
	copy(responseData[54:], usernameBytes)

	// Store server challenge for MSK derivation
	m.serverChallenge = m.authChallenge

	m.state = mschapv2StateResponse

	return &Packet{
		Code:       CodeResponse,
		Identifier: identifier,
		Type:       TypeMSCHAPv2,
		Data:       responseData,
	}, nil
}

func (m *MSCHAPv2) handleSuccess(identifier uint8, data []byte) (*Packet, error) {
	// MSCHAPv2 Success format:
	// OpCode(1) + MSCHAPv2-ID(1) + MS-Length(2) + Message(variable)
	// Message starts with "S=" followed by 40-char hex authenticator

	if len(data) < 46 {
		return nil, fmt.Errorf("MSCHAPv2 success too short")
	}

	// Verify authenticator
	if data[4] != 'S' || data[5] != '=' {
		return nil, fmt.Errorf("invalid MSCHAPv2 success format")
	}

	// Parse hex authenticator
	serverAuth := make([]byte, 20)
	for i := 0; i < 20; i++ {
		_, err := fmt.Sscanf(string(data[6+i*2:8+i*2]), "%02X", &serverAuth[i])
		if err != nil {
			return nil, fmt.Errorf("parse server authenticator: %w", err)
		}
	}

	// Verify server authenticator
	expectedAuth := m.generateAuthenticatorResponse()
	if !bytes.Equal(serverAuth, expectedAuth) {
		m.state = mschapv2StateFailure
		return nil, fmt.Errorf("server authenticator mismatch")
	}

	// Generate MSK
	m.msk = m.generateMSK()
	m.state = mschapv2StateSuccess

	// Send success response (empty)
	return &Packet{
		Code:       CodeResponse,
		Identifier: identifier,
		Type:       TypeMSCHAPv2,
		Data:       []byte{MSCHAPv2OpSuccess},
	}, nil
}

func (m *MSCHAPv2) handleFailure(identifier uint8, data []byte) (*Packet, error) {
	m.state = mschapv2StateFailure
	return nil, fmt.Errorf("MSCHAPv2 authentication failed: %s", string(data[4:]))
}

// IsComplete returns true if authentication is complete.
func (m *MSCHAPv2) IsComplete() bool {
	return m.state == mschapv2StateSuccess || m.state == mschapv2StateFailure
}

// IsSuccess returns true if authentication succeeded.
func (m *MSCHAPv2) IsSuccess() bool {
	return m.state == mschapv2StateSuccess
}

// GetMSK returns the Master Session Key.
func (m *MSCHAPv2) GetMSK() []byte {
	return m.msk
}

// generateNTResponse generates the 24-byte NT Response.
func (m *MSCHAPv2) generateNTResponse() []byte {
	// ChallengeHash = SHA1(PeerChallenge + AuthChallenge + UserName)[0:8]
	challengeHash := m.challengeHash()

	// NtPasswordHash = MD4(Unicode(Password))
	passwordHash := m.ntPasswordHash()

	// NtResponse = DES(ChallengeHash, PasswordHash[0:7]) +
	//              DES(ChallengeHash, PasswordHash[7:14]) +
	//              DES(ChallengeHash, PasswordHash[14:21])
	response := make([]byte, 24)
	copy(response[0:8], desEncrypt(m.expandKey(passwordHash[0:7]), challengeHash))
	copy(response[8:16], desEncrypt(m.expandKey(passwordHash[7:14]), challengeHash))

	// Third key is padded
	key3 := make([]byte, 7)
	copy(key3, passwordHash[14:16])
	copy(response[16:24], desEncrypt(m.expandKey(key3), challengeHash))

	return response
}

// challengeHash computes SHA1(PeerChallenge + AuthChallenge + UserName)[0:8].
func (m *MSCHAPv2) challengeHash() []byte {
	h := sha1.New()
	h.Write(m.peerChallenge)
	h.Write(m.authChallenge)
	h.Write([]byte(m.Username))
	return h.Sum(nil)[:8]
}

// ntPasswordHash computes MD4(Unicode(Password)).
func (m *MSCHAPv2) ntPasswordHash() []byte {
	// Convert password to UTF-16LE
	utf16 := make([]byte, len(m.Password)*2)
	for i, c := range []byte(m.Password) {
		utf16[i*2] = c
		utf16[i*2+1] = 0
	}

	h := md4.New()
	h.Write(utf16)
	return h.Sum(nil)
}

// ntPasswordHashHash computes MD4(NtPasswordHash).
func (m *MSCHAPv2) ntPasswordHashHash() []byte {
	h := md4.New()
	h.Write(m.ntPasswordHash())
	return h.Sum(nil)
}

// generateAuthenticatorResponse generates the expected server authenticator.
func (m *MSCHAPv2) generateAuthenticatorResponse() []byte {
	magic1 := []byte{
		0x4D, 0x61, 0x67, 0x69, 0x63, 0x20, 0x73, 0x65, 0x72, 0x76,
		0x65, 0x72, 0x20, 0x74, 0x6F, 0x20, 0x63, 0x6C, 0x69, 0x65,
		0x6E, 0x74, 0x20, 0x73, 0x69, 0x67, 0x6E, 0x69, 0x6E, 0x67,
		0x20, 0x63, 0x6F, 0x6E, 0x73, 0x74, 0x61, 0x6E, 0x74,
	}
	magic2 := []byte{
		0x50, 0x61, 0x64, 0x20, 0x74, 0x6F, 0x20, 0x6D, 0x61, 0x6B,
		0x65, 0x20, 0x69, 0x74, 0x20, 0x64, 0x6F, 0x20, 0x6D, 0x6F,
		0x72, 0x65, 0x20, 0x74, 0x68, 0x61, 0x6E, 0x20, 0x6F, 0x6E,
		0x65, 0x20, 0x69, 0x74, 0x65, 0x72, 0x61, 0x74, 0x69, 0x6F,
		0x6E,
	}

	passwordHashHash := m.ntPasswordHashHash()

	h := sha1.New()
	h.Write(passwordHashHash)
	h.Write(m.ntResponse)
	h.Write(magic1)
	digest := h.Sum(nil)

	challengeHash := m.challengeHash()

	h = sha1.New()
	h.Write(digest)
	h.Write(challengeHash)
	h.Write(magic2)

	return h.Sum(nil)
}

// generateMSK generates the 64-byte Master Session Key.
func (m *MSCHAPv2) generateMSK() []byte {
	magic1 := []byte("This is the MPPE Master Key")
	magic2 := []byte("On the client side, this is the send key; on the server side, it is the receive key.")
	magic3 := []byte("On the client side, this is the receive key; on the server side, it is the send key.")

	passwordHashHash := m.ntPasswordHashHash()

	// MasterKey = SHA1(PasswordHashHash + NTResponse + Magic1)[0:16]
	h := sha1.New()
	h.Write(passwordHashHash)
	h.Write(m.ntResponse)
	h.Write(magic1)
	masterKey := h.Sum(nil)[:16]

	// SendKey = SHA1(MasterKey + pad1 + Magic2 + pad2)[0:16]
	pad1 := bytes.Repeat([]byte{0x00}, 40)
	pad2 := bytes.Repeat([]byte{0xF2}, 40)

	h = sha1.New()
	h.Write(masterKey)
	h.Write(pad1)
	h.Write(magic2)
	h.Write(pad2)
	sendKey := h.Sum(nil)[:16]

	// RecvKey = SHA1(MasterKey + pad1 + Magic3 + pad2)[0:16]
	h = sha1.New()
	h.Write(masterKey)
	h.Write(pad1)
	h.Write(magic3)
	h.Write(pad2)
	recvKey := h.Sum(nil)[:16]

	// MSK = SendKey + RecvKey + 32 zero bytes (per EAP-MSCHAPv2)
	msk := make([]byte, 64)
	copy(msk[0:16], sendKey)
	copy(msk[16:32], recvKey)

	return msk
}

// expandKey expands a 7-byte key to an 8-byte DES key with parity bits.
func (m *MSCHAPv2) expandKey(key7 []byte) []byte {
	key8 := make([]byte, 8)
	key8[0] = key7[0]
	key8[1] = (key7[0] << 7) | (key7[1] >> 1)
	key8[2] = (key7[1] << 6) | (key7[2] >> 2)
	key8[3] = (key7[2] << 5) | (key7[3] >> 3)
	key8[4] = (key7[3] << 4) | (key7[4] >> 4)
	key8[5] = (key7[4] << 3) | (key7[5] >> 5)
	key8[6] = (key7[5] << 2) | (key7[6] >> 6)
	key8[7] = key7[6] << 1

	// Set parity bits
	for i := range key8 {
		key8[i] = setOddParity(key8[i])
	}

	return key8
}

// setOddParity sets the low bit to make the byte have odd parity.
func setOddParity(b byte) byte {
	parity := b ^ (b >> 4)
	parity = parity ^ (parity >> 2)
	parity = parity ^ (parity >> 1)
	if parity&1 == 0 {
		return b ^ 1
	}
	return b &^ 1
}

// desEncrypt encrypts 8 bytes of data using DES.
func desEncrypt(key, data []byte) []byte {
	block, err := des.NewCipher(key)
	if err != nil {
		return make([]byte, 8)
	}

	out := make([]byte, 8)
	block.Encrypt(out, data)
	return out
}

// generateRandomBytes generates cryptographically secure random bytes.
func generateRandomBytes(n int) []byte {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return b
}
