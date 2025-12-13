// Package ike provides IKE protocol implementation.
package ike

import (
	"context"
	"crypto/rand"
	"fmt"
	"net"
	"sync"
	"time"

	"github.com/sagerenn/goipsec/internal/encoding"
	"github.com/sagerenn/goipsec/internal/logger"
	"github.com/sagerenn/goipsec/pkg/crypto"
	"github.com/sagerenn/goipsec/pkg/ike/message"
)

// Session represents an IKE session.
type Session struct {
	mu sync.RWMutex

	// Identity
	LocalSPI  [8]byte
	RemoteSPI [8]byte
	Initiator bool

	// Addresses
	LocalAddr  net.Addr
	RemoteAddr net.Addr

	// State
	State     State
	MessageID uint32

	// Negotiated parameters
	Version      int // 1 or 2
	SelectedProp *SelectedProposal
	DHGroup      crypto.DHGroup
	PRF          crypto.PRF
	Encrypter    crypto.Encrypter
	AEAD         crypto.AEAD
	Integrifier  crypto.Integrifier

	// Key material
	DHPrivate    []byte
	DHPublic     []byte
	DHPeerPublic []byte // Peer's public key (g^xr for initiator)
	DHShared     []byte
	Ni, Nr       []byte // Nonces
	SKEYSEED   []byte
	SK_d       []byte // Derivation key for child SAs
	SK_ai      []byte // Initiator auth key
	SK_ar      []byte // Responder auth key
	SK_ei      []byte // Initiator encryption key
	SK_er      []byte // Responder encryption key
	SK_pi      []byte // Initiator PRF key
	SK_pr      []byte // Responder PRF key

	// Raw message bytes for AUTH calculation (RFC 7296 Section 2.15)
	SAInitBytes []byte // Raw bytes of IKE_SA_INIT request (for initiator) or response (for responder)

	// Identity
	LocalID  *message.IDPayload
	RemoteID *message.IDPayload

	// Configuration from CP
	InternalIP4 net.IP
	InternalIP6 net.IP
	DNS4        []net.IP
	DNS6        []net.IP

	// Child SAs
	ChildSAs map[uint32]*ChildSA

	// Timers
	IKELifetime       time.Duration
	ServerIKELifetime time.Duration // Lifetime from server AUTH_LIFETIME notify
	ESPLifetime       time.Duration // ESP SA lifetime (from server or config)
	CreatedAt         time.Time
	RekeyAt           time.Time

	// Events
	EventCh chan Event
	DoneCh  chan struct{}

	// Transport
	Transport Transport

	// NAT Traversal
	NATDetected bool // True if NAT was detected during IKE_SA_INIT
	UseNATT     bool // True if using NAT-T (port 4500)

	// MOBIKE support (RFC 4555)
	MOBIKESupported bool // True if peer supports MOBIKE

	// Authentication
	AuthMethod   string // "psk", "certificate", "eap"
	SharedSecret []byte // PSK for authentication

	// EAP Authentication
	EAPUsername string // EAP username
	EAPPassword string // EAP password
	EAPMSK      []byte // Master Session Key from EAP

	// Child SA pending SPI - the SPI we send in our SA proposal
	// This must be used as InboundSPI when creating the child SA
	PendingChildSPI [4]byte

	// Logger
	Log logger.Logger
}

// ChildSA represents an ESP child SA.
type ChildSA struct {
	InboundSPI  [4]byte
	OutboundSPI [4]byte
	// Outbound crypto (for encrypting packets we send)
	EncrypterOut   crypto.Encrypter
	AEADOut        crypto.AEAD
	IntegrifierOut crypto.Integrifier
	// Inbound crypto (for decrypting packets we receive)
	EncrypterIn   crypto.Encrypter
	AEADIn        crypto.AEAD
	IntegrifierIn crypto.Integrifier
	// Legacy fields - keep for backward compatibility
	Encrypter   crypto.Encrypter
	AEAD        crypto.AEAD
	Integrifier crypto.Integrifier
	EncKeyIn    []byte
	EncKeyOut   []byte
	IntKeyIn    []byte
	IntKeyOut   []byte
	TSi         []*message.TrafficSelector
	TSr         []*message.TrafficSelector
	Lifetime    time.Duration
	CreatedAt   time.Time
}

// SelectedProposal contains the negotiated cryptographic parameters.
type SelectedProposal struct {
	ProposalNum      uint8
	ProtocolID       uint8
	SPI              []byte // SPI from responder (our outbound SPI)
	EncryptionID     uint16
	EncryptionKeyLen int
	PRFID            uint16
	IntegrityID      uint16
	DHGroupID        uint16
	ESN              bool
}

// State represents an IKE state machine state.
type State interface {
	Name() string
	Enter(s *Session) error
	ProcessMessage(s *Session, msg *message.Message) (State, error)
	Timeout() time.Duration
}

// Event represents an IKE session event.
type Event struct {
	Type    EventType
	Message *message.Message
	Error   error
	Data    interface{}
}

// EventType represents the type of IKE event.
type EventType int

const (
	EventMessageReceived EventType = iota
	EventTimeout
	EventRekey
	EventDPD
	EventDelete
	EventError
)

// Transport provides network communication for IKE.
type Transport interface {
	Send(data []byte) error
	Recv(ctx context.Context) ([]byte, net.Addr, error)
	LocalAddr() net.Addr
	RemoteAddr() net.Addr
	Close() error
	SetRemoteAddr(addr net.Addr)
}

// NewSession creates a new IKE session.
func NewSession(initiator bool, transport Transport, log logger.Logger) (*Session, error) {
	s := &Session{
		Initiator:   initiator,
		Transport:   transport,
		Version:     2, // Default to IKEv2
		ChildSAs:    make(map[uint32]*ChildSA),
		EventCh:     make(chan Event, 16),
		DoneCh:      make(chan struct{}),
		Log:         log,
		CreatedAt:   time.Now(),
		IKELifetime: 24 * time.Hour,
	}

	// Generate local SPI
	if _, err := rand.Read(s.LocalSPI[:]); err != nil {
		return nil, fmt.Errorf("generate SPI: %w", err)
	}

	if transport != nil {
		s.LocalAddr = transport.LocalAddr()
		s.RemoteAddr = transport.RemoteAddr()
	}

	return s, nil
}

// NextMessageID returns and increments the message ID.
func (s *Session) NextMessageID() uint32 {
	s.mu.Lock()
	defer s.mu.Unlock()
	id := s.MessageID
	s.MessageID++
	return id
}

// SetState sets the current state.
func (s *Session) SetState(state State) error {
	s.mu.Lock()
	s.State = state
	s.mu.Unlock()

	s.Log.Debug("state transition", "state", state.Name())

	return state.Enter(s)
}

// GetState returns the current state.
func (s *Session) GetState() State {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.State
}

// GenerateNonce generates a random nonce.
func (s *Session) GenerateNonce(size int) ([]byte, error) {
	if size < 16 || size > 256 {
		size = 32
	}
	nonce := make([]byte, size)
	if _, err := rand.Read(nonce); err != nil {
		return nil, fmt.Errorf("generate nonce: %w", err)
	}
	return nonce, nil
}

// GenerateDHKeys generates DH keypair using the selected group.
func (s *Session) GenerateDHKeys() error {
	if s.DHGroup == nil {
		return fmt.Errorf("DH group not set")
	}

	priv, pub, err := s.DHGroup.GenerateKeypair()
	if err != nil {
		return fmt.Errorf("generate DH keypair: %w", err)
	}

	s.DHPrivate = priv
	s.DHPublic = pub
	return nil
}

// ComputeDHShared computes the DH shared secret.
func (s *Session) ComputeDHShared(peerPublic []byte) error {
	if s.DHGroup == nil {
		return fmt.Errorf("DH group not set")
	}

	shared, err := s.DHGroup.ComputeShared(s.DHPrivate, peerPublic)
	if err != nil {
		return fmt.Errorf("compute shared secret: %w", err)
	}

	s.DHShared = shared
	return nil
}

// DeriveKeys derives IKE SA keys from SKEYSEED.
func (s *Session) DeriveKeys() error {
	if s.PRF == nil {
		return fmt.Errorf("PRF not set")
	}
	if len(s.DHShared) == 0 {
		return fmt.Errorf("DH shared secret not computed")
	}
	if len(s.Ni) == 0 || len(s.Nr) == 0 {
		return fmt.Errorf("nonces not set")
	}

	// SKEYSEED = prf(Ni | Nr, g^ir)
	nonceConcat := append(s.Ni, s.Nr...)
	s.SKEYSEED = s.PRF.PRF(nonceConcat, s.DHShared)

	// Determine key material length needed
	prfKeySize := s.PRF.KeySize()
	var encKeySize, intKeySize int

	if s.SelectedProp != nil {
		encKeySize = s.SelectedProp.EncryptionKeyLen / 8
		if encKeySize == 0 {
			encKeySize = crypto.EncryptionKeySize(s.SelectedProp.EncryptionID, 0)
		}
		intKeySize = crypto.IntegrityKeySize(s.SelectedProp.IntegrityID)
	} else {
		encKeySize = 32 // Default AES-256
		intKeySize = 32 // Default SHA-256
	}

	// Key material = SK_d | SK_ai | SK_ar | SK_ei | SK_er | SK_pi | SK_pr
	keyMatLen := prfKeySize + 2*intKeySize + 2*encKeySize + 2*prfKeySize

	// Generate key material using prf+
	// Seed = Ni | Nr | SPIi | SPIr
	seed := make([]byte, 0, len(s.Ni)+len(s.Nr)+16)
	seed = append(seed, s.Ni...)
	seed = append(seed, s.Nr...)
	seed = append(seed, s.LocalSPI[:]...)
	seed = append(seed, s.RemoteSPI[:]...)
	if !s.Initiator {
		// Swap SPI order for responder
		seed = seed[:len(s.Ni)+len(s.Nr)]
		seed = append(seed, s.RemoteSPI[:]...)
		seed = append(seed, s.LocalSPI[:]...)
	}

	keyMat := s.PRF.PRFPlus(s.SKEYSEED, seed, keyMatLen)

	// Split key material
	offset := 0
	s.SK_d = keyMat[offset : offset+prfKeySize]
	offset += prfKeySize

	s.SK_ai = keyMat[offset : offset+intKeySize]
	offset += intKeySize

	s.SK_ar = keyMat[offset : offset+intKeySize]
	offset += intKeySize

	s.SK_ei = keyMat[offset : offset+encKeySize]
	offset += encKeySize

	s.SK_er = keyMat[offset : offset+encKeySize]
	offset += encKeySize

	s.SK_pi = keyMat[offset : offset+prfKeySize]
	offset += prfKeySize

	s.SK_pr = keyMat[offset : offset+prfKeySize]

	s.Log.Debug("derived IKE SA keys",
		"skeyseed_len", len(s.SKEYSEED),
		"sk_d_len", len(s.SK_d),
		"sk_ai_len", len(s.SK_ai),
		"sk_ei_len", len(s.SK_ei),
	)

	return nil
}

// InitializeCrypto initializes crypto primitives from negotiated proposal.
func (s *Session) InitializeCrypto() error {
	if s.SelectedProp == nil {
		return fmt.Errorf("no proposal selected")
	}

	registry := crypto.DefaultRegistry

	// Initialize PRF
	prf, err := registry.NewPRF(s.SelectedProp.PRFID)
	if err != nil {
		return fmt.Errorf("create PRF: %w", err)
	}
	s.PRF = prf

	// Initialize DH group
	dh, err := registry.NewDHGroup(s.SelectedProp.DHGroupID)
	if err != nil {
		return fmt.Errorf("create DH group: %w", err)
	}
	s.DHGroup = dh

	return nil
}

// InitializeSACrypto initializes SA crypto after key derivation.
func (s *Session) InitializeSACrypto() error {
	if s.SelectedProp == nil {
		return fmt.Errorf("no proposal selected")
	}

	registry := crypto.DefaultRegistry

	// Get encryption/authentication keys based on role
	var encKey, intKey []byte
	if s.Initiator {
		encKey = s.SK_ei
		intKey = s.SK_ai
	} else {
		encKey = s.SK_er
		intKey = s.SK_ar
	}

	// Initialize encryption
	if crypto.IsAEAD(s.SelectedProp.EncryptionID) {
		aead, err := registry.NewAEAD(s.SelectedProp.EncryptionID, encKey)
		if err != nil {
			return fmt.Errorf("create AEAD: %w", err)
		}
		s.AEAD = aead
	} else {
		enc, err := registry.NewEncrypter(s.SelectedProp.EncryptionID, encKey)
		if err != nil {
			return fmt.Errorf("create encrypter: %w", err)
		}
		s.Encrypter = enc

		// Initialize integrity
		if s.SelectedProp.IntegrityID != 0 {
			integ, err := registry.NewIntegrifier(s.SelectedProp.IntegrityID, intKey)
			if err != nil {
				return fmt.Errorf("create integrifier: %w", err)
			}
			s.Integrifier = integ
		}
	}

	return nil
}

// Send sends an IKE message.
func (s *Session) Send(msg *message.Message) error {
	// Set SPIs
	msg.InitiatorSPI = s.LocalSPI
	msg.ResponderSPI = s.RemoteSPI
	if !s.Initiator {
		msg.InitiatorSPI = s.RemoteSPI
		msg.ResponderSPI = s.LocalSPI
	}

	data, err := msg.Encode()
	if err != nil {
		return fmt.Errorf("encode message: %w", err)
	}

	// Save raw bytes for IKE_SA_INIT (needed for AUTH calculation per RFC 7296 Section 2.15)
	if msg.ExchangeType == message.ExchangeIKESAInit {
		s.SAInitBytes = make([]byte, len(data))
		copy(s.SAInitBytes, data)
	}

	s.Log.Debug("sending IKE message",
		"exchange", msg.ExchangeType,
		"msgid", msg.MessageID,
		"len", len(data),
	)

	// Debug: dump first 100 bytes of message in hex
	dumpLen := 100
	if len(data) < dumpLen {
		dumpLen = len(data)
	}
	s.Log.Debug("IKE message hex dump (first 100 bytes)", "hex", fmt.Sprintf("%x", data[:dumpLen]))

	return s.Transport.Send(data)
}

// SendEncrypted sends an encrypted IKE message (wraps payloads in SK payload).
func (s *Session) SendEncrypted(msg *message.Message) error {
	// Set SPIs
	msg.InitiatorSPI = s.LocalSPI
	msg.ResponderSPI = s.RemoteSPI
	if !s.Initiator {
		msg.InitiatorSPI = s.RemoteSPI
		msg.ResponderSPI = s.LocalSPI
	}

	// Get encryption keys
	// For encrypting outgoing messages:
	// - As initiator, we use SK_ei (initiator encryption key) and SK_ai (initiator auth key)
	var encKey, intKey []byte
	if s.Initiator {
		encKey = s.SK_ei
		intKey = s.SK_ai
	} else {
		encKey = s.SK_er
		intKey = s.SK_ar
	}

	if len(encKey) == 0 || s.SelectedProp == nil {
		return fmt.Errorf("encryption not configured")
	}

	// Encode inner payloads
	innerPayloadsData, firstPayloadType, err := encodePayloads(msg.Payloads)
	if err != nil {
		return fmt.Errorf("encode inner payloads: %w", err)
	}

	// Get crypto implementation
	registry := crypto.DefaultRegistry

	if crypto.IsAEAD(s.SelectedProp.EncryptionID) {
		return s.sendAEADEncrypted(msg, innerPayloadsData, firstPayloadType, encKey)
	}

	// Traditional encryption with separate integrity
	enc, err := registry.NewEncrypter(s.SelectedProp.EncryptionID, encKey)
	if err != nil {
		return fmt.Errorf("create encrypter: %w", err)
	}

	var integ crypto.Integrifier
	var icvSize int
	if s.SelectedProp.IntegrityID != 0 {
		integ, err = registry.NewIntegrifier(s.SelectedProp.IntegrityID, intKey)
		if err != nil {
			return fmt.Errorf("create integrifier: %w", err)
		}
		icvSize = integ.Size()
	}

	// Generate IV
	ivSize := enc.IVSize()
	iv, err := crypto.RandomBytes(ivSize)
	if err != nil {
		return fmt.Errorf("generate IV: %w", err)
	}

	// Add padding
	blockSize := enc.BlockSize()
	padLen := blockSize - ((len(innerPayloadsData) + 1) % blockSize)
	if padLen == blockSize {
		padLen = 0
	}
	paddedData := make([]byte, len(innerPayloadsData)+padLen+1)
	copy(paddedData, innerPayloadsData)
	// Fill padding (values don't matter for IKE, just the last byte indicating length)
	paddedData[len(paddedData)-1] = byte(padLen)

	// Encrypt
	ciphertext := enc.Encrypt(iv, paddedData)

	// Build SK payload
	skData := make([]byte, ivSize+len(ciphertext)+icvSize)
	copy(skData[:ivSize], iv)
	copy(skData[ivSize:], ciphertext)
	// ICV will be computed after header is assembled

	// Create new message with just SK payload
	encMsg := &message.Message{
		InitiatorSPI: msg.InitiatorSPI,
		ResponderSPI: msg.ResponderSPI,
		MajorVersion: msg.MajorVersion,
		MinorVersion: msg.MinorVersion,
		ExchangeType: msg.ExchangeType,
		Flags:        msg.Flags,
		MessageID:    msg.MessageID,
	}

	// Build the complete encrypted data (IV + ciphertext)
	encryptedData := make([]byte, ivSize+len(ciphertext))
	copy(encryptedData[:ivSize], iv)
	copy(encryptedData[ivSize:], ciphertext)

	// Compute final message length for the header
	// IKE header (28) + SK payload header (4) + encrypted data + ICV
	finalLen := 28 + 4 + len(encryptedData) + icvSize

	// Build header manually for correct MAC computation
	header := make([]byte, 28)
	copy(header[0:8], msg.InitiatorSPI[:])
	copy(header[8:16], msg.ResponderSPI[:])
	header[16] = byte(message.PayloadTypeSK) // Next payload = SK
	header[17] = byte(encMsg.MajorVersion<<4 | encMsg.MinorVersion)
	header[18] = byte(encMsg.ExchangeType)
	header[19] = encMsg.Flags
	header[20] = byte(encMsg.MessageID >> 24)
	header[21] = byte(encMsg.MessageID >> 16)
	header[22] = byte(encMsg.MessageID >> 8)
	header[23] = byte(encMsg.MessageID)
	header[24] = byte(finalLen >> 24)
	header[25] = byte(finalLen >> 16)
	header[26] = byte(finalLen >> 8)
	header[27] = byte(finalLen)

	// Build SK payload header
	skPayloadLen := 4 + len(encryptedData) + icvSize
	skHeader := make([]byte, 4)
	skHeader[0] = byte(firstPayloadType) // Next payload (first inner payload)
	skHeader[1] = 0                       // Not critical
	skHeader[2] = byte(skPayloadLen >> 8)
	skHeader[3] = byte(skPayloadLen)

	// Assemble data for MAC computation (header + SK header + encrypted data, without ICV)
	dataForMAC := make([]byte, 28+4+len(encryptedData))
	copy(dataForMAC[0:28], header)
	copy(dataForMAC[28:32], skHeader)
	copy(dataForMAC[32:], encryptedData)

	// Debug: show MAC input data
	s.Log.Debug("MAC computation input",
		"data_len", len(dataForMAC),
		"header_hex", fmt.Sprintf("%x", header),
		"sk_header_hex", fmt.Sprintf("%x", skHeader),
		"iv_hex", fmt.Sprintf("%x", iv),
	)

	// Compute MAC
	var icv []byte
	if integ != nil {
		mac := integ.Sign(dataForMAC)
		if len(mac) > icvSize {
			icv = mac[:icvSize]
		} else {
			icv = mac
		}
	}

	// Assemble final message
	data := make([]byte, finalLen)
	copy(data[0:28], header)
	copy(data[28:32], skHeader)
	copy(data[32:32+len(encryptedData)], encryptedData)
	if len(icv) > 0 {
		copy(data[32+len(encryptedData):], icv)
	}

	s.Log.Debug("sending encrypted IKE message",
		"exchange", msg.ExchangeType,
		"msgid", msg.MessageID,
		"len", len(data),
		"spi_i", fmt.Sprintf("%x", msg.InitiatorSPI),
		"spi_r", fmt.Sprintf("%x", msg.ResponderSPI),
		"inner_len", len(innerPayloadsData),
		"iv_size", ivSize,
		"icv_size", icvSize,
	)

	// Debug: show crypto details
	s.Log.Debug("crypto details",
		"enc_alg", s.SelectedProp.EncryptionID,
		"int_alg", s.SelectedProp.IntegrityID,
		"enc_key_len", len(encKey),
		"int_key_len", len(intKey),
		"plaintext_len", len(paddedData),
		"ciphertext_len", len(ciphertext),
		"first_inner_payload", firstPayloadType,
	)

	// Debug: show key material (first/last 4 bytes only for security)
	if len(encKey) >= 8 {
		s.Log.Debug("key material",
			"enc_key_prefix", fmt.Sprintf("%x...%x", encKey[:4], encKey[len(encKey)-4:]),
			"int_key_prefix", fmt.Sprintf("%x...%x", intKey[:4], intKey[len(intKey)-4:]),
		)
	}

	// Debug: show inner payload hex (first 32 bytes)
	innerDumpLen := 32
	if len(innerPayloadsData) < innerDumpLen {
		innerDumpLen = len(innerPayloadsData)
	}
	s.Log.Debug("inner payload hex", "hex", fmt.Sprintf("%x", innerPayloadsData[:innerDumpLen]))

	// Debug: self-test decryption to verify crypto works
	decrypted := enc.Decrypt(iv, ciphertext)
	if len(decrypted) == len(paddedData) {
		match := true
		for i := range decrypted {
			if decrypted[i] != paddedData[i] {
				match = false
				break
			}
		}
		if match {
			s.Log.Debug("crypto self-test PASSED: decryption matches plaintext")
		} else {
			s.Log.Warn("crypto self-test FAILED: decryption does not match plaintext")
		}
	} else {
		s.Log.Warn("crypto self-test FAILED: length mismatch", "expected", len(paddedData), "got", len(decrypted))
	}

	// Debug: dump first 100 bytes of encrypted message
	dumpLen := 100
	if len(data) < dumpLen {
		dumpLen = len(data)
	}
	s.Log.Debug("IKE_AUTH hex dump (first 100 bytes)", "hex", fmt.Sprintf("%x", data[:dumpLen]))

	return s.Transport.Send(data)
}

func (s *Session) sendAEADEncrypted(msg *message.Message, innerData []byte, firstPayload message.PayloadType, encKey []byte) error {
	registry := crypto.DefaultRegistry

	aead, err := registry.NewAEAD(s.SelectedProp.EncryptionID, encKey)
	if err != nil {
		return fmt.Errorf("create AEAD: %w", err)
	}

	// Generate nonce/IV
	nonceSize := aead.NonceSize()
	nonce, err := crypto.RandomBytes(nonceSize)
	if err != nil {
		return fmt.Errorf("generate nonce: %w", err)
	}

	// Add padding for AEAD
	padLen := 0 // AEAD typically doesn't need padding
	paddedData := make([]byte, len(innerData)+padLen+1)
	copy(paddedData, innerData)
	paddedData[len(paddedData)-1] = byte(padLen)

	// Build AAD (will be the IKE header)
	// First, we need to compute the total length

	// Create message structure
	encMsg := &message.Message{
		InitiatorSPI: msg.InitiatorSPI,
		ResponderSPI: msg.ResponderSPI,
		MajorVersion: msg.MajorVersion,
		MinorVersion: msg.MinorVersion,
		ExchangeType: msg.ExchangeType,
		Flags:        msg.Flags,
		MessageID:    msg.MessageID,
	}

	// Compute expected sizes
	overhead := aead.Overhead()
	skPayloadLen := 4 + nonceSize + len(paddedData) + overhead // header + nonce + ciphertext + tag
	totalLen := 28 + skPayloadLen                               // IKE header + SK payload

	// Build header for AAD
	aad := make([]byte, 28)
	copy(aad[0:8], msg.InitiatorSPI[:])
	copy(aad[8:16], msg.ResponderSPI[:])
	aad[16] = byte(message.PayloadTypeSK)
	aad[17] = byte(encMsg.MajorVersion<<4 | encMsg.MinorVersion)
	aad[18] = byte(encMsg.ExchangeType)
	aad[19] = encMsg.Flags
	aad[20] = byte(encMsg.MessageID >> 24)
	aad[21] = byte(encMsg.MessageID >> 16)
	aad[22] = byte(encMsg.MessageID >> 8)
	aad[23] = byte(encMsg.MessageID)
	aad[24] = byte(totalLen >> 24)
	aad[25] = byte(totalLen >> 16)
	aad[26] = byte(totalLen >> 8)
	aad[27] = byte(totalLen)

	// Encrypt with AEAD
	ciphertext := aead.Seal(nil, nonce, paddedData, aad)

	// Build SK payload data (nonce + ciphertext with tag)
	skData := make([]byte, nonceSize+len(ciphertext))
	copy(skData[:nonceSize], nonce)
	copy(skData[nonceSize:], ciphertext)

	// Build SK payload header
	skHeader := make([]byte, 4)
	skHeader[0] = byte(firstPayload)
	skHeader[1] = 0 // Not critical
	skPayloadTotalLen := 4 + len(skData)
	skHeader[2] = byte(skPayloadTotalLen >> 8)
	skHeader[3] = byte(skPayloadTotalLen)

	// Assemble final message
	data := make([]byte, 28+skPayloadTotalLen)
	copy(data[:28], aad)
	copy(data[28:32], skHeader)
	copy(data[32:], skData)

	s.Log.Debug("sending AEAD encrypted IKE message",
		"exchange", msg.ExchangeType,
		"msgid", msg.MessageID,
		"len", len(data),
	)

	return s.Transport.Send(data)
}

// encodePayloads encodes a list of payloads and returns the encoded data and first payload type.
func encodePayloads(payloads []message.Payload) ([]byte, message.PayloadType, error) {
	if len(payloads) == 0 {
		return nil, message.PayloadTypeNone, nil
	}

	w := encoding.NewWriter(512)

	for i, p := range payloads {
		payloadData, err := p.Encode()
		if err != nil {
			return nil, 0, fmt.Errorf("encode payload %d: %w", i, err)
		}

		// Determine next payload type
		var next message.PayloadType
		if i+1 < len(payloads) {
			next = payloads[i+1].Type()
		} else {
			next = message.PayloadTypeNone
		}

		// Write payload header
		w.WriteUint8(uint8(next))
		w.WriteUint8(0) // Not critical
		w.WriteUint16(uint16(4 + len(payloadData)))
		w.WriteBytes(payloadData)
	}

	return w.Bytes(), payloads[0].Type(), nil
}

// CreateChildSA creates a new child SA from negotiated parameters.
func (s *Session) CreateChildSA(prop *SelectedProposal, tsi, tsr []*message.TrafficSelector) (*ChildSA, error) {
	child := &ChildSA{
		TSi:       tsi,
		TSr:       tsr,
		CreatedAt: time.Now(),
		Lifetime:  time.Hour, // Default 1 hour
	}

	// Use the SPI we sent in our SA proposal as our inbound SPI
	// This is what the server will use when sending ESP packets to us
	copy(child.InboundSPI[:], s.PendingChildSPI[:])

	// Use responder's SPI as our outbound SPI (used when we send to responder)
	if len(prop.SPI) >= 4 {
		copy(child.OutboundSPI[:], prop.SPI[:4])
	}

	s.Log.Debug("child SA SPIs",
		"inbound_spi", fmt.Sprintf("%08x", child.InboundSPI),
		"outbound_spi", fmt.Sprintf("%08x", child.OutboundSPI))

	// Log the selected ESP proposal details
	s.Log.Info("child SA selected proposal",
		"encryption_id", prop.EncryptionID,
		"encryption_key_len", prop.EncryptionKeyLen,
		"integrity_id", prop.IntegrityID,
		"is_aead", crypto.IsAEAD(prop.EncryptionID))

	// Derive child SA keys using SK_d
	// KEYMAT = prf+(SK_d, Ni | Nr)
	seed := append(s.Ni, s.Nr...)
	encKeySize := crypto.EncryptionKeySize(prop.EncryptionID, prop.EncryptionKeyLen)
	intKeySize := crypto.IntegrityKeySize(prop.IntegrityID)
	keyMatLen := 2 * (encKeySize + intKeySize)

	s.Log.Debug("child SA key derivation",
		"enc_key_size", encKeySize,
		"int_key_size", intKeySize,
		"keymat_len", keyMatLen,
		"sk_d_len", len(s.SK_d),
		"seed_len", len(seed))

	keyMat := s.PRF.PRFPlus(s.SK_d, seed, keyMatLen)

	// RFC 7296 Section 2.17: KEYMAT key order:
	// 1. Encryption key i->r (initiator to responder = outbound for initiator)
	// 2. Integrity key i->r
	// 3. Encryption key r->i (responder to initiator = inbound for initiator)
	// 4. Integrity key r->i
	offset := 0
	child.EncKeyOut = keyMat[offset : offset+encKeySize]
	offset += encKeySize
	child.IntKeyOut = keyMat[offset : offset+intKeySize]
	offset += intKeySize
	child.EncKeyIn = keyMat[offset : offset+encKeySize]
	offset += encKeySize
	child.IntKeyIn = keyMat[offset : offset+intKeySize]

	// Initialize crypto for both directions
	registry := crypto.DefaultRegistry

	if crypto.IsAEAD(prop.EncryptionID) {
		// Outbound AEAD - use ESP-specific AEAD with salt-based nonce (RFC 4106)
		aeadOut, err := registry.NewESPAEAD(prop.EncryptionID, child.EncKeyOut)
		if err != nil {
			return nil, fmt.Errorf("create child AEAD (out): %w", err)
		}
		child.AEADOut = aeadOut
		child.AEAD = aeadOut // Legacy field

		// Inbound AEAD - use ESP-specific AEAD with salt-based nonce (RFC 4106)
		aeadIn, err := registry.NewESPAEAD(prop.EncryptionID, child.EncKeyIn)
		if err != nil {
			return nil, fmt.Errorf("create child AEAD (in): %w", err)
		}
		child.AEADIn = aeadIn
	} else {
		// Outbound encrypter
		encOut, err := registry.NewEncrypter(prop.EncryptionID, child.EncKeyOut)
		if err != nil {
			return nil, fmt.Errorf("create child encrypter (out): %w", err)
		}
		child.EncrypterOut = encOut
		child.Encrypter = encOut // Legacy field

		// Inbound encrypter
		encIn, err := registry.NewEncrypter(prop.EncryptionID, child.EncKeyIn)
		if err != nil {
			return nil, fmt.Errorf("create child encrypter (in): %w", err)
		}
		child.EncrypterIn = encIn

		if prop.IntegrityID != 0 {
			// Outbound integrifier
			integOut, err := registry.NewIntegrifier(prop.IntegrityID, child.IntKeyOut)
			if err != nil {
				return nil, fmt.Errorf("create child integrifier (out): %w", err)
			}
			child.IntegrifierOut = integOut
			child.Integrifier = integOut // Legacy field

			// Inbound integrifier
			integIn, err := registry.NewIntegrifier(prop.IntegrityID, child.IntKeyIn)
			if err != nil {
				return nil, fmt.Errorf("create child integrifier (in): %w", err)
			}
			child.IntegrifierIn = integIn
		}
	}

	// Store in session
	s.mu.Lock()
	spi := uint32(child.InboundSPI[0])<<24 | uint32(child.InboundSPI[1])<<16 |
		uint32(child.InboundSPI[2])<<8 | uint32(child.InboundSPI[3])
	s.ChildSAs[spi] = child
	s.mu.Unlock()

	return child, nil
}

// HandlePacket processes an incoming IKE packet.
func (s *Session) HandlePacket(data []byte) error {
	// Parse the message
	msg, err := message.Decode(data)
	if err != nil {
		return fmt.Errorf("decode IKE message: %w", err)
	}

	s.Log.Debug("processing IKE message",
		"exchange", msg.ExchangeType,
		"msgid", msg.MessageID,
		"response", msg.IsResponse(),
	)

	// Process through state machine
	s.mu.Lock()
	currentState := s.State
	s.mu.Unlock()

	if currentState == nil {
		return fmt.Errorf("no current state")
	}

	newState, err := currentState.ProcessMessage(s, msg)
	if err != nil {
		return fmt.Errorf("process message in state %s: %w", currentState.Name(), err)
	}

	if newState != nil && newState != currentState {
		if err := s.SetState(newState); err != nil {
			return fmt.Errorf("transition to state %s: %w", newState.Name(), err)
		}
	}

	return nil
}

// SendDPD sends a Dead Peer Detection (empty INFORMATIONAL) request.
func (s *Session) SendDPD() error {
	msg := message.New(message.ExchangeInformational, true, s.NextMessageID())
	return s.Send(msg)
}

// Close closes the IKE session.
func (s *Session) Close() error {
	// Safe close of DoneCh - only close if not already closed
	select {
	case <-s.DoneCh:
		// Already closed
	default:
		close(s.DoneCh)
	}
	if s.Transport != nil {
		return s.Transport.Close()
	}
	return nil
}

// DecryptMessage decrypts an encrypted IKE message (SK payload).
// It modifies the message in place, replacing the SK payload with the decrypted inner payloads.
func (s *Session) DecryptMessage(msg *message.Message, rawData []byte) error {
	// Find SK payload
	skPayload := msg.GetPayload(message.PayloadTypeSK)
	if skPayload == nil {
		// Not encrypted
		return nil
	}

	sk := skPayload.(*message.SKPayload)

	// For decrypting incoming messages:
	// - As initiator, we use SK_er (responder encryption key) and SK_ar (responder auth key)
	// - As responder, we use SK_ei (initiator encryption key) and SK_ai (initiator auth key)
	var encKey, intKey []byte
	if s.Initiator {
		encKey = s.SK_er
		intKey = s.SK_ar
	} else {
		encKey = s.SK_ei
		intKey = s.SK_ai
	}

	if len(encKey) == 0 {
		return fmt.Errorf("no encryption key available")
	}

	// Get crypto implementations from registry
	registry := crypto.DefaultRegistry

	if s.SelectedProp != nil && crypto.IsAEAD(s.SelectedProp.EncryptionID) {
		// AEAD cipher
		aead, err := registry.NewAEAD(s.SelectedProp.EncryptionID, encKey)
		if err != nil {
			return fmt.Errorf("create AEAD for decryption: %w", err)
		}
		ivSize := aead.NonceSize()
		icvSize := aead.Overhead()

		// Parse IV, encrypted data, and ICV
		encData := sk.Encrypted
		if len(encData) < ivSize+icvSize {
			return fmt.Errorf("SK payload too short: %d bytes", len(encData))
		}

		sk.IV = encData[:ivSize]
		sk.ICV = encData[len(encData)-icvSize:]
		sk.Encrypted = encData[ivSize : len(encData)-icvSize]

		// AEAD decryption with AAD = IKE header
		aad := rawData[:28]
		plaintext, err := aead.Open(nil, sk.IV, append(sk.Encrypted, sk.ICV...), aad)
		if err != nil {
			return fmt.Errorf("AEAD decryption failed: %w", err)
		}

		return s.parseDecryptedPayloads(msg, sk, plaintext)
	}

	// Traditional cipher with separate integrity
	if s.SelectedProp == nil {
		return fmt.Errorf("no proposal selected")
	}

	enc, err := registry.NewEncrypter(s.SelectedProp.EncryptionID, encKey)
	if err != nil {
		return fmt.Errorf("create encrypter for decryption: %w", err)
	}
	ivSize := enc.IVSize()

	var icvSize int
	var integ crypto.Integrifier
	if s.SelectedProp.IntegrityID != 0 {
		integ, err = registry.NewIntegrifier(s.SelectedProp.IntegrityID, intKey)
		if err != nil {
			return fmt.Errorf("create integrifier for decryption: %w", err)
		}
		icvSize = integ.Size()
	}

	// Parse IV, encrypted data, and ICV
	encData := sk.Encrypted
	if len(encData) < ivSize+icvSize {
		return fmt.Errorf("SK payload too short: %d bytes", len(encData))
	}

	sk.IV = encData[:ivSize]
	if icvSize > 0 {
		sk.ICV = encData[len(encData)-icvSize:]
		sk.Encrypted = encData[ivSize : len(encData)-icvSize]
	} else {
		sk.Encrypted = encData[ivSize:]
	}

	// Verify integrity
	if integ != nil {
		// Integrity is computed over IKE header + SK payload header + IV + encrypted data
		dataToCheck := rawData[:len(rawData)-icvSize]
		expectedMAC := integ.Sign(dataToCheck)
		if len(expectedMAC) > icvSize {
			expectedMAC = expectedMAC[:icvSize]
		}

		if !bytesEqual(expectedMAC, sk.ICV) {
			return fmt.Errorf("integrity check failed")
		}
	}

	// Decrypt
	plaintext := enc.Decrypt(sk.IV, sk.Encrypted)

	return s.parseDecryptedPayloads(msg, sk, plaintext)
}

func (s *Session) parseDecryptedPayloads(msg *message.Message, sk *message.SKPayload, plaintext []byte) error {
	// Remove padding (last byte indicates padding length)
	if len(plaintext) == 0 {
		return fmt.Errorf("empty plaintext after decryption")
	}
	padLen := int(plaintext[len(plaintext)-1])
	if padLen >= len(plaintext) {
		return fmt.Errorf("invalid padding: %d", padLen)
	}
	plaintext = plaintext[:len(plaintext)-padLen-1]

	// Parse inner payloads
	innerPayloads, err := message.DecodePayloads(plaintext, sk.InnerNextPayload)
	if err != nil {
		return fmt.Errorf("decode inner payloads: %w", err)
	}

	// Replace SK payload with inner payloads
	newPayloads := make([]message.Payload, 0, len(msg.Payloads)-1+len(innerPayloads))
	for _, p := range msg.Payloads {
		if p.Type() != message.PayloadTypeSK {
			newPayloads = append(newPayloads, p)
		}
	}
	newPayloads = append(newPayloads, innerPayloads...)
	msg.Payloads = newPayloads

	return nil
}

func bytesEqual(a, b []byte) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}
