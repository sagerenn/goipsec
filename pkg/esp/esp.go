// Package esp provides ESP (Encapsulating Security Payload) processing.
package esp

import (
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"sync"
	"sync/atomic"

	"github.com/sagerenn/goipsec/internal/errors"
	"github.com/sagerenn/goipsec/internal/logger"
	"github.com/sagerenn/goipsec/pkg/crypto"
)

// ESP header format (RFC 4303):
// 0                   1                   2                   3
// 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
// +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
// |               Security Parameters Index (SPI)                |
// +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
// |                      Sequence Number                         |
// +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
// |                    IV (variable length)                      |
// ~                                                               ~
// +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
// |                    Payload Data (variable)                   |
// ~                                                               ~
// +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
// |     Padding (0-255 bytes)                                    |
// +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
// | Pad Length    | Next Header   |
// +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
// |         Integrity Check Value (ICV) (variable)               |
// ~                                                               ~
// +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+

const (
	ESPHeaderSize = 8 // SPI (4) + Seq (4)
	MinESPSize    = 16 // Minimum ESP packet size
)

// Next header values
const (
	NextHeaderIPv4      = 4
	NextHeaderIPv6      = 41
	NextHeaderTCP       = 6
	NextHeaderUDP       = 17
	NextHeaderICMP      = 1
	NextHeaderNoNextHdr = 59
)

// Processor handles ESP packet encryption and decryption.
type Processor struct {
	sad    *SAD
	spd    *SPD
	log    logger.Logger
}

// NewProcessor creates a new ESP processor.
func NewProcessor(sad *SAD, spd *SPD, log logger.Logger) *Processor {
	return &Processor{
		sad: sad,
		spd: spd,
		log: log,
	}
}

// Encrypt encrypts an outbound IP packet into an ESP packet.
func (p *Processor) Encrypt(packet []byte, sa *SA) ([]byte, error) {
	if len(packet) < 20 {
		return nil, errors.ErrPacketTooShort
	}

	// Lookup SA if not provided
	if sa == nil {
		var err error
		sa, err = p.sad.LookupOutbound(packet)
		if err != nil {
			return nil, fmt.Errorf("lookup SA: %w", err)
		}
	}

	// Log the encryption algorithm being used
	if sa.AEAD != nil {
		p.log.Debug("ESP using AEAD encryption",
			"spi", fmt.Sprintf("%x", sa.SPI),
			"nonce_size", sa.AEAD.NonceSize(),
			"overhead", sa.AEAD.Overhead())
	} else if sa.Encrypter != nil {
		intSize := 0
		if sa.Integrifier != nil {
			intSize = sa.Integrifier.Size()
		}
		p.log.Debug("ESP using CBC encryption",
			"spi", fmt.Sprintf("%x", sa.SPI),
			"iv_size", sa.Encrypter.IVSize(),
			"block_size", sa.Encrypter.BlockSize(),
			"int_size", intSize)
	} else {
		return nil, fmt.Errorf("no encryption algorithm configured")
	}

	// Get next sequence number
	seq := sa.NextSeq()
	if seq == 0 {
		return nil, errors.ErrSequenceNumberWrap
	}

	// Determine next header based on IP version
	nextHeader := uint8(NextHeaderIPv4)
	if packet[0]>>4 == 6 {
		nextHeader = NextHeaderIPv6
	}

	// Calculate sizes
	var ivSize, blockSize, icvSize int
	if sa.AEAD != nil {
		ivSize = sa.AEAD.NonceSize()
		blockSize = 4 // AEAD doesn't need block alignment, but pad to 4 for alignment
		icvSize = sa.AEAD.Overhead()
	} else {
		ivSize = sa.Encrypter.IVSize()
		blockSize = sa.Encrypter.BlockSize()
		if sa.Integrifier != nil {
			icvSize = sa.Integrifier.Size()
		}
	}

	// Add padding
	// Payload = original packet + padding + pad length + next header
	padLen := calculatePadding(len(packet)+2, blockSize)
	paddedLen := len(packet) + padLen + 2 // +2 for pad length and next header

	// Build ESP packet
	espLen := ESPHeaderSize + ivSize + paddedLen + icvSize
	esp := make([]byte, espLen)

	// Write header
	copy(esp[0:4], sa.SPI[:])
	binary.BigEndian.PutUint32(esp[4:8], seq)

	// Generate IV
	iv := esp[8 : 8+ivSize]
	if _, err := rand.Read(iv); err != nil {
		return nil, fmt.Errorf("generate IV: %w", err)
	}

	// Build plaintext (payload + padding + pad length + next header)
	plaintext := make([]byte, paddedLen)
	copy(plaintext, packet)

	// Add padding bytes (1, 2, 3, ...)
	for i := 0; i < padLen; i++ {
		plaintext[len(packet)+i] = byte(i + 1)
	}
	plaintext[paddedLen-2] = byte(padLen)
	plaintext[paddedLen-1] = nextHeader

	// Encrypt
	var ciphertext []byte
	if sa.AEAD != nil {
		// For AEAD, AAD = SPI + Seq
		aad := esp[:8]
		ciphertext = sa.AEAD.Seal(nil, iv, plaintext, aad)
	} else {
		ciphertext = sa.Encrypter.Encrypt(iv, plaintext)
	}

	// Copy ciphertext after IV
	copy(esp[8+ivSize:], ciphertext)

	// For non-AEAD, compute ICV over ESP header + IV + ciphertext
	if sa.AEAD == nil && sa.Integrifier != nil {
		icvData := esp[:espLen-icvSize]
		icv := sa.Integrifier.Sign(icvData)
		copy(esp[espLen-icvSize:], icv)
	}

	p.log.Debug("encrypted ESP packet",
		"spi", fmt.Sprintf("%x", sa.SPI),
		"seq", seq,
		"len", len(esp),
	)

	return esp, nil
}

// Decrypt decrypts an inbound ESP packet.
func (p *Processor) Decrypt(espPacket []byte) ([]byte, error) {
	if len(espPacket) < MinESPSize {
		return nil, errors.ErrPacketTooShort
	}

	// Extract SPI
	spi := binary.BigEndian.Uint32(espPacket[0:4])

	// Lookup SA
	sa, err := p.sad.LookupInbound(spi)
	if err != nil {
		return nil, fmt.Errorf("lookup SA: %w", err)
	}

	// Extract sequence number
	seq := binary.BigEndian.Uint32(espPacket[4:8])

	// Anti-replay check
	if !sa.ReplayWindow.Check(seq) {
		return nil, errors.NewESPError(spi, seq, errors.ErrReplayDetected)
	}

	// Calculate sizes
	var ivSize, icvSize int
	if sa.AEAD != nil {
		ivSize = sa.AEAD.NonceSize()
		icvSize = sa.AEAD.Overhead()
	} else {
		ivSize = sa.Encrypter.IVSize()
		if sa.Integrifier != nil {
			icvSize = sa.Integrifier.Size()
		}
	}

	// Verify minimum packet size
	minSize := ESPHeaderSize + ivSize + 2 + icvSize // Header + IV + (padLen + nextHdr) + ICV
	if len(espPacket) < minSize {
		return nil, errors.ErrPacketTooShort
	}

	// For non-AEAD, verify integrity first
	if sa.AEAD == nil && sa.Integrifier != nil {
		icvOffset := len(espPacket) - icvSize
		payload := espPacket[:icvOffset]
		icv := espPacket[icvOffset:]

		if !sa.Integrifier.Verify(payload, icv) {
			return nil, errors.NewESPError(spi, seq, errors.ErrIntegrityCheckFailed)
		}
		// Trim ICV for decryption
		espPacket = espPacket[:icvOffset]
	}

	// Extract IV
	iv := espPacket[8 : 8+ivSize]
	ciphertext := espPacket[8+ivSize:]

	// Decrypt
	var plaintext []byte
	if sa.AEAD != nil {
		aad := espPacket[:8]
		var err error
		plaintext, err = sa.AEAD.Open(nil, iv, ciphertext, aad)
		if err != nil {
			return nil, errors.NewESPError(spi, seq, errors.ErrDecryptionFailed)
		}
	} else {
		plaintext = sa.Encrypter.Decrypt(iv, ciphertext)
	}

	// Remove padding
	if len(plaintext) < 2 {
		return nil, errors.ErrInvalidPadding
	}
	padLen := int(plaintext[len(plaintext)-2])
	nextHeader := plaintext[len(plaintext)-1]

	if padLen+2 > len(plaintext) {
		return nil, errors.ErrInvalidPadding
	}

	// Verify padding bytes
	paddingStart := len(plaintext) - 2 - padLen
	for i := 0; i < padLen; i++ {
		if plaintext[paddingStart+i] != byte(i+1) {
			return nil, errors.ErrInvalidPadding
		}
	}

	// Extract original packet
	packet := plaintext[:paddingStart]

	// Update replay window
	sa.ReplayWindow.Update(seq)

	// Update byte counter
	atomic.AddUint64(&sa.ByteCount, uint64(len(packet)))

	p.log.Debug("decrypted ESP packet",
		"spi", fmt.Sprintf("%x", sa.SPI),
		"seq", seq,
		"next_header", nextHeader,
		"len", len(packet),
	)

	return packet, nil
}

// calculatePadding calculates required padding for block alignment.
func calculatePadding(dataLen, blockSize int) int {
	// ESP requires the encrypted data (payload + padding + 2) to be aligned
	remainder := dataLen % blockSize
	if remainder == 0 {
		return 0
	}
	return blockSize - remainder
}

// SA represents an ESP Security Association.
type SA struct {
	SPI         [4]byte
	Encrypter   crypto.Encrypter
	AEAD        crypto.AEAD
	Integrifier crypto.Integrifier

	// Key material
	EncKey []byte
	IntKey []byte

	// Anti-replay
	ReplayWindow *ReplayWindow

	// Sequence number (atomic)
	seqNum uint32

	// Traffic selectors
	LocalTS  []*TrafficSelector
	RemoteTS []*TrafficSelector

	// Lifetime tracking
	ByteLimit uint64
	ByteCount uint64

	// Mode
	TunnelMode bool
}

// NewSA creates a new Security Association.
func NewSA() *SA {
	return &SA{
		ReplayWindow: NewReplayWindow(64),
		TunnelMode:   true,
	}
}

// NextSeq returns the next sequence number (atomic).
func (sa *SA) NextSeq() uint32 {
	return atomic.AddUint32(&sa.seqNum, 1)
}

// GetSeq returns the current sequence number.
func (sa *SA) GetSeq() uint32 {
	return atomic.LoadUint32(&sa.seqNum)
}

// TrafficSelector defines which traffic uses this SA.
type TrafficSelector struct {
	Protocol     uint8
	LocalIPStart []byte
	LocalIPEnd   []byte
	RemoteIPStart []byte
	RemoteIPEnd  []byte
	LocalPortStart uint16
	LocalPortEnd   uint16
	RemotePortStart uint16
	RemotePortEnd   uint16
}

// Matches checks if a packet matches this traffic selector.
func (ts *TrafficSelector) Matches(srcIP, dstIP []byte, protocol uint8, srcPort, dstPort uint16) bool {
	// Check protocol (0 = any)
	if ts.Protocol != 0 && ts.Protocol != protocol {
		return false
	}

	// Check source IP range
	if !ipInRange(srcIP, ts.LocalIPStart, ts.LocalIPEnd) {
		return false
	}

	// Check dest IP range
	if !ipInRange(dstIP, ts.RemoteIPStart, ts.RemoteIPEnd) {
		return false
	}

	// Check source port range
	if srcPort < ts.LocalPortStart || srcPort > ts.LocalPortEnd {
		return false
	}

	// Check dest port range
	if dstPort < ts.RemotePortStart || dstPort > ts.RemotePortEnd {
		return false
	}

	return true
}

func ipInRange(ip, start, end []byte) bool {
	if len(ip) != len(start) || len(ip) != len(end) {
		return false
	}
	for i := range ip {
		if ip[i] < start[i] || ip[i] > end[i] {
			return false
		}
	}
	return true
}

// ReplayWindow implements anti-replay protection.
type ReplayWindow struct {
	mu      sync.Mutex
	lastSeq uint32
	bitmap  uint64
	size    uint32
}

// NewReplayWindow creates a new replay window.
func NewReplayWindow(size uint32) *ReplayWindow {
	if size > 64 {
		size = 64
	}
	return &ReplayWindow{
		size: size,
	}
}

// Check checks if a sequence number is acceptable.
// Returns false if the packet should be rejected (replay or too old).
func (rw *ReplayWindow) Check(seq uint32) bool {
	rw.mu.Lock()
	defer rw.mu.Unlock()

	// Sequence 0 is invalid
	if seq == 0 {
		return false
	}

	// Packet ahead of window - always accept
	if seq > rw.lastSeq {
		return true
	}

	// Packet too old - reject
	diff := rw.lastSeq - seq
	if diff >= rw.size {
		return false
	}

	// Check if already seen in bitmap
	if (rw.bitmap & (1 << diff)) != 0 {
		return false
	}

	return true
}

// Update updates the replay window with an accepted sequence number.
func (rw *ReplayWindow) Update(seq uint32) {
	rw.mu.Lock()
	defer rw.mu.Unlock()

	if seq > rw.lastSeq {
		// Shift window
		shift := seq - rw.lastSeq
		if shift >= 64 {
			rw.bitmap = 0
		} else {
			rw.bitmap <<= shift
		}
		rw.bitmap |= 1 // Mark current as seen
		rw.lastSeq = seq
	} else {
		// Mark as seen in bitmap
		diff := rw.lastSeq - seq
		rw.bitmap |= (1 << diff)
	}
}

// SAD (Security Association Database) stores active SAs.
type SAD struct {
	mu       sync.RWMutex
	inbound  map[uint32]*SA // SPI -> SA
	outbound []*SA          // For traffic selector matching
}

// NewSAD creates a new SAD.
func NewSAD() *SAD {
	return &SAD{
		inbound:  make(map[uint32]*SA),
		outbound: make([]*SA, 0),
	}
}

// AddInbound adds an inbound SA.
func (s *SAD) AddInbound(sa *SA) {
	s.mu.Lock()
	defer s.mu.Unlock()
	spi := binary.BigEndian.Uint32(sa.SPI[:])
	s.inbound[spi] = sa
}

// AddOutbound adds an outbound SA.
func (s *SAD) AddOutbound(sa *SA) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.outbound = append(s.outbound, sa)
}

// LookupInbound looks up an inbound SA by SPI.
func (s *SAD) LookupInbound(spi uint32) (*SA, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	sa, ok := s.inbound[spi]
	if !ok {
		return nil, errors.ErrSANotFound
	}
	return sa, nil
}

// LookupOutbound finds an outbound SA matching the packet.
func (s *SAD) LookupOutbound(packet []byte) (*SA, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	// Parse IP header to extract selectors
	srcIP, dstIP, protocol, srcPort, dstPort := parsePacket(packet)

	// Find matching SA
	for _, sa := range s.outbound {
		for _, ts := range sa.RemoteTS {
			if ts.Matches(srcIP, dstIP, protocol, srcPort, dstPort) {
				return sa, nil
			}
		}
	}

	return nil, errors.ErrSANotFound
}

// Remove removes an SA by SPI.
func (s *SAD) Remove(spi uint32) {
	s.mu.Lock()
	defer s.mu.Unlock()

	delete(s.inbound, spi)

	// Remove from outbound list
	for i, sa := range s.outbound {
		if binary.BigEndian.Uint32(sa.SPI[:]) == spi {
			s.outbound = append(s.outbound[:i], s.outbound[i+1:]...)
			break
		}
	}
}

// parsePacket extracts selectors from an IP packet.
func parsePacket(packet []byte) (srcIP, dstIP []byte, protocol uint8, srcPort, dstPort uint16) {
	if len(packet) < 20 {
		return
	}

	version := packet[0] >> 4

	if version == 4 {
		// IPv4
		protocol = packet[9]
		srcIP = packet[12:16]
		dstIP = packet[16:20]

		ihl := int(packet[0]&0x0F) * 4
		if len(packet) >= ihl+4 {
			// TCP/UDP ports
			if protocol == 6 || protocol == 17 {
				srcPort = binary.BigEndian.Uint16(packet[ihl:])
				dstPort = binary.BigEndian.Uint16(packet[ihl+2:])
			}
		}
	} else if version == 6 {
		// IPv6
		if len(packet) < 40 {
			return
		}
		protocol = packet[6]
		srcIP = packet[8:24]
		dstIP = packet[24:40]

		if len(packet) >= 44 && (protocol == 6 || protocol == 17) {
			srcPort = binary.BigEndian.Uint16(packet[40:])
			dstPort = binary.BigEndian.Uint16(packet[42:])
		}
	}

	return
}

// SPD (Security Policy Database) defines security policies.
type SPD struct {
	mu       sync.RWMutex
	policies []*Policy
}

// Policy defines a security policy.
type Policy struct {
	Priority   int
	Direction  Direction
	Action     Action
	LocalNet   []byte
	LocalMask  []byte
	RemoteNet  []byte
	RemoteMask []byte
	Protocol   uint8
	SA         *SA // Associated SA for PROTECT
}

// Direction indicates policy direction.
type Direction int

const (
	DirectionInbound  Direction = 1
	DirectionOutbound Direction = 2
)

// Action indicates policy action.
type Action int

const (
	ActionDiscard Action = 1
	ActionBypass  Action = 2
	ActionProtect Action = 3
)

// NewSPD creates a new SPD.
func NewSPD() *SPD {
	return &SPD{
		policies: make([]*Policy, 0),
	}
}

// Add adds a policy.
func (s *SPD) Add(policy *Policy) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.policies = append(s.policies, policy)
}

// Lookup finds a matching policy for a packet.
func (s *SPD) Lookup(packet []byte, direction Direction) *Policy {
	s.mu.RLock()
	defer s.mu.RUnlock()

	srcIP, dstIP, protocol, _, _ := parsePacket(packet)

	for _, p := range s.policies {
		if p.Direction != direction {
			continue
		}
		if p.Protocol != 0 && p.Protocol != protocol {
			continue
		}
		// Check network match (simplified)
		if p.matchesNetwork(srcIP, dstIP) {
			return p
		}
	}

	return nil
}

func (p *Policy) matchesNetwork(srcIP, dstIP []byte) bool {
	// Simplified network matching
	// In production, this would properly apply subnet masks
	if len(p.LocalNet) > 0 && !ipInNetwork(srcIP, p.LocalNet, p.LocalMask) {
		return false
	}
	if len(p.RemoteNet) > 0 && !ipInNetwork(dstIP, p.RemoteNet, p.RemoteMask) {
		return false
	}
	return true
}

func ipInNetwork(ip, network, mask []byte) bool {
	if len(ip) != len(network) || len(ip) != len(mask) {
		return false
	}
	for i := range ip {
		if (ip[i] & mask[i]) != (network[i] & mask[i]) {
			return false
		}
	}
	return true
}

// EncryptTransport encrypts a transport layer payload (for transport mode).
// This is used for L2TP over IPsec where only the UDP payload is encrypted.
func (p *Processor) EncryptTransport(payload []byte, nextHeader uint8, sa *SA) ([]byte, error) {
	if len(payload) == 0 {
		return nil, errors.ErrPacketTooShort
	}

	// Get next sequence number
	seq := sa.NextSeq()
	if seq == 0 {
		return nil, errors.ErrSequenceNumberWrap
	}

	// Calculate sizes
	var ivSize, blockSize, icvSize int
	if sa.AEAD != nil {
		ivSize = sa.AEAD.NonceSize()
		blockSize = 4
		icvSize = sa.AEAD.Overhead()
	} else {
		ivSize = sa.Encrypter.IVSize()
		blockSize = sa.Encrypter.BlockSize()
		if sa.Integrifier != nil {
			icvSize = sa.Integrifier.Size()
		}
	}

	// Add padding
	padLen := calculatePadding(len(payload)+2, blockSize)
	paddedLen := len(payload) + padLen + 2

	// Build ESP packet
	espLen := ESPHeaderSize + ivSize + paddedLen + icvSize
	esp := make([]byte, espLen)

	// Write header
	copy(esp[0:4], sa.SPI[:])
	binary.BigEndian.PutUint32(esp[4:8], seq)

	// Generate IV
	iv := esp[8 : 8+ivSize]
	if _, err := rand.Read(iv); err != nil {
		return nil, fmt.Errorf("generate IV: %w", err)
	}

	// Build plaintext
	plaintext := make([]byte, paddedLen)
	copy(plaintext, payload)

	// Add padding bytes
	for i := 0; i < padLen; i++ {
		plaintext[len(payload)+i] = byte(i + 1)
	}
	plaintext[paddedLen-2] = byte(padLen)
	plaintext[paddedLen-1] = nextHeader

	// Encrypt
	var ciphertext []byte
	if sa.AEAD != nil {
		aad := esp[:8]
		ciphertext = sa.AEAD.Seal(nil, iv, plaintext, aad)
	} else {
		ciphertext = sa.Encrypter.Encrypt(iv, plaintext)
	}

	// Copy ciphertext after IV
	copy(esp[8+ivSize:], ciphertext)

	// For non-AEAD, compute ICV
	if sa.AEAD == nil && sa.Integrifier != nil {
		icvData := esp[:espLen-icvSize]
		icv := sa.Integrifier.Sign(icvData)
		copy(esp[espLen-icvSize:], icv)
	}

	p.log.Debug("encrypted ESP transport packet",
		"spi", fmt.Sprintf("%x", sa.SPI),
		"seq", seq,
		"len", len(esp),
	)

	return esp, nil
}

// DecryptTransport decrypts an ESP packet in transport mode.
// Returns the decrypted payload and the next header value.
func (p *Processor) DecryptTransport(espPacket []byte) ([]byte, uint8, error) {
	if len(espPacket) < MinESPSize {
		return nil, 0, errors.ErrPacketTooShort
	}

	// Extract SPI
	spi := binary.BigEndian.Uint32(espPacket[0:4])

	// Lookup SA
	sa, err := p.sad.LookupInbound(spi)
	if err != nil {
		return nil, 0, fmt.Errorf("lookup SA: %w", err)
	}

	// Extract sequence number
	seq := binary.BigEndian.Uint32(espPacket[4:8])

	// Anti-replay check
	if !sa.ReplayWindow.Check(seq) {
		return nil, 0, errors.NewESPError(spi, seq, errors.ErrReplayDetected)
	}

	// Calculate sizes
	var ivSize, icvSize int
	if sa.AEAD != nil {
		ivSize = sa.AEAD.NonceSize()
		icvSize = sa.AEAD.Overhead()
	} else {
		ivSize = sa.Encrypter.IVSize()
		if sa.Integrifier != nil {
			icvSize = sa.Integrifier.Size()
		}
	}

	// Verify minimum packet size
	minSize := ESPHeaderSize + ivSize + 2 + icvSize
	if len(espPacket) < minSize {
		return nil, 0, errors.ErrPacketTooShort
	}

	// For non-AEAD, verify integrity first
	if sa.AEAD == nil && sa.Integrifier != nil {
		icvOffset := len(espPacket) - icvSize
		payload := espPacket[:icvOffset]
		icv := espPacket[icvOffset:]

		if !sa.Integrifier.Verify(payload, icv) {
			return nil, 0, errors.NewESPError(spi, seq, errors.ErrIntegrityCheckFailed)
		}
		espPacket = espPacket[:icvOffset]
	}

	// Extract IV
	iv := espPacket[8 : 8+ivSize]
	ciphertext := espPacket[8+ivSize:]

	// Decrypt
	var plaintext []byte
	if sa.AEAD != nil {
		aad := espPacket[:8]
		plaintext, err = sa.AEAD.Open(nil, iv, ciphertext, aad)
		if err != nil {
			return nil, 0, errors.NewESPError(spi, seq, errors.ErrDecryptionFailed)
		}
	} else {
		plaintext = sa.Encrypter.Decrypt(iv, ciphertext)
	}

	// Remove padding
	if len(plaintext) < 2 {
		return nil, 0, errors.ErrInvalidPadding
	}
	padLen := int(plaintext[len(plaintext)-2])
	nextHeader := plaintext[len(plaintext)-1]

	if padLen+2 > len(plaintext) {
		return nil, 0, errors.ErrInvalidPadding
	}

	// Verify padding bytes
	paddingStart := len(plaintext) - 2 - padLen
	for i := 0; i < padLen; i++ {
		if plaintext[paddingStart+i] != byte(i+1) {
			return nil, 0, errors.ErrInvalidPadding
		}
	}

	// Extract payload
	payload := plaintext[:paddingStart]

	// Update replay window
	sa.ReplayWindow.Update(seq)

	// Update byte counter
	atomic.AddUint64(&sa.ByteCount, uint64(len(payload)))

	p.log.Debug("decrypted ESP transport packet",
		"spi", fmt.Sprintf("%x", sa.SPI),
		"seq", seq,
		"next_header", nextHeader,
		"len", len(payload),
	)

	return payload, nextHeader, nil
}

// L2TPProcessor wraps ESP for L2TP over IPsec transport mode.
type L2TPProcessor struct {
	esp *Processor
	sa  *SA
}

// NewL2TPProcessor creates a new L2TP processor.
func NewL2TPProcessor(sad *SAD, log logger.Logger) *L2TPProcessor {
	return &L2TPProcessor{
		esp: NewProcessor(sad, nil, log),
	}
}

// SetSA sets the Security Association for L2TP traffic.
func (l *L2TPProcessor) SetSA(sa *SA) {
	sa.TunnelMode = false // Transport mode for L2TP
	l.sa = sa
}

// EncryptL2TP encrypts L2TP/UDP data for transmission.
// Takes raw L2TP data and returns ESP packet ready for UDP encapsulation.
func (l *L2TPProcessor) EncryptL2TP(l2tpData []byte) ([]byte, error) {
	if l.sa == nil {
		return nil, fmt.Errorf("SA not configured")
	}
	// Next header is UDP (17) since L2TP runs over UDP
	return l.esp.EncryptTransport(l2tpData, NextHeaderUDP, l.sa)
}

// DecryptL2TP decrypts an ESP packet containing L2TP data.
// Returns the decrypted L2TP data.
func (l *L2TPProcessor) DecryptL2TP(espData []byte) ([]byte, error) {
	payload, nextHeader, err := l.esp.DecryptTransport(espData)
	if err != nil {
		return nil, err
	}
	if nextHeader != NextHeaderUDP {
		return nil, fmt.Errorf("unexpected next header: %d, expected UDP", nextHeader)
	}
	return payload, nil
}
