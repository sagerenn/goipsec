// Package l2tp implements the Layer 2 Tunneling Protocol (RFC 2661).
package l2tp

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sagerenn/goipsec/internal/logger"
)

// L2TP Message Types
const (
	// Control Message Types
	MsgTypeZLB       uint16 = 0  // Zero-Length Body (ACK)
	MsgTypeSCCRQ     uint16 = 1  // Start-Control-Connection-Request
	MsgTypeSCCRP     uint16 = 2  // Start-Control-Connection-Reply
	MsgTypeSCCCN     uint16 = 3  // Start-Control-Connection-Connected
	MsgTypeStopCCN   uint16 = 4  // Stop-Control-Connection-Notification
	MsgTypeHello     uint16 = 6  // Hello (keepalive)
	MsgTypeOCRQ      uint16 = 7  // Outgoing-Call-Request
	MsgTypeOCRP      uint16 = 8  // Outgoing-Call-Reply
	MsgTypeOCCN      uint16 = 9  // Outgoing-Call-Connected
	MsgTypeICRQ      uint16 = 10 // Incoming-Call-Request
	MsgTypeICRP      uint16 = 11 // Incoming-Call-Reply
	MsgTypeICCN      uint16 = 12 // Incoming-Call-Connected
	MsgTypeCDN       uint16 = 14 // Call-Disconnect-Notify
	MsgTypeWEN       uint16 = 15 // WAN-Error-Notify
	MsgTypeSLI       uint16 = 16 // Set-Link-Info
)

// L2TP Attribute Value Pair (AVP) Types
const (
	AVPMessageType         uint16 = 0
	AVPResultCode          uint16 = 1
	AVPProtocolVersion     uint16 = 2
	AVPFramingCap          uint16 = 3
	AVPBearerCap           uint16 = 4
	AVPTieBreaker          uint16 = 5
	AVPFirmwareRevision    uint16 = 6
	AVPHostName            uint16 = 7
	AVPVendorName          uint16 = 8
	AVPAssignedTunnelID    uint16 = 9
	AVPReceiveWindowSize   uint16 = 10
	AVPChallenge           uint16 = 11
	AVPChallengeResponse   uint16 = 13
	AVPAssignedSessionID   uint16 = 14
	AVPCallSerialNumber    uint16 = 15
	AVPMinimumBPS          uint16 = 16
	AVPMaximumBPS          uint16 = 17
	AVPBearerType          uint16 = 18
	AVPFramingType         uint16 = 19
	AVPCalledNumber        uint16 = 21
	AVPCallingNumber       uint16 = 22
	AVPSubAddress          uint16 = 23
	AVPTxConnectSpeed      uint16 = 24
	AVPPhysicalChannelID   uint16 = 25
	AVPInitialReceivedLCPConfreq uint16 = 26
	AVPLastSentLCPConfreq  uint16 = 27
	AVPLastReceivedLCPConfreq uint16 = 28
	AVPProxyAuthenType     uint16 = 29
	AVPProxyAuthenName     uint16 = 30
	AVPProxyAuthenChallenge uint16 = 31
	AVPProxyAuthenID       uint16 = 32
	AVPProxyAuthenResponse uint16 = 33
	AVPCallErrors          uint16 = 34
	AVPACCM                uint16 = 35
	AVPRandomVector        uint16 = 36
	AVPPrivateGroupID      uint16 = 37
	AVPRxConnectSpeed      uint16 = 38
	AVPSequencingRequired  uint16 = 39
)

// Framing and Bearer capabilities
const (
	FramingSync  uint32 = 0x00000001
	FramingAsync uint32 = 0x00000002
	BearerDigital uint32 = 0x00000001
	BearerAnalog  uint32 = 0x00000002
)

// L2TP Header flags
const (
	FlagType     uint16 = 0x8000 // Type bit (1=control, 0=data)
	FlagLength   uint16 = 0x4000 // Length field present
	FlagSequence uint16 = 0x0800 // Sequence fields present
	FlagOffset   uint16 = 0x0200 // Offset field present
	FlagPriority uint16 = 0x0100 // Priority bit
	FlagVersion  uint16 = 0x0002 // Version (always 2)
)

// AVP represents an Attribute Value Pair.
type AVP struct {
	Mandatory bool
	Hidden    bool
	VendorID  uint16
	Type      uint16
	Value     []byte
}

// EncodeAVP encodes an AVP.
func EncodeAVP(avp *AVP) []byte {
	length := 6 + len(avp.Value)
	if avp.VendorID != 0 {
		length += 2
	}

	data := make([]byte, length)
	flags := uint16(length) & 0x03FF
	if avp.Mandatory {
		flags |= 0x8000
	}
	if avp.Hidden {
		flags |= 0x4000
	}

	binary.BigEndian.PutUint16(data[0:2], flags)
	binary.BigEndian.PutUint16(data[2:4], avp.VendorID)
	binary.BigEndian.PutUint16(data[4:6], avp.Type)
	copy(data[6:], avp.Value)

	return data
}

// DecodeAVP decodes an AVP from data.
func DecodeAVP(data []byte) (*AVP, int, error) {
	if len(data) < 6 {
		return nil, 0, fmt.Errorf("AVP too short")
	}

	flags := binary.BigEndian.Uint16(data[0:2])
	length := int(flags & 0x03FF)
	if length < 6 || length > len(data) {
		return nil, 0, fmt.Errorf("invalid AVP length: %d", length)
	}

	avp := &AVP{
		Mandatory: (flags & 0x8000) != 0,
		Hidden:    (flags & 0x4000) != 0,
		VendorID:  binary.BigEndian.Uint16(data[2:4]),
		Type:      binary.BigEndian.Uint16(data[4:6]),
	}

	if length > 6 {
		avp.Value = make([]byte, length-6)
		copy(avp.Value, data[6:length])
	}

	return avp, length, nil
}

// Message represents an L2TP control message.
type Message struct {
	Type      uint16
	TunnelID  uint16
	SessionID uint16
	Ns        uint16
	Nr        uint16
	AVPs      []*AVP
}

// EncodeControlMessage encodes a control message.
func EncodeControlMessage(msg *Message, localTunnelID uint16) []byte {
	// Encode AVPs first
	var avpData []byte

	// Always include Message Type AVP first
	mtAVP := &AVP{
		Mandatory: true,
		Type:      AVPMessageType,
		Value:     make([]byte, 2),
	}
	binary.BigEndian.PutUint16(mtAVP.Value, msg.Type)
	avpData = append(avpData, EncodeAVP(mtAVP)...)

	// Add other AVPs
	for _, avp := range msg.AVPs {
		avpData = append(avpData, EncodeAVP(avp)...)
	}

	// Build header
	length := 12 + len(avpData) // Header (12) + AVPs
	header := make([]byte, 12)

	flags := FlagType | FlagLength | FlagSequence | FlagVersion
	binary.BigEndian.PutUint16(header[0:2], flags)
	binary.BigEndian.PutUint16(header[2:4], uint16(length))
	binary.BigEndian.PutUint16(header[4:6], msg.TunnelID)
	binary.BigEndian.PutUint16(header[6:8], msg.SessionID)
	binary.BigEndian.PutUint16(header[8:10], msg.Ns)
	binary.BigEndian.PutUint16(header[10:12], msg.Nr)

	return append(header, avpData...)
}

// DecodeControlMessage decodes a control message.
func DecodeControlMessage(data []byte) (*Message, error) {
	if len(data) < 12 {
		return nil, fmt.Errorf("control message too short")
	}

	flags := binary.BigEndian.Uint16(data[0:2])
	if flags&FlagType == 0 {
		return nil, fmt.Errorf("not a control message")
	}

	msg := &Message{}
	offset := 2

	// Length field
	if flags&FlagLength != 0 {
		// length := binary.BigEndian.Uint16(data[offset : offset+2])
		offset += 2
	}

	msg.TunnelID = binary.BigEndian.Uint16(data[offset : offset+2])
	offset += 2
	msg.SessionID = binary.BigEndian.Uint16(data[offset : offset+2])
	offset += 2

	// Sequence fields
	if flags&FlagSequence != 0 {
		msg.Ns = binary.BigEndian.Uint16(data[offset : offset+2])
		offset += 2
		msg.Nr = binary.BigEndian.Uint16(data[offset : offset+2])
		offset += 2
	}

	// Offset field
	if flags&FlagOffset != 0 {
		offsetSize := binary.BigEndian.Uint16(data[offset : offset+2])
		offset += 2 + int(offsetSize)
	}

	// Parse AVPs
	for offset < len(data) {
		avp, avpLen, err := DecodeAVP(data[offset:])
		if err != nil {
			break
		}
		msg.AVPs = append(msg.AVPs, avp)
		offset += avpLen

		// Get message type from first AVP
		if avp.Type == AVPMessageType && len(avp.Value) >= 2 {
			msg.Type = binary.BigEndian.Uint16(avp.Value)
		}
	}

	return msg, nil
}

// EncodeDataMessage encodes a data message (PPP frame).
func EncodeDataMessage(tunnelID, sessionID uint16, pppData []byte) []byte {
	// Data messages have minimal header
	header := make([]byte, 6)

	flags := FlagLength | FlagVersion
	binary.BigEndian.PutUint16(header[0:2], flags)
	binary.BigEndian.PutUint16(header[2:4], uint16(6+len(pppData)))
	binary.BigEndian.PutUint16(header[4:6], tunnelID)
	// Session ID follows in next 2 bytes for data
	sessionHeader := make([]byte, 2)
	binary.BigEndian.PutUint16(sessionHeader, sessionID)

	return append(append(header, sessionHeader...), pppData...)
}

// DecodeDataMessage decodes a data message and returns PPP data.
func DecodeDataMessage(data []byte) (tunnelID, sessionID uint16, pppData []byte, err error) {
	if len(data) < 8 {
		return 0, 0, nil, fmt.Errorf("data message too short")
	}

	flags := binary.BigEndian.Uint16(data[0:2])
	if flags&FlagType != 0 {
		return 0, 0, nil, fmt.Errorf("not a data message")
	}

	offset := 2
	if flags&FlagLength != 0 {
		offset += 2
	}

	tunnelID = binary.BigEndian.Uint16(data[offset : offset+2])
	offset += 2
	sessionID = binary.BigEndian.Uint16(data[offset : offset+2])
	offset += 2

	if flags&FlagSequence != 0 {
		offset += 4 // Skip Ns and Nr
	}

	if flags&FlagOffset != 0 {
		offsetSize := binary.BigEndian.Uint16(data[offset : offset+2])
		offset += 2 + int(offsetSize)
	}

	pppData = data[offset:]
	return
}

// Tunnel represents an L2TP tunnel.
type Tunnel struct {
	LocalTunnelID  uint16
	RemoteTunnelID uint16
	LocalSessionID uint16
	RemoteSessionID uint16

	// Sequence numbers
	ns uint32
	nr uint32

	// State
	state    TunnelState
	stateMu  sync.RWMutex

	// Transport
	conn     net.Conn
	sendCh   chan []byte
	recvCh   chan []byte

	// PPP data channel
	pppSendCh chan []byte
	pppRecvCh chan []byte

	// Control
	done   chan struct{}
	closed uint32

	log logger.Logger
}

// TunnelState represents the tunnel state.
type TunnelState int

const (
	StateIdle TunnelState = iota
	StateWaitCtlReply
	StateWaitCtlConn
	StateEstablished
	StateWaitSessionReply
	StateWaitSessionConn
	StateSessionEstablished
)

// Config holds L2TP configuration.
type Config struct {
	ServerAddr  string
	LocalAddr   string
	Hostname    string
	VendorName  string
	Logger      logger.Logger
}

// NewTunnel creates a new L2TP tunnel.
func NewTunnel(cfg Config) (*Tunnel, error) {
	if cfg.Logger == nil {
		cfg.Logger = logger.NewNop()
	}
	if cfg.Hostname == "" {
		cfg.Hostname = "goipsec"
	}
	if cfg.VendorName == "" {
		cfg.VendorName = "GoIPsec"
	}

	// Generate local tunnel ID
	var localTunnelID uint16
	b := make([]byte, 2)
	rand.Read(b)
	localTunnelID = binary.BigEndian.Uint16(b)
	if localTunnelID == 0 {
		localTunnelID = 1
	}

	t := &Tunnel{
		LocalTunnelID: localTunnelID,
		state:         StateIdle,
		sendCh:        make(chan []byte, 64),
		recvCh:        make(chan []byte, 64),
		pppSendCh:     make(chan []byte, 64),
		pppRecvCh:     make(chan []byte, 64),
		done:          make(chan struct{}),
		log:           cfg.Logger,
	}

	return t, nil
}

// SetTransport sets the underlying transport connection.
func (t *Tunnel) SetTransport(conn net.Conn) {
	t.conn = conn
}

// Start starts the L2TP tunnel.
func (t *Tunnel) Start(ctx context.Context) error {
	// Start send/receive goroutines
	go t.sendLoop()
	go t.receiveLoop()

	// Start control connection
	if err := t.startControlConnection(); err != nil {
		return err
	}

	return nil
}

func (t *Tunnel) sendLoop() {
	for {
		select {
		case data := <-t.sendCh:
			if t.conn != nil {
				t.conn.Write(data)
			}
		case <-t.done:
			return
		}
	}
}

func (t *Tunnel) receiveLoop() {
	buf := make([]byte, 4096)
	for {
		if t.conn == nil {
			time.Sleep(100 * time.Millisecond)
			continue
		}

		n, err := t.conn.Read(buf)
		if err != nil {
			if atomic.LoadUint32(&t.closed) == 1 {
				return
			}
			continue
		}

		data := make([]byte, n)
		copy(data, buf[:n])

		// Determine if control or data
		if len(data) >= 2 {
			flags := binary.BigEndian.Uint16(data[0:2])
			if flags&FlagType != 0 {
				// Control message
				t.handleControlMessage(data)
			} else {
				// Data message
				t.handleDataMessage(data)
			}
		}
	}
}

func (t *Tunnel) handleControlMessage(data []byte) {
	msg, err := DecodeControlMessage(data)
	if err != nil {
		t.log.Debug("failed to decode control message", "error", err)
		return
	}

	t.log.Debug("received L2TP control", "type", msg.Type, "tunnel", msg.TunnelID)

	// Update Nr
	atomic.StoreUint32(&t.nr, uint32(msg.Ns+1))

	// Send ZLB acknowledgment
	t.sendZLB()

	switch msg.Type {
	case MsgTypeSCCRP:
		t.handleSCCRP(msg)
	case MsgTypeICRP:
		t.handleICRP(msg)
	case MsgTypeICCN:
		t.handleICCN(msg)
	case MsgTypeCDN:
		t.handleCDN(msg)
	case MsgTypeHello:
		t.sendZLB()
	}
}

func (t *Tunnel) handleDataMessage(data []byte) {
	_, _, pppData, err := DecodeDataMessage(data)
	if err != nil {
		return
	}

	select {
	case t.pppRecvCh <- pppData:
	default:
		t.log.Debug("PPP receive channel full")
	}
}

func (t *Tunnel) startControlConnection() error {
	t.stateMu.Lock()
	t.state = StateWaitCtlReply
	t.stateMu.Unlock()

	// Build SCCRQ
	msg := &Message{
		Type:      MsgTypeSCCRQ,
		TunnelID:  0,
		SessionID: 0,
		Ns:        uint16(atomic.AddUint32(&t.ns, 1) - 1),
		Nr:        uint16(atomic.LoadUint32(&t.nr)),
		AVPs: []*AVP{
			{Mandatory: true, Type: AVPProtocolVersion, Value: []byte{1, 0}},
			{Mandatory: true, Type: AVPHostName, Value: []byte("goipsec")},
			{Mandatory: true, Type: AVPFramingCap, Value: uint32ToBytes(FramingSync | FramingAsync)},
			{Mandatory: true, Type: AVPBearerCap, Value: uint32ToBytes(BearerDigital | BearerAnalog)},
			{Mandatory: true, Type: AVPAssignedTunnelID, Value: uint16ToBytes(t.LocalTunnelID)},
			{Mandatory: false, Type: AVPVendorName, Value: []byte("GoIPsec")},
			{Mandatory: false, Type: AVPReceiveWindowSize, Value: uint16ToBytes(4)},
		},
	}

	data := EncodeControlMessage(msg, t.LocalTunnelID)
	t.log.Info("sending SCCRQ", "local_tunnel", t.LocalTunnelID)
	t.sendCh <- data

	return nil
}

func (t *Tunnel) handleSCCRP(msg *Message) {
	// Extract remote tunnel ID
	for _, avp := range msg.AVPs {
		if avp.Type == AVPAssignedTunnelID && len(avp.Value) >= 2 {
			t.RemoteTunnelID = binary.BigEndian.Uint16(avp.Value)
		}
	}

	t.log.Info("received SCCRP", "remote_tunnel", t.RemoteTunnelID)

	// Send SCCCN
	scccn := &Message{
		Type:      MsgTypeSCCCN,
		TunnelID:  t.RemoteTunnelID,
		SessionID: 0,
		Ns:        uint16(atomic.AddUint32(&t.ns, 1) - 1),
		Nr:        uint16(atomic.LoadUint32(&t.nr)),
		AVPs:      []*AVP{},
	}

	data := EncodeControlMessage(scccn, t.LocalTunnelID)
	t.sendCh <- data

	t.stateMu.Lock()
	t.state = StateEstablished
	t.stateMu.Unlock()

	t.log.Info("tunnel established, starting session")

	// Start session (ICRQ)
	t.startSession()
}

func (t *Tunnel) startSession() {
	// Generate session ID
	b := make([]byte, 2)
	rand.Read(b)
	t.LocalSessionID = binary.BigEndian.Uint16(b)
	if t.LocalSessionID == 0 {
		t.LocalSessionID = 1
	}

	// Send ICRQ
	icrq := &Message{
		Type:      MsgTypeICRQ,
		TunnelID:  t.RemoteTunnelID,
		SessionID: 0,
		Ns:        uint16(atomic.AddUint32(&t.ns, 1) - 1),
		Nr:        uint16(atomic.LoadUint32(&t.nr)),
		AVPs: []*AVP{
			{Mandatory: true, Type: AVPAssignedSessionID, Value: uint16ToBytes(t.LocalSessionID)},
			{Mandatory: true, Type: AVPCallSerialNumber, Value: uint32ToBytes(1)},
		},
	}

	data := EncodeControlMessage(icrq, t.LocalTunnelID)
	t.log.Info("sending ICRQ", "local_session", t.LocalSessionID)
	t.sendCh <- data

	t.stateMu.Lock()
	t.state = StateWaitSessionReply
	t.stateMu.Unlock()
}

func (t *Tunnel) handleICRP(msg *Message) {
	// Extract remote session ID
	for _, avp := range msg.AVPs {
		if avp.Type == AVPAssignedSessionID && len(avp.Value) >= 2 {
			t.RemoteSessionID = binary.BigEndian.Uint16(avp.Value)
		}
	}

	t.log.Info("received ICRP", "remote_session", t.RemoteSessionID)

	// Send ICCN
	iccn := &Message{
		Type:      MsgTypeICCN,
		TunnelID:  t.RemoteTunnelID,
		SessionID: t.RemoteSessionID,
		Ns:        uint16(atomic.AddUint32(&t.ns, 1) - 1),
		Nr:        uint16(atomic.LoadUint32(&t.nr)),
		AVPs: []*AVP{
			{Mandatory: true, Type: AVPTxConnectSpeed, Value: uint32ToBytes(100000000)},
			{Mandatory: true, Type: AVPFramingType, Value: uint32ToBytes(FramingSync)},
		},
	}

	data := EncodeControlMessage(iccn, t.LocalTunnelID)
	t.sendCh <- data

	t.stateMu.Lock()
	t.state = StateSessionEstablished
	t.stateMu.Unlock()

	t.log.Info("L2TP session established")
}

func (t *Tunnel) handleICCN(msg *Message) {
	t.stateMu.Lock()
	t.state = StateSessionEstablished
	t.stateMu.Unlock()

	t.log.Info("L2TP session established (ICCN)")
}

func (t *Tunnel) handleCDN(msg *Message) {
	t.log.Info("received CDN, session terminated")
	t.stateMu.Lock()
	t.state = StateEstablished
	t.stateMu.Unlock()
}

func (t *Tunnel) sendZLB() {
	zlb := &Message{
		Type:      MsgTypeZLB,
		TunnelID:  t.RemoteTunnelID,
		SessionID: 0,
		Ns:        uint16(atomic.LoadUint32(&t.ns)),
		Nr:        uint16(atomic.LoadUint32(&t.nr)),
		AVPs:      []*AVP{},
	}

	// ZLB has no AVPs, just header
	header := make([]byte, 12)
	flags := FlagType | FlagLength | FlagSequence | FlagVersion
	binary.BigEndian.PutUint16(header[0:2], flags)
	binary.BigEndian.PutUint16(header[2:4], 12)
	binary.BigEndian.PutUint16(header[4:6], zlb.TunnelID)
	binary.BigEndian.PutUint16(header[6:8], zlb.SessionID)
	binary.BigEndian.PutUint16(header[8:10], zlb.Ns)
	binary.BigEndian.PutUint16(header[10:12], zlb.Nr)

	t.sendCh <- header
}

// SendPPP sends a PPP frame through the tunnel.
func (t *Tunnel) SendPPP(pppData []byte) error {
	t.stateMu.RLock()
	state := t.state
	t.stateMu.RUnlock()

	if state != StateSessionEstablished {
		return fmt.Errorf("session not established")
	}

	data := EncodeDataMessage(t.RemoteTunnelID, t.RemoteSessionID, pppData)
	t.sendCh <- data
	return nil
}

// RecvPPP receives a PPP frame from the tunnel.
func (t *Tunnel) RecvPPP(ctx context.Context) ([]byte, error) {
	select {
	case data := <-t.pppRecvCh:
		return data, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-t.done:
		return nil, fmt.Errorf("tunnel closed")
	}
}

// IsSessionEstablished returns true if the L2TP session is established.
func (t *Tunnel) IsSessionEstablished() bool {
	t.stateMu.RLock()
	defer t.stateMu.RUnlock()
	return t.state == StateSessionEstablished
}

// Close closes the tunnel.
func (t *Tunnel) Close() error {
	if !atomic.CompareAndSwapUint32(&t.closed, 0, 1) {
		return nil
	}

	close(t.done)

	// Send StopCCN
	if t.RemoteTunnelID != 0 {
		stopccn := &Message{
			Type:      MsgTypeStopCCN,
			TunnelID:  t.RemoteTunnelID,
			SessionID: 0,
			Ns:        uint16(atomic.AddUint32(&t.ns, 1) - 1),
			Nr:        uint16(atomic.LoadUint32(&t.nr)),
			AVPs: []*AVP{
				{Mandatory: true, Type: AVPResultCode, Value: []byte{0, 1, 0, 0}}, // General request
				{Mandatory: true, Type: AVPAssignedTunnelID, Value: uint16ToBytes(t.LocalTunnelID)},
			},
		}
		data := EncodeControlMessage(stopccn, t.LocalTunnelID)
		if t.conn != nil {
			t.conn.Write(data)
		}
	}

	if t.conn != nil {
		t.conn.Close()
	}

	return nil
}

// Helper functions
func uint16ToBytes(v uint16) []byte {
	b := make([]byte, 2)
	binary.BigEndian.PutUint16(b, v)
	return b
}

func uint32ToBytes(v uint32) []byte {
	b := make([]byte, 4)
	binary.BigEndian.PutUint32(b, v)
	return b
}
