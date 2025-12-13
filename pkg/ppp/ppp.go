// Package ppp implements the Point-to-Point Protocol (RFC 1661).
package ppp

import (
	"context"
	"crypto/md5"
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sagerenn/goipsec/internal/logger"
)

// PPP Protocol Numbers
const (
	ProtoLCP  uint16 = 0xC021 // Link Control Protocol
	ProtoPAP  uint16 = 0xC023 // Password Authentication Protocol
	ProtoCHAP uint16 = 0xC223 // Challenge Handshake Authentication Protocol
	ProtoIPCP uint16 = 0x8021 // Internet Protocol Control Protocol
	ProtoIP   uint16 = 0x0021 // Internet Protocol
)

// LCP Code values
const (
	CodeConfigureRequest uint8 = 1
	CodeConfigureAck     uint8 = 2
	CodeConfigureNak     uint8 = 3
	CodeConfigureReject  uint8 = 4
	CodeTerminateRequest uint8 = 5
	CodeTerminateAck     uint8 = 6
	CodeCodeReject       uint8 = 7
	CodeProtocolReject   uint8 = 8
	CodeEchoRequest      uint8 = 9
	CodeEchoReply        uint8 = 10
	CodeDiscardRequest   uint8 = 11
)

// PAP Code values
const (
	PAPAuthenticateRequest uint8 = 1
	PAPAuthenticateAck     uint8 = 2
	PAPAuthenticateNak     uint8 = 3
)

// CHAP Code values
const (
	CHAPChallenge uint8 = 1
	CHAPResponse  uint8 = 2
	CHAPSuccess   uint8 = 3
	CHAPFailure   uint8 = 4
)

// LCP Option Types
const (
	LCPOptMRU           uint8 = 1  // Maximum Receive Unit
	LCPOptAsyncMap      uint8 = 2  // Async Control Character Map
	LCPOptAuthProto     uint8 = 3  // Authentication Protocol
	LCPOptQualityProto  uint8 = 4  // Quality Protocol
	LCPOptMagicNumber   uint8 = 5  // Magic Number
	LCPOptPFC           uint8 = 7  // Protocol Field Compression
	LCPOptACFC          uint8 = 8  // Address and Control Field Compression
	LCPOptCallback      uint8 = 13 // Callback
)

// IPCP Option Types
const (
	IPCPOptIPAddresses    uint8 = 1  // IP Addresses (deprecated)
	IPCPOptIPCompression  uint8 = 2  // IP Compression Protocol
	IPCPOptIPAddress      uint8 = 3  // IP Address
	IPCPOptPrimaryDNS     uint8 = 129 // Primary DNS (Microsoft extension)
	IPCPOptSecondaryDNS   uint8 = 131 // Secondary DNS (Microsoft extension)
)

// CHAP Algorithm values
const (
	CHAPAlgoMD5      uint8 = 5
	CHAPAlgoMSCHAP   uint8 = 128
	CHAPAlgoMSCHAPv2 uint8 = 129
)

// PPP States
type State int

const (
	StateInitial State = iota
	StateStarting
	StateClosed
	StateStopped
	StateClosing
	StateStopping
	StateReqSent
	StateAckRcvd
	StateAckSent
	StateOpened
)

// Option represents a PPP option (LCP/IPCP).
type Option struct {
	Type   uint8
	Length uint8
	Data   []byte
}

// EncodeOption encodes a PPP option.
func EncodeOption(opt *Option) []byte {
	data := make([]byte, 2+len(opt.Data))
	data[0] = opt.Type
	data[1] = uint8(2 + len(opt.Data))
	copy(data[2:], opt.Data)
	return data
}

// DecodeOptions decodes PPP options from data.
func DecodeOptions(data []byte) ([]*Option, error) {
	var opts []*Option
	offset := 0
	for offset < len(data) {
		if offset+2 > len(data) {
			break
		}
		optType := data[offset]
		optLen := int(data[offset+1])
		if optLen < 2 || offset+optLen > len(data) {
			break
		}
		opt := &Option{
			Type:   optType,
			Length: uint8(optLen),
		}
		if optLen > 2 {
			opt.Data = make([]byte, optLen-2)
			copy(opt.Data, data[offset+2:offset+optLen])
		}
		opts = append(opts, opt)
		offset += optLen
	}
	return opts, nil
}

// Packet represents a PPP packet.
type Packet struct {
	Protocol uint16
	Code     uint8
	ID       uint8
	Length   uint16
	Data     []byte
}

// EncodePacket encodes a PPP packet.
func EncodePacket(pkt *Packet) []byte {
	// PPP frame: Protocol(2) + Code(1) + ID(1) + Length(2) + Data
	length := 4 + len(pkt.Data)
	data := make([]byte, 2+length)
	binary.BigEndian.PutUint16(data[0:2], pkt.Protocol)
	data[2] = pkt.Code
	data[3] = pkt.ID
	binary.BigEndian.PutUint16(data[4:6], uint16(length))
	copy(data[6:], pkt.Data)
	return data
}

// DecodePacket decodes a PPP packet.
func DecodePacket(data []byte) (*Packet, error) {
	if len(data) < 6 {
		return nil, fmt.Errorf("PPP packet too short")
	}

	pkt := &Packet{
		Protocol: binary.BigEndian.Uint16(data[0:2]),
		Code:     data[2],
		ID:       data[3],
		Length:   binary.BigEndian.Uint16(data[4:6]),
	}

	if int(pkt.Length) > len(data)-2 {
		return nil, fmt.Errorf("invalid PPP packet length")
	}

	if pkt.Length > 4 {
		pkt.Data = make([]byte, pkt.Length-4)
		copy(pkt.Data, data[6:6+pkt.Length-4])
	}

	return pkt, nil
}

// Config holds PPP configuration.
type Config struct {
	MRU        uint16
	AuthProto  uint16 // PAP or CHAP
	Username   string
	Password   string
	Logger     logger.Logger
}

// Session represents a PPP session.
type Session struct {
	cfg Config
	log logger.Logger

	// State
	lcpState  State
	ipcpState State
	authState State
	stateMu   sync.RWMutex

	// Negotiated values
	localMRU   uint16
	remoteMRU  uint16
	localMagic uint32

	// IP addresses
	localIP     net.IP
	remoteIP    net.IP
	primaryDNS  net.IP
	secondaryDNS net.IP

	// Authentication
	chapChallenge []byte
	chapID        uint8

	// Sequence
	lcpID  uint32
	ipcpID uint32

	// Channels
	sendCh chan []byte
	recvCh chan []byte
	ipCh   chan []byte // IP packets

	// Control
	done   chan struct{}
	closed uint32
}

// NewSession creates a new PPP session.
func NewSession(cfg Config) *Session {
	if cfg.Logger == nil {
		cfg.Logger = logger.NewNop()
	}
	if cfg.MRU == 0 {
		cfg.MRU = 1500
	}

	// Generate magic number
	b := make([]byte, 4)
	rand.Read(b)
	magic := binary.BigEndian.Uint32(b)

	return &Session{
		cfg:        cfg,
		log:        cfg.Logger,
		lcpState:   StateInitial,
		ipcpState:  StateInitial,
		authState:  StateInitial,
		localMRU:   cfg.MRU,
		remoteMRU:  1500,
		localMagic: magic,
		sendCh:     make(chan []byte, 64),
		recvCh:     make(chan []byte, 64),
		ipCh:       make(chan []byte, 256),
		done:       make(chan struct{}),
	}
}

// Start starts the PPP session.
func (s *Session) Start(ctx context.Context) error {
	s.log.Info("starting PPP session")

	// Start receive handler
	go s.receiveLoop()

	// Start LCP
	s.startLCP()

	return nil
}

// SendFrame sends a PPP frame.
func (s *Session) SendFrame(data []byte) {
	select {
	case s.sendCh <- data:
	default:
		s.log.Debug("send channel full")
	}
}

// RecvFrame returns the send channel for sending frames via L2TP.
func (s *Session) RecvChan() <-chan []byte {
	return s.sendCh
}

// HandleFrame handles an incoming PPP frame.
func (s *Session) HandleFrame(data []byte) {
	select {
	case s.recvCh <- data:
	default:
		s.log.Debug("recv channel full")
	}
}

// IPChan returns the channel for received IP packets.
func (s *Session) IPChan() <-chan []byte {
	return s.ipCh
}

// SendIP sends an IP packet over PPP.
func (s *Session) SendIP(data []byte) error {
	s.stateMu.RLock()
	state := s.ipcpState
	s.stateMu.RUnlock()

	if state != StateOpened {
		return fmt.Errorf("IPCP not opened")
	}

	// Build IP frame
	frame := make([]byte, 2+len(data))
	binary.BigEndian.PutUint16(frame[0:2], ProtoIP)
	copy(frame[2:], data)

	s.SendFrame(frame)
	return nil
}

// LocalIP returns the negotiated local IP address.
func (s *Session) LocalIP() net.IP {
	return s.localIP
}

// RemoteIP returns the negotiated remote IP address.
func (s *Session) RemoteIP() net.IP {
	return s.remoteIP
}

// DNS returns the negotiated DNS servers.
func (s *Session) DNS() (primary, secondary net.IP) {
	return s.primaryDNS, s.secondaryDNS
}

// IsEstablished returns true if PPP is fully established.
func (s *Session) IsEstablished() bool {
	s.stateMu.RLock()
	defer s.stateMu.RUnlock()
	return s.lcpState == StateOpened && s.ipcpState == StateOpened
}

// Close closes the PPP session.
func (s *Session) Close() error {
	if !atomic.CompareAndSwapUint32(&s.closed, 0, 1) {
		return nil
	}

	// Send LCP Terminate-Request
	s.sendLCPTerminate()

	close(s.done)
	return nil
}

func (s *Session) receiveLoop() {
	for {
		select {
		case data := <-s.recvCh:
			s.handlePacket(data)
		case <-s.done:
			return
		}
	}
}

func (s *Session) handlePacket(data []byte) {
	if len(data) < 2 {
		return
	}

	proto := binary.BigEndian.Uint16(data[0:2])

	switch proto {
	case ProtoLCP:
		s.handleLCP(data)
	case ProtoPAP:
		s.handlePAP(data)
	case ProtoCHAP:
		s.handleCHAP(data)
	case ProtoIPCP:
		s.handleIPCP(data)
	case ProtoIP:
		// IP packet - forward to IP channel
		if len(data) > 2 {
			select {
			case s.ipCh <- data[2:]:
			default:
				s.log.Debug("IP channel full")
			}
		}
	default:
		s.log.Debug("unknown PPP protocol", "proto", proto)
		s.sendProtocolReject(proto, data)
	}
}

func (s *Session) startLCP() {
	s.stateMu.Lock()
	s.lcpState = StateReqSent
	s.stateMu.Unlock()

	s.sendLCPConfigRequest()
}

func (s *Session) sendLCPConfigRequest() {
	id := uint8(atomic.AddUint32(&s.lcpID, 1))

	// Build options
	var opts []byte

	// MRU option
	mruOpt := &Option{
		Type: LCPOptMRU,
		Data: make([]byte, 2),
	}
	binary.BigEndian.PutUint16(mruOpt.Data, s.localMRU)
	opts = append(opts, EncodeOption(mruOpt)...)

	// Magic Number option
	magicOpt := &Option{
		Type: LCPOptMagicNumber,
		Data: make([]byte, 4),
	}
	binary.BigEndian.PutUint32(magicOpt.Data, s.localMagic)
	opts = append(opts, EncodeOption(magicOpt)...)

	pkt := &Packet{
		Protocol: ProtoLCP,
		Code:     CodeConfigureRequest,
		ID:       id,
		Data:     opts,
	}

	s.log.Debug("sending LCP Configure-Request", "id", id)
	s.SendFrame(EncodePacket(pkt))
}

func (s *Session) handleLCP(data []byte) {
	pkt, err := DecodePacket(data)
	if err != nil {
		s.log.Debug("failed to decode LCP packet", "error", err)
		return
	}

	s.log.Debug("received LCP", "code", pkt.Code, "id", pkt.ID)

	switch pkt.Code {
	case CodeConfigureRequest:
		s.handleLCPConfigRequest(pkt)
	case CodeConfigureAck:
		s.handleLCPConfigAck(pkt)
	case CodeConfigureNak:
		s.handleLCPConfigNak(pkt)
	case CodeConfigureReject:
		s.handleLCPConfigReject(pkt)
	case CodeTerminateRequest:
		s.sendLCPTerminateAck(pkt.ID)
	case CodeEchoRequest:
		s.sendLCPEchoReply(pkt)
	}
}

func (s *Session) handleLCPConfigRequest(pkt *Packet) {
	opts, _ := DecodeOptions(pkt.Data)

	var ack, nak, reject []byte
	authRequested := false

	for _, opt := range opts {
		switch opt.Type {
		case LCPOptMRU:
			if len(opt.Data) >= 2 {
				mru := binary.BigEndian.Uint16(opt.Data)
				s.remoteMRU = mru
				ack = append(ack, EncodeOption(opt)...)
			}
		case LCPOptMagicNumber:
			ack = append(ack, EncodeOption(opt)...)
		case LCPOptAuthProto:
			authRequested = true
			if len(opt.Data) >= 2 {
				authProto := binary.BigEndian.Uint16(opt.Data)
				if authProto == ProtoPAP || authProto == ProtoCHAP {
					s.cfg.AuthProto = authProto
					ack = append(ack, EncodeOption(opt)...)
				} else {
					// NAK with PAP
					nakOpt := &Option{
						Type: LCPOptAuthProto,
						Data: make([]byte, 2),
					}
					binary.BigEndian.PutUint16(nakOpt.Data, ProtoPAP)
					nak = append(nak, EncodeOption(nakOpt)...)
				}
			}
		case LCPOptPFC, LCPOptACFC:
			// Accept compression options
			ack = append(ack, EncodeOption(opt)...)
		default:
			// Reject unknown options
			reject = append(reject, EncodeOption(opt)...)
		}
	}

	_ = authRequested // May be used for state tracking

	// Send response
	if len(reject) > 0 {
		s.sendLCPConfigReject(pkt.ID, reject)
	} else if len(nak) > 0 {
		s.sendLCPConfigNak(pkt.ID, nak)
	} else {
		s.sendLCPConfigAck(pkt.ID, pkt.Data)

		s.stateMu.Lock()
		if s.lcpState == StateAckRcvd {
			s.lcpState = StateOpened
			s.stateMu.Unlock()
			s.onLCPOpened()
		} else {
			s.lcpState = StateAckSent
			s.stateMu.Unlock()
		}
	}
}

func (s *Session) handleLCPConfigAck(pkt *Packet) {
	s.log.Debug("LCP Configure-Ack received")

	s.stateMu.Lock()
	if s.lcpState == StateAckSent {
		s.lcpState = StateOpened
		s.stateMu.Unlock()
		s.onLCPOpened()
	} else {
		s.lcpState = StateAckRcvd
		s.stateMu.Unlock()
	}
}

func (s *Session) handleLCPConfigNak(pkt *Packet) {
	opts, _ := DecodeOptions(pkt.Data)

	for _, opt := range opts {
		switch opt.Type {
		case LCPOptMRU:
			if len(opt.Data) >= 2 {
				s.localMRU = binary.BigEndian.Uint16(opt.Data)
			}
		}
	}

	// Resend Configure-Request with adjusted values
	s.sendLCPConfigRequest()
}

func (s *Session) handleLCPConfigReject(pkt *Packet) {
	// Remove rejected options and resend
	s.log.Debug("LCP Configure-Reject received")
	s.sendLCPConfigRequest()
}

func (s *Session) sendLCPConfigAck(id uint8, data []byte) {
	pkt := &Packet{
		Protocol: ProtoLCP,
		Code:     CodeConfigureAck,
		ID:       id,
		Data:     data,
	}
	s.log.Debug("sending LCP Configure-Ack", "id", id)
	s.SendFrame(EncodePacket(pkt))
}

func (s *Session) sendLCPConfigNak(id uint8, data []byte) {
	pkt := &Packet{
		Protocol: ProtoLCP,
		Code:     CodeConfigureNak,
		ID:       id,
		Data:     data,
	}
	s.log.Debug("sending LCP Configure-Nak", "id", id)
	s.SendFrame(EncodePacket(pkt))
}

func (s *Session) sendLCPConfigReject(id uint8, data []byte) {
	pkt := &Packet{
		Protocol: ProtoLCP,
		Code:     CodeConfigureReject,
		ID:       id,
		Data:     data,
	}
	s.log.Debug("sending LCP Configure-Reject", "id", id)
	s.SendFrame(EncodePacket(pkt))
}

func (s *Session) sendLCPTerminate() {
	id := uint8(atomic.AddUint32(&s.lcpID, 1))
	pkt := &Packet{
		Protocol: ProtoLCP,
		Code:     CodeTerminateRequest,
		ID:       id,
	}
	s.SendFrame(EncodePacket(pkt))
}

func (s *Session) sendLCPTerminateAck(id uint8) {
	pkt := &Packet{
		Protocol: ProtoLCP,
		Code:     CodeTerminateAck,
		ID:       id,
	}
	s.SendFrame(EncodePacket(pkt))
}

func (s *Session) sendLCPEchoReply(req *Packet) {
	// Echo reply includes our magic number followed by request data
	data := make([]byte, 4+len(req.Data)-4)
	binary.BigEndian.PutUint32(data[0:4], s.localMagic)
	if len(req.Data) > 4 {
		copy(data[4:], req.Data[4:])
	}

	pkt := &Packet{
		Protocol: ProtoLCP,
		Code:     CodeEchoReply,
		ID:       req.ID,
		Data:     data,
	}
	s.SendFrame(EncodePacket(pkt))
}

func (s *Session) sendProtocolReject(proto uint16, data []byte) {
	id := uint8(atomic.AddUint32(&s.lcpID, 1))

	// Include rejected protocol and packet
	rejData := make([]byte, 2+len(data))
	binary.BigEndian.PutUint16(rejData[0:2], proto)
	copy(rejData[2:], data)

	pkt := &Packet{
		Protocol: ProtoLCP,
		Code:     CodeProtocolReject,
		ID:       id,
		Data:     rejData,
	}
	s.SendFrame(EncodePacket(pkt))
}

func (s *Session) onLCPOpened() {
	s.log.Info("LCP opened")

	// Start authentication if required
	if s.cfg.AuthProto == ProtoPAP {
		s.startPAP()
	} else if s.cfg.AuthProto == ProtoCHAP {
		// Wait for CHAP challenge from server
		s.log.Debug("waiting for CHAP challenge")
	} else {
		// No auth required, start IPCP
		s.startIPCP()
	}
}

// PAP Authentication

func (s *Session) startPAP() {
	s.log.Info("starting PAP authentication")
	s.stateMu.Lock()
	s.authState = StateReqSent
	s.stateMu.Unlock()

	s.sendPAPAuthRequest()
}

func (s *Session) sendPAPAuthRequest() {
	// PAP format: peer-id-length(1) + peer-id + passwd-length(1) + passwd
	user := []byte(s.cfg.Username)
	pass := []byte(s.cfg.Password)

	data := make([]byte, 1+len(user)+1+len(pass))
	data[0] = byte(len(user))
	copy(data[1:], user)
	data[1+len(user)] = byte(len(pass))
	copy(data[2+len(user):], pass)

	pkt := &Packet{
		Protocol: ProtoPAP,
		Code:     PAPAuthenticateRequest,
		ID:       1,
		Data:     data,
	}

	s.log.Debug("sending PAP Authenticate-Request")
	s.SendFrame(EncodePacket(pkt))
}

func (s *Session) handlePAP(data []byte) {
	pkt, err := DecodePacket(data)
	if err != nil {
		return
	}

	switch pkt.Code {
	case PAPAuthenticateAck:
		s.log.Info("PAP authentication successful")
		s.stateMu.Lock()
		s.authState = StateOpened
		s.stateMu.Unlock()
		s.startIPCP()
	case PAPAuthenticateNak:
		msg := ""
		if len(pkt.Data) > 0 {
			msgLen := int(pkt.Data[0])
			if msgLen > 0 && len(pkt.Data) > msgLen {
				msg = string(pkt.Data[1 : 1+msgLen])
			}
		}
		s.log.Error("PAP authentication failed", "message", msg)
	}
}

// CHAP Authentication

func (s *Session) handleCHAP(data []byte) {
	pkt, err := DecodePacket(data)
	if err != nil {
		return
	}

	switch pkt.Code {
	case CHAPChallenge:
		s.handleCHAPChallenge(pkt)
	case CHAPSuccess:
		s.log.Info("CHAP authentication successful")
		s.stateMu.Lock()
		s.authState = StateOpened
		s.stateMu.Unlock()
		s.startIPCP()
	case CHAPFailure:
		msg := ""
		if len(pkt.Data) > 0 {
			msg = string(pkt.Data)
		}
		s.log.Error("CHAP authentication failed", "message", msg)
	}
}

func (s *Session) handleCHAPChallenge(pkt *Packet) {
	if len(pkt.Data) < 1 {
		return
	}

	valueLen := int(pkt.Data[0])
	if len(pkt.Data) < 1+valueLen {
		return
	}

	challenge := pkt.Data[1 : 1+valueLen]
	name := string(pkt.Data[1+valueLen:])

	s.chapChallenge = challenge
	s.chapID = pkt.ID

	s.log.Debug("received CHAP challenge", "name", name)

	// Send CHAP response
	s.sendCHAPResponse(pkt.ID, challenge)
}

func (s *Session) sendCHAPResponse(id uint8, challenge []byte) {
	// CHAP-MD5: Response = MD5(ID || secret || challenge)
	h := md5.New()
	h.Write([]byte{id})
	h.Write([]byte(s.cfg.Password))
	h.Write(challenge)
	response := h.Sum(nil)

	// Response format: value-size(1) + value + name
	user := []byte(s.cfg.Username)
	data := make([]byte, 1+len(response)+len(user))
	data[0] = byte(len(response))
	copy(data[1:], response)
	copy(data[1+len(response):], user)

	pkt := &Packet{
		Protocol: ProtoCHAP,
		Code:     CHAPResponse,
		ID:       id,
		Data:     data,
	}

	s.log.Debug("sending CHAP response")
	s.SendFrame(EncodePacket(pkt))
}

// IPCP

func (s *Session) startIPCP() {
	s.log.Info("starting IPCP")
	s.stateMu.Lock()
	s.ipcpState = StateReqSent
	s.stateMu.Unlock()

	s.sendIPCPConfigRequest()
}

func (s *Session) sendIPCPConfigRequest() {
	id := uint8(atomic.AddUint32(&s.ipcpID, 1))

	var opts []byte

	// Request IP address (0.0.0.0 means server assigns)
	ipOpt := &Option{
		Type: IPCPOptIPAddress,
		Data: []byte{0, 0, 0, 0},
	}
	if s.localIP != nil {
		copy(ipOpt.Data, s.localIP.To4())
	}
	opts = append(opts, EncodeOption(ipOpt)...)

	// Request primary DNS
	dnsOpt := &Option{
		Type: IPCPOptPrimaryDNS,
		Data: []byte{0, 0, 0, 0},
	}
	opts = append(opts, EncodeOption(dnsOpt)...)

	// Request secondary DNS
	dns2Opt := &Option{
		Type: IPCPOptSecondaryDNS,
		Data: []byte{0, 0, 0, 0},
	}
	opts = append(opts, EncodeOption(dns2Opt)...)

	pkt := &Packet{
		Protocol: ProtoIPCP,
		Code:     CodeConfigureRequest,
		ID:       id,
		Data:     opts,
	}

	s.log.Debug("sending IPCP Configure-Request", "id", id)
	s.SendFrame(EncodePacket(pkt))
}

func (s *Session) handleIPCP(data []byte) {
	pkt, err := DecodePacket(data)
	if err != nil {
		s.log.Debug("failed to decode IPCP packet", "error", err)
		return
	}

	s.log.Debug("received IPCP", "code", pkt.Code, "id", pkt.ID)

	switch pkt.Code {
	case CodeConfigureRequest:
		s.handleIPCPConfigRequest(pkt)
	case CodeConfigureAck:
		s.handleIPCPConfigAck(pkt)
	case CodeConfigureNak:
		s.handleIPCPConfigNak(pkt)
	case CodeConfigureReject:
		s.handleIPCPConfigReject(pkt)
	}
}

func (s *Session) handleIPCPConfigRequest(pkt *Packet) {
	opts, _ := DecodeOptions(pkt.Data)

	var ack []byte

	for _, opt := range opts {
		switch opt.Type {
		case IPCPOptIPAddress:
			if len(opt.Data) >= 4 {
				s.remoteIP = net.IP(opt.Data[:4])
				ack = append(ack, EncodeOption(opt)...)
			}
		default:
			// Accept other options
			ack = append(ack, EncodeOption(opt)...)
		}
	}

	s.sendIPCPConfigAck(pkt.ID, pkt.Data)

	s.stateMu.Lock()
	if s.ipcpState == StateAckRcvd {
		s.ipcpState = StateOpened
		s.stateMu.Unlock()
		s.onIPCPOpened()
	} else {
		s.ipcpState = StateAckSent
		s.stateMu.Unlock()
	}
}

func (s *Session) handleIPCPConfigAck(pkt *Packet) {
	s.log.Debug("IPCP Configure-Ack received")

	// Parse acknowledged options
	opts, _ := DecodeOptions(pkt.Data)
	for _, opt := range opts {
		switch opt.Type {
		case IPCPOptIPAddress:
			if len(opt.Data) >= 4 {
				s.localIP = net.IP(opt.Data[:4])
			}
		case IPCPOptPrimaryDNS:
			if len(opt.Data) >= 4 {
				s.primaryDNS = net.IP(opt.Data[:4])
			}
		case IPCPOptSecondaryDNS:
			if len(opt.Data) >= 4 {
				s.secondaryDNS = net.IP(opt.Data[:4])
			}
		}
	}

	s.stateMu.Lock()
	if s.ipcpState == StateAckSent {
		s.ipcpState = StateOpened
		s.stateMu.Unlock()
		s.onIPCPOpened()
	} else {
		s.ipcpState = StateAckRcvd
		s.stateMu.Unlock()
	}
}

func (s *Session) handleIPCPConfigNak(pkt *Packet) {
	opts, _ := DecodeOptions(pkt.Data)

	for _, opt := range opts {
		switch opt.Type {
		case IPCPOptIPAddress:
			if len(opt.Data) >= 4 {
				s.localIP = net.IP(opt.Data[:4])
			}
		case IPCPOptPrimaryDNS:
			if len(opt.Data) >= 4 {
				s.primaryDNS = net.IP(opt.Data[:4])
			}
		case IPCPOptSecondaryDNS:
			if len(opt.Data) >= 4 {
				s.secondaryDNS = net.IP(opt.Data[:4])
			}
		}
	}

	// Resend with server-suggested values
	time.Sleep(100 * time.Millisecond)
	s.sendIPCPConfigRequest()
}

func (s *Session) handleIPCPConfigReject(pkt *Packet) {
	s.log.Debug("IPCP Configure-Reject received")
	// Resend without rejected options
	s.sendIPCPConfigRequest()
}

func (s *Session) sendIPCPConfigAck(id uint8, data []byte) {
	pkt := &Packet{
		Protocol: ProtoIPCP,
		Code:     CodeConfigureAck,
		ID:       id,
		Data:     data,
	}
	s.log.Debug("sending IPCP Configure-Ack", "id", id)
	s.SendFrame(EncodePacket(pkt))
}

func (s *Session) onIPCPOpened() {
	s.log.Info("IPCP opened",
		"local_ip", s.localIP,
		"remote_ip", s.remoteIP,
		"primary_dns", s.primaryDNS,
		"secondary_dns", s.secondaryDNS,
	)
}
