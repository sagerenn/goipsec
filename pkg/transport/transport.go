// Package transport provides network transport for IKE messages.
package transport

import (
	"context"
	"fmt"
	"net"
	"sync"
	"time"

	"github.com/sagerenn/goipsec/internal/logger"
)

// Transport provides network communication for IKE/ESP.
type Transport interface {
	Send(data []byte) error
	Recv(ctx context.Context) ([]byte, net.Addr, error)
	LocalAddr() net.Addr
	RemoteAddr() net.Addr
	Close() error
	SetRemoteAddr(addr net.Addr)
}

// UDPTransport implements Transport over UDP.
type UDPTransport struct {
	conn       *net.UDPConn
	remoteAddr *net.UDPAddr
	natt       bool       // NAT-T enabled (UDP encapsulation)
	mu         sync.RWMutex
	log        logger.Logger
}

// UDPOptions configures UDP transport.
type UDPOptions struct {
	LocalAddr  string
	RemoteAddr string
	NATT       bool
	Logger     logger.Logger
}

// NewUDP creates a new UDP transport.
func NewUDP(opts UDPOptions) (*UDPTransport, error) {
	if opts.Logger == nil {
		opts.Logger = logger.NewNop()
	}

	// Resolve remote address
	remoteAddr, err := net.ResolveUDPAddr("udp", opts.RemoteAddr)
	if err != nil {
		return nil, fmt.Errorf("resolve remote address: %w", err)
	}

	// Determine local address
	var localAddr *net.UDPAddr
	if opts.LocalAddr != "" {
		localAddr, err = net.ResolveUDPAddr("udp", opts.LocalAddr)
		if err != nil {
			return nil, fmt.Errorf("resolve local address: %w", err)
		}
	}

	// Create UDP connection
	conn, err := net.ListenUDP("udp", localAddr)
	if err != nil {
		return nil, fmt.Errorf("listen UDP: %w", err)
	}

	return &UDPTransport{
		conn:       conn,
		remoteAddr: remoteAddr,
		natt:       opts.NATT,
		log:        opts.Logger,
	}, nil
}

// Send sends data to the remote endpoint.
func (t *UDPTransport) Send(data []byte) error {
	t.mu.RLock()
	remote := t.remoteAddr
	t.mu.RUnlock()

	if remote == nil {
		return fmt.Errorf("remote address not set")
	}

	// For NAT-T, prepend 4 zero bytes (Non-ESP marker) for IKE messages
	if t.natt && len(data) >= 4 {
		// Check if this looks like IKE (not ESP)
		// ESP packets have SPI in first 4 bytes (non-zero)
		// IKE packets start with initiator SPI
		if isIKEMessage(data) {
			nattData := make([]byte, 4+len(data))
			copy(nattData[4:], data)
			data = nattData
		}
	}

	_, err := t.conn.WriteToUDP(data, remote)
	if err != nil {
		return fmt.Errorf("send UDP: %w", err)
	}

	t.log.Debug("sent UDP packet",
		"remote", remote,
		"len", len(data),
	)

	return nil
}

// Recv receives data from any endpoint.
func (t *UDPTransport) Recv(ctx context.Context) ([]byte, net.Addr, error) {
	// Set read deadline based on context
	deadline, ok := ctx.Deadline()
	if ok {
		t.conn.SetReadDeadline(deadline)
	} else {
		t.conn.SetReadDeadline(time.Now().Add(60 * time.Second))
	}

	buf := make([]byte, 4096)
	n, addr, err := t.conn.ReadFromUDP(buf)
	if err != nil {
		if netErr, ok := err.(net.Error); ok && netErr.Timeout() {
			return nil, nil, context.DeadlineExceeded
		}
		return nil, nil, fmt.Errorf("recv UDP: %w", err)
	}

	data := buf[:n]

	// For NAT-T, strip 4-byte Non-ESP marker for IKE messages
	if t.natt && n >= 4 {
		// Check for Non-ESP marker (4 zero bytes)
		if data[0] == 0 && data[1] == 0 && data[2] == 0 && data[3] == 0 {
			data = data[4:]
		}
	}

	t.log.Debug("received UDP packet",
		"from", addr,
		"len", n,
	)

	return data, addr, nil
}

// LocalAddr returns the local address.
func (t *UDPTransport) LocalAddr() net.Addr {
	return t.conn.LocalAddr()
}

// RemoteAddr returns the remote address.
func (t *UDPTransport) RemoteAddr() net.Addr {
	t.mu.RLock()
	defer t.mu.RUnlock()
	return t.remoteAddr
}

// SetRemoteAddr updates the remote address.
func (t *UDPTransport) SetRemoteAddr(addr net.Addr) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if udpAddr, ok := addr.(*net.UDPAddr); ok {
		t.remoteAddr = udpAddr
	}
}

// Close closes the transport.
func (t *UDPTransport) Close() error {
	return t.conn.Close()
}

// EnableNATT enables NAT-T mode.
func (t *UDPTransport) EnableNATT() {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.natt = true

	// Switch to port 4500 if currently on 500
	if t.remoteAddr != nil && t.remoteAddr.Port == 500 {
		t.remoteAddr.Port = 4500
	}
}

// IsNATT returns whether NAT-T is enabled.
func (t *UDPTransport) IsNATT() bool {
	t.mu.RLock()
	defer t.mu.RUnlock()
	return t.natt
}

// isIKEMessage checks if data looks like an IKE message.
func isIKEMessage(data []byte) bool {
	if len(data) < 28 {
		return false
	}
	// IKE messages have specific structure:
	// - First 16 bytes are SPIs (can be any value)
	// - Next byte is next payload
	// - Next byte is version (0x20 for IKEv2)
	// - Next byte is exchange type (34-37 for IKEv2)
	version := data[17]
	exchType := data[18]

	// IKEv2: version 0x20, exchange types 34-37
	if version == 0x20 && exchType >= 34 && exchType <= 37 {
		return true
	}

	// IKEv1: version 0x10
	if version == 0x10 {
		return true
	}

	return false
}

// ESPTransport handles ESP packets over UDP (NAT-T) or raw IP.
type ESPTransport struct {
	conn   net.Conn
	remote net.Addr
	natt   bool
	mu     sync.RWMutex
	log    logger.Logger
}

// ESPOptions configures ESP transport.
type ESPOptions struct {
	RemoteAddr string
	NATT       bool
	Logger     logger.Logger
}

// NewESP creates a new ESP transport.
func NewESP(opts ESPOptions) (*ESPTransport, error) {
	if opts.Logger == nil {
		opts.Logger = logger.NewNop()
	}

	// For NAT-T, use UDP
	if opts.NATT {
		remoteAddr, err := net.ResolveUDPAddr("udp", opts.RemoteAddr)
		if err != nil {
			return nil, fmt.Errorf("resolve address: %w", err)
		}

		conn, err := net.DialUDP("udp", nil, remoteAddr)
		if err != nil {
			return nil, fmt.Errorf("dial UDP: %w", err)
		}

		return &ESPTransport{
			conn:   conn,
			remote: remoteAddr,
			natt:   true,
			log:    opts.Logger,
		}, nil
	}

	// Raw IP socket for ESP (protocol 50)
	// Note: This requires root/CAP_NET_RAW
	remoteAddr, err := net.ResolveIPAddr("ip4", opts.RemoteAddr)
	if err != nil {
		return nil, fmt.Errorf("resolve address: %w", err)
	}

	conn, err := net.DialIP("ip4:50", nil, remoteAddr)
	if err != nil {
		return nil, fmt.Errorf("dial raw IP: %w", err)
	}

	return &ESPTransport{
		conn:   conn,
		remote: remoteAddr,
		natt:   false,
		log:    opts.Logger,
	}, nil
}

// Send sends an ESP packet.
func (t *ESPTransport) Send(data []byte) error {
	_, err := t.conn.Write(data)
	return err
}

// Recv receives an ESP packet.
func (t *ESPTransport) Recv(ctx context.Context) ([]byte, error) {
	deadline, ok := ctx.Deadline()
	if ok {
		t.conn.SetReadDeadline(deadline)
	}

	buf := make([]byte, 65536)
	n, err := t.conn.Read(buf)
	if err != nil {
		return nil, err
	}

	return buf[:n], nil
}

// Close closes the transport.
func (t *ESPTransport) Close() error {
	return t.conn.Close()
}

// CombinedTransport handles both IKE and ESP on the same UDP socket (NAT-T).
type CombinedTransport struct {
	conn       *net.UDPConn
	remoteAddr *net.UDPAddr
	ikeCh      chan []byte
	espCh      chan []byte
	done       chan struct{}
	closeOnce  sync.Once
	mu         sync.RWMutex
	log        logger.Logger
}

// NewCombined creates a combined IKE/ESP transport for NAT-T.
func NewCombined(localAddr, remoteAddr string, log logger.Logger) (*CombinedTransport, error) {
	if log == nil {
		log = logger.NewNop()
	}

	remote, err := net.ResolveUDPAddr("udp", remoteAddr)
	if err != nil {
		return nil, fmt.Errorf("resolve remote: %w", err)
	}

	var local *net.UDPAddr
	if localAddr != "" {
		local, err = net.ResolveUDPAddr("udp", localAddr)
		if err != nil {
			return nil, fmt.Errorf("resolve local: %w", err)
		}
	}

	conn, err := net.ListenUDP("udp", local)
	if err != nil {
		return nil, fmt.Errorf("listen: %w", err)
	}

	t := &CombinedTransport{
		conn:       conn,
		remoteAddr: remote,
		ikeCh:      make(chan []byte, 64),
		espCh:      make(chan []byte, 256),
		done:       make(chan struct{}),
		log:        log,
	}

	go t.readLoop()

	return t, nil
}

func (t *CombinedTransport) readLoop() {
	buf := make([]byte, 65536)
	for {
		n, addr, err := t.conn.ReadFromUDP(buf)
		if err != nil {
			select {
			case <-t.done:
				return
			default:
				t.log.Error("read error", "error", err)
				continue
			}
		}

		// Update remote address if needed
		t.mu.Lock()
		if t.remoteAddr.Port == 0 {
			t.remoteAddr = addr
		}
		t.mu.Unlock()

		data := make([]byte, n)
		copy(data, buf[:n])

		// Demux IKE vs ESP
		if n >= 4 && data[0] == 0 && data[1] == 0 && data[2] == 0 && data[3] == 0 {
			// Non-ESP marker - this is IKE
			select {
			case t.ikeCh <- data[4:]:
			default:
				t.log.Debug("IKE channel full")
			}
		} else {
			// ESP packet
			select {
			case t.espCh <- data:
			default:
				t.log.Debug("ESP channel full")
			}
		}
	}
}

// SendIKE sends an IKE message.
func (t *CombinedTransport) SendIKE(data []byte) error {
	// Add Non-ESP marker
	pkt := make([]byte, 4+len(data))
	copy(pkt[4:], data)

	t.mu.RLock()
	remote := t.remoteAddr
	t.mu.RUnlock()

	_, err := t.conn.WriteToUDP(pkt, remote)
	return err
}

// SendESP sends an ESP packet.
func (t *CombinedTransport) SendESP(data []byte) error {
	t.mu.RLock()
	remote := t.remoteAddr
	t.mu.RUnlock()

	_, err := t.conn.WriteToUDP(data, remote)
	return err
}

// RecvIKE receives an IKE message.
func (t *CombinedTransport) RecvIKE(ctx context.Context) ([]byte, error) {
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case data := <-t.ikeCh:
		return data, nil
	}
}

// RecvESP receives an ESP packet.
func (t *CombinedTransport) RecvESP(ctx context.Context) ([]byte, error) {
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case data := <-t.espCh:
		return data, nil
	}
}

// Close closes the transport.
func (t *CombinedTransport) Close() error {
	var err error
	t.closeOnce.Do(func() {
		close(t.done)
		err = t.conn.Close()
	})
	return err
}

// LocalAddr returns the local address.
func (t *CombinedTransport) LocalAddr() net.Addr {
	return t.conn.LocalAddr()
}

// RemoteAddr returns the remote address.
func (t *CombinedTransport) RemoteAddr() net.Addr {
	t.mu.RLock()
	defer t.mu.RUnlock()
	return t.remoteAddr
}

// SimpleIKETransport handles IKE on port 500 without NAT-T markers.
// In NAT-T mode, it also handles ESP packets on the same socket.
type SimpleIKETransport struct {
	conn       *net.UDPConn
	remoteAddr *net.UDPAddr
	recvCh     chan []byte // IKE packets
	espCh      chan []byte // ESP packets (NAT-T mode only)
	done       chan struct{}
	closeOnce  sync.Once
	natt       bool // NAT-T mode enabled
	mu         sync.RWMutex
	log        logger.Logger
}

// NewSimpleIKE creates a simple IKE transport for port 500.
func NewSimpleIKE(localAddr, remoteAddr string, log logger.Logger) (*SimpleIKETransport, error) {
	if log == nil {
		log = logger.NewNop()
	}

	remote, err := net.ResolveUDPAddr("udp", remoteAddr)
	if err != nil {
		return nil, fmt.Errorf("resolve remote: %w", err)
	}

	var local *net.UDPAddr
	if localAddr != "" {
		local, err = net.ResolveUDPAddr("udp", localAddr)
		if err != nil {
			return nil, fmt.Errorf("resolve local: %w", err)
		}
	}

	conn, err := net.ListenUDP("udp", local)
	if err != nil {
		return nil, fmt.Errorf("listen: %w", err)
	}

	t := &SimpleIKETransport{
		conn:       conn,
		remoteAddr: remote,
		recvCh:     make(chan []byte, 64),
		espCh:      make(chan []byte, 256), // ESP packets when in NAT-T mode
		done:       make(chan struct{}),
		log:        log,
	}

	go t.readLoop()

	return t, nil
}

func (t *SimpleIKETransport) readLoop() {
	buf := make([]byte, 65536)
	for {
		n, addr, err := t.conn.ReadFromUDP(buf)
		if err != nil {
			select {
			case <-t.done:
				return
			default:
				t.log.Error("read error", "error", err)
				continue
			}
		}

		t.log.Debug("raw UDP packet received", "from", addr, "len", n)

		t.mu.RLock()
		remoteIP := t.remoteAddr.IP
		natt := t.natt
		t.mu.RUnlock()

		// Verify source IP (port may differ if NAT-T)
		if addr.IP.Equal(remoteIP) {
			data := make([]byte, n)
			copy(data, buf[:n])

			// In NAT-T mode, demux IKE vs ESP packets
			if natt && n >= 4 {
				// Check for Non-ESP marker (4 zero bytes at start) = IKE packet
				if data[0] == 0 && data[1] == 0 && data[2] == 0 && data[3] == 0 {
					// IKE packet - strip marker
					data = data[4:]
					select {
					case t.recvCh <- data:
						t.log.Debug("queued IKE packet", "len", len(data))
					default:
						t.log.Debug("IKE channel full")
					}
				} else {
					// ESP packet (starts with non-zero SPI)
					select {
					case t.espCh <- data:
						t.log.Debug("queued ESP packet", "len", len(data))
					default:
						t.log.Debug("ESP channel full")
					}
				}
			} else {
				// Non-NAT-T mode or unknown - treat as IKE
				select {
				case t.recvCh <- data:
					t.log.Debug("queued IKE packet", "len", len(data))
				default:
					t.log.Debug("IKE channel full")
				}
			}
		} else {
			t.log.Debug("ignored packet from unknown source", "from", addr)
		}
	}
}

// Send sends an IKE message.
func (t *SimpleIKETransport) Send(data []byte) error {
	t.mu.RLock()
	remote := t.remoteAddr
	natt := t.natt
	t.mu.RUnlock()

	// For NAT-T, prepend 4 zero bytes (Non-ESP marker)
	if natt {
		t.log.Debug("adding non-ESP marker for NAT-T", "orig_len", len(data))
		nattData := make([]byte, 4+len(data))
		copy(nattData[4:], data)
		data = nattData
	}

	t.log.Debug("sending UDP packet", "local", t.conn.LocalAddr(), "remote", remote, "len", len(data), "natt", natt)
	_, err := t.conn.WriteToUDP(data, remote)
	return err
}

// Recv receives an IKE message.
func (t *SimpleIKETransport) Recv(ctx context.Context) ([]byte, net.Addr, error) {
	select {
	case <-ctx.Done():
		return nil, nil, ctx.Err()
	case data := <-t.recvCh:
		return data, t.remoteAddr, nil
	}
}

// LocalAddr returns the local address.
func (t *SimpleIKETransport) LocalAddr() net.Addr {
	return t.conn.LocalAddr()
}

// RemoteAddr returns the remote address.
func (t *SimpleIKETransport) RemoteAddr() net.Addr {
	t.mu.RLock()
	defer t.mu.RUnlock()
	return t.remoteAddr
}

// SetRemoteAddr sets the remote address.
func (t *SimpleIKETransport) SetRemoteAddr(addr net.Addr) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if udpAddr, ok := addr.(*net.UDPAddr); ok {
		t.remoteAddr = udpAddr
	}
}

// Close closes the transport.
func (t *SimpleIKETransport) Close() error {
	var err error
	t.closeOnce.Do(func() {
		close(t.done)
		err = t.conn.Close()
	})
	return err
}

// EnableNATT enables NAT-T mode and optionally switches to port 4500.
func (t *SimpleIKETransport) EnableNATT() {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.natt = true

	// Switch to port 4500 if currently on 500
	if t.remoteAddr != nil && t.remoteAddr.Port == 500 {
		t.log.Info("enabling NAT-T, switching to port 4500")
		t.remoteAddr.Port = 4500
	}
}

// EnableNATTNoPortSwitch enables NAT-T mode without switching ports.
// Some servers support NAT-T markers on port 500.
func (t *SimpleIKETransport) EnableNATTNoPortSwitch() {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.natt = true
	t.log.Info("enabling NAT-T mode (keeping current port)")
}

// IsNATT returns whether NAT-T mode is enabled.
func (t *SimpleIKETransport) IsNATT() bool {
	t.mu.RLock()
	defer t.mu.RUnlock()
	return t.natt
}

// SendESP sends an ESP packet (NAT-T mode only).
// ESP packets are sent directly without non-ESP marker.
func (t *SimpleIKETransport) SendESP(data []byte) error {
	t.mu.RLock()
	remote := t.remoteAddr
	t.mu.RUnlock()

	_, err := t.conn.WriteToUDP(data, remote)
	if err != nil {
		return err
	}
	t.log.Debug("sent ESP packet", "len", len(data))
	return nil
}

// RecvESP receives an ESP packet (NAT-T mode only).
func (t *SimpleIKETransport) RecvESP(ctx context.Context) ([]byte, error) {
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case data := <-t.espCh:
		return data, nil
	}
}
