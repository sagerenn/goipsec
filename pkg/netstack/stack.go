// Package netstack provides gvisor netstack integration for userspace networking.
package netstack

import (
	"bytes"
	"context"
	"fmt"
	"net"
	"sync"
	"time"

	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv6"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
	"gvisor.dev/gvisor/pkg/waiter"

	"github.com/sagerenn/goipsec/internal/logger"
)

const (
	// DefaultMTU is the default MTU for the tunnel interface.
	DefaultMTU = 1400
	// ChannelSize is the size of the packet channel.
	ChannelSize = 512
)

// TunnelStack wraps gvisor netstack for IPsec tunnel traffic.
type TunnelStack struct {
	stack     *stack.Stack
	endpoint  *channel.Endpoint
	nicID     tcpip.NICID
	localAddr tcpip.Address
	dnsAddrs  []tcpip.Address
	mtu       uint32

	// Outbound packets channel
	outboundCh chan []byte

	// Shutdown
	done   chan struct{}
	closed bool
	mu     sync.RWMutex

	log logger.Logger
}

// Options configures the tunnel stack.
type Options struct {
	LocalIP    net.IP
	PrefixLen  int
	MTU        uint32
	DNSServers []net.IP
	Logger     logger.Logger
}

// New creates a new tunnel stack.
func New(opts Options) (*TunnelStack, error) {
	if opts.MTU == 0 {
		opts.MTU = DefaultMTU
	}
	if opts.Logger == nil {
		opts.Logger = logger.NewNop()
	}

	ts := &TunnelStack{
		nicID:      1,
		mtu:        opts.MTU,
		outboundCh: make(chan []byte, ChannelSize),
		done:       make(chan struct{}),
		log:        opts.Logger,
	}

	// Create gvisor stack
	s := stack.New(stack.Options{
		NetworkProtocols: []stack.NetworkProtocolFactory{
			ipv4.NewProtocol,
			ipv6.NewProtocol,
		},
		TransportProtocols: []stack.TransportProtocolFactory{
			tcp.NewProtocol,
			udp.NewProtocol,
		},
		HandleLocal: true,
	})
	ts.stack = s

	// Create channel endpoint
	ep := channel.New(ChannelSize, opts.MTU, "")
	ts.endpoint = ep

	// Create NIC
	if err := s.CreateNIC(ts.nicID, ep); err != nil {
		return nil, fmt.Errorf("create NIC: %v", err)
	}

	// Add IP address
	if opts.LocalIP != nil {
		var addr tcpip.Address
		var protoNum tcpip.NetworkProtocolNumber

		if ip4 := opts.LocalIP.To4(); ip4 != nil {
			addr = tcpip.AddrFromSlice(ip4)
			protoNum = ipv4.ProtocolNumber
		} else {
			addr = tcpip.AddrFromSlice(opts.LocalIP)
			protoNum = ipv6.ProtocolNumber
		}

		protoAddr := tcpip.ProtocolAddress{
			Protocol: protoNum,
			AddressWithPrefix: tcpip.AddressWithPrefix{
				Address:   addr,
				PrefixLen: opts.PrefixLen,
			},
		}

		if err := s.AddProtocolAddress(ts.nicID, protoAddr, stack.AddressProperties{}); err != nil {
			return nil, fmt.Errorf("add address: %v", err)
		}

		ts.localAddr = addr
	}

	// Set default route through tunnel
	s.SetRouteTable([]tcpip.Route{
		{
			Destination: header.IPv4EmptySubnet,
			NIC:         ts.nicID,
		},
		{
			Destination: header.IPv6EmptySubnet,
			NIC:         ts.nicID,
		},
	})

	// Store DNS servers
	for _, dns := range opts.DNSServers {
		if ip4 := dns.To4(); ip4 != nil {
			ts.dnsAddrs = append(ts.dnsAddrs, tcpip.AddrFromSlice(ip4))
		} else {
			ts.dnsAddrs = append(ts.dnsAddrs, tcpip.AddrFromSlice(dns))
		}
	}

	// Start outbound reader
	go ts.readOutbound()

	// Log DNS servers
	var dnsStrings []string
	for _, dns := range opts.DNSServers {
		dnsStrings = append(dnsStrings, dns.String())
	}
	ts.log.Info("tunnel stack created",
		"local_ip", opts.LocalIP,
		"mtu", opts.MTU,
		"dns_servers", dnsStrings,
	)

	return ts, nil
}

// readOutbound reads packets from the endpoint and sends to outbound channel.
func (ts *TunnelStack) readOutbound() {
	for {
		pkt := ts.endpoint.ReadContext(context.Background())
		if pkt == nil {
			return
		}

		// Convert to bytes
		data := pkt.ToView().AsSlice()
		dataCopy := make([]byte, len(data))
		copy(dataCopy, data)
		pkt.DecRef()

		select {
		case ts.outboundCh <- dataCopy:
		case <-ts.done:
			return
		default:
			// Channel full, drop packet
			ts.log.Debug("outbound channel full, dropping packet")
		}
	}
}

// ReadOutbound reads an outbound IP packet from the stack.
func (ts *TunnelStack) ReadOutbound(ctx context.Context) ([]byte, error) {
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-ts.done:
		return nil, fmt.Errorf("stack closed")
	case pkt := <-ts.outboundCh:
		return pkt, nil
	}
}

// InjectInbound injects a decrypted IP packet into the stack.
func (ts *TunnelStack) InjectInbound(packet []byte) error {
	if len(packet) < 1 {
		return fmt.Errorf("empty packet")
	}

	// Determine protocol from IP version
	version := packet[0] >> 4
	var proto tcpip.NetworkProtocolNumber

	switch version {
	case 4:
		proto = ipv4.ProtocolNumber
	case 6:
		proto = ipv6.ProtocolNumber
	default:
		return fmt.Errorf("unknown IP version: %d", version)
	}

	// Create packet buffer
	pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{
		Payload: buffer.MakeWithData(packet),
	})
	defer pkt.DecRef()

	// Inject into stack
	ts.endpoint.InjectInbound(proto, pkt)

	return nil
}

// DialTCP creates a TCP connection through the tunnel.
func (ts *TunnelStack) DialTCP(ctx context.Context, addr net.Addr) (net.Conn, error) {
	tcpAddr, ok := addr.(*net.TCPAddr)
	if !ok {
		// Try to resolve
		if s, ok := addr.(interface{ String() string }); ok {
			resolved, err := net.ResolveTCPAddr("tcp", s.String())
			if err != nil {
				return nil, fmt.Errorf("resolve address: %w", err)
			}
			tcpAddr = resolved
		} else {
			return nil, fmt.Errorf("invalid address type: %T", addr)
		}
	}

	fullAddr := tcpip.FullAddress{
		Port: uint16(tcpAddr.Port),
	}

	if ip4 := tcpAddr.IP.To4(); ip4 != nil {
		fullAddr.Addr = tcpip.AddrFromSlice(ip4)
	} else {
		fullAddr.Addr = tcpip.AddrFromSlice(tcpAddr.IP)
	}

	return ts.dialTCP(ctx, fullAddr)
}

// DialTCPAddr dials a TCP address through the tunnel.
func (ts *TunnelStack) DialTCPAddr(ctx context.Context, addr tcpip.FullAddress) (net.Conn, error) {
	return ts.dialTCP(ctx, addr)
}

func (ts *TunnelStack) dialTCP(ctx context.Context, addr tcpip.FullAddress) (net.Conn, error) {
	var wq waiter.Queue
	ep, err := ts.stack.NewEndpoint(tcp.ProtocolNumber, ipv4.ProtocolNumber, &wq)
	if err != nil {
		return nil, fmt.Errorf("create endpoint: %v", err)
	}

	// Set socket options
	ep.SocketOptions().SetKeepAlive(true)

	// Connect with timeout
	waitEntry, notifyCh := waiter.NewChannelEntry(waiter.WritableEvents)
	wq.EventRegister(&waitEntry)
	defer wq.EventUnregister(&waitEntry)

	err = ep.Connect(addr)
	if _, ok := err.(*tcpip.ErrConnectStarted); ok {
		select {
		case <-ctx.Done():
			ep.Close()
			return nil, ctx.Err()
		case <-notifyCh:
			err = ep.LastError()
		}
	}

	if err != nil {
		ep.Close()
		return nil, fmt.Errorf("connect: %v", err)
	}

	return &tcpConn{
		ep: ep,
		wq: &wq,
	}, nil
}

// Close closes the tunnel stack.
func (ts *TunnelStack) Close() error {
	ts.mu.Lock()
	defer ts.mu.Unlock()

	if ts.closed {
		return nil
	}

	ts.closed = true
	close(ts.done)
	ts.stack.Close()
	ts.endpoint.Close()

	return nil
}

// LocalAddr returns the local IP address.
func (ts *TunnelStack) LocalAddr() net.IP {
	return ts.localAddr.AsSlice()
}

// DNS returns the configured DNS servers.
func (ts *TunnelStack) DNS() []net.IP {
	var ips []net.IP
	for _, addr := range ts.dnsAddrs {
		ips = append(ips, net.IP(addr.AsSlice()))
	}
	return ips
}

// tcpConn wraps a gvisor TCP endpoint as net.Conn.
type tcpConn struct {
	ep tcpip.Endpoint
	wq *waiter.Queue

	readDeadline  time.Time
	writeDeadline time.Time
}

func (c *tcpConn) Read(b []byte) (int, error) {
	waitEntry, notifyCh := waiter.NewChannelEntry(waiter.ReadableEvents)
	c.wq.EventRegister(&waitEntry)
	defer c.wq.EventUnregister(&waitEntry)

	for {
		w := tcpip.SliceWriter(b)
		res, err := c.ep.Read(&w, tcpip.ReadOptions{})
		if err != nil {
			if _, ok := err.(*tcpip.ErrWouldBlock); ok {
				select {
				case <-notifyCh:
					continue
				case <-time.After(time.Until(c.readDeadline)):
					if !c.readDeadline.IsZero() {
						return 0, context.DeadlineExceeded
					}
					continue
				}
			}
			return 0, fmt.Errorf("read: %v", err)
		}
		return res.Count, nil
	}
}

func (c *tcpConn) Write(b []byte) (int, error) {
	waitEntry, notifyCh := waiter.NewChannelEntry(waiter.WritableEvents)
	c.wq.EventRegister(&waitEntry)
	defer c.wq.EventUnregister(&waitEntry)

	var written int
	for written < len(b) {
		r := bytes.NewReader(b[written:])
		n, err := c.ep.Write(r, tcpip.WriteOptions{})
		if err != nil {
			if _, ok := err.(*tcpip.ErrWouldBlock); ok {
				select {
				case <-notifyCh:
					continue
				case <-time.After(time.Until(c.writeDeadline)):
					if !c.writeDeadline.IsZero() {
						return written, context.DeadlineExceeded
					}
					continue
				}
			}
			return written, fmt.Errorf("write: %v", err)
		}
		written += int(n)
	}
	return written, nil
}

func (c *tcpConn) Close() error {
	c.ep.Close()
	return nil
}

func (c *tcpConn) LocalAddr() net.Addr {
	addr, _ := c.ep.GetLocalAddress()
	return &net.TCPAddr{
		IP:   net.IP(addr.Addr.AsSlice()),
		Port: int(addr.Port),
	}
}

func (c *tcpConn) RemoteAddr() net.Addr {
	addr, _ := c.ep.GetRemoteAddress()
	return &net.TCPAddr{
		IP:   net.IP(addr.Addr.AsSlice()),
		Port: int(addr.Port),
	}
}

func (c *tcpConn) SetDeadline(t time.Time) error {
	c.readDeadline = t
	c.writeDeadline = t
	return nil
}

func (c *tcpConn) SetReadDeadline(t time.Time) error {
	c.readDeadline = t
	return nil
}

func (c *tcpConn) SetWriteDeadline(t time.Time) error {
	c.writeDeadline = t
	return nil
}

// DialUDP creates a UDP connection through the tunnel.
func (ts *TunnelStack) DialUDP(ctx context.Context, addr net.Addr) (net.Conn, error) {
	udpAddr, ok := addr.(*net.UDPAddr)
	if !ok {
		// Try to resolve
		if s, ok := addr.(interface{ String() string }); ok {
			resolved, err := net.ResolveUDPAddr("udp", s.String())
			if err != nil {
				return nil, fmt.Errorf("resolve address: %w", err)
			}
			udpAddr = resolved
		} else {
			return nil, fmt.Errorf("invalid address type: %T", addr)
		}
	}

	fullAddr := tcpip.FullAddress{
		Port: uint16(udpAddr.Port),
	}

	if ip4 := udpAddr.IP.To4(); ip4 != nil {
		fullAddr.Addr = tcpip.AddrFromSlice(ip4)
	} else {
		fullAddr.Addr = tcpip.AddrFromSlice(udpAddr.IP)
	}

	return ts.dialUDP(ctx, fullAddr)
}

// DialUDPAddr dials a UDP address through the tunnel.
func (ts *TunnelStack) DialUDPAddr(ctx context.Context, addr tcpip.FullAddress) (net.Conn, error) {
	return ts.dialUDP(ctx, addr)
}

func (ts *TunnelStack) dialUDP(ctx context.Context, addr tcpip.FullAddress) (net.Conn, error) {
	var wq waiter.Queue
	ep, err := ts.stack.NewEndpoint(udp.ProtocolNumber, ipv4.ProtocolNumber, &wq)
	if err != nil {
		return nil, fmt.Errorf("create endpoint: %v", err)
	}

	// Connect (for UDP, this just sets the remote address)
	err = ep.Connect(addr)
	if err != nil {
		ep.Close()
		return nil, fmt.Errorf("connect: %v", err)
	}

	return &udpConn{
		ep:         ep,
		wq:         &wq,
		remoteAddr: addr,
	}, nil
}

// udpConn wraps a gvisor UDP endpoint as net.Conn.
type udpConn struct {
	ep         tcpip.Endpoint
	wq         *waiter.Queue
	remoteAddr tcpip.FullAddress

	readDeadline  time.Time
	writeDeadline time.Time
}

func (c *udpConn) Read(b []byte) (int, error) {
	waitEntry, notifyCh := waiter.NewChannelEntry(waiter.ReadableEvents)
	c.wq.EventRegister(&waitEntry)
	defer c.wq.EventUnregister(&waitEntry)

	for {
		w := tcpip.SliceWriter(b)
		res, err := c.ep.Read(&w, tcpip.ReadOptions{})
		if err != nil {
			if _, ok := err.(*tcpip.ErrWouldBlock); ok {
				// Wait with deadline
				var timeout <-chan time.Time
				if !c.readDeadline.IsZero() {
					remaining := time.Until(c.readDeadline)
					if remaining <= 0 {
						return 0, context.DeadlineExceeded
					}
					timeout = time.After(remaining)
				}
				select {
				case <-notifyCh:
					continue
				case <-timeout:
					return 0, context.DeadlineExceeded
				}
			}
			return 0, fmt.Errorf("read: %v", err)
		}
		return res.Count, nil
	}
}

func (c *udpConn) Write(b []byte) (int, error) {
	waitEntry, notifyCh := waiter.NewChannelEntry(waiter.WritableEvents)
	c.wq.EventRegister(&waitEntry)
	defer c.wq.EventUnregister(&waitEntry)

	for {
		r := bytes.NewReader(b)
		n, err := c.ep.Write(r, tcpip.WriteOptions{})
		if err != nil {
			if _, ok := err.(*tcpip.ErrWouldBlock); ok {
				// Wait with deadline
				var timeout <-chan time.Time
				if !c.writeDeadline.IsZero() {
					remaining := time.Until(c.writeDeadline)
					if remaining <= 0 {
						return 0, context.DeadlineExceeded
					}
					timeout = time.After(remaining)
				}
				select {
				case <-notifyCh:
					continue
				case <-timeout:
					return 0, context.DeadlineExceeded
				}
			}
			return 0, fmt.Errorf("write: %v", err)
		}
		return int(n), nil
	}
}

func (c *udpConn) Close() error {
	c.ep.Close()
	return nil
}

func (c *udpConn) LocalAddr() net.Addr {
	addr, _ := c.ep.GetLocalAddress()
	return &net.UDPAddr{
		IP:   net.IP(addr.Addr.AsSlice()),
		Port: int(addr.Port),
	}
}

func (c *udpConn) RemoteAddr() net.Addr {
	return &net.UDPAddr{
		IP:   net.IP(c.remoteAddr.Addr.AsSlice()),
		Port: int(c.remoteAddr.Port),
	}
}

func (c *udpConn) SetDeadline(t time.Time) error {
	c.readDeadline = t
	c.writeDeadline = t
	return nil
}

func (c *udpConn) SetReadDeadline(t time.Time) error {
	c.readDeadline = t
	return nil
}

func (c *udpConn) SetWriteDeadline(t time.Time) error {
	c.writeDeadline = t
	return nil
}
