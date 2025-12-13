// Package proxy provides SOCKS5 proxy server that routes through the IPsec tunnel.
package proxy

import (
	"context"
	"fmt"
	"net"
	"sync"
	"time"

	"github.com/things-go/go-socks5"

	"github.com/sagerenn/goipsec/internal/logger"
	"github.com/sagerenn/goipsec/pkg/netstack"
)

// Server wraps a SOCKS5 server that routes through the tunnel.
type Server struct {
	server   *socks5.Server
	listener net.Listener
	stack    *netstack.TunnelStack
	config   Config
	log      logger.Logger

	mu     sync.RWMutex
	closed bool
}

// Config configures the SOCKS5 server.
type Config struct {
	// ListenAddr is the address to listen on (e.g., "127.0.0.1:1080")
	ListenAddr string

	// Username and Password for SOCKS5 authentication (optional)
	Username string
	Password string

	// ConnectTimeout is the timeout for establishing connections through tunnel
	ConnectTimeout time.Duration

	// Logger for logging
	Logger logger.Logger
}

// DefaultConfig returns a default configuration.
func DefaultConfig() Config {
	return Config{
		ListenAddr:     "127.0.0.1:1080",
		ConnectTimeout: 30 * time.Second,
	}
}

// New creates a new SOCKS5 proxy server.
func New(stack *netstack.TunnelStack, cfg Config) (*Server, error) {
	if cfg.Logger == nil {
		cfg.Logger = logger.NewNop()
	}
	if cfg.ConnectTimeout == 0 {
		cfg.ConnectTimeout = 30 * time.Second
	}

	s := &Server{
		stack:  stack,
		config: cfg,
		log:    cfg.Logger,
	}

	// Build SOCKS5 server options
	opts := []socks5.Option{
		// Custom dialer that routes through the tunnel stack
		socks5.WithDial(s.dialThroughTunnel),

		// Custom resolver using tunnel DNS
		socks5.WithResolver(&tunnelResolver{
			stack:   stack,
			log:     cfg.Logger,
			timeout: 10 * time.Second,
		}),

		// Custom logger
		socks5.WithLogger(&socks5Logger{log: cfg.Logger}),
	}

	// Add authentication if configured
	if cfg.Username != "" {
		opts = append(opts, socks5.WithCredential(
			socks5.StaticCredentials{
				cfg.Username: cfg.Password,
			},
		))
	}

	// Create SOCKS5 server
	server := socks5.NewServer(opts...)
	s.server = server

	return s, nil
}

// dialThroughTunnel dials connections through the IPsec tunnel.
func (s *Server) dialThroughTunnel(ctx context.Context, network, addr string) (net.Conn, error) {
	// Parse address
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, fmt.Errorf("invalid address %q: %w", addr, err)
	}

	// Resolve hostname if needed
	ip := net.ParseIP(host)
	if ip == nil {
		// Need to resolve through tunnel
		resolved, err := s.resolveHost(ctx, host)
		if err != nil {
			return nil, fmt.Errorf("resolve %s: %w", host, err)
		}
		ip = resolved
	}

	s.log.Debug("dialing through tunnel",
		"host", host,
		"ip", ip,
		"port", port,
	)

	// Create address for tunnel stack
	tcpAddr := &net.TCPAddr{
		IP: ip,
	}
	fmt.Sscanf(port, "%d", &tcpAddr.Port)

	// Apply timeout
	dialCtx := ctx
	if s.config.ConnectTimeout > 0 {
		var cancel context.CancelFunc
		dialCtx, cancel = context.WithTimeout(ctx, s.config.ConnectTimeout)
		defer cancel()
	}

	// Dial through tunnel stack
	conn, err := s.stack.DialTCP(dialCtx, tcpAddr)
	if err != nil {
		return nil, fmt.Errorf("dial %s: %w", addr, err)
	}

	s.log.Info("connection established through tunnel",
		"remote", addr,
	)

	return conn, nil
}

// resolveHost resolves a hostname using the tunnel's DNS.
func (s *Server) resolveHost(ctx context.Context, host string) (net.IP, error) {
	// Get DNS servers from tunnel stack
	dnsServers := s.stack.DNS()
	s.log.Debug("resolving host", "host", host, "dns_count", len(dnsServers))

	if len(dnsServers) == 0 {
		s.log.Debug("no VPN DNS servers, using system resolver")
		// Fall back to system resolver
		addrs, err := net.DefaultResolver.LookupIP(ctx, "ip4", host)
		if err != nil {
			return nil, err
		}
		if len(addrs) == 0 {
			return nil, fmt.Errorf("no addresses for %s", host)
		}
		return addrs[0], nil
	}

	// Use DNS resolver with tunnel DNS servers
	var servers []string
	for _, ip := range dnsServers {
		servers = append(servers, ip.String()+":53")
	}
	s.log.Debug("using VPN DNS servers", "servers", servers)

	resolver := NewDNSResolver(DNSResolverOptions{
		Servers: servers,
		Dialer: func(ctx context.Context, network, addr string) (net.Conn, error) {
			// Route DNS through tunnel using UDP
			if network == "udp" {
				udpAddr, err := net.ResolveUDPAddr("udp", addr)
				if err != nil {
					return nil, fmt.Errorf("resolve UDP addr: %w", err)
				}
				return s.stack.DialUDP(ctx, udpAddr)
			}
			// TCP DNS fallback
			tcpAddr, err := net.ResolveTCPAddr("tcp", addr)
			if err != nil {
				return nil, fmt.Errorf("resolve TCP addr: %w", err)
			}
			return s.stack.DialTCP(ctx, tcpAddr)
		},
		Logger: s.log,
	})

	ips, err := resolver.Resolve(ctx, host)
	if err != nil {
		return nil, err
	}
	if len(ips) == 0 {
		return nil, fmt.Errorf("no addresses for %s", host)
	}
	return ips[0], nil
}

// Start starts the SOCKS5 server.
func (s *Server) Start() error {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return fmt.Errorf("server closed")
	}

	listener, err := net.Listen("tcp", s.config.ListenAddr)
	if err != nil {
		s.mu.Unlock()
		return fmt.Errorf("listen: %w", err)
	}
	s.listener = listener
	s.mu.Unlock()

	s.log.Info("SOCKS5 proxy started",
		"addr", s.config.ListenAddr,
	)

	// Run server in goroutine
	go func() {
		if err := s.server.Serve(listener); err != nil {
			s.log.Error("SOCKS5 server error", "error", err)
		}
	}()

	return nil
}

// Stop stops the SOCKS5 server.
func (s *Server) Stop() error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.closed {
		return nil
	}
	s.closed = true

	if s.listener != nil {
		return s.listener.Close()
	}
	return nil
}

// Addr returns the listener address.
func (s *Server) Addr() net.Addr {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.listener != nil {
		return s.listener.Addr()
	}
	return nil
}

// tunnelResolver resolves DNS through the tunnel.
type tunnelResolver struct {
	stack   *netstack.TunnelStack
	log     logger.Logger
	timeout time.Duration
}

func (r *tunnelResolver) Resolve(ctx context.Context, name string) (context.Context, net.IP, error) {
	// Get DNS servers from tunnel stack
	dnsServers := r.stack.DNS()

	if len(dnsServers) == 0 {
		// Fall back to system resolver
		addrs, err := net.DefaultResolver.LookupIP(ctx, "ip4", name)
		if err != nil {
			return ctx, nil, err
		}
		if len(addrs) == 0 {
			return ctx, nil, fmt.Errorf("no addresses for %s", name)
		}
		r.log.Debug("resolved via system DNS", "name", name, "ip", addrs[0])
		return ctx, addrs[0], nil
	}

	// Create DNS resolver that routes through tunnel
	var servers []string
	for _, ip := range dnsServers {
		servers = append(servers, ip.String()+":53")
	}

	resolver := NewDNSResolver(DNSResolverOptions{
		Servers: servers,
		Dialer: func(ctx context.Context, network, addr string) (net.Conn, error) {
			// Route DNS through tunnel using UDP
			if network == "udp" {
				udpAddr, err := net.ResolveUDPAddr("udp", addr)
				if err != nil {
					return nil, fmt.Errorf("resolve UDP addr: %w", err)
				}
				return r.stack.DialUDP(ctx, udpAddr)
			}
			// TCP DNS fallback
			tcpAddr, err := net.ResolveTCPAddr("tcp", addr)
			if err != nil {
				return nil, fmt.Errorf("resolve TCP addr: %w", err)
			}
			return r.stack.DialTCP(ctx, tcpAddr)
		},
		Logger: r.log,
	})

	ips, err := resolver.Resolve(ctx, name)
	if err != nil {
		return ctx, nil, err
	}
	if len(ips) == 0 {
		return ctx, nil, fmt.Errorf("no addresses for %s", name)
	}

	r.log.Debug("resolved via tunnel DNS", "name", name, "ip", ips[0])
	return ctx, ips[0], nil
}

// socks5Logger adapts our logger to socks5.Logger interface.
type socks5Logger struct {
	log logger.Logger
}

func (l *socks5Logger) Errorf(format string, args ...interface{}) {
	l.log.Error(fmt.Sprintf(format, args...))
}

// ProxyDialer provides a net.Dialer-like interface that routes through SOCKS5.
type ProxyDialer struct {
	ProxyAddr string
	Username  string
	Password  string
	Timeout   time.Duration
}

// Dial dials through the SOCKS5 proxy.
func (d *ProxyDialer) Dial(network, addr string) (net.Conn, error) {
	return d.DialContext(context.Background(), network, addr)
}

// DialContext dials through the SOCKS5 proxy with context.
func (d *ProxyDialer) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	// Connect to SOCKS5 proxy
	var dialer net.Dialer
	if d.Timeout > 0 {
		dialer.Timeout = d.Timeout
	}

	conn, err := dialer.DialContext(ctx, "tcp", d.ProxyAddr)
	if err != nil {
		return nil, fmt.Errorf("connect to proxy: %w", err)
	}

	// SOCKS5 handshake
	if err := d.handshake(conn, addr); err != nil {
		conn.Close()
		return nil, fmt.Errorf("SOCKS5 handshake: %w", err)
	}

	return conn, nil
}

func (d *ProxyDialer) handshake(conn net.Conn, addr string) error {
	// Parse destination address
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		return err
	}
	var port int
	fmt.Sscanf(portStr, "%d", &port)

	// Authentication method negotiation
	var authMethod byte = 0x00 // No authentication
	if d.Username != "" {
		authMethod = 0x02 // Username/password
	}

	// Send: VER NMETHODS METHODS
	if _, err := conn.Write([]byte{0x05, 0x01, authMethod}); err != nil {
		return err
	}

	// Read: VER METHOD
	buf := make([]byte, 2)
	if _, err := conn.Read(buf); err != nil {
		return err
	}
	if buf[0] != 0x05 || buf[1] != authMethod {
		return fmt.Errorf("authentication method rejected")
	}

	// Username/password authentication if needed
	if authMethod == 0x02 {
		// Send: VER ULEN UNAME PLEN PASSWD
		authReq := []byte{0x01, byte(len(d.Username))}
		authReq = append(authReq, []byte(d.Username)...)
		authReq = append(authReq, byte(len(d.Password)))
		authReq = append(authReq, []byte(d.Password)...)

		if _, err := conn.Write(authReq); err != nil {
			return err
		}

		// Read: VER STATUS
		if _, err := conn.Read(buf); err != nil {
			return err
		}
		if buf[1] != 0x00 {
			return fmt.Errorf("authentication failed")
		}
	}

	// Send CONNECT request
	// VER CMD RSV ATYP DST.ADDR DST.PORT
	req := []byte{0x05, 0x01, 0x00}

	// Determine address type
	ip := net.ParseIP(host)
	if ip4 := ip.To4(); ip4 != nil {
		req = append(req, 0x01) // IPv4
		req = append(req, ip4...)
	} else if ip != nil {
		req = append(req, 0x04) // IPv6
		req = append(req, ip...)
	} else {
		req = append(req, 0x03) // Domain name
		req = append(req, byte(len(host)))
		req = append(req, []byte(host)...)
	}

	// Port (big-endian)
	req = append(req, byte(port>>8), byte(port))

	if _, err := conn.Write(req); err != nil {
		return err
	}

	// Read reply
	reply := make([]byte, 10)
	if _, err := conn.Read(reply); err != nil {
		return err
	}

	if reply[0] != 0x05 {
		return fmt.Errorf("invalid SOCKS version in reply")
	}
	if reply[1] != 0x00 {
		return fmt.Errorf("SOCKS error: %d", reply[1])
	}

	return nil
}
