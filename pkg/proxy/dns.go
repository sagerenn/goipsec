package proxy

import (
	"context"
	"encoding/binary"
	"fmt"
	"net"
	"strings"
	"sync"
	"time"

	"github.com/sagerenn/goipsec/internal/logger"
)

// DNSResolver handles DNS resolution through the VPN tunnel.
type DNSResolver struct {
	servers []string
	dialer  func(ctx context.Context, network, addr string) (net.Conn, error)
	cache   *dnsCache
	log     logger.Logger
}

// DNSResolverOptions configures the DNS resolver.
type DNSResolverOptions struct {
	Servers    []string
	Dialer     func(ctx context.Context, network, addr string) (net.Conn, error)
	CacheTTL   time.Duration
	Logger     logger.Logger
}

// NewDNSResolver creates a new DNS resolver.
func NewDNSResolver(opts DNSResolverOptions) *DNSResolver {
	if opts.CacheTTL == 0 {
		opts.CacheTTL = 5 * time.Minute
	}
	if opts.Logger == nil {
		opts.Logger = logger.NewNop()
	}

	servers := opts.Servers
	if len(servers) == 0 {
		servers = []string{"8.8.8.8:53", "8.8.4.4:53"}
	}

	// Ensure port is specified
	for i, s := range servers {
		if !strings.Contains(s, ":") {
			servers[i] = s + ":53"
		}
	}

	return &DNSResolver{
		servers: servers,
		dialer:  opts.Dialer,
		cache:   newDNSCache(opts.CacheTTL),
		log:     opts.Logger,
	}
}

// Resolve resolves a hostname to IP addresses through the tunnel.
func (r *DNSResolver) Resolve(ctx context.Context, host string) ([]net.IP, error) {
	// Check if it's already an IP
	if ip := net.ParseIP(host); ip != nil {
		return []net.IP{ip}, nil
	}

	// Check cache
	if ips, ok := r.cache.get(host); ok {
		return ips, nil
	}

	// Query DNS servers
	var lastErr error
	for _, server := range r.servers {
		ips, err := r.queryDNS(ctx, server, host)
		if err != nil {
			lastErr = err
			r.log.Debug("DNS query failed", "server", server, "host", host, "error", err)
			continue
		}

		if len(ips) > 0 {
			r.cache.set(host, ips)
			return ips, nil
		}
	}

	if lastErr != nil {
		return nil, lastErr
	}
	return nil, fmt.Errorf("no addresses found for %s", host)
}

func (r *DNSResolver) queryDNS(ctx context.Context, server, host string) ([]net.IP, error) {
	// Build DNS query
	query := buildDNSQuery(host)

	r.log.Debug("DNS query", "server", server, "host", host)

	// Connect to DNS server through tunnel
	var conn net.Conn
	var err error

	if r.dialer != nil {
		r.log.Debug("using tunnel dialer for DNS")
		conn, err = r.dialer(ctx, "udp", server)
	} else {
		r.log.Debug("using system dialer for DNS")
		var d net.Dialer
		conn, err = d.DialContext(ctx, "udp", server)
	}
	if err != nil {
		return nil, fmt.Errorf("connect to DNS: %w", err)
	}
	defer conn.Close()

	r.log.Debug("DNS connection established", "local", conn.LocalAddr(), "remote", conn.RemoteAddr())

	// Set deadline
	if deadline, ok := ctx.Deadline(); ok {
		conn.SetDeadline(deadline)
	} else {
		conn.SetDeadline(time.Now().Add(5 * time.Second))
	}

	// Send query
	if _, err := conn.Write(query); err != nil {
		return nil, fmt.Errorf("send DNS query: %w", err)
	}

	r.log.Debug("DNS query sent", "len", len(query))

	// Read response
	resp := make([]byte, 512)
	n, err := conn.Read(resp)
	if err != nil {
		return nil, fmt.Errorf("read DNS response: %w", err)
	}

	r.log.Debug("DNS response received", "len", n)

	// Parse response
	return parseDNSResponse(resp[:n])
}

// buildDNSQuery builds a simple A record query.
func buildDNSQuery(host string) []byte {
	// DNS header
	buf := make([]byte, 12)
	binary.BigEndian.PutUint16(buf[0:2], 0x1234) // Transaction ID
	binary.BigEndian.PutUint16(buf[2:4], 0x0100) // Flags: standard query
	binary.BigEndian.PutUint16(buf[4:6], 1)      // Questions: 1
	binary.BigEndian.PutUint16(buf[6:8], 0)      // Answers: 0
	binary.BigEndian.PutUint16(buf[8:10], 0)     // Authority: 0
	binary.BigEndian.PutUint16(buf[10:12], 0)    // Additional: 0

	// Question section
	parts := strings.Split(host, ".")
	for _, part := range parts {
		buf = append(buf, byte(len(part)))
		buf = append(buf, []byte(part)...)
	}
	buf = append(buf, 0) // End of name

	// Query type (A) and class (IN)
	buf = append(buf, 0, 1) // Type A
	buf = append(buf, 0, 1) // Class IN

	return buf
}

// parseDNSResponse parses DNS response and extracts IP addresses.
func parseDNSResponse(data []byte) ([]net.IP, error) {
	if len(data) < 12 {
		return nil, fmt.Errorf("DNS response too short")
	}

	// Check response code
	flags := binary.BigEndian.Uint16(data[2:4])
	rcode := flags & 0x000F
	if rcode != 0 {
		return nil, fmt.Errorf("DNS error: rcode=%d", rcode)
	}

	// Get answer count
	ancount := binary.BigEndian.Uint16(data[6:8])
	if ancount == 0 {
		return nil, nil
	}

	// Skip question section
	offset := 12
	for data[offset] != 0 {
		offset += int(data[offset]) + 1
		if offset >= len(data) {
			return nil, fmt.Errorf("malformed DNS response")
		}
	}
	offset += 5 // null byte + type + class

	// Parse answers
	var ips []net.IP
	for i := 0; i < int(ancount); i++ {
		if offset >= len(data) {
			break
		}

		// Skip name (may be compressed)
		if data[offset]&0xC0 == 0xC0 {
			offset += 2 // Compressed pointer
		} else {
			for data[offset] != 0 {
				offset += int(data[offset]) + 1
				if offset >= len(data) {
					return ips, nil
				}
			}
			offset++
		}

		if offset+10 > len(data) {
			break
		}

		qtype := binary.BigEndian.Uint16(data[offset : offset+2])
		// qclass := binary.BigEndian.Uint16(data[offset+2 : offset+4])
		// ttl := binary.BigEndian.Uint32(data[offset+4 : offset+8])
		rdlength := binary.BigEndian.Uint16(data[offset+8 : offset+10])
		offset += 10

		if offset+int(rdlength) > len(data) {
			break
		}

		// Type A (IPv4)
		if qtype == 1 && rdlength == 4 {
			ip := net.IP(data[offset : offset+4])
			ips = append(ips, ip)
		}

		// Type AAAA (IPv6)
		if qtype == 28 && rdlength == 16 {
			ip := net.IP(data[offset : offset+16])
			ips = append(ips, ip)
		}

		offset += int(rdlength)
	}

	return ips, nil
}

// dnsCache provides simple DNS caching.
type dnsCache struct {
	entries map[string]*dnsCacheEntry
	ttl     time.Duration
	mu      sync.RWMutex
}

type dnsCacheEntry struct {
	ips     []net.IP
	expires time.Time
}

func newDNSCache(ttl time.Duration) *dnsCache {
	return &dnsCache{
		entries: make(map[string]*dnsCacheEntry),
		ttl:     ttl,
	}
}

func (c *dnsCache) get(host string) ([]net.IP, bool) {
	c.mu.RLock()
	defer c.mu.RUnlock()

	entry, ok := c.entries[host]
	if !ok || time.Now().After(entry.expires) {
		return nil, false
	}
	return entry.ips, true
}

func (c *dnsCache) set(host string, ips []net.IP) {
	c.mu.Lock()
	defer c.mu.Unlock()

	c.entries[host] = &dnsCacheEntry{
		ips:     ips,
		expires: time.Now().Add(c.ttl),
	}
}

// ResolveContext implements socks5.NameResolver interface.
type ResolveContext struct {
	Resolver *DNSResolver
}

// Resolve implements the SOCKS5 name resolver interface.
func (r *ResolveContext) Resolve(ctx context.Context, name string) (context.Context, net.IP, error) {
	ips, err := r.Resolver.Resolve(ctx, name)
	if err != nil {
		return ctx, nil, err
	}
	if len(ips) == 0 {
		return ctx, nil, fmt.Errorf("no addresses found for %s", name)
	}
	return ctx, ips[0], nil
}
