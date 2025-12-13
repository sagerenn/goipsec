// Package l2tp provides L2TP over IPsec client implementation.
package l2tp

import (
	"context"
	"fmt"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sagerenn/goipsec/internal/logger"
	"github.com/sagerenn/goipsec/pkg/esp"
	"github.com/sagerenn/goipsec/pkg/ppp"
)

// ClientConfig holds L2TP client configuration.
type ClientConfig struct {
	// Server address
	ServerAddr string

	// L2TP settings
	Hostname   string
	VendorName string

	// PPP authentication
	Username string
	Password string

	// ESP Security Association (from IKE)
	InboundSA  *esp.SA
	OutboundSA *esp.SA

	// Logger
	Logger logger.Logger
}

// Client represents an L2TP over IPsec VPN client.
type Client struct {
	cfg ClientConfig
	log logger.Logger

	// Components
	tunnel  *Tunnel
	pppSess *ppp.Session

	// ESP processor for transport mode
	espProc *esp.L2TPProcessor
	sad     *esp.SAD

	// Network
	conn net.Conn

	// State
	running uint32
	done    chan struct{}
	wg      sync.WaitGroup

	// Assigned IP
	localIP     net.IP
	primaryDNS  net.IP
	secondaryDNS net.IP
}

// NewClient creates a new L2TP client.
func NewClient(cfg ClientConfig) *Client {
	if cfg.Logger == nil {
		cfg.Logger = logger.NewNop()
	}
	if cfg.Hostname == "" {
		cfg.Hostname = "goipsec"
	}
	if cfg.VendorName == "" {
		cfg.VendorName = "GoIPsec"
	}

	sad := esp.NewSAD()

	return &Client{
		cfg:     cfg,
		log:     cfg.Logger,
		sad:     sad,
		espProc: esp.NewL2TPProcessor(sad, cfg.Logger),
		done:    make(chan struct{}),
	}
}

// SetSAs sets the ESP Security Associations from IKE negotiation.
func (c *Client) SetSAs(inbound, outbound *esp.SA) {
	if inbound != nil {
		c.sad.AddInbound(inbound)
	}
	if outbound != nil {
		c.sad.AddOutbound(outbound)
		c.espProc.SetSA(outbound)
	}
}

// Connect establishes the L2TP/IPsec connection.
func (c *Client) Connect(ctx context.Context) error {
	if !atomic.CompareAndSwapUint32(&c.running, 0, 1) {
		return fmt.Errorf("client already running")
	}

	c.log.Info("connecting to L2TP server", "addr", c.cfg.ServerAddr)

	// Dial UDP to L2TP server (port 1701)
	conn, err := net.Dial("udp", c.cfg.ServerAddr)
	if err != nil {
		return fmt.Errorf("dial server: %w", err)
	}
	c.conn = conn

	// Create L2TP tunnel
	tunnelCfg := Config{
		ServerAddr: c.cfg.ServerAddr,
		Hostname:   c.cfg.Hostname,
		VendorName: c.cfg.VendorName,
		Logger:     c.log,
	}
	c.tunnel, err = NewTunnel(tunnelCfg)
	if err != nil {
		return fmt.Errorf("create tunnel: %w", err)
	}
	c.tunnel.SetTransport(conn)

	// Create PPP session
	pppCfg := ppp.Config{
		MRU:      1400,
		Username: c.cfg.Username,
		Password: c.cfg.Password,
		Logger:   c.log,
	}
	c.pppSess = ppp.NewSession(pppCfg)

	// Start processing goroutines
	c.wg.Add(3)
	go c.tunnelRecvLoop()
	go c.pppSendLoop()
	go c.pppRecvLoop()

	// Start L2TP tunnel
	if err := c.tunnel.Start(ctx); err != nil {
		return fmt.Errorf("start tunnel: %w", err)
	}

	// Wait for L2TP session to establish
	if err := c.waitForSession(ctx); err != nil {
		return fmt.Errorf("establish session: %w", err)
	}

	// Start PPP
	if err := c.pppSess.Start(ctx); err != nil {
		return fmt.Errorf("start PPP: %w", err)
	}

	// Wait for PPP to establish
	if err := c.waitForPPP(ctx); err != nil {
		return fmt.Errorf("establish PPP: %w", err)
	}

	// Get assigned IP
	c.localIP = c.pppSess.LocalIP()
	c.primaryDNS, c.secondaryDNS = c.pppSess.DNS()

	c.log.Info("L2TP/IPsec connection established",
		"ip", c.localIP,
		"primary_dns", c.primaryDNS,
		"secondary_dns", c.secondaryDNS,
	)

	return nil
}

func (c *Client) waitForSession(ctx context.Context) error {
	timeout := time.After(30 * time.Second)
	ticker := time.NewTicker(100 * time.Millisecond)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-timeout:
			return fmt.Errorf("timeout waiting for L2TP session")
		case <-ticker.C:
			if c.tunnel.IsSessionEstablished() {
				return nil
			}
		}
	}
}

func (c *Client) waitForPPP(ctx context.Context) error {
	timeout := time.After(30 * time.Second)
	ticker := time.NewTicker(100 * time.Millisecond)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-timeout:
			return fmt.Errorf("timeout waiting for PPP")
		case <-ticker.C:
			if c.pppSess.IsEstablished() {
				return nil
			}
		}
	}
}

// tunnelRecvLoop receives L2TP packets and forwards PPP frames to PPP session.
func (c *Client) tunnelRecvLoop() {
	defer c.wg.Done()

	ctx := context.Background()
	for {
		select {
		case <-c.done:
			return
		default:
		}

		pppFrame, err := c.tunnel.RecvPPP(ctx)
		if err != nil {
			if atomic.LoadUint32(&c.running) == 0 {
				return
			}
			continue
		}

		c.pppSess.HandleFrame(pppFrame)
	}
}

// pppSendLoop sends PPP frames through L2TP tunnel.
func (c *Client) pppSendLoop() {
	defer c.wg.Done()

	for {
		select {
		case <-c.done:
			return
		case frame := <-c.pppSess.RecvChan():
			if err := c.tunnel.SendPPP(frame); err != nil {
				c.log.Debug("failed to send PPP frame", "error", err)
			}
		}
	}
}

// pppRecvLoop handles IP packets from PPP session.
func (c *Client) pppRecvLoop() {
	defer c.wg.Done()

	for {
		select {
		case <-c.done:
			return
		case ipPkt := <-c.pppSess.IPChan():
			// Forward IP packets to netstack or application
			c.handleIPPacket(ipPkt)
		}
	}
}

func (c *Client) handleIPPacket(pkt []byte) {
	// This would forward to netstack in a full implementation
	c.log.Debug("received IP packet", "len", len(pkt))
}

// SendIP sends an IP packet through the tunnel.
func (c *Client) SendIP(pkt []byte) error {
	return c.pppSess.SendIP(pkt)
}

// LocalIP returns the assigned IP address.
func (c *Client) LocalIP() net.IP {
	return c.localIP
}

// DNS returns the assigned DNS servers.
func (c *Client) DNS() (primary, secondary net.IP) {
	return c.primaryDNS, c.secondaryDNS
}

// IsConnected returns true if the connection is established.
func (c *Client) IsConnected() bool {
	if c.tunnel == nil || c.pppSess == nil {
		return false
	}
	return c.tunnel.IsSessionEstablished() && c.pppSess.IsEstablished()
}

// Close closes the L2TP client.
func (c *Client) Close() error {
	if !atomic.CompareAndSwapUint32(&c.running, 1, 0) {
		return nil
	}

	close(c.done)

	if c.pppSess != nil {
		c.pppSess.Close()
	}

	if c.tunnel != nil {
		c.tunnel.Close()
	}

	if c.conn != nil {
		c.conn.Close()
	}

	c.wg.Wait()

	c.log.Info("L2TP client closed")
	return nil
}

// L2TPIPsecClient combines IKEv1 XAUTH with L2TP for a complete VPN client.
// This is the typical "L2TP/IPsec" or "L2TP over IPsec" mode used by
// Android, iOS, Windows, macOS, and Linux.
type L2TPIPsecClient struct {
	l2tpClient *Client
	log        logger.Logger
}

// NewL2TPIPsecClient creates a new L2TP/IPsec client.
// The caller is responsible for completing IKEv1 negotiation first
// and passing the resulting ESP SAs.
func NewL2TPIPsecClient(cfg ClientConfig) *L2TPIPsecClient {
	return &L2TPIPsecClient{
		l2tpClient: NewClient(cfg),
		log:        cfg.Logger,
	}
}

// Connect establishes the L2TP/IPsec VPN connection.
// This should be called after IKEv1 + XAUTH completes successfully.
func (c *L2TPIPsecClient) Connect(ctx context.Context) error {
	return c.l2tpClient.Connect(ctx)
}

// SetSAs sets the ESP Security Associations from IKE negotiation.
func (c *L2TPIPsecClient) SetSAs(inbound, outbound *esp.SA) {
	c.l2tpClient.SetSAs(inbound, outbound)
}

// LocalIP returns the assigned VPN IP address.
func (c *L2TPIPsecClient) LocalIP() net.IP {
	return c.l2tpClient.LocalIP()
}

// DNS returns the assigned DNS servers.
func (c *L2TPIPsecClient) DNS() (primary, secondary net.IP) {
	return c.l2tpClient.DNS()
}

// SendIP sends an IP packet through the VPN tunnel.
func (c *L2TPIPsecClient) SendIP(pkt []byte) error {
	return c.l2tpClient.SendIP(pkt)
}

// Close closes the VPN connection.
func (c *L2TPIPsecClient) Close() error {
	return c.l2tpClient.Close()
}
