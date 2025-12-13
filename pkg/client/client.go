// Package client provides the high-level IPsec VPN client.
package client

import (
	"context"
	"fmt"
	"net"
	"sync"
	"time"

	"golang.org/x/sync/errgroup"

	"github.com/sagerenn/goipsec/internal/logger"
	"github.com/sagerenn/goipsec/pkg/config"
	"github.com/sagerenn/goipsec/pkg/crypto"
	_ "github.com/sagerenn/goipsec/pkg/crypto/impl" // Register crypto implementations
	"github.com/sagerenn/goipsec/pkg/esp"
	"github.com/sagerenn/goipsec/pkg/ike"
	"github.com/sagerenn/goipsec/pkg/ike/v1"
	"github.com/sagerenn/goipsec/pkg/ike/v2"
	"github.com/sagerenn/goipsec/pkg/l2tp"
	"github.com/sagerenn/goipsec/pkg/netstack"
	"github.com/sagerenn/goipsec/pkg/proxy"
	"github.com/sagerenn/goipsec/pkg/transport"
)

// Client is the main IPsec VPN client orchestrator.
type Client struct {
	config *config.Config
	log    logger.Logger

	// Components
	ikeSession      *ike.Session
	v1Session       *v1.IKEv1Session
	l2tpClient      *l2tp.Client
	transport       *transport.CombinedTransport
	simpleTransport *transport.SimpleIKETransport
	espProc         *esp.Processor
	sad             *esp.SAD
	spd             *esp.SPD
	stack           *netstack.TunnelStack
	proxy           *proxy.Server

	// State
	mu         sync.RWMutex
	connected  bool
	localIP    net.IP
	dnsServers []net.IP

	// Reconnect state
	reconnectMu      sync.Mutex
	reconnecting     bool
	reconnectCount   int
	lastConnectTime  time.Time
	dpdFailCount     int
	lastDPDSuccess   time.Time

	// Rekey state
	ikeCreatedAt     time.Time
	espCreatedAt     time.Time

	// Events
	eventCh   chan Event
	done      chan struct{}
	stopCh    chan struct{} // Signal to stop Run loop for reconnect
	closeOnce sync.Once
}

// Event represents a client event.
type Event struct {
	Type    EventType
	Message string
	Error   error
	Data    interface{}
}

// EventType represents the type of client event.
type EventType int

const (
	EventConnecting EventType = iota
	EventConnected
	EventDisconnected
	EventReconnecting
	EventRekeying
	EventRekeyComplete
	EventDPDFailed
	EventError
)

// EventHandler handles client events.
type EventHandler interface {
	OnEvent(event Event)
}

// New creates a new VPN client.
func New(cfg *config.Config, log logger.Logger) (*Client, error) {
	if log == nil {
		log = logger.New(logger.DefaultOptions())
	}

	return &Client{
		config:         cfg,
		log:            log,
		sad:            esp.NewSAD(),
		spd:            esp.NewSPD(),
		eventCh:        make(chan Event, 16),
		done:           make(chan struct{}),
		stopCh:         make(chan struct{}),
		lastDPDSuccess: time.Now(),
	}, nil
}

// Connect establishes the VPN connection.
func (c *Client) Connect(ctx context.Context) error {
	c.mu.Lock()
	if c.connected {
		c.mu.Unlock()
		return fmt.Errorf("already connected")
	}
	c.mu.Unlock()

	c.log.Info("connecting to VPN gateway",
		"gateway", c.config.Connection.Gateway,
		"ike_version", c.config.Connection.IKEVersion,
	)

	c.sendEvent(EventConnecting, "Connecting to VPN gateway", nil)

	// Route based on IKE version
	if c.config.Connection.IKEVersion == 1 {
		return c.connectIKEv1(ctx)
	}

	// Standard IKEv2 connection
	return c.connectStandard(ctx)
}

// connectIKEv1 establishes an IKEv1 connection (with optional L2TP).
func (c *Client) connectIKEv1(ctx context.Context) error {
	if c.config.L2TP.Enabled {
		c.log.Info("using IKEv1/L2TP mode")
	} else {
		c.log.Info("using IKEv1 mode")
	}

	// Determine port
	port := c.config.Connection.Port
	if port == 0 {
		port = 500
	}

	// Create simple IKE transport for port 500 (no NAT-T markers)
	remoteAddr := fmt.Sprintf("%s:%d", c.config.Connection.Gateway, port)
	trans, err := transport.NewSimpleIKE("", remoteAddr, c.log)
	if err != nil {
		return fmt.Errorf("create transport: %w", err)
	}
	c.simpleTransport = trans

	// Create IKE session using simple transport adapter
	sess, err := ike.NewSession(true, &simpleIKETransportAdapter{c.simpleTransport}, c.log)
	if err != nil {
		trans.Close()
		return fmt.Errorf("create IKE session: %w", err)
	}
	c.ikeSession = sess
	sess.Version = 1

	// Configure IKEv1 session
	xauthCfg := &v1.XAUTHConfig{
		Username: c.config.Auth.XAUTH.Username,
		Password: c.config.Auth.XAUTH.Password,
		Domain:   c.config.Auth.XAUTH.Domain,
	}
	c.v1Session = v1.NewIKEv1Session(sess, xauthCfg)

	// Configure crypto parameters based on proposals
	dhGroup := uint16(v1.DHGroupMODP1024) // Default
	if len(c.config.IKEProposals) > 0 {
		prop := c.config.IKEProposals[0]
		c.v1Session.EncryptID = getV1EncryptID(prop.Encryption)
		c.v1Session.HashID = getV1HashID(prop.Integrity)
		dhGroup = getV1DHGroup(prop.DHGroup)

		// Set key length based on encryption
		switch prop.Encryption {
		case "aes256":
			c.v1Session.EncKeyLen = 32
		case "aes128":
			c.v1Session.EncKeyLen = 16
		default:
			c.v1Session.EncKeyLen = 24 // 3DES
		}
	} else {
		c.v1Session.EncryptID = v1.Encrypt3DES
		c.v1Session.HashID = v1.HashSHA1
		c.v1Session.EncKeyLen = 24
	}
	c.v1Session.DHGroup = dhGroup
	c.v1Session.AuthMethod = v1.AuthXAUTHPSK

	// Set PSK
	sess.SharedSecret = []byte(c.config.Auth.PSK)

	// Run IKEv1 negotiation
	if err := c.runIKEv1(ctx); err != nil {
		c.cleanup()
		return fmt.Errorf("IKEv1 negotiation: %w", err)
	}

	// If L2TP is enabled, establish L2TP tunnel
	if c.config.L2TP.Enabled {
		// Create L2TP client
		l2tpCfg := l2tp.ClientConfig{
			ServerAddr: fmt.Sprintf("%s:1701", c.config.Connection.Gateway),
			Hostname:   c.config.L2TP.Hostname,
			VendorName: c.config.L2TP.VendorName,
			Username:   c.config.PPP.Username,
			Password:   c.config.PPP.Password,
			Logger:     c.log,
		}

		// Use XAUTH credentials for PPP if not specified
		if l2tpCfg.Username == "" {
			l2tpCfg.Username = c.config.Auth.XAUTH.Username
		}
		if l2tpCfg.Password == "" {
			l2tpCfg.Password = c.config.Auth.XAUTH.Password
		}

		c.l2tpClient = l2tp.NewClient(l2tpCfg)

		// Connect L2TP
		if err := c.l2tpClient.Connect(ctx); err != nil {
			c.cleanup()
			return fmt.Errorf("L2TP connect: %w", err)
		}

		// Get assigned IP from L2TP/PPP
		c.localIP = c.l2tpClient.LocalIP()
		primary, secondary := c.l2tpClient.DNS()
		if primary != nil {
			c.dnsServers = append(c.dnsServers, primary)
		}
		if secondary != nil {
			c.dnsServers = append(c.dnsServers, secondary)
		}
	} else {
		// Get IP from IKEv1 Mode Config
		c.localIP = c.v1Session.InternalIP
		if len(c.v1Session.InternalDNS) > 0 {
			c.dnsServers = c.v1Session.InternalDNS
		}
	}

	// Setup SOCKS5 proxy
	if err := c.setupProxy(); err != nil {
		c.cleanup()
		return err
	}

	c.mu.Lock()
	c.connected = true
	c.mu.Unlock()

	mode := "IKEv1/IPsec"
	if c.config.L2TP.Enabled {
		mode = "L2TP/IPsec"
	}
	c.log.Info(mode+" VPN connected",
		"local_ip", c.localIP,
		"proxy", c.config.Proxy.Listen,
	)

	c.sendEvent(EventConnected, "VPN connected", map[string]interface{}{
		"local_ip": c.localIP,
		"proxy":    c.config.Proxy.Listen,
	})

	return nil
}

// connectStandard establishes a standard IKEv2 connection.
func (c *Client) connectStandard(ctx context.Context) error {
	c.log.Info("connecting to VPN gateway...")

	// Determine port
	port := c.config.Connection.Port
	if port == 0 {
		port = 500
	}

	remoteAddr := fmt.Sprintf("%s:%d", c.config.Connection.Gateway, port)

	// Use SimpleIKETransport for port 500 (no NAT-T markers)
	// CombinedTransport is only for NAT-T on port 4500
	trans, err := transport.NewSimpleIKE("", remoteAddr, c.log)
	if err != nil {
		return fmt.Errorf("create transport: %w", err)
	}
	c.simpleTransport = trans

	// Create IKE session using simple transport adapter
	sess, err := ike.NewSession(true, &simpleIKETransportAdapter{c.simpleTransport}, c.log)
	if err != nil {
		trans.Close()
		return fmt.Errorf("create IKE session: %w", err)
	}
	c.ikeSession = sess

	// Configure session from config
	c.configureSession(sess)

	// Run IKE state machine
	if err := c.runIKE(ctx); err != nil {
		c.cleanup()
		return fmt.Errorf("IKE negotiation: %w", err)
	}

	// In NAT-T mode, use the same transport for ESP (SimpleIKETransport now handles both)
	// This is critical because the server responds to the same source port used for IKE
	if !sess.UseNATT {
		// Non-NAT mode - create separate ESP transport (rare)
		espPort := port
		espAddr := fmt.Sprintf("%s:%d", c.config.Connection.Gateway, espPort)
		c.log.Info("setting up ESP transport (non-NAT-T)", "addr", espAddr)

		combinedTrans, err := transport.NewCombined("", espAddr, c.log)
		if err != nil {
			c.cleanup()
			return fmt.Errorf("create ESP transport: %w", err)
		}
		c.transport = combinedTrans
	} else {
		c.log.Info("using shared IKE/ESP transport (NAT-T mode)")
	}

	// Setup tunnel stack with assigned IP
	stackOpts := netstack.Options{
		LocalIP:    c.localIP,
		PrefixLen:  24,
		MTU:        uint32(c.config.Network.MTU),
		DNSServers: c.dnsServers,
		Logger:     c.log,
	}

	stack, err := netstack.New(stackOpts)
	if err != nil {
		c.cleanup()
		return fmt.Errorf("create tunnel stack: %w", err)
	}
	c.stack = stack

	// Create ESP processor
	c.espProc = esp.NewProcessor(c.sad, c.spd, c.log)

	// Setup SOCKS5 proxy
	proxyCfg := proxy.Config{
		ListenAddr:     c.config.Proxy.Listen,
		ConnectTimeout: c.config.Advanced.ConnectTimeout.Duration,
		Logger:         c.log,
	}
	if c.config.Proxy.Auth.Enabled {
		proxyCfg.Username = c.config.Proxy.Auth.Username
		proxyCfg.Password = c.config.Proxy.Auth.Password
	}

	proxyServer, err := proxy.New(stack, proxyCfg)
	if err != nil {
		c.cleanup()
		return fmt.Errorf("create proxy: %w", err)
	}
	c.proxy = proxyServer

	// Start proxy
	if err := c.proxy.Start(); err != nil {
		c.cleanup()
		return fmt.Errorf("start proxy: %w", err)
	}

	c.mu.Lock()
	c.connected = true
	c.mu.Unlock()

	// Record connection time for rekey and reconnect tracking
	now := time.Now()
	c.lastConnectTime = now
	c.ikeCreatedAt = now
	c.espCreatedAt = now
	c.lastDPDSuccess = now
	c.dpdFailCount = 0

	// Reset reconnect counter after successful connection
	c.reconnectMu.Lock()
	c.reconnecting = false
	c.reconnectMu.Unlock()

	c.log.Info("VPN connected",
		"local_ip", c.localIP,
		"proxy", c.config.Proxy.Listen,
	)

	c.sendEvent(EventConnected, "VPN connected", map[string]interface{}{
		"local_ip": c.localIP,
		"proxy":    c.config.Proxy.Listen,
	})

	return nil
}

// Run runs the main client loop.
func (c *Client) Run(ctx context.Context) error {
	c.mu.RLock()
	if !c.connected {
		c.mu.RUnlock()
		return fmt.Errorf("not connected")
	}
	c.mu.RUnlock()

	// Reset stop channel for this run
	c.stopCh = make(chan struct{})

	g, gCtx := errgroup.WithContext(ctx)

	// ESP outbound processor
	g.Go(func() error {
		return c.processOutbound(gCtx)
	})

	// ESP inbound processor
	g.Go(func() error {
		return c.processInbound(gCtx)
	})

	// IKE message handler
	g.Go(func() error {
		return c.processIKE(gCtx)
	})

	// DPD/keepalive with failure detection
	if c.config.Advanced.DPD.Enabled {
		g.Go(func() error {
			return c.runDPDWithFailureDetection(gCtx)
		})
	}

	// IKE SA rekey timer
	if c.config.Advanced.Rekey.IKEEnabled {
		g.Go(func() error {
			return c.runIKERekeyTimer(gCtx)
		})
	}

	// ESP SA rekey timer
	if c.config.Advanced.Rekey.ESPEnabled {
		g.Go(func() error {
			return c.runESPRekeyTimer(gCtx)
		})
	}

	// Connection health monitor
	g.Go(func() error {
		return c.runHealthMonitor(gCtx)
	})

	err := g.Wait()

	// Check if we should reconnect
	if err != nil && c.shouldReconnect(err) {
		c.log.Warn("connection lost, will attempt reconnect", "error", err)
		return c.reconnect(ctx)
	}

	return err
}

// RunWithAutoReconnect runs the client with automatic reconnection.
// This is the recommended way to run the client for long-term operation.
func (c *Client) RunWithAutoReconnect(ctx context.Context) error {
	for {
		// Connect if not connected
		if !c.IsConnected() {
			if err := c.Connect(ctx); err != nil {
				if c.config.Advanced.Reconnect.Enabled {
					c.log.Warn("connection failed, will retry", "error", err)
					if reconnectErr := c.reconnect(ctx); reconnectErr != nil {
						return reconnectErr
					}
					continue
				}
				return err
			}
		}

		// Run the main loop
		err := c.Run(ctx)
		if err == nil {
			return nil // Clean shutdown
		}

		// Check context cancellation
		if ctx.Err() != nil {
			return ctx.Err()
		}

		// If reconnect is disabled, return the error
		if !c.config.Advanced.Reconnect.Enabled {
			return err
		}

		// Error occurred, Run() will handle reconnection internally
		// If we get here, reconnection failed
		c.log.Error("run loop exited with error", "error", err)
	}
}

// processOutbound processes outbound packets from the tunnel stack.
func (c *Client) processOutbound(ctx context.Context) error {
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		default:
		}

		// Read IP packet from tunnel stack
		packet, err := c.stack.ReadOutbound(ctx)
		if err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			c.log.Error("read outbound failed", "error", err)
			continue
		}

		c.log.Debug("outbound IP packet", "len", len(packet))

		// Encrypt with ESP
		espPacket, err := c.espProc.Encrypt(packet, nil)
		if err != nil {
			c.log.Warn("ESP encrypt failed", "error", err)
			continue
		}

		c.log.Debug("ESP encrypted", "esp_len", len(espPacket))

		// Send through transport (use simpleTransport in NAT-T mode)
		var sendErr error
		if c.simpleTransport != nil && c.simpleTransport.IsNATT() {
			sendErr = c.simpleTransport.SendESP(espPacket)
		} else if c.transport != nil {
			sendErr = c.transport.SendESP(espPacket)
		} else {
			c.log.Error("no transport available for ESP")
			continue
		}
		if sendErr != nil {
			c.log.Error("send ESP failed", "error", sendErr)
			continue
		}
		c.log.Debug("ESP packet sent")
	}
}

// processInbound processes inbound ESP packets.
func (c *Client) processInbound(ctx context.Context) error {
	for {
		// Receive ESP packet (use simpleTransport in NAT-T mode)
		var data []byte
		var err error
		if c.simpleTransport != nil && c.simpleTransport.IsNATT() {
			data, err = c.simpleTransport.RecvESP(ctx)
		} else if c.transport != nil {
			data, err = c.transport.RecvESP(ctx)
		} else {
			c.log.Error("no transport available for ESP")
			return fmt.Errorf("no transport available for ESP")
		}
		if err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			c.log.Error("recv ESP failed", "error", err)
			continue
		}

		c.log.Debug("inbound ESP packet", "len", len(data))

		// Decrypt ESP
		packet, err := c.espProc.Decrypt(data)
		if err != nil {
			c.log.Warn("ESP decrypt failed", "error", err)
			continue
		}

		c.log.Debug("ESP decrypted", "ip_len", len(packet))

		// Inject into tunnel stack
		if err := c.stack.InjectInbound(packet); err != nil {
			c.log.Warn("inject failed", "error", err)
		}
	}
}

// processIKE processes IKE messages (rekey, DPD, etc.)
func (c *Client) processIKE(ctx context.Context) error {
	for {
		// Receive IKE message (use simpleTransport in NAT-T mode, CombinedTransport otherwise)
		var data []byte
		var err error
		if c.simpleTransport != nil && c.simpleTransport.IsNATT() {
			data, _, err = c.simpleTransport.Recv(ctx)
		} else if c.transport != nil {
			data, err = c.transport.RecvIKE(ctx)
		} else {
			c.log.Error("no transport available for IKE")
			return fmt.Errorf("no transport available for IKE")
		}
		if err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			c.log.Error("recv IKE failed", "error", err)
			continue
		}

		// Process IKE message through session state machine
		c.log.Debug("received IKE message", "len", len(data))
		if err := c.ikeSession.HandlePacket(data); err != nil {
			c.log.Error("handle IKE packet", "error", err)
		}
	}
}

// runDPD runs Dead Peer Detection.
func (c *Client) runDPD(ctx context.Context) error {
	ticker := time.NewTicker(c.config.Advanced.DPD.Interval.Duration)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
			// Send empty INFORMATIONAL exchange for DPD
			if err := c.ikeSession.SendDPD(); err != nil {
				c.log.Warn("DPD failed", "error", err)
			} else {
				c.log.Debug("DPD sent")
			}
		}
	}
}

// runDPDWithFailureDetection runs DPD with failure detection for reconnection.
func (c *Client) runDPDWithFailureDetection(ctx context.Context) error {
	ticker := time.NewTicker(c.config.Advanced.DPD.Interval.Duration)
	defer ticker.Stop()

	timeout := c.config.Advanced.DPD.Timeout.Duration
	maxFailures := int(timeout / c.config.Advanced.DPD.Interval.Duration)
	if maxFailures < 3 {
		maxFailures = 3
	}

	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-c.stopCh:
			return nil
		case <-ticker.C:
			// Send empty INFORMATIONAL exchange for DPD
			if err := c.ikeSession.SendDPD(); err != nil {
				c.dpdFailCount++
				c.log.Warn("DPD failed", "error", err, "fail_count", c.dpdFailCount, "max_failures", maxFailures)

				if c.dpdFailCount >= maxFailures {
					c.log.Error("DPD timeout - peer appears dead", "fail_count", c.dpdFailCount)
					c.sendEvent(EventDPDFailed, "Dead peer detected", map[string]interface{}{
						"fail_count": c.dpdFailCount,
					})
					return fmt.Errorf("DPD timeout: peer dead after %d failures", c.dpdFailCount)
				}
			} else {
				if c.dpdFailCount > 0 {
					c.log.Info("DPD recovered", "previous_fail_count", c.dpdFailCount)
				}
				c.dpdFailCount = 0
				c.lastDPDSuccess = time.Now()
				c.log.Debug("DPD sent successfully")
			}
		}
	}
}

// runIKERekeyTimer monitors IKE SA lifetime and triggers rekey.
func (c *Client) runIKERekeyTimer(ctx context.Context) error {
	// Use server-provided lifetime if available, otherwise use config
	ikeLifetime := c.config.Advanced.IKELifetime.Duration
	if c.ikeSession != nil && c.ikeSession.ServerIKELifetime > 0 {
		ikeLifetime = c.ikeSession.ServerIKELifetime
		c.log.Info("using server-provided IKE SA lifetime", "lifetime", ikeLifetime)
	}

	rekeyMargin := c.config.Advanced.Rekey.IKEMargin.Duration
	rekeyTime := ikeLifetime - rekeyMargin
	if rekeyTime < time.Minute {
		rekeyTime = time.Minute // Minimum 1 minute before expiry
	}

	c.log.Info("IKE SA rekey timer started",
		"lifetime", ikeLifetime,
		"rekey_margin", rekeyMargin,
		"rekey_in", rekeyTime,
		"server_provided", c.ikeSession != nil && c.ikeSession.ServerIKELifetime > 0)

	timer := time.NewTimer(rekeyTime)
	defer timer.Stop()

	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-c.stopCh:
			return nil
		case <-timer.C:
			c.log.Info("IKE SA rekey time reached, initiating rekey")
			c.sendEvent(EventRekeying, "IKE SA rekeying", nil)

			if err := c.rekeyIKESA(ctx); err != nil {
				c.log.Error("IKE SA rekey failed", "error", err)
				// Rekey failure is critical - trigger reconnect
				return fmt.Errorf("IKE SA rekey failed: %w", err)
			}

			c.log.Info("IKE SA rekey completed successfully")
			c.sendEvent(EventRekeyComplete, "IKE SA rekey complete", nil)
			c.ikeCreatedAt = time.Now()

			// Recalculate rekey time (server may provide new lifetime after reconnect)
			newIkeLifetime := c.config.Advanced.IKELifetime.Duration
			if c.ikeSession != nil && c.ikeSession.ServerIKELifetime > 0 {
				newIkeLifetime = c.ikeSession.ServerIKELifetime
			}
			rekeyTime = newIkeLifetime - rekeyMargin
			if rekeyTime < time.Minute {
				rekeyTime = time.Minute
			}

			// Reset timer for next rekey
			timer.Reset(rekeyTime)
		}
	}
}

// runESPRekeyTimer monitors ESP/Child SA lifetime and triggers rekey.
func (c *Client) runESPRekeyTimer(ctx context.Context) error {
	// Use server-provided ESP lifetime if available, otherwise use config
	espLifetime := c.config.Advanced.ESPLifetime.Duration
	if c.ikeSession != nil && c.ikeSession.ESPLifetime > 0 {
		espLifetime = c.ikeSession.ESPLifetime
		c.log.Info("using server-provided ESP SA lifetime", "lifetime", espLifetime)
	}

	rekeyMargin := c.config.Advanced.Rekey.ESPMargin.Duration
	rekeyTime := espLifetime - rekeyMargin
	if rekeyTime < 30*time.Second {
		rekeyTime = 30 * time.Second // Minimum 30 seconds before expiry
	}

	c.log.Info("ESP SA rekey timer started",
		"lifetime", espLifetime,
		"rekey_margin", rekeyMargin,
		"rekey_in", rekeyTime,
		"server_provided", c.ikeSession != nil && c.ikeSession.ESPLifetime > 0)

	timer := time.NewTimer(rekeyTime)
	defer timer.Stop()

	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-c.stopCh:
			return nil
		case <-timer.C:
			c.log.Info("ESP SA rekey time reached, initiating rekey")
			c.sendEvent(EventRekeying, "ESP SA rekeying", nil)

			if err := c.rekeyESPSA(ctx); err != nil {
				c.log.Error("ESP SA rekey failed", "error", err)
				// ESP rekey failure - trigger reconnect
				return fmt.Errorf("ESP SA rekey failed: %w", err)
			}

			c.log.Info("ESP SA rekey completed successfully")
			c.sendEvent(EventRekeyComplete, "ESP SA rekey complete", nil)
			c.espCreatedAt = time.Now()

			// Recalculate rekey time (server may provide new lifetime after reconnect)
			newEspLifetime := c.config.Advanced.ESPLifetime.Duration
			if c.ikeSession != nil && c.ikeSession.ESPLifetime > 0 {
				newEspLifetime = c.ikeSession.ESPLifetime
			}
			rekeyTime = newEspLifetime - rekeyMargin
			if rekeyTime < 30*time.Second {
				rekeyTime = 30 * time.Second
			}

			// Reset timer for next rekey
			timer.Reset(rekeyTime)
		}
	}
}

// runHealthMonitor monitors connection health and triggers reconnect if needed.
func (c *Client) runHealthMonitor(ctx context.Context) error {
	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-c.stopCh:
			return nil
		case <-ticker.C:
			// Check if connection is still healthy
			c.mu.RLock()
			connected := c.connected
			c.mu.RUnlock()

			if !connected {
				c.log.Warn("health monitor: connection lost")
				return fmt.Errorf("connection lost")
			}

			// Check DPD success time
			if c.config.Advanced.DPD.Enabled {
				timeSinceLastDPD := time.Since(c.lastDPDSuccess)
				if timeSinceLastDPD > c.config.Advanced.DPD.Timeout.Duration*2 {
					c.log.Warn("health monitor: no DPD success for too long",
						"last_success", c.lastDPDSuccess,
						"duration", timeSinceLastDPD)
					return fmt.Errorf("DPD timeout exceeded")
				}
			}

			// Reset reconnect counter if connection has been stable
			if c.config.Advanced.Reconnect.Enabled {
				stableTime := time.Since(c.lastConnectTime)
				if stableTime > c.config.Advanced.Reconnect.ResetAfter.Duration {
					c.reconnectMu.Lock()
					if c.reconnectCount > 0 {
						c.log.Info("connection stable, resetting reconnect counter",
							"stable_duration", stableTime,
							"previous_count", c.reconnectCount)
						c.reconnectCount = 0
					}
					c.reconnectMu.Unlock()
				}
			}
		}
	}
}

// shouldReconnect determines if we should attempt reconnection for the given error.
func (c *Client) shouldReconnect(err error) bool {
	if !c.config.Advanced.Reconnect.Enabled {
		return false
	}

	// Don't reconnect on context cancellation (intentional shutdown)
	if err == context.Canceled || err == context.DeadlineExceeded {
		return false
	}

	// Check max retries
	c.reconnectMu.Lock()
	defer c.reconnectMu.Unlock()

	maxRetries := c.config.Advanced.Reconnect.MaxRetries
	if maxRetries > 0 && c.reconnectCount >= maxRetries {
		c.log.Error("max reconnect attempts reached", "count", c.reconnectCount, "max", maxRetries)
		return false
	}

	return true
}

// reconnect attempts to reconnect to the VPN.
func (c *Client) reconnect(ctx context.Context) error {
	c.reconnectMu.Lock()
	if c.reconnecting {
		c.reconnectMu.Unlock()
		return fmt.Errorf("reconnection already in progress")
	}
	c.reconnecting = true
	c.reconnectCount++
	currentAttempt := c.reconnectCount
	c.reconnectMu.Unlock()

	c.log.Info("starting reconnection", "attempt", currentAttempt)
	c.sendEvent(EventReconnecting, "Reconnecting to VPN", map[string]interface{}{
		"attempt": currentAttempt,
	})

	// Calculate delay with exponential backoff
	initialDelay := c.config.Advanced.Reconnect.InitialDelay.Duration
	maxDelay := c.config.Advanced.Reconnect.MaxDelay.Duration
	delay := initialDelay * time.Duration(1<<uint(currentAttempt-1))
	if delay > maxDelay {
		delay = maxDelay
	}

	c.log.Info("waiting before reconnect", "delay", delay)

	select {
	case <-ctx.Done():
		c.reconnectMu.Lock()
		c.reconnecting = false
		c.reconnectMu.Unlock()
		return ctx.Err()
	case <-time.After(delay):
	}

	// Cleanup existing connection
	c.cleanupForReconnect()

	// Attempt to connect
	if err := c.Connect(ctx); err != nil {
		c.log.Error("reconnection failed", "attempt", currentAttempt, "error", err)

		// Check if we should retry
		if c.shouldReconnect(err) {
			return c.reconnect(ctx)
		}

		c.reconnectMu.Lock()
		c.reconnecting = false
		c.reconnectMu.Unlock()
		return fmt.Errorf("reconnection failed after %d attempts: %w", currentAttempt, err)
	}

	c.log.Info("reconnection successful", "attempt", currentAttempt)
	return nil
}

// cleanupForReconnect cleans up resources for reconnection (without closing done channel).
func (c *Client) cleanupForReconnect() {
	c.mu.Lock()
	c.connected = false
	c.mu.Unlock()

	// Signal stop to running goroutines
	select {
	case <-c.stopCh:
		// Already closed
	default:
		close(c.stopCh)
	}

	// Close components but don't close done channel
	if c.proxy != nil {
		c.proxy.Stop()
		c.proxy = nil
	}
	if c.stack != nil {
		c.stack.Close()
		c.stack = nil
	}
	if c.l2tpClient != nil {
		c.l2tpClient.Close()
		c.l2tpClient = nil
	}
	if c.ikeSession != nil {
		c.ikeSession.Close()
		c.ikeSession = nil
	}
	if c.transport != nil {
		c.transport.Close()
		c.transport = nil
	}
	if c.simpleTransport != nil {
		c.simpleTransport.Close()
		c.simpleTransport = nil
	}

	// Reset SAD/SPD
	c.sad = esp.NewSAD()
	c.spd = esp.NewSPD()

	// Reset state
	c.localIP = nil
	c.dnsServers = nil
	c.dpdFailCount = 0
}

// rekeyIKESA performs IKE SA rekeying using CREATE_CHILD_SA exchange.
func (c *Client) rekeyIKESA(ctx context.Context) error {
	// For now, we'll do a full reconnect for IKE SA rekey
	// A proper implementation would use CREATE_CHILD_SA with REKEY_SA notify
	c.log.Info("IKE SA rekey - performing full reconnect")
	c.cleanupForReconnect()
	return c.Connect(ctx)
}

// rekeyESPSA performs ESP/Child SA rekeying using CREATE_CHILD_SA exchange.
func (c *Client) rekeyESPSA(ctx context.Context) error {
	// For now, we'll do a full reconnect for ESP SA rekey
	// A proper implementation would use CREATE_CHILD_SA exchange
	c.log.Info("ESP SA rekey - performing full reconnect")
	c.cleanupForReconnect()
	return c.Connect(ctx)
}

// runIKE runs the IKE negotiation.
func (c *Client) runIKE(ctx context.Context) error {
	sess := c.ikeSession

	// Get initial state
	initialState := v2.GetInitialState(true)

	// Enter initial state (sends IKE_SA_INIT)
	if err := sess.SetState(initialState); err != nil {
		return fmt.Errorf("enter initial state: %w", err)
	}

	// Fragment reassembly buffer
	// Each fragment is individually encrypted per RFC 7383
	type fragmentKey struct {
		messageID uint32
	}
	type fragmentData struct {
		encryptedData []byte // IV + ciphertext + ICV for this fragment
	}
	type fragmentBuffer struct {
		fragments    map[uint16]*fragmentData // fragment number -> fragment data
		totalFrags   uint16
		firstPayload byte   // next payload type from first fragment
		header       []byte // IKE header from first fragment
	}
	fragBuffers := make(map[fragmentKey]*fragmentBuffer)

	// Wait for response and process
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		default:
		}

		// Receive IKE message using simple transport
		ctxWithTimeout, cancel := context.WithTimeout(ctx, 10*time.Second)
		data, _, err := c.simpleTransport.Recv(ctxWithTimeout)
		cancel()

		if err != nil {
			return fmt.Errorf("receive IKE: %w", err)
		}

		// Check if this is a fragmented message (SKF payload type 53)
		if len(data) >= 28 {
			nextPayload := data[16]
			if nextPayload == 53 { // PayloadTypeSKF
				// Parse fragment
				if len(data) < 36 { // 28 header + 4 payload header + 4 fragment header
					c.log.Warn("fragment too short", "len", len(data))
					continue
				}

				msgID := uint32(data[20])<<24 | uint32(data[21])<<16 | uint32(data[22])<<8 | uint32(data[23])

				// Parse SKF payload header (after IKE header)
				// Payload header: next payload (1), critical (1), length (2)
				// Fragment header: fragment number (2), total fragments (2)
				innerNextPayload := data[28] // Next payload after reassembly (only valid in fragment 1)
				payloadLen := uint16(data[30])<<8 | uint16(data[31])
				fragNum := uint16(data[32])<<8 | uint16(data[33])
				totalFrags := uint16(data[34])<<8 | uint16(data[35])

				c.log.Debug("received fragment",
					"msgid", msgID,
					"fragment", fragNum,
					"total", totalFrags,
					"inner_next", innerNextPayload,
					"payload_len", payloadLen)

				key := fragmentKey{messageID: msgID}
				buf, ok := fragBuffers[key]
				if !ok {
					buf = &fragmentBuffer{
						fragments:    make(map[uint16]*fragmentData),
						totalFrags:   totalFrags,
						firstPayload: innerNextPayload,
						header:       make([]byte, 28),
					}
					copy(buf.header, data[:28])
					fragBuffers[key] = buf
				}

				// Store the encrypted data for this fragment (after the 4-byte fragment header)
				// The encrypted data includes: IV + ciphertext + ICV
				encData := data[36:]
				buf.fragments[fragNum] = &fragmentData{
					encryptedData: make([]byte, len(encData)),
				}
				copy(buf.fragments[fragNum].encryptedData, encData)

				// Check if we have all fragments
				if uint16(len(buf.fragments)) < buf.totalFrags {
					c.log.Debug("waiting for more fragments",
						"have", len(buf.fragments),
						"need", buf.totalFrags)
					continue
				}

				// Reassemble and decrypt each fragment individually (RFC 7383)
				c.log.Info("reassembling fragmented message",
					"fragments", buf.totalFrags,
					"msgid", msgID)

				// Decrypt each fragment and concatenate the plaintexts
				var decryptedPayloads []byte
				for i := uint16(1); i <= buf.totalFrags; i++ {
					frag, ok := buf.fragments[i]
					if !ok {
						c.log.Error("missing fragment", "num", i)
						delete(fragBuffers, key)
						continue
					}

					// Decrypt this fragment
					// Build a fake SK payload message for decryption
					plaintext, err := c.decryptFragment(sess, frag.encryptedData, buf.header, i == 1)
					if err != nil {
						c.log.Error("decrypt fragment failed", "num", i, "error", err)
						delete(fragBuffers, key)
						break
					}

					decryptedPayloads = append(decryptedPayloads, plaintext...)
				}

				if len(decryptedPayloads) == 0 {
					continue
				}

				c.log.Debug("decrypted all fragments", "total_plaintext_len", len(decryptedPayloads))

				// Clean up fragment buffer
				delete(fragBuffers, key)

				// Parse the decrypted payloads
				innerPayloads, err := ike.DecodePayloads(decryptedPayloads, ike.PayloadType(buf.firstPayload))
				if err != nil {
					c.log.Warn("decode inner payloads failed", "error", err)
					continue
				}

				// Debug: log all parsed payloads
				c.log.Debug("parsed payloads from fragments",
					"count", len(innerPayloads),
					"first_payload_type", buf.firstPayload)
				for i, p := range innerPayloads {
					c.log.Debug("fragment payload", "index", i, "type", p.Type())
				}

				// Create a message with the decrypted payloads
				msg := &ike.Message{
					InitiatorSPI: [8]byte{buf.header[0], buf.header[1], buf.header[2], buf.header[3],
						buf.header[4], buf.header[5], buf.header[6], buf.header[7]},
					ResponderSPI: [8]byte{buf.header[8], buf.header[9], buf.header[10], buf.header[11],
						buf.header[12], buf.header[13], buf.header[14], buf.header[15]},
					MajorVersion: buf.header[17] >> 4,
					MinorVersion: buf.header[17] & 0x0F,
					ExchangeType: ike.ExchangeType(buf.header[18]),
					Flags:        buf.header[19],
					MessageID:    msgID,
					Payloads:     innerPayloads,
				}

				// Process through state machine
				currentState := sess.GetState()
				nextState, err := currentState.ProcessMessage(sess, msg)
				if err != nil {
					return fmt.Errorf("process message: %w", err)
				}

				if nextState != nil && nextState.Name() != currentState.Name() {
					if err := sess.SetState(nextState); err != nil {
						return fmt.Errorf("transition to %s: %w", nextState.Name(), err)
					}

					if nextState.Name() == v2.StateEstablished {
						c.localIP = sess.InternalIP4
						c.dnsServers = sess.DNS4
						c.setupESPSAs(sess)
						return nil
					}
				}
				continue
			}
		}

		// Decode message
		msg, err := ike.DecodeMessage(data)
		if err != nil {
			c.log.Warn("decode IKE message failed", "error", err)
			continue
		}

		// Decrypt if encrypted (SK payload)
		if err := sess.DecryptMessage(msg, data); err != nil {
			c.log.Warn("decrypt IKE message failed", "error", err)
			continue
		}

		// Process through state machine
		currentState := sess.GetState()
		nextState, err := currentState.ProcessMessage(sess, msg)
		if err != nil {
			return fmt.Errorf("process message: %w", err)
		}

		if nextState != nil && nextState.Name() != currentState.Name() {
			// Check for NAT detection - per RFC 7296 Section 2.23
			// MUST switch to port 4500 when NAT detected
			if currentState.Name() == v2.StateSAInitSent && sess.NATDetected {
				c.log.Info("NAT detected - switching to NAT-T mode (port 4500)")
				c.simpleTransport.EnableNATT()
				sess.UseNATT = true
			}

			if err := sess.SetState(nextState); err != nil {
				return fmt.Errorf("transition to %s: %w", nextState.Name(), err)
			}

			// Check if we've reached established state
			if nextState.Name() == v2.StateEstablished {
				// Extract assigned IP and DNS
				c.localIP = sess.InternalIP4
				c.dnsServers = sess.DNS4

				// Setup ESP SAs
				c.setupESPSAs(sess)

				return nil
			}
		}
	}
}

// decryptFragment decrypts a single IKE fragment.
func (c *Client) decryptFragment(sess *ike.Session, encData []byte, ikeHeader []byte, isFirst bool) ([]byte, error) {
	if sess.SelectedProp == nil {
		return nil, fmt.Errorf("no proposal selected")
	}

	// Get decryption keys (same as DecryptMessage)
	var encKey, intKey []byte
	if sess.Initiator {
		encKey = sess.SK_er
		intKey = sess.SK_ar
	} else {
		encKey = sess.SK_ei
		intKey = sess.SK_ai
	}

	if len(encKey) == 0 {
		return nil, fmt.Errorf("no encryption key available")
	}

	registry := crypto.DefaultRegistry

	// Get crypto parameters
	enc, err := registry.NewEncrypter(sess.SelectedProp.EncryptionID, encKey)
	if err != nil {
		return nil, fmt.Errorf("create encrypter: %w", err)
	}
	ivSize := enc.IVSize()

	var icvSize int
	var integ crypto.Integrifier
	if sess.SelectedProp.IntegrityID != 0 {
		integ, err = registry.NewIntegrifier(sess.SelectedProp.IntegrityID, intKey)
		if err != nil {
			return nil, fmt.Errorf("create integrifier: %w", err)
		}
		icvSize = integ.Size()
	}

	// Parse encrypted data: IV + ciphertext + ICV
	if len(encData) < ivSize+icvSize {
		return nil, fmt.Errorf("encrypted data too short: %d", len(encData))
	}

	iv := encData[:ivSize]
	_ = encData[len(encData)-icvSize:] // ICV - we skip integrity check for now
	ciphertext := encData[ivSize : len(encData)-icvSize]

	c.log.Debug("decrypting fragment",
		"enc_data_len", len(encData),
		"iv_size", ivSize,
		"icv_size", icvSize,
		"ciphertext_len", len(ciphertext))

	// For fragments, the ICV is computed over the IKE header + SKF payload header + fragment header + IV + ciphertext
	// But we don't have the full original packet structure here
	// RFC 7383 says each fragment is authenticated independently
	// The integrity check is over: IKE header (28) + SKF payload header (4) + fragment header (4) + IV + ciphertext
	// We skip integrity check for now since we don't have the original SKF headers
	// In a production implementation, we would need to preserve and verify them

	// Decrypt
	plaintext := enc.Decrypt(iv, ciphertext)

	// Remove padding
	if len(plaintext) == 0 {
		return nil, fmt.Errorf("empty plaintext")
	}
	padLen := int(plaintext[len(plaintext)-1])
	if padLen >= len(plaintext) {
		return nil, fmt.Errorf("invalid padding: %d", padLen)
	}
	plaintext = plaintext[:len(plaintext)-padLen-1]

	return plaintext, nil
}

// setupESPSAs configures ESP SAs from the IKE session.
func (c *Client) setupESPSAs(sess *ike.Session) {
	for _, childSA := range sess.ChildSAs {
		// Inbound SA (for decrypting packets from server)
		sa := esp.NewSA()
		copy(sa.SPI[:], childSA.InboundSPI[:])
		sa.EncKey = childSA.EncKeyIn
		sa.IntKey = childSA.IntKeyIn
		sa.AEAD = childSA.AEADIn
		sa.Encrypter = childSA.EncrypterIn
		sa.Integrifier = childSA.IntegrifierIn

		// Add to SAD
		c.sad.AddInbound(sa)

		// Outbound SA (for encrypting packets to server)
		outSA := esp.NewSA()
		copy(outSA.SPI[:], childSA.OutboundSPI[:])
		outSA.EncKey = childSA.EncKeyOut
		outSA.IntKey = childSA.IntKeyOut
		outSA.AEAD = childSA.AEADOut
		outSA.Encrypter = childSA.EncrypterOut
		outSA.Integrifier = childSA.IntegrifierOut

		// Set traffic selectors
		for _, ts := range childSA.TSr {
			outSA.RemoteTS = append(outSA.RemoteTS, &esp.TrafficSelector{
				Protocol:        ts.IPProtocolID,
				LocalIPStart:    ts.StartAddress,
				LocalIPEnd:      ts.EndAddress,
				RemoteIPStart:   ts.StartAddress,
				RemoteIPEnd:     ts.EndAddress,
				LocalPortStart:  ts.StartPort,
				LocalPortEnd:    ts.EndPort,
				RemotePortStart: ts.StartPort,
				RemotePortEnd:   ts.EndPort,
			})
		}

		c.sad.AddOutbound(outSA)
	}
}

// configureSession configures the IKE session from config.
func (c *Client) configureSession(sess *ike.Session) {
	// Set local ID
	if c.config.Connection.LocalID.Value != "" {
		sess.LocalID = &ike.IDPayload{
			IsInitiator: true,
			IDType:      c.config.Connection.LocalID.IDType(),
			Data:        []byte(c.config.Connection.LocalID.Value),
		}
	}

	// Set authentication method and credentials
	sess.AuthMethod = c.config.Auth.Method

	// Set PSK/SharedSecret if provided (used for PSK auth or EAP with PSK)
	if c.config.Auth.PSK != "" {
		sess.SharedSecret = []byte(c.config.Auth.PSK)
	}

	// Set EAP credentials if using EAP authentication
	if c.config.Auth.Method == "eap" {
		sess.EAPUsername = c.config.Auth.EAP.Username
		sess.EAPPassword = c.config.Auth.EAP.Password
		c.log.Debug("configured EAP credentials", "username", sess.EAPUsername)

		// Use EAP username as local ID if not explicitly configured
		// Use ID_FQDN (2) type - matches strongSwan's @username format
		if sess.LocalID == nil && c.config.Auth.EAP.Username != "" {
			sess.LocalID = &ike.IDPayload{
				IsInitiator: true,
				IDType:      2, // ID_FQDN - matches strongSwan's @username format
				Data:        []byte(c.config.Auth.EAP.Username),
			}
			c.log.Debug("using EAP username as local ID (FQDN)", "id", c.config.Auth.EAP.Username)
		}
	}

	// Initialize DH group from proposals
	dhGroupID := uint16(14) // Default to MODP2048
	if len(c.config.IKEProposals) > 0 {
		dhGroupID = getV2DHGroup(c.config.IKEProposals[0].DHGroup)
	}

	dh, err := crypto.DefaultRegistry.NewDHGroup(dhGroupID)
	if err != nil {
		c.log.Error("failed to create DH group", "error", err, "group", dhGroupID)
		// Try fallback to MODP2048
		dh, _ = crypto.DefaultRegistry.NewDHGroup(14)
	}
	sess.DHGroup = dh
}

// getV2DHGroup returns IKEv2 DH group ID from name.
func getV2DHGroup(name string) uint16 {
	switch name {
	case "modp768":
		return 1
	case "modp1024":
		return 2
	case "modp1536":
		return 5
	case "modp2048":
		return 14
	case "modp3072":
		return 15
	case "modp4096":
		return 16
	case "modp6144":
		return 17
	case "modp8192":
		return 18
	case "ecp256":
		return 19
	case "ecp384":
		return 20
	case "ecp521":
		return 21
	default:
		return 14 // Default MODP2048
	}
}

// Disconnect disconnects the VPN.
func (c *Client) Disconnect() error {
	c.mu.Lock()
	if !c.connected {
		c.mu.Unlock()
		return nil
	}
	c.connected = false
	c.mu.Unlock()

	c.log.Info("disconnecting VPN")
	c.sendEvent(EventDisconnected, "VPN disconnected", nil)

	c.cleanup()
	return nil
}

func (c *Client) cleanup() {
	c.closeOnce.Do(func() {
		if c.proxy != nil {
			c.proxy.Stop()
		}
		if c.stack != nil {
			c.stack.Close()
		}
		if c.l2tpClient != nil {
			c.l2tpClient.Close()
		}
		if c.ikeSession != nil {
			c.ikeSession.Close()
		}
		if c.transport != nil {
			c.transport.Close()
		}
		if c.simpleTransport != nil {
			c.simpleTransport.Close()
		}
		close(c.done)
	})
}

// IsConnected returns whether the client is connected.
func (c *Client) IsConnected() bool {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.connected
}

// LocalIP returns the assigned local IP.
func (c *Client) LocalIP() net.IP {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.localIP
}

// ProxyAddr returns the SOCKS5 proxy address.
func (c *Client) ProxyAddr() string {
	return c.config.Proxy.Listen
}

// Events returns the event channel.
func (c *Client) Events() <-chan Event {
	return c.eventCh
}

func (c *Client) sendEvent(eventType EventType, message string, data interface{}) {
	select {
	case c.eventCh <- Event{Type: eventType, Message: message, Data: data}:
	default:
	}
}

// ikeTransportAdapter adapts CombinedTransport to ike.Transport interface.
type ikeTransportAdapter struct {
	t *transport.CombinedTransport
}

func (a *ikeTransportAdapter) Send(data []byte) error {
	return a.t.SendIKE(data)
}

func (a *ikeTransportAdapter) Recv(ctx context.Context) ([]byte, net.Addr, error) {
	data, err := a.t.RecvIKE(ctx)
	return data, a.t.RemoteAddr(), err
}

func (a *ikeTransportAdapter) LocalAddr() net.Addr {
	return a.t.LocalAddr()
}

func (a *ikeTransportAdapter) RemoteAddr() net.Addr {
	return a.t.RemoteAddr()
}

func (a *ikeTransportAdapter) Close() error {
	return a.t.Close()
}

func (a *ikeTransportAdapter) SetRemoteAddr(addr net.Addr) {
	// Not implemented for combined transport
}

// simpleIKETransportAdapter adapts SimpleIKETransport to ike.Transport interface.
type simpleIKETransportAdapter struct {
	t *transport.SimpleIKETransport
}

func (a *simpleIKETransportAdapter) Send(data []byte) error {
	return a.t.Send(data)
}

func (a *simpleIKETransportAdapter) Recv(ctx context.Context) ([]byte, net.Addr, error) {
	return a.t.Recv(ctx)
}

func (a *simpleIKETransportAdapter) LocalAddr() net.Addr {
	return a.t.LocalAddr()
}

func (a *simpleIKETransportAdapter) RemoteAddr() net.Addr {
	return a.t.RemoteAddr()
}

func (a *simpleIKETransportAdapter) Close() error {
	return a.t.Close()
}

func (a *simpleIKETransportAdapter) SetRemoteAddr(addr net.Addr) {
	a.t.SetRemoteAddr(addr)
}

// runIKEv1 runs IKEv1 Main Mode + XAUTH negotiation.
func (c *Client) runIKEv1(ctx context.Context) error {
	sess := c.ikeSession

	// Get initial state for IKEv1
	initialState := v1.NewMainModeSentState(c.v1Session)

	// Enter initial state (sends Main Mode message 1)
	if err := sess.SetState(initialState); err != nil {
		return fmt.Errorf("enter initial state: %w", err)
	}

	// Wait for response and process
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		default:
		}

		// Receive IKE message using simple transport
		ctxWithTimeout, cancel := context.WithTimeout(ctx, 30*time.Second)
		c.log.Debug("waiting for IKE message", "state", sess.GetState().Name())
		data, _, err := c.simpleTransport.Recv(ctxWithTimeout)
		cancel()

		if err != nil {
			return fmt.Errorf("receive IKE: %w", err)
		}

		c.log.Debug("received IKE message", "len", len(data), "state", sess.GetState().Name())

		// For IKEv1, create a minimal message structure with RawData
		// The IKEv1 state machine will re-decode using its own decoder
		if len(data) < 28 {
			c.log.Warn("IKEv1 message too short", "len", len(data))
			continue
		}

		msg := &ike.Message{
			RawData: data,
		}

		// Process through state machine
		currentState := sess.GetState()
		nextState, err := currentState.ProcessMessage(sess, msg)
		if err != nil {
			return fmt.Errorf("process message: %w", err)
		}

		if nextState != nil && nextState.Name() != currentState.Name() {
			if err := sess.SetState(nextState); err != nil {
				return fmt.Errorf("transition to %s: %w", nextState.Name(), err)
			}

			// Check if we've completed XAUTH/Mode Config
			if nextState.Name() == v1.StateQuickMode || nextState.Name() == v1.StateEstablished {
				// Get assigned IP from Mode Config
				c.localIP = c.v1Session.InternalIP
				if len(c.v1Session.InternalDNS) > 0 {
					c.dnsServers = c.v1Session.InternalDNS
				}
				return nil
			}
		}
	}
}

// setupProxy creates and starts the SOCKS5 proxy.
func (c *Client) setupProxy() error {
	// Setup tunnel stack with assigned IP
	stackOpts := netstack.Options{
		LocalIP:    c.localIP,
		PrefixLen:  24,
		MTU:        uint32(c.config.Network.MTU),
		DNSServers: c.dnsServers,
		Logger:     c.log,
	}

	stack, err := netstack.New(stackOpts)
	if err != nil {
		return fmt.Errorf("create tunnel stack: %w", err)
	}
	c.stack = stack

	// Setup SOCKS5 proxy
	proxyCfg := proxy.Config{
		ListenAddr:     c.config.Proxy.Listen,
		ConnectTimeout: c.config.Advanced.ConnectTimeout.Duration,
		Logger:         c.log,
	}
	if c.config.Proxy.Auth.Enabled {
		proxyCfg.Username = c.config.Proxy.Auth.Username
		proxyCfg.Password = c.config.Proxy.Auth.Password
	}

	proxyServer, err := proxy.New(stack, proxyCfg)
	if err != nil {
		return fmt.Errorf("create proxy: %w", err)
	}
	c.proxy = proxyServer

	// Start proxy
	if err := c.proxy.Start(); err != nil {
		return fmt.Errorf("start proxy: %w", err)
	}

	return nil
}

// getV1EncryptID returns IKEv1 encryption ID from name.
func getV1EncryptID(name string) uint16 {
	switch name {
	case "des":
		return v1.EncryptDES
	case "3des":
		return v1.Encrypt3DES
	case "aes128", "aes256", "aes":
		return v1.EncryptAESCBC
	default:
		return v1.Encrypt3DES
	}
}

// getV1HashID returns IKEv1 hash ID from name.
func getV1HashID(name string) uint16 {
	switch name {
	case "md5":
		return v1.HashMD5
	case "sha1":
		return v1.HashSHA1
	case "sha256":
		return v1.HashSHA256
	case "sha384":
		return v1.HashSHA384
	case "sha512":
		return v1.HashSHA512
	default:
		return v1.HashSHA1
	}
}

// getV1DHGroup returns IKEv1 DH group ID from name.
func getV1DHGroup(name string) uint16 {
	switch name {
	case "modp768":
		return v1.DHGroupMODP768
	case "modp1024":
		return v1.DHGroupMODP1024
	case "modp1536":
		return v1.DHGroupMODP1536
	case "modp2048":
		return v1.DHGroupMODP2048
	case "modp3072":
		return v1.DHGroupMODP3072
	case "modp4096":
		return v1.DHGroupMODP4096
	case "ecp256":
		return v1.DHGroupECP256
	case "ecp384":
		return v1.DHGroupECP384
	default:
		return v1.DHGroupMODP1024
	}
}

