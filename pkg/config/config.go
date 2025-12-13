// Package config handles configuration parsing and validation.
package config

import (
	"fmt"
	"net"
	"os"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

// Config represents the complete IPsec client configuration.
type Config struct {
	Version          string            `yaml:"version"`
	Connection       ConnectionConfig  `yaml:"connection"`
	Auth             AuthConfig        `yaml:"auth"`
	IKEProposals     []ProposalConfig  `yaml:"ike_proposals"`
	ESPProposals     []ProposalConfig  `yaml:"esp_proposals"`
	TrafficSelectors TSConfig          `yaml:"traffic_selectors"`
	Network          NetworkConfig     `yaml:"network"`
	Proxy            ProxyConfig       `yaml:"proxy"`
	L2TP             L2TPConfig        `yaml:"l2tp"`
	PPP              PPPConfig         `yaml:"ppp"`
	Advanced         AdvancedConfig    `yaml:"advanced"`
	Logging          LoggingConfig     `yaml:"logging"`
}

// ConnectionConfig specifies the VPN gateway connection.
type ConnectionConfig struct {
	Gateway    string   `yaml:"gateway"`
	Port       int      `yaml:"port"`
	IKEVersion int      `yaml:"ike_version"`
	LocalID    IDConfig `yaml:"local_id"`
	RemoteID   IDConfig `yaml:"remote_id"`
}

// IDConfig specifies an IKE identity.
type IDConfig struct {
	Type  string `yaml:"type"`  // fqdn, email, ipv4, ipv6, key_id, dn
	Value string `yaml:"value"`
}

// AuthConfig specifies authentication settings.
type AuthConfig struct {
	Method      string      `yaml:"method"` // psk, certificate, eap, xauth
	PSK         string      `yaml:"psk"`
	Certificate CertConfig  `yaml:"certificate"`
	EAP         EAPConfig   `yaml:"eap"`
	XAUTH       XAUTHConfig `yaml:"xauth"`
}

// XAUTHConfig specifies XAUTH (Extended Authentication) settings for IKEv1.
type XAUTHConfig struct {
	Username string `yaml:"username"`
	Password string `yaml:"password"`
	Domain   string `yaml:"domain"`
}

// L2TPConfig specifies L2TP over IPsec settings.
type L2TPConfig struct {
	Enabled     bool   `yaml:"enabled"`
	Hostname    string `yaml:"hostname"`     // L2TP hostname (sent in AVP)
	VendorName  string `yaml:"vendor_name"`  // L2TP vendor name
	WindowSize  uint16 `yaml:"window_size"`  // Receive window size
	HelloInterval Duration `yaml:"hello_interval"` // Hello keepalive interval
}

// PPPConfig specifies PPP settings for L2TP.
type PPPConfig struct {
	MRU        uint16 `yaml:"mru"`         // Maximum Receive Unit
	AuthProto  string `yaml:"auth_proto"`  // pap, chap, or auto
	Username   string `yaml:"username"`    // PPP username (if different from XAUTH)
	Password   string `yaml:"password"`    // PPP password (if different from XAUTH)
}

// CertConfig specifies X.509 certificate settings.
type CertConfig struct {
	CertFile     string `yaml:"cert_file"`
	KeyFile      string `yaml:"key_file"`
	CAFile       string `yaml:"ca_file"`
	VerifyServer bool   `yaml:"verify_server"`
}

// EAPConfig specifies EAP authentication settings.
type EAPConfig struct {
	Method   string `yaml:"method"` // mschapv2, tls, peap
	Username string `yaml:"username"`
	Password string `yaml:"password"`
	CertFile string `yaml:"cert_file"` // For EAP-TLS
	KeyFile  string `yaml:"key_file"`
}

// ProposalConfig specifies a cryptographic proposal.
type ProposalConfig struct {
	Encryption string `yaml:"encryption"`
	Integrity  string `yaml:"integrity"`
	PRF        string `yaml:"prf"`
	DHGroup    string `yaml:"dh_group"`
}

// TSConfig specifies traffic selectors.
type TSConfig struct {
	Local  []string `yaml:"local"`
	Remote []string `yaml:"remote"`
}

// NetworkConfig specifies network settings.
type NetworkConfig struct {
	RequestIP bool      `yaml:"request_ip"`
	LocalIP   string    `yaml:"local_ip"`
	MTU       int       `yaml:"mtu"`
	DNS       DNSConfig `yaml:"dns"`
}

// DNSConfig specifies DNS settings.
type DNSConfig struct {
	UseServerDNS bool     `yaml:"use_server_dns"`
	Servers      []string `yaml:"servers"`
}

// ProxyConfig specifies SOCKS5 proxy settings.
type ProxyConfig struct {
	Enabled bool            `yaml:"enabled"`
	Listen  string          `yaml:"listen"`
	Auth    ProxyAuthConfig `yaml:"auth"`
}

// ProxyAuthConfig specifies proxy authentication.
type ProxyAuthConfig struct {
	Enabled  bool   `yaml:"enabled"`
	Username string `yaml:"username"`
	Password string `yaml:"password"`
}

// AdvancedConfig specifies advanced settings.
type AdvancedConfig struct {
	NATTraversal    string           `yaml:"nat_traversal"` // auto, force, disable
	DPD             DPDConfig        `yaml:"dpd"`
	Reconnect       ReconnectConfig  `yaml:"reconnect"`
	Rekey           RekeyConfig      `yaml:"rekey"`
	IKELifetime     Duration         `yaml:"ike_lifetime"`
	ESPLifetime     Duration         `yaml:"esp_lifetime"`
	ReplayWindow    int              `yaml:"replay_window"`
	ConnectTimeout  Duration         `yaml:"connect_timeout"`
	Retransmit      RetransmitConfig `yaml:"retransmit"`
}

// ReconnectConfig specifies auto-reconnect settings.
type ReconnectConfig struct {
	Enabled       bool     `yaml:"enabled"`        // Enable auto-reconnect on connection loss
	MaxRetries    int      `yaml:"max_retries"`    // Max reconnect attempts (0 = unlimited)
	InitialDelay  Duration `yaml:"initial_delay"`  // Initial delay before first reconnect
	MaxDelay      Duration `yaml:"max_delay"`      // Maximum delay between reconnects (exponential backoff)
	ResetAfter    Duration `yaml:"reset_after"`    // Reset retry counter after this duration of stable connection
}

// RekeyConfig specifies SA rekey settings.
type RekeyConfig struct {
	IKEEnabled    bool     `yaml:"ike_enabled"`    // Enable IKE SA rekeying
	ESPEnabled    bool     `yaml:"esp_enabled"`    // Enable ESP/Child SA rekeying
	IKEMargin     Duration `yaml:"ike_margin"`     // Rekey IKE SA this long before expiry
	ESPMargin     Duration `yaml:"esp_margin"`     // Rekey ESP SA this long before expiry
}

// DPDConfig specifies Dead Peer Detection settings.
type DPDConfig struct {
	Enabled  bool     `yaml:"enabled"`
	Interval Duration `yaml:"interval"`
	Timeout  Duration `yaml:"timeout"`
}

// RetransmitConfig specifies retransmission settings.
type RetransmitConfig struct {
	Timeout    Duration `yaml:"timeout"`
	MaxRetries int      `yaml:"max_retries"`
}

// LoggingConfig specifies logging settings.
type LoggingConfig struct {
	Level  string `yaml:"level"`  // debug, info, warn, error
	Format string `yaml:"format"` // json, text
	Output string `yaml:"output"` // stderr, stdout, file path
	File   string `yaml:"file"`
}

// Duration wraps time.Duration for YAML unmarshaling.
type Duration struct {
	time.Duration
}

// UnmarshalYAML implements yaml.Unmarshaler.
func (d *Duration) UnmarshalYAML(value *yaml.Node) error {
	var s string
	if err := value.Decode(&s); err != nil {
		return err
	}
	dur, err := time.ParseDuration(s)
	if err != nil {
		return fmt.Errorf("invalid duration %q: %w", s, err)
	}
	d.Duration = dur
	return nil
}

// MarshalYAML implements yaml.Marshaler.
func (d Duration) MarshalYAML() (interface{}, error) {
	return d.Duration.String(), nil
}

// Load reads and parses a configuration file.
func Load(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read config file: %w", err)
	}

	return Parse(data)
}

// Parse parses configuration from YAML data.
func Parse(data []byte) (*Config, error) {
	cfg := DefaultConfig()

	if err := yaml.Unmarshal(data, cfg); err != nil {
		return nil, fmt.Errorf("parse config: %w", err)
	}

	if err := cfg.Validate(); err != nil {
		return nil, fmt.Errorf("validate config: %w", err)
	}

	return cfg, nil
}

// DefaultConfig returns a configuration with sensible defaults.
func DefaultConfig() *Config {
	return &Config{
		Version: "1",
		Connection: ConnectionConfig{
			Port:       500,
			IKEVersion: 2,
		},
		IKEProposals: []ProposalConfig{
			{Encryption: "aes256gcm16", PRF: "sha384", DHGroup: "ecp384"},
			{Encryption: "aes256gcm16", PRF: "sha256", DHGroup: "ecp256"},
			{Encryption: "aes256", Integrity: "sha256", PRF: "sha256", DHGroup: "modp2048"},
		},
		ESPProposals: []ProposalConfig{
			{Encryption: "aes256gcm16"},
			{Encryption: "chacha20poly1305"},
			{Encryption: "aes256", Integrity: "sha256"},
		},
		TrafficSelectors: TSConfig{
			Local:  []string{"0.0.0.0/0"},
			Remote: []string{"0.0.0.0/0"},
		},
		Network: NetworkConfig{
			RequestIP: true,
			MTU:       1400,
			DNS: DNSConfig{
				UseServerDNS: true,
			},
		},
		Proxy: ProxyConfig{
			Enabled: true,
			Listen:  "127.0.0.1:1080",
		},
		L2TP: L2TPConfig{
			Enabled:       false,
			Hostname:      "goipsec",
			VendorName:    "GoIPsec",
			WindowSize:    4,
			HelloInterval: Duration{60 * time.Second},
		},
		PPP: PPPConfig{
			MRU:       1400,
			AuthProto: "auto",
		},
		Advanced: AdvancedConfig{
			NATTraversal: "auto",
			DPD: DPDConfig{
				Enabled:  true,
				Interval: Duration{30 * time.Second},
				Timeout:  Duration{120 * time.Second},
			},
			Reconnect: ReconnectConfig{
				Enabled:      true,
				MaxRetries:   0, // Unlimited
				InitialDelay: Duration{5 * time.Second},
				MaxDelay:     Duration{5 * time.Minute},
				ResetAfter:   Duration{10 * time.Minute},
			},
			Rekey: RekeyConfig{
				IKEEnabled: true,
				ESPEnabled: true,
				IKEMargin:  Duration{5 * time.Minute},
				ESPMargin:  Duration{2 * time.Minute},
			},
			IKELifetime:    Duration{24 * time.Hour},
			ESPLifetime:    Duration{1 * time.Hour},
			ReplayWindow:   64,
			ConnectTimeout: Duration{30 * time.Second},
			Retransmit: RetransmitConfig{
				Timeout:    Duration{2 * time.Second},
				MaxRetries: 5,
			},
		},
		Logging: LoggingConfig{
			Level:  "info",
			Format: "text",
			Output: "stderr",
		},
	}
}

// Validate checks the configuration for errors.
func (c *Config) Validate() error {
	var errs []error

	// Connection validation
	if c.Connection.Gateway == "" {
		errs = append(errs, fmt.Errorf("connection.gateway is required"))
	}

	if c.Connection.IKEVersion != 1 && c.Connection.IKEVersion != 2 {
		errs = append(errs, fmt.Errorf("connection.ike_version must be 1 or 2"))
	}

	if c.Connection.Port <= 0 || c.Connection.Port > 65535 {
		errs = append(errs, fmt.Errorf("connection.port must be 1-65535"))
	}

	// Auth validation
	switch c.Auth.Method {
	case "psk":
		if c.Auth.PSK == "" {
			errs = append(errs, fmt.Errorf("auth.psk is required for PSK authentication"))
		}
	case "certificate":
		if c.Auth.Certificate.CertFile == "" {
			errs = append(errs, fmt.Errorf("auth.certificate.cert_file is required"))
		}
		if c.Auth.Certificate.KeyFile == "" {
			errs = append(errs, fmt.Errorf("auth.certificate.key_file is required"))
		}
	case "eap":
		if c.Auth.EAP.Username == "" {
			errs = append(errs, fmt.Errorf("auth.eap.username is required"))
		}
		if c.Auth.EAP.Method == "" {
			c.Auth.EAP.Method = "mschapv2" // Default
		}
	case "xauth":
		// XAUTH requires PSK for Phase 1 and XAUTH credentials
		if c.Auth.PSK == "" {
			errs = append(errs, fmt.Errorf("auth.psk is required for XAUTH authentication"))
		}
		if c.Auth.XAUTH.Username == "" {
			errs = append(errs, fmt.Errorf("auth.xauth.username is required"))
		}
	case "":
		errs = append(errs, fmt.Errorf("auth.method is required"))
	default:
		errs = append(errs, fmt.Errorf("unknown auth.method: %s", c.Auth.Method))
	}

	// Proposals validation
	if len(c.IKEProposals) == 0 {
		errs = append(errs, fmt.Errorf("at least one ike_proposals entry is required"))
	}
	if len(c.ESPProposals) == 0 {
		errs = append(errs, fmt.Errorf("at least one esp_proposals entry is required"))
	}

	// Traffic selectors validation
	for _, ts := range c.TrafficSelectors.Local {
		if _, _, err := net.ParseCIDR(ts); err != nil {
			errs = append(errs, fmt.Errorf("invalid local traffic selector %q: %w", ts, err))
		}
	}
	for _, ts := range c.TrafficSelectors.Remote {
		if _, _, err := net.ParseCIDR(ts); err != nil {
			errs = append(errs, fmt.Errorf("invalid remote traffic selector %q: %w", ts, err))
		}
	}

	// Network validation
	if c.Network.MTU < 576 || c.Network.MTU > 65535 {
		errs = append(errs, fmt.Errorf("network.mtu must be 576-65535"))
	}

	// Advanced validation
	switch c.Advanced.NATTraversal {
	case "auto", "force", "disable":
		// Valid
	default:
		errs = append(errs, fmt.Errorf("advanced.nat_traversal must be auto, force, or disable"))
	}

	if c.Advanced.ReplayWindow < 0 || c.Advanced.ReplayWindow > 65535 {
		errs = append(errs, fmt.Errorf("advanced.replay_window must be 0-65535"))
	}

	if len(errs) > 0 {
		return fmt.Errorf("configuration errors: %w", joinErrors(errs))
	}

	return nil
}

func joinErrors(errs []error) error {
	if len(errs) == 0 {
		return nil
	}
	var msgs []string
	for _, err := range errs {
		msgs = append(msgs, err.Error())
	}
	return fmt.Errorf("%s", strings.Join(msgs, "; "))
}

// IDType returns the numeric ID type from string.
func (id *IDConfig) IDType() uint8 {
	switch strings.ToLower(id.Type) {
	case "ipv4":
		return 1 // ID_IPV4_ADDR
	case "fqdn":
		return 2 // ID_FQDN
	case "email", "rfc822":
		return 3 // ID_RFC822_ADDR
	case "ipv6":
		return 5 // ID_IPV6_ADDR
	case "dn":
		return 9 // ID_DER_ASN1_DN
	case "key_id":
		return 11 // ID_KEY_ID
	default:
		return 2 // Default to FQDN
	}
}

// TransformID returns the IKE transform ID for an encryption algorithm.
func TransformIDEncryption(name string) uint16 {
	switch strings.ToLower(name) {
	case "des":
		return 2
	case "3des":
		return 3
	case "aes128", "aes-128":
		return 12
	case "aes192", "aes-192":
		return 12
	case "aes256", "aes-256":
		return 12
	case "aes128gcm8", "aes-128-gcm-8":
		return 18
	case "aes128gcm12", "aes-128-gcm-12":
		return 19
	case "aes128gcm16", "aes-128-gcm-16", "aes128gcm":
		return 20
	case "aes256gcm8", "aes-256-gcm-8":
		return 18
	case "aes256gcm12", "aes-256-gcm-12":
		return 19
	case "aes256gcm16", "aes-256-gcm-16", "aes256gcm":
		return 20
	case "chacha20poly1305":
		return 28
	default:
		return 0
	}
}

// TransformIDIntegrity returns the IKE transform ID for an integrity algorithm.
func TransformIDIntegrity(name string) uint16 {
	switch strings.ToLower(name) {
	case "hmac-md5-96", "md5":
		return 1
	case "hmac-sha1-96", "sha1":
		return 2
	case "hmac-sha256-128", "sha256":
		return 12
	case "hmac-sha384-192", "sha384":
		return 13
	case "hmac-sha512-256", "sha512":
		return 14
	default:
		return 0
	}
}

// TransformIDPRF returns the IKE transform ID for a PRF algorithm.
func TransformIDPRF(name string) uint16 {
	switch strings.ToLower(name) {
	case "hmac-md5", "md5":
		return 1
	case "hmac-sha1", "sha1":
		return 2
	case "hmac-sha256", "sha256":
		return 5
	case "hmac-sha384", "sha384":
		return 6
	case "hmac-sha512", "sha512":
		return 7
	default:
		return 0
	}
}

// TransformIDDH returns the IKE transform ID for a DH group.
func TransformIDDH(name string) uint16 {
	switch strings.ToLower(name) {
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
	case "curve25519":
		return 31
	default:
		return 0
	}
}

// KeyLength returns the key length for an encryption algorithm.
func KeyLength(name string) int {
	switch strings.ToLower(name) {
	case "aes128", "aes-128", "aes128gcm", "aes128gcm8", "aes128gcm12", "aes128gcm16":
		return 128
	case "aes192", "aes-192":
		return 192
	case "aes256", "aes-256", "aes256gcm", "aes256gcm8", "aes256gcm12", "aes256gcm16":
		return 256
	case "3des":
		return 192
	case "chacha20poly1305":
		return 256
	default:
		return 0
	}
}
