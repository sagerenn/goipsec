# GoIPsec

A pure Go userspace IPsec VPN client that establishes IKEv1/IKEv2 connections and exposes the tunnel as a SOCKS5 proxy for application-level VPN access.

## Features

- **Pure Go Implementation** - No CGO dependencies, fully cross-platform
- **IKEv1 and IKEv2 Support** - Dual protocol implementation
- **Multiple Authentication Methods**
  - Pre-Shared Key (PSK)
  - X.509 Certificates (RSA/ECDSA)
  - EAP-MSCHAPv2 (IKEv2)
  - XAUTH (IKEv1)
- **L2TP over IPsec** - Transport mode with PPP tunneling
- **SOCKS5 Proxy Interface** - Route application traffic through the VPN
- **NAT Traversal** - Automatic NAT-T detection and UDP encapsulation
- **Advanced Features**
  - Auto-reconnect with exponential backoff
  - IKE and ESP SA rekeying
  - Dead Peer Detection (DPD)
  - IKE fragmentation support

## Architecture

```
┌─────────────────────────────────────────────────────────────────────┐
│                         GoIPsec Client                              │
├─────────────────────────────────────────────────────────────────────┤
│  ┌─────────────┐  ┌─────────────┐  ┌─────────────┐  ┌────────────┐ │
│  │   CLI       │  │   Config    │  │   Logger    │  │   Events   │ │
│  │ (Cobra)     │  │   (YAML)    │  │             │  │            │ │
│  └──────┬──────┘  └──────┬──────┘  └──────┬──────┘  └─────┬──────┘ │
│         └────────────────┼────────────────┼───────────────┘        │
│                          ▼                ▼                        │
│  ┌─────────────────────────────────────────────────────────────┐   │
│  │                    Client Orchestrator                       │   │
│  │         (Connection lifecycle, reconnect, rekey)             │   │
│  └──────────────────────────┬──────────────────────────────────┘   │
│                             │                                      │
│         ┌───────────────────┼───────────────────┐                  │
│         ▼                   ▼                   ▼                  │
│  ┌─────────────┐     ┌─────────────┐     ┌─────────────┐          │
│  │  IKE Stack  │     │  ESP Stack  │     │  SOCKS5     │          │
│  │  (v1 & v2)  │     │  (SAD/SPD)  │     │  Proxy      │          │
│  └──────┬──────┘     └──────┬──────┘     └──────┬──────┘          │
│         │                   │                   │                  │
│         ▼                   ▼                   ▼                  │
│  ┌─────────────────────────────────────────────────────────────┐   │
│  │                    Crypto Framework                          │   │
│  │  (AES, 3DES, ChaCha20, HMAC, DH Groups, PRF)                │   │
│  └─────────────────────────────────────────────────────────────┘   │
│                             │                                      │
│         ┌───────────────────┼───────────────────┐                  │
│         ▼                   ▼                   ▼                  │
│  ┌─────────────┐     ┌─────────────┐     ┌─────────────┐          │
│  │  Transport  │     │  Netstack   │     │    L2TP     │          │
│  │  (UDP/NAT-T)│     │  (gVisor)   │     │    (PPP)    │          │
│  └─────────────┘     └─────────────┘     └─────────────┘          │
└─────────────────────────────────────────────────────────────────────┘
```

### Package Structure

```
goipsec/
├── cmd/goipsec/          # CLI entry point
├── pkg/
│   ├── client/           # VPN client orchestrator
│   ├── ike/              # IKE protocol implementation
│   │   ├── v1/           # IKEv1 (Main Mode, XAUTH, Mode Config)
│   │   ├── v2/           # IKEv2 (State machine, EAP)
│   │   └── message/      # IKE message encoding/decoding
│   ├── esp/              # ESP packet processing (SAD, SPD)
│   ├── crypto/           # Cryptographic algorithms
│   ├── auth/             # Authentication (PSK, Cert, EAP)
│   ├── transport/        # Network transport (UDP, NAT-T)
│   ├── netstack/         # Userspace networking (gVisor)
│   ├── proxy/            # SOCKS5 proxy server
│   ├── l2tp/             # L2TP protocol
│   ├── ppp/              # PPP protocol
│   └── config/           # Configuration management
├── internal/
│   └── logger/           # Structured logging
└── examples/
    └── config.yaml       # Example configuration
```

## Installation

### From Source

```bash
# Clone the repository
git clone https://github.com/sagerenn/goipsec.git
cd goipsec

# Build
go build -o goipsec ./cmd/goipsec

# Or install directly
go install ./cmd/goipsec
```

### Requirements

- Go 1.24 or later

## Usage

### Quick Start

```bash
# Connect with PSK authentication
goipsec connect --gateway vpn.example.com --psk "your-secret-key"

# Connect with configuration file
goipsec connect -c config.yaml

# Show version
goipsec version
```

### Command Line Options

```
goipsec connect [flags]

Flags:
  -c, --config string     Config file path
  -l, --log-level string  Log level: debug, info, warn, error (default "info")
      --log-format string Log format: text, json (default "text")
      --gateway string    VPN gateway address (overrides config)
      --psk string        Pre-shared key (overrides config)
      --proxy string      SOCKS5 proxy listen address (default "127.0.0.1:1080")
```

### Using the VPN

Once connected, GoIPsec exposes a SOCKS5 proxy. Configure your applications to use it:

```bash
# Example: curl through the VPN
curl --proxy socks5h://127.0.0.1:1080 https://api.ipify.org

# Example: SSH through the VPN
ssh -o ProxyCommand='nc -x 127.0.0.1:1080 %h %p' user@internal-server

# Example: Firefox
# Settings > Network Settings > Manual proxy > SOCKS Host: 127.0.0.1, Port: 1080
```

## Configuration

Create a YAML configuration file for advanced settings:

```yaml
# Connection settings
connection:
  gateway: vpn.example.com
  ike_version: 2  # 1 for IKEv1, 2 for IKEv2

# Authentication
auth:
  method: eap  # psk, certificate, eap, xauth

  # For PSK
  # psk: "your-secret-key"

  # For EAP (IKEv2)
  eap:
    method: mschapv2
    username: "user@example.com"
    password: "password"

  # For XAUTH (IKEv1)
  # xauth:
  #   username: "user"
  #   password: "password"

  # For certificates
  # certificate:
  #   cert_file: "/path/to/client.crt"
  #   key_file: "/path/to/client.key"
  #   ca_file: "/path/to/ca.crt"

# IKE proposals (Phase 1)
ike_proposals:
  - encryption: aes256
    integrity: sha256
    dh_group: modp2048

# ESP proposals (Phase 2)
esp_proposals:
  - encryption: aes256
    integrity: sha1

# SOCKS5 proxy
proxy:
  listen: "127.0.0.1:1080"

# Advanced settings
advanced:
  nat_traversal: auto  # auto, force, disable

  dpd:
    enabled: true
    interval: 30s
    timeout: 150s

  reconnect:
    enabled: true
    max_retries: 0      # 0 = unlimited
    initial_delay: 5s
    max_delay: 5m

  rekey:
    ike_enabled: true
    esp_enabled: true
```

See [examples/config.yaml](examples/config.yaml) for a complete configuration reference.

### Supported Algorithms

**Encryption:**
- AES-CBC (128, 192, 256)
- AES-GCM (128, 256)
- 3DES
- ChaCha20-Poly1305

**Integrity:**
- HMAC-SHA1
- HMAC-SHA2 (256, 384, 512)
- HMAC-MD5 (legacy)

**DH Groups:**
- MODP: 1024, 1536, 2048, 3072, 4096, 6144, 8192
- ECP: 256, 384, 521

**PRF:**
- PRF-HMAC-SHA1
- PRF-HMAC-SHA2 (256, 384, 512)
- PRF-HMAC-MD5

## VPN Modes

### IKEv2 (Recommended)

Standard IKEv2 with tunnel mode ESP. Supports:
- EAP-MSCHAPv2 authentication
- PSK authentication
- Certificate authentication
- Traffic selectors for split tunneling

### IKEv1 with XAUTH

Legacy IKEv1 Main Mode with extended authentication:
- PSK + XAUTH (username/password)
- Mode Config for IP assignment
- Compatible with Cisco, Juniper, and other legacy VPNs

### L2TP over IPsec

L2TP tunneling over IPsec transport mode:
- PPP authentication (PAP, CHAP, MS-CHAP)
- Compatible with Windows L2TP/IPsec servers
- Enable with `l2tp.enabled: true` in config

## How It Works

1. **IKE Negotiation** - Establishes a secure channel with the VPN gateway using IKEv1 or IKEv2
2. **Authentication** - Authenticates using PSK, certificates, or EAP/XAUTH
3. **Child SA Creation** - Negotiates ESP parameters for data encryption
4. **Tunnel Setup** - Creates a userspace IP stack using gVisor's netstack
5. **SOCKS5 Proxy** - Exposes the tunnel as a local SOCKS5 proxy
6. **Packet Processing** - Routes application traffic through the encrypted tunnel

## Dependencies

| Package | Purpose |
|---------|---------|
| [gvisor.dev/gvisor](https://gvisor.dev) | Userspace network stack |
| [github.com/spf13/cobra](https://github.com/spf13/cobra) | CLI framework |
| [github.com/things-go/go-socks5](https://github.com/things-go/go-socks5) | SOCKS5 server |
| [golang.org/x/crypto](https://pkg.go.dev/golang.org/x/crypto) | Cryptographic primitives |
| [gopkg.in/yaml.v3](https://github.com/go-yaml/yaml) | YAML configuration |

## License

MIT License

## Contributing

Contributions are welcome! Please feel free to submit issues and pull requests.
