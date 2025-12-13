// GoIPsec - Pure Go IPsec VPN Client
// This is the main entry point for the IPsec VPN client.
package main

import (
	"context"
	"fmt"
	"os"
	"os/signal"
	"syscall"

	"github.com/spf13/cobra"

	"github.com/sagerenn/goipsec/internal/logger"
	"github.com/sagerenn/goipsec/pkg/client"
	"github.com/sagerenn/goipsec/pkg/config"
)

var (
	cfgFile   string
	logLevel  string
	logFormat string
)

func main() {
	if err := rootCmd.Execute(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

var rootCmd = &cobra.Command{
	Use:   "goipsec",
	Short: "Pure Go IPsec VPN Client",
	Long: `GoIPsec is a userspace IPsec VPN client written in pure Go.

It establishes IPsec connections using IKEv1/IKEv2 and exposes
the tunnel as a SOCKS5 proxy for application-level VPN access.

Features:
  - Pure Go implementation (no CGO)
  - IKEv1 and IKEv2 support
  - Multiple authentication methods (PSK, X.509, EAP)
  - SOCKS5 proxy for tunnel access
  - Cross-platform (Linux, macOS, Windows)`,
}

var connectCmd = &cobra.Command{
	Use:   "connect",
	Short: "Connect to VPN gateway",
	Long:  "Establish an IPsec VPN connection to the configured gateway.",
	RunE:  runConnect,
}

var versionCmd = &cobra.Command{
	Use:   "version",
	Short: "Print version information",
	Run: func(cmd *cobra.Command, args []string) {
		fmt.Println("goipsec version 0.1.0")
		fmt.Println("Built with Go")
	},
}

func init() {
	rootCmd.PersistentFlags().StringVarP(&cfgFile, "config", "c", "", "config file path")
	rootCmd.PersistentFlags().StringVarP(&logLevel, "log-level", "l", "info", "log level (debug, info, warn, error)")
	rootCmd.PersistentFlags().StringVar(&logFormat, "log-format", "text", "log format (text, json)")

	connectCmd.Flags().String("gateway", "", "VPN gateway address (overrides config)")
	connectCmd.Flags().String("psk", "", "Pre-shared key (overrides config)")
	connectCmd.Flags().String("proxy", "127.0.0.1:1080", "SOCKS5 proxy listen address")

	rootCmd.AddCommand(connectCmd)
	rootCmd.AddCommand(versionCmd)
}

func runConnect(cmd *cobra.Command, args []string) error {
	// Setup logger
	logOpts := logger.Options{
		Level:  logger.ParseLevel(logLevel),
		Format: logFormat,
		Output: os.Stderr,
	}
	log := logger.New(logOpts)
	logger.SetDefault(log)

	// Load configuration
	var cfg *config.Config
	var err error

	if cfgFile != "" {
		cfg, err = config.Load(cfgFile)
		if err != nil {
			return fmt.Errorf("load config: %w", err)
		}
	} else {
		cfg = config.DefaultConfig()
	}

	// Override from flags
	if gateway, _ := cmd.Flags().GetString("gateway"); gateway != "" {
		cfg.Connection.Gateway = gateway
	}
	if psk, _ := cmd.Flags().GetString("psk"); psk != "" {
		cfg.Auth.Method = "psk"
		cfg.Auth.PSK = psk
	}
	// Only override proxy if explicitly set on CLI
	if cmd.Flags().Changed("proxy") {
		proxyAddr, _ := cmd.Flags().GetString("proxy")
		cfg.Proxy.Listen = proxyAddr
	}

	// Validate config
	if cfg.Connection.Gateway == "" {
		return fmt.Errorf("gateway address is required (use --gateway or config file)")
	}
	if cfg.Auth.Method == "psk" && cfg.Auth.PSK == "" {
		return fmt.Errorf("PSK is required for PSK authentication (use --psk or config file)")
	}

	// Create client
	vpnClient, err := client.New(cfg, log)
	if err != nil {
		return fmt.Errorf("create client: %w", err)
	}

	// Setup signal handling
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)

	go func() {
		<-sigCh
		log.Info("received shutdown signal")
		cancel()
	}()

	// Handle events
	go func() {
		for event := range vpnClient.Events() {
			switch event.Type {
			case client.EventConnecting:
				log.Info("connecting to VPN gateway...")
			case client.EventConnected:
				data := event.Data.(map[string]interface{})
				log.Info("VPN connected",
					"local_ip", data["local_ip"],
					"proxy", data["proxy"],
				)
				fmt.Printf("\n=== VPN Connected ===\n")
				fmt.Printf("Local IP: %v\n", data["local_ip"])
				fmt.Printf("SOCKS5 Proxy: %v\n", data["proxy"])
				fmt.Printf("\nConfigure your applications to use SOCKS5 proxy at %v\n", data["proxy"])
				fmt.Printf("Press Ctrl+C to disconnect.\n\n")
			case client.EventDisconnected:
				log.Info("VPN disconnected")
			case client.EventReconnecting:
				data := event.Data.(map[string]interface{})
				log.Info("reconnecting to VPN", "attempt", data["attempt"])
				fmt.Printf("\n=== Reconnecting (attempt %v) ===\n", data["attempt"])
			case client.EventRekeying:
				log.Info("rekeying SA", "message", event.Message)
			case client.EventRekeyComplete:
				log.Info("rekey completed", "message", event.Message)
			case client.EventDPDFailed:
				data := event.Data.(map[string]interface{})
				log.Warn("DPD failed - peer may be dead", "fail_count", data["fail_count"])
			case client.EventError:
				log.Error("VPN error", "error", event.Error)
			}
		}
	}()

	// Run with auto-reconnect (handles both Connect and Run)
	if err := vpnClient.RunWithAutoReconnect(ctx); err != nil && ctx.Err() == nil {
		return fmt.Errorf("run: %w", err)
	}

	// Disconnect
	vpnClient.Disconnect()

	log.Info("VPN client stopped")
	return nil
}
