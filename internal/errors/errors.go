// Package errors defines error types for the IPsec client.
package errors

import (
	"errors"
	"fmt"
)

// Sentinel errors for IKE protocol
var (
	ErrInvalidMessage       = errors.New("invalid IKE message")
	ErrInvalidHeader        = errors.New("invalid IKE header")
	ErrInvalidPayload       = errors.New("invalid IKE payload")
	ErrUnsupportedVersion   = errors.New("unsupported IKE version")
	ErrUnsupportedExchange  = errors.New("unsupported exchange type")
	ErrNoProposalChosen     = errors.New("no proposal chosen")
	ErrAuthenticationFailed = errors.New("authentication failed")
	ErrInvalidCertificate   = errors.New("invalid certificate")
	ErrTimeout              = errors.New("operation timed out")
	ErrRetransmitExceeded   = errors.New("retransmit limit exceeded")
	ErrInvalidState         = errors.New("invalid state transition")
	ErrInvalidSPI           = errors.New("invalid SPI")
	ErrInvalidMessageID     = errors.New("invalid message ID")
	ErrCriticalPayload      = errors.New("unsupported critical payload")
	ErrMalformedPayload     = errors.New("malformed payload")
)

// Sentinel errors for ESP
var (
	ErrSANotFound            = errors.New("security association not found")
	ErrReplayDetected        = errors.New("replay attack detected")
	ErrIntegrityCheckFailed  = errors.New("integrity check failed")
	ErrDecryptionFailed      = errors.New("decryption failed")
	ErrEncryptionFailed      = errors.New("encryption failed")
	ErrPacketTooShort        = errors.New("packet too short")
	ErrInvalidPadding        = errors.New("invalid padding")
	ErrSequenceNumberWrap    = errors.New("sequence number wrap")
	ErrTrafficSelectorNoMatch = errors.New("traffic selector mismatch")
)

// Sentinel errors for cryptography
var (
	ErrUnsupportedAlgorithm = errors.New("unsupported algorithm")
	ErrInvalidKeySize       = errors.New("invalid key size")
	ErrInvalidIVSize        = errors.New("invalid IV size")
	ErrInvalidBlockSize     = errors.New("invalid block size")
	ErrKeyDerivationFailed  = errors.New("key derivation failed")
	ErrDHComputationFailed  = errors.New("DH computation failed")
)

// Sentinel errors for authentication
var (
	ErrInvalidPSK           = errors.New("invalid pre-shared key")
	ErrCertificateExpired   = errors.New("certificate expired")
	ErrCertificateRevoked   = errors.New("certificate revoked")
	ErrCertificateUntrusted = errors.New("certificate not trusted")
	ErrEAPFailed            = errors.New("EAP authentication failed")
	ErrIdentityMismatch     = errors.New("identity mismatch")
)

// Sentinel errors for network/transport
var (
	ErrConnectionClosed  = errors.New("connection closed")
	ErrConnectionRefused = errors.New("connection refused")
	ErrNotConnected      = errors.New("not connected")
	ErrNetworkUnreachable = errors.New("network unreachable")
	ErrHostUnreachable   = errors.New("host unreachable")
	ErrBindFailed        = errors.New("bind failed")
	ErrNATTFailed        = errors.New("NAT-T negotiation failed")
)

// Sentinel errors for configuration
var (
	ErrInvalidConfig     = errors.New("invalid configuration")
	ErrMissingConfig     = errors.New("missing required configuration")
	ErrConfigParseFailed = errors.New("configuration parse failed")
)

// IKEError wraps errors with IKE-specific context.
type IKEError struct {
	NotifyType   NotifyType
	Err          error
	MessageID    uint32
	ExchangeType ExchangeType
}

func (e *IKEError) Error() string {
	return fmt.Sprintf("IKE error [%s] in %s (msgid=%d): %v",
		e.NotifyType, e.ExchangeType, e.MessageID, e.Err)
}

func (e *IKEError) Unwrap() error {
	return e.Err
}

// NewIKEError creates a new IKEError.
func NewIKEError(notifyType NotifyType, err error, msgID uint32, exchType ExchangeType) *IKEError {
	return &IKEError{
		NotifyType:   notifyType,
		Err:          err,
		MessageID:    msgID,
		ExchangeType: exchType,
	}
}

// NotifyType represents IKE Notify message types (RFC 7296).
type NotifyType uint16

// IKE Notify message types - Error types (0-16383)
const (
	NotifyUnsupportedCriticalPayload NotifyType = 1
	NotifyInvalidIKESPI              NotifyType = 4
	NotifyInvalidMajorVersion        NotifyType = 5
	NotifyInvalidSyntax              NotifyType = 7
	NotifyInvalidMessageID           NotifyType = 9
	NotifyInvalidSPI                 NotifyType = 11
	NotifyNoProposalChosen           NotifyType = 14
	NotifyInvalidKEPayload           NotifyType = 17
	NotifyAuthenticationFailed       NotifyType = 24
	NotifySinglePairRequired         NotifyType = 34
	NotifyNoAdditionalSAS            NotifyType = 35
	NotifyInternalAddressFailure     NotifyType = 36
	NotifyFailedCPRequired           NotifyType = 37
	NotifyTSUnacceptable             NotifyType = 38
	NotifyInvalidSelectors           NotifyType = 39
	NotifyTemporaryFailure           NotifyType = 43
	NotifyChildSANotFound            NotifyType = 44
)

// IKE Notify message types - Status types (16384-65535)
const (
	NotifyInitialContact           NotifyType = 16384
	NotifySetWindowSize            NotifyType = 16385
	NotifyAdditionalTSPossible     NotifyType = 16386
	NotifyIPCompSupported          NotifyType = 16387
	NotifyNATDetectionSourceIP     NotifyType = 16388
	NotifyNATDetectionDestIP       NotifyType = 16389
	NotifyCookie                   NotifyType = 16390
	NotifyUseTransportMode         NotifyType = 16391
	NotifyHTTPCertLookupSupported  NotifyType = 16392
	NotifyRekeyIKESA               NotifyType = 16393
	NotifyESPTFCPaddingNotSupported NotifyType = 16394
	NotifyNonFirstFragmentsAlso    NotifyType = 16395
	NotifyMobIKESupported          NotifyType = 16396
	NotifyAdditionalIP4Address     NotifyType = 16397
	NotifyAdditionalIP6Address     NotifyType = 16398
	NotifyNoAdditionalAddresses    NotifyType = 16399
	NotifyUpdateSAAddresses        NotifyType = 16400
	NotifyCookies2                 NotifyType = 16401
	NotifyNoNATSAlive              NotifyType = 16402
	NotifyAuthLifetime             NotifyType = 16403  // RFC 7296 - SA lifetime in seconds
	NotifyEAPOnlyAuthentication    NotifyType = 16404  // RFC 5998
	NotifyMultipleAuthSupported    NotifyType = 16404  // RFC 4739 - Multiple authentication
	NotifyMOBIKESupported          NotifyType = 16396  // RFC 4555 - MOBIKE
	NotifyAdditionalIP4Addr        NotifyType = 16397  // RFC 4555 - Additional IPv4 address
	NotifyAdditionalIP6Addr        NotifyType = 16398  // RFC 4555 - Additional IPv6 address
	NotifyIKEV2FragmentationSupported NotifyType = 16430
	NotifySignatureHashAlgorithms  NotifyType = 16431
	NotifyMessageIDSyncSupported   NotifyType = 16420  // RFC 6311 - Message ID sync
)

func (n NotifyType) String() string {
	switch n {
	case NotifyUnsupportedCriticalPayload:
		return "UNSUPPORTED_CRITICAL_PAYLOAD"
	case NotifyInvalidIKESPI:
		return "INVALID_IKE_SPI"
	case NotifyInvalidMajorVersion:
		return "INVALID_MAJOR_VERSION"
	case NotifyInvalidSyntax:
		return "INVALID_SYNTAX"
	case NotifyInvalidMessageID:
		return "INVALID_MESSAGE_ID"
	case NotifyInvalidSPI:
		return "INVALID_SPI"
	case NotifyNoProposalChosen:
		return "NO_PROPOSAL_CHOSEN"
	case NotifyInvalidKEPayload:
		return "INVALID_KE_PAYLOAD"
	case NotifyAuthenticationFailed:
		return "AUTHENTICATION_FAILED"
	case NotifyTSUnacceptable:
		return "TS_UNACCEPTABLE"
	case NotifyInvalidSelectors:
		return "INVALID_SELECTORS"
	case NotifyTemporaryFailure:
		return "TEMPORARY_FAILURE"
	case NotifyChildSANotFound:
		return "CHILD_SA_NOT_FOUND"
	case NotifyInitialContact:
		return "INITIAL_CONTACT"
	case NotifyNATDetectionSourceIP:
		return "NAT_DETECTION_SOURCE_IP"
	case NotifyNATDetectionDestIP:
		return "NAT_DETECTION_DESTINATION_IP"
	case NotifyCookie:
		return "COOKIE"
	case NotifyUseTransportMode:
		return "USE_TRANSPORT_MODE"
	case NotifyRekeyIKESA:
		return "REKEY_SA"
	case NotifyMobIKESupported:
		return "MOBIKE_SUPPORTED"
	case NotifyEAPOnlyAuthentication:
		return "EAP_ONLY_AUTHENTICATION"
	case NotifyIKEV2FragmentationSupported:
		return "IKEV2_FRAGMENTATION_SUPPORTED"
	case NotifySignatureHashAlgorithms:
		return "SIGNATURE_HASH_ALGORITHMS"
	default:
		return fmt.Sprintf("NOTIFY_%d", n)
	}
}

// IsError returns true if the notify type is an error (< 16384).
func (n NotifyType) IsError() bool {
	return n < 16384
}

// ExchangeType represents IKE exchange types.
type ExchangeType uint8

const (
	ExchangeIKESAInit      ExchangeType = 34
	ExchangeIKEAuth        ExchangeType = 35
	ExchangeCreateChildSA  ExchangeType = 36
	ExchangeInformational  ExchangeType = 37
	// IKEv1 exchange types
	ExchangeBase          ExchangeType = 1
	ExchangeIdentityProtection ExchangeType = 2 // Main Mode
	ExchangeAuthentication ExchangeType = 3
	ExchangeAggressive     ExchangeType = 4
	ExchangeInformationalV1 ExchangeType = 5
	ExchangeQuickMode      ExchangeType = 32
	ExchangeNewGroupMode   ExchangeType = 33
)

func (e ExchangeType) String() string {
	switch e {
	case ExchangeIKESAInit:
		return "IKE_SA_INIT"
	case ExchangeIKEAuth:
		return "IKE_AUTH"
	case ExchangeCreateChildSA:
		return "CREATE_CHILD_SA"
	case ExchangeInformational:
		return "INFORMATIONAL"
	case ExchangeBase:
		return "BASE"
	case ExchangeIdentityProtection:
		return "IDENTITY_PROTECTION"
	case ExchangeAuthentication:
		return "AUTHENTICATION_ONLY"
	case ExchangeAggressive:
		return "AGGRESSIVE"
	case ExchangeInformationalV1:
		return "INFORMATIONAL_V1"
	case ExchangeQuickMode:
		return "QUICK_MODE"
	case ExchangeNewGroupMode:
		return "NEW_GROUP_MODE"
	default:
		return fmt.Sprintf("EXCHANGE_%d", e)
	}
}

// ESPError wraps errors with ESP-specific context.
type ESPError struct {
	SPI uint32
	Seq uint32
	Err error
}

func (e *ESPError) Error() string {
	return fmt.Sprintf("ESP error [SPI=0x%08x, Seq=%d]: %v", e.SPI, e.Seq, e.Err)
}

func (e *ESPError) Unwrap() error {
	return e.Err
}

// NewESPError creates a new ESPError.
func NewESPError(spi, seq uint32, err error) *ESPError {
	return &ESPError{SPI: spi, Seq: seq, Err: err}
}

// ConfigError wraps configuration errors with field context.
type ConfigError struct {
	Field string
	Err   error
}

func (e *ConfigError) Error() string {
	return fmt.Sprintf("config error in %s: %v", e.Field, e.Err)
}

func (e *ConfigError) Unwrap() error {
	return e.Err
}

// NewConfigError creates a new ConfigError.
func NewConfigError(field string, err error) *ConfigError {
	return &ConfigError{Field: field, Err: err}
}

// Wrap wraps an error with additional context.
func Wrap(err error, msg string) error {
	if err == nil {
		return nil
	}
	return fmt.Errorf("%s: %w", msg, err)
}

// Wrapf wraps an error with formatted context.
func Wrapf(err error, format string, args ...any) error {
	if err == nil {
		return nil
	}
	return fmt.Errorf("%s: %w", fmt.Sprintf(format, args...), err)
}

// Is reports whether any error in err's chain matches target.
func Is(err, target error) bool {
	return errors.Is(err, target)
}

// As finds the first error in err's chain that matches target.
func As(err error, target any) bool {
	return errors.As(err, target)
}

// Join returns an error wrapping the given errors.
func Join(errs ...error) error {
	return errors.Join(errs...)
}
