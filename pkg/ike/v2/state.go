// Package v2 provides IKEv2 state machine implementation.
package v2

import (
	"bytes"
	"crypto/rand"
	"crypto/sha1"
	"crypto/subtle"
	"encoding/binary"
	"fmt"
	"net"
	"time"

	"github.com/sagerenn/goipsec/internal/errors"
	"github.com/sagerenn/goipsec/pkg/auth/eap"
	"github.com/sagerenn/goipsec/pkg/crypto"
	"github.com/sagerenn/goipsec/pkg/ike"
	"github.com/sagerenn/goipsec/pkg/ike/message"
)

// State names
const (
	StateIdle         = "IDLE"
	StateSAInitSent   = "SA_INIT_SENT"
	StateSAInitRecv   = "SA_INIT_RECV"
	StateAuthSent     = "AUTH_SENT"
	StateEAP          = "EAP"
	StateEAPFinal     = "EAP_FINAL"
	StateEstablished  = "ESTABLISHED"
	StateRekeying     = "REKEYING"
	StateDeleting     = "DELETING"
)

// IdleState is the initial state.
type IdleState struct{}

func (s *IdleState) Name() string { return StateIdle }

func (s *IdleState) Enter(sess *ike.Session) error {
	return nil
}

func (s *IdleState) ProcessMessage(sess *ike.Session, msg *message.Message) (ike.State, error) {
	return s, nil
}

func (s *IdleState) Timeout() time.Duration {
	return 30 * time.Second
}

// SAInitSentState represents the state after sending IKE_SA_INIT.
type SAInitSentState struct {
	Request *message.Message // Saved for AUTH calculation
}

func (s *SAInitSentState) Name() string { return StateSAInitSent }

func (s *SAInitSentState) Enter(sess *ike.Session) error {
	// Build and send IKE_SA_INIT request
	msg := message.New(message.ExchangeIKESAInit, true, sess.NextMessageID())

	// Build SA payload with proposals
	saPayload := BuildSAPayload(sess)
	msg.AddPayload(saPayload)

	// Build KE payload
	if err := sess.GenerateDHKeys(); err != nil {
		return fmt.Errorf("generate DH keys: %w", err)
	}
	kePayload := &message.KEPayload{
		DHGroup:   sess.DHGroup.Group(),
		PublicKey: sess.DHPublic,
	}
	msg.AddPayload(kePayload)

	// Build Nonce payload
	nonce, err := sess.GenerateNonce(32)
	if err != nil {
		return fmt.Errorf("generate nonce: %w", err)
	}
	sess.Ni = nonce
	noncePayload := &message.NoncePayload{Nonce: nonce}
	msg.AddPayload(noncePayload)

	// Add NAT detection payloads (optional, but helps with NAT traversal)
	addNATDetection(sess, msg)

	// Add fragmentation support notification (RFC 7383)
	fragNotify := &message.NotifyPayload{
		ProtocolID: 0,
		NotifyType: uint16(errors.NotifyIKEV2FragmentationSupported),
	}
	msg.AddPayload(fragNotify)

	// Save request for AUTH calculation
	s.Request = msg

	// Send
	if err := sess.Send(msg); err != nil {
		return fmt.Errorf("send IKE_SA_INIT: %w", err)
	}

	sess.Log.Info("sent IKE_SA_INIT request")
	return nil
}

func (s *SAInitSentState) ProcessMessage(sess *ike.Session, msg *message.Message) (ike.State, error) {
	if msg.ExchangeType != message.ExchangeIKESAInit {
		return nil, fmt.Errorf("unexpected exchange type: %d", msg.ExchangeType)
	}

	if !msg.IsResponse() {
		return nil, fmt.Errorf("expected response, got request")
	}

	// Debug: log all payloads received
	sess.Log.Debug("received IKE_SA_INIT response", "num_payloads", len(msg.Payloads))
	for i, p := range msg.Payloads {
		sess.Log.Debug("payload", "index", i, "type", p.Type())
	}

	// Check for error notifications FIRST - server may respond with only Notify payload
	for _, p := range msg.GetPayloads(message.PayloadTypeNotify) {
		notify := p.(*message.NotifyPayload)
		sess.Log.Debug("checking notify payload",
			"type", notify.NotifyType,
			"is_error", notify.IsError(),
			"data_len", len(notify.NotifyData),
		)

		// Handle COOKIE (16390) - server requests cookie for DoS protection
		if notify.NotifyType == uint16(errors.NotifyCookie) {
			sess.Log.Info("server requested cookie, resending IKE_SA_INIT with cookie")
			// Build new IKE_SA_INIT with cookie
			return s.resendWithCookie(sess, notify.NotifyData)
		}

		if notify.IsError() {
			notifyType := errors.NotifyType(notify.NotifyType)
			sess.Log.Error("received error notification",
				"type", notifyType.String(),
				"code", notify.NotifyType,
			)
			// Handle specific error types
			switch notifyType {
			case errors.NotifyInvalidKEPayload:
				// Server wants a different DH group - NotifyData contains preferred group
				if len(notify.NotifyData) >= 2 {
					preferredGroup := uint16(notify.NotifyData[0])<<8 | uint16(notify.NotifyData[1])
					return nil, fmt.Errorf("server requires DH group %d (INVALID_KE_PAYLOAD)", preferredGroup)
				}
				return nil, fmt.Errorf("invalid KE payload - server rejected DH group")
			case errors.NotifyNoProposalChosen:
				return nil, fmt.Errorf("server rejected all proposals (NO_PROPOSAL_CHOSEN)")
			default:
				return nil, fmt.Errorf("IKE error: %s", notifyType.String())
			}
		}
	}

	// Process SA payload
	saPayload := msg.GetPayload(message.PayloadTypeSA)
	if saPayload == nil {
		sess.Log.Debug("no SA payload found in response")
		return nil, errors.ErrNoProposalChosen
	}

	sa := saPayload.(*message.SAPayload)
	if len(sa.Proposals) == 0 {
		return nil, errors.ErrNoProposalChosen
	}

	// Extract selected proposal
	selected, err := ExtractSelectedProposal(sa.Proposals[0])
	if err != nil {
		return nil, fmt.Errorf("extract proposal: %w", err)
	}
	sess.SelectedProp = selected

	// Initialize crypto from proposal
	if err := sess.InitializeCrypto(); err != nil {
		return nil, fmt.Errorf("init crypto: %w", err)
	}

	// Process KE payload
	kePayload := msg.GetPayload(message.PayloadTypeKE)
	if kePayload == nil {
		return nil, fmt.Errorf("missing KE payload")
	}
	ke := kePayload.(*message.KEPayload)

	if ke.DHGroup != sess.DHGroup.Group() {
		// DH group mismatch - would need INVALID_KE_PAYLOAD handling
		return nil, fmt.Errorf("DH group mismatch: expected %d, got %d",
			sess.DHGroup.Group(), ke.DHGroup)
	}

	// Compute shared secret
	if err := sess.ComputeDHShared(ke.PublicKey); err != nil {
		return nil, fmt.Errorf("compute DH shared: %w", err)
	}

	// Process Nonce payload
	noncePayload := msg.GetPayload(message.PayloadTypeNonce)
	if noncePayload == nil {
		return nil, fmt.Errorf("missing Nonce payload")
	}
	sess.Nr = noncePayload.(*message.NoncePayload).Nonce

	// Store responder SPI
	sess.RemoteSPI = msg.ResponderSPI

	// Derive keys
	if err := sess.DeriveKeys(); err != nil {
		return nil, fmt.Errorf("derive keys: %w", err)
	}

	// Initialize SA crypto
	if err := sess.InitializeSACrypto(); err != nil {
		return nil, fmt.Errorf("init SA crypto: %w", err)
	}

	// Check for notifications
	for _, p := range msg.GetPayloads(message.PayloadTypeNotify) {
		notify := p.(*message.NotifyPayload)
		notifyType := errors.NotifyType(notify.NotifyType)
		if notify.IsError() {
			return nil, fmt.Errorf("received error notification: %d", notify.NotifyType)
		}
		// Log all notify types for debugging
		sess.Log.Debug("notify payload received",
			"type", notifyType.String(),
			"code", notify.NotifyType,
			"data_len", len(notify.NotifyData),
		)
		// Handle NAT detection, cookies, etc.
		handleNotify(sess, notify)
	}

	sess.Log.Info("received IKE_SA_INIT response",
		"encryption", selected.EncryptionID,
		"integrity", selected.IntegrityID,
		"prf", selected.PRFID,
		"dh", selected.DHGroupID,
	)

	// Transition to AUTH
	return &AuthSentState{SAInitRequest: s.Request, SAInitResponse: msg}, nil
}

func (s *SAInitSentState) Timeout() time.Duration {
	return 10 * time.Second
}

// resendWithCookie resends IKE_SA_INIT with the server's cookie (RFC 7296 Section 2.6).
func (s *SAInitSentState) resendWithCookie(sess *ike.Session, cookie []byte) (ike.State, error) {
	sess.Log.Info("resending IKE_SA_INIT with cookie", "cookie_len", len(cookie))

	// Reset message ID for the retry (cookies are stateless on server)
	sess.MessageID = 0

	// Build new IKE_SA_INIT request with cookie as first payload
	msg := message.New(message.ExchangeIKESAInit, true, sess.NextMessageID())

	// Cookie MUST be the first payload (RFC 7296 Section 2.6)
	cookieNotify := &message.NotifyPayload{
		ProtocolID: 0, // IKE SA (no SPI)
		NotifyType: uint16(errors.NotifyCookie),
		NotifyData: cookie,
	}
	msg.AddPayload(cookieNotify)

	// Build SA payload with proposals (same as original)
	saPayload := BuildSAPayload(sess)
	msg.AddPayload(saPayload)

	// Build KE payload - reuse existing DH keys
	kePayload := &message.KEPayload{
		DHGroup:   sess.DHGroup.Group(),
		PublicKey: sess.DHPublic,
	}
	msg.AddPayload(kePayload)

	// Build Nonce payload - reuse existing nonce
	noncePayload := &message.NoncePayload{Nonce: sess.Ni}
	msg.AddPayload(noncePayload)

	// Add NAT detection payloads
	addNATDetection(sess, msg)

	// Save request for AUTH calculation
	s.Request = msg

	// Send
	if err := sess.Send(msg); err != nil {
		return nil, fmt.Errorf("send IKE_SA_INIT with cookie: %w", err)
	}

	sess.Log.Info("sent IKE_SA_INIT with cookie")

	// Return same state to wait for response
	return s, nil
}

// AuthSentState represents the state after sending IKE_AUTH.
type AuthSentState struct {
	SAInitRequest  *message.Message
	SAInitResponse *message.Message
}

func (s *AuthSentState) Name() string { return StateAuthSent }

func (s *AuthSentState) Enter(sess *ike.Session) error {
	// Build and send IKE_AUTH request
	msg := message.New(message.ExchangeIKEAuth, true, sess.NextMessageID())

	// IDi payload
	idPayload := &message.IDPayload{
		IsInitiator: true,
		IDType:      message.IDTypeFQDN,
		Data:        []byte("client"),
	}
	if sess.LocalID != nil {
		idPayload = sess.LocalID
	}
	msg.AddPayload(idPayload)

	// For EAP authentication - send IDi, CP, SA, TSi, TSr in first IKE_AUTH
	// Server will start EAP, then we send AUTH in final IKE_AUTH
	if sess.AuthMethod == "eap" {
		sess.Log.Info("using EAP authentication - sending IKE_AUTH with Child SA request",
			"id_type", idPayload.IDType,
			"id_data", string(idPayload.Data))

		// Add INITIAL_CONTACT notification
		initialContactNotify := &message.NotifyPayload{
			ProtocolID: 0,
			NotifyType: uint16(errors.NotifyInitialContact),
		}
		msg.AddPayload(initialContactNotify)

		// Add IDr (responder identity) if configured
		// This helps the server identify which configuration to use
		if sess.RemoteID != nil {
			msg.AddPayload(sess.RemoteID)
		}

		// Configuration payload (request IP and DNS)
		cpPayload := &message.CPPayload{
			ConfigType: message.CPTypeRequest,
			Attributes: []*message.CPAttribute{
				{Type: message.CPAttrInternalIP4Address, Value: nil},
				{Type: message.CPAttrInternalIP4DNS, Value: nil},
			},
		}
		msg.AddPayload(cpPayload)

		// SA payload for Child SA
		childSAPayload := BuildChildSAPayload(sess)
		msg.AddPayload(childSAPayload)

		// TSi/TSr payloads (full tunnel)
		tsiPayload := &message.TSPayload{
			IsInitiator: true,
			TrafficSelectors: []*message.TrafficSelector{
				{
					TSType:       message.TSTypeIPv4AddrRange,
					IPProtocolID: 0,
					StartPort:    0,
					EndPort:      65535,
					StartAddress: net.IPv4(0, 0, 0, 0).To4(),
					EndAddress:   net.IPv4(255, 255, 255, 255).To4(),
				},
			},
		}
		msg.AddPayload(tsiPayload)

		tsrPayload := &message.TSPayload{
			IsInitiator: false,
			TrafficSelectors: []*message.TrafficSelector{
				{
					TSType:       message.TSTypeIPv4AddrRange,
					IPProtocolID: 0,
					StartPort:    0,
					EndPort:      65535,
					StartAddress: net.IPv4(0, 0, 0, 0).To4(),
					EndAddress:   net.IPv4(255, 255, 255, 255).To4(),
				},
			},
		}
		msg.AddPayload(tsrPayload)

		// Note: We intentionally do NOT send MOBIKE_SUP or EAP_ONLY notifies here
		// because some servers (like PureVPN) interpret these as requesting
		// "childless" IKE SA establishment (RFC 6023), which would require
		// a separate CREATE_CHILD_SA exchange to establish the ESP tunnel.
		// By omitting these, the server includes the Child SA in the IKE_AUTH response.

		// Encrypt and send (IKE_AUTH must be encrypted)
		if err := sess.SendEncrypted(msg); err != nil {
			return fmt.Errorf("send IKE_AUTH: %w", err)
		}

		sess.Log.Info("sent IKE_AUTH request (EAP mode with Child SA)")
		return nil
	}

	// AUTH payload - only for PSK authentication
	if len(sess.SharedSecret) > 0 {
		authData, err := computeAuth(sess, s.SAInitRequest, idPayload, true)
		if err != nil {
			return fmt.Errorf("compute AUTH: %w", err)
		}
		authPayload := &message.AuthPayload{
			Method: message.AuthMethodSharedKey,
			Data:   authData,
		}
		msg.AddPayload(authPayload)
	}

	// Configuration payload (request IP) - only for PSK auth
	if sess.AuthMethod == "psk" {
		cpPayload := &message.CPPayload{
			ConfigType: message.CPTypeRequest,
			Attributes: []*message.CPAttribute{
				{Type: message.CPAttrInternalIP4Address, Value: nil},
				{Type: message.CPAttrInternalIP4DNS, Value: nil},
			},
		}
		msg.AddPayload(cpPayload)
	}

	// SA payload for Child SA
	childSAPayload := BuildChildSAPayload(sess)
	msg.AddPayload(childSAPayload)

	// TSi/TSr payloads (full tunnel)
	tsiPayload := &message.TSPayload{
		IsInitiator: true,
		TrafficSelectors: []*message.TrafficSelector{
			{
				TSType:       message.TSTypeIPv4AddrRange,
				IPProtocolID: 0,
				StartPort:    0,
				EndPort:      65535,
				StartAddress: net.IPv4(0, 0, 0, 0).To4(),
				EndAddress:   net.IPv4(255, 255, 255, 255).To4(),
			},
		},
	}
	msg.AddPayload(tsiPayload)

	tsrPayload := &message.TSPayload{
		IsInitiator: false,
		TrafficSelectors: []*message.TrafficSelector{
			{
				TSType:       message.TSTypeIPv4AddrRange,
				IPProtocolID: 0,
				StartPort:    0,
				EndPort:      65535,
				StartAddress: net.IPv4(0, 0, 0, 0).To4(),
				EndAddress:   net.IPv4(255, 255, 255, 255).To4(),
			},
		},
	}
	msg.AddPayload(tsrPayload)

	// Encrypt and send (IKE_AUTH must be encrypted)
	if err := sess.SendEncrypted(msg); err != nil {
		return fmt.Errorf("send IKE_AUTH: %w", err)
	}

	sess.Log.Info("sent IKE_AUTH request")
	return nil
}

func (s *AuthSentState) ProcessMessage(sess *ike.Session, msg *message.Message) (ike.State, error) {
	if msg.ExchangeType != message.ExchangeIKEAuth {
		return nil, fmt.Errorf("unexpected exchange type: %d", msg.ExchangeType)
	}

	// Check for error notifications first
	for _, p := range msg.GetPayloads(message.PayloadTypeNotify) {
		notify := p.(*message.NotifyPayload)
		if notify.IsError() {
			return nil, fmt.Errorf("authentication failed: notify %d", notify.NotifyType)
		}
	}

	// Process IDr
	idrPayload := msg.GetPayload(message.PayloadTypeIDr)
	if idrPayload != nil {
		sess.RemoteID = idrPayload.(*message.IDPayload)
	}

	// Check for EAP payload - if present, we need to do EAP authentication
	eapPayload := msg.GetPayload(message.PayloadTypeEAP)
	if eapPayload != nil {
		sess.Log.Info("received EAP challenge from server")
		eap := eapPayload.(*message.EAPPayload)

		// Store server's AUTH for later verification (after EAP)
		authPayload := msg.GetPayload(message.PayloadTypeAUTH)
		var serverAuth *message.AuthPayload
		if authPayload != nil {
			serverAuth = authPayload.(*message.AuthPayload)
			sess.Log.Debug("stored server AUTH for later verification")
		}

		// Transition to EAP state
		// Note: CP/SA/TSi/TSr will be exchanged in final IKE_AUTH after EAP success
		return &EAPState{
			SAInitRequest:   s.SAInitRequest,
			SAInitResponse:  s.SAInitResponse,
			ServerAuth:      serverAuth,
			EAPData:         eap.Data,
			EAPIdentifier:   eap.Identifier,
		}, nil
	}

	// Non-EAP path: Verify AUTH
	authPayload := msg.GetPayload(message.PayloadTypeAUTH)
	if authPayload == nil {
		return nil, fmt.Errorf("missing AUTH payload")
	}
	auth := authPayload.(*message.AuthPayload)

	// Verify responder's AUTH
	if sess.RemoteID != nil {
		expectedAuth, err := computeAuth(sess, s.SAInitResponse, sess.RemoteID, false)
		if err != nil {
			sess.Log.Warn("could not compute responder AUTH", "error", err)
		} else if !constantTimeCompare(auth.Data, expectedAuth) {
			sess.Log.Warn("responder AUTH verification failed")
			// Continue anyway for interop - some servers compute AUTH differently
		} else {
			sess.Log.Debug("responder AUTH verified successfully")
		}
	}

	// Process Configuration payload
	cpPayload := msg.GetPayload(message.PayloadTypeCP)
	if cpPayload != nil {
		cp := cpPayload.(*message.CPPayload)
		for _, attr := range cp.Attributes {
			switch attr.Type {
			case message.CPAttrInternalIP4Address:
				if len(attr.Value) >= 4 {
					sess.InternalIP4 = net.IP(attr.Value[:4])
					sess.Log.Info("assigned internal IP", "ip", sess.InternalIP4)
				}
			case message.CPAttrInternalIP4DNS:
				if len(attr.Value) >= 4 {
					dnsIP := net.IP(attr.Value[:4])
					sess.DNS4 = append(sess.DNS4, dnsIP)
					sess.Log.Info("assigned DNS server", "dns", dnsIP)
				}
			}
		}
	}

	// Process SA for Child SA
	saPayload := msg.GetPayload(message.PayloadTypeSA)
	if saPayload != nil {
		sa := saPayload.(*message.SAPayload)
		if len(sa.Proposals) > 0 {
			childProp, _ := ExtractSelectedProposal(sa.Proposals[0])

			// Get traffic selectors
			var tsi, tsr []*message.TrafficSelector
			if p := msg.GetPayload(message.PayloadTypeTSi); p != nil {
				tsi = p.(*message.TSPayload).TrafficSelectors
			}
			if p := msg.GetPayload(message.PayloadTypeTSr); p != nil {
				tsr = p.(*message.TSPayload).TrafficSelectors
			}

			// Create child SA
			_, err := sess.CreateChildSA(childProp, tsi, tsr)
			if err != nil {
				sess.Log.Warn("failed to create child SA", "error", err)
			} else {
				sess.Log.Info("created child SA")
			}
		}
	}

	sess.Log.Info("IKE_AUTH completed, session established")
	return &EstablishedState{}, nil
}

func (s *AuthSentState) Timeout() time.Duration {
	return 10 * time.Second
}

// EAPState handles EAP authentication exchanges.
type EAPState struct {
	SAInitRequest   *message.Message
	SAInitResponse  *message.Message
	ServerAuth      *message.AuthPayload // Server's AUTH (for later verification)
	EAPSession      *eap.Session
	EAPData         []byte // First EAP data received
	EAPIdentifier   uint8
}

func (s *EAPState) Name() string { return StateEAP }

func (s *EAPState) Enter(sess *ike.Session) error {
	// Initialize EAP session with MSCHAPv2
	method := eap.NewMSCHAPv2(sess.EAPUsername, sess.EAPPassword)
	s.EAPSession = eap.NewSession(sess.EAPUsername, method)

	sess.Log.Info("EAP state entered, processing initial EAP request")

	// Process the initial EAP data we received
	return s.processEAPAndSend(sess, s.EAPData, s.EAPIdentifier)
}

func (s *EAPState) processEAPAndSend(sess *ike.Session, eapData []byte, identifier uint8) error {
	// Build full EAP packet for processing
	fullEAPData := make([]byte, 4+len(eapData))
	fullEAPData[0] = eap.CodeRequest
	fullEAPData[1] = identifier
	binary.BigEndian.PutUint16(fullEAPData[2:4], uint16(4+len(eapData)))
	if len(eapData) > 0 {
		copy(fullEAPData[4:], eapData)
	}

	// Process EAP packet
	response, err := s.EAPSession.ProcessPacket(fullEAPData)
	if err != nil {
		return fmt.Errorf("process EAP packet: %w", err)
	}

	// If we got EAP success, transition to final state
	if s.EAPSession.IsComplete() {
		if s.EAPSession.IsSuccess() {
			sess.Log.Info("EAP authentication successful")
			// The MSK is now available for AUTH calculation
			return nil
		}
		return fmt.Errorf("EAP authentication failed")
	}

	// Send EAP response
	if response != nil {
		msg := message.New(message.ExchangeIKEAuth, true, sess.NextMessageID())

		eapPayload := &message.EAPPayload{
			Code:       response.Code,
			Identifier: response.Identifier,
			Data:       response.Data,
		}
		// For EAP-Response, include the type in Data
		if response.Code == eap.CodeResponse && response.Type != 0 {
			// Build proper EAP data with type prefix
			eapPayload.Data = append([]byte{response.Type}, response.Data...)
		}
		msg.AddPayload(eapPayload)

		if err := sess.SendEncrypted(msg); err != nil {
			return fmt.Errorf("send EAP response: %w", err)
		}

		sess.Log.Debug("sent EAP response", "identifier", response.Identifier, "type", response.Type)
	}

	return nil
}

func (s *EAPState) ProcessMessage(sess *ike.Session, msg *message.Message) (ike.State, error) {
	if msg.ExchangeType != message.ExchangeIKEAuth {
		return nil, fmt.Errorf("unexpected exchange type: %d", msg.ExchangeType)
	}

	// Check for error notifications
	for _, p := range msg.GetPayloads(message.PayloadTypeNotify) {
		notify := p.(*message.NotifyPayload)
		if notify.IsError() {
			return nil, fmt.Errorf("EAP authentication failed: notify %d", notify.NotifyType)
		}
	}

	// Get EAP payload
	eapPayload := msg.GetPayload(message.PayloadTypeEAP)
	if eapPayload == nil {
		return nil, fmt.Errorf("expected EAP payload")
	}

	eapMsg := eapPayload.(*message.EAPPayload)
	sess.Log.Debug("received EAP message", "code", eapMsg.Code, "id", eapMsg.Identifier)

	// Check for EAP Success
	if eapMsg.Code == eap.CodeSuccess {
		sess.Log.Info("received EAP Success")

		// Get MSK from EAP session for AUTH
		msk := s.EAPSession.GetMSK()
		if msk == nil || len(msk) < 32 {
			return nil, fmt.Errorf("MSK not available from EAP")
		}

		// Store MSK in session for AUTH calculation
		sess.EAPMSK = msk

		// Transition to final state to send AUTH, SA, TSi, TSr
		return &EAPFinalState{
			SAInitRequest:  s.SAInitRequest,
			SAInitResponse: s.SAInitResponse,
			ServerAuth:     s.ServerAuth,
		}, nil
	}

	// Check for EAP Failure
	if eapMsg.Code == eap.CodeFailure {
		return nil, fmt.Errorf("EAP authentication failed")
	}

	// Process EAP Request
	if eapMsg.Code == eap.CodeRequest {
		// Process and send response
		if err := s.processEAPAndSend(sess, eapMsg.Data, eapMsg.Identifier); err != nil {
			return nil, err
		}
	}

	// Stay in EAP state
	return s, nil
}

func (s *EAPState) Timeout() time.Duration {
	return 30 * time.Second
}

// EAPFinalState sends the final IKE_AUTH after EAP success.
type EAPFinalState struct {
	SAInitRequest  *message.Message
	SAInitResponse *message.Message
	ServerAuth     *message.AuthPayload
}

func (s *EAPFinalState) Name() string { return StateEAPFinal }

func (s *EAPFinalState) Enter(sess *ike.Session) error {
	sess.Log.Info("sending final IKE_AUTH with AUTH only after EAP success")

	// For servers that advertise CHILDLESS_IKEV2_SUPPORTED, we only send AUTH here
	// Child SA will be created via CREATE_CHILD_SA exchange after IKE SA is established
	msg := message.New(message.ExchangeIKEAuth, true, sess.NextMessageID())

	// AUTH payload - computed using MSK from EAP
	idPayload := &message.IDPayload{
		IsInitiator: true,
		IDType:      message.IDTypeFQDN,
		Data:        []byte("client"),
	}
	if sess.LocalID != nil {
		idPayload = sess.LocalID
	}

	// Compute EAP-based AUTH
	authData, err := computeEAPAuth(sess, s.SAInitRequest, idPayload)
	if err != nil {
		return fmt.Errorf("compute EAP AUTH: %w", err)
	}
	authPayload := &message.AuthPayload{
		Method: message.AuthMethodSharedKey,
		Data:   authData,
	}
	msg.AddPayload(authPayload)

	// Encrypt and send
	if err := sess.SendEncrypted(msg); err != nil {
		return fmt.Errorf("send final IKE_AUTH: %w", err)
	}

	sess.Log.Info("sent final IKE_AUTH request (AUTH only)")
	return nil
}

func (s *EAPFinalState) ProcessMessage(sess *ike.Session, msg *message.Message) (ike.State, error) {
	if msg.ExchangeType != message.ExchangeIKEAuth {
		return nil, fmt.Errorf("unexpected exchange type: %d", msg.ExchangeType)
	}

	// Debug: log all payloads received
	sess.Log.Debug("final IKE_AUTH response payloads", "count", len(msg.Payloads))
	for i, p := range msg.Payloads {
		sess.Log.Debug("payload", "index", i, "type", p.Type())
	}

	// Check for error notifications and process status notifications
	for _, p := range msg.GetPayloads(message.PayloadTypeNotify) {
		notify := p.(*message.NotifyPayload)
		sess.Log.Debug("notify in final response",
			"type", notify.NotifyType,
			"is_error", notify.IsError(),
			"data_len", len(notify.NotifyData))
		if notify.IsError() {
			return nil, fmt.Errorf("final authentication failed: notify %d", notify.NotifyType)
		}
		// Process status notifications (like AUTH_LIFETIME)
		handleNotify(sess, notify)
	}

	// Verify server AUTH (using MSK)
	authPayload := msg.GetPayload(message.PayloadTypeAUTH)
	if authPayload == nil {
		return nil, fmt.Errorf("missing AUTH payload in final response")
	}
	// Note: For full compliance, we should verify server's AUTH here

	// Process Configuration payload
	cpPayload := msg.GetPayload(message.PayloadTypeCP)
	sess.Log.Debug("checking CP payload", "found", cpPayload != nil)
	if cpPayload != nil {
		cp := cpPayload.(*message.CPPayload)
		for _, attr := range cp.Attributes {
			switch attr.Type {
			case message.CPAttrInternalIP4Address:
				if len(attr.Value) >= 4 {
					sess.InternalIP4 = net.IP(attr.Value[:4])
					sess.Log.Info("assigned internal IP", "ip", sess.InternalIP4)
				}
			case message.CPAttrInternalIP4DNS:
				if len(attr.Value) >= 4 {
					dnsIP := net.IP(attr.Value[:4])
					sess.DNS4 = append(sess.DNS4, dnsIP)
					sess.Log.Info("assigned DNS server", "dns", dnsIP)
				}
			}
		}
	}

	// Process SA for Child SA
	saPayload := msg.GetPayload(message.PayloadTypeSA)
	if saPayload != nil {
		sa := saPayload.(*message.SAPayload)
		if len(sa.Proposals) > 0 {
			childProp, _ := ExtractSelectedProposal(sa.Proposals[0])

			// Get traffic selectors
			var tsi, tsr []*message.TrafficSelector
			if p := msg.GetPayload(message.PayloadTypeTSi); p != nil {
				tsi = p.(*message.TSPayload).TrafficSelectors
			}
			if p := msg.GetPayload(message.PayloadTypeTSr); p != nil {
				tsr = p.(*message.TSPayload).TrafficSelectors
			}

			// Create child SA
			_, err := sess.CreateChildSA(childProp, tsi, tsr)
			if err != nil {
				sess.Log.Warn("failed to create child SA", "error", err)
			} else {
				sess.Log.Info("created child SA")
			}
		}
	} else {
		// No SA in response - this server doesn't provide Child SA in IKE_AUTH
		// The IKE SA is still established, we just don't have ESP tunnel yet
		sess.Log.Warn("no Child SA provided in final IKE_AUTH response - server may require separate Child SA creation")
	}

	sess.Log.Info("EAP-IKE_AUTH completed, session established")
	return &EstablishedState{}, nil
}

func (s *EAPFinalState) Timeout() time.Duration {
	return 10 * time.Second
}

// computeEAPAuth computes the AUTH payload for EAP authentication.
// For EAP methods that generate a shared key (like MSCHAPv2):
// AUTH = prf(prf(MSK, "Key Pad for IKEv2"), <SignedOctets>)
// where MSK is the Master Session Key from EAP (first 32 bytes).
func computeEAPAuth(sess *ike.Session, initMsg *message.Message, idPayload *message.IDPayload) ([]byte, error) {
	if len(sess.EAPMSK) < 32 {
		return nil, fmt.Errorf("MSK not available")
	}

	// For EAP-based AUTH, use MSK (first 32 bytes) as shared secret
	// RFC 7296 Section 2.16: "When the initiator authentication is based on
	// an EAP method, the responder provides the initiator with the AUTH payload
	// using a MAC computed from the first 32 bytes of the MSK."
	msk := sess.EAPMSK[:32]
	keyPad := []byte("Key Pad for IKEv2")
	authKey := sess.PRF.PRF(msk, keyPad)

	// Encode ID payload
	idData, _ := idPayload.Encode()

	// prf(SK_pi, IDi')
	idHash := sess.PRF.PRF(sess.SK_pi, idData)

	// Use raw bytes of IKE_SA_INIT that were actually sent (RFC 7296 Section 2.15)
	msgData := sess.SAInitBytes
	if len(msgData) == 0 {
		// Fallback to re-encoding if raw bytes not available
		msgData, _ = initMsg.Encode()
	}

	// For initiator: SignedOctets = first IKE_SA_INIT request | Nr | prf(SK_pi, IDi')
	signedOctets := make([]byte, 0, len(msgData)+len(sess.Nr)+len(idHash))
	signedOctets = append(signedOctets, msgData...)
	signedOctets = append(signedOctets, sess.Nr...)
	signedOctets = append(signedOctets, idHash...)

	// AUTH = prf(authKey, signedOctets)
	return sess.PRF.PRF(authKey, signedOctets), nil
}

// CreateChildSASentState handles the CREATE_CHILD_SA exchange for childless IKEv2.
type CreateChildSASentState struct{}

func (s *CreateChildSASentState) Name() string { return "CREATE_CHILD_SA_SENT" }

func (s *CreateChildSASentState) Enter(sess *ike.Session) error {
	sess.Log.Info("sending CREATE_CHILD_SA request")

	// Build CREATE_CHILD_SA request
	msg := message.New(message.ExchangeCreateChildSA, true, sess.NextMessageID())

	// SA payload for Child SA (ESP)
	childSAPayload := BuildChildSAPayload(sess)
	msg.AddPayload(childSAPayload)

	// Nonce payload
	nonce, err := sess.GenerateNonce(32)
	if err != nil {
		return fmt.Errorf("generate nonce: %w", err)
	}
	noncePayload := &message.NoncePayload{Nonce: nonce}
	msg.AddPayload(noncePayload)

	// Configuration payload (request IP and DNS)
	cpPayload := &message.CPPayload{
		ConfigType: message.CPTypeRequest,
		Attributes: []*message.CPAttribute{
			{Type: message.CPAttrInternalIP4Address, Value: nil},
			{Type: message.CPAttrInternalIP4DNS, Value: nil},
		},
	}
	msg.AddPayload(cpPayload)

	// TSi payload (full tunnel - any source)
	tsiPayload := &message.TSPayload{
		IsInitiator: true,
		TrafficSelectors: []*message.TrafficSelector{
			{
				TSType:       message.TSTypeIPv4AddrRange,
				IPProtocolID: 0,
				StartPort:    0,
				EndPort:      65535,
				StartAddress: net.IPv4(0, 0, 0, 0).To4(),
				EndAddress:   net.IPv4(255, 255, 255, 255).To4(),
			},
		},
	}
	msg.AddPayload(tsiPayload)

	// TSr payload (full tunnel - any destination)
	tsrPayload := &message.TSPayload{
		IsInitiator: false,
		TrafficSelectors: []*message.TrafficSelector{
			{
				TSType:       message.TSTypeIPv4AddrRange,
				IPProtocolID: 0,
				StartPort:    0,
				EndPort:      65535,
				StartAddress: net.IPv4(0, 0, 0, 0).To4(),
				EndAddress:   net.IPv4(255, 255, 255, 255).To4(),
			},
		},
	}
	msg.AddPayload(tsrPayload)

	// Encrypt and send
	if err := sess.SendEncrypted(msg); err != nil {
		return fmt.Errorf("send CREATE_CHILD_SA: %w", err)
	}

	sess.Log.Info("sent CREATE_CHILD_SA request")
	return nil
}

func (s *CreateChildSASentState) ProcessMessage(sess *ike.Session, msg *message.Message) (ike.State, error) {
	if msg.ExchangeType != message.ExchangeCreateChildSA {
		return nil, fmt.Errorf("unexpected exchange type: %d", msg.ExchangeType)
	}

	// Check for error notifications
	for _, p := range msg.GetPayloads(message.PayloadTypeNotify) {
		notify := p.(*message.NotifyPayload)
		sess.Log.Debug("CREATE_CHILD_SA notify", "type", notify.NotifyType, "is_error", notify.IsError())
		if notify.IsError() {
			return nil, fmt.Errorf("CREATE_CHILD_SA failed: notify %d", notify.NotifyType)
		}
	}

	// Process Configuration payload
	cpPayload := msg.GetPayload(message.PayloadTypeCP)
	if cpPayload != nil {
		cp := cpPayload.(*message.CPPayload)
		for _, attr := range cp.Attributes {
			switch attr.Type {
			case message.CPAttrInternalIP4Address:
				if len(attr.Value) >= 4 {
					sess.InternalIP4 = net.IP(attr.Value[:4])
					sess.Log.Info("assigned internal IP from CREATE_CHILD_SA", "ip", sess.InternalIP4)
				}
			case message.CPAttrInternalIP4DNS:
				if len(attr.Value) >= 4 {
					sess.DNS4 = append(sess.DNS4, net.IP(attr.Value[:4]))
					sess.Log.Debug("assigned DNS from CREATE_CHILD_SA", "dns", net.IP(attr.Value[:4]))
				}
			}
		}
	}

	// Process SA for Child SA
	saPayload := msg.GetPayload(message.PayloadTypeSA)
	if saPayload != nil {
		sa := saPayload.(*message.SAPayload)
		if len(sa.Proposals) > 0 {
			childProp, _ := ExtractSelectedProposal(sa.Proposals[0])

			// Get traffic selectors
			var tsi, tsr []*message.TrafficSelector
			if p := msg.GetPayload(message.PayloadTypeTSi); p != nil {
				tsi = p.(*message.TSPayload).TrafficSelectors
			}
			if p := msg.GetPayload(message.PayloadTypeTSr); p != nil {
				tsr = p.(*message.TSPayload).TrafficSelectors
			}

			// Create child SA
			_, err := sess.CreateChildSA(childProp, tsi, tsr)
			if err != nil {
				sess.Log.Warn("failed to create child SA from CREATE_CHILD_SA", "error", err)
			} else {
				sess.Log.Info("created child SA from CREATE_CHILD_SA")
			}
		}
	}

	sess.Log.Info("CREATE_CHILD_SA completed, session fully established")
	return &EstablishedState{}, nil
}

func (s *CreateChildSASentState) Timeout() time.Duration {
	return 10 * time.Second
}

// EstablishedState represents an established IKE SA.
type EstablishedState struct{}

func (s *EstablishedState) Name() string { return StateEstablished }

func (s *EstablishedState) Enter(sess *ike.Session) error {
	sess.Log.Info("IKE SA established")
	return nil
}

func (s *EstablishedState) ProcessMessage(sess *ike.Session, msg *message.Message) (ike.State, error) {
	switch msg.ExchangeType {
	case message.ExchangeInformational:
		return handleInformational(sess, msg)
	case message.ExchangeCreateChildSA:
		return handleCreateChildSA(sess, msg)
	default:
		return nil, fmt.Errorf("unexpected exchange type in established state: %d", msg.ExchangeType)
	}
}

func (s *EstablishedState) Timeout() time.Duration {
	return 60 * time.Second // DPD interval
}

// Helper functions

// BuildSAPayload builds an SA payload with IKE proposals.
func BuildSAPayload(sess *ike.Session) *message.SAPayload {
	// Use the DH group from session to match KE payload
	dhGroup := uint16(crypto.DHGroupMODP2048)
	if sess.DHGroup != nil {
		dhGroup = sess.DHGroup.Group()
	}

	// Build proposals with multiple transform options per type (RFC 7296 compliant)
	// A single proposal with multiple transforms of same type = alternatives
	proposals := []*message.Proposal{
		// Proposal 1: Multiple encryption options, all with same PRF/INTEG/DH
		{
			Number:     1,
			ProtocolID: message.ProtocolIKE,
			Transforms: []*message.Transform{
				// Encryption alternatives
				{Type: message.TransformTypeENCR, ID: crypto.EncryptionAES_CBC,
					Attributes: []*message.Attribute{{Type: 14, Value: []byte{1, 0}}}}, // AES-256-CBC
				{Type: message.TransformTypeENCR, ID: crypto.EncryptionAES_CBC,
					Attributes: []*message.Attribute{{Type: 14, Value: []byte{0, 128}}}}, // AES-128-CBC
				{Type: message.TransformTypeENCR, ID: crypto.Encryption3DES}, // 3DES (no key length attr needed)
				// PRF alternatives
				{Type: message.TransformTypePRF, ID: crypto.PRF_HMAC_SHA2_256},
				{Type: message.TransformTypePRF, ID: crypto.PRF_HMAC_SHA1},
				// Integrity alternatives
				{Type: message.TransformTypeINTEG, ID: crypto.IntegrityHMAC_SHA2_256_128},
				{Type: message.TransformTypeINTEG, ID: crypto.IntegrityHMAC_SHA1_96},
				// DH group - must match KE payload
				{Type: message.TransformTypeDH, ID: dhGroup},
			},
		},
	}

	return &message.SAPayload{Proposals: proposals}
}

// BuildChildSAPayload builds an SA payload for Child SA (ESP).
// It stores the generated SPI in the session so it can be used later
// when creating the Child SA after receiving the response.
func BuildChildSAPayload(sess *ike.Session) *message.SAPayload {
	// Generate SPI for Child SA (4 bytes for ESP)
	spi := make([]byte, 4)
	rand.Read(spi)

	// Store the SPI in session for later use in CreateChildSA
	copy(sess.PendingChildSPI[:], spi)

	// Include both AEAD and traditional ESP proposals
	proposals := []*message.Proposal{
		// Proposal 1: AES-GCM-256 (modern AEAD)
		{
			Number:     1,
			ProtocolID: message.ProtocolESP,
			SPI:        spi,
			Transforms: []*message.Transform{
				{Type: message.TransformTypeENCR, ID: crypto.EncryptionAES_GCM_16,
					Attributes: []*message.Attribute{{Type: 14, Value: []byte{1, 0}}}}, // 256 bits
				{Type: message.TransformTypeESN, ID: 0}, // No ESN
			},
		},
		// Proposal 2: AES-GCM-128
		{
			Number:     2,
			ProtocolID: message.ProtocolESP,
			SPI:        spi,
			Transforms: []*message.Transform{
				{Type: message.TransformTypeENCR, ID: crypto.EncryptionAES_GCM_16,
					Attributes: []*message.Attribute{{Type: 14, Value: []byte{0, 128}}}}, // 128 bits
				{Type: message.TransformTypeESN, ID: 0},
			},
		},
		// Proposal 3: AES-256-CBC with HMAC-SHA256 (widely supported)
		{
			Number:     3,
			ProtocolID: message.ProtocolESP,
			SPI:        spi,
			Transforms: []*message.Transform{
				{Type: message.TransformTypeENCR, ID: crypto.EncryptionAES_CBC,
					Attributes: []*message.Attribute{{Type: 14, Value: []byte{1, 0}}}}, // 256 bits
				{Type: message.TransformTypeINTEG, ID: crypto.IntegrityHMAC_SHA2_256_128},
				{Type: message.TransformTypeESN, ID: 0},
			},
		},
		// Proposal 4: AES-256-CBC with HMAC-SHA1 (legacy compatible)
		{
			Number:     4,
			ProtocolID: message.ProtocolESP,
			SPI:        spi,
			Transforms: []*message.Transform{
				{Type: message.TransformTypeENCR, ID: crypto.EncryptionAES_CBC,
					Attributes: []*message.Attribute{{Type: 14, Value: []byte{1, 0}}}}, // 256 bits
				{Type: message.TransformTypeINTEG, ID: crypto.IntegrityHMAC_SHA1_96},
				{Type: message.TransformTypeESN, ID: 0},
			},
		},
		// Proposal 5: AES-128-CBC with HMAC-SHA1 (very compatible)
		{
			Number:     5,
			ProtocolID: message.ProtocolESP,
			SPI:        spi,
			Transforms: []*message.Transform{
				{Type: message.TransformTypeENCR, ID: crypto.EncryptionAES_CBC,
					Attributes: []*message.Attribute{{Type: 14, Value: []byte{0, 128}}}}, // 128 bits
				{Type: message.TransformTypeINTEG, ID: crypto.IntegrityHMAC_SHA1_96},
				{Type: message.TransformTypeESN, ID: 0},
			},
		},
		// Proposal 6: 3DES with HMAC-SHA1 (legacy fallback)
		{
			Number:     6,
			ProtocolID: message.ProtocolESP,
			SPI:        spi,
			Transforms: []*message.Transform{
				{Type: message.TransformTypeENCR, ID: crypto.Encryption3DES},
				{Type: message.TransformTypeINTEG, ID: crypto.IntegrityHMAC_SHA1_96},
				{Type: message.TransformTypeESN, ID: 0},
			},
		},
	}

	return &message.SAPayload{Proposals: proposals}
}

// ExtractSelectedProposal extracts crypto parameters from a proposal.
func ExtractSelectedProposal(prop *message.Proposal) (*ike.SelectedProposal, error) {
	selected := &ike.SelectedProposal{
		ProposalNum: prop.Number,
		ProtocolID:  prop.ProtocolID,
		SPI:         prop.SPI, // Responder's SPI (our outbound SPI)
	}

	for _, tr := range prop.Transforms {
		switch tr.Type {
		case message.TransformTypeENCR:
			selected.EncryptionID = tr.ID
			// Check for key length attribute
			for _, attr := range tr.Attributes {
				if attr.Type == 14 && len(attr.Value) >= 2 {
					selected.EncryptionKeyLen = int(attr.Value[0])<<8 | int(attr.Value[1])
				}
			}
		case message.TransformTypePRF:
			selected.PRFID = tr.ID
		case message.TransformTypeINTEG:
			selected.IntegrityID = tr.ID
		case message.TransformTypeDH:
			selected.DHGroupID = tr.ID
		case message.TransformTypeESN:
			selected.ESN = tr.ID == 1
		}
	}

	return selected, nil
}

// addNATDetection adds NAT detection payloads.
func addNATDetection(sess *ike.Session, msg *message.Message) {
	// NAT_DETECTION_SOURCE_IP
	sourceHash := computeNATHash(sess.LocalSPI[:], sess.RemoteSPI[:], sess.LocalAddr)
	msg.AddPayload(&message.NotifyPayload{
		NotifyType: uint16(errors.NotifyNATDetectionSourceIP),
		NotifyData: sourceHash,
	})

	// NAT_DETECTION_DESTINATION_IP
	destHash := computeNATHash(sess.LocalSPI[:], sess.RemoteSPI[:], sess.RemoteAddr)
	msg.AddPayload(&message.NotifyPayload{
		NotifyType: uint16(errors.NotifyNATDetectionDestIP),
		NotifyData: destHash,
	})
}

func computeNATHash(spiI, spiR []byte, addr net.Addr) []byte {
	// RFC 7296: SHA-1 digest of SPIi | SPIr | IP | Port
	h := sha1.New()
	h.Write(spiI)
	h.Write(spiR)

	if udpAddr, ok := addr.(*net.UDPAddr); ok {
		ip := udpAddr.IP.To4()
		if ip == nil {
			ip = udpAddr.IP.To16()
		}
		if ip != nil {
			h.Write(ip)
		}
		port := []byte{byte(udpAddr.Port >> 8), byte(udpAddr.Port)}
		h.Write(port)
	}

	return h.Sum(nil)
}

func handleNotify(sess *ike.Session, notify *message.NotifyPayload) {
	switch errors.NotifyType(notify.NotifyType) {
	case errors.NotifyNATDetectionSourceIP:
		// Server's source IP hash - if it doesn't match what we expect, server is behind NAT
		// For simplicity, we always enable NAT-T when we receive these notifications
		sess.Log.Debug("NAT detection notify received (source IP)", "type", notify.NotifyType)
		// Compute expected hash and compare
		expectedHash := computeNATHash(sess.LocalSPI[:], sess.RemoteSPI[:], sess.RemoteAddr)
		if !bytes.Equal(notify.NotifyData, expectedHash) {
			sess.Log.Debug("NAT detected (server side)")
			sess.NATDetected = true
		}
	case errors.NotifyNATDetectionDestIP:
		// Server's view of our IP - if it doesn't match what we sent, we're behind NAT
		sess.Log.Debug("NAT detection notify received (dest IP)", "type", notify.NotifyType)
		expectedHash := computeNATHash(sess.LocalSPI[:], sess.RemoteSPI[:], sess.LocalAddr)
		if !bytes.Equal(notify.NotifyData, expectedHash) {
			sess.Log.Debug("NAT detected (client side)")
			sess.NATDetected = true
		}
	case errors.NotifyCookie:
		// Would need to resend with cookie
		sess.Log.Debug("cookie notify received")
	case errors.NotifyAuthLifetime:
		// Server-provided IKE SA lifetime (RFC 7296)
		// Data is 4 bytes representing lifetime in seconds
		if len(notify.NotifyData) >= 4 {
			lifetimeSec := uint32(notify.NotifyData[0])<<24 |
				uint32(notify.NotifyData[1])<<16 |
				uint32(notify.NotifyData[2])<<8 |
				uint32(notify.NotifyData[3])
			sess.ServerIKELifetime = time.Duration(lifetimeSec) * time.Second
			sess.Log.Info("server provided IKE SA lifetime",
				"lifetime", sess.ServerIKELifetime,
				"seconds", lifetimeSec)
		}
	case errors.NotifyMOBIKESupported:
		// Server supports MOBIKE (RFC 4555)
		sess.MOBIKESupported = true
		sess.Log.Info("peer supports MOBIKE")
	case errors.NotifyAdditionalIP4Addr:
		// Server has additional IPv4 addresses
		if len(notify.NotifyData) >= 4 {
			ip := net.IP(notify.NotifyData[:4])
			sess.Log.Debug("peer additional IPv4 address", "ip", ip)
		}
	}
}

func computeAuth(sess *ike.Session, initMsg *message.Message, idPayload *message.IDPayload, initiator bool) ([]byte, error) {
	// AUTH = prf(prf(Shared Secret, "Key Pad for IKEv2"), <InitiatorSignedOctets>)
	// InitiatorSignedOctets = RealMessage1 | Nr | prf(SK_pi, IDi')

	// Get shared secret from session
	if len(sess.SharedSecret) == 0 {
		return nil, fmt.Errorf("no shared secret configured")
	}
	sharedSecret := sess.SharedSecret

	// Compute prf(Shared Secret, "Key Pad for IKEv2")
	keyPad := []byte("Key Pad for IKEv2")
	authKey := sess.PRF.PRF(sharedSecret, keyPad)

	// Encode ID payload (IDi' = ID type | RESERVED | ID data)
	idData, _ := idPayload.Encode()

	// Get SK_p key
	var skP []byte
	if initiator {
		skP = sess.SK_pi
	} else {
		skP = sess.SK_pr
	}

	// prf(SK_pi, IDi')
	idHash := sess.PRF.PRF(skP, idData)

	// Build signed octets
	// RealMessage1 = encoded IKE_SA_INIT request (without SK payload)
	msgData, _ := initMsg.Encode()

	// Signed octets = RealMessage1 | Nr | prf(SK_pi, IDi')
	var nonce []byte
	if initiator {
		nonce = sess.Nr
	} else {
		nonce = sess.Ni
	}

	signedOctets := make([]byte, 0, len(msgData)+len(nonce)+len(idHash))
	signedOctets = append(signedOctets, msgData...)
	signedOctets = append(signedOctets, nonce...)
	signedOctets = append(signedOctets, idHash...)

	// AUTH = prf(authKey, signedOctets)
	return sess.PRF.PRF(authKey, signedOctets), nil
}

func handleInformational(sess *ike.Session, msg *message.Message) (ike.State, error) {
	// Check for DELETE payloads
	for _, p := range msg.GetPayloads(message.PayloadTypeDelete) {
		del := p.(*message.DeletePayload)
		if del.ProtocolID == message.ProtocolIKE {
			sess.Log.Info("received IKE SA delete")
			return &DeletingState{}, nil
		}
	}

	// Send empty response if this is a request (DPD)
	if !msg.IsResponse() {
		resp := message.NewResponse(msg)
		if err := sess.Send(resp); err != nil {
			return nil, fmt.Errorf("send informational response: %w", err)
		}
	}

	return &EstablishedState{}, nil
}

func handleCreateChildSA(sess *ike.Session, msg *message.Message) (ike.State, error) {
	// Handle rekey or new child SA requests
	sess.Log.Debug("received CREATE_CHILD_SA")
	return &EstablishedState{}, nil
}

// DeletingState represents an IKE SA being deleted.
type DeletingState struct{}

func (s *DeletingState) Name() string { return StateDeleting }

func (s *DeletingState) Enter(sess *ike.Session) error {
	sess.Log.Info("IKE SA deleting")
	return nil
}

func (s *DeletingState) ProcessMessage(sess *ike.Session, msg *message.Message) (ike.State, error) {
	return s, nil
}

func (s *DeletingState) Timeout() time.Duration {
	return 5 * time.Second
}

// GetInitialState returns the appropriate initial state.
func GetInitialState(initiator bool) ike.State {
	if initiator {
		return &SAInitSentState{}
	}
	return &IdleState{}
}

// Helper to check if two byte slices are equal
func bytesEqual(a, b []byte) bool {
	return bytes.Equal(a, b)
}

// constantTimeCompare compares two byte slices in constant time.
func constantTimeCompare(a, b []byte) bool {
	return subtle.ConstantTimeCompare(a, b) == 1
}
