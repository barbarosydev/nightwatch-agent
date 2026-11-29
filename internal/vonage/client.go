package vonage

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
)

const (
	DefaultBrand          = "Nightwatch"
	DefaultChannelTimeout = 60
)

var (
	msisdnRe       = regexp.MustCompile(`^[1-9]\d{7,14}$`)
	smsFromAlphaRe = regexp.MustCompile(`^[A-Za-z0-9]{1,11}$`)
	smsFromNumRe   = regexp.MustCompile(`^[1-9]\d{6,14}$`)
	allowedLocales = map[string]bool{
		"en-us": true, "en-gb": true, "es-es": true, "es-mx": true,
		"es-us": true, "it-it": true, "fr-fr": true, "de-de": true,
		"ru-ru": true, "hi-in": true, "pt-br": true, "pt-pt": true, "id-id": true,
	}
)

// VerifyOutcome is the result of checking a Verify v2 6-digit OTP code.
type VerifyOutcome string

const (
	VerifyApproved  VerifyOutcome = "approved"
	VerifyWrongCode VerifyOutcome = "wrong_code"
	VerifyExpired   VerifyOutcome = "expired"
)

// UplinkError is a retryable Vonage transport/throttle failure (contains zero PII/secrets).
type UplinkError struct {
	Msg       string
	Ambiguous bool
}

func (e *UplinkError) Error() string { return e.Msg }

// PermanentError is a terminal Vonage refusal (bad creds, no balance, trial whitelist).
type PermanentError struct {
	Msg  string
	Code int
}

func (e *PermanentError) Error() string { return e.Msg }

// DeliveryUnknownError indicates an SMS POST may have reached Vonage; do not auto-resend.
type DeliveryUnknownError struct{ Msg string }

func (e *DeliveryUnknownError) Error() string { return e.Msg }

// Balance holds the free /account/get-balance response.
type Balance struct {
	Value      float64 `json:"value"`
	AutoReload bool    `json:"auto_reload"`
}

// Settings holds Vonage credentials loaded from environment variables.
type Settings struct {
	APIKey         string
	APISecret      string
	OncallNumber   string
	Brand          string
	SMSFrom        string
	Locale         string
	ChannelTimeout int

	// Optional Voice API TTS credentials (JWT auth).
	ApplicationID string
	PrivateKeyPEM []byte
	VoiceFrom     string
}

// NormalizeMSISDN validates and normalizes an E.164 phone number to digits-only (no '+'/'00').
func NormalizeMSISDN(raw string) (string, error) {
	cleaned := strings.NewReplacer(" ", "", "-", "", "(", "", ")", "").Replace(strings.TrimSpace(raw))
	if strings.HasPrefix(cleaned, "+") {
		cleaned = cleaned[1:]
	} else if strings.HasPrefix(cleaned, "00") {
		cleaned = cleaned[2:]
	}
	if !msisdnRe.MatchString(cleaned) {
		return "", errors.New("NIGHTWATCH_ONCALL_NUMBER must be an E.164 number, e.g. +4915100000000")
	}
	return cleaned, nil
}

// MaskMSISDN masks a normalized E.164 number for safe display in logs and UI.
func MaskMSISDN(msisdn string) string {
	if len(msisdn) < 7 {
		return "••••"
	}
	return fmt.Sprintf("+%s •••• %s", msisdn[:2], msisdn[len(msisdn)-4:])
}

// MaskedNumber returns the masked on-call destination.
func (s *Settings) MaskedNumber() string {
	return MaskMSISDN(s.OncallNumber)
}

// HasVoiceAPI reports whether optional Voice API TTS credentials are configured.
func (s *Settings) HasVoiceAPI() bool {
	return s != nil && s.ApplicationID != "" && len(s.PrivateKeyPEM) > 0 && s.VoiceFrom != ""
}

// SettingsFromEnv loads Vonage config from getenv; returns (nil, nil) when disabled or unconfigured.
func SettingsFromEnv(getenv func(string) string) (*Settings, error) {
	if getenv == nil {
		getenv = os.Getenv
	}
	kill := strings.TrimSpace(strings.ToLower(getenv("NIGHTWATCH_VONAGE")))
	if kill == "0" || kill == "false" || kill == "off" {
		return nil, nil
	}

	key := strings.TrimSpace(getenv("VONAGE_API_KEY"))
	secret := strings.TrimSpace(getenv("VONAGE_API_SECRET"))
	rawNum := strings.TrimSpace(getenv("NIGHTWATCH_ONCALL_NUMBER"))
	if key == "" || secret == "" || rawNum == "" {
		return nil, nil
	}
	num, err := NormalizeMSISDN(rawNum)
	if err != nil {
		return nil, err
	}

	brand := strings.TrimSpace(getenv("NIGHTWATCH_VONAGE_BRAND"))
	if brand == "" {
		brand = DefaultBrand
	}
	if len(brand) > 16 {
		brand = brand[:16]
	}

	smsFrom := strings.TrimSpace(getenv("NIGHTWATCH_SMS_FROM"))
	if !smsFromAlphaRe.MatchString(smsFrom) && !smsFromNumRe.MatchString(smsFrom) {
		smsFrom = DefaultBrand
	}

	locale := strings.ToLower(strings.TrimSpace(getenv("NIGHTWATCH_VONAGE_LOCALE")))
	if !allowedLocales[locale] {
		locale = ""
	}

	chTimeout := DefaultChannelTimeout
	if rawTO := strings.TrimSpace(getenv("NIGHTWATCH_VONAGE_CHANNEL_TIMEOUT")); rawTO != "" {
		if n, convErr := strconv.Atoi(rawTO); convErr == nil {
			if n < 15 {
				n = 15
			} else if n > 900 {
				n = 900
			}
			chTimeout = n
		}
	}

	s := &Settings{
		APIKey:         key,
		APISecret:      secret,
		OncallNumber:   num,
		Brand:          brand,
		SMSFrom:        smsFrom,
		Locale:         locale,
		ChannelTimeout: chTimeout,
	}

	// Optional Voice API TTS credentials.
	appID := strings.TrimSpace(getenv("VONAGE_APPLICATION_ID"))
	privRaw := strings.TrimSpace(getenv("VONAGE_PRIVATE_KEY"))
	voiceFromRaw := strings.TrimSpace(getenv("VONAGE_VOICE_FROM"))
	if appID != "" && privRaw != "" && voiceFromRaw != "" {
		voiceFrom, verr := NormalizeMSISDN(voiceFromRaw)
		if verr != nil {
			return nil, fmt.Errorf("VONAGE_VOICE_FROM invalid: %w", verr)
		}
		var pemBytes []byte
		if strings.Contains(privRaw, "BEGIN") {
			pemBytes = []byte(strings.ReplaceAll(privRaw, `\n`, "\n"))
		} else {
			abs, aerr := filepath.Abs(filepath.Clean(privRaw))
			if aerr != nil {
				return nil, fmt.Errorf("resolve VONAGE_PRIVATE_KEY path: %w", aerr)
			}
			root, rerr := os.OpenRoot(filepath.Dir(abs))
			if rerr != nil {
				return nil, fmt.Errorf("open VONAGE_PRIVATE_KEY directory: %w", rerr)
			}
			f, oerr := root.Open(filepath.Base(abs))
			if oerr != nil {
				_ = root.Close()
				return nil, fmt.Errorf("read VONAGE_PRIVATE_KEY file: %w", oerr)
			}
			const maxKeyBytes = 64 << 10
			pemBytes, err = io.ReadAll(io.LimitReader(f, maxKeyBytes+1))
			_ = f.Close()
			_ = root.Close()
			if err != nil {
				return nil, fmt.Errorf("read VONAGE_PRIVATE_KEY file: %w", err)
			}
			if len(pemBytes) > maxKeyBytes {
				return nil, fmt.Errorf("VONAGE_PRIVATE_KEY file exceeds %d bytes", maxKeyBytes)
			}
		}
		if _, perr := parseRSAPrivateKey(pemBytes); perr != nil {
			return nil, fmt.Errorf("invalid VONAGE_PRIVATE_KEY: %w", perr)
		}
		s.ApplicationID = appID
		s.PrivateKeyPEM = pemBytes
		s.VoiceFrom = voiceFrom
	}

	return s, nil
}

// VerifyClient abstracts Vonage Verify v2 step-up 2FA.
type VerifyClient interface {
	Start(ctx context.Context, to, clientRef string, voiceOnly bool) (string, error)
	Check(ctx context.Context, requestID, code string) (VerifyOutcome, error)
	NextWorkflow(ctx context.Context, requestID string) error
	Cancel(ctx context.Context, requestID string) error
}

// SMSSender abstracts Vonage SMS delivery.
type SMSSender interface {
	Send(ctx context.Context, to, text, clientRef string) (string, error)
}

// VoiceCaller abstracts outbound voice escalation (Voice API TTS with Verify voice fallback).
type VoiceCaller interface {
	Call(ctx context.Context, to, message, clientRef string) (callID string, mode string, err error)
}

// Client implements VerifyClient, SMSSender, VoiceCaller, and Balance queries using stdlib HTTP.
type Client struct {
	settings *Settings
	http     *http.Client
	apiBase  string
	restBase string
}

// NewClient builds a Vonage REST client (optional custom RoundTripper for offline tests).
func NewClient(settings *Settings, rt http.RoundTripper) *Client {
	if rt == nil {
		rt = http.DefaultTransport
	}
	return &Client{
		settings: settings,
		http: &http.Client{
			Transport: rt,
			Timeout:   15 * time.Second,
		},
		apiBase:  "https://api.nexmo.com",
		restBase: "https://rest.nexmo.com",
	}
}

// Settings returns the active Vonage settings.
func (c *Client) Settings() *Settings { return c.settings }

// FetchBalance calls the free /account/get-balance endpoint to validate credentials.
func (c *Client) FetchBalance(ctx context.Context) (Balance, error) {
	q := url.Values{}
	q.Set("api_key", c.settings.APIKey)
	q.Set("api_secret", c.settings.APISecret)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.restBase+"/account/get-balance?"+q.Encode(), nil)
	if err != nil {
		return Balance{}, &UplinkError{Msg: "Vonage balance request error"}
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return Balance{}, &UplinkError{Msg: "Vonage uplink unavailable"}
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
		return Balance{}, &UplinkError{Msg: "Vonage authentication failed (check API key/secret)"}
	}
	if resp.StatusCode != http.StatusOK {
		return Balance{}, &UplinkError{Msg: fmt.Sprintf("Vonage balance query failed (HTTP %d)", resp.StatusCode)}
	}
	var out Balance
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&out); err != nil {
		return Balance{}, &UplinkError{Msg: "Vonage balance decode error"}
	}
	return out, nil
}

// Start initiates a Verify v2 SMS->Voice (or voice-only) challenge.
func (c *Client) Start(ctx context.Context, to, clientRef string, voiceOnly bool) (string, error) {
	wf := []map[string]string{{"channel": "sms", "to": to}, {"channel": "voice", "to": to}}
	if voiceOnly {
		wf = []map[string]string{{"channel": "voice", "to": to}}
	}
	if len(clientRef) > 16 {
		clientRef = clientRef[:16]
	}
	payload := map[string]any{
		"brand":           c.settings.Brand,
		"workflow":        wf,
		"code_length":     6,
		"channel_timeout": c.settings.ChannelTimeout,
		"client_ref":      clientRef,
	}
	if c.settings.Locale != "" {
		payload["locale"] = c.settings.Locale
	}

	body, _ := json.Marshal(payload)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.apiBase+"/v2/verify", bytes.NewReader(body))
	if err != nil {
		return "", &UplinkError{Msg: "Vonage Verify request error"}
	}
	req.SetBasicAuth(c.settings.APIKey, c.settings.APISecret)
	req.Header.Set("Content-Type", "application/json")

	resp, err := c.http.Do(req)
	if err != nil {
		return "", &UplinkError{Msg: "Vonage uplink unavailable", Ambiguous: true}
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return "", &UplinkError{Msg: fmt.Sprintf("Vonage Verify refused the request (HTTP %d)", resp.StatusCode)}
	}
	var parsed struct {
		RequestID string `json:"request_id"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&parsed); err != nil || parsed.RequestID == "" {
		return "", &UplinkError{Msg: "Vonage Verify returned empty request_id"}
	}
	return parsed.RequestID, nil
}

// Check verifies a 6-digit Verify v2 OTP code.
func (c *Client) Check(ctx context.Context, requestID, code string) (VerifyOutcome, error) {
	cleaned := strings.ReplaceAll(strings.TrimSpace(code), " ", "")
	body, _ := json.Marshal(map[string]string{"code": cleaned})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.apiBase+"/v2/verify/"+url.PathEscape(requestID), bytes.NewReader(body))
	if err != nil {
		return "", &UplinkError{Msg: "Vonage Verify check request error"}
	}
	req.SetBasicAuth(c.settings.APIKey, c.settings.APISecret)
	req.Header.Set("Content-Type", "application/json")

	resp, err := c.http.Do(req)
	if err != nil {
		return "", &UplinkError{Msg: "Vonage uplink unavailable"}
	}
	defer resp.Body.Close()

	switch resp.StatusCode {
	case http.StatusOK:
		var parsed struct {
			Status string `json:"status"`
		}
		_ = json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&parsed)
		if parsed.Status == "completed" {
			return VerifyApproved, nil
		}
		return VerifyWrongCode, nil
	case http.StatusBadRequest:
		return VerifyWrongCode, nil
	case http.StatusNotFound, http.StatusConflict, http.StatusGone:
		return VerifyExpired, nil
	default:
		return "", &UplinkError{Msg: fmt.Sprintf("Vonage Verify check failed (HTTP %d)", resp.StatusCode)}
	}
}

// NextWorkflow advances an active Verify v2 request immediately to Voice fallback ("Call me instead").
func (c *Client) NextWorkflow(ctx context.Context, requestID string) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.apiBase+"/v2/verify/"+url.PathEscape(requestID)+"/next_workflow", nil)
	if err != nil {
		return &UplinkError{Msg: "Vonage Verify fallback request error"}
	}
	req.SetBasicAuth(c.settings.APIKey, c.settings.APISecret)
	resp, err := c.http.Do(req)
	if err != nil {
		return &UplinkError{Msg: "Vonage uplink unavailable"}
	}
	defer resp.Body.Close()

	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		return nil
	}
	if resp.StatusCode == http.StatusNotFound || resp.StatusCode == http.StatusConflict {
		return &UplinkError{Msg: "No further fallback channel available or request expired"}
	}
	return &UplinkError{Msg: fmt.Sprintf("Vonage Verify fallback failed (HTTP %d)", resp.StatusCode)}
}

// Cancel cancels an active Verify v2 request so delayed voice fallbacks never fire.
func (c *Client) Cancel(ctx context.Context, requestID string) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodDelete, c.apiBase+"/v2/verify/"+url.PathEscape(requestID), nil)
	if err != nil {
		return &UplinkError{Msg: "Vonage Verify cancel request error"}
	}
	req.SetBasicAuth(c.settings.APIKey, c.settings.APISecret)
	resp, err := c.http.Do(req)
	if err != nil {
		return &UplinkError{Msg: "Vonage uplink unavailable"}
	}
	defer resp.Body.Close()

	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		return nil
	}
	if resp.StatusCode == http.StatusNotFound || resp.StatusCode == http.StatusConflict || resp.StatusCode == http.StatusGone {
		return nil // already terminal on provider
	}
	return &UplinkError{Msg: fmt.Sprintf("Vonage Verify cancel failed (HTTP %d)", resp.StatusCode)}
}

// Send dispatches a single-septet GSM-7 SMS via Vonage SMS API.
func (c *Client) Send(ctx context.Context, to, text, clientRef string) (string, error) {
	payload := map[string]any{
		"api_key":    c.settings.APIKey,
		"api_secret": c.settings.APISecret,
		"from":       c.settings.SMSFrom,
		"to":         to,
		"text":       text,
		"type":       "text",
	}
	if clientRef != "" {
		if len(clientRef) > 40 {
			clientRef = clientRef[:40]
		}
		payload["client-ref"] = clientRef
	}
	body, _ := json.Marshal(payload)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.restBase+"/sms/json", bytes.NewReader(body))
	if err != nil {
		return "", &UplinkError{Msg: "Vonage SMS request error"}
	}
	req.Header.Set("Content-Type", "application/json")

	resp, err := c.http.Do(req)
	if err != nil {
		return "", &UplinkError{Msg: "Vonage uplink unavailable"}
	}
	defer resp.Body.Close()

	if resp.StatusCode >= 500 {
		return "", &DeliveryUnknownError{Msg: fmt.Sprintf("Vonage SMS HTTP %d (outcome unknown)", resp.StatusCode)}
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return "", &UplinkError{Msg: fmt.Sprintf("Vonage SMS refused (HTTP %d)", resp.StatusCode)}
	}

	var parsed struct {
		Messages []struct {
			Status    string `json:"status"`
			MessageID string `json:"message-id"`
			ErrorText string `json:"error-text"`
		} `json:"messages"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&parsed); err != nil || len(parsed.Messages) == 0 {
		return "", &DeliveryUnknownError{Msg: "Vonage SMS response unreadable (outcome unknown)"}
	}

	first := parsed.Messages[0]
	if first.Status == "0" {
		return first.MessageID, nil
	}
	code, _ := strconv.Atoi(first.Status)
	switch code {
	case 1:
		return "", &UplinkError{Msg: "Vonage SMS throttled; retrying"}
	case 4:
		return "", &PermanentError{Msg: "Vonage SMS auth failed (check API key/secret)", Code: 4}
	case 9:
		return "", &PermanentError{Msg: "Vonage SMS insufficient credit", Code: 9}
	case 29:
		return "", &PermanentError{Msg: "Vonage trial restriction: destination not whitelisted", Code: 29}
	default:
		return "", &UplinkError{Msg: fmt.Sprintf("Vonage SMS refused (code %s)", first.Status)}
	}
}

// Call triggers an outbound Voice API TTS call when JWT Voice credentials are present,
// otherwise falls back cleanly to a Verify v2 voice-only call.
func (c *Client) Call(ctx context.Context, to, message, clientRef string) (string, string, error) {
	if !c.settings.HasVoiceAPI() {
		reqID, err := c.Start(ctx, to, clientRef, true)
		return reqID, "verify_voice", err
	}

	token, err := SignVoiceJWT(c.settings.ApplicationID, c.settings.PrivateKeyPEM, time.Now().UTC())
	if err != nil {
		return "", "voice_api", &PermanentError{Msg: "Vonage Voice JWT signing failed"}
	}

	payload := map[string]any{
		"to":   []map[string]string{{"type": "phone", "number": to}},
		"from": map[string]string{"type": "phone", "number": c.settings.VoiceFrom},
		"ncco": []map[string]any{
			{
				"action": "talk",
				"text":   message,
			},
		},
	}
	body, _ := json.Marshal(payload)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.apiBase+"/v1/calls", bytes.NewReader(body))
	if err != nil {
		return "", "voice_api", &UplinkError{Msg: "Vonage Voice request error"}
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")

	resp, err := c.http.Do(req)
	if err != nil {
		return "", "voice_api", &UplinkError{Msg: "Vonage Voice uplink unavailable"}
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
		return "", "voice_api", &PermanentError{Msg: "Vonage Voice auth failed (check Application ID and private key)", Code: resp.StatusCode}
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return "", "voice_api", &UplinkError{Msg: fmt.Sprintf("Vonage Voice refused call (HTTP %d)", resp.StatusCode)}
	}

	var parsed struct {
		UUID string `json:"uuid"`
	}
	_ = json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&parsed)
	return parsed.UUID, "voice_api", nil
}

// SignVoiceJWT signs a short-lived RS256 JWT for Vonage Voice API authentication using stdlib crypto.
func SignVoiceJWT(appID string, privPEM []byte, now time.Time) (string, error) {
	privKey, err := parseRSAPrivateKey(privPEM)
	if err != nil {
		return "", err
	}

	jtiBytes := make([]byte, 16)
	_, _ = rand.Read(jtiBytes)

	headerJSON, _ := json.Marshal(map[string]string{"alg": "RS256", "typ": "JWT"})
	claimsJSON, _ := json.Marshal(map[string]any{
		"application_id": appID,
		"iat":            now.Unix(),
		"exp":            now.Add(15 * time.Minute).Unix(),
		"jti":            hex.EncodeToString(jtiBytes),
	})

	enc := base64.RawURLEncoding
	signingInput := enc.EncodeToString(headerJSON) + "." + enc.EncodeToString(claimsJSON)
	digest := sha256.Sum256([]byte(signingInput))
	sig, err := rsa.SignPKCS1v15(rand.Reader, privKey, crypto.SHA256, digest[:])
	if err != nil {
		return "", err
	}
	return signingInput + "." + enc.EncodeToString(sig), nil
}

func parseRSAPrivateKey(pemBytes []byte) (*rsa.PrivateKey, error) {
	block, _ := pem.Decode(pemBytes)
	if block == nil {
		return nil, errors.New("no PEM block found")
	}
	if k, err := x509.ParsePKCS1PrivateKey(block.Bytes); err == nil {
		return k, nil
	}
	anyKey, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, err
	}
	rsaKey, ok := anyKey.(*rsa.PrivateKey)
	if !ok {
		return nil, errors.New("private key is not RSA")
	}
	return rsaKey, nil
}
