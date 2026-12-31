// Unauthenticated sign-in: the calls Discord's own login page makes —
// email/password, the MFA step and the QR ticket exchange — wired through the
// same proxy-aware HTTP client as every other request. Wire shapes follow the
// Serein reference implementation (live-unverified there too).
package discord

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// Login failures carry fixed labels; remote text is never surfaced.
var (
	ErrInvalidLogin    = errors.New("login or password is invalid")
	ErrNewLocation     = errors.New("new login location detected. Open the link Discord emailed you, then log in again")
	ErrPasswordReset   = errors.New("Discord requires a password reset for this account")
	ErrInvalidCode     = errors.New("that code was not accepted. Check it and try again")
	ErrTicketExpired   = errors.New("this sign-in took too long. Enter your password again")
	ErrCaptchaRejected = errors.New("Discord asked for another verification after the first one. Wait a moment and try again")
	ErrUnsupportedMFA  = errors.New("this MFA method is not available for the account")
	ErrRequiredAction  = errors.New("Discord signed the account in but wants a step first, such as a new password")
	ErrCaptchaRequired = errors.New("Discord asked for a captcha; sign in with the QR code instead")
	ErrRestricted      = errors.New("this account is restricted from signing in here")
	ErrBlocked         = errors.New("this network is blocked by Discord")
	ErrProtocol        = errors.New("unexpected sign-in answer from Discord")
)

// RateLimitedError reports the wait Discord asked for.
type RateLimitedError struct{ Seconds int }

func (e *RateLimitedError) Error() string {
	return fmt.Sprintf("Discord asked to wait %d seconds", e.Seconds)
}

// RejectedError reports an unexpected HTTP status.
type RejectedError struct{ Status int }

func (e *RejectedError) Error() string {
	return "discord: sign-in rejected with HTTP " + strconv.Itoa(e.Status)
}

// MfaChallenge is the second step after the password.
type MfaChallenge struct {
	Ticket   string
	Instance string
	Totp     bool
	Sms      bool
	Backup   bool
}

// Allows reports whether a method applies to this challenge.
func (c *MfaChallenge) Allows(totp, sms, backup bool) bool {
	switch {
	case totp:
		return c.Totp
	case sms:
		return c.Sms
	case backup:
		return c.Backup
	}
	return false
}

// LoginResult is one completed password step.
type LoginResult struct {
	Token   string // set when Discord signed the account in
	Mfa     *MfaChallenge
	Captcha bool
}

const maxLoginBody = 64 * 1024

// doLoginCall posts one unauthenticated login call and returns the status with
// a bounded body.
func (c *Client) doLoginCall(ctx context.Context, path string, form any) (int, []byte, error) {
	encoded, err := json.Marshal(form)
	if err != nil {
		return 0, nil, err
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, apiBase+path, bytes.NewReader(encoded))
	if err != nil {
		return 0, nil, err
	}
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("User-Agent", "privaein (native age-privacy client, +github.com/n3xumc0r3/privaein)")
	response, err := c.http.Do(request)
	if err != nil {
		return 0, nil, err
	}
	defer response.Body.Close()
	body := make([]byte, 0, 512)
	chunk := make([]byte, 4096)
	for {
		n, readErr := response.Body.Read(chunk)
		body = append(body, chunk[:n]...)
		if len(body) > maxLoginBody {
			return response.StatusCode, nil, errors.New("discord: oversized sign-in answer")
		}
		if readErr != nil {
			break
		}
	}
	return response.StatusCode, body, nil
}

// loginAnswer is the subset of every sign-in answer this client reads.
type loginAnswer struct {
	status int
	Code   *int            `json:"code,omitempty"`
	Errors json.RawMessage `json:"errors,omitempty"`
	Retry  *float64        `json:"retry_after"`
}

// parseLoginAnswer reads the JSON fields, keeping the HTTP status alongside.
func parseLoginAnswer(status int, body []byte) *loginAnswer {
	answer := &loginAnswer{status: status}
	_ = json.Unmarshal(body, answer)
	return answer
}

// classify maps a refusal to its fixed error label.
func classify(status int, body []byte) error {
	answer := parseLoginAnswer(status, body)
	if answer.status == http.StatusTooManyRequests {
		seconds := 1.0
		if answer.Retry != nil && *answer.Retry > seconds {
			seconds = *answer.Retry
		}
		if seconds > 86400 {
			seconds = 86400
		}
		return &RateLimitedError{Seconds: int(math.Ceil(seconds))}
	}
	if looksLikePage(string(body)) {
		return ErrBlocked
	}
	switch codeOf(answer) {
	case 60008:
		return ErrInvalidCode
	case 60006, 60009:
		return ErrTicketExpired
	}
	var restricted struct {
		SuspendedUserToken *bool            `json:"suspended_user_token"`
		RequiredActions    *json.RawMessage `json:"required_actions"`
	}
	_ = json.Unmarshal(body, &restricted)
	if restricted.SuspendedUserToken != nil || restricted.RequiredActions != nil ||
		answer.status == http.StatusUnauthorized || answer.status == http.StatusForbidden {
		return ErrRestricted
	}
	if answer.status != http.StatusBadRequest {
		return &RejectedError{Status: answer.status}
	}
	switch fieldErrorCode(answer.Errors) {
	case "ACCOUNT_LOGIN_VERIFICATION_EMAIL":
		return ErrNewLocation
	case "ACCOUNT_COMPROMISED_RESET_PASSWORD":
		return ErrPasswordReset
	case "INVALID_TOTP_CODE", "INVALID_CODE":
		return ErrInvalidCode
	}
	return ErrInvalidLogin
}

// looksLikePage reports an HTML answer instead of JSON (a block page).
func looksLikePage(body string) bool {
	trimmed := strings.TrimLeft(body[:min(len(body), 64)], " \t\r\n")
	return strings.HasPrefix(strings.ToLower(trimmed), "<!doctype html") ||
		strings.HasPrefix(strings.ToLower(trimmed), "<html")
}

// codeOf reads the numeric `code` field.
func codeOf(answer *loginAnswer) int {
	if answer.Code != nil {
		return *answer.Code
	}
	return 0
}

// fieldErrorCode digs out the first `_errors[].code`, at most four levels deep.
func fieldErrorCode(raw json.RawMessage) string {
	if len(raw) == 0 {
		return ""
	}
	return walkFieldCode(raw, 0)
}

func walkFieldCode(raw json.RawMessage, depth int) string {
	var fields map[string]json.RawMessage
	if json.Unmarshal(raw, &fields) != nil {
		return ""
	}
	if list, ok := fields["_errors"]; ok {
		var errs []struct {
			Code string `json:"code"`
		}
		if json.Unmarshal(list, &errs) == nil {
			for _, e := range errs {
				if e.Code != "" {
					return e.Code
				}
			}
		}
	}
	if depth >= 4 {
		return ""
	}
	limit := 0
	for _, value := range fields {
		if limit++; limit > 16 {
			break
		}
		if code := walkFieldCode(value, depth+1); code != "" {
			return code
		}
	}
	return ""
}

// captchaAsked reports whether the answer demands a captcha this client cannot
// show natively.
func captchaAsked(status int, body []byte) bool {
	if status >= 200 && status < 300 || looksLikePage(string(body)) || status == http.StatusTooManyRequests {
		return false
	}
	var presence map[string]json.RawMessage
	if json.Unmarshal(body, &presence) != nil {
		return false
	}
	if _, ok := presence["captcha_key"]; ok {
		return true
	}
	if raw, ok := presence["captcha_sitekey"]; ok && string(raw) != "null" {
		return true
	}
	return false
}

func jsonValidTrue(raw json.RawMessage) bool {
	return string(raw) == "true"
}

// grantedToken reads a 2xx answer: a token, or the MFA step it asks for.
func grantedToken(status int, body []byte) (*LoginResult, error) {
	var granted struct {
		Token           *string `json:"token"`
		Ticket          *string `json:"ticket"`
		Mfa             bool    `json:"mfa"`
		Totp            *bool   `json:"totp"`
		Sms             *bool   `json:"sms"`
		Backup          *bool   `json:"backup"`
		LoginInstanceID *string `json:"login_instance_id"`
		RequiredActions []any   `json:"required_actions"`
	}
	if err := json.Unmarshal(body, &granted); err != nil {
		return nil, ErrProtocol
	}
	if len(granted.RequiredActions) > 0 {
		return nil, ErrRequiredAction
	}
	if granted.Token != nil {
		token, err := NormalizeToken(*granted.Token)
		if err != nil {
			return nil, ErrProtocol
		}
		return &LoginResult{Token: token}, nil
	}
	if granted.Ticket == nil || !granted.Mfa || !validTicket(*granted.Ticket) {
		return nil, ErrProtocol
	}
	instance := ""
	if granted.LoginInstanceID != nil {
		instance = *granted.LoginInstanceID
		if !validTicket(instance) {
			return nil, ErrProtocol
		}
	}
	return &LoginResult{Mfa: &MfaChallenge{
		Ticket:   *granted.Ticket,
		Instance: instance,
		Totp:     boolOf(granted.Totp),
		Sms:      boolOf(granted.Sms),
		Backup:   boolOf(granted.Backup),
	}}, nil
}

func validTicket(value string) bool {
	if len(value) < 1 || len(value) > 4096 {
		return false
	}
	for i := 0; i < len(value); i++ {
		if value[i] <= 0x20 || value[i] == 0x7f {
			return false
		}
	}
	return true
}

func boolOf(value *bool) bool { return value != nil && *value }

// NormalizeToken cleans a pasted or received token: browser storage quotes it,
// whitespace sneaks in, and bot/bearer prefixes mark foreign credentials.
func NormalizeToken(value string) (string, error) {
	trimmed := strings.TrimSpace(value)
	if strings.HasPrefix(trimmed, "\"") && strings.HasSuffix(trimmed, "\"") && len(trimmed) >= 2 {
		trimmed = trimmed[1 : len(trimmed)-1]
		trimmed = strings.TrimSpace(trimmed)
	}
	if len(trimmed) < 16 || len(trimmed) > 2048 ||
		strings.HasPrefix(trimmed, "Bot ") || strings.HasPrefix(trimmed, "Bearer ") {
		return "", errors.New("that does not look like an account token")
	}
	for i := 0; i < len(trimmed); i++ {
		if trimmed[i] <= 0x20 || trimmed[i] == 0x7f {
			return "", errors.New("that does not look like an account token")
		}
	}
	return trimmed, nil
}

// EmailPassword submits the login form once. A captcha answer comes back as
// ErrCaptchaRequired, which the QR sign-in path avoids.
func (c *Client) EmailPassword(ctx context.Context, login, password string) (*LoginResult, error) {
	form := map[string]any{
		"login":            login,
		"password":         password,
		"undelete":         false,
		"login_source":     nil,
		"gift_code_sku_id": nil,
	}
	status, body, err := c.doLoginCall(ctx, "/auth/login", form)
	if err != nil {
		return nil, err
	}
	if captchaAsked(status, body) {
		return &LoginResult{Captcha: true}, nil
	}
	if status < 200 || status >= 300 {
		return nil, classify(status, body)
	}
	return grantedToken(status, body)
}

// MfaTotp submits one authenticator code for the ticket.
func (c *Client) MfaTotp(ctx context.Context, challenge *MfaChallenge, code string) (string, error) {
	if !challenge.Allows(true, false, false) {
		return "", ErrUnsupportedMFA
	}
	clean := normalizeCode(code)
	if clean == "" {
		return "", ErrInvalidCode
	}
	return c.mfaCall(ctx, "/auth/mfa/totp", challenge, clean)
}

// SendSms asks Discord to text the account's phone a code.
func (c *Client) SendSms(ctx context.Context, challenge *MfaChallenge) error {
	if !challenge.Allows(false, true, false) {
		return ErrUnsupportedMFA
	}
	status, body, err := c.doLoginCall(ctx, "/auth/mfa/sms/send", map[string]any{"ticket": challenge.Ticket})
	if err != nil {
		return err
	}
	if status < 200 || status >= 300 {
		return classify(status, body)
	}
	return nil
}

// MfaSms submits the code the phone received.
func (c *Client) MfaSms(ctx context.Context, challenge *MfaChallenge, code string) (string, error) {
	if !challenge.Allows(false, true, false) {
		return "", ErrUnsupportedMFA
	}
	return c.mfaCall(ctx, "/auth/mfa/sms", challenge, code)
}

// MfaBackup submits one backup code.
func (c *Client) MfaBackup(ctx context.Context, challenge *MfaChallenge, code string) (string, error) {
	if !challenge.Allows(false, false, true) {
		return "", ErrUnsupportedMFA
	}
	return c.mfaCall(ctx, "/auth/mfa/backup", challenge, normalizeCode(code))
}

func (c *Client) mfaCall(ctx context.Context, route string, challenge *MfaChallenge, code string) (string, error) {
	form := map[string]any{
		"code":             code,
		"ticket":           challenge.Ticket,
		"login_source":     nil,
		"gift_code_sku_id": nil,
	}
	if challenge.Instance != "" {
		form["login_instance_id"] = challenge.Instance
	}
	status, body, err := c.doLoginCall(ctx, route, form)
	if err != nil {
		return "", err
	}
	if captchaAsked(status, body) {
		return "", ErrCaptchaRequired
	}
	if status < 200 || status >= 300 {
		return "", classify(status, body)
	}
	result, err := grantedToken(status, body)
	if err != nil {
		return "", err
	}
	if result.Token == "" {
		return "", ErrProtocol
	}
	return result.Token, nil
}

// normalizeCode strips separators a phone keyboard adds around codes.
func normalizeCode(code string) string {
	clean := strings.Map(func(r rune) rune {
		if r == ' ' || r == '-' {
			return -1
		}
		return r
	}, strings.TrimSpace(code))
	if len(clean) == 0 || len(clean) > 32 {
		return ""
	}
	return clean
}

// ExchangeQrTicket trades a phone-approved ticket for the token encrypted to
// the QR session's key, on the authenticated-less remote-auth REST route.
func (c *Client) ExchangeQrTicket(ctx context.Context, ticket string) (string, error) {
	status, body, err := c.doLoginCall(ctx, "/users/@me/remote-auth/login", map[string]any{"ticket": ticket})
	if err != nil {
		return "", err
	}
	if captchaAsked(status, body) {
		return "", ErrCaptchaRequired
	}
	if status < 200 || status >= 300 {
		return "", classify(status, body)
	}
	var granted struct {
		EncryptedToken string `json:"encrypted_token"`
	}
	if json.Unmarshal(body, &granted) != nil || granted.EncryptedToken == "" || len(granted.EncryptedToken) > 4096 {
		return "", ErrProtocol
	}
	return granted.EncryptedToken, nil
}

// LoginRateLimitWait formats a rate-limit pause for a caller that sleeps first.
func LoginRateLimitWait(err error) time.Duration {
	var limited *RateLimitedError
	if errors.As(err, &limited) {
		return time.Duration(limited.Seconds) * time.Second
	}
	return 0
}
