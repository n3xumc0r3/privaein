// QR sign-in: Discord's remote-auth v2 socket, exactly as its login page uses
// it. The socket shows one code and reports what the owner's phone does with
// it; it never carries the account token. An approved login yields a ticket,
// which REST (ExchangeQrTicket) trades for a token encrypted to this session's
// one-use RSA key. Wire shapes follow the Serein reference implementation.
package discord

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/gorilla/websocket"
)

const (
	remoteAuthURL     = "wss://remote-auth-gateway.discord.gg/?v=2"
	remoteAuthFrame   = 16 * 1024
	remoteAuthKeyBits = 2048
	// Discord closes an unscanned code after about two minutes; this bounds a
	// silent socket.
	remoteAuthSession = 300 * time.Second
	// The close code for a code nobody scanned in time.
	closeCodeExpired = 4003
)

// QR sign-in outcomes.
var (
	ErrQrCancelled = errors.New("the phone declined the sign-in")
	ErrQrExpired   = errors.New("the QR code expired; show a new one")
	ErrQrInvalid   = errors.New("Discord sent a QR sign-in message this client does not understand")
	ErrQrLost      = errors.New("QR sign-in lost its connection")
)

// QrAccount is the account that scanned the code, as the phone reported it.
type QrAccount struct {
	ID            uint64
	Name          string
	Discriminator string
	Avatar        string
}

// QrProgress is one step of the handshake.
type QrProgress struct {
	Phase   string // "code", "scanned"
	Code    string
	Account *QrAccount
}

// QrAuth is one QR sign-in attempt and the key its answers are encrypted to.
type QrAuth struct {
	key *rsa.PrivateKey
}

// NewQrAuth generates the session key; CPU-bound for a moment, so call it off
// a render path.
func NewQrAuth() (*QrAuth, error) {
	key, err := rsa.GenerateKey(rand.Reader, remoteAuthKeyBits)
	if err != nil {
		return nil, err
	}
	return &QrAuth{key: key}, nil
}

// Approve runs the socket until the phone approves, returning the ticket for
// the REST exchange. `progress` reports the code and scans as they happen.
func (q *QrAuth) Approve(ctx context.Context, client *Client, progress func(QrProgress)) (string, error) {
	public, err := x509.MarshalPKIXPublicKey(&q.key.PublicKey)
	if err != nil {
		return "", ErrQrInvalid
	}
	conn, err := client.DialWebSocket(ctx, remoteAuthURL)
	if err != nil {
		return "", ErrQrLost
	}
	defer conn.Close()
	conn.SetReadLimit(remoteAuthFrame)

	deadline := time.Now().Add(remoteAuthSession)
	var nextBeat time.Time
	interval := time.Duration(0)
	acknowledged := true
	// Each step is taken once and in order; anything else ends the session.
	phase := "connected"

	type packet struct {
		Op                   string  `json:"op"`
		HeartbeatInterval    int     `json:"heartbeat_interval"`
		TimeoutMS            int     `json:"timeout_ms"`
		EncryptedNonce       string  `json:"encrypted_nonce"`
		Fingerprint          string  `json:"fingerprint"`
		EncryptedUserPayload string  `json:"encrypted_user_payload"`
		Ticket               *string `json:"ticket"`
	}

	frames := make(chan []byte, 4)
	readErr := make(chan error, 1)
	go func() {
		for {
			kind, data, err := conn.ReadMessage()
			if err != nil {
				readErr <- err
				return
			}
			switch kind {
			case websocket.PingMessage, websocket.PongMessage:
				continue
			case websocket.TextMessage, websocket.BinaryMessage:
				select {
				case frames <- data:
				default:
				}
			}
		}
	}()

	var beatTimer *time.Timer
	var beat <-chan time.Time
	arm := func() {
		at := deadline
		if !nextBeat.IsZero() && nextBeat.Before(at) {
			at = nextBeat
		}
		if beatTimer != nil {
			beatTimer.Stop()
		}
		wait := time.Until(at)
		if wait < 0 {
			wait = 0
		}
		beatTimer = time.NewTimer(wait)
		beat = beatTimer.C
	}
	arm()

	for {
		select {
		case <-ctx.Done():
			return "", ctx.Err()
		case err := <-readErr:
			if phase == "shown" {
				var closeErr *websocket.CloseError
				if errors.As(err, &closeErr) && closeErr.Code == closeCodeExpired {
					return "", ErrQrExpired
				}
			}
			return "", lost(phase)
		case <-beat:
			now := time.Now()
			if !now.Before(deadline) {
				if phase == "shown" {
					return "", ErrQrExpired
				}
				return "", errors.New("QR sign-in was not confirmed in time")
			}
			if !nextBeat.IsZero() && !now.Before(nextBeat) {
				// A socket that stopped answering would otherwise keep a dead
				// code on screen.
				if !acknowledged {
					return "", lost(phase)
				}
				acknowledged = false
				if err := writeJSON(conn, map[string]string{"op": "heartbeat"}); err != nil {
					return "", lost(phase)
				}
				nextBeat = now.Add(interval)
			}
			arm()
		case raw := <-frames:
			packet := &packet{}
			if json.Unmarshal(raw, packet) != nil {
				return "", ErrQrInvalid
			}
			if packet.Op == "cancel" {
				return "", ErrQrCancelled
			}
			if packet.Op == "heartbeat_ack" {
				acknowledged = true
				arm()
				continue
			}
			switch packet.Op {
			case "hello":
				if phase != "connected" {
					return "", ErrQrInvalid
				}
				if packet.HeartbeatInterval < 1000 || packet.HeartbeatInterval > 120000 {
					return "", ErrQrInvalid
				}
				interval = time.Duration(packet.HeartbeatInterval) * time.Millisecond
				if packet.TimeoutMS >= 1000 {
					lifetime := time.Duration(packet.TimeoutMS) * time.Millisecond
					if lifetime < time.Until(deadline) {
						deadline = time.Now().Add(lifetime)
					}
				}
				if err := writeJSON(conn, map[string]string{
					"op":                 "init",
					"encoded_public_key": base64Std(public),
				}); err != nil {
					return "", lost(phase)
				}
				nextBeat = time.Now().Add(interval)
				acknowledged = true
				phase = "greeted"
			case "nonce_proof":
				if phase != "greeted" {
					return "", ErrQrInvalid
				}
				nonce, err := q.decrypt(packet.EncryptedNonce)
				if err != nil {
					return "", ErrQrInvalid
				}
				if err := writeJSON(conn, map[string]string{
					"op":    "nonce_proof",
					"nonce": base64URL(nonce),
				}); err != nil {
					return "", lost(phase)
				}
				phase = "proved"
			case "pending_remote_init":
				if phase != "proved" {
					return "", ErrQrInvalid
				}
				// The fingerprint is the SHA-256 of the key sent in `init`,
				// tying the code on screen to this session's key. Both public.
				expected := base64URL(hash256(public))
				if packet.Fingerprint != expected {
					return "", errors.New("Discord's QR code did not match this sign-in's key")
				}
				progress(QrProgress{Phase: "code", Code: "https://discord.com/ra/" + expected})
				phase = "shown"
			case "pending_ticket":
				if phase != "shown" {
					return "", ErrQrInvalid
				}
				var account *QrAccount
				if payload, err := q.decrypt(packet.EncryptedUserPayload); err == nil {
					if parsed, ok := parseAccount(payload); ok {
						account = &parsed
					}
				}
				progress(QrProgress{Phase: "scanned", Account: account})
				phase = "scanned"
			case "pending_login":
				if phase != "scanned" || packet.Ticket == nil {
					return "", ErrQrInvalid
				}
				if !validTicket(*packet.Ticket) {
					return "", ErrQrInvalid
				}
				_ = conn.SetWriteDeadline(time.Now().Add(2 * time.Second))
				_ = conn.WriteMessage(websocket.CloseMessage, nil)
				return *packet.Ticket, nil
			default:
				// Anything newer than this client is ignored.
			}
			arm()
		}
	}
}

var lastInterval *int

// OpenToken opens the token the ticket exchange returned.
func (q *QrAuth) OpenToken(encrypted string) (string, error) {
	plain, err := q.decrypt(encrypted)
	if err != nil {
		return "", err
	}
	return NormalizeToken(string(plain))
}

// lost describes an ended connection without leaking transport details.
func lost(phase string) error {
	return fmt.Errorf("QR sign-in lost its connection (phase %s)", phase)
}

// writeJSON writes one JSON packet before the write deadline.
func writeJSON(conn *websocket.Conn, packet any) error {
	encoded, err := json.Marshal(packet)
	if err != nil {
		return err
	}
	_ = conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
	return conn.WriteMessage(websocket.TextMessage, encoded)
}

// OpenTokenRaw decrypts a base64 RSA-OAEP(SHA-256) block, as WebCrypto's
// RSA-OAEP produces it on Discord's login page.
func (q *QrAuth) decrypt(encoded string) ([]byte, error) {
	if len(encoded) > q.key.Size()*2 {
		return nil, errors.New("oversized RSA block")
	}
	cipher, err := base64.StdEncoding.DecodeString(strings.TrimSpace(encoded))
	if err != nil {
		return nil, err
	}
	// Exactly one modulus: anything longer or shorter is not a block for this key.
	if len(cipher) != q.key.Size() {
		return nil, errors.New("RSA block size mismatch")
	}
	return rsa.DecryptOAEP(sha256.New(), rand.Reader, q.key, cipher, nil)
}

// parseAccount reads `id:discriminator:avatar:username` from the phone; a
// username may carry colons, an avatar is empty or `0` when unset.
func parseAccount(payload []byte) (QrAccount, bool) {
	parts := strings.SplitN(string(payload), ":", 4)
	if len(parts) != 4 {
		return QrAccount{}, false
	}
	var id uint64
	if _, err := fmt.Sscanf(parts[0], "%d", &id); err != nil || id == 0 {
		return QrAccount{}, false
	}
	discriminator, avatar, name := parts[1], parts[2], parts[3]
	plain := func(value string, max int) bool {
		if len(value) > max {
			return false
		}
		for _, r := range value {
			if r < 0x20 || r == 0x7f {
				return false
			}
		}
		return true
	}
	if name == "" || !plain(name, 128) || !plain(discriminator, 8) || len(avatar) > 64 {
		return QrAccount{}, false
	}
	for i := 0; i < len(avatar); i++ {
		b := avatar[i]
		if !(b >= 'a' && b <= 'z' || b >= 'A' && b <= 'Z' || b >= '0' && b <= '9' || b == '_') {
			return QrAccount{}, false
		}
	}
	if avatar == "0" {
		avatar = ""
	}
	return QrAccount{ID: id, Name: name, Discriminator: discriminator, Avatar: avatar}, true
}

// base64URL spells hashes and proofs unpadded and URL-safe.
func base64URL(bytes []byte) string {
	return base64.RawURLEncoding.EncodeToString(bytes)
}

func base64Std(bytes []byte) string {
	return base64.StdEncoding.EncodeToString(bytes)
}

func hash256(bytes []byte) []byte {
	sum := sha256.Sum256(bytes)
	return sum[:]
}

// x509ParsePKCS1 parses a PKCS#1 DER private key for tests.
func x509ParsePKCS1(der []byte) (*rsa.PrivateKey, error) {
	return x509.ParsePKCS1PrivateKey(der)
}
