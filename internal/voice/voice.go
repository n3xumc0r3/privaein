// Package voice carries Discord's voice transport: signaling through the main
// Gateway, the voice Gateway, and UDP media — directly or wrapped through a
// SOCKS5 UDP ASSOCIATE, so discovery and datagrams work where only the proxy
// reaches the media servers. End-to-end DAVE encryption is a later milestone;
// Stage channels negotiate transport-only mode today.
package voice

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/gorilla/websocket"
	"github.com/n3xumc0r3/privaein/internal/discord"
	"github.com/n3xumc0r3/privaein/internal/socks5"
)

// Options wire the voice layer to the shared Gateway and the optional proxy.
type Options struct {
	Client     *discord.Client
	Gateway    *discord.Gateway
	SOCKS5Addr string
	SOCKSUser  string
	SOCKSPass  string
	// AllowPrivate admits loopback/private media servers; tests only.
	AllowPrivate bool
}

// VoiceEvent is one dispatch from the voice Gateway that a call cares about.
type VoiceEvent struct {
	Kind     string // "speaking", "disconnect", "connect", "dave-json", "dave-binary", "closed"
	UserID   string
	UserIDs  []uint64
	SSRC     uint32
	Speaking bool
	Op       int
	Data     []byte
}

// Transport is one negotiated media path.
type Transport struct {
	media  mediaConn
	Crypto *Crypto
	SSRC   uint32
	// ObservedIP/ObservedPort are the address Discord sees the client at —
	// behind a proxy this is the proxy's relay endpoint.
	ObservedIP   string
	ObservedPort uint16
	Endpoint     string
	// DAVEProtocol is the negotiated dave_protocol_version (0 = transport-only).
	DAVEProtocol int
	// ViaProxy records whether datagrams ride the SOCKS5 UDP relay.
	ViaProxy bool

	drainOnce sync.Once

	vws          *websocket.Conn
	stopHeart    chan struct{}
	events       chan VoiceEvent
	eventsClosed sync.Once
	mu           sync.Mutex
	closed       bool
}

// Events streams voice Gateway dispatches (speaking, disconnects, closure).
func (t *Transport) Events() <-chan VoiceEvent { return t.events }

// SendSpeaking announces the microphone state over the voice Gateway.
func (t *Transport) SendSpeaking(on bool) error {
	if t.vws == nil {
		return errors.New("voice: gateway not connected")
	}
	flag := 0
	if on {
		flag = 1
	}
	return writeOp(t.vws, 5, map[string]any{
		"speaking": flag,
		"delay":    0,
		"ssrc":     t.SSRC,
	})
}

// SendJSONOp writes one JSON op frame (DAVE acks: op 23, op 31).
func (t *Transport) SendJSONOp(op int, d any) error {
	if t.vws == nil {
		return errors.New("voice: gateway not connected")
	}
	return writeOp(t.vws, op, d)
}

// SendBinary writes one DAVE MLS frame: opcode byte + payload.
func (t *Transport) SendBinary(data []byte) error {
	if t.vws == nil {
		return errors.New("voice: gateway not connected")
	}
	_ = t.vws.SetWriteDeadline(time.Now().Add(10 * time.Second))
	return t.vws.WriteMessage(websocket.BinaryMessage, data)
}

type mediaConn interface {
	Write([]byte) (int, error)
	Read() ([]byte, error)
	Close() error
}

// Write sends one already-sealed datagram.
func (t *Transport) Write(packet []byte) (int, error) { return t.media.Write(packet) }

// Read returns the next media datagram from the path.
func (t *Transport) Read() ([]byte, error) { return t.media.Read() }

// Close tears down the media path and the voice Gateway socket.
func (t *Transport) Close() error {
	t.mu.Lock()
	if t.closed {
		t.mu.Unlock()
		return nil
	}
	t.closed = true
	t.mu.Unlock()
	close(t.stopHeart)
	if t.vws != nil {
		_ = t.vws.Close()
	}
	t.eventsClosed.Do(func() { close(t.events) })
	return t.media.Close()
}

// Transport exposes the negotiated path for status reporting.
func (c *Call) Transport() *Transport { return c.transport }

// StartDrain begins one background read loop that keeps the UDP path alive and
// discards inbound media; the GUI calls it once per transport.
func (t *Transport) StartDrain() {
	t.drainOnce.Do(func() {
		go func() {
			for {
				if _, err := t.media.Read(); err != nil {
					return
				}
			}
		}()
	})
}

// Session owns voice state for one client.
type Session struct {
	opts Options
	mu   sync.Mutex
	stop context.CancelFunc
}

// NewSession binds voice to a Gateway.
func NewSession(opts Options) *Session {
	return &Session{opts: opts}
}

// voiceNegotiation is what Discord answers a join with.
type voiceNegotiation struct {
	server *discord.VoiceServerUpdate
	state  *discord.VoiceStateUpdate
}

type voiceReady struct {
	ssrc uint32
	ip   string
	port uint16
	key  []byte
	dave int

	heartbeatInterval int
}

// Join asks the Gateway for a voice slot, negotiates the voice Gateway and the
// UDP path, and returns a ready transport. Discovery rides the SOCKS5 UDP
// ASSOCIATE when a proxy is configured, mirroring chat routing.
func (s *Session) Join(ctx context.Context, guildID, channelID string) (*Transport, error) {
	me, err := s.opts.Client.Me(ctx)
	if err != nil {
		return nil, fmt.Errorf("voice: whoami: %w", err)
	}
	events := s.opts.Gateway.Subscribe()
	defer s.opts.Gateway.Unsubscribe(events)
	if err := s.opts.Gateway.VoiceStateUpdate(guildID, channelID); err != nil {
		return nil, fmt.Errorf("voice: join request: %w", err)
	}

	negotiation, err := s.awaitNegotiation(ctx, events, me.ID, guildID)
	if err != nil {
		_ = s.opts.Gateway.VoiceStateUpdate(guildID, "")
		return nil, err
	}
	transport, err := s.negotiateMedia(ctx, negotiation, guildID)
	if err != nil {
		_ = s.opts.Gateway.VoiceStateUpdate(guildID, "")
		return nil, err
	}
	return transport, nil
}

// Leave drops the voice state for a guild.
func (s *Session) Leave(guildID string) error {
	return s.opts.Gateway.VoiceStateUpdate(guildID, "")
}

func (s *Session) awaitNegotiation(ctx context.Context, events <-chan discord.Event, userID, guildID string) (*voiceNegotiation, error) {
	deadline := time.Now().Add(15 * time.Second)
	got := &voiceNegotiation{}
	for got.server == nil || got.state == nil {
		if time.Now().After(deadline) {
			return nil, errors.New("voice: Discord did not answer the join within 15s")
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-s.opts.Gateway.Done:
			return nil, errors.New("voice: gateway closed while joining")
		case event := <-events:
			switch event.Type {
			case "VOICE_SERVER_UPDATE":
				var update discord.VoiceServerUpdate
				if err := json.Unmarshal(event.Data, &update); err != nil {
					return nil, fmt.Errorf("voice: server update: %w", err)
				}
				if update.GuildID == guildID {
					got.server = &update
				}
			case "VOICE_STATE_UPDATE":
				var update discord.VoiceStateUpdate
				if err := json.Unmarshal(event.Data, &update); err != nil {
					return nil, fmt.Errorf("voice: state update: %w", err)
				}
				if update.UserID == userID && update.SessionID != "" {
					got.state = &update
				}
			}
		}
	}
	return got, nil
}

// negotiateMedia drives the voice Gateway to a session description: hello,
// identify, Ready, UDP discovery, protocol selection, session description. The
// socket stays open afterwards and feeds Transport.Events.
func (s *Session) negotiateMedia(ctx context.Context, got *voiceNegotiation, guildID string) (*Transport, error) {
	endpoint := normalizeEndpoint(got.server.Endpoint)
	if endpoint == "" {
		return nil, errors.New("voice: empty media endpoint")
	}
	vws, err := s.opts.Client.DialWebSocket(ctx, endpoint)
	if err != nil {
		return nil, err
	}

	if err := writeOp(vws, 0, map[string]string{
		"server_id":  guildID,
		"user_id":    got.state.UserID,
		"session_id": got.state.SessionID,
		"token":      got.server.Token,
	}); err != nil {
		_ = vws.Close()
		return nil, fmt.Errorf("voice: identify: %w", err)
	}

	ready, err := s.awaitReady(ctx, vws)
	if err != nil {
		_ = vws.Close()
		return nil, err
	}
	stopHeartbeat := make(chan struct{})
	go pumpHeartbeats(vws, stopHeartbeat, ready.heartbeatInterval)

	media, viaProxy, observedIP, observedPort, err := s.openMedia(ctx, ready.ip, ready.port, ready.ssrc)
	if err != nil {
		close(stopHeartbeat)
		_ = vws.Close()
		return nil, err
	}

	selectProtocol := map[string]any{
		"protocol": "udp",
		"data": map[string]any{
			"address": observedIP,
			"port":    observedPort,
			"mode":    Mode,
		},
		"codecs": []map[string]any{{
			"name": "opus", "type": "audio", "priority": 1000, "payload_type": 120,
		}},
	}
	if err := writeOp(vws, 1, selectProtocol); err != nil {
		close(stopHeartbeat)
		_ = media.Close()
		_ = vws.Close()
		return nil, fmt.Errorf("voice: select protocol: %w", err)
	}

	description, err := awaitSessionDescription(ctx, vws)
	if err != nil {
		close(stopHeartbeat)
		_ = media.Close()
		_ = vws.Close()
		return nil, err
	}
	crypto, err := NewCrypto(description.key)
	if err != nil {
		close(stopHeartbeat)
		_ = media.Close()
		_ = vws.Close()
		return nil, err
	}
	transport := &Transport{
		media:        media,
		Crypto:       crypto,
		SSRC:         ready.ssrc,
		ObservedIP:   observedIP,
		ObservedPort: observedPort,
		Endpoint:     got.server.Endpoint,
		DAVEProtocol: description.dave,
		ViaProxy:     viaProxy,
		vws:          vws,
		stopHeart:    stopHeartbeat,
		events:       make(chan VoiceEvent, 32),
	}
	transport.pumpVoiceGateway()
	return transport, nil
}

// pumpVoiceGateway reads voice dispatches for the life of the call: speaking
// states, participant changes and DAVE protocol frames.
func (t *Transport) pumpVoiceGateway() {
	go func() {
		for {
			_ = t.vws.SetReadDeadline(time.Now().Add(60 * time.Second))
			messageType, data, err := t.vws.ReadMessage()
			if err != nil {
				t.eventsClosed.Do(func() { close(t.events) })
				return
			}
			switch messageType {
			case websocket.TextMessage:
				t.pumpTextFrame(data)
			case websocket.BinaryMessage:
				t.pumpBinaryFrame(data)
			}
		}
	}()
}

func (t *Transport) emit(event VoiceEvent) {
	select {
	case t.events <- event:
	default:
	}
}

func (t *Transport) pumpTextFrame(data []byte) {
	got := &struct {
		Op int             `json:"op"`
		D  json.RawMessage `json:"d"`
	}{}
	if json.Unmarshal(data, got) != nil {
		return
	}
	switch got.Op {
	case 5: // speaking
		var payload struct {
			UserID   string `json:"user_id"`
			SSRC     uint32 `json:"ssrc"`
			Speaking int    `json:"speaking"`
		}
		if json.Unmarshal(got.D, &payload) == nil {
			t.emit(VoiceEvent{
				Kind:     "speaking",
				UserID:   payload.UserID,
				SSRC:     payload.SSRC,
				Speaking: payload.Speaking != 0,
			})
		}
	case 11: // participants connected
		var payload struct {
			UserIDs []string `json:"user_ids"`
		}
		if json.Unmarshal(got.D, &payload) == nil {
			ids := make([]uint64, 0, len(payload.UserIDs))
			for _, raw := range payload.UserIDs {
				if id, err := strconv.ParseUint(raw, 10, 64); err == nil && id != 0 {
					ids = append(ids, id)
				}
			}
			t.emit(VoiceEvent{Kind: "connect", UserIDs: ids})
		}
	case 13: // participant disconnected
		var payload struct {
			UserID string `json:"user_id"`
		}
		if json.Unmarshal(got.D, &payload) == nil {
			t.emit(VoiceEvent{Kind: "disconnect", UserID: payload.UserID})
		}
	case 4: // a fresh session description rekeys the transport
		if description, err := parseSessionDescription(data); err == nil {
			if crypto, err := NewCrypto(description.key); err == nil {
				t.mu.Lock()
				t.Crypto = crypto
				t.mu.Unlock()
			}
		}
	case 21, 22, 24: // DAVE protocol transitions
		t.emit(VoiceEvent{Kind: "dave-json", Op: got.Op, Data: append([]byte(nil), got.D...)})
	case 6, 8, 9, 14, 15, 20:
		// Ack, resumed, hello and stream-related ops: no call action.
	default:
		if got.Op < 14 || got.Op > 20 {
			t.emit(VoiceEvent{Kind: "dave-json", Op: got.Op, Data: append([]byte(nil), got.D...)})
		}
	}
}

func (t *Transport) pumpBinaryFrame(data []byte) {
	// DAVE MLS frames: 2-byte sequence, 1-byte opcode, payload.
	if len(data) < 3 {
		return
	}
	t.emit(VoiceEvent{Kind: "dave-binary", Op: int(data[2]), Data: append([]byte(nil), data[3:]...)})
}

func (t *Transport) cryptoFor() *Crypto {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.Crypto
}

// awaitReady reads hello then the Ready payload.
func (s *Session) awaitReady(ctx context.Context, vws *websocket.Conn) (*voiceReady, error) {
	hello, err := readOp(vws, 8)
	if err != nil {
		return nil, fmt.Errorf("voice: hello: %w", err)
	}
	var helloData struct {
		Interval int `json:"heartbeat_interval"`
	}
	if err := json.Unmarshal(hello, &helloData); err != nil || helloData.Interval < 1000 || helloData.Interval > 120000 {
		return nil, errors.New("voice: bad hello interval")
	}

	deadline := time.Now().Add(15 * time.Second)
	for {
		if time.Now().After(deadline) {
			return nil, errors.New("voice: no Ready within 15s")
		}
		op, data, err := readAnyOp(vws)
		if err != nil {
			return nil, fmt.Errorf("voice: read: %w", err)
		}
		switch op {
		case 2:
			ready, err := parseReady(data, s.opts.AllowPrivate)
			if err != nil {
				return nil, err
			}
			ready.heartbeatInterval = helloData.Interval
			return ready, nil
		case 4:
			return nil, errors.New("voice: session description before Ready")
		default:
		}
	}
}

// pumpHeartbeats sends voice gateway op 3 frames with a growing nonce.
func pumpHeartbeats(vws *websocket.Conn, stop <-chan struct{}, intervalMS int) {
	interval := time.Duration(intervalMS) * time.Millisecond
	go func() {
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		nonce := int64(1)
		for {
			select {
			case <-stop:
				return
			case <-ticker.C:
				if writeOp(vws, 3, nonce) != nil {
					return
				}
				nonce++
			}
		}
	}()
}

// awaitSessionDescription waits for op 4 after protocol selection.
func awaitSessionDescription(ctx context.Context, vws *websocket.Conn) (*voiceReady, error) {
	deadline := time.Now().Add(15 * time.Second)
	for {
		if time.Now().After(deadline) {
			return nil, errors.New("voice: no session description within 15s")
		}
		op, data, err := readAnyOp(vws)
		if err != nil {
			return nil, fmt.Errorf("voice: read: %w", err)
		}
		switch op {
		case 4:
			return parseSessionDescription(data)
		case 6:
			// heartbeat ack
		default:
		}
	}
}

func parseReady(data []byte, allowPrivate bool) (*voiceReady, error) {
	var payload struct {
		SSRC  uint32   `json:"ssrc"`
		IP    string   `json:"ip"`
		Port  uint16   `json:"port"`
		Modes []string `json:"modes"`
	}
	if err := json.Unmarshal(data, &payload); err != nil {
		return nil, fmt.Errorf("voice: ready: %w", err)
	}
	offered := false
	for _, mode := range payload.Modes {
		if mode == Mode {
			offered = true
			break
		}
	}
	if !offered {
		return nil, errors.New("voice: required transport encryption is unavailable")
	}
	ip := net.ParseIP(payload.IP)
	if ip == nil {
		return nil, errors.New("voice: bad media server address")
	}
	if !allowPrivate && !isPublicIP(ip) {
		return nil, errors.New("voice: media server advertised a nonpublic address")
	}
	if payload.Port == 0 {
		return nil, errors.New("voice: bad media server port")
	}
	return &voiceReady{ssrc: payload.SSRC, ip: payload.IP, port: payload.Port}, nil
}

func parseSessionDescription(data []byte) (*voiceReady, error) {
	var payload struct {
		Mode string `json:"mode"`
		Key  []any  `json:"secret_key"`
		DAVE int    `json:"dave_protocol_version"`
	}
	if err := json.Unmarshal(data, &payload); err != nil {
		return nil, fmt.Errorf("voice: session description: %w", err)
	}
	if payload.Mode != Mode {
		return nil, errors.New("voice: transport-only mode was not negotiated (DAVE required for this channel)")
	}
	if len(payload.Key) != 32 {
		return nil, errors.New("voice: invalid transport key length")
	}
	key := make([]byte, 32)
	for i, value := range payload.Key {
		number, ok := value.(float64)
		if !ok || number < 0 || number > 255 {
			return nil, errors.New("voice: invalid transport key byte")
		}
		key[i] = byte(number)
	}
	return &voiceReady{key: key, dave: payload.DAVE}, nil
}

// openMedia binds the UDP path — a SOCKS5 UDP ASSOCIATE when configured (with a
// direct fallback the proxy refuses), directly otherwise — and runs discovery.
func (s *Session) openMedia(ctx context.Context, ip string, port uint16, ssrc uint32) (mediaConn, bool, string, uint16, error) {
	target := net.JoinHostPort(ip, fmt.Sprint(port))
	var media mediaConn
	var viaProxy bool
	if s.opts.SOCKS5Addr != "" {
		association, err := socks5.AssociateUDP(s.opts.SOCKS5Addr, target, socks5.Options{
			Username: s.opts.SOCKSUser,
			Password: s.opts.SOCKSPass,
			Timeout:  15 * time.Second,
		})
		if err == nil {
			media, viaProxy = association, true
		} else {
			// A failed association falls back to direct, which keeps today's
			// behaviour where the proxy cannot carry UDP.
			direct, directErr := dialDirect(target)
			if directErr != nil {
				return nil, false, "", 0, fmt.Errorf("voice: udp association: %w (direct: %v)", err, directErr)
			}
			media = direct
		}
	} else {
		direct, err := dialDirect(target)
		if err != nil {
			return nil, false, "", 0, err
		}
		media = direct
	}

	observedIP, observedPort, err := discover(ctx, media, ssrc)
	if err != nil {
		_ = media.Close()
		return nil, viaProxy, "", 0, err
	}
	return media, viaProxy, observedIP, observedPort, nil
}

type directMedia struct{ conn *net.UDPConn }

func dialDirect(target string) (*directMedia, error) {
	address, err := net.ResolveUDPAddr("udp", target)
	if err != nil {
		return nil, fmt.Errorf("voice: resolve %s: %w", target, err)
	}
	conn, err := net.DialUDP("udp", nil, address)
	if err != nil {
		return nil, fmt.Errorf("voice: bind udp: %w", err)
	}
	return &directMedia{conn: conn}, nil
}

func (d *directMedia) Write(data []byte) (int, error) { return d.conn.Write(data) }

func (d *directMedia) Read() ([]byte, error) {
	buf := make([]byte, 2048)
	n, err := d.conn.Read(buf)
	if err != nil {
		return nil, err
	}
	return buf[:n], nil
}

func (d *directMedia) Close() error { return d.conn.Close() }

// DiscoveryProbe builds the 74-byte type-1 IP discovery request.
func DiscoveryProbe(ssrc uint32) []byte {
	probe := make([]byte, discoveryPacketSz)
	probe[0], probe[1], probe[2], probe[3] = 0, 1, 0, discoveryLength
	binary.BigEndian.PutUint32(probe[4:8], ssrc)
	return probe
}

// ParseDiscovery validates the type-2 reply and returns the observed address.
func ParseDiscovery(packet []byte, ssrc uint32) (string, uint16, error) {
	if len(packet) != discoveryPacketSz || packet[0] != 0 || packet[1] != 2 ||
		packet[2] != 0 || packet[3] != discoveryLength ||
		binary.BigEndian.Uint32(packet[4:8]) != ssrc {
		return "", 0, errors.New("voice: invalid discovery reply")
	}
	end := 0
	for ; end < 64; end++ {
		if packet[8+end] == 0 {
			break
		}
	}
	if end == 0 || end == 64 {
		return "", 0, errors.New("voice: invalid discovery address")
	}
	observed := string(packet[8 : 8+end])
	port := binary.BigEndian.Uint16(packet[72:74])
	if port == 0 {
		return "", 0, errors.New("voice: invalid discovery port")
	}
	return observed, port, nil
}

// discover retries the probe once a second inside the eight-second budget.
func discover(ctx context.Context, media mediaConn, ssrc uint32) (string, uint16, error) {
	deadline := time.Now().Add(8 * time.Second)
	probe := DiscoveryProbe(ssrc)
	for {
		ip, port, err := attempt(ctx, media, probe, ssrc)
		if err == nil {
			return ip, port, nil
		}
		if ctx.Err() != nil {
			return "", 0, ctx.Err()
		}
		if time.Now().After(deadline) {
			return "", 0, errors.New("voice: UDP discovery timed out; check the network firewall or proxy")
		}
		select {
		case <-ctx.Done():
			return "", 0, ctx.Err()
		case <-time.After(time.Second):
		}
	}
}

// attempt sends one probe and waits up to a second for the reply.
func attempt(ctx context.Context, media mediaConn, probe []byte, ssrc uint32) (string, uint16, error) {
	type outcome struct {
		ip   string
		port uint16
		err  error
	}
	done := make(chan outcome, 1)
	go func() {
		if _, err := media.Write(probe); err != nil {
			done <- outcome{err: err}
			return
		}
		packet, err := media.Read()
		if err != nil {
			done <- outcome{err: err}
			return
		}
		ip, port, err := ParseDiscovery(packet, ssrc)
		done <- outcome{ip: ip, port: port, err: err}
	}()
	select {
	case <-ctx.Done():
		return "", 0, ctx.Err()
	case result := <-done:
		return result.ip, result.port, result.err
	}
}

// normalizeEndpoint validates the media host and returns the wss URL with v=8.
func normalizeEndpoint(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" || len(raw) > 256 ||
		strings.ContainsAny(raw, "@?#\\") ||
		strings.ContainsFunc(raw, func(r rune) bool { return r < 0x20 || r == ' ' }) {
		return ""
	}
	address := raw
	if !strings.Contains(address, "://") {
		if strings.HasPrefix(address, "//") {
			address = "wss:" + address
		} else {
			address = "wss://" + address
		}
	}
	authority := address
	if index := strings.Index(address, "://"); index >= 0 {
		authority = address[index+3:]
	}
	hostPart := authority
	if slash := strings.Index(authority, "/"); slash >= 0 {
		hostPart = authority[:slash]
	}
	if strings.Contains(hostPart, "@") {
		return ""
	}
	hostname := hostPart
	if colon := strings.LastIndex(hostname, ":"); colon >= 0 && !strings.Contains(hostname[colon:], "]") {
		hostname = hostname[:colon]
	}
	hostname = strings.Trim(hostname, "[]")
	if !strings.HasSuffix(hostname, ".discord.media") || hostname == ".discord.media" {
		return ""
	}
	if strings.Contains(authority, "?") {
		return ""
	}
	if !strings.Contains(authority, "/") {
		address += "/"
	}
	return address + "?v=8"
}

// isPublicIP mirrors the voice transport's address sanity check: real internet
// addresses only, so a stray private answer cannot replace the media path.
func isPublicIP(ip net.IP) bool {
	if v4 := ip.To4(); v4 != nil {
		return !v4.IsPrivate() && !v4.IsLoopback() && !v4.IsLinkLocalUnicast() &&
			!v4.IsMulticast() && !v4.IsUnspecified() &&
			v4[0] != 0 && v4[0] < 240 &&
			!(v4[0] == 100 && v4[1] >= 64 && v4[1] < 128) // CGNAT
	}
	return !ip.IsLoopback() && !ip.IsLinkLocalUnicast() && !ip.IsMulticast() &&
		!ip.IsUnspecified() && !ip.IsPrivate() &&
		!(ip[0] == 0x20 && ip[1] == 0x01 && ip[2] == 0x0d && ip[3] == 0xb8) // documentation
}

// writeOp serializes one voice gateway frame.
func writeOp(conn *websocket.Conn, op int, d any) error {
	payload, err := json.Marshal(map[string]any{"op": op, "d": d})
	if err != nil {
		return err
	}
	_ = conn.SetWriteDeadline(time.Now().Add(10 * time.Second))
	return conn.WriteMessage(websocket.TextMessage, payload)
}

func readAnyOp(conn *websocket.Conn) (int, json.RawMessage, error) {
	_ = conn.SetReadDeadline(time.Now().Add(20 * time.Second))
	got := &struct {
		Op int             `json:"op"`
		D  json.RawMessage `json:"d"`
	}{}
	if err := conn.ReadJSON(got); err != nil {
		return 0, nil, err
	}
	return got.Op, got.D, nil
}

func readOp(conn *websocket.Conn, want int) (json.RawMessage, error) {
	op, data, err := readAnyOp(conn)
	if err != nil {
		return nil, err
	}
	if op != want {
		return nil, fmt.Errorf("voice: expected op %d, got %d", want, op)
	}
	return data, nil
}
