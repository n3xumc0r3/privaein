package discord

import (
	"context"
	"encoding/json"
	"fmt"
	"sync"
	"sync/atomic"
	"time"

	"github.com/gorilla/websocket"
)

// Gateway op codes used by this client.
const (
	opDispatch       = 0
	opHeartbeat      = 1
	opIdentify       = 2
	opPresenceUpdate = 3
	opVoiceState     = 4
	opResume         = 6
	opReconnect      = 7
	opHello          = 10
	opHeartbeatAck   = 11
)

// Intent bits privaein subscribes to: guild and direct messages with content.
const intents = 1<<9 | 1<<12 | 1<<15

// Event is one dispatched Gateway event.
type Event struct {
	Type string
	Data json.RawMessage
}

// Ready is the READY payload subset.
type Ready struct {
	SessionID string `json:"session_id"`
	User      User   `json:"user"`
}

type frame struct {
	Op int             `json:"op"`
	D  json.RawMessage `json:"d,omitempty"`
	S  int64           `json:"s,omitempty"`
	T  string          `json:"t,omitempty"`
}

// Gateway holds one long-lived Gateway session. Subscribers receive dispatches;
// the Voice methods ride the same socket.
type Gateway struct {
	client *Client

	mu        sync.Mutex
	conn      *websocket.Conn
	seq       int64
	sessionID string
	subs      map[chan Event]struct{}
	// Heartbeat liveness; reset per connection inside Run.
	acked atomic.Bool

	// Closed when Run returns for good.
	Done chan struct{}
}

// NewGateway wraps a REST client's token and proxy settings.
func NewGateway(client *Client) *Gateway {
	return &Gateway{
		client: client,
		subs:   map[chan Event]struct{}{},
		Done:   make(chan struct{}),
	}
}

// Subscribe registers one dispatch consumer; copy the event out of the channel
// promptly, delivery is best-effort and non-blocking.
func (g *Gateway) Subscribe() chan Event {
	ch := make(chan Event, 128)
	g.mu.Lock()
	g.subs[ch] = struct{}{}
	g.mu.Unlock()
	return ch
}

// Unsubscribe removes a consumer registered with Subscribe.
func (g *Gateway) Unsubscribe(ch chan Event) {
	g.mu.Lock()
	delete(g.subs, ch)
	g.mu.Unlock()
}

func (g *Gateway) publish(event Event) {
	g.mu.Lock()
	targets := make([]chan Event, 0, len(g.subs))
	for sub := range g.subs {
		targets = append(targets, sub)
	}
	g.mu.Unlock()
	for _, sub := range targets {
		select {
		case sub <- event:
		default:
		}
	}
}

// Send writes one op frame under the socket lock.
func (g *Gateway) Send(op int, d any) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.conn == nil {
		return fmt.Errorf("gateway: not connected")
	}
	payload, err := json.Marshal(frame{Op: op, D: mustJSON(d)})
	if err != nil {
		return err
	}
	_ = g.conn.SetWriteDeadline(time.Now().Add(10 * time.Second))
	return g.conn.WriteMessage(websocket.TextMessage, payload)
}

// VoiceStateUpdate joins or leaves a voice channel; a nil channelID leaves.
func (g *Gateway) VoiceStateUpdate(guildID, channelID string) error {
	type state struct {
		GuildID   string  `json:"guild_id"`
		ChannelID *string `json:"channel_id"`
		SelfMute  bool    `json:"self_mute"`
		SelfDeaf  bool    `json:"self_deaf"`
	}
	target := &channelID
	if channelID == "" {
		target = nil
	}
	return g.Send(opVoiceState, state{GuildID: guildID, ChannelID: target})
}

func mustJSON(v any) json.RawMessage {
	encoded, err := json.Marshal(v)
	if err != nil {
		return json.RawMessage("null")
	}
	return encoded
}

// Run connects, identifies and pumps dispatches until the context ends or the
// gateway cannot be re-established. It reconnects with backoff; resume support
// lands with the voice-resume milestone.
func (g *Gateway) Run(ctx context.Context) error {
	defer close(g.Done)
	backoff := time.Second
	for {
		err := g.runOnce(ctx)
		if ctx.Err() != nil {
			return ctx.Err()
		}
		fmt.Printf("gateway: %v; reconnecting in %s\n", err, backoff)
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(backoff):
		}
		if backoff < 30*time.Second {
			backoff *= 2
		}
	}
}

func (g *Gateway) runOnce(ctx context.Context) error {
	url, err := g.client.GetGateway(ctx)
	if err != nil {
		return err
	}
	conn, err := g.client.DialWebSocket(ctx, url)
	if err != nil {
		return err
	}
	g.mu.Lock()
	g.conn = conn
	g.mu.Unlock()
	defer func() {
		g.mu.Lock()
		g.conn = nil
		g.mu.Unlock()
		_ = conn.Close()
	}()

	hello, err := g.readFrame(conn)
	if err != nil {
		return err
	}
	if hello.Op != opHello {
		return fmt.Errorf("gateway: expected hello, got op %d", hello.Op)
	}
	var helloData struct {
		Interval int `json:"heartbeat_interval"`
	}
	if err := json.Unmarshal(hello.D, &helloData); err != nil {
		return fmt.Errorf("gateway: hello: %w", err)
	}
	if helloData.Interval < 1000 || helloData.Interval > 120000 {
		return fmt.Errorf("gateway: heartbeat interval %d out of range", helloData.Interval)
	}
	interval := time.Duration(helloData.Interval) * time.Millisecond
	g.acked.Store(true)

	identify := map[string]any{
		"token":   g.client.opts.Token,
		"intents": intents,
		"properties": map[string]any{
			"os":      "linux",
			"browser": "privaein",
			"device":  "privaein",
		},
		"compress": false,
	}
	if err := g.Send(opIdentify, identify); err != nil {
		return fmt.Errorf("gateway: identify: %w", err)
	}

	heartbeat := time.NewTicker(interval)
	defer heartbeat.Stop()
	unacked := 0

	readErr := make(chan error, 1)
	go func() {
		for {
			got, err := g.readFrame(conn)
			if err != nil {
				readErr <- err
				return
			}
			g.handleFrame(got)
		}
	}()

	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case err := <-readErr:
			return fmt.Errorf("gateway: read: %w", err)
		case <-heartbeat.C:
			if !g.acked.Swap(false) {
				unacked++
			} else {
				unacked = 0
			}
			if unacked >= 2 {
				return fmt.Errorf("gateway: heartbeat unacknowledged")
			}
			g.mu.Lock()
			seq := g.seq
			g.mu.Unlock()
			payload, _ := json.Marshal(frame{Op: opHeartbeat, D: mustJSON(seq)})
			_ = conn.SetWriteDeadline(time.Now().Add(10 * time.Second))
			if err := conn.WriteMessage(websocket.TextMessage, payload); err != nil {
				return fmt.Errorf("gateway: heartbeat: %w", err)
			}
		}
	}
}

func (g *Gateway) readFrame(conn *websocket.Conn) (*frame, error) {
	_ = conn.SetReadDeadline(time.Now().Add(60 * time.Second))
	_, data, err := conn.ReadMessage()
	if err != nil {
		return nil, err
	}
	got := &frame{}
	if err := json.Unmarshal(data, got); err != nil {
		return nil, fmt.Errorf("gateway: frame: %w", err)
	}
	return got, nil
}

// handleFrame tracks sequence numbers and forwards dispatches; it never blocks
// Run: a full Events channel drops the event rather than stalling the socket.
func (g *Gateway) handleFrame(got *frame) {
	if got.S > 0 {
		g.mu.Lock()
		if got.S > g.seq {
			g.seq = got.S
		}
		g.mu.Unlock()
	}
	switch got.Op {
	case opHeartbeatAck:
		g.acked.Store(true)
	case opReconnect:
		// Discord closes the socket after this; the read error reconnects Run.
	case opDispatch:
		switch got.T {
		case "READY":
			var ready Ready
			if err := json.Unmarshal(got.D, &ready); err == nil {
				g.mu.Lock()
				g.sessionID = ready.SessionID
				g.mu.Unlock()
			}
		}
		g.publish(Event{Type: got.T, Data: got.D})
	}
}
