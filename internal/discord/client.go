// Package discord carries a minimal native client for Discord's public REST and
// Gateway surfaces, with every TCP connection optional through a SOCKS5 proxy.
package discord

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"time"

	"github.com/gorilla/websocket"
	"github.com/n3xumc0r3/privaein/internal/socks5"
)

const apiBase = "https://discord.com/api/v10"

// Options configure the client. An empty SOCKS5Addr dials directly.
type Options struct {
	Token      string
	SOCKS5Addr string
	SOCKSUser  string
	SOCKSPass  string
	Timeout    time.Duration
}

// Client performs REST calls through one proxy-aware HTTP client.
type Client struct {
	opts Options
	http *http.Client
}

// NewClient builds the REST client; a nil timeout means 20 seconds.
func NewClient(opts Options) *Client {
	if opts.Timeout == 0 {
		opts.Timeout = 20 * time.Second
	}
	transport := &http.Transport{
		DialContext:        dialContext(opts),
		DisableCompression: true,
		ForceAttemptHTTP2:  false,
	}
	return &Client{opts: opts, http: &http.Client{Transport: transport, Timeout: opts.Timeout}}
}

// dialContext returns a dialer that tunnels through SOCKS5 CONNECT when configured.
func dialContext(opts Options) func(ctx context.Context, network, addr string) (net.Conn, error) {
	if opts.SOCKS5Addr == "" {
		return (&net.Dialer{Timeout: opts.Timeout}).DialContext
	}
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		if network != "tcp" {
			return nil, fmt.Errorf("discord: unsupported network %q", network)
		}
		done := make(chan struct{})
		defer close(done)
		type result struct {
			conn net.Conn
			err  error
		}
		ch := make(chan result, 1)
		go func() {
			conn, err := socks5.DialConnect(opts.SOCKS5Addr, addr, socks5.Options{
				Username: opts.SOCKSUser,
				Password: opts.SOCKSPass,
				Timeout:  opts.Timeout,
			})
			select {
			case ch <- result{conn, err}:
			case <-done:
				if conn != nil {
					_ = conn.Close()
				}
			}
		}()
		select {
		case r := <-ch:
			return r.conn, r.err
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
}

// DialWebSocket opens a proxy-aware websocket connection.
func (c *Client) DialWebSocket(ctx context.Context, url string) (*websocket.Conn, error) {
	dialer := &websocket.Dialer{
		NetDialContext:   dialContext(c.opts),
		HandshakeTimeout: c.opts.Timeout,
	}
	conn, _, err := dialer.DialContext(ctx, url, nil)
	if err != nil {
		return nil, fmt.Errorf("discord: websocket %s: %w", url, err)
	}
	return conn, nil
}

func (c *Client) do(ctx context.Context, method, path string, body any, out any) error {
	var reader io.Reader
	if body != nil {
		encoded, err := json.Marshal(body)
		if err != nil {
			return err
		}
		reader = bytes.NewReader(encoded)
	}
	request, err := http.NewRequestWithContext(ctx, method, apiBase+path, reader)
	if err != nil {
		return err
	}
	request.Header.Set("Authorization", c.opts.Token)
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("User-Agent", "privaein (native age-privacy client, +github.com/n3xumc0r3/privaein)")
	response, err := c.http.Do(request)
	if err != nil {
		return err
	}
	defer response.Body.Close()
	data, err := io.ReadAll(io.LimitReader(response.Body, 8<<20))
	if err != nil {
		return err
	}
	switch response.StatusCode {
	case http.StatusOK, http.StatusCreated, http.StatusNoContent, http.StatusTooManyRequests:
	case http.StatusUnauthorized:
		return fmt.Errorf("discord: unauthorized (check the token)")
	default:
		return fmt.Errorf("discord: %s %s: HTTP %d: %.200s", method, path, response.StatusCode, data)
	}
	if response.StatusCode == http.StatusTooManyRequests {
		var limited struct {
			RetryAfter float64 `json:"retry_after"`
		}
		_ = json.Unmarshal(data, &limited)
		wait := time.Duration(limited.RetryAfter * float64(time.Second))
		if wait <= 0 {
			wait = time.Second
		}
		return &RateLimited{RetryAfter: wait, Body: string(data)}
	}
	if out != nil && len(data) > 0 {
		if err := json.Unmarshal(data, out); err != nil {
			return fmt.Errorf("discord: decode %s: %w", path, err)
		}
	}
	return nil
}

// RateLimited reports a 429; callers may wait and retry once.
type RateLimited struct {
	RetryAfter time.Duration
	Body       string
}

func (e *RateLimited) Error() string {
	return "discord: rate limited for " + e.RetryAfter.String()
}

// Do runs one REST call, sleeping through a single 429 before giving up.
func (c *Client) Do(ctx context.Context, method, path string, body any, out any) error {
	err := c.do(ctx, method, path, body, out)
	var limited *RateLimited
	if !errors.As(err, &limited) {
		return err
	}
	timer := time.NewTimer(limited.RetryAfter)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
	}
	return c.do(ctx, method, path, body, out)
}

// User is the account or message author subset privaein needs.
type User struct {
	ID       string `json:"id"`
	Username string `json:"username"`
}

// Channel is a DM or guild text channel subset.
type Channel struct {
	ID      string  `json:"id"`
	Type    int     `json:"type"`
	Name    string  `json:"name"`
	GuildID *string `json:"guild_id"`
}

// Types this client reads.
const (
	ChannelDM         = 1
	ChannelGroupDM    = 3
	ChannelGuildText  = 0
	ChannelGuildVoice = 2
	ChannelStage      = 13
)

// Message carries what chat rendering needs.
type Message struct {
	ID        string `json:"id"`
	ChannelID string `json:"channel_id"`
	Content   string `json:"content"`
	Timestamp string `json:"timestamp"`
	Author    User   `json:"author"`
}

// VoiceServerUpdate names the media server and its token after a join.
type VoiceServerUpdate struct {
	Token    string `json:"token"`
	GuildID  string `json:"guild_id"`
	Endpoint string `json:"endpoint"`
}

// VoiceStateUpdate carries this account's voice session id.
type VoiceStateUpdate struct {
	SessionID string `json:"session_id"`
	UserID    string `json:"user_id"`
	ChannelID string `json:"channel_id"`
}

// GetGateway returns the websocket URL.
func (c *Client) GetGateway(ctx context.Context) (string, error) {
	var document struct {
		URL string `json:"url"`
	}
	if err := c.Do(ctx, http.MethodGet, "/gateway", nil, &document); err != nil {
		return "", err
	}
	if document.URL == "" {
		return "", fmt.Errorf("discord: empty gateway url")
	}
	return document.URL, nil
}

// Me returns the signed-in account.
func (c *Client) Me(ctx context.Context) (*User, error) {
	me := &User{}
	if err := c.Do(ctx, http.MethodGet, "/users/@me", nil, me); err != nil {
		return nil, err
	}
	return me, nil
}

// TextChannel reports whether chat happens in this channel kind.
func TextChannel(kind int) bool {
	return kind == ChannelDM || kind == ChannelGroupDM || kind == ChannelGuildText
}

// DMChannels lists the account's direct conversations.
func (c *Client) DMChannels(ctx context.Context) ([]Channel, error) {
	var channels []Channel
	if err := c.Do(ctx, http.MethodGet, "/users/@me/channels", nil, &channels); err != nil {
		return nil, err
	}
	return channels, nil
}

// GuildChannels lists a guild's channels (text and voice; needed for voice joins).
func (c *Client) GuildChannels(ctx context.Context, guildID string) ([]Channel, error) {
	var channels []Channel
	if err := c.Do(ctx, http.MethodGet, "/guilds/"+guildID+"/channels", nil, &channels); err != nil {
		return nil, err
	}
	return channels, nil
}

// Guild is one server the account is in.
type Guild struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

// Guilds lists the account's servers.
func (c *Client) Guilds(ctx context.Context) ([]Guild, error) {
	var guilds []Guild
	if err := c.Do(ctx, http.MethodGet, "/users/@me/guilds", nil, &guilds); err != nil {
		return nil, err
	}
	return guilds, nil
}

// Messages reads the newest `limit` messages of a channel.
func (c *Client) Messages(ctx context.Context, channelID string, limit int) ([]Message, error) {
	var messages []Message
	path := "/channels/" + channelID + "/messages?limit=" + strconv.Itoa(limit)
	if err := c.Do(ctx, http.MethodGet, path, nil, &messages); err != nil {
		return nil, err
	}
	return messages, nil
}

// SendMessage posts one message and returns the stored copy.
func (c *Client) SendMessage(ctx context.Context, channelID, content string) (*Message, error) {
	message := &Message{}
	body := map[string]string{"content": content}
	if err := c.Do(ctx, http.MethodPost, "/channels/"+channelID+"/messages", body, message); err != nil {
		return nil, err
	}
	return message, nil
}
