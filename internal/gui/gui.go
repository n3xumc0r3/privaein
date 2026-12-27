// Package gui draws the privaein window: a Serein-like two-pane layout with a
// conversation sidebar, a live timeline, an auto-encrypting composer and voice
// channel checks — all over the same native packages the CLI uses.
package gui

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"sync"
	"time"

	"gioui.org/app"
	"gioui.org/layout"
	"gioui.org/op"
	"gioui.org/unit"
	"gioui.org/widget"

	"github.com/n3xumc0r3/privaein/internal/discord"
	"github.com/n3xumc0r3/privaein/internal/privacy"
	"github.com/n3xumc0r3/privaein/internal/store"
	"github.com/n3xumc0r3/privaein/internal/voice"
)

const (
	sidebarWidth  = 300
	maxTranscript = 300
)

// message is one rendered timeline row.
type message struct {
	author    string
	time      string
	content   string
	encrypted bool
}

// channelRow is one sidebar entry.
type channelRow struct {
	channel    discord.Channel
	label      string
	voice      bool
	voiceGuild string
}

type screen int

const (
	screenLogin screen = iota
	screenMain
)

// appState is the whole window model; fields are guarded by mu and mutated
// only from goroutines that invalidate the window afterwards.
type appState struct {
	mu sync.Mutex

	screen    screen
	status    string
	errorText string

	config   *store.Config
	ring     *privacy.Keyring
	client   *discord.Client
	gw       *discord.Gateway
	voiceS   *voice.Session
	socks    string
	sockUser string
	sockPass string

	pubkey       string
	self         string
	rows         []channelRow
	current      string
	currentLabel string
	voiceGuild   string

	transcript []message
	autoenc    bool
	connected  bool

	voiceStatus string
	transport   *voice.Transport
	call        *voice.Call
	stop        context.CancelFunc
}

// widgets hold the per-window Gio state.
type widgets struct {
	loginToken  widget.Editor
	loginProxy  widget.Editor
	loginButton widget.Clickable

	refresh  widget.Clickable
	contacts widget.Clickable
	send     widget.Clickable
	toggleAE widget.Clickable

	rowsList    widget.List
	chatList    widget.List
	contactList widget.List
	rowClicksMu sync.Mutex
	rowClicks   map[string]*widget.Clickable
	editor      widget.Editor
	contactName widget.Editor
	contactKey  widget.Editor
	addContact  widget.Clickable
	closeDialog widget.Clickable
	muteBtn     widget.Clickable
	deafenBtn   widget.Clickable
	leaveBtn    widget.Clickable

	showContacts bool
}

// Window owns the Gio window and its loop.
type Window struct {
	window *app.Window
	state  appState
	wid    widgets
}

// New builds the window from a loaded config and keyring.
func New(config *store.Config, ring *privacy.Keyring) *Window {
	token := config.Token
	if token == "" {
		token = os.Getenv("PRIVAEIN_TOKEN")
	}
	client := discord.NewClient(discord.Options{Token: token})
	w := &Window{
		window: new(app.Window),
		state: appState{
			screen: screenMain,
			config: config,
			ring:   ring,
			client: client,
			status: "starting…",
			pubkey: "…",
		},
	}
	w.wid.rowsList.Axis = layout.Vertical
	w.wid.chatList.Axis = layout.Vertical
	w.wid.chatList.List.ScrollToEnd = true
	w.wid.contactList.Axis = layout.Vertical
	w.wid.editor.SingleLine = true
	w.wid.editor.Submit = true
	w.wid.loginToken.SingleLine = true
	w.wid.loginToken.Submit = true
	w.wid.loginProxy.SingleLine = true
	if ring != nil {
		key, err := ring.EnsureIdentity()
		if err == nil {
			_ = ring.Save()
			w.state.pubkey = key
		}
	}
	if token == "" {
		w.state.screen = screenLogin
		w.state.status = ""
	}
	return w
}

func tokenOr(config *store.Config) string {
	if config.Token != "" {
		return config.Token
	}
	return os.Getenv("PRIVAEIN_TOKEN")
}

// Run blocks until the window closes.
func (w *Window) Run() error {
	w.window.Option(app.Title("privaein — age privacy"), app.Size(unit.Dp(1200), unit.Dp(760)))
	go w.backend()
	var ops op.Ops
	for {
		event := w.window.Event()
		switch event := event.(type) {
		case app.DestroyEvent:
			w.shutdown()
			return event.Err
		case app.FrameEvent:
			gtx := app.NewContext(&ops, event)
			w.draw(gtx)
			event.Frame(gtx.Ops)
		}
	}
}

func (w *Window) shutdown() {
	w.state.mu.Lock()
	transport, guild, stop := w.state.transport, w.state.voiceGuild, w.state.stop
	w.state.mu.Unlock()
	if transport != nil {
		_ = transport.Close()
	}
	if stop != nil && guild != "" {
		_ = w.voiceStateLeave(guild)
	}
	if stop != nil {
		stop()
	}
}

// voiceStateLeave asks the shared gateway to leave the voice channel; a closed
// gateway makes the request harmless.
func (w *Window) voiceStateLeave(guild string) error {
	return w.state.gw.VoiceStateUpdate(guild, "")
}

// invalidate wakes the render loop from any goroutine.
func (w *Window) invalidate() { w.window.Invalidate() }

// setError records a failure and shows it in the status line.
func (w *Window) setError(err error) {
	w.state.mu.Lock()
	w.state.errorText = err.Error()
	w.state.mu.Unlock()
	w.invalidate()
}

// callStatus describes a freshly started call.
func callStatus(call *voice.Call) string {
	t := call.Transport()
	return fmt.Sprintf("call up on %s · media via proxy=%v · discovered %s:%d · dave %d",
		t.Endpoint, t.ViaProxy, t.ObservedIP, t.ObservedPort, t.DAVEProtocol)
}

// leaveCall stops the current call and clears the voice row.
func (w *Window) leaveCall() {
	state := &w.state
	state.mu.Lock()
	call := state.call
	state.call = nil
	state.transport = nil
	state.voiceStatus = "left the call"
	state.mu.Unlock()
	w.invalidate()
	if call != nil {
		call.Stop()
	}
}

// toggleMute flips the microphone gate of the active call.
func (w *Window) toggleMute() {
	state := &w.state
	state.mu.Lock()
	call := state.call
	state.mu.Unlock()
	if call == nil {
		return
	}
	call.SetMute(!call.Muted())
	state.mu.Lock()
	state.voiceStatus = muteLabel(call.Muted())
	state.mu.Unlock()
	w.invalidate()
}

// toggleDeafen flips both directions of the active call.
func (w *Window) toggleDeafen() {
	state := &w.state
	state.mu.Lock()
	call := state.call
	state.mu.Unlock()
	if call == nil {
		return
	}
	call.SetDeafen(!call.Deafened())
	state.mu.Lock()
	state.voiceStatus = deafenLabel(call.Deafened())
	state.mu.Unlock()
	w.invalidate()
}

func muteLabel(muted bool) string {
	if muted {
		return "🎙 microphone muted"
	}
	return "🎙 microphone live"
}

func deafenLabel(deafened bool) string {
	if deafened {
		return "🎧 deafened"
	}
	return "🎧 audio live"
}

// resolveProxy stores proxy dial fields for the session.
func resolveProxy(raw string) (addr, user, pass string, err error) {
	return store.ResolveProxy(raw)
}

// saveConfig persists the config file.
func saveConfig(config *store.Config) error { return store.Save(config) }

// backend wires the session when a stored token exists.
func (w *Window) backend() {
	w.state.mu.Lock()
	hasToken := w.state.config.Token != ""
	w.state.mu.Unlock()
	if !hasToken {
		return
	}
	w.startSession()
}

// startSession connects REST+Gateway with the stored settings.
func (w *Window) startSession() {
	state := &w.state
	state.mu.Lock()
	state.status = "connecting…"
	client := state.client
	state.mu.Unlock()

	ctx, cancel := context.WithCancel(context.Background())
	me, err := client.Me(ctx)
	if err != nil {
		cancel()
		state.mu.Lock()
		state.errorText = err.Error()
		state.screen = screenLogin
		state.mu.Unlock()
		w.invalidate()
		return
	}
	gateway := discord.NewGateway(client)
	voiceSession := voice.NewSession(voice.Options{
		Client:     client,
		Gateway:    gateway,
		SOCKS5Addr: state.socks,
		SOCKSUser:  state.sockUser,
		SOCKSPass:  state.sockPass,
	})
	state.mu.Lock()
	state.gw = gateway
	state.voiceS = voiceSession
	key, keyErr := state.ring.EnsureIdentity()
	if keyErr == nil {
		state.pubkey = key
		_ = state.ring.Save()
	}
	state.self = me.Username
	state.connected = true
	state.status = "connected as " + me.Username
	state.stop = cancel
	state.mu.Unlock()

	events := gateway.Subscribe()
	go func() {
		for {
			select {
			case <-ctx.Done():
				return
			case <-gateway.Done:
				return
			case event := <-events:
				if event.Type == "MESSAGE_CREATE" {
					w.appendLive(event.Data)
				}
			}
		}
	}()
	go func() {
		if err := gateway.Run(ctx); err != nil {
			w.setError(err)
		}
	}()
	go w.loadChannels()
	w.invalidate()
}

// loadChannels fills the sidebar: DMs first, then guild text and voice channels.
func (w *Window) loadChannels() {
	state := &w.state
	ctx := context.Background()
	var rows []channelRow
	dms, err := state.client.DMChannels(ctx)
	if err != nil {
		w.setError(err)
		return
	}
	for _, channel := range dms {
		label := channel.Name
		if label == "" {
			label = "dm " + channel.ID
		}
		rows = append(rows, channelRow{channel: channel, label: label})
	}
	guilds, err := state.client.Guilds(ctx)
	if err != nil {
		w.setError(err)
		return
	}
	for _, guild := range guilds {
		channels, err := state.client.GuildChannels(ctx, guild.ID)
		if err != nil {
			continue
		}
		for _, channel := range channels {
			switch channel.Type {
			case discord.ChannelGuildText:
				rows = append(rows, channelRow{channel: channel, label: guild.Name + " #" + channel.Name})
			case discord.ChannelGuildVoice, discord.ChannelStage:
				rows = append(rows, channelRow{
					channel:    channel,
					label:      guild.Name + " 🔊 " + channel.Name,
					voice:      true,
					voiceGuild: guild.ID,
				})
			}
		}
	}
	w.state.mu.Lock()
	w.wid.rowClicks = map[string]*widget.Clickable{}
	w.state.mu.Unlock()
	state.mu.Lock()
	state.rows = rows
	state.mu.Unlock()
	w.invalidate()
}

func (w *Window) appendLive(data []byte) {
	var msg discord.Message
	if err := json.Unmarshal(data, &msg); err != nil {
		return
	}
	plain, wasEncrypted := privacy.Decrypt(msg.Content, w.state.ring)
	w.state.mu.Lock()
	w.state.transcript = append(w.state.transcript, message{
		author:    msg.Author.Username,
		time:      msg.Timestamp,
		content:   plain,
		encrypted: wasEncrypted,
	})
	if len(w.state.transcript) > maxTranscript {
		w.state.transcript = w.state.transcript[len(w.state.transcript)-maxTranscript:]
	}
	w.state.mu.Unlock()
	w.invalidate()
}

// selectChannel loads a conversation or joins a voice channel.
func (w *Window) selectChannel(row channelRow) {
	state := &w.state
	if row.voice {
		state.mu.Lock()
		if state.call != nil {
			state.voiceStatus = "already in a call; leave it first"
			state.mu.Unlock()
			w.invalidate()
			return
		}
		state.voiceStatus = "joining " + row.label + "…"
		voiceS := state.voiceS
		state.mu.Unlock()
		w.invalidate()
		go func() {
			ctx, cancel := context.WithTimeout(context.Background(), 40*time.Second)
			defer cancel()
			call, err := voiceS.StartCall(ctx, row.voiceGuild, row.channel.ID)
			state.mu.Lock()
			defer state.mu.Unlock()
			if err != nil {
				state.voiceStatus = "voice: " + err.Error()
				w.invalidate()
				return
			}
			state.call = call
			state.voiceGuild = row.voiceGuild
			state.voiceStatus = callStatus(call)
			call.OnStatus = func(line string) {
				state.mu.Lock()
				state.voiceStatus = line
				state.mu.Unlock()
				w.invalidate()
			}
			w.invalidate()
		}()
		return
	}
	state.mu.Lock()
	state.current = row.channel.ID
	state.currentLabel = row.label
	state.autoenc = state.ring.AutoEncrypts(row.channel.ID)
	state.transcript = nil
	state.mu.Unlock()
	w.invalidate()
	go func() {
		messages, err := state.client.Messages(context.Background(), row.channel.ID, 100)
		if err != nil {
			w.setError(err)
			return
		}
		loaded := make([]message, 0, len(messages))
		for _, item := range messages {
			plain, wasEncrypted := privacy.Decrypt(item.Content, state.ring)
			loaded = append(loaded, message{
				author:    item.Author.Username,
				time:      item.Timestamp,
				content:   plain,
				encrypted: wasEncrypted,
			})
		}
		state.mu.Lock()
		if state.current == row.channel.ID {
			state.transcript = loaded
		}
		state.mu.Unlock()
		w.invalidate()
	}()
}

// send posts the composer text, encrypted when the chat demands it.
func (w *Window) send() {
	state := &w.state
	text := strings.TrimSpace(w.wid.editor.Text())
	state.mu.Lock()
	channel := state.current
	encrypt := state.autoenc || state.ring.AutoEncrypts(channel)
	state.mu.Unlock()
	if text == "" || channel == "" {
		return
	}
	w.wid.editor.SetText("")
	if encrypt {
		state.mu.Lock()
		contactNames := make([]string, 0, len(state.ring.Contacts))
		for _, contact := range state.ring.Contacts {
			contactNames = append(contactNames, contact.Name)
		}
		ring := state.ring
		state.mu.Unlock()
		recipients, err := ring.ContactRecipients(contactNames)
		if err != nil {
			w.setError(err)
			return
		}
		self, err := ring.Recipient()
		if err != nil {
			w.setError(err)
			return
		}
		block, err := privacy.Encrypt([]byte(text), recipients, self)
		if err != nil {
			w.setError(err)
			return
		}
		text = block
	}
	go func() {
		if _, err := state.client.SendMessage(context.Background(), channel, text); err != nil {
			w.setError(err)
		}
	}()
}
