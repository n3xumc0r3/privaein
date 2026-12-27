package voice

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/hraban/opus"

	"github.com/n3xumc0r3/privaein/internal/dave"
)

// Call is one live voice session: microphone in, mixed speakers out, RTP over
// the (possibly proxied) transport, speaking states tracked per participant.
type Call struct {
	session   *Session
	guild     string
	channel   string
	transport *Transport
	audio     *Audio
	encoder   *opus.Encoder
	dave      *dave.Manager

	self      string
	ssrc      uint32
	seq       uint16
	timestamp uint32
	decoder   *opus.Decoder

	speakersMu sync.Mutex
	ssrcUser   map[uint32]string // ssrc -> speaking user
	userSSRC   map[string]uint32
	volumes    map[string]float32 // per-user linear gain, 1 = normal

	muted    atomic.Bool
	deafened atomic.Bool
	stop     chan struct{}
	wg       sync.WaitGroup
	closed   sync.Once

	// OnStatus receives one-line call updates (joined, media path, errors).
	OnStatus func(string)
}

// MaxOpusFrame bounds one encoded frame; Discord caps voice at 64 kbps mono.
const maxOpusFrame = 1024

func (c *Call) status(line string) {
	if c.OnStatus != nil {
		c.OnStatus(line)
	}
}

// StartCall joins and starts the full audio pipeline. A device failure keeps
// the call alive in receive-only/silent mode.
func (s *Session) StartCall(ctx context.Context, guild, channel string) (*Call, error) {
	me, err := s.opts.Client.Me(ctx)
	if err != nil {
		return nil, fmt.Errorf("voice: whoami: %w", err)
	}
	transport, err := s.Join(ctx, guild, channel)
	if err != nil {
		return nil, err
	}
	encoder, err := opus.NewEncoder(SampleRate, Channels, opus.AppVoIP)
	if err != nil {
		_ = transport.Close()
		_ = s.Leave(guild)
		return nil, fmt.Errorf("voice: encoder: %w", err)
	}
	if err := encoder.SetBitrate(64000); err != nil {
		_ = transport.Close()
		_ = s.Leave(guild)
		return nil, fmt.Errorf("voice: bitrate: %w", err)
	}
	decoder, err := opus.NewDecoder(SampleRate, Channels)
	if err != nil {
		_ = transport.Close()
		_ = s.Leave(guild)
		return nil, fmt.Errorf("voice: decoder: %w", err)
	}
	audio, audioErr := OpenAudio()
	call := &Call{
		session:   s,
		guild:     guild,
		channel:   channel,
		transport: transport,
		audio:     audio,
		encoder:   encoder,
		decoder:   decoder,
		self:      me.Username,
		ssrc:      transport.SSRC,
		ssrcUser:  map[uint32]string{},
		userSSRC:  map[string]uint32{},
		volumes:   map[string]float32{},
		stop:      make(chan struct{}),
	}
	if transport.DAVEProtocol >= 1 {
		own, err := strconv.ParseUint(me.ID, 10, 64)
		if err != nil {
			_ = transport.Close()
			_ = s.Leave(guild)
			return nil, fmt.Errorf("voice: dave needs a numeric user id: %w", err)
		}
		channelID, err := strconv.ParseUint(channel, 10, 64)
		if err != nil {
			_ = transport.Close()
			_ = s.Leave(guild)
			return nil, fmt.Errorf("voice: dave needs a numeric channel id: %w", err)
		}
		manager, err := dave.NewManager(own, 0, channelID, call.self)
		if err != nil {
			_ = transport.Close()
			_ = s.Leave(guild)
			return nil, fmt.Errorf("voice: dave init: %w", err)
		}
		call.dave = manager
		call.status("DAVE end-to-end encryption negotiated")
	}
	if audioErr != nil {
		call.status("audio device unavailable; running silent: " + audioErr.Error())
	} else {
		audio.SetCapture(true)
		audio.SetPlayback(true)
	}
	_ = transport.SendSpeaking(false)
	if call.dave != nil {
		// Announce ourselves to the MLS group; the external sender and
		// proposals follow from Discord's side.
		keyPackage, err := call.dave.KeyPackage()
		if err != nil {
			transport.Close()
			call.dave.Destroy()
			_ = s.Leave(guild)
			return nil, fmt.Errorf("voice: dave key package: %w", err)
		}
		if err := transport.SendBinary(keyPackage); err != nil {
			transport.Close()
			call.dave.Destroy()
			_ = s.Leave(guild)
			return nil, fmt.Errorf("voice: dave key package send: %w", err)
		}
		call.status("DAVE key package sent; waiting for the group")
	}

	call.wg.Add(3)
	go call.sendLoop()
	go call.receiveLoop()
	go call.eventLoop()
	call.status(fmt.Sprintf("call up on %s (media via proxy=%v, discovered %s:%d)",
		transport.Endpoint, transport.ViaProxy, transport.ObservedIP, transport.ObservedPort))
	return call, nil
}

// Stop leaves the channel and releases audio and sockets.
func (c *Call) Stop() {
	c.closed.Do(func() {
		close(c.stop)
	})
	c.wg.Wait()
	if c.audio != nil {
		c.audio.Close()
	}
	_ = c.transport.Close()
	_ = c.session.Leave(c.guild)
}

// SetMute gates the microphone; the speaking flag follows.
func (c *Call) SetMute(muted bool) {
	c.muted.Store(muted)
	if c.audio != nil {
		c.audio.SetCapture(!muted)
	}
	_ = c.transport.SendSpeaking(!muted)
}

// Muted reports the microphone gate.
func (c *Call) Muted() bool { return c.muted.Load() }

// SetDeafen gates both directions.
func (c *Call) SetDeafen(deafened bool) {
	c.deafened.Store(deafened)
	if c.audio != nil {
		c.audio.SetPlayback(!deafened)
		c.audio.SetCapture(!deafened)
	}
	_ = c.transport.SendSpeaking(!deafened)
}

// Deafened reports the deafen gate.
func (c *Call) Deafened() bool { return c.deafened.Load() }

// SetVolume sets a participant's playback gain in [0, 2].
func (c *Call) SetVolume(userID string, gain float32) {
	c.speakersMu.Lock()
	defer c.speakersMu.Unlock()
	if gain < 0 {
		gain = 0
	}
	if gain > 2 {
		gain = 2
	}
	c.volumes[userID] = gain
}

// Participants lists the users heard since the last cleanup.
func (c *Call) Participants() []string {
	c.speakersMu.Lock()
	defer c.speakersMu.Unlock()
	users := make([]string, 0, len(c.userSSRC))
	for user := range c.userSSRC {
		users = append(users, user)
	}
	return users
}

// sendLoop captures, encodes and seals one frame per 20 ms tick.
func (c *Call) sendLoop() {
	defer c.wg.Done()
	ticker := time.NewTicker(frameDurationMS * time.Millisecond)
	defer ticker.Stop()
	encoded := make([]byte, maxOpusFrame)
	for {
		select {
		case <-c.stop:
			return
		case <-ticker.C:
		}
		var pcm []int16
		if c.audio != nil {
			pcm, _ = c.audio.Capture()
		}
		if pcm == nil {
			pcm = make([]int16, frameSamples)
		}
		length, err := c.encoder.Encode(pcm, encoded)
		if err != nil {
			continue
		}
		frame := encoded[:length]
		// DAVE end-to-end encryption first; the transport layer always seals
		// on top. Frames flow only once the E2EE epoch is secured.
		if c.dave != nil {
			if !c.dave.Ready() {
				continue
			}
			sealed, err := c.dave.Encrypt(c.ssrc, frame)
			if err != nil {
				continue
			}
			frame = sealed
		}
		header := c.rtpHeader()
		packet, err := c.transport.cryptoFor().Seal(header, frame)
		if err != nil {
			c.status("voice: " + err.Error())
			return
		}
		if _, err := c.transport.Write(packet); err != nil {
			c.status("voice: media send failed")
			return
		}
	}
}

// rtpHeader builds one 12-byte header with LE-timed increments, as Discord
// expects from this payload type.
func (c *Call) rtpHeader() []byte {
	c.seq++
	c.timestamp += frameSamples
	header := make([]byte, 12)
	header[0] = 0x80
	header[1] = rtpAudioPayload
	binary.BigEndian.PutUint16(header[2:], c.seq)
	binary.BigEndian.PutUint32(header[4:], c.timestamp)
	binary.BigEndian.PutUint32(header[8:], c.ssrc)
	return header
}

// receiveLoop decrypts inbound RTP, decodes Opus and queues mixed playback.
func (c *Call) receiveLoop() {
	defer c.wg.Done()
	mixed := make([]float32, frameSamples)
	for {
		select {
		case <-c.stop:
			return
		default:
		}
		packet, err := c.transport.Read()
		if err != nil {
			return
		}
		crypto := c.transport.cryptoFor()
		headerLen, payload, err := crypto.OpenRTP(packet)
		if err != nil {
			// Control datagrams and unauthenticated media are dropped like loss.
			continue
		}
		ssrc := binary.BigEndian.Uint32(packet[8:headerLen])
		if c.dave != nil {
			if !c.dave.Ready() {
				continue
			}
			c.speakersMu.Lock()
			user := c.ssrcUser[ssrc]
			c.speakersMu.Unlock()
			if user == "" {
				// Without the user id their epoch keys cannot be derived.
				continue
			}
			id, err := strconv.ParseUint(user, 10, 64)
			if err != nil {
				continue
			}
			plain, err := c.dave.Decrypt(id, payload)
			if err != nil {
				continue
			}
			payload = plain
		}
		if c.deafened.Load() || len(payload) == 0 {
			continue
		}
		c.speakersMu.Lock()
		user := c.ssrcUser[ssrc]
		gain := float32(1)
		if user != "" {
			if v, ok := c.volumes[user]; ok {
				gain = v
			}
		}
		c.speakersMu.Unlock()
		pcm := make([]int16, frameSamples)
		samples, err := c.decoder.Decode(payload, pcm)
		if err != nil || samples == 0 {
			continue
		}
		for i := range mixed {
			mixed[i] = 0
		}
		mix(pcm[:samples], gain, mixed)
		if c.audio != nil {
			c.audio.Play(clamp(mixed))
		}
	}
}

// eventLoop tracks speaking states, participant changes and DAVE signaling.
func (c *Call) eventLoop() {
	defer c.wg.Done()
	events := c.transport.Events()
	for {
		select {
		case <-c.stop:
			return
		case event, ok := <-events:
			if !ok {
				c.status("voice gateway closed; rejoin the call")
				return
			}
			c.handleEvent(event)
		}
	}
}

// handleEvent applies one voice Gateway dispatch to the call state.
func (c *Call) handleEvent(event VoiceEvent) {
	switch event.Kind {
	case "speaking":
		c.speakersMu.Lock()
		if event.Speaking && event.SSRC != 0 {
			c.ssrcUser[event.SSRC] = event.UserID
			c.userSSRC[event.UserID] = event.SSRC
		}
		c.speakersMu.Unlock()
	case "connect":
		if c.dave == nil {
			return
		}
		changed, err := c.dave.Connect(event.UserIDs)
		if err != nil {
			c.status("voice: " + err.Error())
			return
		}
		if changed {
			c.status("DAVE participants changed; waiting for the group")
		}
	case "disconnect":
		if c.dave == nil {
			c.speakersMu.Lock()
			for ssrc, user := range c.ssrcUser {
				if user == event.UserID {
					delete(c.ssrcUser, ssrc)
				}
			}
			delete(c.userSSRC, event.UserID)
			c.speakersMu.Unlock()
			return
		}
		user, err := strconv.ParseUint(event.UserID, 10, 64)
		if err != nil {
			return
		}
		changed, err := c.dave.DisconnectUser(user)
		if err != nil {
			c.status("voice: " + err.Error())
			return
		}
		if changed {
			c.status("a participant left; waiting for the new epoch")
		}
	case "dave-json":
		if c.dave == nil {
			return
		}
		c.handleDaveJSON(event.Op, event.Data)
	case "dave-binary":
		if c.dave == nil {
			return
		}
		c.handleDaveBinary(event.Op, event.Data)
	}
}

// handleDaveJSON drives the JSON DAVE ops: 21 prepare protocol, 22 execute,
// 24 prepare epoch.
func (c *Call) handleDaveJSON(op int, data []byte) {
	var payload struct {
		ProtocolVersion int `json:"protocol_version"`
		Epoch           int `json:"epoch"`
		TransitionID    int `json:"transition_id"`
	}
	if len(data) > 0 && json.Unmarshal(data, &payload) != nil {
		return
	}
	transition := uint16(uint16(payload.TransitionID))
	switch op {
	case 21:
		if payload.ProtocolVersion != 1 {
			c.status("voice: Discord requested a voice encryption downgrade; call stopped")
			return
		}
		id := transition
		if err := c.dave.PrepareProtocol(id); err != nil {
			c.status("voice: " + err.Error())
			return
		}
		if id == 0 {
			switch {
			case c.dave.Ready():
				if err := c.dave.Execute(0); err != nil {
					c.status("voice: " + err.Error())
					return
				}
				c.status("DAVE secured")
			case c.dave.Alone():
				if err := c.dave.EnterSoleMemberWaiting(); err != nil {
					c.status("voice: " + err.Error())
					return
				}
				c.status("DAVE waiting for a peer to join")
			default:
				c.dave.ClearProtocol()
				c.status("DAVE waiting for the group")
			}
		} else {
			_ = c.transport.SendJSONOp(23, map[string]any{"transition_id": payload.TransitionID})
		}
	case 22:
		if err := c.dave.Execute(transition); err != nil {
			c.status("voice: " + err.Error())
			return
		}
		if c.dave.Ready() {
			c.status("DAVE secured")
		}
	case 24:
		if payload.ProtocolVersion != 1 {
			c.status("voice: unsupported DAVE protocol version; call stopped")
			return
		}
		if payload.Epoch == 1 {
			if err := c.dave.Reset(); err != nil {
				c.status("voice: " + err.Error())
				return
			}
			keyPackage, err := c.dave.KeyPackage()
			if err != nil {
				c.status("voice: " + err.Error())
				return
			}
			_ = c.transport.SendBinary(keyPackage)
			c.status("DAVE epoch 1; key package sent")
		}
	}
}

// handleDaveBinary drives the binary MLS frames: 25 external sender, 27
// proposals, 29 commit, 30 welcome.
func (c *Call) handleDaveBinary(op int, data []byte) {
	switch op {
	case 25:
		if err := c.dave.SetExternalSender(data); err != nil {
			c.status("voice: " + err.Error())
		}
	case 27:
		response, err := c.dave.Proposals(data)
		if err != nil {
			c.status("voice: " + err.Error())
			return
		}
		if len(response) > 0 {
			if err := c.transport.SendBinary(response); err != nil {
				c.status("voice: " + err.Error())
			}
		}
	case 29, 30:
		transition, ignored, err := c.dave.GroupChanged(byte(op), data)
		if err != nil {
			c.status("voice: " + err.Error())
			// Recover: ack the transition, rebuild the group, re-announce.
			_ = c.transport.SendJSONOp(31, map[string]any{"transition_id": int(transition)})
			if err := c.dave.Reset(); err == nil {
				if keyPackage, err := c.dave.KeyPackage(); err == nil {
					_ = c.transport.SendBinary(keyPackage)
				}
			}
			c.status("DAVE group rebuilt; waiting for the epoch")
			return
		}
		if ignored {
			return
		}
		if transition != 0 {
			_ = c.transport.SendJSONOp(23, map[string]any{"transition_id": int(transition)})
		}
		if c.dave.Ready() {
			c.status("DAVE secured")
		} else {
			c.status("DAVE epoch staged; waiting for execute")
		}
	}
}
