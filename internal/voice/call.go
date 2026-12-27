package voice

import (
	"context"
	"encoding/binary"
	"fmt"
	"sync"
	"sync/atomic"
	"time"

	"github.com/hraban/opus"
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
	if audioErr != nil {
		call.status("audio device unavailable; running silent: " + audioErr.Error())
	} else {
		audio.SetCapture(true)
		audio.SetPlayback(true)
	}
	_ = transport.SendSpeaking(false)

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
		header := c.rtpHeader()
		packet, err := c.transport.cryptoFor().Seal(header, encoded[:length])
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
		if c.deafened.Load() || len(payload) == 0 {
			continue
		}
		ssrc := binary.BigEndian.Uint32(packet[8:headerLen])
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

// eventLoop tracks speaking states and participant departures.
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
			c.applySpeaking(event)
		}
	}
}

// applySpeaking updates participant maps from one voice Gateway dispatch.
func (c *Call) applySpeaking(event VoiceEvent) {
	c.speakersMu.Lock()
	defer c.speakersMu.Unlock()
	switch event.Kind {
	case "speaking":
		if event.Speaking && event.SSRC != 0 {
			c.ssrcUser[event.SSRC] = event.UserID
			c.userSSRC[event.UserID] = event.SSRC
		}
	case "disconnect":
		if ssrc, ok := c.userSSRC[event.UserID]; ok {
			delete(c.ssrcUser, ssrc)
			delete(c.userSSRC, event.UserID)
		}
	}
}
