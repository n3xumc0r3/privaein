package voice

import (
	"sync"

	"github.com/gen2brain/malgo"
)

// SampleRate is Discord voice's fixed rate; 20 ms of mono 16-bit is 960 samples.
const (
	SampleRate      = 48000
	Channels        = 1
	frameSamples    = 960
	frameBytes      = frameSamples * 2
	frameDurationMS = 20
	// ringCapacity bounds buffered PCM frames per direction (2 s at 20 ms).
	ringCapacity = 100
)

// Audio is one full-duplex device: microphone capture into a ring and speaker
// playback out of one. A failed open keeps the call alive without audio.
type Audio struct {
	mu        sync.Mutex
	ctx       *malgo.AllocatedContext
	device    *malgo.Device
	capture   chan []int16
	playback  chan []int16
	closed    bool
	captureOn bool
	playOn    bool
}

// OpenAudio starts the default full-duplex device. Fallback is a silent path so
// a headless machine can still run a call check.
func OpenAudio() (*Audio, error) {
	ctx, err := malgo.InitContext(nil, malgo.ContextConfig{}, func(message string) {})
	if err != nil {
		return nil, err
	}
	a := &Audio{
		ctx:      ctx,
		capture:  make(chan []int16, ringCapacity),
		playback: make(chan []int16, ringCapacity),
	}
	config := malgo.DeviceConfig{
		DeviceType: malgo.Duplex,
		SampleRate: SampleRate,
		Capture: malgo.SubConfig{
			Format:   malgo.FormatS16,
			Channels: Channels,
		},
		Playback: malgo.SubConfig{
			Format:   malgo.FormatS16,
			Channels: Channels,
		},
		PeriodSizeInMilliseconds: frameDurationMS,
	}
	device, err := malgo.InitDevice(ctx.Context, config, malgo.DeviceCallbacks{
		Data: func(output, input []byte, framecount uint32) {
			a.onData(output, input)
		},
		Stop: func() {},
	})
	if err != nil {
		_ = ctx.Uninit()
		return nil, err
	}
	a.device = device
	if err := device.Start(); err != nil {
		_ = ctx.Uninit()
		return nil, err
	}
	return a, nil
}

// onData runs on the audio callback thread; never allocate or block here.
func (a *Audio) onData(output, input []byte) {
	a.mu.Lock()
	captureOn, playOn, closed := a.captureOn, a.playOn, a.closed
	a.mu.Unlock()
	if closed {
		silence(output)
		return
	}
	if captureOn && len(input) >= frameBytes {
		frame := make([]int16, 0, frameSamples)
		for i := 0; i+1 < len(input) && len(frame) < frameSamples; i += 2 {
			frame = append(frame, int16(uint16(input[i])|uint16(input[i+1])<<8))
		}
		select {
		case a.capture <- frame:
		default: // the encoder stalled; drop the frame like a lossy mic
		}
	} else {
		// A muted mic still hands silence downstream so timers stay in step.
		select {
		case a.capture <- make([]int16, frameSamples):
		default:
		}
	}
	if playOn {
		select {
		case frame := <-a.playback:
			for i := 0; i < frameSamples && i < len(output)/2; i++ {
				if i < len(frame) {
					sample := uint16(frame[i])
					output[2*i] = byte(sample)
					output[2*i+1] = byte(sample >> 8)
				}
			}
		default:
			silence(output)
		}
	} else {
		silence(output)
	}
}

func silence(output []byte) {
	for i := range output {
		output[i] = 0
	}
}

// Capture drains one captured frame; ok=false means none ready (silence sent).
func (a *Audio) Capture() ([]int16, bool) {
	select {
	case frame := <-a.capture:
		return frame, true
	default:
		return nil, false
	}
}

// Play queues one frame for the speakers; a full ring drops it.
func (a *Audio) Play(frame []int16) {
	select {
	case a.playback <- frame:
	default:
	}
}

// SetCapture enables or disables the microphone path (mute).
func (a *Audio) SetCapture(on bool) {
	a.mu.Lock()
	a.captureOn = on
	a.mu.Unlock()
}

// SetPlayback enables or disables the speaker path (deafen).
func (a *Audio) SetPlayback(on bool) {
	a.mu.Lock()
	a.playOn = on
	a.mu.Unlock()
}

// Close stops the device and releases the context.
func (a *Audio) Close() {
	a.mu.Lock()
	if a.closed {
		a.mu.Unlock()
		return
	}
	a.closed = true
	a.mu.Unlock()
	if a.device != nil {
		_ = a.device.Stop()
		a.device.Uninit()
	}
	if a.ctx != nil {
		_ = a.ctx.Uninit()
	}
}

// mix sums one frame into an accumulator with a linear gain.
func mix(frame []int16, gain float32, acc []float32) {
	for i := 0; i < len(acc) && i < len(frame); i++ {
		acc[i] += float32(frame[i]) * gain
	}
}

// clamp turns mixed float samples back into int16 PCM.
func clamp(acc []float32) []int16 {
	out := make([]int16, len(acc))
	for i, v := range acc {
		if v > 32767 {
			v = 32767
		}
		if v < -32768 {
			v = -32768
		}
		out[i] = int16(v)
	}
	return out
}
