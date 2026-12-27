package voice

import (
	"encoding/binary"
	"testing"

	"github.com/hraban/opus"
)

func TestRTPHeaderIncrementsAndKeepsSSRC(t *testing.T) {
	call := &Call{ssrc: 0x0BADF00D}
	first := call.rtpHeader()
	if binary.BigEndian.Uint16(first[2:]) != 1 || binary.BigEndian.Uint32(first[4:]) != frameSamples {
		t.Fatalf("first header seq/timestamp wrong: %v", first)
	}
	if binary.BigEndian.Uint32(first[8:]) != 0x0BADF00D {
		t.Fatal("ssrc missing from header")
	}
	second := call.rtpHeader()
	if binary.BigEndian.Uint16(second[2:]) != 2 || binary.BigEndian.Uint32(second[4:]) != 2*frameSamples {
		t.Fatalf("second header did not advance: %v", second)
	}
}

func TestVoicePathEncodesSealsOpensAndDecodes(t *testing.T) {
	// The whole audio path minus the device: PCM -> Opus -> aead_xchacha20 -> Opus.
	encoder, err := opus.NewEncoder(SampleRate, Channels, opus.AppVoIP)
	if err != nil {
		t.Fatal(err)
	}
	decoder, err := opus.NewDecoder(SampleRate, Channels)
	if err != nil {
		t.Fatal(err)
	}
	crypto, err := NewCrypto(testKey(t))
	if err != nil {
		t.Fatal(err)
	}
	pcm := make([]int16, frameSamples)
	for i := range pcm {
		pcm[i] = int16(3000 * ((i / 24) % 2)) // a 1 kHz-ish square wave
	}
	encoded := make([]byte, maxOpusFrame)
	length, err := encoder.Encode(pcm, encoded)
	if err != nil || length <= 0 {
		t.Fatalf("encode: %v len %d", err, length)
	}
	header := []byte{0x80, 120, 0, 1, 0, 0, 15, 0, 0, 0x0B, 0xAD, 0xF0}
	packet, err := crypto.Seal(header, encoded[:length])
	if err != nil {
		t.Fatal(err)
	}
	gotHeaderLen, payload, err := crypto.OpenRTP(packet)
	if err != nil {
		t.Fatal(err)
	}
	if gotHeaderLen != len(header) || binary.BigEndian.Uint32(packet[8:]) != 0x000BADF0 {
		t.Fatalf("header parse: len %d ssrc %x", gotHeaderLen, binary.BigEndian.Uint32(packet[8:]))
	}
	decoded := make([]int16, frameSamples*2)
	samples, err := decoder.Decode(payload, decoded)
	if err != nil || samples != frameSamples {
		t.Fatalf("decode: %v samples %d", err, samples)
	}
	// Decoded audio stays audible instead of collapsing to silence.
	peak := int16(0)
	for _, v := range decoded[:samples] {
		if v > peak {
			peak = v
		}
		if -v > peak {
			peak = -v
		}
	}
	if peak < 500 {
		t.Fatalf("decoded audio lost: peak %d", peak)
	}
}

func TestMixingClampsAndAppliesGain(t *testing.T) {
	frame := []int16{1000, -2000, 30000}
	acc := make([]float32, 3)
	mix(frame, 2.0, acc)
	got := clamp(acc)
	want := []int16{2000, -4000, 32767}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("mix[%d]: got %d want %d", i, got[i], want[i])
		}
	}
}

func TestSpeakingEventsDriveParticipantMap(t *testing.T) {
	call := &Call{
		ssrcUser: map[uint32]string{},
		userSSRC: map[string]uint32{},
		volumes:  map[string]float32{},
	}
	call.applySpeaking(VoiceEvent{Kind: "speaking", UserID: "42", SSRC: 7, Speaking: true})
	if call.userSSRC["42"] != 7 || call.ssrcUser[7] != "42" {
		t.Fatal("speaking did not register the participant")
	}
	call.applySpeaking(VoiceEvent{Kind: "disconnect", UserID: "42"})
	if _, ok := call.userSSRC["42"]; ok {
		t.Fatal("disconnect left the participant behind")
	}
	if call.ssrcUser[7] != "" {
		t.Fatal("disconnect left the ssrc behind")
	}
}
