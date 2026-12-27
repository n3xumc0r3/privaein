package voice

import (
	"bytes"
	"encoding/binary"
	"errors"
	"testing"
)

func testKey(t *testing.T) []byte {
	t.Helper()
	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(i)
	}
	return key
}

func TestSealOpenRoundTripUsesTrailingNonceCounter(t *testing.T) {
	crypto, err := NewCrypto(testKey(t))
	if err != nil {
		t.Fatal(err)
	}
	header := []byte{0x80, 120, 0, 1, 0, 0, 0, 2, 0, 0, 0, 42}
	packet, err := crypto.Seal(header, []byte("opus frame"))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.HasPrefix(packet, header) {
		t.Fatal("header did not stay clear")
	}
	if binary.BigEndian.Uint32(packet[len(packet)-4:]) != 1 {
		t.Fatalf("first packet must carry counter 1, got %d", binary.BigEndian.Uint32(packet[len(packet)-4:]))
	}
	gotHeader, payload, err := crypto.OpenRTP(packet)
	if err != nil {
		t.Fatal(err)
	}
	if gotHeader != len(header) || !bytes.Equal(payload, []byte("opus frame")) {
		t.Fatalf("open: header %d payload %q", gotHeader, payload)
	}
	second, err := crypto.Seal(header, []byte("again"))
	if err != nil {
		t.Fatal(err)
	}
	if binary.BigEndian.Uint32(second[len(second)-4:]) != 2 {
		t.Fatal("counter did not advance")
	}
}

func TestOpenRejectsDamagedAndForeignPackets(t *testing.T) {
	crypto, err := NewCrypto(testKey(t))
	if err != nil {
		t.Fatal(err)
	}
	header := make([]byte, 12)
	packet, err := crypto.Seal(header, []byte("payload"))
	if err != nil {
		t.Fatal(err)
	}
	tampered := append([]byte{}, packet...)
	tampered[len(tampered)-6] ^= 0xFF
	if _, _, err := crypto.OpenRTP(tampered); !errors.Is(err, ErrNotMedia) {
		t.Fatalf("tampered packet accepted: %v", err)
	}
	if _, _, err := crypto.OpenRTP(packet[:20]); !errors.Is(err, ErrNotMedia) {
		t.Fatal("short packet accepted")
	}
	badType := append([]byte{}, packet...)
	badType[1] = 5
	if _, _, err := crypto.OpenRTP(badType); !errors.Is(err, ErrNotMedia) {
		t.Fatal("unknown payload type accepted")
	}
	// A different key cannot authenticate; only the trailing nonce differs.
	other, err := NewCrypto([]byte("another-32-byte-key-not-really!!"))
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := other.OpenRTP(packet); !errors.Is(err, ErrNotMedia) {
		t.Fatal("wrong key opened the packet")
	}
}

func TestDiscoveryProbeAndReply(t *testing.T) {
	const ssrc = 0xDEADBEEF
	probe := DiscoveryProbe(ssrc)
	if len(probe) != discoveryPacketSz {
		t.Fatalf("probe length %d", len(probe))
	}
	if probe[0] != 0 || probe[1] != 1 || probe[2] != 0 || probe[3] != discoveryLength {
		t.Fatalf("probe head %v", probe[:4])
	}
	if binary.BigEndian.Uint32(probe[4:8]) != ssrc {
		t.Fatal("ssrc not big-endian at 4..8")
	}
	reply := make([]byte, discoveryPacketSz)
	reply[0], reply[1], reply[2], reply[3] = 0, 2, 0, discoveryLength
	binary.BigEndian.PutUint32(reply[4:8], ssrc)
	ip := []byte("89.44.169.100")
	copy(reply[8:], ip)
	binary.BigEndian.PutUint16(reply[72:], 50000)
	observedIP, observedPort, err := ParseDiscovery(reply, ssrc)
	if err != nil {
		t.Fatal(err)
	}
	if observedIP != "89.44.169.100" || observedPort != 50000 {
		t.Fatalf("parsed %s:%d", observedIP, observedPort)
	}
	// A reply for another SSRC is rejected.
	if _, _, err := ParseDiscovery(reply, 1); err == nil {
		t.Fatal("foreign ssrc accepted")
	}
}
