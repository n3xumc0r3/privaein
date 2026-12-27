// Package voice carries Discord's voice transport: signaling through the main
// Gateway, the voice Gateway, and UDP media — directly or wrapped through a
// SOCKS5 UDP ASSOCIATE, so discovery and datagrams work where only the proxy
// reaches the media servers. End-to-end DAVE encryption is a later milestone;
// Stage channels negotiate transport-only mode today.
package voice

import (
	"crypto/cipher"
	"encoding/binary"
	"errors"
	"fmt"
	"sync"

	"golang.org/x/crypto/chacha20poly1305"
)

// Mode is the transport encryption this client negotiates.
const Mode = "aead_xchacha20_poly1305_rtpsize"

// Discovery framing constants (74-byte probe/reply, RTP payload type 120).
const (
	discoveryLength   = 70
	discoveryPacketSz = 74
	rtpAudioPayload   = 120
)

// maxPacket bounds one media datagram; sends above it are caller bugs.
const maxPacket = 1500

// Crypto seals and opens media with aead_xchacha20poly1305_rtpsize: the
// four-byte big-endian nonce counter trails the packet, the RTP header stays
// clear as associated data.
type Crypto struct {
	aead    cipher.AEAD
	mu      sync.Mutex
	counter uint32
}

// NewCrypto derives the cipher from the 32-byte session description key.
func NewCrypto(key []byte) (*Crypto, error) {
	if len(key) != 32 {
		return nil, errors.New("voice: transport key must be 32 bytes")
	}
	aead, err := chacha20poly1305.NewX(key)
	if err != nil {
		return nil, err
	}
	return &Crypto{aead: aead}, nil
}

// Seal encrypts one payload under its clear header. The nonce counter is
// authenticated implicitly through the AEAD tag; exhausting it ends the call.
func (c *Crypto) Seal(header, payload []byte) ([]byte, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.counter == ^uint32(0) {
		return nil, errors.New("voice: transport nonce exhausted; rejoin the call")
	}
	c.counter++
	var nonce [chacha20poly1305.NonceSizeX]byte
	binary.BigEndian.PutUint32(nonce[:4], c.counter)
	sealed := c.aead.Seal(nil, nonce[:], payload, header)
	packet := make([]byte, 0, len(header)+len(sealed)+4)
	packet = append(packet, header...)
	packet = append(packet, sealed...)
	var trailing [4]byte
	binary.BigEndian.PutUint32(trailing[:], c.counter)
	packet = append(packet, trailing[:]...)
	return packet, nil
}

// rtpPayloadTypes are the payload types Discord negotiates for this client:
// 120 Opus audio, 101 H264 video, 102 its RTX, and 96/103..106 extensions.
func knownPayloadType(pt byte) bool {
	switch pt {
	case 96, 101, 102, 103, 104, 105, 106, 120:
		return true
	}
	return false
}

// OpenRTP authenticates and decrypts one RTP datagram, returning its header
// length and payload. Returns ErrNotMedia for non-RTP or damaged packets so the
// caller can drop them like ordinary loss.
func (c *Crypto) OpenRTP(packet []byte) (int, []byte, error) {
	if len(packet) < 32 || len(packet) > maxPacket || packet[0]>>6 != 2 || !knownPayloadType(packet[1]&0x7f) {
		return 0, nil, ErrNotMedia
	}
	headerLen := 12 + int(packet[0]&0x0f)*4
	if packet[0]&0x10 != 0 {
		headerLen += 4
	}
	if headerLen+20 > len(packet) {
		return 0, nil, ErrNotMedia
	}
	var nonce [chacha20poly1305.NonceSizeX]byte
	copy(nonce[:4], packet[len(packet)-4:])
	payload, err := c.aead.Open(nil, nonce[:], packet[headerLen:len(packet)-4], packet[:headerLen])
	if err != nil {
		return 0, nil, fmt.Errorf("voice: %w", ErrNotMedia)
	}
	return headerLen, payload, nil
}

// OpenRTCP authenticates one control datagram; the first eight bytes stay clear.
func (c *Crypto) OpenRTCP(packet []byte) ([]byte, error) {
	if len(packet) < 28 || packet[0]>>6 != 2 || packet[1] < 192 || packet[1] > 223 {
		return nil, ErrNotMedia
	}
	var nonce [chacha20poly1305.NonceSizeX]byte
	copy(nonce[:4], packet[len(packet)-4:])
	body, err := c.aead.Open(nil, nonce[:], packet[8:len(packet)-4], packet[:8])
	if err != nil {
		return nil, fmt.Errorf("voice: %w", ErrNotMedia)
	}
	compound := make([]byte, 0, 8+len(body))
	compound = append(compound, packet[:8]...)
	compound = append(compound, body...)
	return compound, nil
}

// ErrNotMedia marks a datagram that is not ours or failed authentication.
var ErrNotMedia = errors.New("voice: not a valid media datagram")
