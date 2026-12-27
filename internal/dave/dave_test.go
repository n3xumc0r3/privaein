package dave

import (
	"bytes"
	"testing"
)

func TestVersionAndSessionLifecycle(t *testing.T) {
	if Version() < 1 {
		t.Fatalf("libdave reports protocol version %d", Version())
	}
	session, err := NewSession("")
	if err != nil {
		t.Fatal(err)
	}
	defer session.Destroy()
	if err := session.Init(1, 42, "1234567890"); err != nil {
		t.Fatal(err)
	}
	pkg, err := session.KeyPackage()
	if err != nil {
		t.Fatal(err)
	}
	if len(pkg) < 64 {
		t.Fatalf("marshalled key package suspiciously short: %d bytes", len(pkg))
	}
	if err := session.Init(1, 42, "1234567890"); err != nil {
		t.Fatal(err)
	}
}

func TestPassthroughEncryptorReturnsTheFrame(t *testing.T) {
	encryptor := NewEncryptor()
	defer encryptor.Destroy()
	if err := encryptor.SetPassthroughMode(true); err != nil {
		t.Fatal(err)
	}
	frame := bytes.Repeat([]byte{0xAB}, 300)
	sealed, err := encryptor.Encrypt(MediaAudio, 7, frame)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(sealed, frame) {
		t.Fatal("passthrough mode did not carry the frame verbatim")
	}
	decryptor := NewDecryptor()
	defer decryptor.Destroy()
	if err := decryptor.TransitionToPassthroughMode(true); err != nil {
		t.Fatal(err)
	}
	plain, err := decryptor.Decrypt(MediaAudio, sealed)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(plain, frame) {
		t.Fatalf("passthrough decrypt mismatch: %d vs %d bytes", len(plain), len(frame))
	}
}

func TestEncryptorFailsWithoutKeys(t *testing.T) {
	encryptor := NewEncryptor()
	defer encryptor.Destroy()
	if err := encryptor.SetPassthroughMode(false); err != nil {
		t.Fatal(err)
	}
	if _, err := encryptor.Encrypt(MediaAudio, 7, []byte("frame")); err == nil {
		t.Fatal("encryption without key ratchets must fail")
	}
}
