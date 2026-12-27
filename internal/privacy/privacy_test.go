package privacy

import (
	"strings"
	"testing"
)

func newTestRing(t *testing.T) (*Keyring, *Keyring) {
	t.Helper()
	sender := &Keyring{AutoEncrypt: map[string]bool{}}
	peer := &Keyring{AutoEncrypt: map[string]bool{}}
	if _, err := sender.EnsureIdentity(); err != nil {
		t.Fatal(err)
	}
	peerKey, err := peer.EnsureIdentity()
	if err != nil {
		t.Fatal(err)
	}
	if err := sender.AddContact("alice", peerKey); err != nil {
		t.Fatal(err)
	}
	return sender, peer
}

func TestEncryptRoundTripThroughContactsAndSelf(t *testing.T) {
	sender, peer := newTestRing(t)
	recipients, err := sender.ContactRecipients([]string{"alice"})
	if err != nil {
		t.Fatal(err)
	}
	self, err := sender.Recipient()
	if err != nil {
		t.Fatal(err)
	}
	block, err := Encrypt([]byte("hi from privaein"), recipients, self)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(block, "-----BEGIN AGE ENCRYPTED FILE-----") {
		t.Fatalf("expected armored block, got %.40q", block)
	}
	if got, ok := Decrypt(block, peer); !ok || got != "hi from privaein" {
		t.Fatalf("peer decrypt: %q ok=%v", got, ok)
	}
	if got, ok := Decrypt(block, sender); !ok || got != "hi from privaein" {
		t.Fatalf("self decrypt: %q ok=%v", got, ok)
	}
	// An unrelated identity cannot open it; the block stays untouched.
	other := &Keyring{AutoEncrypt: map[string]bool{}}
	if _, err := other.EnsureIdentity(); err != nil {
		t.Fatal(err)
	}
	if got, ok := Decrypt(block, other); ok || got != block {
		t.Fatalf("unrelated identity opened the block")
	}
}

func TestDecryptInsideLargerMessage(t *testing.T) {
	sender, peer := newTestRing(t)
	recipients, _ := sender.ContactRecipients([]string{"alice"})
	self, _ := sender.Recipient()
	block, err := Encrypt([]byte("secret part"), recipients, self)
	if err != nil {
		t.Fatal(err)
	}
	message := "before\n" + block + "\nafter"
	got, ok := Decrypt(message, peer)
	if !ok || !strings.Contains(got, "secret part") || !strings.Contains(got, "before") {
		t.Fatalf("inline decrypt failed: %q ok=%v", got, ok)
	}
}

func TestContactsAreValidatedAndReplacedByName(t *testing.T) {
	ring := &Keyring{AutoEncrypt: map[string]bool{}}
	if err := ring.AddContact("bob", "not-a-key"); err == nil {
		t.Fatal("invalid key accepted")
	}
	if _, err := ring.EnsureIdentity(); err != nil {
		t.Fatal(err)
	}
	self, _ := ring.Recipient()
	if err := ring.AddContact("bob", self.String()); err != nil {
		t.Fatal(err)
	}
	if err := ring.AddContact("bob", self.String()); err != nil {
		t.Fatal(err)
	}
	if len(ring.Contacts) != 1 {
		t.Fatalf("duplicate name kept twice: %v", ring.Contacts)
	}
	if _, err := ring.ContactRecipients([]string{"carol"}); err == nil {
		t.Fatal("unknown contact resolved")
	}
	if !ring.RemoveContact("bob") || len(ring.Contacts) != 0 {
		t.Fatal("remove failed")
	}
}

func TestAutoEncryptSwitchRoundTrip(t *testing.T) {
	ring := &Keyring{AutoEncrypt: map[string]bool{}}
	ring.SetAutoEncrypt("123", true)
	if !ring.AutoEncrypts("123") {
		t.Fatal("chat did not enable")
	}
	ring.SetAutoEncrypt("123", false)
	if ring.AutoEncrypts("123") {
		t.Fatal("chat stayed enabled")
	}
}
