// Package privacy carries the age-encryption feature set of the privacy branch:
// a per-account device identity, an encryption contact list, a per-chat
// auto-encrypt switch, and armored encrypt/decrypt helpers for chat messages.
// The keyring file never leaves the device and is written with 0600.
package privacy

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"filippo.io/age"
	"filippo.io/age/armor"
)

// Contact pairs a display name with an age recipient key (age1...).
type Contact struct {
	Name      string `json:"name"`
	Recipient string `json:"recipient"`
}

// Keyring is the whole on-disk privacy state.
type Keyring struct {
	Identity    string            `json:"identity,omitempty"`
	Contacts    []Contact         `json:"contacts,omitempty"`
	AutoEncrypt map[string]bool   `json:"auto_encrypt,omitempty"`
	Device      DeviceDescription `json:"device,omitempty"`
}

// DeviceDescription is what the account reports about "this machine". Accounts on
// one machine are not linked by identical platform/locale/timezone values.
type DeviceDescription struct {
	Platform string `json:"platform,omitempty"`
	Locale   string `json:"locale,omitempty"`
	Timezone string `json:"timezone,omitempty"`
}

// armoredBlock matches one age file inside a chat message.
var armoredBlock = regexp.MustCompile(
	`-----BEGIN AGE ENCRYPTED FILE-----[A-Za-z0-9+/=\s]+-----END AGE ENCRYPTED FILE-----`)

// Path returns the keyring location, honouring XDG_CONFIG_HOME.
func Path() (string, error) {
	config := os.Getenv("XDG_CONFIG_HOME")
	if config == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			return "", err
		}
		config = filepath.Join(home, ".config")
	}
	return filepath.Join(config, "privaein", "keyring.json"), nil
}

// Load reads the keyring; a missing file yields an empty ring.
func Load() (*Keyring, error) {
	path, err := Path()
	if err != nil {
		return nil, err
	}
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return &Keyring{AutoEncrypt: map[string]bool{}}, nil
	}
	if err != nil {
		return nil, err
	}
	ring := &Keyring{}
	if err := json.Unmarshal(data, ring); err != nil {
		return nil, fmt.Errorf("keyring: %w", err)
	}
	if ring.AutoEncrypt == nil {
		ring.AutoEncrypt = map[string]bool{}
	}
	return ring, nil
}

// Save writes the keyring with private-file permissions, creating parents.
func (k *Keyring) Save() error {
	path, err := Path()
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	data, err := json.Marshal(k)
	if err != nil {
		return err
	}
	return os.WriteFile(path, data, 0o600)
}

// EnsureIdentity generates the device identity when missing and returns the
// public key (age1...).
func (k *Keyring) EnsureIdentity() (string, error) {
	if k.Identity != "" {
		if _, err := parseIdentity(k.Identity); err != nil {
			return "", fmt.Errorf("keyring: saved identity is damaged, generate a new one: %w", err)
		}
		recipient, err := k.Recipient()
		if err != nil {
			return "", err
		}
		return recipient.String(), nil
	}
	identity, err := age.GenerateX25519Identity()
	if err != nil {
		return "", err
	}
	k.Identity = identity.String()
	return identity.Recipient().String(), nil
}

// Regenerate replaces the identity; old messages stay unreadable to the new key.
func (k *Keyring) Regenerate() (string, error) {
	identity, err := age.GenerateX25519Identity()
	if err != nil {
		return "", err
	}
	k.Identity = identity.String()
	return identity.Recipient().String(), nil
}

// Recipient parses the saved identity into its age.Recipient form.
func (k *Keyring) Recipient() (*age.X25519Recipient, error) {
	identity, err := parseIdentity(k.Identity)
	if err != nil {
		return nil, err
	}
	return identity.Recipient(), nil
}

func parseIdentity(s string) (*age.X25519Identity, error) {
	return age.ParseX25519Identity(strings.TrimSpace(s))
}

// AddContact appends a contact after validating its key.
func (k *Keyring) AddContact(name, recipient string) error {
	if strings.TrimSpace(name) == "" {
		return errors.New("contact: name is required")
	}
	if _, err := ParseRecipient(recipient); err != nil {
		return err
	}
	k.RemoveContact(name)
	k.Contacts = append(k.Contacts, Contact{Name: name, Recipient: strings.TrimSpace(recipient)})
	return nil
}

// RemoveContact drops a contact by name.
func (k *Keyring) RemoveContact(name string) bool {
	kept := k.Contacts[:0]
	removed := false
	for _, contact := range k.Contacts {
		if contact.Name == name {
			removed = true
			continue
		}
		kept = append(kept, contact)
	}
	k.Contacts = kept
	return removed
}

// ContactRecipients resolves contact names to age recipients. Unknown names fail
// loudly instead of silently sending plaintext.
func (k *Keyring) ContactRecipients(names []string) ([]age.Recipient, error) {
	if len(names) == 0 {
		return nil, errors.New("contact: pick at least one contact")
	}
	byName := map[string]string{}
	for _, contact := range k.Contacts {
		byName[contact.Name] = contact.Recipient
	}
	var out []age.Recipient
	for _, name := range names {
		key, ok := byName[name]
		if !ok {
			return nil, fmt.Errorf("contact: %q is not in the contact list", name)
		}
		recipient, err := ParseRecipient(key)
		if err != nil {
			return nil, fmt.Errorf("contact %q: %w", name, err)
		}
		out = append(out, recipient)
	}
	return out, nil
}

// SetAutoEncrypt flips the per-chat switch; enabled state persists in the ring.
func (k *Keyring) SetAutoEncrypt(channel string, on bool) {
	if on {
		k.AutoEncrypt[channel] = true
		return
	}
	delete(k.AutoEncrypt, channel)
}

// AutoEncrypts reports whether the chat encrypts every message.
func (k *Keyring) AutoEncrypts(channel string) bool {
	return k.AutoEncrypt[channel]
}

// Encrypt seals plaintext for the recipients plus the device itself, so the
// sender still reads the message; output is an armored block for chat.
func Encrypt(plaintext []byte, recipients []age.Recipient, self *age.X25519Recipient) (string, error) {
	if len(recipients) == 0 && self == nil {
		return "", errors.New("encrypt: no recipients")
	}
	all := recipients
	if self != nil {
		all = append(append([]age.Recipient{}, recipients...), self)
	}
	var armored bytes.Buffer
	armoredWriter := armor.NewWriter(&armored)
	ciphertext, err := age.Encrypt(armoredWriter, all...)
	if err != nil {
		return "", err
	}
	if _, err := ciphertext.Write(plaintext); err != nil {
		return "", err
	}
	if err := ciphertext.Close(); err != nil {
		return "", err
	}
	if err := armoredWriter.Close(); err != nil {
		return "", err
	}
	// The armor wrapper ends with a newline; chat blocks end at the END line so
	// decryption replaces exactly the block.
	return strings.TrimRight(armored.String(), "\r\n"), nil
}

// Decrypt opens every armored block the identity can open and returns the message
// with those blocks replaced by their plaintext. Unknown blocks stay untouched.
func Decrypt(content string, ring *Keyring) (string, bool) {
	if ring == nil || ring.Identity == "" {
		return content, false
	}
	identity, err := parseIdentity(ring.Identity)
	if err != nil {
		return content, false
	}
	decrypted := false
	out := armoredBlock.ReplaceAllStringFunc(content, func(block string) string {
		reader, err := age.Decrypt(armor.NewReader(strings.NewReader(block)), identity)
		if err != nil {
			return block
		}
		var plain bytes.Buffer
		if _, err := plain.ReadFrom(reader); err != nil {
			return block
		}
		decrypted = true
		return plain.String()
	})
	return out, decrypted
}

// ParseRecipient validates one age1... key string.
func ParseRecipient(key string) (age.Recipient, error) {
	recipient, err := age.ParseX25519Recipient(strings.TrimSpace(key))
	if err != nil {
		return nil, fmt.Errorf("not a valid age1… key")
	}
	return recipient, nil
}
