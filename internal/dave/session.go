package dave

import (
	"errors"
	"fmt"
	"strconv"
	"strings"
	"sync"
)

// Protocol limits mirrored from the Serein reference implementation.
const (
	protocolVersion = 1
	maxMembers      = 128
	maxResets       = 3
	maxEpochs       = 1024
	maxSignalBytes  = 1 << 15
)

// Wire opcodes for DAVE MLS frames on the voice Gateway binary transport.
const (
	OpKeyPackage = 26
	OpCommit     = 28
)

// Proposal operation bytes.
const (
	ProposalAppend = 0
	ProposalRevoke = 1
)

// Manager is the client-side DAVE state machine: it wraps one MLS session with
// the participant bookkeeping, transition sequencing and media cryptors that
// the voice Gateway protocol drives.
type Manager struct {
	mu sync.Mutex

	session   *Session
	encryptor *Encryptor
	decryptor *Decryptor

	own      uint64
	peer     uint64 // 0 = no DM peer
	channel  uint64
	selfName string

	participants []uint64
	announced    []uint64
	roster       map[uint64]struct{}

	waiting         bool
	ready           bool
	pending         *uint16
	pendingProtocol *uint16
	resets          int
	epochs          int
}

// NewManager builds the manager for one call: `peer` is 0 for guild calls with
// unknown participants, set for direct calls.
func NewManager(own, peer, channel uint64, selfName string) (*Manager, error) {
	m := &Manager{
		own:          own,
		peer:         peer,
		channel:      channel,
		selfName:     selfName,
		participants: []uint64{own},
		announced:    []uint64{own},
		roster:       map[uint64]struct{}{},
	}
	if err := m.reinitialize(); err != nil {
		return nil, err
	}
	return m, nil
}

// Destroy releases every native handle.
func (m *Manager) Destroy() {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.encryptor != nil {
		m.encryptor.Destroy()
		m.encryptor = nil
	}
	if m.decryptor != nil {
		m.decryptor.Destroy()
		m.decryptor = nil
	}
	if m.session != nil {
		m.session.Destroy()
		m.session = nil
	}
}

func (m *Manager) newSession() error {
	session, err := NewSession("")
	if err != nil {
		return err
	}
	m.session = session
	if err := session.Init(protocolVersion, m.channel, strconv.FormatUint(m.own, 10)); err != nil {
		return err
	}
	m.encryptor = NewEncryptor()
	m.decryptor = NewDecryptor()
	// Before the first epoch the transport carries plaintext; DAVE transitions
	// move both cryptors onto ratcheted keys.
	_ = m.encryptor.SetPassthroughMode(true)
	_ = m.decryptor.TransitionToPassthroughMode(true)
	return nil
}

// contains reports whether a user participates in this call.
func (m *Manager) contains(user uint64) bool {
	for _, id := range m.participants {
		if id == user {
			return true
		}
	}
	return false
}

// alone reports that only this device remains announced.
func (m *Manager) alone() bool { return len(m.announced) == 1 }

// isGroupMember reports whether the MLS roster still carries the user.
func (m *Manager) isGroupMember(user uint64) bool {
	_, ok := m.roster[user]
	return ok
}

// Connect records users the voice server announced as connected.
func (m *Manager) Connect(users []uint64) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if len(users) > maxMembers {
		return false, errors.New("dave: call is full")
	}
	changed := false
	for _, user := range users {
		if user == 0 {
			return false, errors.New("dave: zero user id in participants")
		}
		if !m.contains(user) {
			if len(m.participants) >= maxMembers {
				return false, errors.New("dave: call is full")
			}
			m.participants = append(m.participants, user)
			changed = true
		}
		found := false
		for _, id := range m.announced {
			if id == user {
				found = true
				break
			}
		}
		if !found {
			m.announced = append(m.announced, user)
			changed = true
		}
	}
	if changed {
		m.ready = false
		m.waiting = false
	}
	return changed, nil
}

// DisconnectUser handles a departing participant; the call keeps going.
func (m *Manager) DisconnectUser(user uint64) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if user == m.own {
		return false, errors.New("dave: disconnected by Discord")
	}
	before := len(m.participants) + len(m.announced)
	// The MLS group keeps them until Discord's removal commit arrives.
	if !m.isGroupMember(user) {
		kept := m.participants[:0]
		for _, id := range m.participants {
			if id != user {
				kept = append(kept, id)
			}
		}
		m.participants = kept
	}
	kept := m.announced[:0]
	for _, id := range m.announced {
		if id != user {
			kept = append(kept, id)
		}
	}
	m.announced = kept
	changed := before != len(m.participants)+len(m.announced)
	if changed {
		m.ready = false
		m.waiting = false
	}
	return changed, nil
}

// Ready reports whether media may flow through the E2EE cryptors.
func (m *Manager) Ready() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.ready
}

// Alone reports that only this device remains announced.
func (m *Manager) Alone() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.alone()
}

// ClearProtocol drops a staged protocol transition (op 21 id 0 without a group).
func (m *Manager) ClearProtocol() {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.pendingProtocol = nil
}

// SetExternalSender installs Discord's MLS external sender credential.
func (m *Manager) SetExternalSender(data []byte) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.session.SetExternalSender(data)
}

func (m *Manager) transitionBudget() error {
	m.epochs++
	if m.epochs > maxEpochs {
		return errors.New("dave: transition budget exhausted; rejoin the call")
	}
	return nil
}

func (m *Manager) prune() {
	kept := m.participants[:0]
	for _, id := range m.participants {
		if id == m.own || id == m.peer || contains(m.announced, id) || containsID(m.roster, id) {
			kept = append(kept, id)
		}
	}
	m.participants = kept
}

func contains(list []uint64, id uint64) bool {
	for _, v := range list {
		if v == id {
			return true
		}
	}
	return false
}

func containsID(set map[uint64]struct{}, id uint64) bool {
	_, ok := set[id]
	return ok
}

// reinitialize starts a clean MLS group for this call.
func (m *Manager) reinitialize() error {
	if err := m.transitionBudget(); err != nil {
		return err
	}
	m.ready = false
	m.waiting = false
	m.pending = nil
	m.pendingProtocol = nil
	m.roster = map[uint64]struct{}{}
	if m.encryptor != nil {
		m.encryptor.Destroy()
		m.encryptor = nil
	}
	if m.decryptor != nil {
		m.decryptor.Destroy()
		m.decryptor = nil
	}
	if m.session != nil {
		m.session.Destroy()
		m.session = nil
	}
	if err := m.newSession(); err != nil {
		return err
	}
	m.prune()
	return nil
}

// Reset recovers the group after a failed negotiation.
func (m *Manager) Reset() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.resets++
	if m.resets > maxResets {
		return errors.New("dave: recovery limit reached; rejoin the call")
	}
	return m.reinitialize()
}

// KeyPackage builds the outbound key package frame: opcode 26 + MLS package.
func (m *Manager) KeyPackage() ([]byte, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.session == nil {
		return nil, errors.New("dave: session closed")
	}
	pkg, err := m.session.KeyPackage()
	if err != nil {
		return nil, err
	}
	frame := make([]byte, 0, len(pkg)+1)
	frame = append(frame, OpKeyPackage)
	frame = append(frame, pkg...)
	return frame, nil
}

// Proposals processes one inbound proposals payload (opcode 27 data) and
// returns the optional commit/welcome response frame (opcode 28 prefixed).
func (m *Manager) Proposals(payload []byte) ([]byte, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if len(payload) > maxSignalBytes {
		return nil, errors.New("dave: proposals exceed the signaling budget")
	}
	if len(payload) < 1 {
		return nil, errors.New("dave: truncated proposals")
	}
	switch payload[0] {
	case ProposalAppend, ProposalRevoke:
	default:
		return nil, errors.New("dave: unsupported proposal operation")
	}
	// A session without any group state answers with nothing; libdave enforces
	// that internally and the founding proposals are queued by the state it
	// creates once the external sender arrives.
	response, err := m.session.ProcessProposals(payload)
	if err != nil {
		return nil, err
	}
	if len(response) == 0 {
		return nil, nil
	}
	if len(response) > maxSignalBytes {
		return nil, errors.New("dave: response exceeds call budget")
	}
	frame := make([]byte, 0, len(response)+1)
	frame = append(frame, OpCommit)
	frame = append(frame, response...)
	return frame, nil
}

// GroupChanged applies an inbound commit (opcode 29) or welcome (opcode 30):
// payload = transition id (2 bytes BE) + MLS message. It returns the prepared
// transition id when a transition must be acknowledged with op 23.
func (m *Manager) GroupChanged(opcode byte, payload []byte) (uint16, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if len(payload) < 3 || len(payload) > maxSignalBytes {
		return 0, false, errors.New("dave: truncated group transition")
	}
	wasReady, wasWaiting := m.ready, m.waiting
	m.ready = false
	m.waiting = false
	transition := uint16(payload[0])<<8 | uint16(payload[1])

	switch opcode {
	case 29:
		result, err := m.session.ProcessCommit(payload[2:])
		if err != nil {
			return 0, false, fmt.Errorf("dave: commit validation failed: %w", err)
		}
		defer result.Destroy()
		if result.Failed() {
			return 0, false, errors.New("dave: commit failed")
		}
		if result.Ignored() {
			// No group or nothing queued: no transition to prepare or ack.
			m.ready = wasReady
			m.waiting = wasWaiting
			return transition, true, nil
		}
		for _, id := range result.RosterIDs() {
			m.roster[id] = struct{}{}
		}
	case 30:
		result, err := m.session.ProcessWelcome(payload[2:])
		if err != nil {
			return 0, false, fmt.Errorf("dave: welcome validation failed: %w", err)
		}
		defer result.Destroy()
		for _, id := range result.RosterIDs() {
			m.roster[id] = struct{}{}
		}
	default:
		return 0, false, errors.New("dave: unsupported group opcode")
	}

	if err := m.transitionBudget(); err != nil {
		return 0, false, err
	}
	m.prune()
	if err := m.stageEpochKeys(); err != nil {
		return 0, false, err
	}
	id := transition
	m.pending = &id
	if transition == 0 {
		// Transition zero executes immediately after staging.
		if err := m.executeLocked(0); err != nil {
			return 0, false, err
		}
	} else {
		m.ready = wasReady
	}
	return id, false, nil
}

// stageEpochKeys prepares downstream decryptors for the new epoch's roster.
func (m *Manager) stageEpochKeys() error {
	users := make(map[uint64]struct{}, len(m.roster))
	for id := range m.roster {
		users[id] = struct{}{}
	}
	users[m.own] = struct{}{}
	for id := range users {
		ratchet, err := m.session.KeyRatchetFor(strconv.FormatUint(id, 10))
		if err != nil {
			return err
		}
		defer ratchet.Destroy()
		if err := m.decryptor.TransitionToKeyRatchet(ratchet); err != nil {
			return err
		}
	}
	return nil
}

// PrepareProtocol stages a protocol-version transition (op 21).
func (m *Manager) PrepareProtocol(id uint16) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if protocolVersion != 1 {
		return errors.New("dave: unsupported protocol version")
	}
	m.pendingProtocol = &id
	return nil
}

// Execute applies a staged transition (op 22 / transition 0).
func (m *Manager) Execute(id uint16) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.executeLocked(id)
}

func (m *Manager) executeLocked(id uint16) error {
	isProtocol := m.pendingProtocol != nil && *m.pendingProtocol == id
	isMLS := m.pending != nil && *m.pending == id
	if !isProtocol && !isMLS {
		return errors.New("dave: unexpected encryption transition")
	}
	if isProtocol {
		m.pendingProtocol = nil
	}
	if id != 0 && isMLS {
		// The encryptor switches only at execute; transition 0 was applied at
		// prepare and a protocol-only execute must not install MLS keys.
		if err := m.switchEncryptor(); err != nil {
			return err
		}
	}
	if id != 0 && isMLS {
		m.pending = nil
	}
	if !m.hasGroup() {
		if isProtocol {
			return nil
		}
		return errors.New("dave: unexpected encryption transition")
	}
	if !isMLS && m.pending != nil {
		return nil
	}
	if err := m.validateGroup(); err != nil {
		return err
	}
	m.pending = nil
	m.ready = true
	return nil
}

// switchEncryptor points the upstream cryptor at this user's fresh ratchet.
func (m *Manager) switchEncryptor() error {
	ratchet, err := m.session.KeyRatchetFor(strconv.FormatUint(m.own, 10))
	if err != nil {
		return err
	}
	defer ratchet.Destroy()
	if err := m.encryptor.SetKeyRatchet(ratchet); err != nil {
		return err
	}
	// Once real keys are installed the passthrough window is over.
	return m.encryptor.SetPassthroughMode(false)
}

// hasGroup reports whether an MLS group state exists: only a commit or welcome
// gives the session a roster, which is what media keys need.
func (m *Manager) hasGroup() bool {
	return len(m.roster) > 0
}

// EnterSoleMemberWaiting parks the call until a peer joins the group.
func (m *Manager) EnterSoleMemberWaiting() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.alone() {
		return errors.New("dave: cannot wait with peers announced")
	}
	if len(m.roster) != 0 {
		// A group already moved past its birth: rebuild it cleanly.
		if err := m.reinitialize(); err != nil {
			return err
		}
	}
	m.pending = nil
	m.pendingProtocol = nil
	m.ready = false
	m.waiting = true
	return nil
}

// Waiting reports the parked state.
func (m *Manager) Waiting() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.waiting
}

// Encrypt seals one outbound audio frame when the epoch is secured.
func (m *Manager) Encrypt(ssrc uint32, frame []byte) ([]byte, error) {
	m.mu.Lock()
	ready := m.ready
	encryptor := m.encryptor
	m.mu.Unlock()
	if !ready || encryptor == nil {
		return nil, errors.New("dave: media keys are not ready")
	}
	return encryptor.Encrypt(MediaAudio, ssrc, frame)
}

// Decrypt opens one inbound audio frame from `user`.
func (m *Manager) Decrypt(user uint64, encrypted []byte) ([]byte, error) {
	m.mu.Lock()
	ready := m.ready
	decryptor := m.decryptor
	m.mu.Unlock()
	if !ready || decryptor == nil {
		return nil, errors.New("dave: media keys are not ready")
	}
	return decryptor.Decrypt(MediaAudio, encrypted)
}

// ValidateGroup mirrors the reference participant checks before media flows.
func (m *Manager) validateGroup() error {
	if len(m.roster) == 0 {
		return errors.New("dave: group is missing")
	}
	if len(m.roster) > maxMembers || !containsID(m.roster, m.own) {
		return errors.New("dave: group does not match the call participants")
	}
	for id := range m.roster {
		if !m.contains(id) {
			return errors.New("dave: roster carries an unannounced participant")
		}
	}
	if m.peer != 0 && len(m.roster) > 2 {
		return errors.New("dave: direct call group exceeds two members")
	}
	return nil
}

var _ = strings.TrimSpace
