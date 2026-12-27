// Package dave binds Discord's libdave (C++) to Go through its stable C API,
// providing the E2EE session state machine for voice calls: MLS group
// negotiation, key ratchets per participant and per-frame media encryption.
//
// The vendored third_party/dave archives come from discord/libdave (MIT) built
// with its bundled OpenSSL 3; everything links statically into the binary.
package dave

/*
#cgo LDFLAGS: -L${SRCDIR}/../../third_party/dave/lib -ldave -lmlspp -lhpke -ltls_syntax -lbytes -lssl -lcrypto -lstdc++ -lm -lpthread -ldl
#cgo CFLAGS: -I${SRCDIR}/../../third_party/dave/include
#include <stdlib.h>
#include <dave/dave.h>
*/
import "C"

import (
	"fmt"
	"runtime"
	"unsafe"
)

// Version reports the max DAVE protocol version the linked library supports.
func Version() int {
	return int(C.daveMaxSupportedProtocolVersion())
}

func goBytes(ptr *C.uint8_t, length C.size_t) []byte {
	if ptr == nil || length == 0 {
		return nil
	}
	return C.GoBytes(unsafe.Pointer(ptr), C.int(length))
}

// Session wraps one DAVE MLS session.
type Session struct {
	ptr C.DAVESessionHandle
}

// NewSession creates the session; authSessionID manages persistent key
// lifetimes and may be empty.
func NewSession(authSessionID string) (*Session, error) {
	var auth *C.char
	if authSessionID != "" {
		auth = C.CString(authSessionID)
		defer C.free(unsafe.Pointer(auth))
	}
	ptr := C.daveSessionCreate(nil, auth, nil, nil)
	if ptr == nil {
		return nil, fmt.Errorf("dave: session create failed")
	}
	s := &Session{ptr: ptr}
	runtime.SetFinalizer(s, (*Session).destroy)
	return s, nil
}

func (s *Session) destroy() {
	if s.ptr != nil {
		C.daveSessionDestroy(s.ptr)
		s.ptr = nil
	}
}

// Destroy releases the session immediately.
func (s *Session) Destroy() {
	s.destroy()
}

// Init binds the session to version 1, the call (group id = channel id) and
// the local user.
func (s *Session) Init(version int, groupID uint64, selfUserID string) error {
	if s.ptr == nil {
		return errClosed()
	}
	self := C.CString(selfUserID)
	defer C.free(unsafe.Pointer(self))
	C.daveSessionInit(s.ptr, C.uint16_t(version), C.uint64_t(groupID), self)
	return nil
}

// Reset clears negotiated state back to a fresh session.
func (s *Session) Reset() error {
	if s.ptr == nil {
		return errClosed()
	}
	C.daveSessionReset(s.ptr)
	return nil
}

// SetExternalSender installs Discord's MLS external sender credential.
func (s *Session) SetExternalSender(data []byte) error {
	if s.ptr == nil {
		return errClosed()
	}
	var ptr *C.uint8_t
	if len(data) > 0 {
		ptr = (*C.uint8_t)(unsafe.Pointer(&data[0]))
	}
	C.daveSessionSetExternalSender(s.ptr, ptr, C.size_t(len(data)))
	return nil
}

// AddRecognizedUser marks a connected user so their credentials are accepted.
func (s *Session) AddRecognizedUser(userID string) error {
	if s.ptr == nil {
		return errClosed()
	}
	id := C.CString(userID)
	defer C.free(unsafe.Pointer(id))
	C.daveSessionAddRecognizedUser(s.ptr, id)
	return nil
}

// RemoveRecognizedUser clears a connected user.
func (s *Session) RemoveRecognizedUser(userID string) error {
	if s.ptr == nil {
		return errClosed()
	}
	id := C.CString(userID)
	defer C.free(unsafe.Pointer(id))
	C.daveSessionRemoveRecognizedUser(s.ptr, id)
	return nil
}

// ProcessProposals feeds one proposals payload and returns the bytes to send
// back (an empty result means nothing to send).
func (s *Session) ProcessProposals(data []byte) ([]byte, error) {
	if s.ptr == nil {
		return nil, errClosed()
	}
	var ptr *C.uint8_t
	if len(data) > 0 {
		ptr = (*C.uint8_t)(unsafe.Pointer(&data[0]))
	}
	var out *C.uint8_t
	var outLen C.size_t
	C.daveSessionProcessProposals(s.ptr, ptr, C.size_t(len(data)), &out, &outLen)
	defer C.daveFree(unsafe.Pointer(out))
	if out == nil || outLen == 0 {
		return nil, nil
	}
	result := goBytes(out, outLen)
	return result, nil
}

// CommitResult is the outcome of one inbound MLS commit.
type CommitResult struct {
	ptr C.DAVECommitResultHandle
}

// ProcessCommit applies an inbound commit.
func (s *Session) ProcessCommit(data []byte) (*CommitResult, error) {
	if s.ptr == nil {
		return nil, errClosed()
	}
	var ptr *C.uint8_t
	if len(data) > 0 {
		ptr = (*C.uint8_t)(unsafe.Pointer(&data[0]))
	}
	handle := C.daveSessionProcessCommit(s.ptr, ptr, C.size_t(len(data)))
	if handle == nil {
		return nil, fmt.Errorf("dave: commit processing failed")
	}
	return &CommitResult{ptr: handle}, nil
}

// Failed reports a commit that could not be applied.
func (r *CommitResult) Failed() bool {
	if r == nil || r.ptr == nil {
		return true
	}
	return bool(C.daveCommitResultIsFailed(r.ptr))
}

// Ignored reports a commit with nothing to apply.
func (r *CommitResult) Ignored() bool {
	if r == nil || r.ptr == nil {
		return true
	}
	return bool(C.daveCommitResultIsIgnored(r.ptr))
}

// RosterIDs lists the transport ids on the roster after the commit.
func (r *CommitResult) RosterIDs() []uint64 {
	if r == nil || r.ptr == nil {
		return nil
	}
	var ids *C.uint64_t
	var length C.size_t
	C.daveCommitResultGetRosterMemberIds(r.ptr, &ids, &length)
	defer C.daveFree(unsafe.Pointer(ids))
	if ids == nil || length == 0 {
		return nil
	}
	out := make([]uint64, int(length))
	raw := unsafe.Slice(ids, int(length))
	for i, v := range raw {
		out[i] = uint64(v)
	}
	return out
}

// Destroy releases the commit result.
func (r *CommitResult) Destroy() {
	if r != nil && r.ptr != nil {
		C.daveCommitResultDestroy(r.ptr)
		r.ptr = nil
	}
}

// WelcomeResult is the outcome of one inbound MLS welcome.
type WelcomeResult struct {
	ptr C.DAVEWelcomeResultHandle
}

// ProcessWelcome joins a group through an inbound welcome.
func (s *Session) ProcessWelcome(data []byte) (*WelcomeResult, error) {
	if s.ptr == nil {
		return nil, errClosed()
	}
	var ptr *C.uint8_t
	if len(data) > 0 {
		ptr = (*C.uint8_t)(unsafe.Pointer(&data[0]))
	}
	handle := C.daveSessionProcessWelcome(s.ptr, ptr, C.size_t(len(data)))
	if handle == nil {
		return nil, fmt.Errorf("dave: welcome processing failed")
	}
	return &WelcomeResult{ptr: handle}, nil
}

// RosterIDs lists the transport ids on the roster after the welcome.
func (r *WelcomeResult) RosterIDs() []uint64 {
	if r == nil || r.ptr == nil {
		return nil
	}
	var ids *C.uint64_t
	var length C.size_t
	C.daveWelcomeResultGetRosterMemberIds(r.ptr, &ids, &length)
	defer C.daveFree(unsafe.Pointer(ids))
	if ids == nil || length == 0 {
		return nil
	}
	out := make([]uint64, int(length))
	raw := unsafe.Slice(ids, int(length))
	for i, v := range raw {
		out[i] = uint64(v)
	}
	return out
}

// Destroy releases the welcome result.
func (r *WelcomeResult) Destroy() {
	if r != nil && r.ptr != nil {
		C.daveWelcomeResultDestroy(r.ptr)
		r.ptr = nil
	}
}

// KeyPackage returns this session's marshalled MLS key package.
func (s *Session) KeyPackage() ([]byte, error) {
	if s.ptr == nil {
		return nil, errClosed()
	}
	var out *C.uint8_t
	var outLen C.size_t
	C.daveSessionGetMarshalledKeyPackage(s.ptr, &out, &outLen)
	defer C.daveFree(unsafe.Pointer(out))
	if out == nil || outLen == 0 {
		return nil, fmt.Errorf("dave: empty key package")
	}
	return goBytes(out, outLen), nil
}

// KeyRatchet holds per-user epoch keys for the encryptor or decryptor.
type KeyRatchet struct {
	ptr C.DAVEKeyRatchetHandle
}

// KeyRatchetFor returns the ratchet for one user id.
func (s *Session) KeyRatchetFor(userID string) (*KeyRatchet, error) {
	if s.ptr == nil {
		return nil, errClosed()
	}
	id := C.CString(userID)
	defer C.free(unsafe.Pointer(id))
	handle := C.daveSessionGetKeyRatchet(s.ptr, id)
	if handle == nil {
		return nil, fmt.Errorf("dave: no key ratchet for %s", userID)
	}
	return &KeyRatchet{ptr: handle}, nil
}

// Destroy releases the ratchet.
func (r *KeyRatchet) Destroy() {
	if r != nil && r.ptr != nil {
		C.daveKeyRatchetDestroy(r.ptr)
		r.ptr = nil
	}
}

// LastEpochAuthenticator returns the authenticator for identity verification.
func (s *Session) LastEpochAuthenticator() ([]byte, error) {
	if s.ptr == nil {
		return nil, errClosed()
	}
	var out *C.uint8_t
	var outLen C.size_t
	C.daveSessionGetLastEpochAuthenticator(s.ptr, &out, &outLen)
	defer C.daveFree(unsafe.Pointer(out))
	return goBytes(out, outLen), nil
}

func errClosed() error { return fmt.Errorf("dave: session closed") }
