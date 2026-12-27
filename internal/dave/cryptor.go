package dave

/*
#cgo LDFLAGS: -L${SRCDIR}/../../third_party/dave/lib -ldave -lmlspp -lhpke -ltls_syntax -lbytes -lssl -lcrypto -lstdc++ -lm -lpthread -ldl
#cgo CFLAGS: -I${SRCDIR}/../../third_party/dave/include
#include <dave/dave.h>
*/
import "C"

import (
	"fmt"
	"unsafe"
)

// Encryptor seals media frames with the current upstream epoch keys.
type Encryptor struct {
	ptr C.DAVEEncryptorHandle
}

// NewEncryptor creates the upstream frame encryptor.
func NewEncryptor() *Encryptor {
	return &Encryptor{ptr: C.daveEncryptorCreate()}
}

// Destroy releases the encryptor.
func (e *Encryptor) Destroy() {
	if e != nil && e.ptr != nil {
		C.daveEncryptorDestroy(e.ptr)
		e.ptr = nil
	}
}

// SetKeyRatchet switches the upstream keys (at transition execute).
func (e *Encryptor) SetKeyRatchet(r *KeyRatchet) error {
	if e == nil || e.ptr == nil {
		return errClosed()
	}
	if r == nil || r.ptr == nil {
		return fmt.Errorf("dave: nil key ratchet")
	}
	C.daveEncryptorSetKeyRatchet(e.ptr, r.ptr)
	return nil
}

// SetPassthroughMode toggles unencrypted frames (transition to/from v0).
func (e *Encryptor) SetPassthroughMode(on bool) error {
	if e == nil || e.ptr == nil {
		return errClosed()
	}
	C.daveEncryptorSetPassthroughMode(e.ptr, C.bool(on))
	return nil
}

// MaxCiphertext returns the buffer size needed to encrypt a frame.
func (e *Encryptor) MaxCiphertext(mediaType MediaType, frameSize int) int {
	if e == nil || e.ptr == nil {
		return frameSize + 128
	}
	return int(C.daveEncryptorGetMaxCiphertextByteSize(e.ptr, C.DAVEMediaType(mediaType), C.size_t(frameSize)))
}

// Encrypt seals one frame for `ssrc`.
func (e *Encryptor) Encrypt(mediaType MediaType, ssrc uint32, frame []byte) ([]byte, error) {
	if e == nil || e.ptr == nil {
		return nil, errClosed()
	}
	var input *C.uint8_t
	if len(frame) > 0 {
		input = (*C.uint8_t)(unsafe.Pointer(&frame[0]))
	}
	capacity := e.MaxCiphertext(mediaType, len(frame))
	out := make([]byte, capacity)
	var written C.size_t
	code := C.daveEncryptorEncrypt(
		e.ptr,
		C.DAVEMediaType(mediaType),
		C.uint32_t(ssrc),
		input,
		C.size_t(len(frame)),
		(*C.uint8_t)(unsafe.Pointer(&out[0])),
		C.size_t(capacity),
		&written,
	)
	if code != C.DAVE_ENCRYPTOR_RESULT_CODE_SUCCESS {
		return nil, fmt.Errorf("dave: encryptor result %d", int(code))
	}
	return out[:int(written)], nil
}

// Decryptor opens inbound frames with the current downstream epoch keys.
type Decryptor struct {
	ptr C.DAVEDecryptorHandle
}

// NewDecryptor creates the downstream frame decryptor.
func NewDecryptor() *Decryptor {
	return &Decryptor{ptr: C.daveDecryptorCreate()}
}

// Destroy releases the decryptor.
func (d *Decryptor) Destroy() {
	if d != nil && d.ptr != nil {
		C.daveDecryptorDestroy(d.ptr)
		d.ptr = nil
	}
}

// TransitionToKeyRatchet stages a new epoch's keys; old frames still open.
func (d *Decryptor) TransitionToKeyRatchet(r *KeyRatchet) error {
	if d == nil || d.ptr == nil {
		return errClosed()
	}
	if r == nil || r.ptr == nil {
		return fmt.Errorf("dave: nil key ratchet")
	}
	C.daveDecryptorTransitionToKeyRatchet(d.ptr, r.ptr)
	return nil
}

// TransitionToPassthroughMode toggles unencrypted inbound frames.
func (d *Decryptor) TransitionToPassthroughMode(on bool) error {
	if d == nil || d.ptr == nil {
		return errClosed()
	}
	C.daveDecryptorTransitionToPassthroughMode(d.ptr, C.bool(on))
	return nil
}

// MaxPlaintext returns the buffer size needed to decrypt a frame.
func (d *Decryptor) MaxPlaintext(mediaType MediaType, ciphertextSize int) int {
	if d == nil || d.ptr == nil {
		return ciphertextSize
	}
	return int(C.daveDecryptorGetMaxPlaintextByteSize(d.ptr, C.DAVEMediaType(mediaType), C.size_t(ciphertextSize)))
}

// Decrypt opens one inbound frame; unauthenticated frames fail without panic.
func (d *Decryptor) Decrypt(mediaType MediaType, encrypted []byte) ([]byte, error) {
	if d == nil || d.ptr == nil {
		return nil, errClosed()
	}
	var input *C.uint8_t
	if len(encrypted) > 0 {
		input = (*C.uint8_t)(unsafe.Pointer(&encrypted[0]))
	}
	capacity := d.MaxPlaintext(mediaType, len(encrypted))
	out := make([]byte, capacity)
	var written C.size_t
	code := C.daveDecryptorDecrypt(
		d.ptr,
		C.DAVEMediaType(mediaType),
		input,
		C.size_t(len(encrypted)),
		(*C.uint8_t)(unsafe.Pointer(&out[0])),
		C.size_t(capacity),
		&written,
	)
	if code != C.DAVE_DECRYPTOR_RESULT_CODE_SUCCESS {
		return nil, fmt.Errorf("dave: decryptor result %d", int(code))
	}
	return out[:int(written)], nil
}

// MediaType selects the frame kind for the cryptors.
type MediaType int

// Supported media kinds.
const (
	MediaAudio MediaType = C.DAVE_MEDIA_TYPE_AUDIO
	MediaVideo MediaType = C.DAVE_MEDIA_TYPE_VIDEO
)
