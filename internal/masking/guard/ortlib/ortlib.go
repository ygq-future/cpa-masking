// Package ortlib wraps a dynamically loaded ONNX Runtime C API session.
// It is separate from package guard because Go cannot combine cgo with Go
// assembly files in the same package.
package ortlib

/*
#cgo linux LDFLAGS: -ldl
#cgo CFLAGS: -I${SRCDIR}
#include <stdlib.h>
#include "ort_shim.h"
*/
import "C"

import (
	"errors"
	"unsafe"
)

// Session is an ONNX Runtime inference session.
type Session struct {
	ptr *C.ort_session
}

// Open loads the ONNX Runtime library at libPath and creates a CPU session for modelPath.
func Open(libPath, modelPath string, threads, expectedLabels int) (*Session, error) {
	cLib := C.CString(libPath)
	defer C.free(unsafe.Pointer(cLib))
	cModel := C.CString(modelPath)
	defer C.free(unsafe.Pointer(cModel))
	errBuf := make([]byte, 1024)
	ptr := C.cpa_ort_open(cLib, cModel, C.int(threads), C.int(expectedLabels),
		(*C.char)(unsafe.Pointer(&errBuf[0])), C.int(len(errBuf)))
	if ptr == nil {
		msg := C.GoString((*C.char)(unsafe.Pointer(&errBuf[0])))
		if msg == "" {
			msg = "onnxruntime session open failed"
		}
		return nil, errors.New(msg)
	}
	return &Session{ptr: ptr}, nil
}

// Close releases the ONNX Runtime session.
func (s *Session) Close() {
	if s != nil && s.ptr != nil {
		C.cpa_ort_close(s.ptr)
		s.ptr = nil
	}
}

// NumLabels returns the model's output label count.
func (s *Session) NumLabels() int {
	if s == nil || s.ptr == nil {
		return 0
	}
	return int(C.cpa_ort_num_labels(s.ptr))
}

// Run executes one padded [batch][seq] batch and fills out with [batch][seq][labels] logits.
func (s *Session) Run(ids, mask, types []int64, batch, seq int, out []float32) error {
	if s == nil || s.ptr == nil {
		return errors.New("onnxruntime session is closed")
	}
	if len(ids) < batch*seq || len(mask) < batch*seq || len(types) < batch*seq {
		return errors.New("input buffers too small")
	}
	if len(out) == 0 {
		return errors.New("output buffer is empty")
	}
	errBuf := make([]byte, 1024)
	status := C.cpa_ort_run(s.ptr,
		(*C.int64_t)(unsafe.Pointer(&ids[0])),
		(*C.int64_t)(unsafe.Pointer(&mask[0])),
		(*C.int64_t)(unsafe.Pointer(&types[0])),
		C.int(batch), C.int(seq),
		(*C.float)(unsafe.Pointer(&out[0])), C.int(len(out)),
		(*C.char)(unsafe.Pointer(&errBuf[0])), C.int(len(errBuf)))
	if status != 0 {
		msg := C.GoString((*C.char)(unsafe.Pointer(&errBuf[0])))
		if msg == "" {
			msg = "onnxruntime run failed"
		}
		return errors.New(msg)
	}
	return nil
}
