//go:build windows

package collector

import (
	"encoding/binary"
	"fmt"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	modSecur32                    = windows.NewLazySystemDLL("secur32.dll")
	procAcquireCredentialsHandle  = modSecur32.NewProc("AcquireCredentialsHandleW")
	procInitializeSecurityContext = modSecur32.NewProc("InitializeSecurityContextW")
	procDeleteSecurityContext     = modSecur32.NewProc("DeleteSecurityContext")
	procFreeCredentialsHandle     = modSecur32.NewProc("FreeCredentialsHandle")
)

type sspiHandle struct{ lower, upper uintptr }

type sspiBuffer struct {
	size, kind uint32
	data       *byte
}

type sspiBufferDesc struct {
	version, count uint32
	buffers        *sspiBuffer
}

type sspiNTLM struct {
	credential, context sspiHandle
	hasContext          bool
	target              *uint16
	binding             []byte
}

// newSSPINTLM 用当前登录账户的凭据做 NTLM 握手。
func newSSPINTLM(target string, binding []byte) (adHandshake, error) {
	name, err := windows.UTF16PtrFromString(target)
	if err != nil {
		return nil, err
	}
	s := &sspiNTLM{target: name}
	if binding != nil {
		// SEC_CHANNEL_BINDINGS：8 个 uint32 字段，应用数据紧随其后。
		s.binding = make([]byte, 32+len(binding))
		binary.LittleEndian.PutUint32(s.binding[24:], uint32(len(binding)))
		binary.LittleEndian.PutUint32(s.binding[28:], 32)
		copy(s.binding[32:], binding)
	}
	pkg, _ := windows.UTF16PtrFromString("NTLM")
	const outbound = 2
	var expiry int64
	status, _, _ := procAcquireCredentialsHandle.Call(0, uintptr(unsafe.Pointer(pkg)), outbound, 0, 0, 0, 0,
		uintptr(unsafe.Pointer(&s.credential)), uintptr(unsafe.Pointer(&expiry)))
	if status != 0 {
		return nil, fmt.Errorf("AcquireCredentialsHandle: 0x%08X", uint32(status))
	}
	return s, nil
}

func (s *sspiNTLM) Next(challenge []byte) ([]byte, error) {
	const (
		bufferToken    = 2
		bufferBindings = 14
		reqConnection  = 0x800
		nativeDataRep  = 0x10
		continueNeeded = 0x90312
	)
	var inputs []sspiBuffer
	if len(challenge) > 0 {
		inputs = append(inputs, sspiBuffer{uint32(len(challenge)), bufferToken, &challenge[0]})
	}
	if s.binding != nil {
		inputs = append(inputs, sspiBuffer{uint32(len(s.binding)), bufferBindings, &s.binding[0]})
	}
	var inputDesc *sspiBufferDesc
	if len(inputs) > 0 {
		inputDesc = &sspiBufferDesc{0, uint32(len(inputs)), &inputs[0]}
	}
	token := make([]byte, 48<<10)
	output := sspiBuffer{uint32(len(token)), bufferToken, &token[0]}
	outputDesc := sspiBufferDesc{0, 1, &output}
	var previous *sspiHandle
	if s.hasContext {
		previous = &s.context
	}
	var attributes uint32
	var expiry int64
	status, _, _ := procInitializeSecurityContext.Call(uintptr(unsafe.Pointer(&s.credential)), uintptr(unsafe.Pointer(previous)),
		uintptr(unsafe.Pointer(s.target)), reqConnection, 0, nativeDataRep, uintptr(unsafe.Pointer(inputDesc)), 0,
		uintptr(unsafe.Pointer(&s.context)), uintptr(unsafe.Pointer(&outputDesc)),
		uintptr(unsafe.Pointer(&attributes)), uintptr(unsafe.Pointer(&expiry)))
	if status != 0 && status != continueNeeded {
		return nil, fmt.Errorf("InitializeSecurityContext: 0x%08X", uint32(status))
	}
	s.hasContext = true
	return token[:output.size], nil
}

func (s *sspiNTLM) Close() {
	if s.hasContext {
		procDeleteSecurityContext.Call(uintptr(unsafe.Pointer(&s.context)))
	}
	procFreeCredentialsHandle.Call(uintptr(unsafe.Pointer(&s.credential)))
}
