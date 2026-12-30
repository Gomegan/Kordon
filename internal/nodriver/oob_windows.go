//go:build windows

package nodriver

import (
	"fmt"
	"net"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	modWs2_32  = windows.NewLazySystemDLL("ws2_32.dll")
	procWsSend = modWs2_32.NewProc("send")
)

const msgOOB = 0x1 // Winsock2 MSG_OOB (TCP Urgent data)

// sendTCPOutOfBandByte injects a single TCP Out-Of-Band (URG flag) byte on conn using
// pure user-space Winsock2 send(..., MSG_OOB) — requiring ZERO kernel drivers or admin privileges.
// Remote servers with default SO_OOBINLINE=0 discard the urgent byte cleanly while DPI sees it in-stream.
func sendTCPOutOfBandByte(conn net.Conn, b byte) error {
	sc, ok := conn.(syscall.Conn)
	if !ok {
		return fmt.Errorf("conn does not support syscall.Conn")
	}
	raw, err := sc.SyscallConn()
	if err != nil {
		return err
	}
	var sendErr error
	buf := [1]byte{b}
	ctrlErr := raw.Control(func(fd uintptr) {
		r1, _, e1 := procWsSend.Call(
			fd,
			uintptr(unsafe.Pointer(&buf[0])),
			1,
			uintptr(msgOOB),
		)
		if int32(r1) == -1 {
			if e1 != nil && e1 != syscall.Errno(0) {
				sendErr = e1
			} else {
				sendErr = fmt.Errorf("ws2_32.send(MSG_OOB) returned SOCKET_ERROR")
			}
		}
	})
	if ctrlErr != nil {
		return ctrlErr
	}
	return sendErr
}
