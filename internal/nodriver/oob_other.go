//go:build !windows

package nodriver

import (
	"fmt"
	"net"
)

func sendTCPOutOfBandByte(conn net.Conn, b byte) error {
	return fmt.Errorf("MSG_OOB user-space desync is only enabled on Windows")
}
