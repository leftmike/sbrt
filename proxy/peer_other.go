//go:build !linux

package proxy

import (
	"errors"
	"net"
)

func peerPid(*net.UnixConn) (int, error) {
	return 0, errors.ErrUnsupported
}
