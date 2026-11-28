//go:build !unix

package main

import (
	"fmt"
	"net"
	"runtime"
)

func prepareRunDir(home string) (string, error) {
	return "", fmt.Errorf("the network proxy is not supported on %s yet", runtime.GOOS)
}

func listenUnix(path string) (net.Listener, error) {
	return net.Listen("unix", path)
}
