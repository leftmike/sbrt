//go:build !linux

package sandbox

import (
	"fmt"
	"os"
	"runtime"
)

func New(stdin, stdout, stderr *os.File) (Sandbox, error) {
	return nil, fmt.Errorf("sandboxing is not supported on %s yet", runtime.GOOS)
}

func CheckTrace() error {
	return errTraceUnsupported
}
