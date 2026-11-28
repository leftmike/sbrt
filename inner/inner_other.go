//go:build !linux

package inner

import (
	"fmt"
	"os"
)

func Main(args []string) int {
	fmt.Fprintln(os.Stderr, "sbrt: __inner is only supported on Linux")
	return 125
}

func TraceMain(args []string) int {
	fmt.Fprintln(os.Stderr, "sbrt: __trace is only supported on Linux")
	return 125
}
