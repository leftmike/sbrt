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
