//go:build linux

package sandbox

import "testing"

func TestCheckVersion(t *testing.T) {
	ok := []string{"bubblewrap 0.8.0\n", "bubblewrap 0.11.1", "bubblewrap 1.0", "bubblewrap 0.10"}
	bad := []string{"bubblewrap 0.7.9", "bubblewrap 0.4", "bwrap 0.11", "", "bubblewrap x.y"}
	for _, s := range ok {
		if err := checkVersion(s); err != nil {
			t.Errorf("%q: %v", s, err)
		}
	}
	for _, s := range bad {
		if err := checkVersion(s); err == nil {
			t.Errorf("%q: expected error", s)
		}
	}
}
