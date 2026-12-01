//go:build linux

package test

import (
	"crypto/sha256"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

func snapshot(t *testing.T, root, skip string) string {
	t.Helper()
	var lines []string
	filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			lines = append(lines, path+" error "+err.Error())
			return nil
		}
		if path == skip {
			return filepath.SkipDir
		}
		fi, err := os.Lstat(path)
		if err != nil {
			return nil
		}
		line := fmt.Sprintf("%s %v %d %d", path, fi.Mode(), fi.Size(), fi.ModTime().UnixNano())
		if fi.Mode().IsRegular() {
			b, _ := os.ReadFile(path)
			line += fmt.Sprintf(" %x", sha256.Sum256(b))
		}
		lines = append(lines, line)
		return nil
	})
	sort.Strings(lines)
	return strings.Join(lines, "\n")
}

func TestSandboxCannotWriteOutsideGrants(t *testing.T) {
	se := newSandboxEnv(t)
	se.write(t, filepath.Join(se.home, "keep", "file"), "original")
	if err := os.Symlink(filepath.Join(se.home, "notes"), filepath.Join(se.proj, "link-to-notes")); err != nil {
		t.Fatal(err)
	}
	marker := "sbrt-write-test-" + filepath.Base(filepath.Dir(se.home))
	before := snapshot(t, se.home, se.proj)
	tmpBefore, _ := os.ReadDir("/tmp")

	attempts := []string{
		`echo x > ~/new`,
		`echo x >> ~/notes`,
		`: > ~/notes`,
		`truncate -s 0 ~/notes`,
		`chmod 600 ~/notes`,
		`touch -d 2000-01-01 ~/notes`,
		`mv ~/notes ~/moved`,
		`rm -f ~/notes`,
		`rm -rf ~/keep`,
		`mkdir ~/dir`,
		`ln ~/notes ~/hard`,
		`ln -s /x ~/sym`,
		`cp /etc/hostname ~/copy`,
		`echo x > ./link-to-notes`,
		`mv ./src/main.go ~/stolen.go`,
		`ln ~/notes ./hardlink-in-project`,
		`echo x > /proc/self/root$HOME/notes`,
		`echo x > /usr/sbrt-write`,
		`echo x > /etc/passwd`,
		`touch /usr/bin`,
		`mount -t tmpfs none ~/keep`,
		`mknod ~/dev c 1 3`,
	}
	var script strings.Builder
	for _, a := range attempts {
		fmt.Fprintf(&script, "if ( %s ) 2>/dev/null; then echo 'WROTE: %s'; fi; ", a, strings.ReplaceAll(a, "'", ""))
	}
	script.WriteString(`touch /` + marker + ` && echo root-tmpfs-ok; touch /tmp/` + marker + ` && echo tmp-ok`)
	out, code := se.sh(t, script.String(), "--trace-file", filepath.Join(se.proj, "trace.jsonl"))
	if code != 0 {
		t.Fatalf("exit %d:\n%s", code, out)
	}
	for _, line := range strings.Split(out, "\n") {
		if strings.HasPrefix(line, "WROTE: ") {
			t.Errorf("succeeded but must not: %s", strings.TrimPrefix(line, "WROTE: "))
		}
	}
	if !strings.Contains(out, "root-tmpfs-ok") || !strings.Contains(out, "tmp-ok") {
		t.Errorf("the sandbox's own / and /tmp should be writable:\n%s", out)
	}

	if after := snapshot(t, se.home, se.proj); after != before {
		t.Errorf("the host home changed:\n--- before\n%s\n--- after\n%s", before, after)
	}
	for _, p := range []string{"/" + marker, "/tmp/" + marker} {
		if _, err := os.Lstat(p); err == nil {
			t.Errorf("%s reached the host", p)
			os.Remove(p)
		}
	}
	if tmpAfter, _ := os.ReadDir("/tmp"); len(tmpAfter) > len(tmpBefore)+5 {
		t.Errorf("host /tmp grew from %d to %d entries", len(tmpBefore), len(tmpAfter))
	}
	if _, err := os.Stat(filepath.Join(se.proj, "src", "main.go")); err != nil {
		t.Errorf("a failed move out of the project must leave the file in place: %v", err)
	}
}
