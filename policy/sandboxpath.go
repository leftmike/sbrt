package policy

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
)

var errSymlinkLoop = errors.New("symlink loop")

// SandboxPath resolves path the way it will look inside the sandbox, given the
// mounts in rules (by destination). A component inside a host bind that is a
// symlink on the host is followed, because bwrap would follow it too; paths
// outside every bind, or inside a deny's empty tmpfs, contain no symlinks.
func SandboxPath(path string, rules []Rule) (string, error) {
	path = filepath.Clean(path)
	for hops := 0; hops < 40; hops++ {
		next, followed, err := followOne(path, rules)
		if err != nil {
			return "", err
		}
		if !followed {
			return path, nil
		}
		path = next
	}
	return "", errSymlinkLoop
}

func followOne(path string, rules []Rule) (string, bool, error) {
	comps := strings.Split(strings.TrimPrefix(path, "/"), "/")
	cur := "/"
	for i, c := range comps {
		if c == "" {
			continue
		}
		next := filepath.Join(cur, c)
		r := nearest(rules, next)
		if r != nil && r.Access != Deny && r.Path != next {
			host := filepath.Join(r.Source, strings.TrimPrefix(next, r.Path))
			if fi, err := os.Lstat(host); err == nil && fi.Mode()&os.ModeSymlink != 0 {
				target, err := os.Readlink(host)
				if err != nil {
					return "", false, err
				}
				if !filepath.IsAbs(target) {
					target = filepath.Join(cur, target)
				}
				rest := filepath.Join(comps[i+1:]...)
				return filepath.Join(target, rest), true, nil
			}
		}
		cur = next
	}
	return path, false, nil
}
