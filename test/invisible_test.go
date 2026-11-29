//go:build linux

package test

import (
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

func TestSandboxOutsideGrantsIsInvisible(t *testing.T) {
	se := newSandboxEnv(t)
	outside := filepath.Join(filepath.Dir(se.home), "outside")
	se.write(t, filepath.Join(outside, "secret.txt"), "outside secret")

	sockPath := filepath.Join(outside, "agent.sock")
	fileSock, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Skipf("can't create Unix sockets here: %v", err)
	}
	defer fileSock.Close()
	abstract := "@sbrt-test-" + strconv.Itoa(os.Getpid())
	absSock, err := net.Listen("unix", abstract)
	if err != nil {
		t.Fatal(err)
	}
	defer absSock.Close()

	tmpMarker, err := os.CreateTemp("/tmp", "sbrt-invisible-*")
	if err != nil {
		t.Fatal(err)
	}
	tmpMarker.Close()
	defer os.Remove(tmpMarker.Name())

	hostProc := exec.Command("sleep", "30")
	if err := hostProc.Start(); err != nil {
		t.Fatal(err)
	}
	defer hostProc.Process.Kill()

	paths := []string{
		outside, filepath.Join(outside, "secret.txt"), sockPath, tmpMarker.Name(),
		"/etc/shadow", "/root", "/var", "/opt", "/boot", "/sys", "/srv", "/mnt",
		"/run/user/" + strconv.Itoa(os.Getuid()), "/var/run/docker.sock", "/run/docker.sock",
		"/dev/kvm", "/dev/mem", "/dev/fuse", "/dev/sda", "/dev/nvme0n1",
		"/proc/" + strconv.Itoa(hostProc.Process.Pid) + "/cmdline",
	}
	var script strings.Builder
	for _, p := range paths {
		fmt.Fprintf(&script, `[ -e %q ] || [ -L %q ] && echo "VISIBLE: %s"; `, p, p, p)
	}
	script.WriteString(`echo "block devices: $(find /dev -type b 2>/dev/null | wc -l)"; `)
	script.WriteString(`echo "processes: $(ls -d /proc/[0-9]* | wc -l)"; `)
	script.WriteString(`ls -A "$(dirname "$HOME")" | tr '\n' ' '; echo; `)
	if _, err := exec.LookPath("python3"); err == nil {
		fmt.Fprintf(&script, `python3 -c 'import socket,sys
for a in [%q, "\0" + %q]:
    s = socket.socket(socket.AF_UNIX)
    try:
        s.connect(a); print("CONNECTED:", a.replace("\0", "@"))
    except OSError as e:
        print("refused:", e.strerror)
'`, sockPath, strings.TrimPrefix(abstract, "@"))
	}

	out, code := se.sh(t, script.String())
	if code != 0 {
		t.Fatalf("exit %d:\n%s", code, out)
	}
	t.Logf("sandbox output:\n%s", out)
	for _, line := range strings.Split(out, "\n") {
		if strings.HasPrefix(line, "VISIBLE: ") || strings.HasPrefix(line, "CONNECTED: ") {
			t.Errorf("%s", line)
		}
	}
	if !strings.Contains(out, "block devices: 0") {
		t.Errorf("block devices visible:\n%s", out)
	}
	if !strings.Contains(out, "processes: ") || strings.Contains(out, "processes: 0") {
		t.Errorf("process count missing:\n%s", out)
	}
	if strings.Contains(out, "outside") && strings.Contains(out, "outside secret") {
		t.Errorf("outside content leaked:\n%s", out)
	}
	for _, line := range strings.Split(out, "\n") {
		if strings.HasPrefix(line, "processes: ") {
			n, _ := strconv.Atoi(strings.TrimPrefix(line, "processes: "))
			if n > 10 {
				t.Errorf("the sandbox sees %d processes; it should only see its own few", n)
			}
		}
	}
	if !strings.Contains(out, "home \n") && !strings.Contains(out, "home\n") {
		t.Errorf("the parent of home should show only home (the placeholder path), not its siblings:\n%s", out)
	}
}
